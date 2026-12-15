package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

var allSections = []string{"policy", "settings", "dns", "contacts", "services"}

func (a app) runImport(ctx context.Context, args []string) (int, error) {
	fs := a.flags("import")
	name := fs.String("tailnet", "", "name of the tailnet to import (required)")
	out := fs.String("out", "", "directory to write tailnet.yaml and policy.hujson to (required)")
	sectionsFlag := fs.String("sections", strings.Join(allSections, ","), "comma-separated sections to import")
	if err := a.parse(fs, args); err != nil {
		return exitError, err
	}
	if *name == "" || *out == "" {
		return exitError, errors.New("--tailnet and --out are required")
	}
	sections := strings.Split(*sectionsFlag, ",")
	for i, s := range sections {
		s = strings.TrimSpace(s)
		sections[i] = s
		if !slices.Contains(allSections, s) {
			return exitError, fmt.Errorf("unknown section %q; valid sections are %s", s, strings.Join(allSections, ", "))
		}
	}
	want := func(s string) bool { return slices.Contains(sections, s) }

	configPath := filepath.Join(*out, "tailnet.yaml")
	policyPath := filepath.Join(*out, "policy.hujson")
	// Checked before any request, and enforced again when writing.
	for _, p := range []string{configPath, policyPath} {
		if _, err := os.Lstat(p); err == nil {
			return exitError, fmt.Errorf("%s already exists; import only writes new files", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return exitError, err
		}
	}

	api, err := tsapi.New(ctx, *name, a.opts)
	if err != nil {
		return exitError, err
	}

	cfg, policy, omitted, err := readAll(ctx, api, *name, want)
	if err != nil {
		return exitError, err
	}

	data, err := cfg.Marshal()
	if err != nil {
		return exitError, err
	}
	// What is written must be loadable, or the next command would reject
	// the import's own output.
	if _, err := config.Parse(data); err != nil {
		return exitError, fmt.Errorf("the imported state is not a valid configuration: %w", err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return exitError, err
	}

	// Files are only ever created, never replaced: an import that fails
	// halfway cannot leave a configuration next to the policy of another
	// tailnet. Only what this run created is removed if it cannot finish.
	type file struct {
		path string
		data []byte
	}
	files := []file{{configPath, data}}
	if policy != nil {
		files = append(files, file{policyPath, []byte(policy.HuJSON)})
	}
	var created []string
	for _, f := range files {
		if err := writeNew(f.path, f.data); err != nil {
			// A failed import must leave nothing behind. If it does, say so.
			for _, path := range created {
				if removeErr := os.Remove(path); removeErr != nil {
					err = errors.Join(err, fmt.Errorf("%s was written and could not be removed: %w", path, removeErr))
				}
			}
			return exitError, err
		}
		created = append(created, f.path)
	}
	// The notes say which keys the import left out. They must not be lost
	// with a broken stdout, or the files would pass for a complete import.
	var report strings.Builder
	for _, path := range created {
		fmt.Fprintf(&report, "wrote %s\n", path)
	}
	for _, key := range omitted {
		fmt.Fprintf(&report, "note: the API returned no value for %s, which can mean that the credentials may not read it; it is not in the configuration and stays unmanaged\n", key)
	}
	a.report(report.String())
	return exitOK, nil
}

// readAll reads the wanted sections of the tailnet into a configuration.
// Everything is read before anything is written. A section that cannot be
// read fails the import: writing a partial or zero-filled section would later
// be applied as if it were the intended state.
func readAll(ctx context.Context, api *tsapi.Client, name string, want func(string) bool) (config.Config, *tailnet.Policy, []string, error) {
	cfg := config.Config{Version: config.Version, Tailnet: name}
	var policy *tailnet.Policy
	// Keys the API did not return are left out of the file, which makes
	// them unmanaged. They are reported, so that the gap is not mistaken
	// for a complete import.
	var omitted []string
	if want("policy") {
		v, err := api.Policy(ctx)
		if err != nil {
			return config.Config{}, nil, nil, fmt.Errorf("read policy: %w", err)
		}
		// Checked like the loader would, so that the import never writes
		// a policy file the next command rejects.
		if _, err := hujson.Parse([]byte(v.HuJSON)); err != nil {
			return config.Config{}, nil, nil, fmt.Errorf("read policy: the API returned an invalid policy file: %w", err)
		}
		policy = &v
		rel := "policy.hujson"
		cfg.Policy = &rel
	}
	if want("settings") {
		v, err := api.Settings(ctx)
		if err != nil {
			return config.Config{}, nil, nil, fmt.Errorf("read settings: %w", err)
		}
		cfg.Settings = &v
		omitted = append(omitted, unsetKeys("settings", v)...)
	}
	if want("dns") {
		// Asking for every key reads every DNS setting.
		all := tailnet.DNS{MagicDNS: new(bool), Nameservers: &[]string{}, SearchPaths: &[]string{}, SplitDNS: &map[string][]string{}}
		v, err := api.ReadDNS(ctx, all)
		if err != nil {
			return config.Config{}, nil, nil, err
		}
		cfg.DNS = &v
	}
	if want("contacts") {
		v, err := api.Contacts(ctx)
		if err != nil {
			return config.Config{}, nil, nil, fmt.Errorf("read contacts: %w", err)
		}
		cfg.Contacts = &v
		omitted = append(omitted, unsetKeys("contacts", v)...)
	}
	if want("services") {
		list, err := api.Services(ctx)
		if err != nil {
			return config.Config{}, nil, nil, fmt.Errorf("read services: %w", err)
		}
		specs := map[string]tailnet.ServiceSpec{}
		for _, s := range list {
			specs[s.Name] = tailnet.ServiceSpec{Ports: &s.Ports, Tags: &s.Tags, Comment: &s.Comment}
		}
		cfg.Services = &specs
	}
	return cfg, policy, omitted, nil
}

// unsetKeys lists the nil fields of a section struct by their YAML names.
func unsetKeys(section string, v any) []string {
	var keys []string
	rv := reflect.ValueOf(v)
	for i := range rv.NumField() {
		if rv.Field(i).IsNil() {
			name, _, _ := strings.Cut(rv.Type().Field(i).Tag.Get("yaml"), ",")
			keys = append(keys, section+"."+name)
		}
	}
	return keys
}

// writeNew creates path with the given content. It fails with os.ErrExist
// if something is already there, and leaves nothing behind when it fails.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if removeErr := os.Remove(path); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("%s was left behind incomplete: %w", path, removeErr))
		}
	}
	return err
}
