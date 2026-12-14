// Package cli implements the taildef commands.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/plan"
	"github.com/toqoz/taildef/internal/tailnet"
)

// Exit codes. ExitDiff is returned by plan when the tailnet differs from the
// configuration, so that CI can tell "needs review" from "failed".
const (
	ExitOK    = 0
	ExitError = 1
	ExitDiff  = 2
)

// version is set at link time by builds that carry no module version of
// their own. When it is empty, the version comes from the Go build information.
var version string

const usage = `Usage: taildef <command> [flags]

Commands:
  import    Write the current state of a tailnet as a configuration
  validate  Check the configuration without changing anything
  plan      Show what apply would change (exit code 2 when there are changes)
  apply     Make the tailnet match the configuration
  version   Print the version

Run "taildef <command> -h" for the flags of a command.
`

// App holds the dependencies of the commands.
type App struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// NewAPI returns a client bound to the named tailnet.
	NewAPI func(tailnet string) (tailnet.API, error)
}

// Run executes one command and returns the process exit code.
func (a App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, usage)
		return ExitError
	}
	var run func(context.Context, []string) (int, error)
	switch args[0] {
	case "import":
		run = a.runImport
	case "validate":
		run = a.runValidate
	case "plan":
		run = a.runPlan
	case "apply":
		run = a.runApply
	case "version":
		if len(args) > 1 {
			fmt.Fprintf(a.Stderr, "taildef version takes no arguments\n\n%s", usage)
			return ExitError
		}
		v := version
		if v == "" {
			v = "unknown"
			if info, ok := debug.ReadBuildInfo(); ok {
				v = info.Main.Version
			}
		}
		fmt.Fprintln(a.Stdout, "taildef", v)
		return ExitOK
	case "help", "-h", "--help":
		fmt.Fprint(a.Stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(a.Stderr, "unknown command %q\n\n%s", args[0], usage)
		return ExitError
	}
	code, err := run(ctx, args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	if err != nil {
		fmt.Fprintf(a.Stderr, "error: %v\n", err)
		return ExitError
	}
	return code
}

func (a App) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("taildef "+name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func (a App) runValidate(ctx context.Context, args []string) (int, error) {
	fs := a.flags("validate")
	file := fs.String("f", "tailnet.yaml", "configuration file")
	remote := fs.Bool("remote", false, "also validate the policy file and run its tests through the API")
	if err := parse(fs, args); err != nil {
		return ExitError, err
	}
	cfg, err := config.Load(*file)
	if err != nil {
		return ExitError, err
	}
	if *remote && cfg.Policy != nil {
		api, err := a.NewAPI(cfg.Tailnet)
		if err != nil {
			return ExitError, err
		}
		if err := api.ValidatePolicy(ctx, cfg.PolicyHuJSON); err != nil {
			return ExitError, fmt.Errorf("policy validation failed: %w", err)
		}
	}
	fmt.Fprintln(a.Stdout, "Configuration is valid.")
	return ExitOK, nil
}

// prepare loads the configuration, reads the current state and builds the
// plan. A changed policy is validated by the API here, before anything is
// written, so that failing policy tests block every other change as well.
func (a App) prepare(ctx context.Context, file string) (*config.Config, tailnet.API, plan.Plan, error) {
	cfg, err := config.Load(file)
	if err != nil {
		return nil, nil, plan.Plan{}, err
	}
	api, err := a.NewAPI(cfg.Tailnet)
	if err != nil {
		return nil, nil, plan.Plan{}, err
	}
	p, _, err := build(ctx, api, cfg)
	if err != nil {
		return nil, nil, plan.Plan{}, err
	}
	for _, op := range p.Ops {
		if _, ok := op.(plan.PolicyUpdate); ok {
			if err := api.ValidatePolicy(ctx, cfg.PolicyHuJSON); err != nil {
				return nil, nil, plan.Plan{}, fmt.Errorf("policy validation failed: %w", err)
			}
		}
	}
	return cfg, api, p, nil
}

// build reads the current state and returns it with the plan it leads to.
func build(ctx context.Context, api tailnet.API, cfg *config.Config) (plan.Plan, plan.State, error) {
	state, err := plan.Read(ctx, api, cfg)
	if err != nil {
		return plan.Plan{}, plan.State{}, err
	}
	p, err := plan.Build(cfg, state)
	return p, state, err
}

func (a App) runPlan(ctx context.Context, args []string) (int, error) {
	fs := a.flags("plan")
	file := fs.String("f", "tailnet.yaml", "configuration file")
	if err := parse(fs, args); err != nil {
		return ExitError, err
	}
	cfg, _, p, err := a.prepare(ctx, *file)
	if err != nil {
		return ExitError, err
	}
	if err := a.show(cfg, p, ""); err != nil {
		return ExitError, err
	}
	if p.Empty() {
		return ExitOK, nil
	}
	return ExitDiff, nil
}

func (a App) runApply(ctx context.Context, args []string) (int, error) {
	fs := a.flags("apply")
	file := fs.String("f", "tailnet.yaml", "configuration file")
	yes := fs.Bool("yes", false, "apply without asking for confirmation")
	if err := parse(fs, args); err != nil {
		return ExitError, err
	}
	cfg, api, p, err := a.prepare(ctx, *file)
	if err != nil {
		return ExitError, err
	}
	prompt := ""
	if !p.Empty() && !*yes {
		prompt = fmt.Sprintf("\nApply these changes to %s? Only \"yes\" is accepted: ", cfg.Tailnet)
	}
	if err := a.show(cfg, p, prompt); err != nil {
		return ExitError, err
	}
	if p.Empty() {
		return ExitOK, nil
	}

	if !*yes {
		answer, err := a.readLine(ctx)
		if err != nil {
			return ExitError, err
		}
		if answer != "yes" {
			return ExitError, errors.New("apply cancelled")
		}

		// The plan was approved against a state that may be stale by now.
		// Only the policy file has a conditional write, so the rest is
		// compared again and a moved target is sent back for review.
		latest, _, err := build(ctx, api, cfg)
		if err != nil {
			return ExitError, err
		}
		if !reflect.DeepEqual(latest, p) {
			return ExitError, errors.New("the tailnet changed since the plan was shown; nothing was applied, run apply again")
		}
	}

	results := plan.Execute(ctx, api, p.Ops)
	var report strings.Builder
	failed := false
	for _, r := range results {
		switch r.Status {
		case plan.Done:
			fmt.Fprintf(&report, "applied  %s\n", r.Op.Target())
		case plan.Failed:
			failed = true
			fmt.Fprintf(&report, "FAILED   %s: %v\n", r.Op.Target(), r.Err)
		case plan.Pending:
			fmt.Fprintf(&report, "skipped  %s\n", r.Op.Target())
		}
	}
	a.report("\n" + report.String())
	if failed {
		return ExitError, errors.New("apply stopped at the first failure; a failed write may still have taken effect, so run plan to see what is left")
	}

	// Reading back proves the result instead of trusting the responses.
	after, state, err := build(ctx, api, cfg)
	if err != nil {
		return ExitError, fmt.Errorf("applied, but the result could not be verified: %w", err)
	}
	if !after.Empty() {
		var still strings.Builder
		plan.Render(&still, after)
		a.report("\nStill different after apply:\n" + still.String())
		return ExitError, errors.New("the tailnet does not match the configuration after apply")
	}
	if err := verifyOwnership(p.Ops, state); err != nil {
		return ExitError, err
	}
	a.report(fmt.Sprintf("\nApplied %d change(s). The tailnet matches the configuration.\n", p.Changes()))
	return ExitOK, nil
}

// verifyOwnership checks that the services this run wrote carry the mark
// that lets a later run delete them. Comparing the plan cannot see a missing
// mark: an unmarked service that matches is not a difference.
func verifyOwnership(ops []plan.Op, state plan.State) error {
	marked := map[string]bool{}
	if state.Services != nil {
		for _, svc := range *state.Services {
			marked[svc.Name] = svc.Managed()
		}
	}
	for _, op := range ops {
		if put, ok := op.(plan.ServicePut); ok && !marked[put.New.Name] {
			return fmt.Errorf("services[%q] was stored without the %s annotation; taildef will not delete it when it is removed from the configuration", put.New.Name, tailnet.ManagedAnnotation)
		}
	}
	return nil
}

// report writes what apply did. By now writes have been attempted, so the
// account of them must not be lost: if stdout fails, it goes to stderr.
func (a App) report(text string) {
	if _, err := io.WriteString(a.Stdout, text); err != nil {
		io.WriteString(a.Stderr, text)
	}
}

// show writes the plan, followed by the prompt if there is one, and reports
// whether all of it was written. Nothing may be applied on the strength of a
// plan that was only partly shown.
func (a App) show(cfg *config.Config, p plan.Plan, prompt string) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Tailnet: %s\n\n", cfg.Tailnet)
	plan.Render(&buf, p)
	buf.WriteString(prompt)
	if _, err := a.Stdout.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("the plan could not be written: %w", err)
	}
	return nil
}

// readLine reads one line from stdin. It returns when ctx is cancelled even
// though the read itself cannot be interrupted, so that Ctrl-C works at the
// prompt.
func (a App) readLine(ctx context.Context) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(a.Stdin).ReadString('\n')
		done <- result{strings.TrimSpace(line), err}
	}()
	select {
	case <-ctx.Done():
		return "", errors.New("apply cancelled")
	case r := <-done:
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			// A failed read can still carry text. Taking that text for an
			// answer would let a broken input approve the plan.
			fmt.Fprintln(a.Stdout)
			return "", fmt.Errorf("read the confirmation: %w", r.err)
		}
		if r.err != nil {
			// The input ended without a line break, so the cursor is
			// still behind the prompt. Whatever is printed next starts on
			// a line of its own.
			fmt.Fprintln(a.Stdout)
		}
		if r.err != nil && r.line == "" {
			return "", errors.New("no confirmation given; pass --yes to apply without a prompt")
		}
		return r.line, nil
	}
}

var allSections = []string{"policy", "settings", "dns", "contacts", "services"}

func (a App) runImport(ctx context.Context, args []string) (int, error) {
	fs := a.flags("import")
	name := fs.String("tailnet", "", "name of the tailnet to import (required)")
	out := fs.String("out", "", "directory to write tailnet.yaml and policy.hujson to (required)")
	sectionsFlag := fs.String("sections", strings.Join(allSections, ","), "comma-separated sections to import")
	if err := parse(fs, args); err != nil {
		return ExitError, err
	}
	if *name == "" || *out == "" {
		return ExitError, errors.New("--tailnet and --out are required")
	}
	sections := strings.Split(*sectionsFlag, ",")
	for i, s := range sections {
		s = strings.TrimSpace(s)
		sections[i] = s
		if !slices.Contains(allSections, s) {
			return ExitError, fmt.Errorf("unknown section %q; valid sections are %s", s, strings.Join(allSections, ", "))
		}
	}
	want := func(s string) bool { return slices.Contains(sections, s) }

	configPath := filepath.Join(*out, "tailnet.yaml")
	policyPath := filepath.Join(*out, "policy.hujson")
	// Checked before any request, and enforced again when writing.
	for _, p := range []string{configPath, policyPath} {
		if _, err := os.Lstat(p); err == nil {
			return ExitError, fmt.Errorf("%s already exists; import only writes new files", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return ExitError, err
		}
	}

	api, err := a.NewAPI(*name)
	if err != nil {
		return ExitError, err
	}

	// Everything is read before anything is written. A section that cannot
	// be read fails the import: writing a partial or zero-filled section
	// would later be applied as if it were the intended state.
	cfg := config.Config{Version: config.Version, Tailnet: *name}
	var policy *tailnet.Policy
	// Keys the API did not return are left out of the file, which makes
	// them unmanaged. They are reported, so that the gap is not mistaken
	// for a complete import.
	var omitted []string
	if want("policy") {
		v, err := api.Policy(ctx)
		if err != nil {
			return ExitError, fmt.Errorf("read policy: %w", err)
		}
		// Checked like the loader would, so that the import never writes
		// a policy file the next command rejects.
		if _, err := hujson.Parse([]byte(v.HuJSON)); err != nil {
			return ExitError, fmt.Errorf("read policy: the API returned an invalid policy file: %w", err)
		}
		policy = &v
		rel := "policy.hujson"
		cfg.Policy = &rel
	}
	if want("settings") {
		v, err := api.Settings(ctx)
		if err != nil {
			return ExitError, fmt.Errorf("read settings: %w", err)
		}
		cfg.Settings = &v
		omitted = append(omitted, unsetKeys("settings", v)...)
	}
	if want("dns") {
		// Asking for every key reads every DNS setting.
		all := tailnet.DNS{MagicDNS: new(bool), Nameservers: &[]string{}, SearchPaths: &[]string{}, SplitDNS: &map[string][]string{}}
		v, err := plan.ReadDNS(ctx, api, all)
		if err != nil {
			return ExitError, err
		}
		cfg.DNS = &v
	}
	if want("contacts") {
		v, err := api.Contacts(ctx)
		if err != nil {
			return ExitError, fmt.Errorf("read contacts: %w", err)
		}
		cfg.Contacts = &v
		omitted = append(omitted, unsetKeys("contacts", v)...)
	}
	if want("services") {
		list, err := api.Services(ctx)
		if err != nil {
			return ExitError, fmt.Errorf("read services: %w", err)
		}
		specs := map[string]tailnet.ServiceSpec{}
		for _, s := range list {
			specs[s.Name] = tailnet.ServiceSpec{Ports: &s.Ports, Tags: &s.Tags, Comment: &s.Comment}
		}
		cfg.Services = &specs
	}

	data, err := cfg.Marshal()
	if err != nil {
		return ExitError, err
	}
	// What is written must be loadable, or the next command would reject
	// the import's own output.
	if _, err := config.Parse(data); err != nil {
		return ExitError, fmt.Errorf("the imported state is not a valid configuration: %w", err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return ExitError, err
	}

	// Files are only ever created, never replaced: an import that fails
	// halfway cannot leave a configuration next to the policy of another
	// tailnet. Only what this run created is removed if it cannot finish.
	files := []struct {
		path string
		data []byte
	}{{configPath, data}}
	if policy != nil {
		files = append(files, struct {
			path string
			data []byte
		}{policyPath, []byte(policy.HuJSON)})
	}
	var created []string
	for _, f := range files {
		if err := writeNew(f.path, f.data); err != nil {
			for _, path := range created {
				os.Remove(path)
			}
			return ExitError, err
		}
		created = append(created, f.path)
	}
	for _, path := range created {
		fmt.Fprintf(a.Stdout, "wrote %s\n", path)
	}
	for _, key := range omitted {
		fmt.Fprintf(a.Stdout, "note: the API returned no value for %s, which can mean that the credentials may not read it; it is not in the configuration and stays unmanaged\n", key)
	}
	return ExitOK, nil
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
		os.Remove(path)
	}
	return err
}
