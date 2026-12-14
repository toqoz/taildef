// Package cli implements the taildef commands.
package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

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

const usage = `Usage: taildef <command> [flags]

Commands:
  import    Write the current state of a tailnet as a configuration
  validate  Check the configuration without changing anything
  plan      Show what apply would change (exit code 2 when there are changes)
  apply     Make the tailnet match the configuration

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
	p, err := build(ctx, api, cfg)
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

func build(ctx context.Context, api tailnet.API, cfg *config.Config) (plan.Plan, error) {
	state, err := plan.Read(ctx, api, cfg)
	if err != nil {
		return plan.Plan{}, err
	}
	return plan.Build(cfg, state)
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
	fmt.Fprintf(a.Stdout, "Tailnet: %s\n\n", cfg.Tailnet)
	plan.Render(a.Stdout, p)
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
	fmt.Fprintf(a.Stdout, "Tailnet: %s\n\n", cfg.Tailnet)
	plan.Render(a.Stdout, p)
	if p.Empty() {
		return ExitOK, nil
	}

	if !*yes {
		fmt.Fprintf(a.Stdout, "\nApply these changes to %s? Only \"yes\" is accepted: ", cfg.Tailnet)
		answer, err := bufio.NewReader(a.Stdin).ReadString('\n')
		if err != nil && strings.TrimSpace(answer) == "" {
			return ExitError, errors.New("no confirmation given; pass --yes to apply without a prompt")
		}
		if strings.TrimSpace(answer) != "yes" {
			return ExitError, errors.New("apply cancelled")
		}

		// The plan was approved against a state that may be stale by now.
		// Only the policy file has a conditional write, so the rest is
		// compared again and a moved target is sent back for review.
		latest, err := build(ctx, api, cfg)
		if err != nil {
			return ExitError, err
		}
		if !reflect.DeepEqual(latest.Ops, p.Ops) {
			return ExitError, errors.New("the tailnet changed since the plan was shown; nothing was applied, run apply again")
		}
	}

	fmt.Fprintln(a.Stdout)
	results := plan.Execute(ctx, api, p.Ops)
	failed := false
	for _, r := range results {
		switch r.Status {
		case plan.Done:
			fmt.Fprintf(a.Stdout, "applied  %s\n", r.Op.Target())
		case plan.Failed:
			failed = true
			fmt.Fprintf(a.Stdout, "FAILED   %s: %v\n", r.Op.Target(), r.Err)
		case plan.Pending:
			fmt.Fprintf(a.Stdout, "skipped  %s\n", r.Op.Target())
		}
	}
	if failed {
		return ExitError, errors.New("apply stopped at the first failure; a failed write may still have taken effect, so run plan to see what is left")
	}

	// Reading back proves the result instead of trusting the responses.
	after, err := build(ctx, api, cfg)
	if err != nil {
		return ExitError, fmt.Errorf("applied, but the result could not be verified: %w", err)
	}
	if !after.Empty() {
		fmt.Fprintln(a.Stdout, "\nStill different after apply:")
		plan.Render(a.Stdout, after)
		return ExitError, errors.New("the tailnet does not match the configuration after apply")
	}
	fmt.Fprintf(a.Stdout, "\nApplied %d change(s). The tailnet matches the configuration.\n", len(p.Ops))
	return ExitOK, nil
}

var allSections = []string{"policy", "settings", "dns", "contacts", "services"}

func (a App) runImport(ctx context.Context, args []string) (int, error) {
	fs := a.flags("import")
	name := fs.String("tailnet", "", "name of the tailnet to import (required)")
	out := fs.String("out", "", "directory to write tailnet.yaml and policy.hujson to (required)")
	force := fs.Bool("force", false, "overwrite existing files")
	sectionsFlag := fs.String("sections", strings.Join(allSections, ","), "comma-separated sections to import")
	if err := parse(fs, args); err != nil {
		return ExitError, err
	}
	if *name == "" || *out == "" {
		return ExitError, errors.New("--tailnet and --out are required")
	}
	sections := strings.Split(*sectionsFlag, ",")
	for _, s := range sections {
		if !slices.Contains(allSections, s) {
			return ExitError, fmt.Errorf("unknown section %q; valid sections are %s", s, strings.Join(allSections, ", "))
		}
	}
	want := func(s string) bool { return slices.Contains(sections, s) }

	configPath := filepath.Join(*out, "tailnet.yaml")
	policyPath := filepath.Join(*out, "policy.hujson")
	if !*force {
		for _, p := range []string{configPath, policyPath} {
			if _, err := os.Stat(p); err == nil {
				return ExitError, fmt.Errorf("%s already exists; pass --force to overwrite", p)
			} else if !errors.Is(err, os.ErrNotExist) {
				return ExitError, err
			}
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
	if want("policy") {
		v, err := api.Policy(ctx)
		if err != nil {
			return ExitError, fmt.Errorf("read policy: %w", err)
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
	}
	if want("services") {
		list, err := api.Services(ctx)
		if err != nil {
			return ExitError, fmt.Errorf("read services: %w", err)
		}
		specs := map[string]tailnet.ServiceSpec{}
		for _, s := range list {
			ports, tags, comment := orEmpty(s.Ports), orEmpty(s.Tags), s.Comment
			specs[s.Name] = tailnet.ServiceSpec{Ports: &ports, Tags: &tags, Comment: &comment}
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

	// The two files belong together: a configuration next to the policy of
	// another tailnet would apply that policy to the wrong one. Both are
	// written completely under temporary names before either is published.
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
	var staged []string
	defer func() {
		for _, tmp := range staged {
			os.Remove(tmp)
		}
	}()
	for _, f := range files {
		tmp, err := stage(f.path, f.data)
		if err != nil {
			return ExitError, err
		}
		staged = append(staged, tmp)
	}
	for i, f := range files {
		if err := publish(staged[i], f.path, *force); err != nil {
			return ExitError, err
		}
		fmt.Fprintf(a.Stdout, "wrote %s\n", f.path)
	}
	return ExitOK, nil
}

// stage writes data to a temporary file next to path and returns its name.
func stage(path string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return "", err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// publish moves a staged file into place. Without overwrite it fails if
// path exists, atomically, so that concurrent imports cannot mix outputs.
func publish(tmp, path string, overwrite bool) error {
	if overwrite {
		return os.Rename(tmp, path)
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; pass --force to overwrite", path)
		}
		return err
	}
	return nil
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
