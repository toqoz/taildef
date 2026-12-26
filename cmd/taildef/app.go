package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime/debug"
	"strings"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/plan"
	"github.com/toqoz/taildef/internal/tsapi"
)

// Exit codes. exitDiff is returned by plan when the tailnet differs from the
// configuration, so that CI can tell "needs review" from "failed".
const (
	exitOK    = 0
	exitError = 1
	exitDiff  = 2
)

// version is set at link time by builds that carry no module version of
// their own. When it is empty, the version comes from the Go build information.
var version string

// errChanges is returned by plan when the tailnet differs from the
// configuration. It is an outcome with an exit code of its own, not a failure
// to report.
var errChanges = errors.New("the plan has changes")

// describe returns the text to show for an error that ends a command. An
// interrupted request fails with the address it was sent to and the reason
// "context canceled". Where such an error ends a command, nothing has been
// written yet, and that is what the person who interrupted wants to know.
func describe(err error) string {
	if errors.Is(err, context.Canceled) {
		return "cancelled; nothing was changed"
	}
	return err.Error()
}

// load reads the configuration file, with an error that says how to get one
// when there is none.
func load(file string) (*config.Config, error) {
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		// The placeholders in the command need a name a reader can fill
		// in: a tailnet has a domain, a generated name, or a display name,
		// and none of them is something to guess from the error alone.
		return nil, fmt.Errorf("no configuration file at %s\n"+
			"create one with \"taildef import --tailnet NAME\", which writes tailnet.yaml and policy.hujson to the current directory, where NAME is the tailnet name that the admin console shows, either the domain, the generated name such as tail1234.ts.net, or the display name; --out DIR writes them elsewhere, and -f FILE reads a file at another path", file)
	}
	return config.Load(file)
}

const usage = `Usage: taildef <command> [flags]

Commands:
  import    Write the current state of a tailnet as a configuration
  validate  Check the configuration without changing anything
  plan      Show what apply would change (exit code 2 when there are changes)
  apply     Make the tailnet match the configuration
  version   Print the version

Run "taildef <command> -h" for the flags of a command.
`

// app holds the dependencies of the commands.
type app struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	// opts holds the API server and the credentials. The tailnet is not
	// among them: the configuration file or a flag names it later.
	opts tsapi.Options
}

// run executes one command and returns the process exit code.
func (a app) run(ctx context.Context, args []string) (code int) {
	// A panic would end the process with the exit code 2, which for plan
	// means "there are changes". A bug must not read as that.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(a.stderr, "error: taildef failed unexpectedly, which is a bug: %v\n%s", r, debug.Stack())
			code = exitError
		}
	}()
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage)
		return exitError
	}
	var cmd func(context.Context, []string) error
	switch args[0] {
	case "import":
		cmd = a.runImport
	case "validate":
		cmd = a.runValidate
	case "plan":
		cmd = a.runPlan
	case "apply":
		cmd = a.runApply
	case "version", "--version":
		if len(args) > 1 {
			fmt.Fprintf(a.stderr, "taildef version takes no arguments\n\n%s", usage)
			return exitError
		}
		v := version
		if v == "" {
			v = "unknown"
			if info, ok := debug.ReadBuildInfo(); ok {
				v = info.Main.Version
			}
		}
		if _, err := fmt.Fprintln(a.stdout, "taildef", v); err != nil {
			return exitError
		}
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(a.stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(a.stderr, "unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
	switch err := cmd(ctx, args[1:]); {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errChanges):
		return exitDiff
	default:
		// The text can quote the file or the API. Each line is made safe
		// to print, like the plan.
		lines := strings.Split(describe(err), "\n")
		for i, l := range lines {
			lines[i] = plan.Visible(l)
		}
		fmt.Fprintf(a.stderr, "error: %s\n", strings.Join(lines, "\n"))
		return exitError
	}
}

func (a app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("taildef "+name, flag.ContinueOnError)
	// The flag package would print each error itself, and run prints it
	// again. parse decides what is shown.
	fs.SetOutput(io.Discard)
	return fs
}

// parse reads the flags of one command. For -h it prints the flags and
// returns flag.ErrHelp.
func (a app) parse(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fs.SetOutput(a.stdout)
		fs.Usage()
		return err
	case err != nil:
		return fmt.Errorf("%w; run %q for the flags", err, fs.Name()+" -h")
	case fs.NArg() > 0:
		return fmt.Errorf("unexpected argument %q; %s takes only flags", fs.Arg(0), fs.Name())
	}
	return nil
}

func (a app) runValidate(ctx context.Context, args []string) error {
	fs := a.flags("validate")
	file := fs.String("f", "tailnet.yaml", "configuration file")
	remote := fs.Bool("remote", false, "also validate the policy file and run its tests through the API")
	if err := a.parse(fs, args); err != nil {
		return err
	}
	cfg, err := load(*file)
	if err != nil {
		return err
	}
	if *remote && cfg.Policy != nil {
		api, err := tsapi.New(ctx, cfg.Tailnet, a.opts)
		if err != nil {
			return err
		}
		if err := api.ValidatePolicy(ctx, cfg.PolicyHuJSON); err != nil {
			return fmt.Errorf("policy validation failed: %w", err)
		}
	}
	// "Valid" alone would read as more than was checked.
	result := "Configuration is valid."
	switch {
	case cfg.Policy != nil && *remote:
		result += " Tailscale accepted the policy file."
	case *remote:
		result += " The file manages no policy file, so there was nothing for Tailscale to check."
	case cfg.Policy != nil:
		result += " The policy file was checked for syntax only; run \"taildef validate --remote\" to have Tailscale check it."
	}
	if _, err := fmt.Fprintln(a.stdout, result); err != nil {
		return fmt.Errorf("the result could not be written: %w", err)
	}
	return nil
}

// prepared is what plan and apply start from: a configuration, a client for
// its tailnet, and the plan that leads from the tailnet to the configuration.
type prepared struct {
	cfg  *config.Config
	api  *tsapi.Client
	plan plan.Plan
}

// prepare loads the configuration, reads the current state and builds the
// plan. A changed policy is validated by the API here, before anything is
// written, so that failing policy tests block every other change as well.
func (a app) prepare(ctx context.Context, file string) (prepared, error) {
	cfg, err := load(file)
	if err != nil {
		return prepared{}, err
	}
	api, err := tsapi.New(ctx, cfg.Tailnet, a.opts)
	if err != nil {
		return prepared{}, err
	}
	p, err := build(ctx, api, cfg)
	if err != nil {
		return prepared{}, err
	}
	if p.ChangesPolicy() {
		if err := api.ValidatePolicy(ctx, cfg.PolicyHuJSON); err != nil {
			return prepared{}, fmt.Errorf("policy validation failed, so nothing was changed: %w", err)
		}
	}
	return prepared{cfg, api, p}, nil
}

// build reads the current state and returns the plan it leads to.
func build(ctx context.Context, api *tsapi.Client, cfg *config.Config) (plan.Plan, error) {
	state, err := plan.Read(ctx, api, cfg)
	if err != nil {
		return plan.Plan{}, err
	}
	return plan.Build(cfg, state)
}

func (a app) runPlan(ctx context.Context, args []string) error {
	fs := a.flags("plan")
	file := fs.String("f", "tailnet.yaml", "configuration file")
	if err := a.parse(fs, args); err != nil {
		return err
	}
	prep, err := a.prepare(ctx, *file)
	if err != nil {
		return err
	}
	cfg, p := prep.cfg, prep.plan
	if err := a.show(cfg, p, ""); err != nil {
		return err
	}
	if p.Empty() {
		return nil
	}
	return errChanges
}

func (a app) runApply(ctx context.Context, args []string) error {
	fs := a.flags("apply")
	file := fs.String("f", "tailnet.yaml", "configuration file")
	yes := fs.Bool("yes", false, "apply without asking for confirmation")
	if err := a.parse(fs, args); err != nil {
		return err
	}
	prep, err := a.prepare(ctx, *file)
	if err != nil {
		return err
	}
	cfg, api, p := prep.cfg, prep.api, prep.plan
	prompt := ""
	if !p.Empty() && !*yes {
		prompt = fmt.Sprintf("\nApply these changes to %s? Only \"yes\" is accepted: ", cfg.Tailnet)
	}
	if err := a.show(cfg, p, prompt); err != nil {
		return err
	}
	if p.Empty() {
		return nil
	}

	if !*yes {
		answer, err := a.readLine(ctx)
		if err != nil {
			return err
		}
		if answer != "yes" {
			return errors.New("apply cancelled; nothing was changed")
		}

		// The plan was approved against a state that may be stale by now.
		// Only the policy file has a conditional write, so the rest is
		// compared again and a moved target is sent back for review.
		latest, err := build(ctx, api, cfg)
		if err != nil {
			return err
		}
		if !latest.Equal(p) {
			return errors.New("the tailnet changed since the plan was shown; nothing was applied, run apply again")
		}
	}

	results := p.Execute(ctx, api)
	var report strings.Builder
	failed := false
	for _, r := range results {
		switch r.Status {
		case plan.Done:
			fmt.Fprintf(&report, "applied  %s\n", r.Target)
		case plan.Failed:
			failed = true
			fmt.Fprintf(&report, "FAILED   %s: %s\n", r.Target, plan.Visible(r.Err.Error()))
		case plan.Pending:
			fmt.Fprintf(&report, "skipped  %s\n", r.Target)
		}
	}
	a.report("\n" + report.String())
	if failed {
		return errors.New("apply stopped at the first failure; a failed write may still have taken effect, so run plan to see what is left")
	}
	if ctx.Err() != nil {
		// A started write was finished, so each operation above is either
		// applied or was never sent.
		return errors.New("interrupted; the operations marked applied were written and not verified, the ones marked skipped were not sent")
	}

	// Reading back proves the result instead of trusting the responses.
	after, err := build(ctx, api, cfg)
	if errors.Is(err, context.Canceled) {
		// Not the general "cancelled": by now everything was written.
		return errors.New("interrupted; the operations marked applied were written and not verified, the ones marked skipped were not sent")
	}
	if err != nil {
		return fmt.Errorf("applied, but the result could not be verified: %w", err)
	}
	if !after.Empty() {
		a.report("\nStill different after apply:\n" + after.Render())
		return errors.New("the tailnet does not match the configuration after apply")
	}
	// The notes of the state after the apply, such as a contact that now
	// waits for verification, belong to its result.
	var notes strings.Builder
	for _, note := range after.Notes() {
		fmt.Fprintf(&notes, "note: %s\n", note)
	}
	a.report(fmt.Sprintf("\n%sApplied %d change(s). The tailnet matches everything the file manages.\n", notes.String(), p.Changes()))
	return nil
}

// report writes what a command did. By now the tailnet or the files have been
// written, so the account of that must not be lost: if stdout fails, it goes
// to stderr.
func (a app) report(text string) {
	if _, err := io.WriteString(a.stdout, text); err != nil {
		io.WriteString(a.stderr, text)
	}
}

// show writes the plan, followed by the prompt if there is one, and reports
// whether all of it was written. Nothing may be applied on the strength of a
// plan that was only partly shown.
func (a app) show(cfg *config.Config, p plan.Plan, prompt string) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Tailnet: %s\n\n", cfg.Tailnet)
	buf.WriteString(p.Render())
	buf.WriteString(prompt)
	if _, err := a.stdout.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("the plan could not be written: %w", err)
	}
	return nil
}

// readLine reads one line from stdin. It returns when ctx is cancelled even
// though the read itself cannot be interrupted, so that Ctrl-C works at the
// prompt.
func (a app) readLine(ctx context.Context) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(a.stdin).ReadString('\n')
		done <- result{strings.TrimSpace(line), err}
	}()
	select {
	case <-ctx.Done():
		// The cursor is still behind the prompt.
		fmt.Fprintln(a.stdout)
		return "", errors.New("apply cancelled; nothing was changed")
	case r := <-done:
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			// A failed read can still carry text. Taking that text for an
			// answer would let a broken input approve the plan.
			fmt.Fprintln(a.stdout)
			return "", fmt.Errorf("read the confirmation: %w", r.err)
		}
		if r.err != nil {
			// The input ended without a line break, so the cursor is
			// still behind the prompt. Whatever is printed next starts on
			// a line of its own.
			fmt.Fprintln(a.stdout)
		}
		if r.err != nil && r.line == "" {
			return "", errors.New("no confirmation given; pass --yes to apply without a prompt")
		}
		return r.line, nil
	}
}
