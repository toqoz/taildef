package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/toqoz/taildef/internal/faketailscale"
)

// These tests run taildef as a process of its own, because what they check
// is wired up in main: how the process reacts to signals.

// runMainEnv makes the test binary run main instead of the tests.
const runMainEnv = "TAILDEF_TEST_RUN_MAIN"

// TestMain lets the test binary stand in for taildef, so that the process
// tests need no separate build.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main() // exits the process
	}
	os.Exit(m.Run())
}

// taildef returns a command that runs taildef with args in a new process.
func taildef(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	return cmd
}

// start imports a fake tailnet, changes one setting, and starts "taildef
// apply" up to the confirmation prompt.
func start(t *testing.T) (server *faketailscale.Server, apply *exec.Cmd, stdin io.WriteCloser, stdout io.ReadCloser, stderr *bytes.Buffer) {
	t.Helper()
	server = faketailscale.New()
	url := server.Start()
	t.Cleanup(server.Close)
	// Credentials of the developer's own environment are overridden with
	// empty values, so that only the fake's API key is in effect.
	env := []string{
		"TAILSCALE_BASE_URL=" + url,
		"TAILSCALE_API_KEY=" + server.APIKey,
		"TAILSCALE_OAUTH_CLIENT_ID=",
		"TAILSCALE_OAUTH_CLIENT_SECRET=",
		"TAILSCALE_ID_TOKEN=",
	}

	dir := t.TempDir()
	imp := taildef(t, "import", "--tailnet", server.Tailnet, "--out", dir)
	imp.Env = append(imp.Env, env...)
	if out, err := imp.CombinedOutput(); err != nil {
		t.Fatalf("import: %v\n%s", err, out)
	}
	config := filepath.Join(dir, "tailnet.yaml")
	data, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(strings.Replace(string(data), "magicDNS: true", "magicDNS: false", 1)), 0o644); err != nil {
		t.Fatal(err)
	}

	apply = taildef(t, "apply", "-f", config)
	apply.Env = append(apply.Env, env...)
	stderr = &bytes.Buffer{}
	apply.Stderr = stderr
	if stdin, err = apply.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if stdout, err = apply.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	if err := apply.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apply.Process.Kill() })

	prompted := make(chan bool, 1)
	go func() {
		r := bufio.NewReader(stdout)
		var seen strings.Builder
		for {
			b, err := r.ReadByte()
			if err != nil {
				prompted <- false
				return
			}
			seen.WriteByte(b)
			if strings.Contains(seen.String(), "Only \"yes\" is accepted: ") {
				prompted <- true
				return
			}
		}
	}()
	select {
	case ok := <-prompted:
		if !ok {
			t.Fatal("apply exited without prompting")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no prompt")
	}
	return server, apply, stdin, stdout, stderr
}

// exitCode waits for the process and returns its exit code, or -1 if it was
// killed by a signal.
func exitCode(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		if err == nil {
			return 0
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode()
		}
		t.Fatalf("wait: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the process did not exit")
	}
	return -1
}

func TestSignalAtThePrompt(t *testing.T) {
	// SIGTERM is what a CI runner sends to stop a job.
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			server, apply, stdin, _, stderr := start(t)
			defer stdin.Close() // held open: the prompt never gets an answer

			if err := apply.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if code := exitCode(t, apply); code != 1 {
				t.Errorf("exit code %d, want 1 (-1 means killed by the signal)", code)
			}
			if !strings.Contains(stderr.String(), "apply cancelled") {
				t.Errorf("stderr does not say that the apply was cancelled:\n%s", stderr)
			}
			if len(server.Writes) != 0 {
				t.Errorf("writes after a cancelled prompt: %q", server.Writes)
			}
		})
	}
}

func TestClosedStdoutDoesNotHideWhatWasApplied(t *testing.T) {
	server, apply, stdin, stdout, stderr := start(t)

	// The reader of the output goes away, then the prompt is answered.
	stdout.Close()
	io.WriteString(stdin, "yes\n")
	stdin.Close()

	if code := exitCode(t, apply); code != 0 {
		t.Errorf("exit code %d, want 0 (-1 means killed by a signal)\n%s", code, stderr)
	}
	if len(server.Writes) != 1 {
		t.Fatalf("writes = %q, want the one change", server.Writes)
	}
	for _, want := range []string{"applied  dns.magicDNS", "The tailnet matches everything the file manages"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr)
		}
	}
}
