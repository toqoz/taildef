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

// These tests run the real binary, because what they check is wired up in
// main: how the process reacts to signals.

// start builds the binary, imports a fake tailnet, changes one setting, and
// starts "taildef apply" up to the confirmation prompt.
func start(t *testing.T) (server *faketailscale.Server, apply *exec.Cmd, stdin io.WriteCloser, stdout io.ReadCloser, stderr *bytes.Buffer) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "taildef")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	server = faketailscale.New()
	url := server.Start()
	t.Cleanup(server.Close)
	// Credentials of the developer's own environment are overridden with
	// empty values, so that only the fake's API key is in effect.
	env := append(os.Environ(),
		"TAILSCALE_BASE_URL="+url,
		"TAILSCALE_API_KEY="+server.APIKey,
		"TAILSCALE_OAUTH_CLIENT_ID=",
		"TAILSCALE_OAUTH_CLIENT_SECRET=",
		"TAILSCALE_ID_TOKEN=",
	)

	dir := t.TempDir()
	imp := exec.Command(bin, "import", "--tailnet", server.Tailnet, "--out", dir)
	imp.Env = env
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

	apply = exec.Command(bin, "apply", "-f", config)
	apply.Env = env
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

func TestInterruptAtThePrompt(t *testing.T) {
	server, apply, stdin, _, _ := start(t)
	defer stdin.Close() // held open: the prompt never gets an answer

	if err := apply.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(t, apply); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if len(server.Writes) != 0 {
		t.Errorf("writes after an interrupted prompt: %q", server.Writes)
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
	for _, want := range []string{"applied  dns.magicDNS", "The tailnet matches the configuration"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr)
		}
	}
}
