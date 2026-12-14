package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/toqoz/taildef/internal/faketailscale"
)

// TestInterruptAtThePrompt runs the real binary, because the wiring from the
// signal to the prompt lives in main.
func TestInterruptAtThePrompt(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "taildef")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	server := faketailscale.New()
	url := server.Start()
	defer server.Close()
	env := append(os.Environ(), "TAILSCALE_BASE_URL="+url, "TAILSCALE_API_KEY="+server.APIKey)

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

	apply := exec.Command(bin, "apply", "-f", config)
	apply.Env = env
	stdin, err := apply.StdinPipe() // held open: the prompt never gets an answer
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := apply.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := apply.Start(); err != nil {
		t.Fatal(err)
	}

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
			if strings.Contains(seen.String(), "Apply these changes") {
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
		apply.Process.Kill()
		t.Fatal("no prompt")
	}

	if err := apply.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- apply.Wait() }()
	select {
	case err := <-exited:
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
			t.Errorf("exit = %v, want exit status 1", err)
		}
	case <-time.After(10 * time.Second):
		apply.Process.Kill()
		t.Fatal("apply did not exit after the interrupt")
	}
	if len(server.Writes) != 0 {
		t.Errorf("writes after an interrupted prompt: %q", server.Writes)
	}
}
