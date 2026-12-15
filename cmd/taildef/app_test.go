package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/toqoz/taildef/internal/faketailscale"
	"github.com/toqoz/taildef/internal/tsapi"
)

// env is a fake tailnet with a configuration directory imported from it.
type env struct {
	t      *testing.T
	server *faketailscale.Server
	url    string
	dir    string
	apiKey string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	server := faketailscale.New()
	e := &env{t: t, server: server, url: server.Start(), dir: t.TempDir(), apiKey: server.APIKey}
	t.Cleanup(server.Close)
	return e
}

// run executes one command and returns its exit code and combined output.
func (e *env) run(stdin string, args ...string) (int, string) {
	e.t.Helper()
	var out bytes.Buffer
	a := app{
		stdin:  strings.NewReader(stdin),
		stdout: &out,
		stderr: &out,
		opts:   tsapi.Options{BaseURL: e.url, APIKey: e.apiKey},
	}
	code := a.run(context.Background(), args)
	e.server.Settle()
	return code, out.String()
}

func (e *env) config() string { return filepath.Join(e.dir, "tailnet.yaml") }

func (e *env) importAll() {
	e.t.Helper()
	if code, out := e.run("", "import", "--tailnet", e.server.Tailnet, "--out", e.dir); code != exitOK {
		e.t.Fatalf("import: exit %d\n%s", code, out)
	}
}

// edit replaces old with new in a file of the configuration directory.
func (e *env) edit(name, from, to string) {
	e.t.Helper()
	path := filepath.Join(e.dir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	if !strings.Contains(string(data), from) {
		e.t.Fatalf("%s does not contain %q:\n%s", name, from, data)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), from, to, 1)), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) wantExit(want int, stdin string, args ...string) string {
	e.t.Helper()
	code, out := e.run(stdin, args...)
	if code != want {
		e.t.Fatalf("taildef %s: exit %d, want %d\n%s", strings.Join(args, " "), code, want, out)
	}
	return out
}

func (e *env) wantWrites(want ...string) {
	e.t.Helper()
	got := e.server.Writes
	if len(got) != len(want) {
		e.t.Fatalf("writes = %q, want %q", got, want)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			e.t.Fatalf("writes[%d] = %q, want prefix %q", i, got[i], want[i])
		}
	}
}

func wantContains(t *testing.T, out string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(out, sub) {
			t.Errorf("output does not contain %q:\n%s", sub, out)
		}
	}
}

func TestImportThenPlanIsEmpty(t *testing.T) {
	e := newEnv(t)
	e.importAll()

	policy, err := os.ReadFile(filepath.Join(e.dir, "policy.hujson"))
	if err != nil {
		t.Fatal(err)
	}
	if string(policy) != e.server.Policy {
		t.Errorf("imported policy differs from the stored one, comments included:\n%s", policy)
	}

	out := e.wantExit(exitOK, "", "plan", "-f", e.config())
	wantContains(t, out, "Tailnet: example.com", "No changes")
	e.wantExit(exitOK, "", "apply", "-f", e.config())
	e.wantExit(exitOK, "", "validate", "-f", e.config(), "--remote")
	e.wantWrites()
}

func TestImportOnlyWritesNewFiles(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	before, err := os.ReadFile(e.config())
	if err != nil {
		t.Fatal(err)
	}
	e.server.Settings["httpsEnabled"] = false
	out := e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "already exists")
	if after, _ := os.ReadFile(e.config()); string(after) != string(before) {
		t.Errorf("an existing configuration was replaced")
	}

	// A leftover policy file blocks the import, and nothing is left behind.
	if err := os.Remove(e.config()); err != nil {
		t.Fatal(err)
	}
	e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	if _, err := os.Stat(e.config()); !os.IsNotExist(err) {
		t.Errorf("a configuration was written next to a policy file it does not belong to")
	}
}

func TestImportFailsWhenASectionCannotBeRead(t *testing.T) {
	e := newEnv(t)
	e.server.Fail = map[string]int{"GET /contacts": http.StatusForbidden}
	out := e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "read contacts")
	if _, err := os.Stat(e.config()); !os.IsNotExist(err) {
		t.Errorf("a configuration was written despite the failed read")
	}

	// The remaining sections can still be imported by leaving it out.
	if entries, _ := os.ReadDir(e.dir); len(entries) != 0 {
		t.Errorf("the failed import left %d file(s) behind", len(entries))
	}
	e.wantExit(exitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "policy,settings,dns,services")
	e.wantExit(exitOK, "", "plan", "-f", e.config())
}

func TestApplySendsOnlyTheChangeAndIsIdempotent(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")

	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, "~ settings", "httpsEnabled: true -> false", "1 change(s)")
	e.wantWrites()

	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	if got := e.server.Writes; len(got) != 1 || got[0] != `PATCH /settings {"httpsEnabled":false}` {
		t.Fatalf("writes = %q, want only the changed setting", got)
	}
	if e.server.Settings["httpsEnabled"] != false {
		t.Errorf("httpsEnabled was not updated")
	}

	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("PATCH /settings")
}

func TestApplyRequiresConfirmation(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")

	out := e.wantExit(exitError, "", "apply", "-f", e.config())
	wantContains(t, out, "is accepted: \nerror: no confirmation given")
	out = e.wantExit(exitError, "y\n", "apply", "-f", e.config())
	wantContains(t, out, "apply cancelled")
	e.wantWrites()

	out = e.wantExit(exitOK, "yes\n", "apply", "-f", e.config())
	wantContains(t, out, "applied  dns.magicDNS")
	e.wantWrites("POST /dns/preferences")
}

func TestApplyStopsWhenTheTailnetChangesDuringConfirmation(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")

	// Someone changes another managed value while the prompt is open.
	stdin := readerFunc(func(p []byte) (int, error) {
		e.server.Settings["httpsEnabled"] = false
		return copy(p, "yes\n"), nil
	})
	var out bytes.Buffer
	a := app{stdin: stdin, stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"apply", "-f", e.config()}); code != exitError {
		t.Fatalf("exit %d, want %d\n%s", code, exitError, out.String())
	}
	wantContains(t, out.String(), "changed since the plan was shown")
	e.wantWrites()
}

func TestApplyIgnoresReorderedServiceSetsDuringConfirmation(t *testing.T) {
	e := newEnv(t)
	web := e.server.Services["svc:web"]
	web.Ports = []string{"tcp:443", "tcp:80"}
	web.Tags = []string{"tag:web", "tag:edge"}
	e.server.Services["svc:web"] = web
	e.importAll()
	e.edit("tailnet.yaml", `comment: ""`, "comment: front door")

	// The API returns the same ports and tags in another order.
	stdin := readerFunc(func(p []byte) (int, error) {
		web := e.server.Services["svc:web"]
		slices.Reverse(web.Ports)
		slices.Reverse(web.Tags)
		e.server.Services["svc:web"] = web
		return copy(p, "yes\n"), nil
	})
	var out bytes.Buffer
	a := app{stdin: stdin, stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"apply", "-f", e.config()}); code != exitOK {
		t.Fatalf("exit %d, want %d\n%s", code, exitOK, out.String())
	}
	wantContains(t, out.String(), "applied  services")
}

func TestApplyIgnoresAnUnmanagedSplitDNSDomainChangedDuringConfirmation(t *testing.T) {
	e := newEnv(t)
	e.server.SplitDNS["other.example.com"] = []string{"10.9.9.9"}
	config := "version: 1\ntailnet: example.com\ndns:\n  splitDNS:\n    corp.example.com:\n      - 10.0.0.54\n"
	if err := os.WriteFile(e.config(), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	// Someone changes a domain that the file does not declare.
	stdin := readerFunc(func(p []byte) (int, error) {
		e.server.SplitDNS["other.example.com"] = []string{"10.8.8.8"}
		return copy(p, "yes\n"), nil
	})
	var out bytes.Buffer
	a := app{stdin: stdin, stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"apply", "-f", e.config()}); code != exitOK {
		t.Fatalf("exit %d, want %d\n%s", code, exitOK, out.String())
	}
	e.wantWrites(`PATCH /dns/split-dns {"corp.example.com":["10.0.0.54"]}`)
}

func TestPlanShowsControlCharactersEscaped(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	// An escape sequence that would erase the line before it on a terminal.
	// After it, a character that reverses the display order of what follows,
	// and a zero-width space.
	// Last, a format character above U+FFFF followed by a digit: its escape
	// must not read as a shorter escape and that digit.
	e.edit("policy.hujson", "// Example policy.", "// Example policy.\x1b[1A\x1b[2K\u202e\u200b\U000e00677")
	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `\u001b[1A\u001b[2K\u202e\u200b\U000e00677`)
	if strings.ContainsAny(out, "\x1b\u202e\u200b\U000e0067") {
		t.Errorf("the plan contains a raw control or format character:\n%q", out)
	}
}

func TestOAuthClientAuthenticatesEveryRequest(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.server.OAuthClientID, e.server.OAuthClientSecret = "client-id", "client-secret"
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")

	// Settings go through taildef's own requests and DNS through the client
	// library. Both must carry the access token.
	var out bytes.Buffer
	a := app{stdin: strings.NewReader(""), stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, OAuthClientID: "client-id", OAuthClientSecret: "client-secret"}}
	if code := a.run(context.Background(), []string{"apply", "--yes", "-f", e.config()}); code != exitOK {
		t.Fatalf("exit %d, want %d\n%s", code, exitOK, out.String())
	}
	e.wantWrites("PATCH /settings", "POST /dns/preferences")
}

func TestFailedConfirmationReadAppliesNothing(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")

	// The read fails after delivering text that spells an approval.
	stdin := readerFunc(func(p []byte) (int, error) {
		return copy(p, "yes"), errors.New("input broke")
	})
	var out bytes.Buffer
	a := app{stdin: stdin, stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"apply", "-f", e.config()}); code != exitError {
		t.Fatalf("exit %d, want %d\n%s", code, exitError, out.String())
	}
	wantContains(t, out.String(), "input broke")
	e.wantWrites()
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestPolicyChange(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("policy.hujson", "// Everyone can reach everything.", "// Everyone can reach everything, for now.")

	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, "~ policy", "@@ -2 +2 @@", "- \t\t// Everyone can reach everything.", "+ \t\t// Everyone can reach everything, for now.")
	if n := strings.Count(out, "\n    -"); n != 1 {
		t.Errorf("the diff removes %d lines, want only the changed one:\n%s", n, out)
	}

	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("POST /acl")
	if !strings.Contains(e.server.Policy, "for now") {
		t.Errorf("policy was not stored with its comments:\n%s", e.server.Policy)
	}
}

func TestImportRejectsAnUnreadablePolicy(t *testing.T) {
	e := newEnv(t)
	e.server.Policy = ""
	out := e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "a policy file that cannot be read")
	if entries, _ := os.ReadDir(e.dir); len(entries) != 0 {
		t.Errorf("the failed import left %d file(s) behind", len(entries))
	}
}

func TestFailedPolicyTestsBlockEveryChange(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("policy.hujson", "Example policy", "Changed policy")
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.server.PolicyValidationError = "test(s) failed"

	for _, args := range [][]string{{"plan", "-f", e.config()}, {"apply", "-f", e.config(), "--yes"}} {
		out := e.wantExit(exitError, "", args...)
		wantContains(t, out, "policy validation failed", "test(s) failed")
	}
	e.wantWrites()
}

func TestPolicyConflictIsNotOverwritten(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("policy.hujson", "Example policy", "Changed policy")
	e.server.BeforeWrite = func(method, path string) {
		if path == "/acl" {
			// A concurrent editor wins the race.
			e.server.ReplacePolicy("{}")
		}
	}
	out := e.wantExit(exitError, "", "apply", "-f", e.config(), "--yes")
	wantContains(t, out, "FAILED   policy", "modified concurrently")
	if e.server.Policy != "{}" {
		t.Errorf("the concurrent policy change was overwritten")
	}
}

func TestPartialFailureCanBeResumed(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.edit("tailnet.yaml", "account: ops@example.com", "account: new@example.com")
	e.server.Fail = map[string]int{"POST /dns/preferences": http.StatusForbidden}
	var attempts []string
	e.server.BeforeWrite = func(method, path string) {
		attempts = append(attempts, method+" "+path)
	}

	out := e.wantExit(exitError, "", "apply", "-f", e.config(), "--yes")
	wantContains(t, out, "applied  settings", "FAILED   dns.magicDNS", "skipped  contacts.account")
	e.wantWrites("PATCH /settings")
	if !slices.Equal(attempts, []string{"PATCH /settings", "POST /dns/preferences"}) {
		t.Errorf("write attempts including the failed request = %q", attempts)
	}

	// Once the cause is fixed, the next run applies only what is left.
	e.server.Fail = nil
	e.server.Writes = nil
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("POST /dns/preferences", "PATCH /contacts/account")
}

func TestDNSListsAndSplitDNS(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "- 1.1.1.1", "- 8.8.8.8\n    - 1.1.1.1")
	e.edit("tailnet.yaml", "searchPaths: []", "searchPaths:\n    - b.example.com\n    - a.example.com")
	e.edit("tailnet.yaml", "corp.example.com:\n      - 10.0.0.53", "lab.example.com:\n      - 10.0.1.53")
	e.edit("tailnet.yaml", "dns:", "prune: [splitDNS]\ndns:")

	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out,
		`["1.1.1.1"] -> ["8.8.8.8","1.1.1.1"]`,
		`[] -> ["b.example.com","a.example.com"]`,
		`- corp.example.com: ["10.0.0.53"] (not declared)`,
		`+ lab.example.com: ["10.0.1.53"]`,
	)
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites(
		`POST /dns/nameservers {"dns":["8.8.8.8","1.1.1.1"]}`,
		`POST /dns/searchpaths {"searchPaths":["b.example.com","a.example.com"]}`,
		`PATCH /dns/split-dns {"corp.example.com":null,"lab.example.com":["10.0.1.53"]}`,
	)
}

func TestOmittedKeysAreNotManaged(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\ndns:\n  magicDNS: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Everything outside dns.magicDNS drifts, and none of it is a diff.
	e.server.Nameservers = []string{"9.9.9.9"}
	e.server.SplitDNS["other.example.com"] = []string{"10.9.9.9"}
	e.server.Settings["httpsEnabled"] = false
	// Unmanaged sections are not even read.
	e.server.Fail = map[string]int{"GET /settings": 403, "GET /contacts": 403, "GET /acl": 403, "GET /vip-services": 403}
	e.wantExit(exitOK, "", "plan", "-f", e.config())
}

func TestSectionsWithoutKeysAreNotRead(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\ndns:\n  magicDNS: true\nsettings: {}\ncontacts: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Credentials that may read only DNS are enough for this file.
	e.server.Fail = map[string]int{"GET /settings": 403, "GET /contacts": 403}
	e.wantExit(exitOK, "", "plan", "-f", e.config())
}

var update = flag.Bool("update", false, "rewrite the golden files instead of comparing with them")

// everyOperation returns a fake tailnet and a configuration that differs from
// it in a way that needs every kind of operation.
func everyOperation(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.server.Services["svc:old"] = faketailscale.Service{Name: "svc:old", Ports: []string{"tcp:22"}, Comment: "retired"}
	e.server.SplitDNS["old.example.com"] = []string{"10.0.9.53"}
	e.importAll()

	e.edit("policy.hujson", "// Everyone can reach everything.", "// Only admins can reach everything.")
	e.edit("policy.hujson", `"src": ["*"]`, `"src": ["autogroup:admin"]`)
	e.edit("tailnet.yaml", "devicesKeyDurationDays: 180", "devicesKeyDurationDays: 90")
	e.edit("tailnet.yaml", `aclsExternalLink: ""`, "aclsExternalLink: https://example.com/policy")
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.edit("tailnet.yaml", "- 1.1.1.1", "- 1.1.1.1\n    - 9.9.9.9")
	e.edit("tailnet.yaml", "searchPaths: []", "searchPaths:\n    - corp.example.com")
	e.edit("tailnet.yaml", "corp.example.com:\n      - 10.0.0.53", "corp.example.com:\n      - 10.0.0.54\n    new.example.com:\n      - 10.0.1.53")
	e.edit("tailnet.yaml", "    old.example.com:\n      - 10.0.9.53\n", "")
	e.edit("tailnet.yaml", "support: support@example.com", "support: help@example.com")
	e.edit("tailnet.yaml", "  svc:old:\n    ports:\n      - tcp:22\n    tags: []\n    comment: retired\n", "  svc:db:\n    ports:\n      - tcp:5432\n    comment: primary\n")
	e.edit("tailnet.yaml", "      - tcp:443\n", "      - tcp:443\n      - tcp:80\n")
	e.edit("tailnet.yaml", "services:", "prune: [services, splitDNS]\nservices:")
	return e
}

// TestPlanGolden fixes the whole text of a plan that contains every kind of
// operation. The plan is what a person approves, so a change to any line of
// it should show up in review. Run "go test ./cmd/taildef -update" to accept
// a change.
func TestPlanGolden(t *testing.T) {
	e := everyOperation(t)
	got := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	golden := filepath.Join("testdata", "plan.golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the plan differs from %s; if the change is intended, run the test with -update\n--- got\n%s\n--- want\n%s", golden, got, want)
	}
}

// The tests below fix what the tool promises as a whole, on the plan that
// needs every kind of operation.

func TestApplyReachesAStateThatNeedsNoMoreWrites(t *testing.T) {
	e := everyOperation(t)
	out := e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
	wantContains(t, out, "The tailnet matches everything the file manages.")

	e.server.Writes = nil
	wantContains(t, e.wantExit(exitOK, "", "plan", "-f", e.config()), "No changes")
	e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
	e.wantWrites()
}

// A write can reach the server and take effect although the response never
// arrives. Whichever write that happens to, the next apply must finish the
// job without repeating it.
func TestApplyConvergesAfterALostResponse(t *testing.T) {
	// One clean run lists the writes of this plan.
	clean := everyOperation(t)
	clean.wantExit(exitOK, "", "apply", "--yes", "-f", clean.config())
	var routes []string
	for _, w := range clean.server.Writes {
		fields := strings.Fields(w)
		routes = append(routes, fields[0]+" "+fields[1])
	}
	if len(routes) < 9 {
		t.Fatalf("writes = %q, want at least one of each kind", routes)
	}

	for i, route := range routes {
		t.Run(route, func(t *testing.T) {
			e := everyOperation(t)
			e.server.LoseResponse = []string{route}
			out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
			wantContains(t, out, "FAILED", "a failed write may still have taken effect")

			// The failed request reached the server exactly once and no
			// later operation ran. A fresh apply sends just the suffix.
			if !slices.Equal(e.server.Writes, clean.server.Writes[:i+1]) {
				t.Fatalf("writes through the lost response = %q, want %q", e.server.Writes, clean.server.Writes[:i+1])
			}
			e.server.LoseResponse = nil
			e.server.Writes = nil
			e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
			if !slices.Equal(e.server.Writes, clean.server.Writes[i+1:]) {
				t.Errorf("writes on resume = %q, want %q", e.server.Writes, clean.server.Writes[i+1:])
			}
			wantContains(t, e.wantExit(exitOK, "", "plan", "-f", e.config()), "No changes")
		})
	}
}

func TestServiceChangedDuringApplyIsNotOverwritten(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", `comment: ""`, "comment: front door")
	// While the settings are written, someone retags the service. The file
	// manages its tags, but the same holds for a key it does not manage:
	// the service is written whole.
	e.server.BeforeWrite = func(method, path string) {
		if path == "/settings" {
			web := e.server.Services["svc:web"]
			web.Tags = []string{"tag:web", "tag:edge"}
			e.server.Services["svc:web"] = web
		}
	}
	out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
	wantContains(t, out, "applied  settings", `FAILED   services["svc:web"]: the service changed since the plan was computed, in tags; it was not written`)
	e.wantWrites("PATCH /settings")
}

func TestServiceListThatCannotBeTrustedStopsThePlan(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.server.Services["svc:"] = faketailscale.Service{Ports: []string{"tcp:1"}}
	out := e.wantExit(exitError, "", "plan", "-f", e.config())
	wantContains(t, out, "the API returned a service without a name")
}

// A response that says the write worked is not taken at its word.
func TestApplyFailsWhenAnAcceptedWriteChangedNothing(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.server.IgnoreWrites = []string{"POST /dns/preferences"}
	out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
	wantContains(t, out, "applied  dns.magicDNS", "Still different after apply:", "true -> false", "does not match the configuration after apply")
}

// When the state cannot be read after the writes, the apply does not claim
// that it worked, and it does not claim that nothing was written.
func TestApplyReportsAResultItCannotVerify(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.server.BeforeWrite = func(method, path string) {
		e.server.Fail = map[string]int{"GET /dns/preferences": http.StatusInternalServerError}
	}
	out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
	wantContains(t, out, "applied  dns.magicDNS", "applied, but the result could not be verified")
}

// A field that taildef does not know and that changes on its own stops the
// write, and the error names it.
func TestServiceWriteNamesAnUnknownFieldThatChanged(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", `comment: ""`, "comment: front door")
	e.server.ServiceExtra = map[string]map[string]any{"svc:web": {"lastSeen": 1}}
	reads := 0
	// Each read of the services sees another value.
	e.server.BeforeRead = func(path string) {
		if path == "/vip-services" {
			reads++
			e.server.ServiceExtra["svc:web"]["lastSeen"] = reads
		}
	}
	out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
	wantContains(t, out, `FAILED   services["svc:web"]: the service changed since the plan was computed, in lastSeen; it was not written`)
	e.wantWrites()
}

// A plan without changes must not read as "the file describes the tailnet"
// while the tailnet holds entries that the file left out.
func TestPlanNotesWhatIsKeptWithoutPrune(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.server.SplitDNS["other.example.com"] = []string{"10.9.9.9"}
	e.server.Services["svc:a"] = faketailscale.Service{Name: "svc:a"}
	e.server.Services["svc:b"] = faketailscale.Service{Name: "svc:b"}
	out := e.wantExit(exitOK, "", "plan", "-f", e.config())
	wantContains(t, out,
		"note: 1 split DNS domain is not declared in the file; it is kept, because prune does not list splitDNS",
		"note: 2 services are not declared in the file; they are kept, because prune does not list services",
		"No changes. The tailnet matches everything the file manages.",
	)

	// With prune the same entries are deletions, and the plan says what
	// that means.
	e.edit("tailnet.yaml", "services:", "prune: [services, splitDNS]\nservices:")
	out = e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, "note: the entries marked (not declared) will be deleted; taildef cannot tell who created them")
	if strings.Contains(out, "is kept") || strings.Contains(out, "are kept") {
		t.Errorf("a pruned collection is reported as kept:\n%s", out)
	}
}

func TestMissingConfigurationFileSaysHowToGetOne(t *testing.T) {
	e := newEnv(t)
	out := e.wantExit(exitError, "", "plan", "-f", filepath.Join(e.dir, "nope.yaml"))
	wantContains(t, out, "no configuration file at", "nope.yaml", "pass -f FILE", "taildef import")
}

func TestValidateSaysWhatItChecked(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	wantContains(t, e.wantExit(exitOK, "", "validate", "-f", e.config()), "checked for syntax only", "validate --remote")
	wantContains(t, e.wantExit(exitOK, "", "validate", "--remote", "-f", e.config()), "Tailscale accepted the policy file")
}

// An interrupt that arrives after the writes must not read as "nothing
// happened".
func TestInterruptAfterTheWritesIsNotReportedAsCancelled(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	written := false
	e.server.BeforeWrite = func(method, path string) { written = true }
	e.server.BeforeRead = func(path string) {
		if written {
			cancel()
		}
	}
	var out bytes.Buffer
	a := app{stdin: strings.NewReader(""), stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	code := a.run(ctx, []string{"apply", "--yes", "-f", e.config()})
	e.server.Settle()
	if code != exitError {
		t.Fatalf("exit %d, want %d\n%s", code, exitError, out.String())
	}
	wantContains(t, out.String(), "applied  dns.magicDNS", "interrupted; the operations marked applied were written and not verified")
	if strings.Contains(out.String(), "nothing was changed") {
		t.Errorf("the apply claims that nothing was changed:\n%s", out.String())
	}
}

func TestTopLevelCommands(t *testing.T) {
	e := newEnv(t)
	wantContains(t, e.wantExit(exitError, ""), "Usage: taildef <command>")
	wantContains(t, e.wantExit(exitOK, "", "help"), "Usage: taildef <command>")
	wantContains(t, e.wantExit(exitOK, "", "--help"), "Usage: taildef <command>")
	wantContains(t, e.wantExit(exitError, "", "destroy"), `unknown command "destroy"`, "Usage: taildef <command>")
	wantContains(t, e.wantExit(exitOK, "", "version"), "taildef ")
	wantContains(t, e.wantExit(exitOK, "", "--version"), "taildef ")
	wantContains(t, e.wantExit(exitError, "", "version", "-v"), "taildef version takes no arguments")
}

// An interrupt during a request is reported as that, without the address
// the request went to.
func TestCancelDuringARequestIsReportedPlainly(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.server.BeforeRead = func(path string) { cancel() }
	var out bytes.Buffer
	a := app{stdin: strings.NewReader(""), stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	code := a.run(ctx, []string{"plan", "-f", e.config()})
	e.server.Settle()
	if code != exitError {
		t.Fatalf("exit %d, want %d\n%s", code, exitError, out.String())
	}
	wantContains(t, out.String(), "cancelled")
	if strings.Contains(out.String(), "context canceled") || strings.Contains(out.String(), "http://") {
		t.Errorf("the raw error is shown:\n%s", out.String())
	}
}

func TestFlagErrorsAreShownOnce(t *testing.T) {
	e := newEnv(t)
	out := e.wantExit(exitError, "", "plan", "--nope")
	if n := strings.Count(out, "flag provided but not defined"); n != 1 {
		t.Errorf("the error is shown %d times:\n%s", n, out)
	}
	wantContains(t, out, `run "taildef plan -h" for the flags`)
	wantContains(t, e.wantExit(exitOK, "", "plan", "-h"), "configuration file")
}

func TestImportDoesNotDependOnTheOrderTheAPIAnswersIn(t *testing.T) {
	first, second := newEnv(t), newEnv(t)
	for _, e := range []*env{first, second} {
		web := e.server.Services["svc:web"]
		web.Ports = []string{"tcp:443", "tcp:80", "tcp:8443"}
		web.Tags = []string{"tag:web", "tag:edge"}
		e.server.Services["svc:web"] = web
	}
	web := second.server.Services["svc:web"]
	slices.Reverse(web.Ports)
	slices.Reverse(web.Tags)
	second.server.Services["svc:web"] = web
	first.importAll()
	second.importAll()

	a, err := os.ReadFile(first.config())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(second.config())
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Errorf("the same tailnet was imported as two different files:\n%s\n---\n%s", a, b)
	}
}

func TestServices(t *testing.T) {
	e := newEnv(t)
	e.importAll()

	e.edit("tailnet.yaml", "services:", "services:\n  svc:db:\n    ports:\n      - tcp:5432")
	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `+ services["svc:db"]`)
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites(`PUT /vip-services/svc:db {"name":"svc:db","ports":["tcp:5432"]}`)

	// Updating keeps what taildef does not manage, such as the addresses,
	// and also a field that taildef has never heard of.
	e.server.ServiceExtra = map[string]map[string]any{"svc:web": {"futureField": map[string]any{"kept": true}}}
	e.server.Writes = nil
	e.edit("tailnet.yaml", "- tcp:443", "- tcp:443\n      - tcp:80")
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites(`PUT /vip-services/svc:web {"addrs":["100.100.0.1","fd7a::1"],"futureField":{"kept":true},"name":"svc:web","ports":["tcp:443","tcp:80"],"tags":["tag:web"]}`)

	// A service the file does not declare is left alone, whoever made it.
	e.server.Services["svc:other"] = faketailscale.Service{Name: "svc:other", Ports: []string{"tcp:22"}}
	e.edit("tailnet.yaml", "  svc:db:\n    ports:\n      - tcp:5432\n", "")
	e.wantExit(exitOK, "", "plan", "-f", e.config())

	// With prune, the file is the whole set.
	e.server.Writes = nil
	e.edit("tailnet.yaml", "services:", "prune: [services]\nservices:")
	out = e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `- services["svc:db"] (not declared)`, `- services["svc:other"] (not declared)`)
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("DELETE /vip-services/svc:db", "DELETE /vip-services/svc:other")
}

func TestRequestsGoToTheNamedTailnetOnly(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.server.Reads = nil

	// Another tailnet's name is sent as written, and the server refuses it.
	e.edit("tailnet.yaml", "tailnet: example.com", "tailnet: other.example.com")
	e.wantExit(exitError, "", "apply", "-f", e.config(), "--yes")

	// A name that would resolve to another path is never sent at all.
	for _, name := range []string{"example.com/../-", "example.com%2F..%2F-", "..", "-"} {
		e.edit("tailnet.yaml", "tailnet: other.example.com", "tailnet: \""+name+"\"")
		out := e.wantExit(exitError, "", "apply", "-f", e.config(), "--yes")
		wantContains(t, out, "tailnet: must")
		e.wantExit(exitError, "", "import", "--tailnet", name, "--out", t.TempDir())
		e.edit("tailnet.yaml", "tailnet: \""+name+"\"", "tailnet: other.example.com")
	}
	if len(e.server.Reads) != 0 || len(e.server.Writes) != 0 {
		t.Errorf("requests were handled: reads %q, writes %q", e.server.Reads, e.server.Writes)
	}
}

func TestValidateIsOffline(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.server.Close()
	out := e.wantExit(exitOK, "", "validate", "-f", e.config())
	wantContains(t, out, "Configuration is valid")

	e.edit("policy.hujson", "{", "{{")
	e.wantExit(exitError, "", "validate", "-f", e.config())
}

func TestOnlyManagedDNSKeysAreRead(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\ndns:\n  searchPaths: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.server.Fail = map[string]int{"GET /dns/split-dns": 403, "GET /dns/nameservers": 403, "GET /dns/preferences": 403}
	e.wantExit(exitOK, "", "plan", "-f", e.config())
	if got := e.server.Reads; len(got) != 1 || got[0] != "/dns/searchpaths" {
		t.Errorf("reads = %q, want only the search paths", got)
	}
}

func TestSettingsMissingFromTheResponseAreNotInvented(t *testing.T) {
	e := newEnv(t)
	delete(e.server.Settings, "httpsEnabled")
	e.server.Contacts["security"] = ""
	out := e.wantExit(exitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "no value for settings.httpsEnabled", "no value for contacts.security")
	if n := strings.Count(out, "note:"); n != 2 {
		t.Errorf("%d notes, want 2:\n%s", n, out)
	}
	data, err := os.ReadFile(e.config())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "httpsEnabled") {
		t.Errorf("a setting the API did not return was imported:\n%s", data)
	}
	e.wantExit(exitOK, "", "plan", "-f", e.config())

	// Managing it anyway cannot be compared, so it fails instead of guessing.
	e.edit("tailnet.yaml", "settings:", "settings:\n  httpsEnabled: false")
	out = e.wantExit(exitError, "", "plan", "-f", e.config())
	wantContains(t, out, "current value is unknown", "httpsEnabled")
}

func TestUnsetContactIsOmittedByImport(t *testing.T) {
	e := newEnv(t)
	e.server.Contacts["security"] = ""
	e.importAll()
	e.wantExit(exitOK, "", "plan", "-f", e.config())

	e.edit("tailnet.yaml", "contacts:", "contacts:\n  security: sec@example.com")
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites(`PATCH /contacts/security {"email":"sec@example.com"}`)
}

func TestCancellingAtThePromptAppliesNothing(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")

	// Stdin never answers; the context is cancelled as Ctrl-C would do.
	ctx, cancel := context.WithCancel(context.Background())
	stdin, hold := io.Pipe()
	defer hold.Close()
	var out syncBuffer
	out.onPrompt = cancel
	a := app{stdin: stdin, stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(ctx, []string{"apply", "-f", e.config()}); code != exitError {
		t.Fatalf("exit %d, want %d\n%s", code, exitError, out.String())
	}
	wantContains(t, out.String(), "apply cancelled")
	e.wantWrites()
}

// syncBuffer collects output and calls onPrompt once the prompt is shown.
type syncBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	onPrompt func()
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if strings.Contains(string(p), "Apply these changes") {
		b.onPrompt()
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestResponsesWithoutTheirContentAreNotReadAsEmpty(t *testing.T) {
	for _, path := range []string{"/dns/preferences", "/dns/nameservers", "/dns/searchpaths", "/vip-services"} {
		e := newEnv(t)
		e.server.EmptyResponses = []string{path}
		out := e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
		wantContains(t, out, "the response has no")
		if entries, _ := os.ReadDir(e.dir); len(entries) != 0 {
			t.Errorf("%s: the failed import left %d file(s) behind", path, len(entries))
		}
	}

	// A null is not false either.
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.server.NullMagicDNS = true
	out := e.wantExit(exitError, "", "plan", "-f", e.config())
	wantContains(t, out, `no value for "magicDNS"`)
}

func TestApplyStopsWhenThePlanCannotBeShown(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	var errOut bytes.Buffer
	a := app{stdin: strings.NewReader("yes\n"), stdout: failingWriter{}, stderr: &errOut, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	for _, args := range [][]string{{"apply", "-f", e.config()}, {"apply", "-f", e.config(), "--yes"}, {"plan", "-f", e.config()}} {
		if code := a.run(context.Background(), args); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
	wantContains(t, errOut.String(), "the plan could not be written")
	e.wantWrites()
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestImportDoesNotFollowADanglingLink(t *testing.T) {
	e := newEnv(t)
	if err := os.Symlink(filepath.Join(e.dir, "missing"), filepath.Join(e.dir, "policy.hujson")); err != nil {
		t.Fatal(err)
	}
	out := e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings")
	wantContains(t, out, "already exists")
}

func TestImportNotesSurviveAFailingStdout(t *testing.T) {
	e := newEnv(t)
	delete(e.server.Settings, "httpsEnabled")
	var errOut bytes.Buffer
	a := app{stdin: strings.NewReader(""), stdout: failingWriter{}, stderr: &errOut, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"import", "--tailnet", e.server.Tailnet, "--out", e.dir}); code != exitOK {
		t.Fatalf("exit %d, want %d\n%s", code, exitOK, errOut.String())
	}
	// Without the note, the file would pass for a complete import.
	wantContains(t, errOut.String(), "wrote ", "no value for settings.httpsEnabled")
}

func TestApplyReportSurvivesAFailingStdout(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.server.Fail = map[string]int{"POST /dns/preferences": http.StatusForbidden}

	// Stdout takes the plan and then breaks.
	var errOut bytes.Buffer
	a := app{stdin: strings.NewReader(""), stdout: &breakingWriter{}, stderr: &errOut, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"apply", "-f", e.config(), "--yes"}); code != exitError {
		t.Fatalf("exit %d, want %d", code, exitError)
	}
	wantContains(t, errOut.String(), "applied  settings", "FAILED   dns.magicDNS")
}

// breakingWriter accepts one write and fails every later one.
type breakingWriter struct{ used bool }

func (w *breakingWriter) Write(p []byte) (int, error) {
	if w.used {
		return 0, errors.New("disk full")
	}
	w.used = true
	return len(p), nil
}

func TestServiceEditedDuringConfirmationIsNotDeleted(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\nprune: [services]\nservices: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Someone starts using the service again while the prompt is open.
	stdin := readerFunc(func(p []byte) (int, error) {
		e.server.Services["svc:web"] = faketailscale.Service{Name: "svc:web", Ports: []string{"tcp:443", "tcp:8443"}}
		return copy(p, "yes\n"), nil
	})
	var out bytes.Buffer
	a := app{stdin: stdin, stdout: &out, stderr: &out, opts: tsapi.Options{BaseURL: e.url, APIKey: e.apiKey}}
	if code := a.run(context.Background(), []string{"apply", "-f", e.config()}); code != exitError {
		t.Fatalf("exit %d, want %d\n%s", code, exitError, out.String())
	}
	wantContains(t, out.String(), `- services["svc:web"]`, `ports: ["tcp:443"]`, "changed since the plan was shown")
	e.wantWrites()
}

func TestImportWritesEmptyServiceFieldsExplicitly(t *testing.T) {
	e := newEnv(t)
	e.server.Services["svc:bare"] = faketailscale.Service{Name: "svc:bare"}
	e.importAll()
	data, err := os.ReadFile(e.config())
	if err != nil {
		t.Fatal(err)
	}
	// Empty must be written as empty, not left out: an absent key would
	// leave the field unmanaged.
	wantContains(t, string(data), "svc:bare:\n    ports: []\n    tags: []\n    comment: \"\"\n")
	e.wantExit(exitOK, "", "plan", "-f", e.config())
}

func TestPolicyIsComparedAsTheServerStoresIt(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	// Written without the standard formatting, and with one real change.
	e.edit("policy.hujson", `{"src": ["*"], "dst": ["*"], "ip": ["*"]},`, "{\"src\":[\"*\"],\n\n\"dst\":   [\"*\"], \"ip\": [\"tcp:443\"]}")
	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `"ip":  ["tcp:443"],`)

	// The server reformats what it stores. That must not leave a diff.
	e.wantExit(exitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantExit(exitOK, "", "plan", "-f", e.config())

	// A comment is content, formatting is not.
	e.edit("policy.hujson", "\"dst\":   [", "\"dst\": [")
	e.wantExit(exitOK, "", "plan", "-f", e.config())
	e.edit("policy.hujson", "\"dst\": [", "/* why */ \"dst\": [")
	e.wantExit(exitDiff, "", "plan", "-f", e.config())
}

func TestSettingsTheCredentialsMayNotReadAreNotInvented(t *testing.T) {
	e := newEnv(t)
	// As for credentials without the policy file scope: neither of the two
	// keys comes back, so the link is unknown, not empty.
	delete(e.server.Settings, "aclsExternallyManagedOn")
	out := e.wantExit(exitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings")
	wantContains(t, out, "no value for settings.aclsExternallyManagedOn", "no value for settings.aclsExternalLink")
	data, err := os.ReadFile(e.config())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "aclsExternalLink") {
		t.Errorf("an unreadable setting was imported as empty:\n%s", data)
	}
}

func TestPlanCountsAndShowsEachSetting(t *testing.T) {
	e := newEnv(t)
	e.wantExit(exitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings, dns")
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", "usersRoleAllowedToJoinExternalTailnets: admin", "usersRoleAllowedToJoinExternalTailnets: \"\"")
	out := e.wantExit(exitDiff, "", "plan", "-f", e.config())
	// Two settings are two changes, and an empty string is visible.
	wantContains(t, out, `usersRoleAllowedToJoinExternalTailnets: "admin" -> ""`, "2 change(s) to apply")
}
