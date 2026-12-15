package cli_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/toqoz/taildef/internal/cli"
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
	app := cli.App{
		Stdin:  strings.NewReader(stdin),
		Stdout: &out,
		Stderr: &out,
		NewAPI: func(name string) (*tsapi.Client, error) {
			return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
		},
	}
	code := app.Run(context.Background(), args)
	return code, out.String()
}

func (e *env) config() string { return filepath.Join(e.dir, "tailnet.yaml") }

func (e *env) importAll() {
	e.t.Helper()
	if code, out := e.run("", "import", "--tailnet", e.server.Tailnet, "--out", e.dir); code != cli.ExitOK {
		e.t.Fatalf("import: exit %d\n%s", code, out)
	}
}

// edit replaces old with new in a file of the configuration directory.
func (e *env) edit(name, old, new string) {
	e.t.Helper()
	path := filepath.Join(e.dir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		e.t.Fatalf("%s does not contain %q:\n%s", name, old, data)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o644); err != nil {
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

	out := e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
	wantContains(t, out, "Tailnet: example.com", "No changes")
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config())
	e.wantExit(cli.ExitOK, "", "validate", "-f", e.config(), "--remote")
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
	out := e.wantExit(cli.ExitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "already exists")
	if after, _ := os.ReadFile(e.config()); string(after) != string(before) {
		t.Errorf("an existing configuration was replaced")
	}

	// A leftover policy file blocks the import, and nothing is left behind.
	if err := os.Remove(e.config()); err != nil {
		t.Fatal(err)
	}
	e.wantExit(cli.ExitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	if _, err := os.Stat(e.config()); !os.IsNotExist(err) {
		t.Errorf("a configuration was written next to a policy file it does not belong to")
	}
}

func TestImportFailsWhenASectionCannotBeRead(t *testing.T) {
	e := newEnv(t)
	e.server.Fail = map[string]int{"GET /contacts": http.StatusForbidden}
	out := e.wantExit(cli.ExitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "read contacts")
	if _, err := os.Stat(e.config()); !os.IsNotExist(err) {
		t.Errorf("a configuration was written despite the failed read")
	}

	// The remaining sections can still be imported by leaving it out.
	if entries, _ := os.ReadDir(e.dir); len(entries) != 0 {
		t.Errorf("the failed import left %d file(s) behind", len(entries))
	}
	e.wantExit(cli.ExitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "policy,settings,dns,services")
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
}

func TestApplySendsOnlyTheChangeAndIsIdempotent(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")

	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, "~ settings", "httpsEnabled: true -> false", "1 change(s)")
	e.wantWrites()

	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	if got := e.server.Writes; len(got) != 1 || got[0] != `PATCH /settings {"httpsEnabled":false}` {
		t.Fatalf("writes = %q, want only the changed setting", got)
	}
	if e.server.Settings["httpsEnabled"] != false {
		t.Errorf("httpsEnabled was not updated")
	}

	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("PATCH /settings")
}

func TestApplyRequiresConfirmation(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")

	out := e.wantExit(cli.ExitError, "", "apply", "-f", e.config())
	wantContains(t, out, "is accepted: \nerror: no confirmation given")
	out = e.wantExit(cli.ExitError, "y\n", "apply", "-f", e.config())
	wantContains(t, out, "apply cancelled")
	e.wantWrites()

	out = e.wantExit(cli.ExitOK, "yes\n", "apply", "-f", e.config())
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
	app := cli.App{Stdin: stdin, Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(context.Background(), []string{"apply", "-f", e.config()}); code != cli.ExitError {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitError, out.String())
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
	app := cli.App{Stdin: stdin, Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(context.Background(), []string{"apply", "-f", e.config()}); code != cli.ExitOK {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitOK, out.String())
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
	app := cli.App{Stdin: stdin, Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(context.Background(), []string{"apply", "-f", e.config()}); code != cli.ExitOK {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitOK, out.String())
	}
	e.wantWrites(`PATCH /dns/split-dns {"corp.example.com":["10.0.0.54"]}`)
}

func TestPlanShowsControlCharactersEscaped(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	// An escape sequence that would erase the line before it on a terminal.
	// After it, a character that reverses the display order of what follows,
	// and a zero-width space.
	e.edit("policy.hujson", "// Example policy.", "// Example policy.\x1b[1A\x1b[2K\u202e\u200b")
	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `\u001b[1A\u001b[2K\u202e\u200b`)
	if strings.ContainsAny(out, "\x1b\u202e\u200b") {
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
	app := cli.App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, OAuthClientID: "client-id", OAuthClientSecret: "client-secret"})
	}}
	if code := app.Run(context.Background(), []string{"apply", "--yes", "-f", e.config()}); code != cli.ExitOK {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitOK, out.String())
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
	app := cli.App{Stdin: stdin, Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(context.Background(), []string{"apply", "-f", e.config()}); code != cli.ExitError {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitError, out.String())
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

	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, "~ policy", "@@ -2 +2 @@", "- \t\t// Everyone can reach everything.", "+ \t\t// Everyone can reach everything, for now.")
	if n := strings.Count(out, "\n    -"); n != 1 {
		t.Errorf("the diff removes %d lines, want only the changed one:\n%s", n, out)
	}

	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("POST /acl")
	if !strings.Contains(e.server.Policy, "for now") {
		t.Errorf("policy was not stored with its comments:\n%s", e.server.Policy)
	}
}

func TestImportRejectsAnUnreadablePolicy(t *testing.T) {
	e := newEnv(t)
	e.server.Policy = ""
	out := e.wantExit(cli.ExitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	wantContains(t, out, "invalid policy file")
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
		out := e.wantExit(cli.ExitError, "", args...)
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
	out := e.wantExit(cli.ExitError, "", "apply", "-f", e.config(), "--yes")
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

	out := e.wantExit(cli.ExitError, "", "apply", "-f", e.config(), "--yes")
	wantContains(t, out, "applied  settings", "FAILED   dns.magicDNS", "skipped  contacts.account")
	e.wantWrites("PATCH /settings")

	// Once the cause is fixed, the next run applies only what is left.
	e.server.Fail = nil
	e.server.Writes = nil
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("POST /dns/preferences", "PATCH /contacts/account")
}

func TestDNSListsAndSplitDNS(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "- 1.1.1.1", "- 8.8.8.8\n    - 1.1.1.1")
	e.edit("tailnet.yaml", "searchPaths: []", "searchPaths:\n    - b.example.com\n    - a.example.com")
	e.edit("tailnet.yaml", "corp.example.com:\n      - 10.0.0.53", "lab.example.com:\n      - 10.0.1.53")
	e.edit("tailnet.yaml", "dns:", "prune: [splitDNS]\ndns:")

	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out,
		`["1.1.1.1"] -> ["8.8.8.8","1.1.1.1"]`,
		`[] -> ["b.example.com","a.example.com"]`,
		`- corp.example.com: ["10.0.0.53"] (not declared)`,
		`+ lab.example.com: ["10.0.1.53"]`,
	)
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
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
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
}

func TestSectionsWithoutKeysAreNotRead(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\ndns:\n  magicDNS: true\nsettings: {}\ncontacts: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Credentials that may read only DNS are enough for this file.
	e.server.Fail = map[string]int{"GET /settings": 403, "GET /contacts": 403}
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
}

func TestServices(t *testing.T) {
	e := newEnv(t)
	e.importAll()

	e.edit("tailnet.yaml", "services:", "services:\n  svc:db:\n    ports:\n      - tcp:5432")
	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `+ services["svc:db"]`)
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites(`PUT /vip-services/svc:db {"name":"svc:db","ports":["tcp:5432"]}`)

	// Updating keeps what taildef does not manage, such as the addresses,
	// and also a field that taildef has never heard of.
	e.server.ServiceExtra = map[string]map[string]any{"svc:web": {"futureField": map[string]any{"kept": true}}}
	e.server.Writes = nil
	e.edit("tailnet.yaml", "- tcp:443", "- tcp:443\n      - tcp:80")
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites(`PUT /vip-services/svc:web {"addrs":["100.100.0.1","fd7a::1"],"futureField":{"kept":true},"name":"svc:web","ports":["tcp:443","tcp:80"],"tags":["tag:web"]}`)

	// A service the file does not declare is left alone, whoever made it.
	e.server.Services["svc:other"] = faketailscale.Service{Name: "svc:other", Ports: []string{"tcp:22"}}
	e.edit("tailnet.yaml", "  svc:db:\n    ports:\n      - tcp:5432\n", "")
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())

	// With prune, the file is the whole set.
	e.server.Writes = nil
	e.edit("tailnet.yaml", "services:", "prune: [services]\nservices:")
	out = e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `- services["svc:db"] (not declared)`, `- services["svc:other"] (not declared)`)
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantWrites("DELETE /vip-services/svc:db", "DELETE /vip-services/svc:other")
}

func TestRequestsGoToTheNamedTailnetOnly(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.server.Reads = nil

	// Another tailnet's name is sent as written, and the server refuses it.
	e.edit("tailnet.yaml", "tailnet: example.com", "tailnet: other.example.com")
	e.wantExit(cli.ExitError, "", "apply", "-f", e.config(), "--yes")

	// A name that would resolve to another path is never sent at all.
	for _, name := range []string{"example.com/../-", "example.com%2F..%2F-", "..", "-"} {
		e.edit("tailnet.yaml", "tailnet: other.example.com", "tailnet: \""+name+"\"")
		out := e.wantExit(cli.ExitError, "", "apply", "-f", e.config(), "--yes")
		wantContains(t, out, "tailnet: must")
		e.wantExit(cli.ExitError, "", "import", "--tailnet", name, "--out", t.TempDir())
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
	out := e.wantExit(cli.ExitOK, "", "validate", "-f", e.config())
	wantContains(t, out, "Configuration is valid")

	e.edit("policy.hujson", "{", "{{")
	e.wantExit(cli.ExitError, "", "validate", "-f", e.config())
}

func TestOnlyManagedDNSKeysAreRead(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\ndns:\n  searchPaths: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.server.Fail = map[string]int{"GET /dns/split-dns": 403, "GET /dns/nameservers": 403, "GET /dns/preferences": 403}
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
	if got := e.server.Reads; len(got) != 1 || got[0] != "/dns/searchpaths" {
		t.Errorf("reads = %q, want only the search paths", got)
	}
}

func TestSettingsMissingFromTheResponseAreNotInvented(t *testing.T) {
	e := newEnv(t)
	delete(e.server.Settings, "httpsEnabled")
	e.server.Contacts["security"] = ""
	out := e.wantExit(cli.ExitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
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
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())

	// Managing it anyway cannot be compared, so it fails instead of guessing.
	e.edit("tailnet.yaml", "settings:", "settings:\n  httpsEnabled: false")
	out = e.wantExit(cli.ExitError, "", "plan", "-f", e.config())
	wantContains(t, out, "current value is unknown", "httpsEnabled")
}

func TestUnsetContactIsOmittedByImport(t *testing.T) {
	e := newEnv(t)
	e.server.Contacts["security"] = ""
	e.importAll()
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())

	e.edit("tailnet.yaml", "contacts:", "contacts:\n  security: sec@example.com")
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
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
	app := cli.App{Stdin: stdin, Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(ctx, []string{"apply", "-f", e.config()}); code != cli.ExitError {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitError, out.String())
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
		out := e.wantExit(cli.ExitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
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
	out := e.wantExit(cli.ExitError, "", "plan", "-f", e.config())
	wantContains(t, out, `no value for "magicDNS"`)
}

func TestApplyStopsWhenThePlanCannotBeShown(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	var errOut bytes.Buffer
	app := cli.App{Stdin: strings.NewReader("yes\n"), Stdout: failingWriter{}, Stderr: &errOut, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	for _, args := range [][]string{{"apply", "-f", e.config()}, {"apply", "-f", e.config(), "--yes"}, {"plan", "-f", e.config()}} {
		if code := app.Run(context.Background(), args); code != cli.ExitError {
			t.Errorf("%v: exit %d, want %d", args, code, cli.ExitError)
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
	out := e.wantExit(cli.ExitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings")
	wantContains(t, out, "already exists")
}

func TestApplyReportSurvivesAFailingStdout(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", "magicDNS: true", "magicDNS: false")
	e.server.Fail = map[string]int{"POST /dns/preferences": http.StatusForbidden}

	// Stdout takes the plan and then breaks.
	var errOut bytes.Buffer
	app := cli.App{Stdin: strings.NewReader(""), Stdout: &breakingWriter{}, Stderr: &errOut, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(context.Background(), []string{"apply", "-f", e.config(), "--yes"}); code != cli.ExitError {
		t.Fatalf("exit %d, want %d", code, cli.ExitError)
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
	app := cli.App{Stdin: stdin, Stdout: &out, Stderr: &out, NewAPI: func(name string) (*tsapi.Client, error) {
		return tsapi.New(tsapi.Options{Tailnet: name, BaseURL: e.url, APIKey: e.apiKey})
	}}
	if code := app.Run(context.Background(), []string{"apply", "-f", e.config()}); code != cli.ExitError {
		t.Fatalf("exit %d, want %d\n%s", code, cli.ExitError, out.String())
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
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
}

func TestPolicyIsComparedAsTheServerStoresIt(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	// Written without the standard formatting, and with one real change.
	e.edit("policy.hujson", `{"src": ["*"], "dst": ["*"], "ip": ["*"]},`, "{\"src\":[\"*\"],\n\n\"dst\":   [\"*\"], \"ip\": [\"tcp:443\"]}")
	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	wantContains(t, out, `"ip":  ["tcp:443"],`)

	// The server reformats what it stores. That must not leave a diff.
	e.wantExit(cli.ExitOK, "", "apply", "-f", e.config(), "--yes")
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())

	// A comment is content, formatting is not.
	e.edit("policy.hujson", "\"dst\":   [", "\"dst\": [")
	e.wantExit(cli.ExitOK, "", "plan", "-f", e.config())
	e.edit("policy.hujson", "\"dst\": [", "/* why */ \"dst\": [")
	e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
}

func TestSettingsTheCredentialsMayNotReadAreNotInvented(t *testing.T) {
	e := newEnv(t)
	// As for credentials without the policy file scope: neither of the two
	// keys comes back, so the link is unknown, not empty.
	delete(e.server.Settings, "aclsExternallyManagedOn")
	out := e.wantExit(cli.ExitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings")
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
	e.wantExit(cli.ExitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings, dns")
	e.edit("tailnet.yaml", "httpsEnabled: true", "httpsEnabled: false")
	e.edit("tailnet.yaml", "usersRoleAllowedToJoinExternalTailnets: admin", "usersRoleAllowedToJoinExternalTailnets: \"\"")
	out := e.wantExit(cli.ExitDiff, "", "plan", "-f", e.config())
	// Two settings are two changes, and an empty string is visible.
	wantContains(t, out, `usersRoleAllowedToJoinExternalTailnets: "admin" -> ""`, "2 change(s) to apply")
}
