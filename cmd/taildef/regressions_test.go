package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/toqoz/taildef/internal/faketailscale"
)

// Only the first read is corrupt. The stored policy and its ETag remain
// valid. The proposed policy is valid too, so validating it cannot catch
// the bad read of the old version.
func TestUnreadableCurrentPolicyStopsBeforeAnyWrite(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"empty", ""},
		{"incomplete", `{"grants":[`},
	} {
		for _, command := range []string{"plan", "apply"} {
			t.Run(tc.name+"/"+command, func(t *testing.T) {
				s := faketailscale.New()
				stored := s.Policy
				var seen atomic.Bool
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/acl") && !seen.Swap(true) {
						rec := httptest.NewRecorder()
						s.ServeHTTP(rec, r)
						w.Header().Set("ETag", rec.Header().Get("ETag"))
						w.Header().Set("Content-Type", "application/hujson")
						w.WriteHeader(rec.Code)
						w.Write([]byte(tc.body))
						return
					}
					s.ServeHTTP(w, r)
				}))
				t.Cleanup(server.Close)
				e := &env{t: t, server: s, url: server.URL, dir: t.TempDir(), apiKey: s.APIKey}
				data := "version: 1\ntailnet: example.com\npolicy: policy.hujson\nsettings: {httpsEnabled: false}\n"
				if err := os.WriteFile(e.config(), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(e.dir, "policy.hujson"), []byte("{\"grants\": []}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				args := []string{command, "-f", e.config()}
				if command == "apply" {
					args = append(args, "--yes")
				}
				code, out := e.run("", args...)
				if !seen.Load() || code != exitError || len(s.Writes) != 0 || s.Policy != stored {
					t.Fatalf("want an error before any write, got exit %d and writes %q\n%s", code, s.Writes, out)
				}
			})
		}
	}
}

// Whitespace, line breaks and trailing commas alone are not a change.
func TestPolicyLayoutAloneIsNotAChange(t *testing.T) {
	const flat = "{\"grants\": []}\n"
	const lines = "{\n  \"grants\": []\n}\n"
	const comma = "{\n  \"grants\": [],\n}\n"
	for _, tc := range []struct{ name, old, next string }{{"newlines", flat, lines}, {"comma", lines, comma}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.server.Policy = tc.old
			e.importAll()
			e.edit("policy.hujson", tc.old, tc.next)
			code, out := e.run("", "plan", "-f", e.config())
			applied, report := e.run("", "apply", "--yes", "-f", e.config())
			if code != exitOK || applied != exitOK || len(e.server.Writes) != 0 {
				t.Errorf("plan exit %d, apply exit %d, writes %q\n%s%s", code, applied, e.server.Writes, out, report)
			}
		})
	}
}

// A string that is legal in a quoted YAML scalar must survive import.
func TestImportKeepsAMultilineServiceComment(t *testing.T) {
	e := newEnv(t)
	web := e.server.Services["svc:web"]
	web.Comment = "\tfirst\nsecond"
	e.server.Services[web.Name] = web
	e.wantExit(exitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "services")
	e.wantExit(exitOK, "", "plan", "-f", e.config())
	e.wantWrites()
}

// The API leaves the session timeout out of the settings while it is turned
// off. That state is imported as 0, and 0 turns the timeout off.
func TestSessionTimeoutTurnedOffRoundTrips(t *testing.T) {
	e := newEnv(t)
	delete(e.server.Settings, "adminConsoleSessionTimeoutMinutes")
	e.wantExit(exitOK, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir, "--sections", "settings")
	data, err := os.ReadFile(e.config())
	if err != nil {
		t.Fatal(err)
	}
	wantContains(t, string(data), "adminConsoleSessionTimeoutMinutes: 0\n")
	wantContains(t, e.wantExit(exitOK, "", "plan", "-f", e.config()), "No changes")
	e.wantWrites()

	on := strings.Replace(string(data), "adminConsoleSessionTimeoutMinutes: 0\n", "adminConsoleSessionTimeoutMinutes: 60\n", 1)
	if err := os.WriteFile(e.config(), []byte(on), 0o600); err != nil {
		t.Fatal(err)
	}
	wantContains(t, e.wantExit(exitOK, "yes\n", "apply", "-f", e.config()), "0 -> 60")
	if err := os.WriteFile(e.config(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	wantContains(t, e.wantExit(exitOK, "yes\n", "apply", "-f", e.config()), "60 -> 0")
	wantContains(t, e.wantExit(exitOK, "", "plan", "-f", e.config()), "No changes")
}

// If the API accepted a PUT but the newly declared service is still absent,
// the deletion of the old service waits.
func TestPruneWaitsForTheServicesWrittenBefore(t *testing.T) {
	e := newEnv(t)
	data := "version: 1\ntailnet: example.com\nprune: [services]\nservices:\n  svc:new: {ports: [tcp:443]}\n"
	if err := os.WriteFile(e.config(), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	e.server.IgnoreWrites = []string{"PUT /vip-services/svc:new"}
	out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
	if _, ok := e.server.Services["svc:web"]; !ok {
		t.Fatalf("old service deleted before the new one was present, writes %q\n%s", e.server.Writes, out)
	}
	e.wantWrites("PUT /vip-services/svc:new ")
	e.server.IgnoreWrites = nil
	e.server.Writes = nil
	e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
	e.wantWrites("PUT /vip-services/svc:new ", "DELETE /vip-services/svc:web")
	e.wantExit(exitOK, "", "plan", "-f", e.config())
}

// Tailscale stores the standard format of the policy file, which changes more
// than whitespace between tokens. A local file that differs from its own
// standard format only must not be planned again and again.
func TestPolicyThatTheServerReformatsConverges(t *testing.T) {
	for name, policy := range map[string]string{
		"space at the end of a comment":    "// note  \n{\n\t\"grants\": [],\n}\n",
		"CRLF line ends":                   "// note\r\n{\r\n\t\"grants\": [],\r\n}\r\n",
		"indented block comment":           "{\n\t/* one\n\t\t\t   two */\n\t\"grants\": [],\n}\n",
		"escaped character in a string":    "{\n\t\"grants\": [],\n\t\"hosts\": {\"a\\u003eb\": \"100.64.0.1\"},\n}\n",
		"comment that starts with a slash": "{\n\t/*/ allow */\n\t\"grants\": [],\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.importAll()
			if err := os.WriteFile(filepath.Join(e.dir, "policy.hujson"), []byte(policy), 0o600); err != nil {
				t.Fatal(err)
			}
			e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
			e.server.Writes = nil
			wantContains(t, e.wantExit(exitOK, "", "plan", "-f", e.config()), "No changes")
			e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
			e.wantWrites()
		})
	}
}

// The text of a block comment is compared, also when it starts with a slash.
func TestBlockCommentThatStartsWithASlashIsCompared(t *testing.T) {
	e := newEnv(t)
	e.server.Policy = "{\n\t/*/ allow */\n\t\"grants\": [],\n}\n"
	e.importAll()
	e.edit("policy.hujson", "/*/ allow */", "/*/ deny */")
	wantContains(t, e.wantExit(exitDiff, "", "plan", "-f", e.config()), "deny")
}
