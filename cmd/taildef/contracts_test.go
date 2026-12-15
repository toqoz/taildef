package main

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/toqoz/taildef/internal/faketailscale"
	"github.com/toqoz/taildef/internal/tsapi"
)

func TestCommandsValidateTheLocalPolicy(t *testing.T) {
	const policy = "// Reviewed as written.\n{ \"grants\": [], }"
	for _, tc := range []struct {
		command string
		args    []string
		want    int
	}{
		{"validate", []string{"--remote"}, exitOK},
		{"plan", nil, exitDiff},
		{"apply", []string{"--yes"}, exitOK},
	} {
		t.Run(tc.command, func(t *testing.T) {
			e := newEnv(t)
			e.importAll()
			if err := os.WriteFile(filepath.Join(e.dir, "policy.hujson"), []byte(policy), 0o600); err != nil {
				t.Fatal(err)
			}
			args := append([]string{tc.command, "-f", e.config()}, tc.args...)
			e.wantExit(tc.want, "", args...)
			if !slices.Equal(e.server.Validated, []string{policy}) {
				t.Errorf("validated %q, want the local file exactly once", e.server.Validated)
			}
			if tc.command == "apply" {
				e.wantWrites("POST /acl")
				if e.server.Writes[0] != "POST /acl "+policy {
					t.Errorf("wrote a different policy: %q", e.server.Writes)
				}
			} else {
				e.wantWrites()
			}
		})
	}
}

func TestPolicyWriteRequiresAnETag(t *testing.T) {
	e := newEnv(t)
	api, err := tsapi.New(t.Context(), e.server.Tailnet, tsapi.Options{BaseURL: e.url, APIKey: e.apiKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.SetPolicy(t.Context(), "{}", ""); err == nil {
		t.Error("accepted an unconditional policy write")
	}
	e.server.Settle()
	e.wantWrites()
}

func TestUpdatingOneServiceFieldPreservesTheOthers(t *testing.T) {
	for _, field := range []string{"ports", "tags", "comment"} {
		t.Run(field, func(t *testing.T) {
			e := newEnv(t)
			web := e.server.Services["svc:web"]
			web.Comment = "existing"
			web.Annotations = map[string]string{"owner": "ops"}
			e.server.Services[web.Name] = web
			want := web
			var change string
			switch field {
			case "ports":
				change = "ports: [tcp:80]"
				want.Ports = []string{"tcp:80"}
			case "tags":
				change = "tags: []"
				want.Tags = nil
			case "comment":
				change = "comment: updated"
				want.Comment = "updated"
			}
			data := "version: 1\ntailnet: example.com\nservices:\n  svc:web:\n    " + change + "\n"
			if err := os.WriteFile(e.config(), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
			e.wantWrites("PUT /vip-services/svc:web ")
			got := e.server.Services[web.Name]
			if len(got.Tags) == 0 {
				got.Tags = nil
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("stored service = %+v, want %+v", got, want)
			}
		})
	}
}

func TestServiceRacesAfterTheFirstWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		edit   func(map[string]faketailscale.Service)
	}{
		{"create", "services: {svc:new: {ports: [tcp:443]}}", func(m map[string]faketailscale.Service) {
			m["svc:new"] = faketailscale.Service{Name: "svc:new", Ports: []string{"tcp:80"}}
		}},
		{"update", "services: {svc:web: {comment: updated}}", func(m map[string]faketailscale.Service) {
			delete(m, "svc:web")
		}},
		{"prune", "services: {}\nprune: [services]", func(m map[string]faketailscale.Service) {
			web := m["svc:web"]
			web.Comment = "back in use"
			m[web.Name] = web
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			data := "version: 1\ntailnet: example.com\nsettings: {httpsEnabled: false}\n" + tc.config + "\n"
			if err := os.WriteFile(e.config(), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			e.server.BeforeWrite = func(method, path string) {
				if path == "/settings" {
					tc.edit(e.server.Services)
				}
			}
			out := e.wantExit(exitError, "", "apply", "--yes", "-f", e.config())
			wantContains(t, out, "applied  settings", "FAILED   services")
			e.wantWrites("PATCH /settings")
		})
	}
}

func TestImportRollsBackOnlyItsOwnFile(t *testing.T) {
	e := newEnv(t)
	path := filepath.Join(e.dir, "policy.hujson")
	const other = "// created by another process\n{}\n"
	var createErr error
	e.server.BeforeRead = func(route string) {
		if route == "/acl" {
			createErr = os.WriteFile(path, []byte(other), 0o600)
		}
	}
	e.wantExit(exitError, "", "import", "--tailnet", e.server.Tailnet, "--out", e.dir)
	if createErr != nil {
		t.Fatal(createErr)
	}
	if _, err := os.Stat(e.config()); !os.IsNotExist(err) {
		t.Errorf("tailnet.yaml was not rolled back: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != other {
		t.Errorf("other file = %q, %v", b, err)
	}
}

// A contact that matches the file is not yet the address in use while it
// waits for verification, and both plan and apply say so.
func TestUnverifiedContactIsNoted(t *testing.T) {
	e := newEnv(t)
	e.importAll()
	e.edit("tailnet.yaml", "support: support@example.com", "support: help@example.com")
	out := e.wantExit(exitOK, "", "apply", "--yes", "-f", e.config())
	const note = "note: contacts.support is help@example.com, which is not verified yet; until someone confirms the verification email, Tailscale uses support@example.com"
	wantContains(t, out, note, "Applied 1 change(s).")
	wantContains(t, e.wantExit(exitOK, "", "plan", "-f", e.config()), note, "No changes.")

	// A contact that the file does not manage is none of its business.
	if err := os.WriteFile(e.config(), []byte("version: 1\ntailnet: example.com\ncontacts:\n  account: ops@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := e.wantExit(exitOK, "", "plan", "-f", e.config()); strings.Contains(out, "not verified") {
		t.Errorf("a contact outside the file is noted:\n%s", out)
	}
}
