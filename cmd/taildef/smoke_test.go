//go:build smoke

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tailscale/hujson"
)

// TestSmoke runs the built binary against a real tailnet. It changes the
// policy file, settings, DNS and services of that tailnet and restores them
// at the end, so point it only at a tailnet that exists for testing.
//
//	TAILDEF_SMOKE_TAILNET=example.ts.net TAILSCALE_API_KEY=... \
//	    go test -tags smoke -run TestSmoke -count=1 -v ./cmd/taildef
//
// The credentials are the ones taildef itself reads. With an API key the
// test also sends a policy write with a stale ETag. With
// TAILDEF_SMOKE_CONTACT set to an email address, it changes the security
// contact to that address, which makes Tailscale send verification mail.
func TestSmoke(t *testing.T) {
	name := os.Getenv("TAILDEF_SMOKE_TAILNET")
	if name == "" {
		t.Skip("TAILDEF_SMOKE_TAILNET is not set")
	}
	const service, tag = "svc:taildef-smoke", "tag:taildef-smoke"

	bin := filepath.Join(t.TempDir(), "taildef")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(args ...string) (int, string) {
		t.Helper()
		out, err := exec.Command(bin, args...).CombinedOutput()
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode(), string(out)
		} else if err != nil {
			t.Fatalf("taildef %s: %v", strings.Join(args, " "), err)
		}
		return 0, string(out)
	}
	want := func(code int, args ...string) string {
		t.Helper()
		got, out := run(args...)
		if got != code {
			t.Fatalf("taildef %s: exit %d, want %d\n%s", strings.Join(args, " "), got, code, out)
		}
		return out
	}
	contains := func(out string, subs ...string) {
		t.Helper()
		for _, sub := range subs {
			if !strings.Contains(out, sub) {
				t.Errorf("output does not contain %q:\n%s", sub, out)
			}
		}
	}

	// The snapshot is kept outside the test's temporary directory, so that
	// it survives a test that dies before it can restore the tailnet.
	snapshot, err := os.MkdirTemp("", "taildef-smoke-snapshot-")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot of %s: %s", name, snapshot)
	want(0, "import", "--tailnet", name, "--out", snapshot)
	snapshotConfig := filepath.Join(snapshot, "tailnet.yaml")

	t.Cleanup(func() {
		if code, out := run("apply", "--yes", "-f", snapshotConfig); code != 0 {
			t.Errorf("RESTORE FAILED; apply %s by hand\n%s", snapshotConfig, out)
			return
		}
		after := t.TempDir()
		want(0, "import", "--tailnet", name, "--out", after)
		for _, file := range []string{"tailnet.yaml", "policy.hujson"} {
			if read(t, filepath.Join(after, file)) != read(t, filepath.Join(snapshot, file)) {
				t.Errorf("%s differs from the snapshot after the restore", file)
			}
		}
		os.RemoveAll(snapshot)
	})

	work := t.TempDir()
	config, policy := filepath.Join(work, "tailnet.yaml"), filepath.Join(work, "policy.hujson")
	write(t, config, read(t, snapshotConfig))
	write(t, policy, read(t, filepath.Join(snapshot, "policy.hujson")))
	edit := func(path string, f func(string) string) {
		t.Helper()
		before := read(t, path)
		after := f(before)
		if after == before {
			t.Fatalf("the edit did not change %s:\n%s", filepath.Base(path), before)
		}
		write(t, path, after)
	}
	// applyAndVerify applies the working copy and checks that a new plan is
	// empty, which is the property every step below is about.
	applyAndVerify := func(shown ...string) {
		t.Helper()
		contains(want(0, "apply", "--yes", "-f", config), shown...)
		contains(want(0, "plan", "-f", config), "No changes")
	}

	t.Run("plan after import is empty", func(t *testing.T) {
		contains(want(0, "plan", "-f", config), "No changes")
	})

	t.Run("settings", func(t *testing.T) {
		edit(config, func(s string) string {
			s = replaceNumber(s, "devicesKeyDurationDays", 90, 45)
			s = replaceNumber(s, "adminConsoleSessionTimeoutMinutes", 1440, 2880)
			for _, key := range []string{"devicesApprovalOn", "devicesAutoUpdatesOn"} {
				s = flipBool(s, key)
			}
			s = regexp.MustCompile(`usersRoleAllowedToJoinExternalTailnets: (admin|none)`).ReplaceAllString(s, "usersRoleAllowedToJoinExternalTailnets: member")
			s = regexp.MustCompile(`aclsExternallyManagedOn: \w+`).ReplaceAllString(s, "aclsExternallyManagedOn: true")
			return regexp.MustCompile(`aclsExternalLink: .*`).ReplaceAllString(s, "aclsExternalLink: https://example.com/taildef-smoke")
		})
		applyAndVerify("devicesKeyDurationDays", "adminConsoleSessionTimeoutMinutes", "aclsExternalLink", "devicesApprovalOn", "devicesAutoUpdatesOn")
	})

	t.Run("dns", func(t *testing.T) {
		edit(config, func(s string) string {
			return setSection(s, "dns", "dns:\n  magicDNS: true\n  nameservers:\n    - 1.1.1.1\n    - 9.9.9.9\n  searchPaths:\n    - taildef-smoke.example.com\n  splitDNS:\n    taildef-smoke.example.com:\n      - 10.0.0.53\n")
		})
		applyAndVerify()
		// Order is kept, one key changes alone, and a domain is replaced.
		edit(config, func(s string) string {
			return setSection(s, "dns", "dns:\n  magicDNS: false\n  nameservers:\n    - 9.9.9.9\n    - 1.1.1.1\n  searchPaths:\n    - taildef-smoke.example.com\n  splitDNS:\n    taildef-smoke-2.example.com:\n      - 10.0.1.53\n      - 10.0.1.54\n")
		})
		out := want(0, "apply", "--yes", "-f", config)
		contains(out, `["1.1.1.1","9.9.9.9"] -> ["9.9.9.9","1.1.1.1"]`, "- taildef-smoke.example.com", "+ taildef-smoke-2.example.com")
		if strings.Contains(out, "dns.searchPaths") {
			t.Errorf("an unchanged key was written:\n%s", out)
		}
		contains(want(0, "plan", "-f", config), "No changes")
	})

	t.Run("policy", func(t *testing.T) {
		edit(policy, func(p string) string {
			return "// taildef smoke test: this comment must survive.\n" + patchPolicy(t, p, "tagOwners", tag, `["autogroup:admin"]`)
		})
		applyAndVerify("~ policy", "+ // taildef smoke test")

		// A policy whose tests fail blocks every change, here a setting.
		good, goodConfig := read(t, policy), read(t, config)
		edit(policy, func(p string) string {
			return patchPolicy(t, p, "tests", "-", `{"src": "`+tag+`", "accept": ["100.64.0.1:80"], "deny": ["100.64.0.1:80"]}`)
		})
		edit(config, func(s string) string { return replaceNumber(s, "devicesKeyDurationDays", 60, 30) })
		contains(want(1, "apply", "--yes", "-f", config), "policy validation failed")
		write(t, policy, good)
		write(t, config, goodConfig)
		contains(want(0, "plan", "-f", config), "No changes")

		if key := os.Getenv("TAILSCALE_API_KEY"); key != "" {
			req, err := http.NewRequest(http.MethodPost, "https://api.tailscale.com/api/v2/tailnet/"+name+"/acl", strings.NewReader(good))
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth(key, "")
			req.Header.Set("Content-Type", "application/hujson")
			req.Header.Set("If-Match", `"stale"`)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusPreconditionFailed {
				t.Errorf("a policy write with a stale ETag returned %d, want 412", res.StatusCode)
			}
		}
	})

	t.Run("services", func(t *testing.T) {
		declare := func(body string) func(string) string {
			return func(s string) string {
				s = strings.Replace(s, "services: {}\n", "services:\n", 1)
				if i := strings.Index(s, "  "+service+":\n"); i >= 0 {
					s = s[:i]
				}
				return s + body
			}
		}
		edit(config, declare("  "+service+":\n    ports:\n      - tcp:443\n    tags:\n      - "+tag+"\n    comment: created by the taildef smoke test\n"))
		applyAndVerify(`+ services["`+service+`"]`, `taildef/managed: (unset) -> "true"`)

		edit(config, declare("  "+service+":\n    ports:\n      - tcp:8443\n      - tcp:443\n    tags:\n      - "+tag+"\n    comment: \"\"\n"))
		out := want(0, "apply", "--yes", "-f", config)
		contains(out, `["tcp:443"] -> ["tcp:8443","tcp:443"]`)
		if strings.Contains(out, "taildef/managed") {
			t.Errorf("ownership was announced again for an owned service:\n%s", out)
		}
		contains(want(0, "plan", "-f", config), "No changes")

		edit(config, func(s string) string {
			s = s[:strings.Index(s, "  "+service+":\n")]
			if strings.HasSuffix(s, "services:\n") {
				s = strings.TrimSuffix(s, "services:\n") + "services: {}\n"
			}
			return s
		})
		applyAndVerify(`- services["` + service + `"]`)
	})

	t.Run("contacts", func(t *testing.T) {
		address := os.Getenv("TAILDEF_SMOKE_CONTACT")
		if address == "" {
			t.Skip("TAILDEF_SMOKE_CONTACT is not set")
		}
		edit(config, func(s string) string {
			return regexp.MustCompile(`(?m)^  security: .*$`).ReplaceAllString(s, "  security: "+address)
		})
		// The new address must be readable before it is verified.
		applyAndVerify("~ contacts.security")
	})

	t.Run("another tailnet is refused", func(t *testing.T) {
		other := filepath.Join(work, "other.yaml")
		write(t, other, regexp.MustCompile(`(?m)^tailnet: .*$`).ReplaceAllString(read(t, config), "tailnet: taildef-smoke-does-not-exist.example.com"))
		want(1, "plan", "-f", other)
	})
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// replaceNumber sets an integer setting to a, or to b if it already is a.
func replaceNumber(config, key string, a, b int) string {
	re := regexp.MustCompile(key + `: (\d+)`)
	return re.ReplaceAllStringFunc(config, func(m string) string {
		if current, _ := strconv.Atoi(re.FindStringSubmatch(m)[1]); current == a {
			return fmt.Sprintf("%s: %d", key, b)
		}
		return fmt.Sprintf("%s: %d", key, a)
	})
}

// flipBool inverts a boolean setting.
func flipBool(config, key string) string {
	if strings.Contains(config, key+": true") {
		return strings.Replace(config, key+": true", key+": false", 1)
	}
	return strings.Replace(config, key+": false", key+": true", 1)
}

// setSection replaces one top-level section of the configuration.
func setSection(config, name, block string) string {
	re := regexp.MustCompile(`(?m)^` + name + `:.*\n(?:[ \t].*\n)*`)
	return re.ReplaceAllLiteralString(config, block)
}

// patchPolicy adds a member to a top-level object of the policy file, or an
// element to a top-level array when key is "-". It creates the container if
// the policy file has none.
func patchPolicy(t *testing.T, policy, container, key, value string) string {
	t.Helper()
	v, err := hujson.Parse([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	if v.Find("/"+container) == nil {
		empty := "{}"
		if key == "-" {
			empty = "[]"
		}
		if err := v.Patch([]byte(`[{"op": "add", "path": "/` + container + `", "value": ` + empty + `}]`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Patch([]byte(`[{"op": "add", "path": "/` + container + `/` + key + `", "value": ` + value + `}]`)); err != nil {
		t.Fatal(err)
	}
	return string(bytes.TrimSpace(v.Pack())) + "\n"
}
