package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/toqoz/taildef/internal/tailnet"
)

func TestParseDistinguishesOmittedFromEmpty(t *testing.T) {
	cfg, err := Parse([]byte(`
version: 1
tailnet: example.com
settings:
  httpsEnabled: false
dns:
  searchPaths: []
  splitDNS: {}
services: {}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy != nil || cfg.Contacts != nil {
		t.Errorf("omitted sections must be nil")
	}
	if s := cfg.Settings; s.HTTPSEnabled == nil || *s.HTTPSEnabled || s.DevicesApprovalOn != nil {
		t.Errorf("explicit false must be set and omitted settings nil: %+v", s)
	}
	if d := cfg.DNS; d.SearchPaths == nil || len(*d.SearchPaths) != 0 || d.Nameservers != nil || d.MagicDNS != nil {
		t.Errorf("explicit [] must be set and omitted lists nil: %+v", d)
	}
	if cfg.DNS.SplitDNS == nil || cfg.Services == nil {
		t.Errorf("explicit {} must be set")
	}
}

func TestParseReadsUnquotedScalarsAsTheTextWritten(t *testing.T) {
	cfg, err := Parse([]byte("version: 1\ntailnet: example.com\nservices:\n  svc:web:\n    comment: 3.10\n    ports: [tcp:443, 15, true]\n"))
	if err != nil {
		t.Fatal(err)
	}
	spec := (*cfg.Services)["svc:web"]
	if *spec.Comment != "3.10" || !slices.Equal(*spec.Ports, []string{"tcp:443", "15", "true"}) {
		t.Errorf("comment = %q, ports = %q", *spec.Comment, *spec.Ports)
	}
}

// The message for a tab is built from the wording of the YAML parser's errors.
// These cases fail when an update of the parser changes that wording.
func TestParseNamesTheLineOfATab(t *testing.T) {
	const head = "version: 1\ntailnet: example.com\n"
	const tab = "line %d: indent with spaces, not with tabs"
	for name, tc := range map[string]struct {
		in   string
		line int // 0: the error must not blame a tab
	}{
		"first key of a section":  {head + "dns:\n\tmagicDNS: true\n", 4},
		"second key of a section": {head + "dns:\n  magicDNS: true\n\tnameservers: []\n", 5},
		"after spaces":            {head + "dns:\n  magicDNS: true\n  \tnameservers: []\n", 5},
		"top-level key":           {head + "\tdns:\n", 3},
		"first line":              {"\tversion: 1\n", 1},
		"after blank lines":       {head + "dns:\n  magicDNS: true\n\n\n\tnameservers: []\n", 7},
		"after a comment":         {head + "dns:\n  magicDNS: true\n  # c\n\tnameservers: []\n", 6},
		"line of only a tab":      {head + "dns:\n  magicDNS: true\n\t\n", 5},
		"comment line":            {head + "dns:\n  magicDNS: true\n\t# c\n", 5},
		"list item":               {head + "dns:\n  splitDNS:\n    a.example.com:\n\t- 1.1.1.1\n", 6},
		"CRLF":                    {head + "dns:\r\n\tmagicDNS: true\r\n", 4},
		"block text":              {head + "services:\n  svc:web:\n    comment: |\n      a\n\tb\n", 7},
		"after a tab in a list":   {head + "dns:\n  nameservers: [\n\t\"1.1.1.1\"]\n\tservices: {}\n", 6},
		"valid tab, other error":  {head + "dns:\n  nameservers: [\n\t\"1.1.1.1\"]\nservices: [\n", 0},
		"valid tab, later error":  {head + "dns:\n  nameservers: [\n\t\"1.1.1.1\"]\n  magicDNS: [\n", 0},
		"other error, tab after":  {head + "dns: [\n\ta\n", 0},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil {
				t.Fatal("Parse succeeded")
			}
			if tc.line == 0 {
				if strings.Contains(err.Error(), "tabs") {
					t.Fatalf("error blames a tab: %v", err)
				}
				return
			}
			if want := fmt.Sprintf(tab, tc.line); err.Error() != want {
				t.Fatalf("error = %q, want %q", err, want)
			}
		})
	}
	for name, in := range map[string]string{
		"between key and value": head + "dns:\n  magicDNS:\ttrue\n",
		"inside a list":         head + "dns:\n  nameservers: [\n\t\"1.1.1.1\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in)); err != nil {
				t.Fatalf("Parse: %v", err)
			}
		})
	}
}

func TestParseReportsErrorsInAStableOrder(t *testing.T) {
	in := []byte("version: 1\ntailnet: example.com\ncontacts: {account: a, support: b, security: c}\nservices: {z: {}, y: {}, x: {}}\ndns:\n  splitDNS: {c.example.com: [], b.example.com: [], a.example.com: []}\n")
	_, first := Parse(in)
	if first == nil {
		t.Fatal("no error")
	}
	for range 20 {
		if _, err := Parse(in); err.Error() != first.Error() {
			t.Fatalf("the errors changed between runs:\n%v\n\n%v", first, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	const head = "version: 1\ntailnet: example.com\n"
	for name, tc := range map[string]struct{ in, want string }{
		"unknown key":        {head + "setings: {}\n", `the file has no key "setings"; its keys are contacts, dns, policy, prune, services, settings, tailnet, version`},
		"unknown nested key": {head + "dns:\n  magicDns: true\n", `line 4: dns has no key "magicDns"`},
		"duplicate key":      {head + "dns: {}\ndns: {}\n", "already defined"},
		"null section":       {head + "dns:\n", "null is not allowed"},
		"null field":         {head + "dns:\n  searchPaths: ~\n", "null is not allowed"},
		"null service":       {head + "services:\n  svc:web:\n", "null is not allowed"},
		"empty file":         {"", "the file is empty"},
		"only a comment":     {"# nothing yet\n", "the file is empty"},
		"nothing managed":    {head, "the file manages nothing"},
		"prune unknown":      {head + "prune: [dns]\nservices: {}\n", "unknown collection"},
		"prune twice":        {head + "prune: [services, services]\nservices: {}\n", "listed twice"},
		"prune no services":  {head + "prune: [services]\ndns: {}\n", "needs a services section"},
		"prune no split DNS": {head + "prune: [splitDNS]\ndns: {}\n", "needs dns.splitDNS"},
		"empty sections":     {head + "settings: {}\ndns: {}\ncontacts: {}\n", "the file manages nothing"},
		"fraction":           {head + "settings:\n  devicesKeyDurationDays: 90.8\n", "not a whole number"},
		"fraction version":   {"version: 1.0\ntailnet: example.com\ndns: {magicDNS: true}\n", "not a whole number"},
		"octal":              {head + "settings:\n  devicesKeyDurationDays: 030\n", "not a whole number in decimal"},
		"hexadecimal":        {head + "settings:\n  devicesKeyDurationDays: 0x5A\n", "not a whole number in decimal"},
		"yes for true":       {head + "settings:\n  devicesApprovalOn: yes\n", "write true or false"},
		"capital True":       {head + "dns:\n  magicDNS: True\n", "write true or false"},
		"quoted number":      {head + "settings:\n  devicesKeyDurationDays: \"90\"\n", "settings.devicesKeyDurationDays: must be a number, without quotes"},
		"list for text":      {head + "services:\n  svc:web:\n    comment: [a]\n", `services["svc:web"].comment: must be a single value`},
		"text for list":      {head + "dns:\n  nameservers: 1.1.1.1\n", "dns.nameservers: must be a list"},
		"text for section":   {head + "settings: on\n", "settings: must be a map of keys"},
		"tagged value":       {head + "services:\n  svc:web:\n    comment: !!binary aGVsbG8=\n", "the tag !!binary is not supported"},
		"tagged text":        {head + "services:\n  svc:web:\n    comment: !!str 123\n", "is not supported"},
		"negative timeout":   {head + "settings:\n  adminConsoleSessionTimeoutMinutes: -5\n", "adminConsoleSessionTimeoutMinutes: must be 0, which turns the timeout off, or at least 5"},
		"short timeout":      {head + "settings:\n  adminConsoleSessionTimeoutMinutes: 4\n", "or at least 5"},
		"empty nameserver":   {head + "dns:\n  splitDNS:\n    corp.example.com: [\"\"]\n", `dns.splitDNS["corp.example.com"][0]: must not be empty`},
		"huge number":        {head + "settings:\n  devicesKeyDurationDays: 99999999999999999999999\n", "is too large"},
		"wrong version":      {"version: 2\ntailnet: example.com\n", "version: must be 1"},
		"missing tailnet":    {"version: 1\n", "tailnet: must name the tailnet explicitly"},
		"default tailnet":    {"version: 1\ntailnet: \"-\"\n", "tailnet: must name the tailnet explicitly"},
		"service name":       {head + "services:\n  web: {}\n", "svc:<name>"},
		"service tag":        {head + "services:\n  svc:web:\n    tags: [web]\n", "tag:<name>"},
		"empty split DNS":    {head + "dns:\n  splitDNS:\n    corp.example.com: []\n", "at least one nameserver"},
		"contact":            {head + "contacts:\n  account: nobody\n", "must be an email address"},
		"second document":    {head + "---\nservices: {}\n", "exactly one YAML document"},
		"binary key":         {head + "services:\n  svc:web: {ports: [\"tcp:443\"]}\n  !!binary c3ZjOndlYg==: {}\n", "keys must be strings"},
		"numeric key":        {head + "dns:\n  splitDNS:\n    1.5: [\"10.0.0.53\"]\n", "keys must be strings"},
		"merge key":          {head + "dns:\n  <<: {magicDNS: true}\n", "merge keys (<<) are not supported"},
		"misplaced key":      {head + "settings:\n  magicDNS: true\n", `settings has no key "magicDNS"; the key belongs under dns`},
		"wrong type":         {head + "settings:\n  httpsEnabled: 3\n", "write true or false"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestLoadPolicy(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	path := write("conf/tailnet.yaml", "version: 1\ntailnet: example.com\npolicy: ../policy.hujson\n")

	// A missing policy file is an error, never an empty policy.
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "policy:") {
		t.Errorf("missing policy file: error = %v", err)
	}

	// The path is relative to the configuration file, not the working directory.
	write("policy.hujson", "// comment\n{\"grants\": [],}\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PolicyHuJSON != "// comment\n{\"grants\": [],}\n" {
		t.Errorf("policy was not read verbatim: %q", cfg.PolicyHuJSON)
	}

	write("policy.hujson", "{")
	if _, err := Load(path); err == nil {
		t.Errorf("invalid HuJSON was accepted")
	}
}

// Marshal writes its own copies of two types. A key that is added to the
// original and not to the copy would be read and never written.
func TestMarshalWritesEveryKey(t *testing.T) {
	keys := func(typ reflect.Type) []string {
		var out []string
		for i := range typ.NumField() {
			if tag := typ.Field(i).Tag.Get("yaml"); tag != "-" {
				out = append(out, tag)
			}
		}
		return out
	}
	for _, pair := range [][2]reflect.Type{
		{reflect.TypeFor[Config](), reflect.TypeFor[file]()},
		{reflect.TypeFor[tailnet.ServiceSpec](), reflect.TypeFor[fileService]()},
	} {
		if want, got := keys(pair[0]), keys(pair[1]); !slices.Equal(got, want) {
			t.Errorf("%v is written with the keys %q, want %q", pair[0], got, want)
		}
	}
}
