package plan

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
)

func ptr[T any](v T) *T { return &v }

func TestBuildSettingsPatchesOnlyChangedManagedFields(t *testing.T) {
	cfg := &config.Config{Settings: &tailnet.Settings{
		HTTPSEnabled:           ptr(false),
		DevicesKeyDurationDays: ptr(90),
		UsersApprovalOn:        ptr(true),
	}}
	state := State{Settings: &tailnet.Settings{
		HTTPSEnabled:           ptr(false),
		DevicesKeyDurationDays: ptr(180),
		UsersApprovalOn:        ptr(true),
		DevicesApprovalOn:      ptr(true),
	}}
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	want := []Op{SettingsUpdate{
		Patch:   tailnet.Settings{DevicesKeyDurationDays: ptr(90)},
		Changes: []FieldChange{{Name: "devicesKeyDurationDays", Old: "180", New: "90"}},
	}}
	if !reflect.DeepEqual(p.Ops, want) {
		t.Errorf("ops = %+v, want %+v", p.Ops, want)
	}
}

func TestBuildFailsOnUnknownCurrentValue(t *testing.T) {
	cfg := &config.Config{Settings: &tailnet.Settings{RouteSelection: ptr("regional-routing")}}
	if _, err := Build(cfg, State{Settings: &tailnet.Settings{}}); err == nil || !strings.Contains(err.Error(), "routeSelection") {
		t.Errorf("error = %v, want the unknown field named", err)
	}
	if _, err := Build(cfg, State{}); err == nil {
		t.Errorf("a managed section missing from the state was accepted")
	}
}

func TestBuildListOrder(t *testing.T) {
	cfg := &config.Config{
		DNS: &tailnet.DNS{SearchPaths: ptr([]string{"a.example.com", "b.example.com"})},
		Services: ptr(map[string]tailnet.ServiceSpec{
			"svc:web": {Ports: ptr([]string{"tcp:80", "tcp:443"}), Tags: ptr([]string{"tag:b", "tag:a"})},
		}),
	}
	state := State{
		DNS: &tailnet.DNS{SearchPaths: ptr([]string{"b.example.com", "a.example.com"})},
		Services: ptr([]tailnet.Service{
			{Name: "svc:web", Ports: []string{"tcp:443", "tcp:80"}, Tags: []string{"tag:a", "tag:b"}},
		}),
	}
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	// Search path order is significant; port and tag order is not.
	if len(p.Ops) != 1 {
		t.Fatalf("ops = %+v, want only the search path update", p.Ops)
	}
	if _, ok := p.Ops[0].(SearchPathsUpdate); !ok {
		t.Errorf("op = %T, want SearchPathsUpdate", p.Ops[0])
	}
}

func TestBuildPrunesOnlyWhenAsked(t *testing.T) {
	state := State{
		DNS: &tailnet.DNS{SplitDNS: ptr(map[string][]string{
			"kept.example.com":  {"10.0.0.1"},
			"other.example.com": {"10.0.0.2"},
		})},
		Services: ptr([]tailnet.Service{
			{Name: "svc:declared", Ports: []string{"tcp:443"}, Annotations: map[string]string{"other": "kept"}},
			{Name: "svc:other"},
		}),
	}
	cfg := &config.Config{
		DNS: &tailnet.DNS{SplitDNS: ptr(map[string][]string{"kept.example.com": {"10.0.0.1"}})},
		Services: ptr(map[string]tailnet.ServiceSpec{
			"svc:declared": {Ports: ptr([]string{"tcp:8443"})},
		}),
	}

	// Without prune, what the file does not declare is left alone.
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Ops) != 1 {
		t.Fatalf("ops = %+v, want only the service update", p.Ops)
	}
	put := p.Ops[0].(ServicePut)
	if want := map[string]string{"other": "kept"}; !reflect.DeepEqual(put.New.Annotations, want) {
		t.Errorf("annotations = %v, want %v written back unchanged", put.New.Annotations, want)
	}

	cfg.Prune = []string{config.PruneSplitDNS, config.PruneServices}
	p, err = Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Ops) != 3 {
		t.Fatalf("ops = %+v, want a split DNS update, a service update and a delete", p.Ops)
	}
	if split := p.Ops[0].(SplitDNSUpdate); !reflect.DeepEqual(split.Patch, map[string][]string{"other.example.com": nil}) {
		t.Errorf("split DNS patch = %v, want only the undeclared domain removed", split.Patch)
	}
	if del := p.Ops[2].(ServiceDelete); del.Old.Name != "svc:other" {
		t.Errorf("deleted %q, want the undeclared service", del.Old.Name)
	}

	// Without a section, nothing is touched.
	p, err = Build(&config.Config{}, state)
	if err != nil || !p.Empty() {
		t.Errorf("unmanaged sections: plan = %+v, err = %v", p, err)
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n"
	b := "1\n2\n3\n4\nfive\n6\n7\n8\n9\nten\n"
	got := strings.Join(unifiedDiff(a, b, 1), "\n")
	want := "@@ -4 +4 @@\n  4\n- 5\n+ five\n  6\n@@ -9 +9 @@\n  9\n+ ten"
	if got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
	// A missing final newline is a visible difference.
	if d := strings.Join(unifiedDiff("{}\n", "{}", 0), "\n"); d != "@@ -1 +1 @@\n- {}\n+ {}  <- no newline at end of file" {
		t.Errorf("diff of a removed final newline = %q", d)
	}
	// The marker is not part of the compared text.
	if d := unifiedDiff("x  <- no newline at end of file\n", "x", 0); len(d) != 3 {
		t.Errorf("diff = %q, want the two lines shown as different", d)
	}
	if d := unifiedDiff(a, a, 3); len(d) != 0 {
		t.Errorf("diff of equal inputs = %q", d)
	}
}

func TestUnifiedDiffOfLargeInputsIsBounded(t *testing.T) {
	lines := func(n int, prefix string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(prefix + strconv.Itoa(i) + "\n")
		}
		return b.String()
	}
	// A small edit in a large file aligns only the changed region.
	big := lines(50000, "line ")
	got := unifiedDiff(big, strings.Replace(big, "line 25000\n", "changed\n", 1), 1)
	want := []string{"@@ -25000 +25000 @@", "  line 24999", "- line 25000", "+ changed", "  line 25001"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	// Two unrelated large files are shown as replaced, without a table.
	if got := unifiedDiff(lines(5000, "a "), lines(5000, "b "), 0); len(got) != 10001 {
		t.Errorf("diff has %d lines, want 10001", len(got))
	}
}
