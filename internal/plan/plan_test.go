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

func TestBuildServiceOwnership(t *testing.T) {
	owned := map[string]string{tailnet.ManagedAnnotation: tailnet.ManagedAnnotationValue}
	state := State{Services: ptr([]tailnet.Service{
		{Name: "svc:declared", Ports: []string{"tcp:443"}, Annotations: map[string]string{"other": "kept"}},
		{Name: "svc:owned", Annotations: owned},
		{Name: "svc:foreign"},
	})}
	cfg := &config.Config{Services: ptr(map[string]tailnet.ServiceSpec{
		"svc:declared": {Ports: ptr([]string{"tcp:8443"})},
	})}
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Ops) != 2 {
		t.Fatalf("ops = %+v, want one update and one delete", p.Ops)
	}
	put := p.Ops[0].(ServicePut)
	wantAnnotations := map[string]string{"other": "kept", tailnet.ManagedAnnotation: tailnet.ManagedAnnotationValue}
	if !reflect.DeepEqual(put.New.Annotations, wantAnnotations) {
		t.Errorf("annotations = %v, want %v", put.New.Annotations, wantAnnotations)
	}
	if (*state.Services)[0].Annotations[tailnet.ManagedAnnotation] != "" {
		t.Errorf("Build modified its input")
	}
	if del := p.Ops[1].(ServiceDelete); del.Old.Name != "svc:owned" {
		t.Errorf("deleted %q, want only the owned service", del.Old.Name)
	}
	if len(p.Notices) != 1 || !strings.Contains(p.Notices[0], "svc:foreign") {
		t.Errorf("notices = %v, want the foreign service reported", p.Notices)
	}

	// Without a services section, nothing is touched or reported.
	p, err = Build(&config.Config{}, state)
	if err != nil || !p.Empty() || len(p.Notices) != 0 {
		t.Errorf("unmanaged services: plan = %+v, err = %v", p, err)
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
