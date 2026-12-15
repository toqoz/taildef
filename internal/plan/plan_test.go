package plan

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
)

func TestBuildSettingsPatchesOnlyChangedManagedFields(t *testing.T) {
	cfg := &config.Config{Settings: &tailnet.Settings{
		HTTPSEnabled:           new(false),
		DevicesKeyDurationDays: new(90),
		UsersApprovalOn:        new(true),
	}}
	state := State{Settings: &tailnet.Settings{
		HTTPSEnabled:           new(false),
		DevicesKeyDurationDays: new(180),
		UsersApprovalOn:        new(true),
		DevicesApprovalOn:      new(true),
	}}
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	want := []op{settingsUpdate{
		Patch:   tailnet.Settings{DevicesKeyDurationDays: new(90)},
		Changes: []fieldChange{{Name: "devicesKeyDurationDays", Old: "180", New: "90"}},
	}}
	if !reflect.DeepEqual(p.ops, want) {
		t.Errorf("ops = %+v, want %+v", p.ops, want)
	}
}

func TestDiffSettingsCoversEveryField(t *testing.T) {
	typ := reflect.TypeFor[tailnet.Settings]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")

		// Only this field is managed, and it differs from the tailnet.
		changed := reflect.New(field.Type.Elem())
		switch changed.Elem().Kind() {
		case reflect.Bool:
			changed.Elem().SetBool(true)
		case reflect.Int:
			changed.Elem().SetInt(1)
		case reflect.String:
			changed.Elem().SetString("changed")
		default:
			t.Fatalf("%s: this test cannot make a %s differ", name, field.Type)
		}
		var want, have tailnet.Settings
		reflect.ValueOf(&want).Elem().Field(i).Set(changed)
		reflect.ValueOf(&have).Elem().Field(i).Set(reflect.New(field.Type.Elem()))

		op, err := diffSettings(want, have)
		if err != nil {
			t.Fatal(err)
		}
		if len(op.Changes) != 1 || op.Changes[0].Name != name {
			t.Errorf("%s: changes = %+v, want this field alone; diffSettings must list every field of Settings", name, op.Changes)
		}
		if reflect.ValueOf(op.Patch).Field(i).IsNil() {
			t.Errorf("%s: the change is not in the patch", name)
		}
	}
}

func TestDiffServicesCoversEveryField(t *testing.T) {
	typ := reflect.TypeFor[tailnet.ServiceSpec]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")

		// Only this field is declared, and it differs from the tailnet.
		changed := reflect.New(field.Type.Elem())
		switch v := changed.Interface().(type) {
		case *string:
			*v = "changed"
		case *[]string:
			*v = []string{"changed"}
		default:
			t.Fatalf("%s: this test cannot make a %s differ", name, field.Type)
		}
		var spec tailnet.ServiceSpec
		reflect.ValueOf(&spec).Elem().Field(i).Set(changed)

		cfg := &config.Config{Services: new(map[string]tailnet.ServiceSpec{"svc:web": spec})}
		p, err := Build(cfg, State{Services: new([]tailnet.Service{{Name: "svc:web"}})})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.ops) != 1 {
			t.Fatalf("%s: ops = %+v, want one update; diffServices must compare every field of ServiceSpec", name, p.ops)
		}
		put, ok := p.ops[0].(servicePut)
		if !ok {
			t.Fatalf("%s: op = %T", name, p.ops[0])
		}
		if got := put.New.Differences(tailnet.Service{Name: "svc:web"}); len(got) != 1 || got[0] != name {
			t.Errorf("%s: the update changes %q, want this field alone", name, got)
		}
	}
}

func TestBuildFailsOnUnknownCurrentValue(t *testing.T) {
	cfg := &config.Config{Settings: &tailnet.Settings{RouteSelection: new("regional-routing")}}
	if _, err := Build(cfg, State{Settings: &tailnet.Settings{}}); err == nil || !strings.Contains(err.Error(), "routeSelection") {
		t.Errorf("error = %v, want the unknown field named", err)
	}
	if _, err := Build(cfg, State{}); err == nil {
		t.Errorf("a managed section missing from the state was accepted")
	}
}

func TestBuildListOrder(t *testing.T) {
	cfg := &config.Config{
		DNS: &tailnet.DNS{SearchPaths: new([]string{"a.example.com", "b.example.com"})},
		Services: new(map[string]tailnet.ServiceSpec{
			"svc:web": {Ports: new([]string{"tcp:80", "tcp:443"}), Tags: new([]string{"tag:b", "tag:a"})},
		}),
	}
	state := State{
		DNS: &tailnet.DNS{SearchPaths: new([]string{"b.example.com", "a.example.com"})},
		Services: new([]tailnet.Service{
			{Name: "svc:web", Ports: []string{"tcp:443", "tcp:80"}, Tags: []string{"tag:a", "tag:b"}},
		}),
	}
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	// Search path order is significant; port and tag order is not.
	if len(p.ops) != 1 {
		t.Fatalf("ops = %+v, want only the search path update", p.ops)
	}
	if _, ok := p.ops[0].(searchPathsUpdate); !ok {
		t.Errorf("op = %T, want searchPathsUpdate", p.ops[0])
	}
}

func TestBuildPrunesOnlyWhenAsked(t *testing.T) {
	state := State{
		DNS: &tailnet.DNS{SplitDNS: new(map[string][]string{
			"kept.example.com":  {"10.0.0.1"},
			"other.example.com": {"10.0.0.2"},
		})},
		Services: new([]tailnet.Service{
			{Name: "svc:declared", Ports: []string{"tcp:443"}, Other: map[string]json.RawMessage{"future": json.RawMessage(`{"a":1}`)}},
			{Name: "svc:other"},
		}),
	}
	cfg := &config.Config{
		DNS: &tailnet.DNS{SplitDNS: new(map[string][]string{"kept.example.com": {"10.0.0.1"}})},
		Services: new(map[string]tailnet.ServiceSpec{
			"svc:declared": {Ports: new([]string{"tcp:8443"})},
		}),
	}

	// Without prune, what the file does not declare is left alone.
	p, err := Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ops) != 1 {
		t.Fatalf("ops = %+v, want only the service update", p.ops)
	}
	put := p.ops[0].(servicePut)
	if string(put.New.Other["future"]) != `{"a":1}` {
		t.Errorf("other fields = %v, want them written back unchanged", put.New.Other)
	}

	cfg.Prune = []string{config.PruneSplitDNS, config.PruneServices}
	p, err = Build(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ops) != 3 {
		t.Fatalf("ops = %+v, want a split DNS update, a service update and a delete", p.ops)
	}
	if split := p.ops[0].(splitDNSUpdate); !reflect.DeepEqual(split.Patch, map[string][]string{"other.example.com": nil}) {
		t.Errorf("split DNS patch = %v, want only the undeclared domain removed", split.Patch)
	}
	if del := p.ops[2].(serviceDelete); del.Old.Name != "svc:other" {
		t.Errorf("deleted %q, want the undeclared service", del.Old.Name)
	}

	// Without a section, nothing is touched.
	p, err = Build(&config.Config{}, state)
	if err != nil || !p.Empty() {
		t.Errorf("unmanaged sections: plan = %+v, err = %v", p, err)
	}
}

func TestPlanEqualDoesNotDependOnHowAServiceWasRead(t *testing.T) {
	read := func(ports []string, tags []string) Plan {
		old := tailnet.Service{Name: "svc:web", Ports: ports, Tags: tags}
		next := old
		next.Comment = "front door"
		return Plan{ops: []op{servicePut{Old: &old, New: next}, serviceDelete{Old: tailnet.Service{Name: "svc:old", Tags: tags}}}}
	}
	a := read([]string{"tcp:443", "tcp:80"}, nil)
	b := read([]string{"tcp:80", "tcp:443"}, []string{})
	if !a.Equal(b) {
		t.Errorf("plans for the same services differ")
	}
	if c := read([]string{"tcp:443"}, nil); a.Equal(c) {
		t.Errorf("plans for different services are equal")
	}
}

func TestPlanSaysWhenAPolicyDiffIsShownWhole(t *testing.T) {
	small := Plan{ops: []op{policyUpdate{Old: "{\n\t\"a\": 1,\n}\n", New: "{\n\t\"a\": 2,\n}\n"}}}
	if out := small.Render(); strings.Contains(out, "too large") {
		t.Errorf("a small diff carries the note:\n%s", out)
	}
	large := Plan{ops: []op{policyUpdate{Old: lines(5000, "a "), New: lines(5000, "b ")}}}
	if out := large.Render(); !strings.Contains(out, "note: the changed part is too large to compare line by line") {
		t.Errorf("the plan does not say why everything is shown as replaced:\n%.300s", out)
	}
}

// diffLines is unifiedDiff without the report of how it compared.
func diffLines(a, b string, context int) []string {
	lines, _ := unifiedDiff(a, b, context)
	return lines
}

func TestUnifiedDiff(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n"
	b := "1\n2\n3\n4\nfive\n6\n7\n8\n9\nten\n"
	got := strings.Join(diffLines(a, b, 1), "\n")
	want := "@@ -4 +4 @@\n  4\n- 5\n+ five\n  6\n@@ -9 +9 @@\n  9\n+ ten"
	if got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
	// A missing final newline is a visible difference.
	if d := strings.Join(diffLines("{}\n", "{}", 0), "\n"); d != "@@ -1 +1 @@\n- {}\n+ {}  <- no newline at end of file" {
		t.Errorf("diff of a removed final newline = %q", d)
	}
	// The marker is not part of the compared text.
	if d := diffLines("x  <- no newline at end of file\n", "x", 0); len(d) != 3 {
		t.Errorf("diff = %q, want the two lines shown as different", d)
	}
	if d := diffLines(a, a, 3); len(d) != 0 {
		t.Errorf("diff of equal inputs = %q", d)
	}
}

// lines returns n numbered lines that start with prefix.
func lines(n int, prefix string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(prefix + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

func TestUnifiedDiffOfLargeInputsIsBounded(t *testing.T) {
	// A small edit in a large file aligns only the changed region.
	big := lines(50000, "line ")
	got := diffLines(big, strings.Replace(big, "line 25000\n", "changed\n", 1), 1)
	want := []string{"@@ -25000 +25000 @@", "  line 24999", "- line 25000", "+ changed", "  line 25001"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	// Two unrelated large files are shown as replaced, without a table.
	if _, whole := unifiedDiff(lines(5000, "a "), lines(5000, "b "), 0); !whole {
		t.Errorf("a part too large to align was not reported as shown whole")
	}
	if _, whole := unifiedDiff("a\nb\n", "a\nc\n", 0); whole {
		t.Errorf("a small diff was reported as shown whole")
	}
	if got := diffLines(lines(5000, "a "), lines(5000, "b "), 0); len(got) != 10001 {
		t.Errorf("diff has %d lines, want 10001", len(got))
	}
}
