package tailnet

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestServiceDifferences(t *testing.T) {
	base := Service{Name: "svc:web", Comment: "c", Ports: []string{"tcp:443", "tcp:80"}, Tags: []string{"tag:a"}, Other: map[string]json.RawMessage{"addrs": json.RawMessage(`["100.100.0.1"]`)}}
	for name, tc := range map[string]struct {
		other Service
		want  []string
	}{
		"equal":             {base, nil},
		"order and repeats": {Service{Name: "svc:web", Comment: "c", Ports: []string{"tcp:80", "tcp:443", "tcp:80"}, Tags: []string{"tag:a"}, Other: base.Other}, nil},
		"comment and tags":  {Service{Name: "svc:web", Ports: base.Ports, Tags: []string{"tag:b"}, Other: base.Other}, []string{"comment", "tags"}},
		"field value":       {Service{Name: "svc:web", Comment: "c", Ports: base.Ports, Tags: base.Tags, Other: map[string]json.RawMessage{"addrs": json.RawMessage(`[]`)}}, []string{"addrs"}},
		"field added":       {Service{Name: "svc:web", Comment: "c", Ports: base.Ports, Tags: base.Tags, Other: map[string]json.RawMessage{"addrs": base.Other["addrs"], "lastSeen": json.RawMessage(`1`)}}, []string{"lastSeen"}},
		"field removed":     {Service{Name: "svc:web", Comment: "c", Ports: base.Ports, Tags: base.Tags}, []string{"addrs"}},
	} {
		if got := base.Differences(tc.other); !slices.Equal(got, tc.want) {
			t.Errorf("%s: differences = %q, want %q", name, got, tc.want)
		}
	}
	// A missing list is an empty one.
	if got := (Service{Name: "svc:x"}).Differences(Service{Name: "svc:x", Ports: []string{}, Tags: []string{}}); len(got) != 0 {
		t.Errorf("nil and empty lists differ: %q", got)
	}
}
