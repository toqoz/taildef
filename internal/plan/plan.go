// Package plan compares a configuration with the current state of a tailnet
// and carries out the resulting operations.
package plan

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/tailscale/hujson"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
)

// State is the current state of the sections a configuration manages. A nil
// section was not read.
type State struct {
	Policy   *tailnet.Policy
	Settings *tailnet.Settings
	DNS      *tailnet.DNS
	Contacts *tailnet.Contacts
	Services *[]tailnet.Service
}

// Plan is the ordered list of operations that bring a tailnet to its
// configuration.
type Plan struct {
	Ops []Op
	// Notices are observations that need no operation, such as services
	// that exist but are neither declared nor owned by taildef.
	Notices []string
}

// Empty reports whether the tailnet already matches the configuration.
func (p Plan) Empty() bool { return len(p.Ops) == 0 }

// FieldChange is one changed scalar field.
type FieldChange struct {
	Name     string
	Old, New string
}

// Op is one write to the API. The concrete types below are the full set.
type Op interface {
	// Target names what the operation changes, for display.
	Target() string
}

type (
	// PolicyUpdate replaces the policy file. Old and ETag are the version
	// the plan was computed from.
	PolicyUpdate struct {
		Old, New string
		ETag     string
	}
	// SettingsUpdate changes the settings set in Patch.
	SettingsUpdate struct {
		Patch   tailnet.Settings
		Changes []FieldChange
	}
	MagicDNSUpdate    struct{ Old, New bool }
	NameserversUpdate struct{ Old, New []string }
	SearchPathsUpdate struct{ Old, New []string }
	// SplitDNSUpdate sets the domains in Patch. A nil list removes the
	// domain.
	SplitDNSUpdate struct {
		Old   map[string][]string
		Patch map[string][]string
	}
	ContactUpdate struct{ Kind, Old, New string }
	// ServicePut creates the service when Old is nil and updates it
	// otherwise. New is the complete object to store.
	ServicePut struct {
		Old *tailnet.Service
		New tailnet.Service
	}
	ServiceDelete struct{ Name string }
)

func (PolicyUpdate) Target() string      { return "policy" }
func (SettingsUpdate) Target() string    { return "settings" }
func (MagicDNSUpdate) Target() string    { return "dns.magicDNS" }
func (NameserversUpdate) Target() string { return "dns.nameservers" }
func (SearchPathsUpdate) Target() string { return "dns.searchPaths" }
func (SplitDNSUpdate) Target() string    { return "dns.splitDNS" }
func (o ContactUpdate) Target() string   { return "contacts." + o.Kind }
func (o ServicePut) Target() string      { return fmt.Sprintf("services[%q]", o.New.Name) }
func (o ServiceDelete) Target() string   { return fmt.Sprintf("services[%q]", o.Name) }

// Build computes the operations needed to make state match cfg. It is pure:
// it reads nothing but its arguments. Every section cfg manages must be
// present in state.
func Build(cfg *config.Config, state State) (Plan, error) {
	var p Plan

	// The policy goes first: later operations may refer to tags it defines.
	if cfg.Policy != nil {
		if state.Policy == nil {
			return Plan{}, fmt.Errorf("policy: current state was not read")
		}
		if !policyEqual(cfg.PolicyHuJSON, state.Policy.HuJSON) {
			p.Ops = append(p.Ops, PolicyUpdate{Old: state.Policy.HuJSON, New: cfg.PolicyHuJSON, ETag: state.Policy.ETag})
		}
	}

	if cfg.Settings != nil {
		if state.Settings == nil {
			return Plan{}, fmt.Errorf("settings: current state was not read")
		}
		op, err := diffSettings(*cfg.Settings, *state.Settings)
		if err != nil {
			return Plan{}, err
		}
		if len(op.Changes) > 0 {
			p.Ops = append(p.Ops, op)
		}
	}

	if cfg.DNS != nil {
		if state.DNS == nil {
			return Plan{}, fmt.Errorf("dns: current state was not read")
		}
		p.Ops = append(p.Ops, diffDNS(*cfg.DNS, *state.DNS)...)
	}

	if cfg.Contacts != nil {
		if state.Contacts == nil {
			return Plan{}, fmt.Errorf("contacts: current state was not read")
		}
		want, have := *cfg.Contacts, *state.Contacts
		for _, c := range []struct {
			kind       string
			want, have *string
		}{
			{"account", want.Account, have.Account},
			{"support", want.Support, have.Support},
			{"security", want.Security, have.Security},
		} {
			if c.want != nil && *c.want != deref(c.have) {
				p.Ops = append(p.Ops, ContactUpdate{Kind: c.kind, Old: deref(c.have), New: *c.want})
			}
		}
	}

	if cfg.Services != nil {
		if state.Services == nil {
			return Plan{}, fmt.Errorf("services: current state was not read")
		}
		ops, notices := diffServices(*cfg.Services, *state.Services)
		p.Ops = append(p.Ops, ops...)
		p.Notices = append(p.Notices, notices...)
	}

	return p, nil
}

// policyEqual ignores whitespace between tokens and trailing commas, so
// that reformatting on either side does not produce a permanent diff.
// Comments are compared.
func policyEqual(a, b string) bool {
	return canonicalPolicy(a) == canonicalPolicy(b)
}

// canonicalPolicy returns the policy with every piece of whitespace between
// tokens removed, or the input itself when it cannot be parsed.
func canonicalPolicy(s string) string {
	v, err := hujson.Parse([]byte(s))
	if err != nil {
		return s
	}
	stripWhitespace(&v)
	return string(v.Pack())
}

func stripWhitespace(v *hujson.Value) {
	v.BeforeExtra = commentsOnly(v.BeforeExtra)
	v.AfterExtra = commentsOnly(v.AfterExtra)
	switch c := v.Value.(type) {
	case *hujson.Object:
		for i := range c.Members {
			stripWhitespace(&c.Members[i].Name)
			stripWhitespace(&c.Members[i].Value)
		}
		c.AfterExtra = commentsOnly(c.AfterExtra)
	case *hujson.Array:
		for i := range c.Elements {
			stripWhitespace(&c.Elements[i])
		}
		c.AfterExtra = commentsOnly(c.AfterExtra)
	}
}

// commentsOnly returns the comments of the whitespace and comments between
// two tokens, or nil when there are none.
func commentsOnly(extra hujson.Extra) hujson.Extra {
	var out hujson.Extra
	for len(extra) > 0 {
		switch {
		case bytes.HasPrefix(extra, []byte("//")):
			line, rest, _ := bytes.Cut(extra, []byte("\n"))
			out = append(append(out, bytes.TrimRight(line, " \t\r")...), '\n')
			extra = rest
		case bytes.HasPrefix(extra, []byte("/*")):
			end := bytes.Index(extra, []byte("*/")) + 2
			out = append(out, extra[:end]...)
			extra = extra[end:]
		default:
			extra = extra[1:]
		}
	}
	return out
}

// formatPolicy returns the policy in standard formatting for display, or
// the input itself when it cannot be parsed.
func formatPolicy(s string) string {
	v, err := hujson.Parse([]byte(s))
	if err != nil {
		return s
	}
	v.Format()
	return string(v.Pack())
}

func diffSettings(want, have tailnet.Settings) (SettingsUpdate, error) {
	var op SettingsUpdate
	p := &op.Patch
	err := errors.Join(
		diffSetting(&op, "aclsExternallyManagedOn", want.ACLsExternallyManagedOn, have.ACLsExternallyManagedOn, &p.ACLsExternallyManagedOn),
		diffSetting(&op, "aclsExternalLink", want.ACLsExternalLink, have.ACLsExternalLink, &p.ACLsExternalLink),
		diffSetting(&op, "devicesApprovalOn", want.DevicesApprovalOn, have.DevicesApprovalOn, &p.DevicesApprovalOn),
		diffSetting(&op, "devicesAutoUpdatesOn", want.DevicesAutoUpdatesOn, have.DevicesAutoUpdatesOn, &p.DevicesAutoUpdatesOn),
		diffSetting(&op, "devicesKeyDurationDays", want.DevicesKeyDurationDays, have.DevicesKeyDurationDays, &p.DevicesKeyDurationDays),
		diffSetting(&op, "usersApprovalOn", want.UsersApprovalOn, have.UsersApprovalOn, &p.UsersApprovalOn),
		diffSetting(&op, "usersRoleAllowedToJoinExternalTailnets", want.UsersRoleAllowedToJoinExternalTailnets, have.UsersRoleAllowedToJoinExternalTailnets, &p.UsersRoleAllowedToJoinExternalTailnets),
		diffSetting(&op, "networkFlowLoggingOn", want.NetworkFlowLoggingOn, have.NetworkFlowLoggingOn, &p.NetworkFlowLoggingOn),
		diffSetting(&op, "postureIdentityCollectionOn", want.PostureIdentityCollectionOn, have.PostureIdentityCollectionOn, &p.PostureIdentityCollectionOn),
		diffSetting(&op, "httpsEnabled", want.HTTPSEnabled, have.HTTPSEnabled, &p.HTTPSEnabled),
		diffSetting(&op, "routeSelection", want.RouteSelection, have.RouteSelection, &p.RouteSelection),
	)
	return op, err
}

// diffSetting records a change to one managed setting. An unknown current
// value is an error instead of a diff: a value that cannot be compared
// cannot be shown for review either.
func diffSetting[T comparable](op *SettingsUpdate, name string, want, have *T, patch **T) error {
	switch {
	case want == nil:
	case have == nil:
		return fmt.Errorf("settings.%s: current value is unknown", name)
	case *want != *have:
		*patch = want
		op.Changes = append(op.Changes, FieldChange{Name: name, Old: fmt.Sprint(*have), New: fmt.Sprint(*want)})
	}
	return nil
}

func diffDNS(want, have tailnet.DNS) []Op {
	var ops []Op
	// Nameservers go before MagicDNS, which depends on them.
	if want.Nameservers != nil && !slices.Equal(*want.Nameservers, derefSlice(have.Nameservers)) {
		ops = append(ops, NameserversUpdate{Old: derefSlice(have.Nameservers), New: *want.Nameservers})
	}
	if want.MagicDNS != nil && *want.MagicDNS != deref(have.MagicDNS) {
		ops = append(ops, MagicDNSUpdate{Old: deref(have.MagicDNS), New: *want.MagicDNS})
	}
	// Search paths are ordered: resolvers try them in sequence.
	if want.SearchPaths != nil && !slices.Equal(*want.SearchPaths, derefSlice(have.SearchPaths)) {
		ops = append(ops, SearchPathsUpdate{Old: derefSlice(have.SearchPaths), New: *want.SearchPaths})
	}
	if want.SplitDNS != nil {
		current := map[string][]string{}
		if have.SplitDNS != nil {
			current = *have.SplitDNS
		}
		patch := map[string][]string{}
		for domain, servers := range *want.SplitDNS {
			if cur, ok := current[domain]; !ok || !slices.Equal(servers, cur) {
				patch[domain] = servers
			}
		}
		for domain := range current {
			if _, ok := (*want.SplitDNS)[domain]; !ok {
				patch[domain] = nil
			}
		}
		if len(patch) > 0 {
			ops = append(ops, SplitDNSUpdate{Old: current, Patch: patch})
		}
	}
	return ops
}

func diffServices(want map[string]tailnet.ServiceSpec, have []tailnet.Service) ([]Op, []string) {
	var puts, deletes []Op
	var notices []string

	current := map[string]tailnet.Service{}
	for _, svc := range have {
		current[svc.Name] = svc
	}

	for _, name := range slices.Sorted(maps.Keys(want)) {
		spec := want[name]
		cur, exists := current[name]
		next := cur
		next.Name = name
		changed := !exists
		// Ports and tags are sets: the API does not preserve their order.
		if spec.Ports != nil && !sameSet(*spec.Ports, cur.Ports) {
			next.Ports, changed = *spec.Ports, true
		}
		if spec.Tags != nil && !sameSet(*spec.Tags, cur.Tags) {
			next.Tags, changed = *spec.Tags, true
		}
		if spec.Comment != nil && *spec.Comment != cur.Comment {
			next.Comment, changed = *spec.Comment, true
		}
		if !changed {
			continue
		}
		// Every write claims the service, so that removing it from the
		// configuration later deletes it. A declared service that already
		// matches is left unmarked: claiming it would be a diff of its own.
		next.Annotations = maps.Clone(cur.Annotations)
		if next.Annotations == nil {
			next.Annotations = map[string]string{}
		}
		next.Annotations[tailnet.ManagedAnnotation] = tailnet.ManagedAnnotationValue
		put := ServicePut{New: next}
		if exists {
			put.Old = &cur
		}
		puts = append(puts, put)
	}

	names := slices.Sorted(maps.Keys(current))
	for _, name := range names {
		if _, declared := want[name]; declared {
			continue
		}
		if current[name].Managed() {
			deletes = append(deletes, ServiceDelete{Name: name})
		} else {
			notices = append(notices, fmt.Sprintf("services[%q] exists but is not declared and was not written by taildef; it is left alone", name))
		}
	}
	return append(puts, deletes...), notices
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	sort.Strings(a)
	sort.Strings(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

func derefSlice(p *[]string) []string {
	if p == nil {
		return nil
	}
	return *p
}
