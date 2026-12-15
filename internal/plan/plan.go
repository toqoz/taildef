// Package plan compares a configuration with the current state of a tailnet
// and carries out the resulting operations.
package plan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

// State is the current state of the sections a configuration manages. A nil
// section was not read.
type State struct {
	Policy   *tailnet.Policy
	Settings *tailnet.Settings
	DNS      *tailnet.DNS
	Contacts *tailnet.Contacts
	// PendingContacts are the contacts whose address is not verified yet.
	PendingContacts []tailnet.PendingContact
	Services        *[]tailnet.Service
}

// Plan is the ordered list of operations that bring a tailnet to its
// configuration.
type Plan struct {
	ops []op
	// notes say what a reader of the plan could otherwise get wrong. They
	// are not part of what Equal compares.
	notes []string
}

// Equal reports whether both plans make the same changes to the same state.
// Apply uses it to notice that the tailnet moved while the plan was shown.
func (p Plan) Equal(other Plan) bool {
	return slices.EqualFunc(p.ops, other.ops, sameOp)
}

// sameOp compares two operations. Services are compared by what makes two
// services the same, so that the answer does not depend on the form in which
// each was read. The other operations hold plain values.
func sameOp(a, b op) bool {
	sameService := func(a, b *tailnet.Service) bool {
		if a == nil || b == nil {
			return a == b
		}
		return len(a.Differences(*b)) == 0
	}
	switch a := a.(type) {
	case servicePut:
		b, ok := b.(servicePut)
		return ok && sameService(a.Old, b.Old) && sameService(&a.New, &b.New)
	case serviceDelete:
		b, ok := b.(serviceDelete)
		return ok && sameService(&a.Old, &b.Old)
	}
	return reflect.DeepEqual(a, b)
}

// Notes returns what the plan says beside its changes.
func (p Plan) Notes() []string { return p.notes }

// Empty reports whether the tailnet already matches everything the
// configuration manages.
func (p Plan) Empty() bool { return len(p.ops) == 0 }

// ChangesPolicy reports whether the plan replaces the policy file.
func (p Plan) ChangesPolicy() bool {
	return slices.ContainsFunc(p.ops, func(op op) bool {
		_, ok := op.(policyUpdate)
		return ok
	})
}

// Changes counts what a reader of the plan sees as separate changes: each
// setting and each split DNS domain on its own, everything else once.
func (p Plan) Changes() int {
	n := 0
	for _, op := range p.ops {
		n += op.changes()
	}
	return n
}

// fieldChange is one changed scalar field.
type fieldChange struct {
	Name     string
	Old, New string
}

// op is one write to the API. The concrete types below are the full set. A
// new operation does not compile until it can name, count, show and apply
// itself.
type op interface {
	// target names what the operation changes, for display.
	target() string
	// changes is the number of changes the operation shows.
	changes() int
	// render writes the operation with the values it changes. Writing to
	// a builder cannot fail.
	render(w *strings.Builder)
	// apply sends the operation to the API. done holds the operations
	// that this run applied before it.
	apply(ctx context.Context, api *tsapi.Client, done []op) error
}

type (
	// policyUpdate replaces the policy file. Old and ETag are the version
	// the plan was computed from.
	policyUpdate struct {
		Old, New string
		ETag     string
	}
	// settingsUpdate changes the settings set in Patch.
	settingsUpdate struct {
		Patch   tailnet.Settings
		Changes []fieldChange
	}
	magicDNSUpdate    struct{ Old, New bool }
	nameserversUpdate struct{ Old, New []string }
	searchPathsUpdate struct{ Old, New []string }
	// splitDNSUpdate sets the domains in Patch. A nil list removes the
	// domain. Old holds the previous nameservers of those domains.
	splitDNSUpdate struct {
		Old   map[string][]string
		Patch map[string][]string
	}
	contactUpdate struct{ Kind, Old, New string }
	// servicePut creates the service when Old is nil and updates it
	// otherwise. New is the complete object to store.
	servicePut struct {
		Old *tailnet.Service
		New tailnet.Service
	}
	// serviceDelete deletes a service. Old is the service as it was read,
	// so that a plan for a service that changed since is a different plan.
	serviceDelete struct{ Old tailnet.Service }
)

func (policyUpdate) target() string      { return "policy" }
func (settingsUpdate) target() string    { return "settings" }
func (magicDNSUpdate) target() string    { return "dns.magicDNS" }
func (nameserversUpdate) target() string { return "dns.nameservers" }
func (searchPathsUpdate) target() string { return "dns.searchPaths" }
func (splitDNSUpdate) target() string    { return "dns.splitDNS" }
func (o contactUpdate) target() string   { return "contacts." + o.Kind }
func (o servicePut) target() string      { return fmt.Sprintf("services[%q]", o.New.Name) }
func (o serviceDelete) target() string   { return fmt.Sprintf("services[%q]", o.Old.Name) }

func (policyUpdate) changes() int      { return 1 }
func (o settingsUpdate) changes() int  { return len(o.Changes) }
func (magicDNSUpdate) changes() int    { return 1 }
func (nameserversUpdate) changes() int { return 1 }
func (searchPathsUpdate) changes() int { return 1 }
func (o splitDNSUpdate) changes() int  { return len(o.Patch) }
func (contactUpdate) changes() int     { return 1 }
func (servicePut) changes() int        { return 1 }
func (serviceDelete) changes() int     { return 1 }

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
		if policyKey(cfg.PolicyHuJSON) != policyKey(state.Policy.HuJSON) {
			p.ops = append(p.ops, policyUpdate{Old: state.Policy.HuJSON, New: cfg.PolicyHuJSON, ETag: state.Policy.ETag})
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
			p.ops = append(p.ops, op)
		}
	}

	if cfg.DNS != nil {
		if state.DNS == nil {
			return Plan{}, fmt.Errorf("dns: current state was not read")
		}
		p.ops = append(p.ops, diffDNS(*cfg.DNS, *state.DNS, cfg.Prunes(config.PruneSplitDNS))...)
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
				p.ops = append(p.ops, contactUpdate{Kind: c.kind, Old: deref(c.have), New: *c.want})
			}
		}
	}

	if cfg.Services != nil {
		if state.Services == nil {
			return Plan{}, fmt.Errorf("services: current state was not read")
		}
		p.ops = append(p.ops, diffServices(*cfg.Services, *state.Services, cfg.Prunes(config.PruneServices))...)
	}

	for _, note := range notes(cfg, state, p.ops) {
		p.notes = append(p.notes, visible(note))
	}
	return p, nil
}

// notes returns what the operations alone do not say. A plan without changes
// reads as "the file describes the tailnet", which is not so while a map holds
// entries that the file does not declare. And a deletion by prune removes an
// entry whoever created it, which the person who approves the plan should
// read next to it.
func notes(cfg *config.Config, state State, ops []op) []string {
	var out []string
	kept := func(n int, one, many, collection string) {
		switch {
		case n == 1:
			out = append(out, fmt.Sprintf("1 %s is not declared in the file; it is kept, because prune does not list %s", one, collection))
		case n > 1:
			out = append(out, fmt.Sprintf("%d %s are not declared in the file; they are kept, because prune does not list %s", n, many, collection))
		}
	}
	if cfg.DNS != nil && cfg.DNS.SplitDNS != nil && state.DNS != nil && !cfg.Prunes(config.PruneSplitDNS) {
		n := 0
		for domain := range deref(state.DNS.SplitDNS) {
			if _, declared := (*cfg.DNS.SplitDNS)[domain]; !declared {
				n++
			}
		}
		kept(n, "split DNS domain", "split DNS domains", config.PruneSplitDNS)
	}
	if cfg.Services != nil && state.Services != nil && !cfg.Prunes(config.PruneServices) {
		n := 0
		for _, s := range *state.Services {
			if _, declared := (*cfg.Services)[s.Name]; !declared {
				n++
			}
		}
		kept(n, "service", "services", config.PruneServices)
	}
	// A contact can match the file and still not be the address in use.
	if cfg.Contacts != nil {
		managed := map[string]*string{"account": cfg.Contacts.Account, "support": cfg.Contacts.Support, "security": cfg.Contacts.Security}
		for _, c := range state.PendingContacts {
			switch {
			case managed[c.Kind] == nil:
			case c.Fallback != "" && c.Fallback != c.Email:
				out = append(out, fmt.Sprintf("contacts.%s is %s, which is not verified yet; until someone confirms the verification email, Tailscale uses %s", c.Kind, c.Email, c.Fallback))
			default:
				out = append(out, fmt.Sprintf("contacts.%s is %s, which is not verified yet; someone has to confirm the verification email", c.Kind, c.Email))
			}
		}
	}
	if slices.ContainsFunc(ops, func(o op) bool {
		switch o := o.(type) {
		case serviceDelete:
			return true
		case splitDNSUpdate:
			for _, servers := range o.Patch {
				if servers == nil {
					return true
				}
			}
		}
		return false
	}) {
		out = append(out, "the entries marked (not declared) will be deleted; taildef cannot tell who created them")
	}
	return out
}

// formatPolicy returns a policy file in the standard HuJSON format, or the
// input itself when it cannot be parsed.
//
// The API does not store a policy file as it was sent: it stores the
// standard format of it, which changes whitespace and trailing commas and
// keeps comments. Comparing the bytes of the local file would therefore
// report a change forever for any file that is not already in that format.
// Both sides are compared in the format the server stores.
func formatPolicy(s string) string {
	v, err := hujson.Parse([]byte(s))
	if err != nil {
		return s
	}
	v.Format()
	return string(v.Pack())
}

// policyKey returns a text that is equal for two policy files exactly when
// Tailscale stores them as the same policy up to line breaks and trailing
// commas. Comments are part of it.
//
// The file is put into the standard format first, because that is what
// Tailscale stores, and the format changes more than the space between
// tokens: it trims comment lines, re-indents block comments and rewrites
// escapes in strings. Without that step, a file that differs from its own
// standard format would be planned on every run. The format alone cannot
// serve either: it keeps the line breaks and the trailing commas that the
// author chose.
func policyKey(src string) string {
	v, err := hujson.Parse([]byte(src))
	if err != nil {
		return src
	}
	v.Format()
	stripLayout(&v)
	return string(v.Pack())
}

// stripLayout removes whitespace around the value and everything in it, and
// moves the comments at the end of an object or an array to one place, so
// that a trailing comma leaves no trace.
func stripLayout(v *hujson.Value) {
	v.BeforeExtra, v.AfterExtra = comments(v.BeforeExtra), comments(v.AfterExtra)
	var last *hujson.Value
	var end *hujson.Extra
	switch c := v.Value.(type) {
	case *hujson.Object:
		for i := range c.Members {
			stripLayout(&c.Members[i].Name)
			stripLayout(&c.Members[i].Value)
			last = &c.Members[i].Value
		}
		end = &c.AfterExtra
	case *hujson.Array:
		for i := range c.Elements {
			stripLayout(&c.Elements[i])
			last = &c.Elements[i]
		}
		end = &c.AfterExtra
	default:
		return
	}
	*end = comments(*end)
	if last != nil {
		// The library writes a trailing comma when the last value has
		// something after it, even if that is empty.
		*end = append(slices.Clone(last.AfterExtra), *end...)
		last.AfterExtra = nil
	}
}

// comments returns the comments in b without the whitespace around them. A
// line comment keeps its line break, which ends it.
func comments(b hujson.Extra) hujson.Extra {
	var out hujson.Extra
	for len(b) > 0 {
		switch {
		case bytes.HasPrefix(b, []byte("//")):
			n := bytes.IndexByte(b, '\n')
			if n < 0 {
				n = len(b)
			}
			out = append(append(out, b[:n]...), '\n')
			b = b[n:]
		case bytes.HasPrefix(b, []byte("/*")):
			// The end is searched behind the opening, or "/*/" would
			// count as a whole comment.
			n := len("/*") + bytes.Index(b[len("/*"):], []byte("*/")) + len("*/")
			out = append(out, b[:n]...)
			b = b[n:]
		default:
			b = b[1:]
		}
	}
	return out
}

func diffSettings(want, have tailnet.Settings) (settingsUpdate, error) {
	var op settingsUpdate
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
		diffSetting(&op, "adminConsoleSessionTimeoutMinutes", want.AdminConsoleSessionTimeoutMinutes, have.AdminConsoleSessionTimeoutMinutes, &p.AdminConsoleSessionTimeoutMinutes),
	)
	return op, err
}

// diffSetting records a change to one managed setting. An unknown current
// value is an error instead of a diff: a value that cannot be compared
// cannot be shown for review either.
func diffSetting[T comparable](op *settingsUpdate, name string, want, have *T, patch **T) error {
	switch {
	case want == nil:
	case have == nil:
		return fmt.Errorf("settings.%s: current value is unknown; the API returns only the settings the credentials may read", name)
	case *want != *have:
		*patch = want
		op.Changes = append(op.Changes, fieldChange{Name: name, Old: display(*have), New: display(*want)})
	}
	return nil
}

// display renders a setting value, with strings quoted so that an empty
// one is visible.
func display(v any) string {
	if s, ok := v.(string); ok {
		return strconv.Quote(s)
	}
	return fmt.Sprint(v)
}

// diffDNS compares the DNS keys that want sets. With prune, split DNS domains
// that want does not list are removed.
func diffDNS(want, have tailnet.DNS, prune bool) []op {
	var ops []op
	// Nameservers go before MagicDNS, which depends on them.
	if want.Nameservers != nil && !slices.Equal(*want.Nameservers, deref(have.Nameservers)) {
		ops = append(ops, nameserversUpdate{Old: deref(have.Nameservers), New: *want.Nameservers})
	}
	if want.MagicDNS != nil && *want.MagicDNS != deref(have.MagicDNS) {
		ops = append(ops, magicDNSUpdate{Old: deref(have.MagicDNS), New: *want.MagicDNS})
	}
	// Search paths are ordered: resolvers try them in sequence.
	if want.SearchPaths != nil && !slices.Equal(*want.SearchPaths, deref(have.SearchPaths)) {
		ops = append(ops, searchPathsUpdate{Old: deref(have.SearchPaths), New: *want.SearchPaths})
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
			if _, ok := (*want.SplitDNS)[domain]; !ok && prune {
				patch[domain] = nil
			}
		}
		if len(patch) > 0 {
			// Old holds only the domains the patch touches. A domain the
			// file does not manage can then change without making this
			// operation differ from the one that was approved.
			old := map[string][]string{}
			for domain := range patch {
				if cur, ok := current[domain]; ok {
					old[domain] = cur
				}
			}
			ops = append(ops, splitDNSUpdate{Old: old, Patch: patch})
		}
	}
	return ops
}

// diffServices compares the declared services. With prune, services that
// want does not declare are deleted.
func diffServices(want map[string]tailnet.ServiceSpec, have []tailnet.Service, prune bool) []op {
	var ops []op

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
		if spec.Ports != nil && !tailnet.SameSet(*spec.Ports, cur.Ports) {
			next.Ports, changed = *spec.Ports, true
		}
		if spec.Tags != nil && !tailnet.SameSet(*spec.Tags, cur.Tags) {
			next.Tags, changed = *spec.Tags, true
		}
		if spec.Comment != nil && *spec.Comment != cur.Comment {
			next.Comment, changed = *spec.Comment, true
		}
		if !changed {
			continue
		}
		put := servicePut{New: next}
		if exists {
			put.Old = &cur
		}
		ops = append(ops, put)
	}

	if !prune {
		return ops
	}
	for _, name := range slices.Sorted(maps.Keys(current)) {
		if _, declared := want[name]; !declared {
			ops = append(ops, serviceDelete{Old: current[name]})
		}
	}
	return ops
}

func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}
