package plan

import (
	"context"
	"fmt"
	"slices"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

// Read fetches the current state of the sections cfg manages, and nothing
// else, so that credentials only need access to those sections.
func Read(ctx context.Context, api *tsapi.Client, cfg *config.Config) (State, error) {
	var s State
	if cfg.Policy != nil {
		v, err := api.Policy(ctx)
		if err != nil {
			return State{}, fmt.Errorf("read policy: %w", err)
		}
		s.Policy = &v
	}
	if cfg.Settings != nil {
		v, err := api.Settings(ctx)
		if err != nil {
			return State{}, fmt.Errorf("read settings: %w", err)
		}
		s.Settings = &v
	}
	if cfg.DNS != nil {
		v, err := ReadDNS(ctx, api, *cfg.DNS)
		if err != nil {
			return State{}, err
		}
		s.DNS = &v
	}
	if cfg.Contacts != nil {
		v, err := api.Contacts(ctx)
		if err != nil {
			return State{}, fmt.Errorf("read contacts: %w", err)
		}
		s.Contacts = &v
	}
	if cfg.Services != nil {
		v, err := api.Services(ctx)
		if err != nil {
			return State{}, fmt.Errorf("read services: %w", err)
		}
		// Ports and tags are sets, and the API does not preserve their
		// order. Sorting them makes two reads of an unchanged service
		// equal, which apply relies on after the prompt.
		for i := range v {
			v[i].Ports = sorted(v[i].Ports)
			v[i].Tags = sorted(v[i].Tags)
		}
		s.Services = &v
	}
	return s, nil
}

// sorted returns a sorted copy of list, keeping nil as nil.
func sorted(list []string) []string {
	list = slices.Clone(list)
	slices.Sort(list)
	return list
}

// ReadDNS fetches the DNS settings that are set in want.
func ReadDNS(ctx context.Context, api *tsapi.Client, want tailnet.DNS) (tailnet.DNS, error) {
	var d tailnet.DNS
	if want.MagicDNS != nil {
		v, err := api.MagicDNS(ctx)
		if err != nil {
			return tailnet.DNS{}, fmt.Errorf("read dns.magicDNS: %w", err)
		}
		d.MagicDNS = &v
	}
	if want.Nameservers != nil {
		v, err := api.Nameservers(ctx)
		if err != nil {
			return tailnet.DNS{}, fmt.Errorf("read dns.nameservers: %w", err)
		}
		d.Nameservers = &v
	}
	if want.SearchPaths != nil {
		v, err := api.SearchPaths(ctx)
		if err != nil {
			return tailnet.DNS{}, fmt.Errorf("read dns.searchPaths: %w", err)
		}
		d.SearchPaths = &v
	}
	if want.SplitDNS != nil {
		v, err := api.SplitDNS(ctx)
		if err != nil {
			return tailnet.DNS{}, fmt.Errorf("read dns.splitDNS: %w", err)
		}
		d.SplitDNS = &v
	}
	return d, nil
}

// Status is the outcome of one operation.
type Status int

const (
	// Pending operations were not attempted.
	Pending Status = iota
	Done
	// Failed operations returned an error. The write may still have reached
	// the server, for example when the request timed out.
	Failed
)

// Result is the outcome of one operation of a plan.
type Result struct {
	Op     Op
	Status Status
	Err    error
}

// Execute runs the operations in order and stops at the first failure. It
// never retries: a failed write is reported, and the next run recomputes
// what is left from the state the server actually has.
func Execute(ctx context.Context, api *tsapi.Client, ops []Op) []Result {
	results := make([]Result, len(ops))
	for i, op := range ops {
		results[i] = Result{Op: op}
	}
	for i, op := range ops {
		if err := execute(ctx, api, op); err != nil {
			results[i].Status, results[i].Err = Failed, err
			break
		}
		results[i].Status = Done
	}
	return results
}

func execute(ctx context.Context, api *tsapi.Client, op Op) error {
	switch op := op.(type) {
	case PolicyUpdate:
		return api.SetPolicy(ctx, op.New, op.ETag)
	case SettingsUpdate:
		return api.UpdateSettings(ctx, op.Patch)
	case MagicDNSUpdate:
		return api.SetMagicDNS(ctx, op.New)
	case NameserversUpdate:
		return api.SetNameservers(ctx, op.New)
	case SearchPathsUpdate:
		return api.SetSearchPaths(ctx, op.New)
	case SplitDNSUpdate:
		return api.UpdateSplitDNS(ctx, op.Patch)
	case ContactUpdate:
		return api.SetContact(ctx, op.Kind, op.New)
	case ServicePut:
		return api.PutService(ctx, op.New)
	case ServiceDelete:
		return api.DeleteService(ctx, op.Old.Name)
	default:
		return fmt.Errorf("unknown operation %T", op)
	}
}
