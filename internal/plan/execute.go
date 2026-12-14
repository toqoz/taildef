package plan

import (
	"context"
	"fmt"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
)

// Read fetches the current state of the sections cfg manages, and nothing
// else, so that credentials only need access to those sections.
func Read(ctx context.Context, api tailnet.API, cfg *config.Config) (State, error) {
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
		v, err := api.DNS(ctx)
		if err != nil {
			return State{}, fmt.Errorf("read dns: %w", err)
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
		s.Services = &v
	}
	return s, nil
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
func Execute(ctx context.Context, api tailnet.API, ops []Op) []Result {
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

func execute(ctx context.Context, api tailnet.API, op Op) error {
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
		return api.DeleteService(ctx, op.Name)
	default:
		return fmt.Errorf("unknown operation %T", op)
	}
}
