package plan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

// Read fetches the current state of the sections cfg manages, and nothing
// else, so that credentials only need access to those sections.
func Read(ctx context.Context, api *tsapi.Client, cfg *config.Config) (State, error) {
	var s State
	if cfg.Policy == nil && cfg.Settings == nil && cfg.DNS == nil && cfg.Contacts == nil && cfg.Services == nil {
		return s, nil
	}
	if err := api.Prepare(ctx); err != nil {
		return State{}, fmt.Errorf("read state: %w", err)
	}
	var wg sync.WaitGroup
	var policyErr, settingsErr, dnsErr, contactsErr, servicesErr error

	if cfg.Policy != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := api.Policy(ctx)
			if err != nil {
				policyErr = fmt.Errorf("read policy: %w", err)
				return
			}
			s.Policy = &v
		}()
	}
	if cfg.Settings != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := api.Settings(ctx)
			if err != nil {
				settingsErr = fmt.Errorf("read settings: %w", err)
				return
			}
			s.Settings = &v
		}()
	}
	if cfg.DNS != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := api.ReadDNS(ctx, *cfg.DNS)
			if err != nil {
				dnsErr = err
				return
			}
			s.DNS = &v
		}()
	}
	if cfg.Contacts != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, pending, err := api.Contacts(ctx)
			if err != nil {
				contactsErr = fmt.Errorf("read contacts: %w", err)
				return
			}
			s.Contacts, s.PendingContacts = &v, pending
		}()
	}
	if cfg.Services != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := api.Services(ctx)
			if err != nil {
				servicesErr = fmt.Errorf("read services: %w", err)
				return
			}
			s.Services = &v
		}()
	}
	wg.Wait()
	for _, err := range []error{policyErr, settingsErr, dnsErr, contactsErr, servicesErr} {
		if err != nil {
			return State{}, err
		}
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
	// Target names what the operation changes.
	Target string
	Status Status
	Err    error
}

// Execute runs the operations in order and stops at the first failure. It
// never retries: a failed write is reported, and the next run recomputes
// what is left from the state the server actually has.
//
// When ctx is cancelled, a write that has started is still finished, and
// the operations after it are not started. Cutting a write short would leave
// it unknown whether the change arrived. This way every operation is either
// applied, failed for a reason of its own, or not attempted.
func (p Plan) Execute(ctx context.Context, api *tsapi.Client) []Result {
	results := make([]Result, len(p.ops))
	for i, op := range p.ops {
		results[i] = Result{Target: op.target()}
	}
	uninterrupted := context.WithoutCancel(ctx)
	for i, op := range p.ops {
		if ctx.Err() != nil {
			break
		}
		// Each operation sees the ones that this run applied before it.
		if err := op.apply(uninterrupted, api, p.ops[:i]); err != nil {
			results[i].Status, results[i].Err = Failed, err
			break
		}
		results[i].Status = Done
	}
	return results
}

func (o policyUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.SetPolicy(ctx, o.New, o.ETag)
}

func (o settingsUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.UpdateSettings(ctx, o.Patch)
}

func (o magicDNSUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.SetMagicDNS(ctx, o.New)
}

func (o nameserversUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.SetNameservers(ctx, o.New)
}

func (o searchPathsUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.SetSearchPaths(ctx, o.New)
}

func (o splitDNSUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.UpdateSplitDNS(ctx, o.Patch)
}

func (o contactUpdate) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	return api.SetContact(ctx, o.Kind, o.New)
}

func (o servicePut) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	if _, err := serviceUnchanged(ctx, api, o.New.Name, o.Old); err != nil {
		return err
	}
	return api.PutService(ctx, o.New)
}

func (o serviceDelete) apply(ctx context.Context, api *tsapi.Client, done []op) error {
	current, err := serviceUnchanged(ctx, api, o.Old.Name, &o.Old)
	if err != nil {
		return err
	}
	// A deletion is the one step that cannot be taken back. It waits until
	// the services this run wrote are there as written: if the API accepted
	// a new service without storing it, deleting the old one would leave
	// neither.
	for _, earlier := range done {
		put, ok := earlier.(servicePut)
		if !ok {
			continue
		}
		i := slices.IndexFunc(current, func(s tailnet.Service) bool { return s.Name == put.New.Name })
		if i < 0 || current[i].Comment != put.New.Comment || !tailnet.SameSet(current[i].Ports, put.New.Ports) || !tailnet.SameSet(current[i].Tags, put.New.Tags) {
			return fmt.Errorf("services[%q], which this apply wrote before, is not in effect; nothing was deleted", put.New.Name)
		}
	}
	return api.DeleteService(ctx, o.Old.Name)
}

// serviceUnchanged reports an error if the named service is no longer what
// the plan read, where nil means that it did not exist. A service is written
// as a whole, so a write based on an old read would undo what someone changed
// in the meantime, in keys the file does not even manage. The API has no
// conditional write for services. Reading again just before the write does
// not close that gap, but it shrinks it from the whole apply to one request.
func serviceUnchanged(ctx context.Context, api *tsapi.Client, name string, old *tailnet.Service) ([]tailnet.Service, error) {
	list, err := api.Services(ctx)
	if err != nil {
		return nil, fmt.Errorf("read services before the write: %w", err)
	}
	var current *tailnet.Service
	if i := slices.IndexFunc(list, func(s tailnet.Service) bool { return s.Name == name }); i >= 0 {
		current = &list[i]
	}
	switch {
	case current == nil && old == nil:
		return list, nil
	case current == nil:
		return nil, errors.New("the service was deleted since the plan was computed; it was not written")
	case old == nil:
		return nil, errors.New("the service was created since the plan was computed; it was not written")
	}
	// The fields are named, because one that keeps changing on its own
	// would stop every write of the service. That is a field this version
	// of taildef does not know how to treat, and the name says which.
	if changed := current.Differences(*old); len(changed) > 0 {
		return nil, fmt.Errorf("the service changed since the plan was computed, in %s; it was not written", strings.Join(changed, ", "))
	}
	return list, nil
}
