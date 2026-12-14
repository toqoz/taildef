// Package tsapi implements tailnet.API with the official Tailscale client.
// Client types do not leave this package.
package tsapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	tsclient "tailscale.com/client/tailscale/v2"

	"github.com/toqoz/taildef/internal/tailnet"
)

// Options selects the tailnet and the credentials. Exactly one of APIKey,
// OAuthClientSecret and IDToken must be set.
type Options struct {
	Tailnet string
	// BaseURL overrides the API server. Empty means the public API.
	BaseURL string

	APIKey string
	// OAuthClientID is used with either OAuthClientSecret or IDToken.
	OAuthClientID     string
	OAuthClientSecret string
	// IDToken is an OIDC token to exchange through workload identity
	// federation.
	IDToken string
}

// New returns an API client bound to one tailnet. The tailnet is always sent
// by name, so credentials that belong to another tailnet are rejected by the
// server.
func New(opts Options) (tailnet.API, error) {
	if opts.Tailnet == "" || opts.Tailnet == "-" {
		return nil, errors.New("tailnet must be named explicitly")
	}
	c := &tsclient.Client{
		Tailnet:   opts.Tailnet,
		UserAgent: "taildef",
	}
	if opts.BaseURL != "" {
		u, err := url.Parse(opts.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("base URL: %w", err)
		}
		c.BaseURL = u
	}

	methods := 0
	for _, set := range []bool{opts.APIKey != "", opts.OAuthClientSecret != "", opts.IDToken != ""} {
		if set {
			methods++
		}
	}
	switch {
	case methods == 0:
		return nil, errors.New("no credentials: set TAILSCALE_API_KEY, or TAILSCALE_OAUTH_CLIENT_ID with TAILSCALE_OAUTH_CLIENT_SECRET or TAILSCALE_ID_TOKEN")
	case methods > 1:
		return nil, errors.New("ambiguous credentials: set only one of TAILSCALE_API_KEY, TAILSCALE_OAUTH_CLIENT_SECRET and TAILSCALE_ID_TOKEN")
	case opts.APIKey != "":
		c.APIKey = opts.APIKey
	case opts.OAuthClientID == "":
		return nil, errors.New("TAILSCALE_OAUTH_CLIENT_ID is required")
	case opts.OAuthClientSecret != "":
		c.Auth = &tsclient.OAuth{ClientID: opts.OAuthClientID, ClientSecret: opts.OAuthClientSecret}
	default:
		token := opts.IDToken
		c.Auth = &tsclient.IdentityFederation{
			ClientID:    opts.OAuthClientID,
			IDTokenFunc: func() (string, error) { return token, nil },
		}
	}
	return &api{c: c}, nil
}

type api struct {
	c *tsclient.Client
}

func (a *api) Policy(ctx context.Context) (tailnet.Policy, error) {
	raw, err := a.c.PolicyFile().Raw(ctx)
	if err != nil {
		return tailnet.Policy{}, err
	}
	return tailnet.Policy{HuJSON: raw.HuJSON, ETag: raw.ETag}, nil
}

func (a *api) ValidatePolicy(ctx context.Context, hujson string) error {
	return a.c.PolicyFile().Validate(ctx, hujson)
}

func (a *api) SetPolicy(ctx context.Context, hujson, etag string) error {
	// Without an ETag the write would be unconditional and could overwrite
	// a concurrent change.
	if etag == "" {
		return errors.New("refusing to write the policy file without an ETag")
	}
	err := a.c.PolicyFile().Set(ctx, hujson, etag)
	var apiErr tsclient.APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusPreconditionFailed {
		return tailnet.ErrPolicyConflict
	}
	return err
}

func (a *api) Settings(ctx context.Context) (tailnet.Settings, error) {
	s, err := a.c.TailnetSettings().Get(ctx)
	if err != nil {
		return tailnet.Settings{}, err
	}
	role := string(s.UsersRoleAllowedToJoinExternalTailnets)
	route := string(s.RouteSelection)
	return tailnet.Settings{
		ACLsExternallyManagedOn:                &s.ACLsExternallyManagedOn,
		ACLsExternalLink:                       &s.ACLsExternalLink,
		DevicesApprovalOn:                      &s.DevicesApprovalOn,
		DevicesAutoUpdatesOn:                   &s.DevicesAutoUpdatesOn,
		DevicesKeyDurationDays:                 &s.DevicesKeyDurationDays,
		UsersApprovalOn:                        &s.UsersApprovalOn,
		UsersRoleAllowedToJoinExternalTailnets: &role,
		NetworkFlowLoggingOn:                   &s.NetworkFlowLoggingOn,
		PostureIdentityCollectionOn:            &s.PostureIdentityCollectionOn,
		HTTPSEnabled:                           &s.HTTPSEnabled,
		RouteSelection:                         &route,
	}, nil
}

func (a *api) UpdateSettings(ctx context.Context, p tailnet.Settings) error {
	req := tsclient.UpdateTailnetSettingsRequest{
		ACLsExternallyManagedOn:     p.ACLsExternallyManagedOn,
		ACLsExternalLink:            p.ACLsExternalLink,
		DevicesApprovalOn:           p.DevicesApprovalOn,
		DevicesAutoUpdatesOn:        p.DevicesAutoUpdatesOn,
		DevicesKeyDurationDays:      p.DevicesKeyDurationDays,
		UsersApprovalOn:             p.UsersApprovalOn,
		NetworkFlowLoggingOn:        p.NetworkFlowLoggingOn,
		PostureIdentityCollectionOn: p.PostureIdentityCollectionOn,
		HTTPSEnabled:                p.HTTPSEnabled,
	}
	if p.UsersRoleAllowedToJoinExternalTailnets != nil {
		req.UsersRoleAllowedToJoinExternalTailnets = tsclient.PointerTo(tsclient.RoleAllowedToJoinExternalTailnets(*p.UsersRoleAllowedToJoinExternalTailnets))
	}
	if p.RouteSelection != nil {
		req.RouteSelection = tsclient.PointerTo(tsclient.RouteSelection(*p.RouteSelection))
	}
	return a.c.TailnetSettings().Update(ctx, req)
}

func (a *api) DNS(ctx context.Context) (tailnet.DNS, error) {
	dns := a.c.DNS()
	prefs, err := dns.Preferences(ctx)
	if err != nil {
		return tailnet.DNS{}, fmt.Errorf("preferences: %w", err)
	}
	nameservers, err := dns.Nameservers(ctx)
	if err != nil {
		return tailnet.DNS{}, fmt.Errorf("nameservers: %w", err)
	}
	searchPaths, err := dns.SearchPaths(ctx)
	if err != nil {
		return tailnet.DNS{}, fmt.Errorf("search paths: %w", err)
	}
	split, err := dns.SplitDNS(ctx)
	if err != nil {
		return tailnet.DNS{}, fmt.Errorf("split DNS: %w", err)
	}
	splitDNS := map[string][]string(split)
	if splitDNS == nil {
		splitDNS = map[string][]string{}
	}
	return tailnet.DNS{
		MagicDNS:    &prefs.MagicDNS,
		Nameservers: nonNil(nameservers),
		SearchPaths: nonNil(searchPaths),
		SplitDNS:    &splitDNS,
	}, nil
}

func nonNil(v []string) *[]string {
	if v == nil {
		v = []string{}
	}
	return &v
}

func (a *api) SetMagicDNS(ctx context.Context, on bool) error {
	return a.c.DNS().SetPreferences(ctx, tsclient.DNSPreferences{MagicDNS: on})
}

func (a *api) SetNameservers(ctx context.Context, nameservers []string) error {
	return a.c.DNS().SetNameservers(ctx, *nonNil(nameservers))
}

func (a *api) SetSearchPaths(ctx context.Context, searchPaths []string) error {
	return a.c.DNS().SetSearchPaths(ctx, *nonNil(searchPaths))
}

func (a *api) UpdateSplitDNS(ctx context.Context, patch map[string][]string) error {
	_, err := a.c.DNS().UpdateSplitDNS(ctx, tsclient.SplitDNSRequest(patch))
	return err
}

func (a *api) Contacts(ctx context.Context) (tailnet.Contacts, error) {
	c, err := a.c.Contacts().Get(ctx)
	if err != nil {
		return tailnet.Contacts{}, err
	}
	return tailnet.Contacts{
		Account:  &c.Account.Email,
		Support:  &c.Support.Email,
		Security: &c.Security.Email,
	}, nil
}

func (a *api) SetContact(ctx context.Context, kind, email string) error {
	return a.c.Contacts().Update(ctx, tsclient.ContactType(kind), tsclient.UpdateContactRequest{Email: &email})
}

func (a *api) Services(ctx context.Context) ([]tailnet.Service, error) {
	list, err := a.c.Services().List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]tailnet.Service, 0, len(list))
	for _, s := range list {
		out = append(out, tailnet.Service{
			Name:        s.Name,
			DisplayName: s.DisplayName,
			Addrs:       s.Addrs,
			Comment:     s.Comment,
			Annotations: s.Annotations,
			Ports:       s.Ports,
			Tags:        s.Tags,
		})
	}
	return out, nil
}

func (a *api) PutService(ctx context.Context, s tailnet.Service) error {
	return a.c.Services().CreateOrUpdate(ctx, tsclient.Service{
		Name:        s.Name,
		DisplayName: s.DisplayName,
		Addrs:       s.Addrs,
		Comment:     s.Comment,
		Annotations: s.Annotations,
		Ports:       s.Ports,
		Tags:        s.Tags,
	})
}

func (a *api) DeleteService(ctx context.Context, name string) error {
	return a.c.Services().Delete(ctx, name)
}
