// Package tsapi implements tailnet.API with the official Tailscale client.
// Client types do not leave this package.
package tsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	if err := tailnet.CheckName(opts.Tailnet); err != nil {
		return nil, fmt.Errorf("tailnet: %w", err)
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
	// Any resource accessor initializes the client: it fills in the default
	// base URL and wraps the HTTP client with the configured credentials,
	// both of which do() uses directly.
	_ = c.TailnetSettings()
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

// settingsPath is requested directly instead of through the client library.
// Its response type cannot tell a missing setting from false or zero, and its
// update type always sends some settings as null. Reading and writing the
// JSON object keeps exactly the keys that are present.
const settingsPath = "settings"

func (a *api) Settings(ctx context.Context) (tailnet.Settings, error) {
	var raw map[string]json.RawMessage
	if err := a.do(ctx, http.MethodGet, settingsPath, nil, &raw); err != nil {
		return tailnet.Settings{}, err
	}
	var s tailnet.Settings
	err := errors.Join(
		setting(raw, "aclsExternallyManagedOn", &s.ACLsExternallyManagedOn),
		setting(raw, "aclsExternalLink", &s.ACLsExternalLink),
		setting(raw, "devicesApprovalOn", &s.DevicesApprovalOn),
		setting(raw, "devicesAutoUpdatesOn", &s.DevicesAutoUpdatesOn),
		setting(raw, "devicesKeyDurationDays", &s.DevicesKeyDurationDays),
		setting(raw, "usersApprovalOn", &s.UsersApprovalOn),
		setting(raw, "usersRoleAllowedToJoinExternalTailnets", &s.UsersRoleAllowedToJoinExternalTailnets),
		setting(raw, "networkFlowLoggingOn", &s.NetworkFlowLoggingOn),
		setting(raw, "postureIdentityCollectionOn", &s.PostureIdentityCollectionOn),
		setting(raw, "httpsEnabled", &s.HTTPSEnabled),
		setting(raw, "routeSelection", &s.RouteSelection),
	)
	return s, err
}

// setting decodes one key of the settings object, and leaves the field nil
// when the key is absent or null.
func setting[T any](raw map[string]json.RawMessage, key string, field **T) error {
	value, ok := raw[key]
	if !ok || string(value) == "null" {
		return nil
	}
	var v T
	if err := json.Unmarshal(value, &v); err != nil {
		return fmt.Errorf("settings.%s: %w", key, err)
	}
	*field = &v
	return nil
}

func (a *api) UpdateSettings(ctx context.Context, p tailnet.Settings) error {
	patch := map[string]any{}
	put(patch, "aclsExternallyManagedOn", p.ACLsExternallyManagedOn)
	put(patch, "aclsExternalLink", p.ACLsExternalLink)
	put(patch, "devicesApprovalOn", p.DevicesApprovalOn)
	put(patch, "devicesAutoUpdatesOn", p.DevicesAutoUpdatesOn)
	put(patch, "devicesKeyDurationDays", p.DevicesKeyDurationDays)
	put(patch, "usersApprovalOn", p.UsersApprovalOn)
	put(patch, "usersRoleAllowedToJoinExternalTailnets", p.UsersRoleAllowedToJoinExternalTailnets)
	put(patch, "networkFlowLoggingOn", p.NetworkFlowLoggingOn)
	put(patch, "postureIdentityCollectionOn", p.PostureIdentityCollectionOn)
	put(patch, "httpsEnabled", p.HTTPSEnabled)
	put(patch, "routeSelection", p.RouteSelection)
	if len(patch) == 0 {
		return nil
	}
	return a.do(ctx, http.MethodPatch, settingsPath, patch, nil)
}

func put[T any](patch map[string]any, key string, value *T) {
	if value != nil {
		patch[key] = *value
	}
}

// do sends one JSON request below the tailnet, with the credentials the
// client library was configured with.
func (a *api) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	u := a.c.BaseURL.JoinPath("api", "v2", "tailnet", url.PathEscape(a.c.Tailnet), path)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", a.c.UserAgent)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.c.APIKey != "" {
		req.SetBasicAuth(a.c.APIKey, "")
	}
	res, err := a.c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		apiErr := tsclient.APIError{Status: res.StatusCode}
		if json.Unmarshal(data, &apiErr) != nil || apiErr.Message == "" {
			apiErr.Message = http.StatusText(res.StatusCode)
		}
		apiErr.Status = res.StatusCode
		return apiErr
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (a *api) MagicDNS(ctx context.Context) (bool, error) {
	prefs, err := a.c.DNS().Preferences(ctx)
	if err != nil {
		return false, err
	}
	return prefs.MagicDNS, nil
}

func (a *api) Nameservers(ctx context.Context) ([]string, error) {
	v, err := a.c.DNS().Nameservers(ctx)
	return *nonNil(v), err
}

func (a *api) SearchPaths(ctx context.Context) ([]string, error) {
	v, err := a.c.DNS().SearchPaths(ctx)
	return *nonNil(v), err
}

func (a *api) SplitDNS(ctx context.Context) (map[string][]string, error) {
	v, err := a.c.DNS().SplitDNS(ctx)
	if v == nil {
		return map[string][]string{}, err
	}
	return v, err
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
		Account:  nonEmpty(c.Account.Email),
		Support:  nonEmpty(c.Support.Email),
		Security: nonEmpty(c.Security.Email),
	}, nil
}

// nonEmpty reports a contact without an address as not set.
func nonEmpty(email string) *string {
	if email == "" {
		return nil
	}
	return &email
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
