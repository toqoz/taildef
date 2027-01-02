// Package tsapi reads and writes a tailnet through the Tailscale API, with
// the official Tailscale client. The types of that client do not leave this
// package.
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
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	tsclient "tailscale.com/client/tailscale/v2"

	"github.com/tailscale/hujson"
	"github.com/toqoz/taildef/internal/tailnet"
)

// Options selects the API server and the credentials. Exactly one of APIKey,
// OAuthClientSecret and IDToken must be set.
type Options struct {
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

// New returns a client bound to the named tailnet. The tailnet is always sent
// by name, so credentials that belong to another tailnet are rejected by the
// server. Requests for an OAuth access token end when ctx does.
func New(ctx context.Context, name string, opts Options) (*Client, error) {
	if err := tailnet.CheckName(name); err != nil {
		return nil, fmt.Errorf("tailnet: %w", err)
	}
	// The base URL, the HTTP client and the credentials are set up here and
	// not left to the client library's defaults, because do() sends requests
	// with them directly.
	base := defaultBaseURL
	if opts.BaseURL != "" {
		u, err := url.Parse(opts.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("base URL: %w", err)
		}
		base = u
	}
	// The retry is the innermost layer, below the credentials, so it serves
	// every kind of credentials. An attempt carries the token of the first
	// one; the waits are far shorter than the life of a token.
	httpClient := &http.Client{Timeout: time.Minute, Transport: retryReads{http.DefaultTransport}}
	var tokenSource oauth2.TokenSource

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
		// Sent as basic authentication with each request.
	case opts.OAuthClientID == "":
		return nil, errors.New("TAILSCALE_OAUTH_CLIENT_ID is required")
	case opts.OAuthClientSecret != "":
		// The client library's OAuth support fetches the token with a client
		// that has no timeout and a context that is never cancelled, so a
		// token endpoint that does not answer would hang the command. Here
		// the fetch uses the client above and the caller's context.
		credentials := clientcredentials.Config{
			ClientID:     opts.OAuthClientID,
			ClientSecret: opts.OAuthClientSecret,
			TokenURL:     base.JoinPath("api", "v2", "oauth", "token").String(),
		}
		tokenSource = credentials.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, httpClient))
		httpClient = &http.Client{
			Transport: &oauth2.Transport{Base: httpClient.Transport, Source: tokenSource},
			Timeout:   httpClient.Timeout,
		}
	default:
		// The exchange of the ID token uses the client above, and with it
		// the timeout. It does not end early when ctx does.
		token := opts.IDToken
		federation := &tsclient.IdentityFederation{
			ClientID:    opts.OAuthClientID,
			IDTokenFunc: func() (string, error) { return token, nil },
		}
		httpClient = federation.HTTPClient(httpClient, base.String())
		tokenSource = httpClient.Transport.(*oauth2.Transport).Source
	}
	return &Client{
		ts: &tsclient.Client{
			Tailnet:   name,
			UserAgent: "taildef",
			BaseURL:   base,
			HTTP:      httpClient,
			APIKey:    opts.APIKey,
		},
		tokenSource: tokenSource,
	}, nil
}

var defaultBaseURL = &url.URL{Scheme: "https", Host: "api.tailscale.com"}

// Client is the API of one tailnet.
type Client struct {
	// ts is the client library's client. It also holds the base URL, the
	// HTTP client and the API key that do() uses.
	ts *tsclient.Client
	// tokenSource is the OAuth token source, or nil with an API key.
	tokenSource oauth2.TokenSource
}

// Prepare fetches the OAuth token before a caller fans out concurrent
// requests. Without it, a token failure is retried once per request. A later
// call can try again after a failure.
func (c *Client) Prepare(ctx context.Context) error {
	if c.tokenSource == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := c.tokenSource.Token()
	return err
}

// Policy returns the policy file as stored, with the ETag of that version.
func (c *Client) Policy(ctx context.Context) (tailnet.Policy, error) {
	raw, err := c.ts.PolicyFile().Raw(ctx)
	if err != nil {
		return tailnet.Policy{}, err
	}
	// A current state that cannot be read is no basis for a plan. With an
	// empty or cut-off policy file, a plan would show the new file as an
	// addition and an apply would replace a policy nobody saw.
	if _, err := hujson.Parse([]byte(raw.HuJSON)); err != nil {
		return tailnet.Policy{}, fmt.Errorf("the API returned a policy file that cannot be read: %w", err)
	}
	if raw.ETag == "" {
		return tailnet.Policy{}, errors.New("the API returned the policy file without an ETag")
	}
	return tailnet.Policy{HuJSON: raw.HuJSON, ETag: raw.ETag}, nil
}

// ValidatePolicy asks the API to check a policy file and run its tests. It
// stores nothing.
func (c *Client) ValidatePolicy(ctx context.Context, hujson string) error {
	return c.ts.PolicyFile().Validate(ctx, hujson)
}

// SetPolicy stores a policy file, but only while the stored version still has
// the given ETag. If the policy file changed in between, it returns
// tailnet.ErrPolicyConflict and stores nothing.
func (c *Client) SetPolicy(ctx context.Context, hujson, etag string) error {
	// Without an ETag the write would be unconditional and could overwrite
	// a concurrent change.
	if etag == "" {
		return errors.New("refusing to write the policy file without an ETag")
	}
	err := c.ts.PolicyFile().Set(ctx, hujson, etag)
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

// Settings returns the tailnet settings. A setting that the response lacks
// stays nil.
func (c *Client) Settings(ctx context.Context) (tailnet.Settings, error) {
	var s tailnet.Settings
	if err := c.do(ctx, http.MethodGet, settingsPath, nil, &s); err != nil {
		return tailnet.Settings{}, err
	}
	// The API returns only the settings the credentials may read, and it
	// also leaves the link out while no link is set. The two cases are told
	// apart by aclsExternallyManagedOn, which the same scope reads: if that
	// one is present, a missing link is an empty link. Without this the
	// link could never be set, because a setting with an unknown current
	// value is not planned.
	if s.ACLsExternalLink == nil && s.ACLsExternallyManagedOn != nil {
		s.ACLsExternalLink = new(string)
	}
	// The session timeout is left out while it is turned off, and 0 is what
	// turns it off. devicesKeyDurationDays is read by the same scope.
	if s.AdminConsoleSessionTimeoutMinutes == nil && s.DevicesKeyDurationDays != nil {
		s.AdminConsoleSessionTimeoutMinutes = new(int)
	}
	return s, nil
}

// UpdateSettings changes the settings that are set in patch and leaves the
// others as they are.
func (c *Client) UpdateSettings(ctx context.Context, patch tailnet.Settings) error {
	return c.do(ctx, http.MethodPatch, settingsPath, patch, nil)
}

// do sends one JSON request below the tailnet, with the credentials the
// client library was configured with.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	u := c.ts.BaseURL.JoinPath("api", "v2", "tailnet", url.PathEscape(c.ts.Tailnet), path)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.ts.UserAgent)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.ts.APIKey != "" {
		req.SetBasicAuth(c.ts.APIKey, "")
	}
	res, err := c.ts.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var apiErr tsclient.APIError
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

// ReadDNS reads the DNS keys that are set in want, and no others, so that
// credentials need access only to those.
func (c *Client) ReadDNS(ctx context.Context, want tailnet.DNS) (tailnet.DNS, error) {
	if want.MagicDNS == nil && want.Nameservers == nil && want.SearchPaths == nil && want.SplitDNS == nil {
		return tailnet.DNS{}, nil
	}
	if err := c.Prepare(ctx); err != nil {
		return tailnet.DNS{}, fmt.Errorf("read dns: %w", err)
	}
	var d tailnet.DNS
	var wg sync.WaitGroup
	var magicDNSErr, nameserversErr, searchPathsErr, splitDNSErr error

	if want.MagicDNS != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.magicDNS(ctx)
			if err != nil {
				magicDNSErr = fmt.Errorf("read dns.magicDNS: %w", err)
				return
			}
			d.MagicDNS = &v
		}()
	}
	if want.Nameservers != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.nameservers(ctx)
			if err != nil {
				nameserversErr = fmt.Errorf("read dns.nameservers: %w", err)
				return
			}
			d.Nameservers = &v
		}()
	}
	if want.SearchPaths != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.searchPaths(ctx)
			if err != nil {
				searchPathsErr = fmt.Errorf("read dns.searchPaths: %w", err)
				return
			}
			d.SearchPaths = &v
		}()
	}
	if want.SplitDNS != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.splitDNS(ctx)
			if err != nil {
				splitDNSErr = fmt.Errorf("read dns.splitDNS: %w", err)
				return
			}
			d.SplitDNS = &v
		}()
	}
	wg.Wait()
	for _, err := range []error{magicDNSErr, nameserversErr, searchPathsErr, splitDNSErr} {
		if err != nil {
			return tailnet.DNS{}, err
		}
	}
	return d, nil
}

// The three DNS reads below go through do instead of the client library,
// which returns false or an empty list when the response lacks the key.
// Importing that would record "no nameservers" for a tailnet that has some.

// magicDNS reports whether MagicDNS is on.
func (c *Client) magicDNS(ctx context.Context) (bool, error) {
	// A pointer tells null from false.
	var on *bool
	if err := c.getField(ctx, "dns/preferences", "magicDNS", &on); err != nil {
		return false, err
	}
	if on == nil {
		return false, errors.New(`the response has no value for "magicDNS"`)
	}
	return *on, nil
}

// nameservers returns the global nameservers, in order.
func (c *Client) nameservers(ctx context.Context) ([]string, error) {
	var list []string
	if err := c.getField(ctx, "dns/nameservers", "dns", &list); err != nil {
		return nil, err
	}
	return nonNil(list), nil
}

// searchPaths returns the search paths, in order.
func (c *Client) searchPaths(ctx context.Context) ([]string, error) {
	var list []string
	if err := c.getField(ctx, "dns/searchpaths", "searchPaths", &list); err != nil {
		return nil, err
	}
	return nonNil(list), nil
}

// getField reads one key of a JSON object response. The key must be present;
// a null value leaves out unchanged, which for a list means empty.
func (c *Client) getField(ctx context.Context, path, key string, out any) error {
	var object map[string]json.RawMessage
	if err := c.do(ctx, http.MethodGet, path, nil, &object); err != nil {
		return err
	}
	value, ok := object[key]
	if !ok {
		return fmt.Errorf("the response has no %q", key)
	}
	return json.Unmarshal(value, out)
}

// splitDNS returns the nameservers of each split DNS domain.
func (c *Client) splitDNS(ctx context.Context) (map[string][]string, error) {
	v, err := c.ts.DNS().SplitDNS(ctx)
	if err != nil {
		return nil, err
	}
	if v == nil {
		v = map[string][]string{}
	}
	return v, nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// SetMagicDNS turns MagicDNS on or off.
func (c *Client) SetMagicDNS(ctx context.Context, on bool) error {
	return c.ts.DNS().SetPreferences(ctx, tsclient.DNSPreferences{MagicDNS: on})
}

// SetNameservers replaces the global nameservers.
func (c *Client) SetNameservers(ctx context.Context, nameservers []string) error {
	return c.ts.DNS().SetNameservers(ctx, nonNil(nameservers))
}

// SetSearchPaths replaces the search paths.
func (c *Client) SetSearchPaths(ctx context.Context, searchPaths []string) error {
	return c.ts.DNS().SetSearchPaths(ctx, nonNil(searchPaths))
}

// UpdateSplitDNS sets the nameservers of the domains in patch. A nil list
// deletes the domain. Domains that patch does not name are left as they are.
func (c *Client) UpdateSplitDNS(ctx context.Context, patch map[string][]string) error {
	_, err := c.ts.DNS().UpdateSplitDNS(ctx, tsclient.SplitDNSRequest(patch))
	return err
}

// Contacts returns the contact addresses. A contact without an address is
// nil. pending lists the contacts whose address still waits for verification.
func (c *Client) Contacts(ctx context.Context) (contacts tailnet.Contacts, pending []tailnet.PendingContact, err error) {
	got, err := c.ts.Contacts().Get(ctx)
	if err != nil {
		return tailnet.Contacts{}, nil, err
	}
	for _, k := range []struct {
		kind    string
		contact tsclient.Contact
	}{{"account", got.Account}, {"support", got.Support}, {"security", got.Security}} {
		if k.contact.NeedsVerification {
			pending = append(pending, tailnet.PendingContact{Kind: k.kind, Email: k.contact.Email, Fallback: k.contact.FallbackEmail})
		}
	}
	return tailnet.Contacts{
		Account:  nonEmpty(got.Account.Email),
		Support:  nonEmpty(got.Support.Email),
		Security: nonEmpty(got.Security.Email),
	}, pending, nil
}

// nonEmpty reports a contact without an address as not set.
func nonEmpty(email string) *string {
	if email == "" {
		return nil
	}
	return &email
}

// SetContact sets the address of the account, support or security contact.
func (c *Client) SetContact(ctx context.Context, kind, email string) error {
	return c.ts.Contacts().Update(ctx, tsclient.ContactType(kind), tsclient.UpdateContactRequest{Email: &email})
}

// Services and PutService work on the JSON objects themselves instead of the
// client library's type. That type would drop every field it does not list,
// and an update would then clear those fields on the server.

// Services returns every Tailscale Service of the tailnet.
func (c *Client) Services(ctx context.Context) ([]tailnet.Service, error) {
	// Read through getField for the same reason as the DNS lists: a
	// response without the list must not be taken for "no services", which
	// would plan every declared service as a creation.
	var list []map[string]json.RawMessage
	if err := c.getField(ctx, "vip-services", "vipServices", &list); err != nil {
		return nil, err
	}
	out := make([]tailnet.Service, 0, len(list))
	for _, object := range list {
		var s tailnet.Service
		for key, field := range map[string]any{"name": &s.Name, "comment": &s.Comment, "ports": &s.Ports, "tags": &s.Tags} {
			raw, ok := object[key]
			if !ok {
				continue
			}
			if err := json.Unmarshal(raw, field); err != nil {
				return nil, fmt.Errorf("service field %q: %w", key, err)
			}
			delete(object, key)
		}
		// From here on, one service has one representation, whatever form
		// the API gave it. Two reads of an unchanged service are then equal,
		// which apply relies on, and an import of the same tailnet always
		// writes the same file. Ports and tags are sets: a missing list is
		// an empty one, the order does not count, and neither does an entry
		// that is listed twice.
		s.Ports, s.Tags = set(s.Ports), set(s.Tags)
		for key, value := range object {
			canonical, err := canonicalJSON(value)
			if err != nil {
				return nil, fmt.Errorf("service field %q: %w", key, err)
			}
			object[key] = canonical
		}
		if len(object) > 0 {
			s.Other = object
		}
		out = append(out, s)
	}
	// By name, so that the result does not depend on the order of the list.
	// A list that cannot be told apart by name is not a state to plan writes
	// from.
	slices.SortFunc(out, func(a, b tailnet.Service) int { return strings.Compare(a.Name, b.Name) })
	for i, s := range out {
		if s.Name == "" {
			return nil, errors.New("the API returned a service without a name")
		}
		if i > 0 && out[i-1].Name == s.Name {
			return nil, fmt.Errorf("the API returned the service %q twice", s.Name)
		}
	}
	return out, nil
}

// set returns the distinct entries of list in sorted order. It never returns
// nil.
func set(list []string) []string {
	list = slices.Clone(nonNil(list))
	slices.Sort(list)
	return slices.Compact(list)
}

// canonicalJSON returns the value with object keys sorted and without
// insignificant whitespace. Numbers keep the digits they were written with.
func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// PutService creates the service, or replaces the one with the same name. It
// sends the fields in s.Other unchanged.
func (c *Client) PutService(ctx context.Context, s tailnet.Service) error {
	object := map[string]any{"name": s.Name}
	for key, value := range s.Other {
		object[key] = value
	}
	if s.Comment != "" {
		object["comment"] = s.Comment
	}
	if len(s.Ports) > 0 {
		object["ports"] = s.Ports
	}
	if len(s.Tags) > 0 {
		object["tags"] = s.Tags
	}
	return c.do(ctx, http.MethodPut, "vip-services/"+url.PathEscape(s.Name), object, nil)
}

// DeleteService deletes the service with the given name.
func (c *Client) DeleteService(ctx context.Context, name string) error {
	return c.ts.Services().Delete(ctx, name)
}
