package tsapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/toqoz/gopwt/v3/assert"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

// A token endpoint that never answers must not keep the command from
// stopping when it is interrupted.
func TestCancellingEndsAnOAuthTokenRequest(t *testing.T) {
	release := make(chan struct{})
	asked := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case asked <- struct{}{}:
		default:
		}
		<-release
	}))
	defer server.Close()
	defer close(release)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	api, err := tsapi.New(ctx, "example.com", tsapi.Options{BaseURL: server.URL, OAuthClientID: "id", OAuthClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := api.Settings(ctx)
		done <- err
	}()

	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the token endpoint was not asked")
	}
	cancel()
	select {
	case err := <-done:
		assert.OK(t, err != nil)
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not end after the context was cancelled")
	}
}

func services(t *testing.T, body string) ([]string, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	defer server.Close()
	api, err := tsapi.New(context.Background(), "example.com", tsapi.Options{BaseURL: server.URL, APIKey: "key"})
	if err != nil {
		t.Fatal(err)
	}
	list, err := api.Services(context.Background())
	var out []string
	for _, s := range list {
		out = append(out, s.Name+" "+strings.Join(s.Ports, ",")+" "+strings.Join(s.Tags, ","))
	}
	return out, err
}

func TestServicesAreNormalized(t *testing.T) {
	got, err := services(t, `{"vipServices": [
		{"name": "svc:web", "ports": ["tcp:443", "tcp:80", "tcp:443"], "tags": ["tag:b", "tag:a"]},
		{"name": "svc:db"}
	]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"svc:db  ", "svc:web tcp:443,tcp:80 tag:a,tag:b"}
	assert.OK(t, slices.Equal(got, want))
}

// The same name can be spelled in more than one way in JSON.
func TestServicesWithOneNameAreRejected(t *testing.T) {
	_, err := services(t, `{"vipServices": [{"name": "\u0073vc:web"}, {"name": "svc:db"}, {"name": "svc:web"}]}`)
	if err == nil || !strings.Contains(err.Error(), `"svc:web" twice`) {
		t.Errorf("error = %v, want the repeated name reported", err)
	}
}

func TestNewRejectsCredentialsItCannotUse(t *testing.T) {
	for name, tc := range map[string]struct {
		opts tsapi.Options
		want string
	}{
		"none":              {tsapi.Options{}, "no credentials"},
		"two methods":       {tsapi.Options{APIKey: "k", OAuthClientID: "id", OAuthClientSecret: "s"}, "ambiguous credentials"},
		"secret without id": {tsapi.Options{OAuthClientSecret: "s"}, "TAILSCALE_OAUTH_CLIENT_ID is required"},
		"token without id":  {tsapi.Options{IDToken: "t"}, "TAILSCALE_OAUTH_CLIENT_ID is required"},
	} {
		if _, err := tsapi.New(context.Background(), "example.com", tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", name, err, tc.want)
		}
	}
	if _, err := tsapi.New(context.Background(), "-", tsapi.Options{APIKey: "k"}); err == nil {
		t.Error("the default tailnet was accepted")
	}
}

// With an ID token, the token is exchanged for an access token, and the
// requests carry that.
func TestWorkloadIdentityExchangesTheIDToken(t *testing.T) {
	// The client library checks the form and the expiry of the token, not
	// its signature.
	part := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	idToken := part(map[string]string{"alg": "none"}) + "." + part(map[string]any{"exp": time.Now().Add(time.Hour).Unix()}) + ".sig"

	var exchanged, authorized string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/oauth/token-exchange":
			r.ParseForm()
			exchanged = r.PostForm.Get("client_id") + " " + r.PostForm.Get("jwt")
			w.Write([]byte(`{"access_token": "exchanged-token", "token_type": "Bearer", "expires_in": 3600}`))
		default:
			authorized = r.Header.Get("Authorization")
			w.Write([]byte(`{"httpsEnabled": true}`))
		}
	}))
	defer server.Close()

	api, err := tsapi.New(context.Background(), "example.com", tsapi.Options{BaseURL: server.URL, OAuthClientID: "client-id", IDToken: idToken})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := api.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if settings.HTTPSEnabled == nil || !*settings.HTTPSEnabled {
		t.Errorf("settings = %+v", settings)
	}
	assert.OK(t, exchanged == "client-id "+idToken)
	assert.OK(t, authorized == "Bearer exchanged-token")
}

// A read that the server refuses for the moment is sent again, with each kind
// of credentials. A write and a token request are sent once.
func TestTemporaryFailuresOfReadsAreRetried(t *testing.T) {
	defer tsapi.SetRetryWait(time.Millisecond)()
	part := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	idToken := part(map[string]string{"alg": "none"}) + "." + part(map[string]any{"exp": time.Now().Add(time.Hour).Unix()}) + ".sig"

	for name, opts := range map[string]tsapi.Options{
		"API key":           {APIKey: "key"},
		"OAuth":             {OAuthClientID: "id", OAuthClientSecret: "secret"},
		"workload identity": {OAuthClientID: "id", IDToken: idToken},
	} {
		for _, status := range []int{429, 502, 503, 504} {
			t.Run(fmt.Sprintf("%s %d", name, status), func(t *testing.T) {
				var mu sync.Mutex
				seen := map[string]int{}
				fail := map[string]int{"GET /api/v2/tailnet/example.com/settings": 2, "GET /api/v2/tailnet/example.com/dns/split-dns": 2}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					key := r.Method + " " + r.URL.Path
					seen[key]++
					w.Header().Set("Content-Type", "application/json")
					switch {
					case strings.HasPrefix(r.URL.Path, "/api/v2/oauth/"):
						// Only the exchange of an ID token is made to fail. The
						// OAuth library sends a failed request for a client
						// secret a second time by itself, in another form.
						if seen[key] == 1 && r.URL.Path == "/api/v2/oauth/token-exchange" {
							w.WriteHeader(status)
							return
						}
						w.Write([]byte(`{"access_token": "t", "token_type": "Bearer", "expires_in": 3600}`))
					case seen[key] <= fail[key] || r.Method != http.MethodGet:
						w.WriteHeader(status)
						w.Write([]byte(`{"message": "busy"}`))
					default:
						w.Write([]byte(`{}`))
					}
				}))
				defer server.Close()
				opts.BaseURL = server.URL
				ctx := context.Background()

				api, err := tsapi.New(ctx, "example.com", opts)
				if err != nil {
					t.Fatal(err)
				}
				_, err = api.Settings(ctx)
				if opts.IDToken != "" {
					// The first token request failed and was not sent again.
					assert.Require(t, err != nil)
					_, err = api.Settings(ctx)
				}
				if err != nil {
					t.Fatalf("read through do: %v", err)
				}
				if _, err := api.ReadDNS(ctx, tailnet.DNS{SplitDNS: &map[string][]string{}}); err != nil {
					t.Fatalf("read through the client library: %v", err)
				}
				if err := api.UpdateSettings(ctx, tailnet.Settings{}); err == nil {
					t.Fatal("the write succeeded")
				}
				mu.Lock()
				defer mu.Unlock()
				for key, want := range map[string]int{
					"GET /api/v2/tailnet/example.com/settings":      3,
					"GET /api/v2/tailnet/example.com/dns/split-dns": 3,
					"PATCH /api/v2/tailnet/example.com/settings":    1,
				} {
					assert.OK(t, seen[key] == want)
				}
				if n := seen["POST /api/v2/oauth/token-exchange"]; opts.IDToken != "" && n != 2 {
					t.Errorf("the ID token was exchanged %d time(s), want 2", n)
				}
				if n := seen["POST /api/v2/oauth/token"]; opts.OAuthClientSecret != "" && n != 1 {
					t.Errorf("the access token was requested %d time(s), want 1", n)
				}
			})
		}
	}
}

// A read that keeps failing is given up after three attempts, with the
// server's answer as the error. Other failures are not retried.
func TestRetriesOfReadsEnd(t *testing.T) {
	defer tsapi.SetRetryWait(time.Millisecond)()
	for _, tc := range []struct {
		status int
		header string
		want   int
	}{
		{503, "", 3},
		{429, "0", 3},
		{429, "3600", 1},
		{429, "soon", 1},
		{500, "", 1},
		{403, "", 1},
		{404, "", 1},
	} {
		t.Run(fmt.Sprintf("%d %q", tc.status, tc.header), func(t *testing.T) {
			var sent atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(`{"message": "the reason"}`))
			}))
			defer server.Close()
			api, err := tsapi.New(context.Background(), "example.com", tsapi.Options{BaseURL: server.URL, APIKey: "key"})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_, err = api.Settings(context.Background())
			if err == nil || !strings.Contains(err.Error(), "the reason") {
				t.Errorf("error = %v", err)
			}
			// A wait that cannot fit into the timeout is not started.
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("the read ended after %v", d)
			}
			if n := int(sent.Load()); n != tc.want {
				t.Errorf("sent %d time(s), want %d", n, tc.want)
			}
		})
	}
}

// A wait for the next attempt ends when the caller gives up.
func TestCancellingEndsTheWaitForARetry(t *testing.T) {
	defer tsapi.SetRetryWait(time.Hour)()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	api, err := tsapi.New(context.Background(), "example.com", tsapi.Options{BaseURL: server.URL, APIKey: "key"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := api.Settings(ctx); err == nil {
		t.Fatal("the read succeeded")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the read ended after %v", d)
	}
}

// ReadDNS asks for every managed DNS key at once instead of waiting for each
// response before sending the next request.
func TestReadDNSReadsKeysConcurrently(t *testing.T) {
	const keys = 4
	var arrived atomic.Int32
	allArrived := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == keys {
			close(allArrived)
		}
		select {
		case <-allArrived:
		case <-release:
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/tailnet/example.com/dns/preferences":
			w.Write([]byte(`{"magicDNS": true}`))
		case "/api/v2/tailnet/example.com/dns/nameservers":
			w.Write([]byte(`{"dns": ["1.1.1.1"]}`))
		case "/api/v2/tailnet/example.com/dns/searchpaths":
			w.Write([]byte(`{"searchPaths": ["corp.example.com"]}`))
		case "/api/v2/tailnet/example.com/dns/split-dns":
			w.Write([]byte(`{"corp.example.com": ["10.0.0.53"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(release)

	api, err := tsapi.New(context.Background(), "example.com", tsapi.Options{BaseURL: server.URL, APIKey: "key"})
	if err != nil {
		t.Fatal(err)
	}
	want := tailnet.DNS{
		MagicDNS:    new(bool),
		Nameservers: new([]string),
		SearchPaths: new([]string),
		SplitDNS:    new(map[string][]string),
	}
	var readErr error
	done := make(chan struct{})
	go func() {
		_, readErr = api.ReadDNS(context.Background(), want)
		close(done)
	}()

	select {
	case <-allArrived:
		<-done
	case <-done:
		select {
		case <-allArrived:
		default:
			t.Fatalf("ReadDNS finished before all keys were requested: %v", readErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the DNS keys were not read concurrently")
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
}

// When the token exchange fails, ReadDNS asks once for the token instead of
// once per DNS key, and a later call tries the exchange again.
func TestReadDNSFetchesAFailedTokenOnce(t *testing.T) {
	part := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	idToken := part(map[string]string{"alg": "none"}) + "." + part(map[string]any{"exp": time.Now().Add(time.Hour).Unix()}) + ".sig"

	var exchanges, apiRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/oauth/token-exchange" {
			exchanges.Add(1)
			http.Error(w, `{"message":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		apiRequests.Add(1)
		http.Error(w, `{"message":"unexpected request"}`, http.StatusInternalServerError)
	}))
	defer server.Close()

	api, err := tsapi.New(context.Background(), "example.com", tsapi.Options{
		BaseURL:       server.URL,
		OAuthClientID: "client-id",
		IDToken:       idToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := tailnet.DNS{
		MagicDNS:    new(bool),
		Nameservers: new([]string),
		SearchPaths: new([]string),
		SplitDNS:    new(map[string][]string),
	}
	if _, err := api.ReadDNS(context.Background(), want); err == nil {
		t.Fatal("the read succeeded")
	}
	if got := exchanges.Load(); got != 1 {
		t.Errorf("token exchanges = %d, want 1", got)
	}
	if got := apiRequests.Load(); got != 0 {
		t.Errorf("API requests = %d, want 0", got)
	}

	if _, err := api.ReadDNS(context.Background(), want); err == nil {
		t.Fatal("the retry succeeded")
	}
	if got := exchanges.Load(); got != 2 {
		t.Errorf("token exchanges after a later call = %d, want 2", got)
	}
}
