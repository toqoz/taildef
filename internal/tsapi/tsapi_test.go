package tsapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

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
		if err == nil {
			t.Error("a request without a token succeeded")
		}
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
	if !slices.Equal(got, want) {
		t.Errorf("services = %q, want %q", got, want)
	}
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
	if exchanged != "client-id "+idToken {
		t.Errorf("exchanged %q", exchanged)
	}
	if authorized != "Bearer exchanged-token" {
		t.Errorf("the request carried %q", authorized)
	}
}
