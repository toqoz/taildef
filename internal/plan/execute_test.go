package plan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/toqoz/taildef/internal/config"
	"github.com/toqoz/taildef/internal/faketailscale"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

// Read asks for every managed section at once instead of waiting for each
// response before sending the next request.
func TestReadReadsSectionsConcurrently(t *testing.T) {
	const sections = 4
	fake := faketailscale.New()
	var arrived atomic.Int32
	allArrived := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == sections {
			close(allArrived)
		}
		select {
		case <-allArrived:
		case <-release:
		}
		fake.ServeHTTP(w, r)
	}))
	defer server.Close()
	defer close(release)

	api, err := tsapi.New(context.Background(), fake.Tailnet, tsapi.Options{BaseURL: server.URL, APIKey: fake.APIKey})
	if err != nil {
		t.Fatal(err)
	}
	policy := "policy.hujson"
	cfg := &config.Config{
		Policy:   &policy,
		Settings: &tailnet.Settings{},
		Contacts: &tailnet.Contacts{},
		Services: &map[string]tailnet.ServiceSpec{},
	}
	var readErr error
	done := make(chan struct{})
	go func() {
		_, readErr = Read(context.Background(), api, cfg)
		close(done)
	}()

	select {
	case <-allArrived:
		<-done
	case <-done:
		select {
		case <-allArrived:
		default:
			t.Fatalf("Read finished before all sections were requested: %v", readErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the sections were not read concurrently")
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
}

// When the token exchange fails, Read asks once for the token instead of
// once per section, and a later call tries the exchange again.
func TestReadFetchesAFailedTokenOnce(t *testing.T) {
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
	policy := "policy.hujson"
	cfg := &config.Config{
		Policy:   &policy,
		Settings: &tailnet.Settings{},
		DNS: &tailnet.DNS{
			MagicDNS:    new(bool),
			Nameservers: new([]string),
			SearchPaths: new([]string),
			SplitDNS:    new(map[string][]string),
		},
		Contacts: &tailnet.Contacts{},
		Services: &map[string]tailnet.ServiceSpec{},
	}
	if _, err := Read(context.Background(), api, cfg); err == nil {
		t.Fatal("the read succeeded")
	}
	if got := exchanges.Load(); got != 1 {
		t.Errorf("token exchanges = %d, want 1", got)
	}
	if got := apiRequests.Load(); got != 0 {
		t.Errorf("API requests = %d, want 0", got)
	}

	if _, err := Read(context.Background(), api, cfg); err == nil {
		t.Fatal("the retry succeeded")
	}
	if got := exchanges.Load(); got != 2 {
		t.Errorf("token exchanges after a later call = %d, want 2", got)
	}
}
