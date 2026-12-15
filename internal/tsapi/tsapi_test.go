package tsapi_test

import (
	"context"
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
