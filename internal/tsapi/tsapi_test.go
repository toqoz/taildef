package tsapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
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
