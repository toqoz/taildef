package plan

import (
	"context"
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
	done := make(chan error, 1)
	go func() {
		_, err := Read(context.Background(), api, cfg)
		done <- err
	}()

	select {
	case <-allArrived:
	case err := <-done:
		t.Fatalf("Read finished before all sections were requested: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the sections were not read concurrently")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
