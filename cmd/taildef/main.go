// Command taildef manages the tailnet-wide configuration of a Tailscale
// network from files, and keeps no state between runs.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/toqoz/taildef/internal/tsapi"
)

func main() {
	// A closed stdout must not kill the process between a write to the
	// tailnet and the report of it. Ignored, the signal becomes an error
	// from the write, which is handled.
	signal.Ignore(syscall.SIGPIPE)

	// SIGTERM is handled like an interrupt. A CI runner that stops the job
	// sends it, and an apply that is cut off must still report what it wrote.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// The first signal cancels the command. After it, the default
	// behavior is restored, so that a second one ends the process even if
	// something does not honor the cancellation.
	go func() {
		<-ctx.Done()
		stop()
	}()

	a := app{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		opts: tsapi.Options{
			BaseURL:           os.Getenv("TAILSCALE_BASE_URL"),
			APIKey:            os.Getenv("TAILSCALE_API_KEY"),
			OAuthClientID:     os.Getenv("TAILSCALE_OAUTH_CLIENT_ID"),
			OAuthClientSecret: os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET"),
			IDToken:           os.Getenv("TAILSCALE_ID_TOKEN"),
		},
	}
	os.Exit(a.run(ctx, os.Args[1:]))
}
