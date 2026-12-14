package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/toqoz/taildef/internal/cli"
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

	app := cli.App{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		NewAPI: func(name string) (*tsapi.Client, error) {
			return tsapi.New(tsapi.Options{
				Tailnet:           name,
				BaseURL:           os.Getenv("TAILSCALE_BASE_URL"),
				APIKey:            os.Getenv("TAILSCALE_API_KEY"),
				OAuthClientID:     os.Getenv("TAILSCALE_OAUTH_CLIENT_ID"),
				OAuthClientSecret: os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET"),
				IDToken:           os.Getenv("TAILSCALE_ID_TOKEN"),
			})
		},
	}
	os.Exit(app.Run(ctx, os.Args[1:]))
}
