package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/toqoz/taildef/internal/cli"
	"github.com/toqoz/taildef/internal/tailnet"
	"github.com/toqoz/taildef/internal/tsapi"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// The first interrupt cancels the command. After it, the default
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
		NewAPI: func(name string) (tailnet.API, error) {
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
