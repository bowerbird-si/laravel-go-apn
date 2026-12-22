# Getting started

Install `laravel-go-apn`, load an Apple `.p8` key, and send push notifications through the standalone `apn` HTTP/2 client or the `laravelapn` notification channel.

## Requirements

- Go **1.27** or newer
- Optional: Laravel for Go (**go.laravel.com v0.5.0**) when using the `laravelapn` subpackage

## Installation

```sh
go get github.com/bowerbird-si/laravel-go-apn
```

The root `apn` package imports only the Go standard library (`crypto/ecdsa`, `crypto/x509`, `net/http`) and builds on 32-bit `GOARCH=386`. Import `github.com/bowerbird-si/laravel-go-apn/laravelapn` only when integrating with Laravel for Go.

## Send a push notification directly with `apn`

Load your PKCS#8 `.p8` key with `apn.NewSignerFromPKCS8PEM` (or `apn.NewSignerFromPKCS8DER`), build one shared `*apn.Client` at application startup so provider JWTs are reused across requests, and call `Send`:

```go
package main

import (
	"context"
	"os"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

func newSharedClient(pemPath string) (*apn.Client, error) {
	pemBytes, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, err
	}
	signer, err := apn.NewSignerFromPKCS8PEM(pemBytes, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		return nil, err
	}
	return apn.NewClient(signer, "com.example.app", apn.WithEnvironment(apn.EnvironmentSandbox))
}

func sendPush(ctx context.Context, client *apn.Client, deviceToken string) error {
	req := apn.NewRequest(apn.NewAlertPayload("Example", "A new message").WithBadge(1))
	_, err := client.Send(ctx, deviceToken, req)
	return err
}
```

## Configure the Laravel for Go `laravelapn` channel

Register `laravelapn.New()` in your `laravel.Options.Packages` list. The package reads `APNS_*` environment variables (`APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_TOPIC`, `APNS_PRIVATE_KEY_PATH` or `APNS_PRIVATE_KEY`, `APNS_ENVIRONMENT`, `APNS_TOKEN_TTL`, `APNS_TIMEOUT`, `APNS_CONNECT_TIMEOUT`, `APNS_MAX_RESPONSE_BYTES`, `APNS_BASE_URL`):

```go
package app

import (
	"context"

	laravel "go.laravel.com"
	"go.laravel.com/notification"

	apn "github.com/bowerbird-si/laravel-go-apn"
	"github.com/bowerbird-si/laravel-go-apn/laravelapn"
)

type Device struct {
	Route laravelapn.Route
}

func (d Device) APNsRoute() laravelapn.Route {
	return d.Route
}

type NewMessage struct{}

func (NewMessage) Via(any) []string {
	return []string{laravelapn.ChannelName}
}

func (NewMessage) Messages(context.Context, any) (notification.Messages, error) {
	req := apn.NewRequest(apn.NewAlertPayload("Example", "A new message"))
	return notification.Messages{Channels: []any{req}}, nil
}

func wireOptions() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{laravelapn.New()},
	}
}

func notifyDevice(ctx context.Context, deviceToken string) error {
	route, err := laravelapn.SingleRoute(deviceToken)
	if err != nil {
		return err
	}
	return notification.Send(ctx, NewMessage{}, any(Device{Route: route}))
}
```

Because `apn.Request` implements `Validate() error`, Laravel validates every notification before sending or queueing. For multi-device routes, note that a Laravel queue retry re-attempts the route from the beginning; use `laravelapn.SingleRoute` when each device needs independent retry isolation.

## Next

- Explore direct delivery, token pruning, background pushes, and local `h2c` testing in the [Cookbook](cookbook.md).
- Compare Go types and behaviour against the Rust twin in [Differences from the Rust package](differences-from-rust.md).
- Review `.p8` key, redirect, and device token guidance in [Security](security.md).
