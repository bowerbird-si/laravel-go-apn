package laravelapn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	laravel "go.laravel.com"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// ErrNoApplicationContext reports that APNs notification delivery was invoked
// without a Laravel application context that registered [Package].
var ErrNoApplicationContext = errors.New("laravelapn: APNs delivery requires a Laravel application context")

// ErrNotConfigured reports that APNs credentials or topic were not configured.
var ErrNotConfigured = errors.New("laravelapn: APNs credentials are not configured")

// Service holds the application's shared [*apn.Client] (or any deferred
// non-production credential configuration error).
//
// Retrieve it from an application or request context with [From] or [TryFrom].
// String, GoString, Format, and LogValue omit credentials and URLs.
type Service struct {
	client *apn.Client
	err    error
}

// From returns the [*Service] installed on ctx's Laravel application. Like
// [laravel.ServicesOf], it panics if ctx carries no application that installed
// [Package].
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// TryFrom returns the [*Service] installed on ctx's Laravel application, or
// `(nil, false)` when ctx has no application or [Package] was not installed.
func TryFrom(ctx context.Context) (svc *Service, ok bool) {
	if ctx == nil {
		return nil, false
	}
	defer func() {
		if recover() != nil {
			svc = nil
			ok = false
		}
	}()
	s := laravel.ServicesOf[*Service](ctx)
	if s == nil {
		return nil, false
	}
	return s, true
}

// ConfigError returns the credential configuration error when the application
// booted outside production without APNs credentials, or nil if ready.
func (s *Service) ConfigError() error {
	if s == nil {
		return ErrNotConfigured
	}
	return s.err
}

// Client returns the shared [*apn.Client], or an error if the service was not
// configured with valid APNs credentials.
func (s *Service) Client() (*apn.Client, error) {
	if s == nil {
		return nil, ErrNotConfigured
	}
	if s.err != nil {
		return nil, s.err
	}
	if s.client == nil {
		return nil, ErrNotConfigured
	}
	return s.client, nil
}

// Send validates and delivers req to deviceToken through the application's
// shared [*apn.Client].
func (s *Service) Send(ctx context.Context, deviceToken string, req apn.Request) (apn.Response, error) {
	client, err := s.Client()
	if err != nil {
		return apn.Response{}, err
	}
	return client.Send(ctx, deviceToken, req)
}

// Send is a convenience helper calling [Service.Send] on ctx's application.
func Send(ctx context.Context, deviceToken string, req apn.Request) (apn.Response, error) {
	svc, ok := TryFrom(ctx)
	if !ok {
		return apn.Response{}, ErrNoApplicationContext
	}
	return svc.Send(ctx, deviceToken, req)
}

// String formats s safely without exposing credentials or URLs.
func (s Service) String() string {
	return fmt.Sprintf("laravelapn.Service{Ready:%t}", s.client != nil && s.err == nil)
}

// GoString implements [fmt.GoStringer] safely.
func (s Service) GoString() string {
	return s.String()
}

// Format implements [fmt.Formatter] safely.
func (s Service) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(s.String()))
}

// LogValue implements [slog.LogValuer] safely.
func (s Service) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (s Service) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// MarshalJSON implements [json.Marshaler] safely.
func (s Service) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}
