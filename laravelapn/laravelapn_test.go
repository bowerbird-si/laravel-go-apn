package laravelapn_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/notification"

	apn "github.com/bowerbird-si/laravel-go-apn"
	"github.com/bowerbird-si/laravel-go-apn/laravelapn"
)

type device struct {
	route laravelapn.Route
}

func (d device) APNsRoute() laravelapn.Route {
	return d.route
}

type exampleNotification struct {
	req apn.Request
}

func (n exampleNotification) Via(any) []string {
	return []string{laravelapn.ChannelName}
}

func (n exampleNotification) Messages(context.Context, any) (notification.Messages, error) {
	return notification.Messages{
		Channels: []any{n.req},
	}, nil
}

func syntheticPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return der, pemBytes
}

func startH2CServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = &protocols
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestResolvesClientForImmediateAndQueuedNotifications(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2, got %s", r.Proto)
		}
		if r.Header.Get("apns-topic") != "com.example.app.route" {
			t.Errorf("expected route topic override, got %q", r.Header.Get("apns-topic"))
		}
		if r.Header.Get("authorization") == "" {
			t.Error("expected authorization header")
		}
		prefix := r.URL.Path[len("/3/device/") : len("/3/device/")+2]
		if prefix != "ab" && prefix != "cd" {
			t.Errorf("unexpected token prefix %q", prefix)
		}
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	der, _ := syntheticPEM(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelapn.New(func(cfg *laravelapn.Config) {
				cfg.Client = client
			}),
		},
	})

	tok1, err := apn.NewDeviceToken(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("tok1: %v", err)
	}
	tok2, err := apn.NewDeviceToken(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatalf("tok2: %v", err)
	}
	route, err := laravelapn.NewRoute(tok1, tok2)
	if err != nil {
		t.Fatalf("NewRoute: %v", err)
	}
	route, err = route.WithTopic("com.example.app.route")
	if err != nil {
		t.Fatalf("WithTopic: %v", err)
	}
	recipient := device{route: route}

	req := apn.NewRequest(apn.NewAlertPayload("Example", "Test"))
	req.Topic = "com.example.app.message"

	if err := notification.Send(app.Context(), exampleNotification{req: req}, any(recipient)); err != nil {
		t.Fatalf("notification.Send: %v", err)
	}
	if err := notification.Queue(app.Context(), exampleNotification{req: req}, any(recipient)); err != nil {
		t.Fatalf("notification.Queue: %v", err)
	}

	// Invalid request fails validation before sending or queueing.
	badPrio := apn.PriorityImmediate
	invalid := apn.NewRequest(apn.NewBackgroundPayload())
	invalid.PushType = apn.PushTypeBackground
	invalid.Priority = &badPrio
	var fe *apn.FieldError
	if err := notification.Send(app.Context(), exampleNotification{req: invalid}, any(recipient)); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "priority" {
		t.Fatalf("Send invalid: expected FieldError(priority), got %v", err)
	}
	if err := notification.Queue(app.Context(), exampleNotification{req: invalid}, any(recipient)); !errors.Is(err, apn.ErrInvalidRequest) {
		t.Fatalf("Queue invalid: expected ErrInvalidRequest, got %v", err)
	}

	if calls.Load() != 4 {
		t.Fatalf("expected 4 APNs deliveries (2 send + 2 queue), got %d", calls.Load())
	}
}

func TestRouteDeserializationValidatesTokensAndTopic(t *testing.T) {
	t.Parallel()

	token := strings.Repeat("AB", 32)
	var route laravelapn.Route
	raw := fmt.Sprintf(`{"device_tokens":[%q],"topic":"com.example.app"}`, token)
	if err := json.Unmarshal([]byte(raw), &route); err != nil {
		t.Fatalf("unmarshal valid route: %v", err)
	}
	toks := route.DeviceTokens()
	if len(toks) != 1 || toks[0].Value() != strings.Repeat("ab", 32) {
		t.Fatalf("unexpected tokens: %v", toks)
	}
	if route.Topic() != "com.example.app" {
		t.Fatalf("unexpected topic: %q", route.Topic())
	}
	if strings.Contains(fmt.Sprintf("%v %#v %s", route, route, route), toks[0].Value()) {
		t.Fatal("Route formatting leaked raw device token")
	}

	for _, invalid := range []string{
		`{"device_tokens":[]}`,
		`{"device_tokens":["invalid"]}`,
		fmt.Sprintf(`{"device_tokens":[%q],"topic":"com.example.app\n"}`, token),
	} {
		var r laravelapn.Route
		if err := json.Unmarshal([]byte(invalid), &r); err == nil {
			t.Fatalf("expected unmarshal error for %s", invalid)
		}
	}
}

func TestCallingHelperOutsideContextReturnsError(t *testing.T) {
	t.Parallel()

	req := apn.NewRequest(apn.NewAlertPayload("Example", "Test"))
	if _, err := laravelapn.Send(context.Background(), strings.Repeat("ab", 32), req); !errors.Is(err, laravelapn.ErrNoApplicationContext) {
		t.Fatalf("expected ErrNoApplicationContext, got %v", err)
	}
	if _, ok := laravelapn.TryFrom(context.Background()); ok {
		t.Fatal("TryFrom(Background) should return false")
	}
}

func TestEnvironmentBootAndConfigRedaction(t *testing.T) {
	t.Parallel()

	// Without credentials, non-production boots and returns ErrNotConfigured on Send.
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelapn.New()},
	})
	svc := laravelapn.From(app.Context())
	if !errors.Is(svc.ConfigError(), laravelapn.ErrNotConfigured) {
		t.Fatalf("ConfigError = %v", svc.ConfigError())
	}
	if _, err := svc.Send(app.Context(), strings.Repeat("ab", 32), apn.NewRequest(apn.NewAlertPayload("T", "B"))); !errors.Is(err, laravelapn.ErrNotConfigured) {
		t.Fatalf("Send without credentials = %v", err)
	}

	// Production requires valid credentials.
	prodCfg := func() *config.Config {
		c := laraveltest.Config()
		c.App.Env = config.Production
		return c
	}
	if _, err := laravel.New(laravel.Options{
		Config:   prodCfg(),
		Env:      config.NewEnv(nil),
		Packages: []laravel.Package{laravelapn.New()},
	}); !errors.Is(err, laravelapn.ErrNotConfigured) {
		t.Fatalf("production missing creds: got %v", err)
	}

	// Invalid APNS_BASE_URL (including invalid port :0) stops boot in every environment.
	for _, badBaseURL := range []string{"http://example.test", "https://example.test:0", "https://example.test:70000"} {
		if _, err := laravel.New(laravel.Options{
			Config:   laraveltest.Config(),
			Env:      config.NewEnv(map[string]string{"APNS_BASE_URL": badBaseURL}),
			Packages: []laravel.Package{laravelapn.New()},
		}); !errors.Is(err, apn.ErrInvalidBaseURL) {
			t.Fatalf("invalid APNS_BASE_URL %q: got %v", badBaseURL, err)
		}
	}

	// Valid key file boots cleanly in production.
	_, pemBytes := syntheticPEM(t)
	keyPath := filepath.Join(t.TempDir(), "AuthKey.p8")
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	if _, err := laravel.New(laravel.Options{
		Config: prodCfg(),
		Env: config.NewEnv(map[string]string{
			"APNS_KEY_ID":           "EXAMPLEKEY",
			"APNS_TEAM_ID":          "EXAMPLETEAM",
			"APNS_TOPIC":            "com.example.app",
			"APNS_PRIVATE_KEY_PATH": keyPath,
			"APNS_ENVIRONMENT":      "sandbox",
			"APNS_TOKEN_TTL":        "45m",
		}),
		Packages: []laravel.Package{laravelapn.New()},
	}); err != nil {
		t.Fatalf("valid production boot failed: %v", err)
	}

	// Config redaction never leaks PEM contents, paths, or custom URLs.
	cfg := laravelapn.Config{
		KeyID:          "EXAMPLEKEY",
		TeamID:         "EXAMPLETEAM",
		Topic:          "com.example.app",
		PrivateKeyPEM:  pemBytes,
		PrivateKeyPath: keyPath,
		BaseURL:        "https://secret-host.example.test/prefix",
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cfg", "cfg", cfg, "svc", svc)
	dump := fmt.Sprintf("%v %+v %#v %s %s", cfg, cfg, cfg, cfg, logBuf.String())
	for _, secret := range []string{"PRIVATE KEY", keyPath, "secret-host.example.test"} {
		if strings.Contains(dump, secret) {
			t.Fatalf("Config formatting leaked %q: %s", secret, dump)
		}
	}
}

func TestMultiDevicePartialFailureAttemptsRemainingTokensAndReturnsFirstError(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int64
	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		prefix := r.URL.Path[len("/3/device/") : len("/3/device/")+2]
		switch prefix {
		case "aa":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"reason":"BadDeviceToken"}`))
		case "bb":
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"reason":"Unregistered","timestamp":1000}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))

	der, _ := syntheticPEM(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelapn.New(func(cfg *laravelapn.Config) {
				cfg.Client = client
			}),
		},
	})

	tok1, _ := apn.NewDeviceToken(strings.Repeat("aa", 32))
	tok2, _ := apn.NewDeviceToken(strings.Repeat("bb", 32))
	tok3, _ := apn.NewDeviceToken(strings.Repeat("cc", 32))
	route, err := laravelapn.NewRoute(tok1, tok2, tok3)
	if err != nil {
		t.Fatalf("NewRoute: %v", err)
	}

	req := apn.NewRequest(apn.NewAlertPayload("Example", "Partial failure"))
	err = notification.Send(app.Context(), exampleNotification{req: req}, any(device{route: route}))
	var rejErr *apn.RejectionError
	if !errors.As(err, &rejErr) || rejErr.Rejection.Reason != apn.ReasonBadDeviceToken {
		t.Fatalf("expected first rejection (BadDeviceToken), got %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected all 3 device tokens to be attempted, got %d", attempts.Load())
	}
}
