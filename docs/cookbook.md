# Cookbook

Task-focused recipes for direct `apn.Client` delivery, stale device token pruning, silent background notifications, standalone core usage, and local HTTP/2 testing.

## Send directly and prune invalid device tokens

Use `Client.Send` when you need APNs response headers (`APNsID`, `APNsUniqueID`) or structured token-pruning decisions from `Rejection.ShouldRemoveToken()`.

```go
package app

import (
	"context"
	"errors"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

func sendAndCheckPruning(
	ctx context.Context,
	client *apn.Client,
	deviceToken string,
	registeredAtMs uint64,
) (shouldPrune bool, err error) {
	payload, err := apn.NewAlertPayload("Build finished", "Deployment succeeded").
		WithBadge(1).
		WithThreadID("deployments").
		WithCustomField("release", "0.1.0")
	if err != nil {
		return false, err
	}
	prio := apn.PriorityImmediate
	req := apn.NewRequest(payload)
	req.Priority = &prio
	req.CollapseID = "deploy-status"

	resp, err := client.Send(ctx, deviceToken, req)
	if err == nil {
		_ = resp.APNsID
		_ = resp.APNsUniqueID
		return false, nil
	}

	var rejErr *apn.RejectionError
	if errors.As(err, &rejErr) && rejErr.Rejection.ShouldRemoveToken() {
		rej := rejErr.Rejection
		// Scope deletion to the matching topic and environment.
		// For 410 Unregistered, require Timestamp and compare against your
		// stored registration time so a refreshed token is not removed.
		stale := rej.Reason != apn.ReasonUnregistered ||
			(rej.Timestamp != nil && *rej.Timestamp >= registeredAtMs)
		return stale, nil
	}
	return false, err
}
```

### How it works and pitfalls

- `Rejection.ShouldRemoveToken()` returns `true` for `ReasonBadDeviceToken`, `ReasonUnregistered`, and `ReasonDeviceTokenNotForTopic`.
- Never delete a token globally on `ReasonBadDeviceToken` without checking that the client's `Environment` matches the token's build (Sandbox vs Production).
- For `ReasonExpiredProviderToken`, call `client.InvalidateToken()` before retrying so the next request signs a fresh JWT.

## Send a silent background notification

Apple requires `apns-push-type: background`, `apns-priority: 5` (`PriorityConservePower`), and `content-available: 1` without `alert`, `sound`, or `badge`.

```go
package app

import apn "github.com/bowerbird-si/laravel-go-apn"

func backgroundSyncRequest() (apn.Request, error) {
	payload, err := apn.NewBackgroundPayload().WithCustomField("sync", true)
	if err != nil {
		return apn.Request{}, err
	}
	prio := apn.PriorityConservePower
	req := apn.NewRequest(payload)
	req.PushType = apn.PushTypeBackground
	req.Priority = &prio
	if err := req.Validate(); err != nil {
		return apn.Request{}, err
	}
	return req, nil
}
```

Leaving `req.Priority` nil on a `PushTypeBackground` request automatically defaults `apns-priority` to `5`. Setting `PriorityImmediate` or `PriorityLow`, or adding an alert, sound, or badge, fails `Validate()` before contacting APNs.

## Build a standalone client without Laravel

Import only `github.com/bowerbird-si/laravel-go-apn` to use `Signer`, `TokenCache`, `Payload`, `Request`, and `Client` with zero external dependencies:

```go
package app

import (
	"time"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

func buildStandaloneClient(pemBytes []byte, envName string) (*apn.Client, error) {
	env, err := apn.ParseEnvironment(envName)
	if err != nil {
		return nil, err
	}
	signer, err := apn.NewSignerFromPKCS8PEM(pemBytes, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		return nil, err
	}
	return apn.NewClient(
		signer,
		"com.example.app",
		apn.WithEnvironment(env),
		apn.WithTokenTTL(45*time.Minute),
	)
}
```

## Test delivery locally against a loopback HTTP/2 (`h2c`) server

Use `httptest.NewUnstartedServer` with Go's standard `http.Protocols.SetUnencryptedHTTP2(true)` and `apn.WithInsecureLoopbackBaseURL` to verify full HTTP/2 requests and ES256 signatures without hitting Apple's servers:

```go
package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

func testLoopbackH2C(t *testing.T, signer *apn.Signer, pub *ecdsa.PublicKey) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwt, ok := strings.CutPrefix(r.Header.Get("authorization"), "bearer ")
		if !ok {
			t.Errorf("missing bearer authorization header")
		} else {
			parts := strings.Split(jwt, ".")
			if len(parts) != 3 {
				t.Errorf("expected 3 JWT segments, got %d", len(parts))
			} else {
				sig, err := base64.RawURLEncoding.DecodeString(parts[2])
				if err != nil || len(sig) != 64 {
					t.Errorf("invalid ES256 signature")
				} else {
					digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
					rInt := new(big.Int).SetBytes(sig[:32])
					sInt := new(big.Int).SetBytes(sig[32:])
					if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
						t.Errorf("ES256 signature verification failed")
					}
				}
			}
		}
		w.Header().Set("apns-id", "01234567-89ab-cdef-0123-456789abcdef")
		w.WriteHeader(http.StatusOK)
	}))
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = &protocols
	srv.Start()
	defer srv.Close()

	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	req := apn.NewRequest(apn.NewAlertPayload("Example", "Local test"))
	if _, err := client.Send(context.Background(), strings.Repeat("ab", 32), req); err != nil {
		t.Fatal(err)
	}
}
```
