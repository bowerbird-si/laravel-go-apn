# Specification: `laravel-go-apn`

## Purpose

`laravel-go-apn` is the Go twin of [`laravel-rust-apn`](https://github.com/bowerbird-si/laravel-rust-apn). It provides an Apple Push Notification service (APNs) HTTP/2 provider client using only the Go standard library in the core `apn` package, plus a Laravel for Go v0.5.0 notification channel in the `laravelapn` subpackage.

## Design goals

- **Real ES256 `.p8` JWT signing.** `Signer` parses single-block PKCS#8 PEM (`.p8`) or DER P-256 private keys using `encoding/pem` and `crypto/x509`, validates `keyID` and `teamID`, and produces RFC 7515 compact JWS tokens with fixed 64-byte IEEE P1363 `(r || s)` signatures using `crypto/ecdsa` and `crypto/sha256`.
- **50-minute provider token cache.** `TokenCache` shares a signed JWT across concurrent callers for `DefaultTokenTTL` (50 minutes / 3,000 seconds, configurable within 1,200–3,540 seconds to respect Apple's 20-minute refresh floor and 60-minute expiry), handles clock rollbacks safely, and supports explicit `Invalidate()`.
- **Hardened HTTP/2 transport.** `Client` targets `https://api.push.apple.com` (Production) or `https://api.sandbox.push.apple.com` (Sandbox) over HTTP/2 (`net/http` `Protocols` with HTTP/2 over TLS ALPN), disables HTTP redirects (`http.ErrUseLastResponse`) so provider JWTs never leak cross-origin, caps response reads (default 64 KiB) for both 200 and non-200 responses, enforces HTTPS base URLs (with loopback-only proxy-disabled `h2c` mode for local testing), and redacts keys, tokens, URLs, and raw upstream response text from `String`, `GoString`, `Format`, `LogValue`, and error strings.
- **Protocol validation before sending.** Validates hex device tokens (64–256 even-length ASCII hex characters, normalized lowercase, trimming ASCII whitespace only), payload byte caps (4,096 B standard, 5,120 B VoIP), reserved `"aps"` custom keys, duplicate `"aps"` JSON keys, background push rules (`apns-priority: 5`, `content-available: 1`, and no `alert`/`sound`/`badge`), `apns-id` hyphenated UUID format, `apns-collapse-id` (max 64 bytes, visible ASCII), and typed `Rejection.ShouldRemoveToken()` (`BadDeviceToken`, `Unregistered`, `DeviceTokenNotForTopic`). Supported push types in v0.1.0 are `alert`, `background`, `location`, `voip`, `complication`, `fileprovider`, and `pushtotalk`.
- **Framework-free core + Laravel for Go v0.5.0 adapter.** Root package `apn` imports only the Go standard library (clean on `GOARCH=386`). Subpackage `laravelapn` integrates with `go.laravel.com` v0.5.0 via `Package`, `Service`, `Route`, `Notifiable`, and `Channel`, validating requests before sending or queueing.

## Out of scope

- Certificate-based (`.p12` / mTLS) APNs authentication.
- Push types added by Apple outside the seven v0.1.0 types (`liveactivity`, `mdm`, `widgets`).
- Automatic retry policies or queue backoff configuration inside the core client.
