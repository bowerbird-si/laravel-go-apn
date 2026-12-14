# ADR 0001: Stdlib ES256 Signing, HTTP/2 Transport, and `laravelapn` Adapter

## Status

Accepted

## Context

APNs HTTP/2 token-based authentication requires ES256 (ECDSA P-256 with SHA-256) compact JWTs signed with an Apple `.p8` PKCS#8 private key, producing fixed 64-byte raw `(r || s)` signatures, sent over HTTP/2. Apple rejects tokens older than 60 minutes (`ExpiredProviderToken`) and rate-limits refreshes more frequent than once every 20 minutes (`TooManyProviderTokenUpdates`). Go 1.27 includes `crypto/ecdsa`, `crypto/x509`, `encoding/pem`, and `net/http` with native HTTP/2 and unencrypted HTTP/2 (`Protocols.SetUnencryptedHTTP2(true)`) directly in the standard library.

## Decision

1. **Keep the root `apn` package 100% Go standard library.** Sign ES256 JWTs with `crypto/ecdsa` + `crypto/sha256` and parse PKCS#8 PEM/DER with `encoding/pem` + `crypto/x509`. Use `net/http.Protocols` for TLS ALPN HTTP/2 in production/sandbox and `SetUnencryptedHTTP2(true)` for loopback testing. This adds zero third-party dependencies to the core package and keeps it clean for `GOARCH=386` builds.
2. **Cache provider tokens for 50 minutes by default.** `TokenCache` protects cached tokens with a `sync.Mutex` for `DefaultTokenTTL` (3,000 seconds, configurable between 1,200 and 3,540 seconds), re-signs on expiry or backward clock jumps, and exposes `Invalidate()` (also exposed on `Client.InvalidateToken()`).
3. **Provide the Laravel for Go 0.3 adapter in `laravelapn`.** Isolate the `go.laravel.com` dependency to `laravelapn` so core callers remain framework-free and `kit ci` can exclude `./laravelapn/...` from `test-386` (`go.laravel.com@v0.3.0/pagination` overflows 32-bit int). Register `Package`, `Service`, and `Channel` (`notification.NewChannel`), where `apn.Request` implements `Validate() error` so Laravel checks requests before sending or queueing.

## Consequences

- Zero external dependencies in the core `apn` package and zero advisories under `govulncheck`.
- Provider tokens are reused across concurrent goroutines without hitting APNs `TooManyProviderTokenUpdates`.
- Clean separation between framework-free core and Laravel for Go 0.3 integration.
