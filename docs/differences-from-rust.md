# Differences from the Rust package

`laravel-go-apn` mirrors the behaviour and contract of [`laravel-rust-apn`](https://oss.bowerbird.si/apn/) v0.1.0 while adopting idiomatic Go APIs, standard-library cryptography, and Laravel for Go conventions.

## API mapping

| Area | Rust (`laravel-rust-apn`) | Go (`laravel-go-apn`) |
| --- | --- | --- |
| Core package | `laravel_rust_apn` (`--no-default-features`) | `github.com/bowerbird-si/laravel-go-apn` (`package apn`) |
| Laravel adapter | Default `laravel` feature (`Apn`, `ApnsRoute`) | Subpackage `github.com/bowerbird-si/laravel-go-apn/laravelapn` (`Package`, `Service`, `Route`, `Channel`) |
| Signer | `ApnsSigner::from_pkcs8_pem` / `from_pkcs8_der` | `apn.NewSignerFromPKCS8PEM` / `apn.NewSignerFromPKCS8DER` |
| Token cache | `ApnsTokenCache::new` / `with_ttl_secs` / `token` / `token_at` / `invalidate` | `apn.NewTokenCache(signer, apn.WithTokenCacheTTL(...))` / `Token` / `TokenAt` / `Invalidate` |
| Client | `ApnsClient::builder(signer, topic).with_*().build()` | `apn.NewClient(signer, topic, apn.With*(...)...)` |
| Payload | `ApnsPayload::alert` / `background` | `apn.NewAlertPayload` / `apn.NewBackgroundPayload` |
| Request | `ApnsRequest::new` / `validate` | `apn.NewRequest` / `Request.Validate` |
| Rejection | `ApnsRejection::from_response` / `should_remove_token` | `apn.ParseRejection` / `Rejection.ShouldRemoveToken` |

## Deliberate differences

1. **Go standard library instead of external crypto and HTTP crates.**
   The Rust crate uses `aws-lc-rs`, `rustls-pki-types`, and `reqwest`. The root Go `apn` package uses only the Go standard library (`crypto/ecdsa`, `crypto/x509`, `encoding/pem`, and `net/http` `Protocols` for TLS ALPN HTTP/2 and loopback `h2c`). This gives the core package zero third-party dependencies and clean `GOARCH=386` support.

2. **Adapter isolation in `laravelapn` and channel name `"apn"`.**
   Rust uses a Cargo `laravel` feature on one crate with channel name `"laravel-rust-apn"`. Go places the `go.laravel.com v0.5.0` integration in subpackage `laravelapn`, registers channel name `"apn"` (matching Go channel packages such as `laravelfcm`'s `"fcm"`), and provides `laravelapn.New()` reading `APNS_*` environment variables alongside optional `Config.Client` injection.

3. **Safe formatting on `DeviceToken`, `Reason`, and errors.**
   Rust's `DeviceToken` separates `as_str()` from redacted `Debug`. In Go, `fmt.Sprintf("%s", v)` and `%v` invoke `String()`, so `DeviceToken.String()` (as well as `GoString`, `Format`, and `LogValue`) prints only `apn.DeviceToken{HexLen:N}`; call `DeviceToken.Value()` when you explicitly need the normalized hex string. Similarly, `Reason.String()` redacts unrecognized wire text to `Other([redacted])`; call `Reason.Raw()` when inspecting unknown APNs reasons.

4. **Sentinel and typed errors instead of a single enum.**
   Go replaces `ApnsError` with `errors.Is` sentinels (`ErrInvalidPrivateKey`, `ErrInvalidDeviceToken`, `ErrRejected`, and so on) and `errors.As` detail wrappers (`*FieldError`, `*PayloadTooLargeError`, `*ResponseTooLargeError`, `*RejectionError`).

5. **No `CachePoisoned` error variant.**
   Go's `sync.Mutex` does not poison on panic, so `TokenCache` has no `CachePoisoned` error. `Client.InvalidateToken()` is also exposed directly on `*apn.Client` for convenience when recovering from `ReasonExpiredProviderToken`.

6. **Whole-second `time.Duration` token TTL.**
   Rust accepts `ttl_secs: u64` in `1_200..=3_540`. Go accepts `time.Duration` in `[MinTokenTTL, MaxTokenTTL]` aligned to whole seconds (rejecting sub-second durations with `ErrInvalidTokenTTL` rather than truncating silently).

7. **Context propagation on `Client.Send`.**
   `Client.Send(ctx, deviceToken, req)` accepts a `context.Context` for request cancellation and deadline propagation. When the context ends during transport, the returned error wraps both `ErrTransportFailed` and `ctx.Err()` without revealing request URLs or credentials.

8. **Empty optional string fields on `Request` and `Alert`.**
   In Rust, `topic`, `apns_id`, `collapse_id`, and `subtitle` are `Option<String>` (distinguishing `None` from `Some("")`). In Go, these fields are plain `string` where `""` means omitted (`omitempty`). Only `Expiration` and `Priority` use pointers so `0` expiry and unset priority remain distinct.

9. **JSON encoding and byte counting.**
   `Payload.JSONBytes` uses Go's `encoding/json` with `SetEscapeHTML(false)` so `<`, `>`, and `&` are not expanded into `\u003c` sequences, keeping serialized UTF-8 byte counts aligned with Rust's `serde_json`. Floating-point formatting (such as `relevance-score`) follows Go's `encoding/json` number formatting.

10. **Base URL path prefix handling.**
    When constructing `/3/device/<token>` under a custom `WithBaseURL` path prefix, Go operates on the decoded `url.URL.Path` (clearing `RawPath`). Percent-encoded slashes such as `%2F` in a custom base URL path are decoded into path separators rather than preserved as literal `%2F` segments.
