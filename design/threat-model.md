# Threat Model: `laravel-go-apn`

## Assets and trust boundaries

1. **APNs `.p8` P-256 PKCS#8 private key** — grants push-notification sending privileges for the team's topics in Apple Push Notification service. Must never be logged, leaked via formatting or errors, or parsed ambiguously.
2. **Signed ES256 provider JWT (`authorization: bearer <jwt>`)** — valid for up to 60 minutes against APNs. Must never leak into `String`/`GoString`/`Format`/`LogValue` output, errors, logs, or third-party hosts via HTTP redirects or insecure base URLs.
3. **Device tokens (`DeviceToken`) and APNs topic/header values** — often supplied from application databases or mobile client registrations; untrusted input could attempt path traversal, CRLF header injection, or oversized payloads.
4. **APNs HTTP responses** — network input that must be bounded by byte cap and parsed safely without panics.

## Threats and mitigations

| Threat | Mitigation in package | Application responsibility |
|---|---|---|
| **Private key or JWT leakage in logs/traces** | Custom `String`, `GoString`, `Format`, and `LogValue` on `Signer`, `TokenCache`, `Client`, `DeviceToken`, `Reason`, `Rejection`, `laravelapn.Route`, and `laravelapn.Service`, plus all returned errors, omit private keys, JWTs, request URLs, and raw upstream response bodies. | Load `.p8` keys from a secret manager or mode-0600 file; never log raw JWT strings or PEM contents. |
| **Ambiguous or malformed `.p8` key files** | `NewSignerFromPKCS8PEM` enforces a single `PRIVATE KEY` PEM block across the entire trimmed input with no extra blocks, headers, or trailing data; `x509.ParsePKCS8PrivateKey` requires an `*ecdsa.PrivateKey` on `elliptic.P256()`. | Restrict `.p8` key permissions and rotate keys in Apple Developer Portal if compromised. |
| **Provider JWT leakage on HTTP redirects** | `Client` sets `CheckRedirect` to return `http.ErrUseLastResponse`. Any 3xx response fails as `*RejectionError` (wrapping `ErrRejected`) without contacting the redirect target. | Do not manually follow redirects with APNs bearer tokens. |
| **Plaintext JWT transmission / SSRF via base URL** | `WithBaseURL` requires `https://` with non-empty host and rejects userinfo, query, fragment, backslashes, spaces, and control chars. `WithInsecureLoopbackBaseURL` allows `http://` strictly on `127.0.0.1`, `[::1]`, or `localhost`, disables proxies, uses unencrypted HTTP/2 (`h2c`), and pins `localhost` dialing to loopback addresses. | Never pass untrusted user input to `WithBaseURL` or `WithInsecureLoopbackBaseURL`. |
| **Path traversal or header injection via device tokens & headers** | `DeviceToken` / `ValidateDeviceToken` enforces even-length 64–256 ASCII hex characters only (trimming ASCII whitespace only, normalized lowercase). Topics, `apns-id` (hyphenated UUID), and `apns-collapse-id` (<= 64 bytes, visible ASCII) are validated before hitting the network. | Associate device tokens with authenticated user accounts and prune tokens scoped to the failed environment/topic (checking `410` timestamps) when `Rejection.ShouldRemoveToken()` returns `true`. |
| **APNs token expiry or refresh throttling** | `TokenCache` caches tokens for 50 minutes (`DefaultTokenTTL`) by default, bounds configurable TTL to 1,200–3,540 seconds (respecting Apple's 20-minute refresh floor and 60-minute expiry), handles clock rollbacks safely, and exposes `Invalidate()`. | Keep host clocks synchronized via NTP and share one `*Client` instance across workers so tokens are reused. |
| **Memory exhaustion from upstream responses or oversized payloads** | `Client` reads response bodies with `io.LimitReader(resp.Body, maxResponseBytes+1)` for both 200 and non-200 responses (default 64 KiB). `Payload.JSONBytes` enforces 4,096 B (5,120 B for VoIP) before connecting. | Keep `MaxResponseBytes` small and avoid placing sensitive secrets inside push notification payloads. |
| **Parser panics on untrusted input** | Pure Go stdlib parsing with no `unsafe`, strict input validation, and Go fuzz targets (`FuzzDeviceTokenAndHeaders`, `FuzzP8KeyAndJWT`, `FuzzAPNsResponseAndPayload`) with committed synthetic corpus seeds under `testdata/fuzz/`. | Handle returned errors cleanly without panicking. |

## Fuzzing

The package provides three Go native fuzz targets in `fuzz_test.go` with committed synthetic seed inputs under `testdata/fuzz/`:
- `FuzzDeviceTokenAndHeaders` — exercises `ValidateDeviceToken`, `NewDeviceToken`, `DeviceEndpoint`, `Request.Validate`, JSON round-trip, `ParseEnvironment`, and `DeviceToken` JSON unmarshaling.
- `FuzzP8KeyAndJWT` — exercises `NewSignerFromPKCS8DER`, `NewSignerFromPKCS8PEM`, `keyID`/`teamID` validation, `TokenCache.TokenAt`, and ES256 signature verification via `crypto/ecdsa`.
- `FuzzAPNsResponseAndPayload` — exercises `ParseRejection`, `ShouldRemoveToken`, `Payload` JSON unmarshaling (including duplicate `"aps"` rejection), size-bounded serialization (`Alert` and `VoIP`), and `Request` unmarshaling/validation.
