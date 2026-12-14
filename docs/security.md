# Security

`laravel-go-apn` signs provider JWTs with your Apple `.p8` private key and sends bearer tokens over HTTP/2 to APNs. Follow these practices in production.

## `.p8` key and provider token protection

- Store your APNs `.p8` key in a secret manager or mode-`0600` file outside source control. `apn.NewSignerFromPKCS8PEM` enforces a single valid PKCS#8 `PRIVATE KEY` PEM block with no PEM headers or extra blocks, and requires an ECDSA P-256 key.
- Share one `*apn.Client` (and its internal `*apn.TokenCache`) across your application so signed JWTs are reused for 50 minutes (`DefaultTokenTTL = 3000s`) instead of signing per notification, avoiding Apple's `TooManyProviderTokenUpdates` rate limit.
- Keep your host clock synchronized via NTP so JWT `iat` timestamps stay within Apple's 60-minute validity window.
- Never log raw `.p8` keys, signed JWTs, or push notification secrets. `Signer`, `TokenCache`, `Client`, `DeviceToken`, `Reason`, `Rejection`, `RejectionError`, `laravelapn.Config`, `laravelapn.Route`, and `laravelapn.Service` redact credentials, URLs, tokens, and unknown upstream response bodies across `String`, `GoString`, `Format`, `LogValue`, `MarshalText`, and `MarshalJSON` (for both pointer and value receivers).
- Do not enable Go's HTTP/2 wire-level debug tracing (`GODEBUG=http2debug=1` or `http2debug=2`) in production: Go's standard HTTP/2 transport logs raw outgoing headers, including `Authorization: bearer <jwt>`.

## Transport and device token hygiene

- Use `apn.EnvironmentProduction` (`https://api.push.apple.com`) or `apn.EnvironmentSandbox` (`https://api.sandbox.push.apple.com`). Use `apn.WithBaseURL` only with a trusted `https://` origin; `apn.WithInsecureLoopbackBaseURL` is strictly for local HTTP/2 (`h2c`) loopback tests.
- `apn.Client` enforces TLS 1.2+ with negotiated `h2` ALPN before sending any request or `Authorization` header (refusing HTTP/1.1 fallback when a TLS peer omits ALPN), disables HTTP redirects (`http.ErrUseLastResponse`) so your provider JWT is never forwarded to another origin, and caps response body reads (64 KiB default) for both 200 and non-200 responses.
- Validate device tokens with `apn.NewDeviceToken` when registering devices and bind tokens to authenticated users. When `Rejection.ShouldRemoveToken()` returns `true` (`ReasonBadDeviceToken`, `ReasonUnregistered`, or `ReasonDeviceTokenNotForTopic`), scope removal to the failed registration's topic and environment, and for `410 Unregistered` check `Rejection.Timestamp` so a token refreshed after that timestamp is preserved.
- Treat APNs push payloads as visible on lock screens and routed through Apple's infrastructure: avoid placing secrets or sensitive personal data in alert text or custom fields.

## Threat model and vulnerability reporting

See the [threat model](../design/threat-model.md) for the full asset and control breakdown, and [SECURITY.md](../SECURITY.md) for private vulnerability reporting.
