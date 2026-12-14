# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Standard-library-only `apn` core package with strict single-block PKCS#8 P-256 PEM/DER ES256 JWT signing (`Signer`) emitting fixed 64-byte IEEE P1363 `(r || s)` signatures.
- Thread-safe 50-minute provider token cache (`TokenCache`, `DefaultTokenTTL = 3000s`, configurable within `1200s..3540s`) with clock-rollback recovery, lock-guarded clock sampling, and `Invalidate()`.
- Hardened HTTP/2 `Client` targeting APNs Production or Sandbox with TLS 1.2+ `h2` ALPN enforcement on the origin connection (including through `HTTPS_PROXY` tunnels), redirects disabled (`http.ErrUseLastResponse`), bounded response body reads (64 KiB default), HTTPS base URL validation (`ValidateBaseURL`), loopback-only `h2c` testing mode, and redacted value-receiver formatting, logging, and JSON marshaling.
- Pre-send validation for hex device tokens (64–256 even-length ASCII hex), topics, `apns-id` UUIDs, `apns-collapse-id`, background push rules (`apns-priority: 5`, `content-available: 1`, silent payload), payload byte limits (4,096 B standard, 5,120 B VoIP), duplicate/case-folded JSON key rejection, and typed `Rejection.ShouldRemoveToken()`.
- `laravelapn` adapter subpackage for Laravel for Go (`go.laravel.com v0.3.0`) providing `Package`, `Service`, comparable validated `Route`, `Notifiable`, and the `"apn"` notification `Channel` for immediate and queued delivery.
- Threat model (`design/threat-model.md`), user documentation (`docs/`), and five Go native fuzz targets with committed synthetic seed corpora.
