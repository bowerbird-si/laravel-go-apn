# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.5.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.5.0).

### Migration from 0.3

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-apn v0.3.0
    go.laravel.com v0.5.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-apn@v0.4.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-apn v0.4.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.3.0] - 2026-12-22

Requires `go.laravel.com` v0.5.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.5.0 (was v0.4.0).
- Updated `notification.Notification` examples and tests for Laravel for Go v0.5.0's `Messages(ctx context.Context, notifiable)` signature.
- Upgraded package kit scaffolding to `kit-v0.3.31`.

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-apn v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.5.0 github.com/bowerbird-si/laravel-go-apn@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-apn v0.3.0
    go.laravel.com v0.5.0
)
```

Update your `notification.Notification` implementations to accept `context.Context` as the first parameter:

```go
// Before (go.laravel.com v0.4.0)
func (n MyNotification) Messages(notifiable any) (notification.Messages, error)

// After (go.laravel.com v0.5.0)
func (n MyNotification) Messages(ctx context.Context, notifiable any) (notification.Messages, error)
```

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-apn v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-apn@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-apn v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

### Added

- Standard-library-only `apn` core package with strict single-block PKCS#8 P-256 PEM/DER ES256 JWT signing (`Signer`) emitting fixed 64-byte IEEE P1363 `(r || s)` signatures.
- Thread-safe 50-minute provider token cache (`TokenCache`, `DefaultTokenTTL = 3000s`, configurable within `1200s..3540s`) with clock-rollback recovery, lock-guarded clock sampling, and `Invalidate()`.
- Hardened HTTP/2 `Client` targeting APNs Production or Sandbox with TLS 1.2+ `h2` ALPN enforcement on the origin connection (including through `HTTPS_PROXY` tunnels), redirects disabled (`http.ErrUseLastResponse`), bounded response body reads (64 KiB default), HTTPS base URL validation (`ValidateBaseURL`), loopback-only `h2c` testing mode, and redacted value-receiver formatting, logging, and JSON marshaling.
- Pre-send validation for hex device tokens (64–256 even-length ASCII hex), topics, `apns-id` UUIDs, `apns-collapse-id`, background push rules (`apns-priority: 5`, `content-available: 1`, silent payload), payload byte limits (4,096 B standard, 5,120 B VoIP), duplicate/case-folded JSON key rejection, and typed `Rejection.ShouldRemoveToken()`.
- `laravelapn` adapter subpackage for Laravel for Go (`go.laravel.com v0.3.0`) providing `Package`, `Service`, comparable validated `Route`, `Notifiable`, and the `"apn"` notification `Channel` for immediate and queued delivery.
- Threat model (`design/threat-model.md`), user documentation (`docs/`), and five Go native fuzz targets with committed synthetic seed corpora.
