# laravel-go-apn

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-apn/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-apn/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-apn) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-apn/) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Apple Push Notification service (APNs) HTTP/2 client with ES256 `.p8` JWT signing, a 50-minute provider token cache, pre-send payload and header validation, typed APNs rejection handling, and a Laravel for Go v0.5.0 notification channel (`laravelapn`).

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-apn
```

```go
package apn_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"strings"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		panic(err)
	}
	cache, err := apn.NewTokenCache(signer)
	if err != nil {
		panic(err)
	}
	jwt, err := cache.Token()
	if err != nil {
		panic(err)
	}
	req := apn.NewRequest(apn.NewAlertPayload("Example", "A new message").WithBadge(1))
	if err := req.Validate(); err != nil {
		panic(err)
	}
	endpoint, err := apn.DeviceEndpoint(apn.EnvironmentSandbox, strings.Repeat("ab", 32))
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.Count(jwt, "."), strings.HasPrefix(endpoint, "https://api.sandbox.push.apple.com/3/device/"))
	// Output: 2 true
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles and runs it. See [`laravelapn/example_test.go`](laravelapn/example_test.go) for the Laravel for Go channel example.

## Installation and configuration

See the [getting started guide](docs/getting-started.md) for Laravel for Go `laravelapn` channel setup, [cookbook](docs/cookbook.md) for direct client usage and token pruning, [differences from the Rust package](docs/differences-from-rust.md) for the Go API comparison, and [security guide](docs/security.md) for `.p8` key and token hardening.

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-apn` | `go.laravel.com` v0.5.0 | v0.5.0 | v0.5.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
29 tests · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-apn`](https://github.com/bowerbird-si/laravel-rust-apn): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Go. Implements Apple's [APNs HTTP/2 Provider API](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
