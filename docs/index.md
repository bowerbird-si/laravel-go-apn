# laravel-go-apn

Apple Push Notification service (APNs) HTTP/2 client with ES256 `.p8` JWT signing, a 50-minute provider token cache, and a Laravel for Go v0.5.0 notification channel.

Community package, not affiliated with Laravel.

| If you want to… | Read |
| --- | --- |
| Install the module and wire `laravelapn` into Laravel for Go | [Getting started](getting-started.md) |
| Send alerts, prune stale device tokens, send background pushes, or test with `h2c` | [Cookbook](cookbook.md) |
| Compare the Go API and adapter with `laravel-rust-apn` | [Differences from the Rust package](differences-from-rust.md) |
| Harden `.p8` keys, provider JWT caching, redirects, and token pruning | [Security](security.md) |
| Diagnose key, clock, environment, priority, and payload errors | [Troubleshooting](troubleshooting.md) |
