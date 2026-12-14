# Troubleshooting

Common failure modes when loading APNs `.p8` keys, signing provider tokens, validating payloads, and delivering through `apn` or `laravelapn`.

## `apn.ErrInvalidPrivateKey` when loading a `.p8` file

- Confirm the file is an unencrypted PKCS#8 P-256 private key (`-----BEGIN PRIVATE KEY-----` … `-----END PRIVATE KEY-----`) downloaded from Apple Developer Portal.
- `apn.NewSignerFromPKCS8PEM` rejects PEM files with multiple blocks, PEM headers, trailing bytes, SEC1 `EC PRIVATE KEY` blocks, RSA keys, or non-P-256 curves (such as P-384).

## `apn.ReasonExpiredProviderToken` or `apn.ReasonTooManyProviderTokenUpdates`

- Check that your server clock is synchronized via NTP. Apple rejects tokens whose `iat` timestamp is more than 60 minutes old or far in the future.
- Share a single `*apn.Client` across goroutines so `TokenCache` reuses the signed JWT for 50 minutes (`DefaultTokenTTL`) rather than signing a new token per push.
- After an unexpected `ReasonExpiredProviderToken`, call `client.InvalidateToken()` before retrying.

## `apn.ReasonBadDeviceToken` or `apn.ReasonUnregistered`

- Confirm your `Environment` matches the build (`EnvironmentSandbox` for Xcode/development builds, `EnvironmentProduction` for App Store/TestFlight builds) and that the topic matches the app bundle ID before pruning on `ReasonBadDeviceToken` or `ReasonDeviceTokenNotForTopic`.
- For `410 Unregistered`, compare `Rejection.Timestamp` against your stored registration timestamp so you do not delete a token the device refreshed after the rejection.

## `*apn.FieldError` (`priority` or `payload`) on background pushes

Apple requires `apns-priority: 5` (`PriorityConservePower`) and `content-available: 1` without `alert`, `sound`, or `badge` when `PushType` is `PushTypeBackground`. Build background payloads with `apn.NewBackgroundPayload()` and either set `Priority` to `PriorityConservePower` or leave it `nil` so it defaults to `5`.

## `*apn.PayloadTooLargeError`

APNs enforces a 4,096-byte serialized JSON limit for standard notifications and 5,120 bytes for `PushTypeVoIP`. Keep alert text and custom fields short and fetch larger state from your API when the app wakes.

## `laravelapn.ErrNoApplicationContext` or `laravelapn.ErrNotConfigured`

- `ErrNoApplicationContext`: pass the Laravel request or application `context.Context` when calling `laravelapn.Send` or `notification.Send`.
- `ErrNotConfigured`: set `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_TOPIC`, and either `APNS_PRIVATE_KEY_PATH` or `APNS_PRIVATE_KEY` (or supply a pre-built `cfg.Client` in `laravelapn.New`). Production applications fail boot if credentials are missing.
