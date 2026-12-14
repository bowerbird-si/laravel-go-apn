package apn

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
)

// Sentinel errors returned by the apn package. Use [errors.Is] to match them
// and [errors.As] to inspect typed details such as [*FieldError],
// [*PayloadTooLargeError], [*ResponseTooLargeError], or [*RejectionError].
//
// Error messages omit private keys, provider JWTs, request URLs, and raw
// upstream response bodies.
var (
	// ErrInvalidPrivateKey reports that the supplied PKCS#8 PEM or DER key is
	// malformed, contains extra PEM blocks or trailing DER bytes, or is not an
	// ECDSA P-256 private key.
	ErrInvalidPrivateKey = errors.New("apn: invalid P-256 PKCS#8 private key")

	// ErrInvalidIdentifier reports that a signing identifier (key_id or team_id)
	// is empty, longer than 64 bytes, or contains non-ASCII-alphanumeric bytes.
	ErrInvalidIdentifier = errors.New("apn: invalid APNs signing identifier")

	// ErrInvalidIssuedAt reports a negative provider token issuance timestamp.
	ErrInvalidIssuedAt = errors.New("apn: invalid provider token issuance timestamp")

	// ErrSigningFailed reports that an ES256 provider token could not be signed.
	ErrSigningFailed = errors.New("apn: could not sign APNs provider token")

	// ErrInvalidTokenTTL reports a token cache lifetime outside 1,200..3,540 seconds
	// or not aligned to whole seconds.
	ErrInvalidTokenTTL = errors.New("apn: token TTL must be between 1200 and 3540 seconds")

	// ErrClockUnavailable reports that the system clock is before the Unix epoch.
	ErrClockUnavailable = errors.New("apn: current time cannot be represented as Unix seconds")

	// ErrInvalidEnvironment reports an unrecognized APNs environment name.
	ErrInvalidEnvironment = errors.New("apn: invalid APNs environment")

	// ErrInvalidDeviceToken reports a device token outside the supported
	// 64..256 even-length ASCII hexadecimal format.
	ErrInvalidDeviceToken = errors.New("apn: invalid APNs device token")

	// ErrInvalidBaseURL reports a base URL that violates the transport policy.
	ErrInvalidBaseURL = errors.New("apn: invalid APNs base URL")

	// ErrInvalidResponseLimit reports a non-positive or overflowing maximum
	// response byte limit.
	ErrInvalidResponseLimit = errors.New("apn: response limit must be greater than zero")

	// ErrInvalidRequest reports an invalid request header, push type, priority,
	// or background payload configuration.
	ErrInvalidRequest = errors.New("apn: invalid APNs request field")

	// ErrReservedPayloadKey reports an attempt to set the reserved "aps" custom key.
	ErrReservedPayloadKey = errors.New("apn: aps is a reserved APNs payload key")

	// ErrInvalidRelevanceScore reports a non-finite relevance score or one
	// outside [0, 1].
	ErrInvalidRelevanceScore = errors.New("apn: relevance score must be finite and between zero and one")

	// ErrSerializationFailed reports that an APNs JSON structure could not be serialized.
	ErrSerializationFailed = errors.New("apn: could not serialize APNs JSON")

	// ErrPayloadTooLarge reports that the serialized payload exceeds the push
	// type's byte limit (4,096 B standard, 5,120 B VoIP).
	ErrPayloadTooLarge = errors.New("apn: payload exceeds maximum byte limit")

	// ErrClientBuildFailed reports that the APNs HTTP/2 client could not be configured.
	ErrClientBuildFailed = errors.New("apn: could not configure APNs HTTP client")

	// ErrTransportFailed reports an HTTP transport or body-read failure.
	ErrTransportFailed = errors.New("apn: HTTP transport failed")

	// ErrResponseTooLarge reports that an APNs response exceeded the configured byte limit.
	ErrResponseTooLarge = errors.New("apn: response exceeds maximum byte limit")

	// ErrRejected reports that APNs returned a non-200 HTTP status.
	ErrRejected = errors.New("apn: APNs rejected the request")
)

// FieldError wraps [ErrInvalidIdentifier] or [ErrInvalidRequest] with the name
// of the invalid field. Formatting never prints the rejected field value.
type FieldError struct {
	// Err is the underlying sentinel ([ErrInvalidIdentifier] or [ErrInvalidRequest]).
	Err error
	// Field names the invalid field (for example "key_id", "priority", "collapse_id").
	Field string
}

// Error returns a redacted message naming only the invalid field.
func (e *FieldError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err == nil {
		return fmt.Sprintf("apn: invalid field: %s", e.Field)
	}
	return fmt.Sprintf("%s: %s", e.Err.Error(), e.Field)
}

// Unwrap returns the underlying sentinel error.
func (e *FieldError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// PayloadTooLargeError wraps [ErrPayloadTooLarge] with the actual and maximum
// serialized payload sizes in bytes.
type PayloadTooLargeError struct {
	// Size is the serialized JSON payload length in bytes.
	Size int
	// MaxBytes is the maximum permitted payload length for the push type.
	MaxBytes int
}

// Error returns a human-readable size message.
func (e *PayloadTooLargeError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("apn: payload is %d bytes, exceeding the %d-byte limit", e.Size, e.MaxBytes)
}

// Unwrap returns [ErrPayloadTooLarge].
func (e *PayloadTooLargeError) Unwrap() error {
	return ErrPayloadTooLarge
}

// ResponseTooLargeError wraps [ErrResponseTooLarge] with the configured limit.
type ResponseTooLargeError struct {
	// MaxBytes is the maximum permitted response body length in bytes.
	MaxBytes int
}

// Error returns a human-readable response-limit message.
func (e *ResponseTooLargeError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("apn: response exceeds the %d-byte limit", e.MaxBytes)
}

// Unwrap returns [ErrResponseTooLarge].
func (e *ResponseTooLargeError) Unwrap() error {
	return ErrResponseTooLarge
}

// RejectionError wraps [ErrRejected] with the parsed APNs [Rejection].
// Formatting, logging, and JSON/text marshaling omit raw unrecognized response
// text and untrusted server headers.
type RejectionError struct {
	// Rejection holds the parsed APNs rejection details.
	Rejection Rejection
}

// Error returns only the HTTP status code without echoing untrusted response text.
func (e *RejectionError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("apn: APNs rejected the request with HTTP %d", e.Rejection.StatusCode)
}

// String implements [fmt.Stringer] without echoing untrusted response text.
func (e RejectionError) String() string {
	return fmt.Sprintf("apn: APNs rejected the request with HTTP %d", e.Rejection.StatusCode)
}

// GoString implements [fmt.GoStringer] without echoing untrusted response text.
func (e RejectionError) GoString() string {
	return fmt.Sprintf("apn.RejectionError{StatusCode:%d, Reason:%s}", e.Rejection.StatusCode, e.Rejection.Reason.String())
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s redact untrusted text.
func (e RejectionError) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(e.String()))
}

// LogValue implements [slog.LogValuer] without echoing untrusted response text.
func (e RejectionError) LogValue() slog.Value {
	return slog.StringValue(e.GoString())
}

// MarshalText implements [encoding.TextMarshaler] without echoing untrusted response text.
func (e RejectionError) MarshalText() ([]byte, error) {
	return []byte(e.String()), nil
}

// MarshalJSON implements [json.Marshaler] with redacted status and reason fields,
// omitting untrusted server headers and unknown response text.
func (e RejectionError) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Error      string `json:"error"`
		StatusCode int    `json:"status_code"`
		Reason     string `json:"reason"`
	}{
		Error:      e.String(),
		StatusCode: e.Rejection.StatusCode,
		Reason:     e.Rejection.Reason.String(),
	})
}

// Unwrap returns [ErrRejected].
func (e *RejectionError) Unwrap() error {
	return ErrRejected
}
