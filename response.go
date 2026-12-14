package apn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// Response holds the identifiers returned by APNs for a successful HTTP 200 delivery.
type Response struct {
	// APNsID is the `apns-id` response header, if present.
	APNsID string
	// APNsUniqueID is the `apns-unique-id` response header, if present.
	APNsUniqueID string
}

// Reason is a comparable APNs error reason decoded from a non-200 response body.
//
// String, GoString, Format, LogValue, MarshalText, and MarshalJSON (including
// when used as a JSON map key such as `map[apn.Reason]int`) return the reason
// name for known APNs reasons and redact unrecognized response text
// (`Other([redacted])`). Use [Reason.Raw] when you explicitly need the
// unredacted wire string.
type Reason struct {
	raw string
}

// NewReason constructs a [Reason] from a raw wire string.
func NewReason(raw string) Reason {
	return Reason{raw: raw}
}

var (
	// ReasonBadCollapseID reports an invalid collapse identifier.
	ReasonBadCollapseID = Reason{raw: "BadCollapseId"}
	// ReasonBadDeviceToken reports an invalid device token.
	ReasonBadDeviceToken = Reason{raw: "BadDeviceToken"}
	// ReasonBadExpirationDate reports an invalid expiry date.
	ReasonBadExpirationDate = Reason{raw: "BadExpirationDate"}
	// ReasonBadMessageID reports an invalid APNs message identifier.
	ReasonBadMessageID = Reason{raw: "BadMessageId"}
	// ReasonBadPriority reports an invalid delivery priority.
	ReasonBadPriority = Reason{raw: "BadPriority"}
	// ReasonBadTopic reports an invalid topic.
	ReasonBadTopic = Reason{raw: "BadTopic"}
	// ReasonDeviceTokenNotForTopic reports that the token does not match the topic.
	ReasonDeviceTokenNotForTopic = Reason{raw: "DeviceTokenNotForTopic"}
	// ReasonDuplicateHeaders reports duplicate request headers.
	ReasonDuplicateHeaders = Reason{raw: "DuplicateHeaders"}
	// ReasonIdleTimeout reports that the connection timed out while idle.
	ReasonIdleTimeout = Reason{raw: "IdleTimeout"}
	// ReasonInvalidPushType reports an invalid push type.
	ReasonInvalidPushType = Reason{raw: "InvalidPushType"}
	// ReasonMissingDeviceToken reports a missing device token.
	ReasonMissingDeviceToken = Reason{raw: "MissingDeviceToken"}
	// ReasonMissingTopic reports a missing topic header.
	ReasonMissingTopic = Reason{raw: "MissingTopic"}
	// ReasonPayloadEmpty reports an empty payload.
	ReasonPayloadEmpty = Reason{raw: "PayloadEmpty"}
	// ReasonTopicDisallowed reports a forbidden topic for the credentials.
	ReasonTopicDisallowed = Reason{raw: "TopicDisallowed"}
	// ReasonBadCertificate reports an invalid certificate.
	ReasonBadCertificate = Reason{raw: "BadCertificate"}
	// ReasonBadCertificateEnvironment reports a certificate targeting another environment.
	ReasonBadCertificateEnvironment = Reason{raw: "BadCertificateEnvironment"}
	// ReasonExpiredProviderToken reports an expired provider JWT.
	ReasonExpiredProviderToken = Reason{raw: "ExpiredProviderToken"}
	// ReasonForbidden reports a forbidden request.
	ReasonForbidden = Reason{raw: "Forbidden"}
	// ReasonInvalidProviderToken reports an invalid provider JWT.
	ReasonInvalidProviderToken = Reason{raw: "InvalidProviderToken"}
	// ReasonMissingProviderToken reports a missing provider JWT.
	ReasonMissingProviderToken = Reason{raw: "MissingProviderToken"}
	// ReasonBadPath reports an invalid request path.
	ReasonBadPath = Reason{raw: "BadPath"}
	// ReasonMethodNotAllowed reports an invalid HTTP method.
	ReasonMethodNotAllowed = Reason{raw: "MethodNotAllowed"}
	// ReasonExpiredToken reports an expired device token.
	ReasonExpiredToken = Reason{raw: "ExpiredToken"}
	// ReasonUnregistered reports that the device token is no longer active for this topic.
	ReasonUnregistered = Reason{raw: "Unregistered"}
	// ReasonPayloadTooLarge reports that the payload exceeded the provider limit.
	ReasonPayloadTooLarge = Reason{raw: "PayloadTooLarge"}
	// ReasonTooManyProviderTokenUpdates reports that the provider JWT changed too frequently.
	ReasonTooManyProviderTokenUpdates = Reason{raw: "TooManyProviderTokenUpdates"}
	// ReasonTooManyRequests reports rate limiting by APNs.
	ReasonTooManyRequests = Reason{raw: "TooManyRequests"}
	// ReasonInternalServerError reports an internal APNs error.
	ReasonInternalServerError = Reason{raw: "InternalServerError"}
	// ReasonServiceUnavailable reports that APNs is unavailable.
	ReasonServiceUnavailable = Reason{raw: "ServiceUnavailable"}
	// ReasonShutdown reports that APNs is shutting down.
	ReasonShutdown = Reason{raw: "Shutdown"}
)

// IsKnown reports whether r is one of the documented APNs error reasons.
func (r Reason) IsKnown() bool {
	switch r {
	case ReasonBadCollapseID,
		ReasonBadDeviceToken,
		ReasonBadExpirationDate,
		ReasonBadMessageID,
		ReasonBadPriority,
		ReasonBadTopic,
		ReasonDeviceTokenNotForTopic,
		ReasonDuplicateHeaders,
		ReasonIdleTimeout,
		ReasonInvalidPushType,
		ReasonMissingDeviceToken,
		ReasonMissingTopic,
		ReasonPayloadEmpty,
		ReasonTopicDisallowed,
		ReasonBadCertificate,
		ReasonBadCertificateEnvironment,
		ReasonExpiredProviderToken,
		ReasonForbidden,
		ReasonInvalidProviderToken,
		ReasonMissingProviderToken,
		ReasonBadPath,
		ReasonMethodNotAllowed,
		ReasonExpiredToken,
		ReasonUnregistered,
		ReasonPayloadTooLarge,
		ReasonTooManyProviderTokenUpdates,
		ReasonTooManyRequests,
		ReasonInternalServerError,
		ReasonServiceUnavailable,
		ReasonShutdown:
		return true
	default:
		return false
	}
}

// Raw returns the exact reason string decoded from the APNs response body (or
// empty when missing or malformed).
func (r Reason) Raw() string {
	return r.raw
}

// String returns the reason name for known APNs reasons and `"Other([redacted])"`
// for unknown or empty reasons.
func (r Reason) String() string {
	if r.IsKnown() {
		return r.raw
	}
	return "Other([redacted])"
}

// GoString implements [fmt.GoStringer] without leaking unrecognized wire text.
func (r Reason) GoString() string {
	return r.String()
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s redact unknown text.
func (r Reason) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(r.String()))
}

// LogValue implements [slog.LogValuer] without leaking unrecognized wire text.
func (r Reason) LogValue() slog.Value {
	return slog.StringValue(r.String())
}

// MarshalText implements [encoding.TextMarshaler] without leaking unknown text,
// including when [Reason] is used as a JSON map key.
func (r Reason) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// MarshalJSON implements [json.Marshaler] without leaking unrecognized wire text.
func (r Reason) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.String())
}

// Rejection holds the parsed details of a non-200 HTTP response from APNs.
//
// Formatting, logging, and JSON/text marshaling redact unrecognized reasons
// and omit untrusted server headers.
type Rejection struct {
	// StatusCode is the HTTP status code returned by APNs.
	StatusCode int
	// Reason is the APNs error reason, or an unknown/empty [Reason] when missing
	// or malformed.
	Reason Reason
	// Timestamp is the Unix millisecond timestamp reported on `410 Unregistered`,
	// indicating when APNs confirmed the device token was inactive.
	Timestamp *uint64
	// APNsID is the `apns-id` response header, if present.
	APNsID string
}

// ParseRejection decodes a non-200 APNs response from its HTTP status code,
// `apns-id` header, and bounded JSON body. It requires an unambiguous JSON
// object with exact case-sensitive `reason` and `timestamp` fields and rejects
// duplicate recognized fields so malformed bodies cannot trigger token removal.
func ParseRejection(statusCode int, apnsID string, body []byte) Rejection {
	fallback := Rejection{
		StatusCode: statusCode,
		APNsID:     apnsID,
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return fallback
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fallback
	}

	var reason string
	var timestamp *uint64
	seenReason := false
	seenTimestamp := false

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fallback
		}
		key, ok := keyTok.(string)
		if !ok {
			return fallback
		}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return fallback
		}
		switch key {
		case "reason":
			if seenReason {
				return fallback
			}
			seenReason = true
			if bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
				continue
			}
			var s string
			if err := json.Unmarshal(rawVal, &s); err != nil {
				return fallback
			}
			reason = s
		case "timestamp":
			if seenTimestamp {
				return fallback
			}
			seenTimestamp = true
			if bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
				continue
			}
			var ts uint64
			if err := json.Unmarshal(rawVal, &ts); err != nil {
				return fallback
			}
			timestamp = &ts
		default:
			// Ignore unrecognized APNs fields cleanly.
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return fallback
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return fallback
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fallback
	}

	return Rejection{
		StatusCode: statusCode,
		Reason:     Reason{raw: reason},
		Timestamp:  timestamp,
		APNsID:     apnsID,
	}
}

// ShouldRemoveToken reports whether the device token should be considered for
// removal for the topic and environment used in this request
// ([ReasonBadDeviceToken], [ReasonUnregistered], or
// [ReasonDeviceTokenNotForTopic]).
//
// For `410 Unregistered`, compare [Rejection.Timestamp] against your stored
// registration timestamp before deleting so freshly re-registered tokens are
// preserved.
func (r Rejection) ShouldRemoveToken() bool {
	switch r.Reason {
	case ReasonBadDeviceToken, ReasonUnregistered, ReasonDeviceTokenNotForTopic:
		return true
	default:
		return false
	}
}

// String formats r safely without echoing unrecognized reasons or untrusted headers.
func (r Rejection) String() string {
	return fmt.Sprintf("apn.Rejection{StatusCode:%d, Reason:%s}", r.StatusCode, r.Reason.String())
}

// GoString implements [fmt.GoStringer] safely.
func (r Rejection) GoString() string {
	return r.String()
}

// Format implements [fmt.Formatter] safely.
func (r Rejection) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(r.String()))
}

// LogValue implements [slog.LogValuer] safely.
func (r Rejection) LogValue() slog.Value {
	return slog.StringValue(r.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (r Rejection) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// MarshalJSON implements [json.Marshaler] with redacted reason text and without
// untrusted server headers.
func (r Rejection) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		StatusCode int     `json:"status_code"`
		Reason     string  `json:"reason"`
		Timestamp  *uint64 `json:"timestamp,omitempty"`
	}{
		StatusCode: r.StatusCode,
		Reason:     r.Reason.String(),
		Timestamp:  r.Timestamp,
	})
}
