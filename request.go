package apn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
)

const (
	// ProductionHost is Apple's production APNs origin.
	ProductionHost = "https://api.push.apple.com"
	// SandboxHost is Apple's sandbox/development APNs origin.
	SandboxHost = "https://api.sandbox.push.apple.com"

	// MaxPayloadBytes is the standard APNs JSON payload size cap (4 KiB).
	MaxPayloadBytes = 4096
	// MaxVoIPPayloadBytes is the VoIP APNs JSON payload size cap (5 KiB).
	MaxVoIPPayloadBytes = 5120
)

// Environment selects Apple's production or sandbox APNs origin. The zero value
// is [EnvironmentProduction].
type Environment uint8

const (
	// EnvironmentProduction targets Apple's production APNs endpoint.
	EnvironmentProduction Environment = iota
	// EnvironmentSandbox targets Apple's sandbox/development APNs endpoint.
	EnvironmentSandbox
)

// Host returns the HTTPS origin for e.
func (e Environment) Host() string {
	switch e {
	case EnvironmentSandbox:
		return SandboxHost
	default:
		return ProductionHost
	}
}

// String returns `"production"` or `"sandbox"`.
func (e Environment) String() string {
	switch e {
	case EnvironmentSandbox:
		return "sandbox"
	default:
		return "production"
	}
}

// ParseEnvironment parses `production`, `prod`, `sandbox`, `development`, or
// `dev`, ignoring ASCII case.
func ParseEnvironment(raw string) (Environment, error) {
	switch asciiLower(raw) {
	case "production", "prod":
		return EnvironmentProduction, nil
	case "sandbox", "development", "dev":
		return EnvironmentSandbox, nil
	default:
		return EnvironmentProduction, ErrInvalidEnvironment
	}
}

// DeviceToken is a validated, lowercase-normalized APNs device token.
//
// DeviceToken is comparable. String, GoString, Format, and LogValue reveal only
// its hexadecimal length to prevent accidental token leakage into logs; call
// [DeviceToken.Value] when the raw hex string is needed.
type DeviceToken struct {
	raw string
}

// NewDeviceToken validates and normalizes raw into a [DeviceToken].
func NewDeviceToken(raw string) (DeviceToken, error) {
	normalized, err := ValidateDeviceToken(raw)
	if err != nil {
		return DeviceToken{}, err
	}
	return DeviceToken{raw: normalized}, nil
}

// Value returns the normalized lowercase hexadecimal device token string.
func (t DeviceToken) Value() string {
	return t.raw
}

// IsZero reports whether t is the unset zero value.
func (t DeviceToken) IsZero() bool {
	return t.raw == ""
}

// String formats t safely with only its hex length.
func (t DeviceToken) String() string {
	return fmt.Sprintf("apn.DeviceToken{HexLen:%d}", len(t.raw))
}

// GoString implements [fmt.GoStringer] without exposing the token value.
func (t DeviceToken) GoString() string {
	return t.String()
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s omit the token value.
func (t DeviceToken) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(t.String()))
}

// LogValue implements [slog.LogValuer] without exposing the token value.
func (t DeviceToken) LogValue() slog.Value {
	return slog.StringValue(t.String())
}

// MarshalJSON encodes the validated token as a JSON string.
func (t DeviceToken) MarshalJSON() ([]byte, error) {
	if _, err := ValidateDeviceToken(t.raw); err != nil {
		return nil, err
	}
	return json.Marshal(t.raw)
}

// UnmarshalJSON decodes and validates a JSON string into t.
func (t *DeviceToken) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	tok, err := NewDeviceToken(raw)
	if err != nil {
		return err
	}
	*t = tok
	return nil
}

// ValidateDeviceToken trims ASCII whitespace and validates an even-length
// 64–256 character ASCII hexadecimal APNs device token, returning it normalized
// to lowercase.
func ValidateDeviceToken(raw string) (string, error) {
	token := trimASCIIWhitespace(raw)
	if len(token) < 64 || len(token) > 256 || len(token)%2 != 0 {
		return "", ErrInvalidDeviceToken
	}
	var b strings.Builder
	b.Grow(len(token))
	for i := range len(token) {
		ch := token[i]
		switch {
		case ch >= '0' && ch <= '9', ch >= 'a' && ch <= 'f':
			b.WriteByte(ch)
		case ch >= 'A' && ch <= 'F':
			b.WriteByte(ch + ('a' - 'A'))
		default:
			return "", ErrInvalidDeviceToken
		}
	}
	return b.String(), nil
}

// DeviceEndpoint returns the full APNs `/3/device/<token>` URL for env and
// deviceToken after validating the token.
func DeviceEndpoint(env Environment, deviceToken string) (string, error) {
	if env != EnvironmentProduction && env != EnvironmentSandbox {
		return "", ErrInvalidEnvironment
	}
	token, err := ValidateDeviceToken(deviceToken)
	if err != nil {
		return "", err
	}
	return env.Host() + "/3/device/" + token, nil
}

// PushType identifies the APNs `apns-push-type` header and payload size limit.
// The zero value defaults to [PushTypeAlert].
type PushType string

const (
	// PushTypeAlert delivers a user-facing alert notification.
	PushTypeAlert PushType = "alert"
	// PushTypeBackground delivers a silent background notification.
	PushTypeBackground PushType = "background"
	// PushTypeLocation delivers a location query notification.
	PushTypeLocation PushType = "location"
	// PushTypeVoIP delivers a Voice over IP call notification (5,120 B cap).
	PushTypeVoIP PushType = "voip"
	// PushTypeComplication delivers a watch complication update.
	PushTypeComplication PushType = "complication"
	// PushTypeFileProvider delivers a file provider update.
	PushTypeFileProvider PushType = "fileprovider"
	// PushTypePushToTalk delivers a Push to Talk update.
	PushTypePushToTalk PushType = "pushtotalk"
)

func resolvePushType(p PushType) (PushType, error) {
	if p == "" {
		return PushTypeAlert, nil
	}
	switch p {
	case PushTypeAlert,
		PushTypeBackground,
		PushTypeLocation,
		PushTypeVoIP,
		PushTypeComplication,
		PushTypeFileProvider,
		PushTypePushToTalk:
		return p, nil
	default:
		return "", &FieldError{Err: ErrInvalidRequest, Field: "push_type"}
	}
}

// MaxPayloadBytes returns the maximum serialized JSON payload size in bytes
// (5,120 for [PushTypeVoIP], 4,096 for all other push types).
func (p PushType) MaxPayloadBytes() int {
	if p == PushTypeVoIP {
		return MaxVoIPPayloadBytes
	}
	return MaxPayloadBytes
}

// MarshalJSON encodes p as its lowercase APNs header string, defaulting empty
// to `"alert"`.
func (p PushType) MarshalJSON() ([]byte, error) {
	resolved, err := resolvePushType(p)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(resolved))
}

// UnmarshalJSON decodes and validates a lowercase APNs push type string.
func (p *PushType) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == "" {
		return &FieldError{Err: ErrInvalidRequest, Field: "push_type"}
	}
	resolved, err := resolvePushType(PushType(raw))
	if err != nil {
		return err
	}
	*p = resolved
	return nil
}

// Priority is the APNs delivery priority (`apns-priority` header).
type Priority uint8

const (
	// PriorityLow delivers at the lowest priority (value 1).
	PriorityLow Priority = 1
	// PriorityConservePower schedules delivery to conserve power (value 5).
	PriorityConservePower Priority = 5
	// PriorityImmediate delivers immediately (value 10).
	PriorityImmediate Priority = 10
)

// Uint8 returns the numeric APNs priority value (1, 5, or 10).
func (p Priority) Uint8() uint8 {
	return uint8(p)
}

// HeaderValue returns the numeric string for `apns-priority`, or `""` if invalid.
func (p Priority) HeaderValue() string {
	switch p {
	case PriorityLow:
		return "1"
	case PriorityConservePower:
		return "5"
	case PriorityImmediate:
		return "10"
	default:
		return ""
	}
}

// MarshalJSON encodes p as `"low"`, `"conserve_power"`, or `"immediate"`.
func (p Priority) MarshalJSON() ([]byte, error) {
	switch p {
	case PriorityLow:
		return json.Marshal("low")
	case PriorityConservePower:
		return json.Marshal("conserve_power")
	case PriorityImmediate:
		return json.Marshal("immediate")
	default:
		return nil, &FieldError{Err: ErrInvalidRequest, Field: "priority"}
	}
}

// UnmarshalJSON decodes `"low"`, `"conserve_power"`, or `"immediate"`.
func (p *Priority) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	switch raw {
	case "low":
		*p = PriorityLow
	case "conserve_power":
		*p = PriorityConservePower
	case "immediate":
		*p = PriorityImmediate
	default:
		return &FieldError{Err: ErrInvalidRequest, Field: "priority"}
	}
	return nil
}

// Request combines an APNs [Payload] with per-notification headers.
//
// Request implements `Validate() error`, which Laravel for Go's notification
// channel calls before sending or queueing.
type Request struct {
	// Payload is the JSON notification payload.
	Payload Payload `json:"payload"`
	// Topic overrides the client's default `apns-topic` when non-empty.
	Topic string `json:"topic,omitempty"`
	// PushType sets `apns-push-type`. Empty defaults to [PushTypeAlert].
	PushType PushType `json:"push_type,omitempty"`
	// APNsID sets an optional hyphenated UUID for `apns-id`.
	APNsID string `json:"apns_id,omitempty"`
	// Expiration sets `apns-expiration` as Unix seconds. A pointer to 0 asks
	// APNs to discard the notification immediately if undeliverable.
	Expiration *uint64 `json:"expiration,omitempty"`
	// Priority sets `apns-priority`. Background pushes default to
	// [PriorityConservePower] (5).
	Priority *Priority `json:"priority,omitempty"`
	// CollapseID sets `apns-collapse-id` (at most 64 bytes of visible ASCII).
	CollapseID string `json:"collapse_id,omitempty"`
}

// NewRequest creates an alert [Request] with no per-notification header overrides.
func NewRequest(payload Payload) Request {
	return Request{
		Payload:  payload,
		PushType: PushTypeAlert,
	}
}

// Validate checks all headers, background push rules, and the serialized JSON
// payload byte limit before delivery or queueing.
func (r Request) Validate() error {
	_, _, err := r.prepare("")
	return err
}

func (r Request) prepare(defaultTopic string) (http.Header, []byte, error) {
	headers := make(http.Header)

	if r.Topic != "" {
		if err := ValidateTopic(r.Topic); err != nil {
			return nil, nil, err
		}
		headers.Set("apns-topic", r.Topic)
	} else if defaultTopic != "" {
		headers.Set("apns-topic", defaultTopic)
	}

	pushType, err := resolvePushType(r.PushType)
	if err != nil {
		return nil, nil, err
	}
	headers.Set("apns-push-type", string(pushType))

	if r.APNsID != "" {
		if !isHyphenatedUUID(r.APNsID) {
			return nil, nil, &FieldError{Err: ErrInvalidRequest, Field: "apns_id"}
		}
		headers.Set("apns-id", r.APNsID)
	}

	if r.Expiration != nil {
		headers.Set("apns-expiration", strconv.FormatUint(*r.Expiration, 10))
	}

	var priority *Priority
	if pushType == PushTypeBackground {
		if r.Priority != nil && *r.Priority != PriorityConservePower {
			return nil, nil, &FieldError{Err: ErrInvalidRequest, Field: "priority"}
		}
		aps := r.Payload.aps
		if aps.ContentAvailable == nil || *aps.ContentAvailable != 1 ||
			aps.Alert != nil || aps.Sound != nil || aps.Badge != nil {
			return nil, nil, &FieldError{Err: ErrInvalidRequest, Field: "payload"}
		}
		p := PriorityConservePower
		priority = &p
	} else if r.Priority != nil {
		if r.Priority.HeaderValue() == "" {
			return nil, nil, &FieldError{Err: ErrInvalidRequest, Field: "priority"}
		}
		priority = r.Priority
	}
	if priority != nil {
		headers.Set("apns-priority", priority.HeaderValue())
	}

	if r.CollapseID != "" {
		if len(r.CollapseID) > 64 || !isVisibleASCII(r.CollapseID) {
			return nil, nil, &FieldError{Err: ErrInvalidRequest, Field: "collapse_id"}
		}
		headers.Set("apns-collapse-id", r.CollapseID)
	}

	body, err := r.Payload.JSONBytes(pushType)
	if err != nil {
		return nil, nil, err
	}
	return headers, body, nil
}

// ValidateTopic validates an APNs topic header value (non-empty visible ASCII).
func ValidateTopic(topic string) error {
	if !isVisibleASCII(topic) {
		return &FieldError{Err: ErrInvalidRequest, Field: "topic"}
	}
	return nil
}

func isVisibleASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isHyphenatedUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		b := s[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return false
			}
		default:
			isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
			if !isHex {
				return false
			}
		}
	}
	return true
}

func trimASCIIWhitespace(s string) string {
	start := 0
	for start < len(s) && isASCIIWhitespace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isASCIIWhitespace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func asciiLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// UnmarshalJSON decodes a [Request] strictly, requiring a JSON object with a
// non-null `"payload"` field, exact case-sensitive field names, no duplicate
// keys, and defaulting an omitted `"push_type"` to [PushTypeAlert].
func (r *Request) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("apn: request must be a JSON object")
	}

	var out Request
	seen := make(map[string]struct{})
	seenPayload := false

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("apn: request key must be a string")
		}
		if _, dup := seen[key]; dup {
			return errors.New("apn: duplicate request key")
		}
		seen[key] = struct{}{}

		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return err
		}
		trimmed := bytes.TrimSpace(rawVal)
		switch key {
		case "payload":
			if bytes.Equal(trimmed, []byte("null")) {
				return errors.New("apn: request payload cannot be null")
			}
			if err := json.Unmarshal(rawVal, &out.Payload); err != nil {
				return err
			}
			seenPayload = true
		case "topic":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			if err := json.Unmarshal(rawVal, &out.Topic); err != nil {
				return err
			}
		case "push_type":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			if err := json.Unmarshal(rawVal, &out.PushType); err != nil {
				return err
			}
		case "apns_id":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			if err := json.Unmarshal(rawVal, &out.APNsID); err != nil {
				return err
			}
		case "expiration":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v uint64
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			out.Expiration = &v
		case "priority":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v Priority
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			out.Priority = &v
		case "collapse_id":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			if err := json.Unmarshal(rawVal, &out.CollapseID); err != nil {
				return err
			}
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("apn: expected closing brace for request")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("apn: trailing data after request JSON")
	}
	if !seenPayload {
		return errors.New("apn: request missing required payload")
	}
	if out.PushType == "" {
		out.PushType = PushTypeAlert
	}
	if _, err := resolvePushType(out.PushType); err != nil {
		return errors.Join(err)
	}
	*r = out
	return nil
}
