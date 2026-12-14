package laravelapn

import (
	"encoding/json"
	"fmt"
	"log/slog"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// Route is a comparable, immutable APNs notification destination holding one or
// more validated [apn.DeviceToken] values and an optional topic override.
//
// Its zero value skips the APNs channel for a recipient. Construct a non-empty
// route with [NewRoute] or [SingleRoute].
//
// Route round-trips through JSON (including encoding/json/v2 for queued Laravel
// notifications) and re-validates tokens and topic on unmarshal. String,
// GoString, Format, and LogValue omit raw device tokens.
type Route struct {
	encoded string
}

type routeWire struct {
	DeviceTokens []apn.DeviceToken `json:"device_tokens"`
	Topic        string            `json:"topic,omitempty"`
}

// NewRoute builds a [Route] from one or more validated device tokens.
// Returns an error wrapping [apn.ErrInvalidRequest] (field `"device_tokens"`)
// when tokens is empty, or [apn.ErrInvalidDeviceToken] if any token is unset or
// invalid.
func NewRoute(tokens ...apn.DeviceToken) (Route, error) {
	if len(tokens) == 0 {
		return Route{}, &apn.FieldError{Err: apn.ErrInvalidRequest, Field: "device_tokens"}
	}
	validated := make([]apn.DeviceToken, len(tokens))
	for i, tok := range tokens {
		v, err := apn.NewDeviceToken(tok.Value())
		if err != nil {
			return Route{}, err
		}
		validated[i] = v
	}
	return encodeRoute(routeWire{DeviceTokens: validated})
}

// SingleRoute validates deviceToken and creates a single-device [Route].
func SingleRoute(deviceToken string) (Route, error) {
	tok, err := apn.NewDeviceToken(deviceToken)
	if err != nil {
		return Route{}, err
	}
	return NewRoute(tok)
}

func encodeRoute(w routeWire) (Route, error) {
	raw, err := json.Marshal(w)
	if err != nil {
		return Route{}, apn.ErrSerializationFailed
	}
	return Route{encoded: string(raw)}, nil
}

func (r Route) decode() (routeWire, bool) {
	if r.encoded == "" {
		return routeWire{}, false
	}
	var w routeWire
	if err := json.Unmarshal([]byte(r.encoded), &w); err != nil {
		return routeWire{}, false
	}
	return w, true
}

// WithTopic returns a copy of r with an explicit APNs topic override applied to
// every token in the route, overriding both the message topic and the client's
// default topic.
func (r Route) WithTopic(topic string) (Route, error) {
	w, ok := r.decode()
	if !ok || len(w.DeviceTokens) == 0 {
		return Route{}, &apn.FieldError{Err: apn.ErrInvalidRequest, Field: "device_tokens"}
	}
	if err := apn.ValidateTopic(topic); err != nil {
		return Route{}, err
	}
	w.Topic = topic
	return encodeRoute(w)
}

// IsZero reports whether r is the unset zero value.
func (r Route) IsZero() bool {
	return r.encoded == ""
}

// DeviceTokens returns the validated device tokens in delivery order, or nil if
// r is zero.
func (r Route) DeviceTokens() []apn.DeviceToken {
	w, ok := r.decode()
	if !ok {
		return nil
	}
	return w.DeviceTokens
}

// Topic returns the route's topic override, or `""` if none was set.
func (r Route) Topic() string {
	w, ok := r.decode()
	if !ok {
		return ""
	}
	return w.Topic
}

// MarshalJSON encodes r as `{"device_tokens":[...],"topic":"..."}` for queued
// notifications.
func (r Route) MarshalJSON() ([]byte, error) {
	if r.encoded == "" {
		return nil, &apn.FieldError{Err: apn.ErrInvalidRequest, Field: "device_tokens"}
	}
	return []byte(r.encoded), nil
}

// UnmarshalJSON decodes and validates a [Route] from JSON, rejecting empty
// token lists, invalid device tokens, and invalid topic strings.
func (r *Route) UnmarshalJSON(data []byte) error {
	var w routeWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	route, err := NewRoute(w.DeviceTokens...)
	if err != nil {
		return err
	}
	if w.Topic != "" {
		route, err = route.WithTopic(w.Topic)
		if err != nil {
			return err
		}
	}
	*r = route
	return nil
}

// String formats r safely with only the token count.
func (r Route) String() string {
	toks := r.DeviceTokens()
	switch len(toks) {
	case 0:
		return "apn(no tokens)"
	case 1:
		return "apn(1 token)"
	default:
		return fmt.Sprintf("apn(%d tokens)", len(toks))
	}
}

// GoString implements [fmt.GoStringer] without exposing device tokens.
func (r Route) GoString() string {
	return r.String()
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s omit device tokens.
func (r Route) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(r.String()))
}

// LogValue implements [slog.LogValuer] without exposing device tokens.
func (r Route) LogValue() slog.Value {
	return slog.StringValue(r.String())
}
