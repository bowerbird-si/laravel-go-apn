package apn

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
)

// Alert is the structured alert dictionary inside Apple's `aps` object.
type Alert struct {
	// Title is the notification title.
	Title string `json:"title"`
	// Body is the notification body.
	Body string `json:"body"`
	// Subtitle is the optional notification subtitle.
	Subtitle string `json:"subtitle,omitempty"`
}

// ApsDictionary represents Apple's reserved `aps` JSON dictionary.
type ApsDictionary struct {
	// Alert is the optional structured alert.
	Alert *Alert `json:"alert,omitempty"`
	// Badge is the optional app badge number. Zero clears the badge.
	Badge *uint32 `json:"badge,omitempty"`
	// Sound is the optional notification sound name.
	Sound *string `json:"sound,omitempty"`
	// ThreadID groups associated notifications.
	ThreadID *string `json:"thread-id,omitempty"`
	// Category is the registered notification category identifier.
	Category *string `json:"category,omitempty"`
	// MutableContent allows a notification service extension to modify the
	// notification when set to 1.
	MutableContent *uint8 `json:"mutable-content,omitempty"`
	// ContentAvailable signals background content when set to 1.
	ContentAvailable *uint8 `json:"content-available,omitempty"`
	// InterruptionLevel is Apple's interruption level string.
	InterruptionLevel *string `json:"interruption-level,omitempty"`
	// RelevanceScore ranks the notification in a summary (finite, in [0, 1]).
	RelevanceScore *float64 `json:"relevance-score,omitempty"`
}

func (a ApsDictionary) clone() ApsDictionary {
	out := a
	if a.Alert != nil {
		alertCopy := *a.Alert
		out.Alert = &alertCopy
	}
	if a.Badge != nil {
		v := *a.Badge
		out.Badge = &v
	}
	if a.Sound != nil {
		v := *a.Sound
		out.Sound = &v
	}
	if a.ThreadID != nil {
		v := *a.ThreadID
		out.ThreadID = &v
	}
	if a.Category != nil {
		v := *a.Category
		out.Category = &v
	}
	if a.MutableContent != nil {
		v := *a.MutableContent
		out.MutableContent = &v
	}
	if a.ContentAvailable != nil {
		v := *a.ContentAvailable
		out.ContentAvailable = &v
	}
	if a.InterruptionLevel != nil {
		v := *a.InterruptionLevel
		out.InterruptionLevel = &v
	}
	if a.RelevanceScore != nil {
		v := *a.RelevanceScore
		out.RelevanceScore = &v
	}
	return out
}

// Payload is an APNs JSON payload containing Apple's `aps` dictionary and
// optional custom top-level JSON fields.
//
// Builder methods return modified copies without mutating the receiver.
type Payload struct {
	aps    ApsDictionary
	custom map[string]any
}

// NewAlertPayload creates an alert payload with a title, body, and the
// `"default"` sound.
func NewAlertPayload(title, body string) Payload {
	sound := "default"
	return Payload{
		aps: ApsDictionary{
			Alert: &Alert{
				Title: title,
				Body:  body,
			},
			Sound: &sound,
		},
	}
}

// NewBackgroundPayload creates a silent background payload with
// `content-available: 1`.
func NewBackgroundPayload() Payload {
	one := uint8(1)
	return Payload{
		aps: ApsDictionary{
			ContentAvailable: &one,
		},
	}
}

func (p Payload) clone() Payload {
	out := Payload{
		aps: p.aps.clone(),
	}
	if len(p.custom) > 0 {
		out.custom = maps.Clone(p.custom)
	}
	return out
}

// APS returns a deep copy of Apple's `aps` dictionary.
func (p Payload) APS() ApsDictionary {
	return p.aps.clone()
}

// WithSubtitle sets the alert subtitle if the payload contains an alert.
func (p Payload) WithSubtitle(subtitle string) Payload {
	out := p.clone()
	if out.aps.Alert != nil {
		out.aps.Alert.Subtitle = subtitle
	}
	return out
}

// WithBadge sets the app badge number. Zero clears the badge.
func (p Payload) WithBadge(badge uint32) Payload {
	out := p.clone()
	v := badge
	out.aps.Badge = &v
	return out
}

// WithSound sets the notification sound.
func (p Payload) WithSound(sound string) Payload {
	out := p.clone()
	v := sound
	out.aps.Sound = &v
	return out
}

// WithoutSound removes the sound field from the `aps` dictionary.
func (p Payload) WithoutSound() Payload {
	out := p.clone()
	out.aps.Sound = nil
	return out
}

// WithThreadID sets the notification's grouping identifier.
func (p Payload) WithThreadID(id string) Payload {
	out := p.clone()
	v := id
	out.aps.ThreadID = &v
	return out
}

// WithCategory sets the registered notification category identifier.
func (p Payload) WithCategory(category string) Payload {
	out := p.clone()
	v := category
	out.aps.Category = &v
	return out
}

// WithMutableContent enables (`1`) or removes the `mutable-content` flag.
func (p Payload) WithMutableContent(enabled bool) Payload {
	out := p.clone()
	if enabled {
		v := uint8(1)
		out.aps.MutableContent = &v
	} else {
		out.aps.MutableContent = nil
	}
	return out
}

// WithContentAvailable enables (`1`) or removes the `content-available` flag.
func (p Payload) WithContentAvailable(enabled bool) Payload {
	out := p.clone()
	if enabled {
		v := uint8(1)
		out.aps.ContentAvailable = &v
	} else {
		out.aps.ContentAvailable = nil
	}
	return out
}

// WithInterruptionLevel sets Apple's interruption level string.
func (p Payload) WithInterruptionLevel(level string) Payload {
	out := p.clone()
	v := level
	out.aps.InterruptionLevel = &v
	return out
}

// WithRelevanceScore sets a finite relevance score in `[0, 1]`.
func (p Payload) WithRelevanceScore(score float64) (Payload, error) {
	if err := checkRelevanceScore(score); err != nil {
		return Payload{}, err
	}
	out := p.clone()
	v := score
	out.aps.RelevanceScore = &v
	return out, nil
}

// WithCustomField inserts or replaces a custom top-level JSON field. The key
// `"aps"` is reserved and fails with [ErrReservedPayloadKey].
func (p Payload) WithCustomField(key string, value any) (Payload, error) {
	if key == "aps" {
		return Payload{}, ErrReservedPayloadKey
	}
	out := p.clone()
	if out.custom == nil {
		out.custom = make(map[string]any, 1)
	}
	out.custom[key] = value
	return out, nil
}

// JSONBytes validates the payload, serializes it to compact JSON, and enforces
// the push type's byte limit (4,096 B standard, 5,120 B for [PushTypeVoIP]).
func (p Payload) JSONBytes(pushType PushType) ([]byte, error) {
	resolved, err := resolvePushType(pushType)
	if err != nil {
		return nil, err
	}
	if p.aps.RelevanceScore != nil {
		if err := checkRelevanceScore(*p.aps.RelevanceScore); err != nil {
			return nil, err
		}
	}
	if p.aps.MutableContent != nil && *p.aps.MutableContent != 1 {
		return nil, &FieldError{Err: ErrInvalidRequest, Field: "mutable_content"}
	}
	if p.aps.ContentAvailable != nil && *p.aps.ContentAvailable != 1 {
		return nil, &FieldError{Err: ErrInvalidRequest, Field: "content_available"}
	}

	raw, err := p.marshalCompact()
	if err != nil {
		return nil, err
	}
	maxBytes := resolved.MaxPayloadBytes()
	if len(raw) > maxBytes {
		return nil, &PayloadTooLargeError{Size: len(raw), MaxBytes: maxBytes}
	}
	return raw, nil
}

func (p Payload) marshalCompact() ([]byte, error) {
	obj := make(map[string]any, len(p.custom)+1)
	for k, v := range p.custom {
		if k == "aps" {
			return nil, ErrReservedPayloadKey
		}
		obj[k] = v
	}
	obj["aps"] = p.aps

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, ErrSerializationFailed
	}
	raw := buf.Bytes()
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return raw, nil
}

// MarshalJSON serializes p as a JSON object with `"aps"` and flattened custom
// top-level keys.
func (p Payload) MarshalJSON() ([]byte, error) {
	return p.marshalCompact()
}

// UnmarshalJSON decodes an APNs payload JSON object, rejecting missing or
// duplicate `"aps"` keys and duplicate top-level custom keys.
func (p *Payload) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("apn: payload must be a JSON object")
	}

	var aps ApsDictionary
	seenAPS := false
	seenKeys := make(map[string]struct{})
	var custom map[string]any

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("apn: payload object key must be a string")
		}
		if _, dup := seenKeys[key]; dup {
			return errors.New("apn: duplicate top-level payload key")
		}
		seenKeys[key] = struct{}{}

		if key == "aps" {
			var rawAPS json.RawMessage
			if err := dec.Decode(&rawAPS); err != nil {
				return err
			}
			if err := unmarshalStrictAPS(rawAPS, &aps); err != nil {
				return err
			}
			seenAPS = true
			continue
		}

		var val any
		if err := dec.Decode(&val); err != nil {
			return err
		}
		if custom == nil {
			custom = make(map[string]any)
		}
		custom[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("apn: expected closing brace for payload")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("apn: trailing data after payload JSON")
	}
	if !seenAPS {
		return errors.New("apn: payload missing required aps object")
	}

	p.aps = aps
	p.custom = custom
	return nil
}

func checkRelevanceScore(score float64) error {
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0.0 || score > 1.0 {
		return ErrInvalidRelevanceScore
	}
	return nil
}

func unmarshalStrictAPS(data []byte, out *ApsDictionary) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("apn: aps must be a JSON object")
	}

	var aps ApsDictionary
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("apn: aps key must be a string")
		}
		if _, dup := seen[key]; dup {
			return errors.New("apn: duplicate aps key")
		}
		seen[key] = struct{}{}

		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return err
		}
		trimmed := bytes.TrimSpace(rawVal)
		switch key {
		case "alert":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var alert Alert
			if err := unmarshalStrictAlert(rawVal, &alert); err != nil {
				return err
			}
			aps.Alert = &alert
		case "badge":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v uint32
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.Badge = &v
		case "sound":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v string
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.Sound = &v
		case "thread-id":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v string
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.ThreadID = &v
		case "category":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v string
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.Category = &v
		case "mutable-content":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v uint8
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.MutableContent = &v
		case "content-available":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v uint8
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.ContentAvailable = &v
		case "interruption-level":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v string
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.InterruptionLevel = &v
		case "relevance-score":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			var v float64
			if err := json.Unmarshal(rawVal, &v); err != nil {
				return err
			}
			aps.RelevanceScore = &v
		default:
			// Ignore unknown aps keys cleanly without case-folding onto recognized fields.
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("apn: expected closing brace for aps")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("apn: trailing data after aps JSON")
	}

	*out = aps
	return nil
}

func unmarshalStrictAlert(data []byte, out *Alert) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("apn: alert must be a JSON object")
	}

	var alert Alert
	seen := make(map[string]struct{})
	seenTitle := false
	seenBody := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("apn: alert key must be a string")
		}
		if _, dup := seen[key]; dup {
			return errors.New("apn: duplicate alert key")
		}
		seen[key] = struct{}{}

		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return err
		}
		trimmed := bytes.TrimSpace(rawVal)
		switch key {
		case "title":
			if bytes.Equal(trimmed, []byte("null")) {
				return errors.New("apn: alert title must be a string")
			}
			if err := json.Unmarshal(rawVal, &alert.Title); err != nil {
				return err
			}
			seenTitle = true
		case "body":
			if bytes.Equal(trimmed, []byte("null")) {
				return errors.New("apn: alert body must be a string")
			}
			if err := json.Unmarshal(rawVal, &alert.Body); err != nil {
				return err
			}
			seenBody = true
		case "subtitle":
			if bytes.Equal(trimmed, []byte("null")) {
				continue
			}
			if err := json.Unmarshal(rawVal, &alert.Subtitle); err != nil {
				return err
			}
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("apn: expected closing brace for alert")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("apn: trailing data after alert JSON")
	}
	if !seenTitle || !seenBody {
		return errors.New("apn: alert requires title and body")
	}
	*out = alert
	return nil
}
