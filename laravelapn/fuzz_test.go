package laravelapn_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-apn/laravelapn"
)

// FuzzRouteUnmarshal exercises laravelapn.Route JSON decoding, validation,
// round-trip marshaling, and token redaction.
func FuzzRouteUnmarshal(f *testing.F) {
	tok := strings.Repeat("ab", 32)
	f.Add([]byte(`{"device_tokens":["` + tok + `"],"topic":"com.example.app"}`))
	f.Add([]byte(`{"device_tokens":["` + strings.ToUpper(tok) + `"]}`))
	f.Add([]byte(`{"device_tokens":[]}`))
	f.Add([]byte(`{"device_tokens":["not-hex"]}`))
	f.Add([]byte(`{"device_tokens":["` + tok + `"],"topic":"bad\ntopic"}`))
	f.Add([]byte(`null`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var route laravelapn.Route
		if err := json.Unmarshal(data, &route); err != nil {
			return
		}
		toks := route.DeviceTokens()
		if len(toks) == 0 {
			t.Fatal("unmarshaled Route has zero device tokens")
		}
		for _, dt := range toks {
			val := dt.Value()
			if len(val) < 64 || len(val) > 256 || len(val)%2 != 0 {
				t.Fatalf("unmarshaled Route kept invalid token length %d", len(val))
			}
			out := fmt.Sprintf("%v %+v %#v %s", route, route, route, route)
			if strings.Contains(out, val) {
				t.Fatalf("Route formatting leaked token %s", out)
			}
		}
		encoded, err := json.Marshal(route)
		if err != nil {
			t.Fatalf("marshal valid Route: %v", err)
		}
		var roundTrip laravelapn.Route
		if err := json.Unmarshal(encoded, &roundTrip); err != nil || roundTrip != route {
			t.Fatalf("Route round-trip mismatch: %v", err)
		}
	})
}
