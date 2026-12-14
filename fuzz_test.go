package apn_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// FuzzDeviceTokenAndHeaders exercises device token validation, endpoint
// construction, request validation/JSON round-trip, and environment parsing.
func FuzzDeviceTokenAndHeaders(f *testing.F) {
	f.Add(strings.Repeat("ab", 32), "com.example.app", "01234567-89ab-cdef-0123-456789abcdef", "collapse-1", "sandbox")
	f.Add(strings.Repeat("12", 128), "com.example.app.voip", "", strings.Repeat("c", 64), "production")
	f.Add("bad-token", "com.example.app\r\n", "not-a-uuid", "a b", "dev")
	f.Add(strings.Repeat("a", 65), "", "ffffffffffff-ffff-ffff-ffffffff-ffff", strings.Repeat("x", 65), "unknown")
	f.Add("\u00a0"+strings.Repeat("ab", 32), "com.example.app", "", "ü", "PROD")

	f.Fuzz(func(t *testing.T, rawToken, topic, apnsID, collapseID, envRaw string) {
		norm, err := apn.ValidateDeviceToken(rawToken)
		if err == nil {
			if len(norm) < 64 || len(norm) > 256 || len(norm)%2 != 0 {
				t.Fatalf("accepted out-of-bounds token len %d", len(norm))
			}
			tok, tokErr := apn.NewDeviceToken(rawToken)
			if tokErr != nil || tok.Value() != norm {
				t.Fatalf("NewDeviceToken disagreed with ValidateDeviceToken: %v", tokErr)
			}
			if strings.Contains(fmt.Sprintf("%v %#v", tok, tok), norm) {
				t.Fatal("DeviceToken formatting leaked raw token")
			}
			rawJSON, _ := json.Marshal(tok)
			var roundTrip apn.DeviceToken
			if err := json.Unmarshal(rawJSON, &roundTrip); err != nil || roundTrip != tok {
				t.Fatalf("DeviceToken JSON round-trip failed: %v", err)
			}
		}

		env, envErr := apn.ParseEnvironment(envRaw)
		if envErr == nil {
			_, _ = apn.DeviceEndpoint(env, rawToken)
		}

		req := apn.NewRequest(apn.NewAlertPayload("Example", "Body"))
		req.Topic = topic
		req.APNsID = apnsID
		req.CollapseID = collapseID
		if err := req.Validate(); err == nil {
			raw, mErr := json.Marshal(req)
			if mErr != nil {
				t.Fatalf("marshal valid request: %v", mErr)
			}
			var decoded apn.Request
			if uErr := json.Unmarshal(raw, &decoded); uErr != nil {
				t.Fatalf("unmarshal valid request: %v", uErr)
			}
		}
	})
}

// FuzzP8KeyAndJWT exercises PKCS#8 PEM/DER parsing, identifier validation,
// TokenCache signing, cryptographic ES256 verification, and secret redaction.
func FuzzP8KeyAndJWT(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err == nil {
		if der, err := x509.MarshalPKCS8PrivateKey(key); err == nil {
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
			f.Add(der, pemBytes, "EXAMPLEKEY", "EXAMPLETEAM", int64(1234))
			f.Add(append(append([]byte(nil), der...), 0x00), append(append([]byte(nil), pemBytes...), pemBytes...), "KEY1", "TEAM1", int64(0))
		}
	}
	f.Add([]byte("truncated"), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"), "EXAMPLEKEY", "EXAMPLETEAM", int64(-1))
	f.Add([]byte{}, []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----"), "bad key", "bad\nteam", int64(100))

	f.Fuzz(func(t *testing.T, der, pemBytes []byte, keyID, teamID string, issuedAt int64) {
		if s, err := apn.NewSignerFromPKCS8DER(der, keyID, teamID); err == nil {
			parsed, pErr := x509.ParsePKCS8PrivateKey(der)
			if pErr != nil {
				t.Fatalf("accepted DER that failed x509.ParsePKCS8PrivateKey: %v", pErr)
			}
			ecKey, ok := parsed.(*ecdsa.PrivateKey)
			if !ok || ecKey.Curve != elliptic.P256() {
				t.Fatal("accepted non-P256 key")
			}

			cache, cErr := apn.NewTokenCache(s)
			if cErr != nil {
				t.Fatalf("NewTokenCache failed on valid signer: %v", cErr)
			}
			if tok, tErr := cache.TokenAt(issuedAt); tErr == nil {
				parts := strings.Split(tok, ".")
				if len(parts) != 3 {
					t.Fatalf("invalid JWT format: %q", tok)
				}
				sig, sErr := base64.RawURLEncoding.DecodeString(parts[2])
				if sErr != nil || len(sig) != 64 {
					t.Fatalf("invalid ES256 signature len=%d err=%v", len(sig), sErr)
				}
				digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
				r := new(big.Int).SetBytes(sig[:32])
				sigS := new(big.Int).SetBytes(sig[32:])
				if !ecdsa.Verify(&ecKey.PublicKey, digest[:], r, sigS) {
					t.Fatal("cryptographic ES256 verification failed on signed JWT")
				}
				if strings.Contains(fmt.Sprintf("%v %#v %v %#v", cache, cache, *cache, *cache), tok) {
					t.Fatal("TokenCache leaked JWT")
				}
			}
		}
		if s, err := apn.NewSignerFromPKCS8PEM(pemBytes, keyID, teamID); err == nil {
			out := fmt.Sprintf("%v %#v %v %#v", s, s, *s, *s)
			if strings.Contains(out, "PRIVATE KEY") {
				t.Fatalf("Signer leaked PEM header: %s", out)
			}
			_, _ = s.SignToken(issuedAt)
		}
	})
}

// FuzzAPNsResponseAndPayload exercises APNs rejection body parsing, payload
// JSON decoding/encoding, size bounds, and redaction.
func FuzzAPNsResponseAndPayload(f *testing.F) {
	f.Add(uint16(410), "01234567-89ab-cdef-0123-456789abcdef", []byte(`{"reason":"Unregistered","timestamp":1234567890000}`), []byte(`{"aps":{"alert":{"title":"T","body":"B"},"sound":"default"}}`))
	f.Add(uint16(400), "secret-id-marker-12345", []byte(`{"reason":"secret-reason-marker-12345"}`), []byte(`{"aps":{},"aps":{}}`))
	f.Add(uint16(503), "", []byte(`not-json`), []byte(`{"aps":{"content-available":1}}`))
	f.Add(uint16(200), "", []byte(`{"reason":"Other","reason":"BadDeviceToken"}`), []byte(`{"aps":{"relevance-score":1.5}}`))

	f.Fuzz(func(t *testing.T, status uint16, apnsID string, respBody, payloadJSON []byte) {
		rej := apn.ParseRejection(int(status), apnsID, respBody)
		_ = rej.ShouldRemoveToken()
		rejErr := &apn.RejectionError{Rejection: rej}
		rejJSON, _ := json.Marshal(rej)
		rejErrJSON, _ := json.Marshal(rejErr)
		if !rej.Reason.IsKnown() && len(rej.Reason.Raw()) >= 12 {
			raw := rej.Reason.Raw()
			for _, out := range []string{rej.String(), rej.GoString(), rejErr.Error(), rejErr.GoString(), string(rejJSON), string(rejErrJSON)} {
				if strings.Contains(out, raw) {
					t.Fatalf("redacted rejection leaked unknown reason: %s", out)
				}
			}
		}

		var p apn.Payload
		if err := json.Unmarshal(payloadJSON, &p); err == nil {
			for _, pt := range []apn.PushType{apn.PushTypeAlert, apn.PushTypeVoIP} {
				if b, err := p.JSONBytes(pt); err == nil {
					if len(b) > pt.MaxPayloadBytes() {
						t.Fatalf("JSONBytes exceeded %d bytes: %d", pt.MaxPayloadBytes(), len(b))
					}
					if !json.Valid(b) {
						t.Fatalf("JSONBytes produced invalid JSON: %s", b)
					}
				}
			}
		}

		var req apn.Request
		if err := json.Unmarshal(payloadJSON, &req); err == nil {
			_ = req.Validate()
		}
	})
}

// FuzzBaseURL exercises HTTPS and loopback base URL parsing and verifies errors
// never echo sensitive URL contents.
func FuzzBaseURL(f *testing.F) {
	f.Add("https://api.push.apple.com")
	f.Add("https://example.test:443/prefix")
	f.Add("https://user:SECRET_PASS@example.test/prefix")
	f.Add("http://127.0.0.1:8080/prefix")
	f.Add("http://[::1]:8443")
	f.Add("http://localhost:0")
	f.Add("http://[::ffff:127.0.0.1]")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		f.Fatalf("marshal key: %v", err)
	}
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		f.Fatalf("signer: %v", err)
	}

	f.Fuzz(func(t *testing.T, rawURL string) {
		if err := apn.ValidateBaseURL(rawURL); err != nil {
			if len(rawURL) >= 12 && strings.Contains(err.Error(), rawURL) {
				t.Fatalf("ValidateBaseURL error leaked URL: %v", err)
			}
		}
		if client, err := apn.NewClient(signer, "com.example.app", apn.WithBaseURL(rawURL)); err == nil {
			if len(rawURL) >= 12 && strings.Contains(fmt.Sprintf("%v %#v", client, *client), rawURL) {
				t.Fatalf("Client leaked base URL: %v", client)
			}
		}
		_, _ = apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(rawURL))
	})
}
