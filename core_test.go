package apn_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

func generateSyntheticP256(t testing.TB) (*ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	return key, der, pemBytes
}

func verifyES256(t *testing.T, pub *ecdsa.PublicKey, token string, expectedIat int64) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	for _, part := range parts {
		if strings.Contains(part, "=") {
			t.Fatalf("JWT segment contains base64 padding: %q", part)
		}
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if header["alg"] != "ES256" || header["kid"] != "EXAMPLEKEY" || len(header) != 2 {
		t.Fatalf("unexpected header: %#v", header)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims["iss"] != "EXAMPLETEAM" || int64(claims["iat"].(float64)) != expectedIat || len(claims) != 2 {
		t.Fatalf("unexpected claims: %#v", claims)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if len(sigBytes) != 64 {
		t.Fatalf("expected 64-byte IEEE P1363 signature, got %d", len(sigBytes))
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatal("ES256 signature verification failed")
	}
}

func tokenIssuedAt(t *testing.T, token string) int64 {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims struct {
		Iat int64 `json:"iat"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return claims.Iat
}

func TestPEMAndDERSignValidCompactES256(t *testing.T) {
	t.Parallel()

	key, der, pemBytes := generateSyntheticP256(t)
	fromDER, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("from DER: %v", err)
	}
	fromPEM, err := apn.NewSignerFromPKCS8PEM(pemBytes, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("from PEM: %v", err)
	}
	if fromPEM.KeyID() != "EXAMPLEKEY" || fromPEM.TeamID() != "EXAMPLETEAM" {
		t.Fatalf("unexpected signer IDs: %q / %q", fromPEM.KeyID(), fromPEM.TeamID())
	}

	tokPEM, err := fromPEM.SignToken(1234)
	if err != nil {
		t.Fatalf("sign from PEM: %v", err)
	}
	verifyES256(t, &key.PublicKey, tokPEM, 1234)

	tokDER, err := fromDER.SignToken(1234)
	if err != nil {
		t.Fatalf("sign from DER: %v", err)
	}
	verifyES256(t, &key.PublicKey, tokDER, 1234)

	// Reject multi-block or mixed PEM files.
	doubled := append(append([]byte(nil), pemBytes...), pemBytes...)
	if _, err := apn.NewSignerFromPKCS8PEM(doubled, "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for doubled PEM, got %v", err)
	}
	extraSEC1 := string(pemBytes) + "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
	extraCert := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" + string(pemBytes)
	withHeader := strings.Replace(string(pemBytes), "-----BEGIN PRIVATE KEY-----\n", "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n", 1)
	for _, mixed := range []string{extraSEC1, extraCert, withHeader} {
		if _, err := apn.NewSignerFromPKCS8PEM([]byte(mixed), "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
			t.Fatalf("expected ErrInvalidPrivateKey for mixed PEM, got %v", err)
		}
	}

	// Reject trailing bytes inside DER and inside a single PEM block.
	trailingDER := append(append([]byte(nil), der...), 0x05, 0x00)
	if _, err := apn.NewSignerFromPKCS8DER(trailingDER, "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for trailing DER bytes, got %v", err)
	}
	trailingPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: trailingDER})
	if _, err := apn.NewSignerFromPKCS8PEM(trailingPEM, "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for trailing DER bytes inside PEM, got %v", err)
	}

	// Reject non-P256 keys (P-384 and RSA) and SEC1 EC keys.
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384: %v", err)
	}
	p384DER, err := x509.MarshalPKCS8PrivateKey(p384)
	if err != nil {
		t.Fatalf("marshal P-384: %v", err)
	}
	if _, err := apn.NewSignerFromPKCS8DER(p384DER, "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for P-384, got %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA: %v", err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal RSA: %v", err)
	}
	if _, err := apn.NewSignerFromPKCS8DER(rsaDER, "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for RSA, got %v", err)
	}

	sec1DER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal SEC1: %v", err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	if _, err := apn.NewSignerFromPKCS8PEM(sec1PEM, "EXAMPLEKEY", "EXAMPLETEAM"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey for SEC1 PEM, got %v", err)
	}
}

func TestRejectsBadKeysIdentifiersAndNegativeTime(t *testing.T) {
	t.Parallel()

	_, der, _ := generateSyntheticP256(t)
	badIDs := []string{"", "with spaces", "new\nline", "a-b", "Ä", strings.Repeat("A", 65)}
	for _, badID := range badIDs {
		_, err := apn.NewSignerFromPKCS8DER(der, badID, "EXAMPLETEAM")
		var fe *apn.FieldError
		if !errors.Is(err, apn.ErrInvalidIdentifier) || !errors.As(err, &fe) || fe.Field != "key_id" {
			t.Fatalf("key_id %q: expected FieldError(key_id), got %v", badID, err)
		}
		_, err = apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", badID)
		fe = nil
		if !errors.Is(err, apn.ErrInvalidIdentifier) || !errors.As(err, &fe) || fe.Field != "team_id" {
			t.Fatalf("team_id %q: expected FieldError(team_id), got %v", badID, err)
		}
	}

	if _, err := apn.NewSignerFromPKCS8PEM([]byte("invalid"), "A", "B"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey, got %v", err)
	}
	if _, err := apn.NewSignerFromPKCS8DER([]byte("invalid"), "A", "B"); !errors.Is(err, apn.ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey, got %v", err)
	}

	s, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	if _, err := s.SignToken(-1); !errors.Is(err, apn.ErrInvalidIssuedAt) {
		t.Fatalf("expected ErrInvalidIssuedAt, got %v", err)
	}
}

func TestTokenCacheLifecycleAndConcurrency(t *testing.T) {
	t.Parallel()

	if apn.DefaultTokenTTL != 3000*time.Second {
		t.Fatalf("unexpected DefaultTokenTTL: %v", apn.DefaultTokenTTL)
	}
	_, der, _ := generateSyntheticP256(t)
	s, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cache, err := apn.NewTokenCache(s)
	if err != nil {
		t.Fatalf("cache: %v", err)
	}

	first, err := cache.TokenAt(100)
	if err != nil {
		t.Fatalf("TokenAt(100): %v", err)
	}
	second, err := cache.TokenAt(3099)
	if err != nil {
		t.Fatalf("TokenAt(3099): %v", err)
	}
	if first != second {
		t.Fatal("expected cached token reuse before TTL expiry")
	}

	expired, err := cache.TokenAt(3100)
	if err != nil {
		t.Fatalf("TokenAt(3100): %v", err)
	}
	if tokenIssuedAt(t, expired) != 3100 {
		t.Fatalf("expected fresh token at 3100, got iat=%d", tokenIssuedAt(t, expired))
	}

	rolledBack, err := cache.TokenAt(2900)
	if err != nil {
		t.Fatalf("TokenAt(2900): %v", err)
	}
	if tokenIssuedAt(t, rolledBack) != 2900 {
		t.Fatalf("expected re-sign on clock rollback to 2900, got iat=%d", tokenIssuedAt(t, rolledBack))
	}

	cache.Invalidate()
	afterInv, err := cache.TokenAt(2901)
	if err != nil {
		t.Fatalf("TokenAt(2901): %v", err)
	}
	if tokenIssuedAt(t, afterInv) != 2901 {
		t.Fatalf("expected fresh token after Invalidate, got iat=%d", tokenIssuedAt(t, afterInv))
	}

	maxTok, err := cache.TokenAt(math.MaxInt64)
	if err != nil {
		t.Fatalf("TokenAt(MaxInt64): %v", err)
	}
	if tokenIssuedAt(t, maxTok) != math.MaxInt64 {
		t.Fatalf("expected iat=MaxInt64, got %d", tokenIssuedAt(t, maxTok))
	}
	if _, err := cache.TokenAt(-1); !errors.Is(err, apn.ErrInvalidIssuedAt) {
		t.Fatalf("expected ErrInvalidIssuedAt, got %v", err)
	}

	// Concurrent callers share one token cleanly under -race.
	cache.Invalidate()
	var wg sync.WaitGroup
	tokens := make([]string, 16)
	for i := range tokens {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, tokErr := cache.TokenAt(5000)
			if tokErr != nil {
				t.Errorf("concurrent TokenAt: %v", tokErr)
				return
			}
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(tokens); i++ {
		if tokens[i] != tokens[0] {
			t.Fatalf("concurrent TokenAt returned different tokens at %d", i)
		}
	}
}

func TestTokenCacheTTLBounds(t *testing.T) {
	t.Parallel()

	_, der, _ := generateSyntheticP256(t)
	s, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	for _, invalid := range []time.Duration{
		0,
		time.Second,
		1199 * time.Second,
		1200*time.Second + 500*time.Millisecond,
		3541 * time.Second,
		24 * time.Hour,
	} {
		if _, err := apn.NewTokenCache(s, apn.WithTokenCacheTTL(invalid)); !errors.Is(err, apn.ErrInvalidTokenTTL) {
			t.Fatalf("ttl %v: expected ErrInvalidTokenTTL, got %v", invalid, err)
		}
	}

	if _, err := apn.NewTokenCache(s, apn.WithTokenCacheTTL(3540*time.Second)); err != nil {
		t.Fatalf("3540s TTL should succeed: %v", err)
	}
	twentyMin, err := apn.NewTokenCache(s, apn.WithTokenCacheTTL(1200*time.Second))
	if err != nil {
		t.Fatalf("1200s TTL should succeed: %v", err)
	}
	tok4, err := twentyMin.TokenAt(4)
	if err != nil || tokenIssuedAt(t, tok4) != 4 {
		t.Fatalf("expected iat=4, err=%v", err)
	}
	tok1203, err := twentyMin.TokenAt(1203)
	if err != nil || tokenIssuedAt(t, tok1203) != 4 {
		t.Fatalf("expected cached iat=4 at 1203, got %d, err=%v", tokenIssuedAt(t, tok1203), err)
	}
	tok1204, err := twentyMin.TokenAt(1204)
	if err != nil || tokenIssuedAt(t, tok1204) != 1204 {
		t.Fatalf("expected refreshed iat=1204 at 1204, got %d, err=%v", tokenIssuedAt(t, tok1204), err)
	}
}

func TestDeviceTokenAndEnvironmentValidation(t *testing.T) {
	t.Parallel()

	token := strings.Repeat("FA", 32)
	normalized := strings.ToLower(token)

	got, err := apn.ValidateDeviceToken(" \t" + token + "\r\n")
	if err != nil || got != normalized {
		t.Fatalf("ValidateDeviceToken: got (%q, %v), want %q", got, err, normalized)
	}
	maxLen, err := apn.ValidateDeviceToken(strings.Repeat("12", 128))
	if err != nil || len(maxLen) != 256 {
		t.Fatalf("256-char token failed: len=%d err=%v", len(maxLen), err)
	}

	invalidTokens := []string{
		"",
		strings.Repeat("a", 62),
		strings.Repeat("a", 65),
		strings.Repeat("a", 258),
		strings.Repeat("XX", 32),
		strings.Repeat("a", 63) + "ａ",
		"\u00a0" + token,
	}
	for _, bad := range invalidTokens {
		if _, err := apn.NewDeviceToken(bad); !errors.Is(err, apn.ErrInvalidDeviceToken) {
			t.Fatalf("token %q: expected ErrInvalidDeviceToken, got %v", bad, err)
		}
		raw, _ := json.Marshal(bad)
		var decoded apn.DeviceToken
		if err := json.Unmarshal(raw, &decoded); err == nil {
			t.Fatalf("JSON unmarshal should reject invalid token %q", bad)
		}
	}

	raw, _ := json.Marshal(token)
	var decoded apn.DeviceToken
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("JSON unmarshal valid token: %v", err)
	}
	if decoded.Value() != normalized {
		t.Fatalf("decoded token %q != %q", decoded.Value(), normalized)
	}
	remarshaled, err := json.Marshal(decoded)
	if err != nil || string(remarshaled) != `"`+normalized+`"` {
		t.Fatalf("remarshal: got (%s, %v)", remarshaled, err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v %s", decoded, decoded, decoded, decoded), normalized) {
		t.Fatal("DeviceToken formatting leaked raw hex token")
	}

	env, err := apn.ParseEnvironment("PrOd")
	if err != nil || env != apn.EnvironmentProduction {
		t.Fatalf("ParseEnvironment(PrOd): %v, %v", env, err)
	}
	env, err = apn.ParseEnvironment("sandbox")
	if err != nil || env != apn.EnvironmentSandbox {
		t.Fatalf("ParseEnvironment(sandbox): %v, %v", env, err)
	}
	env, err = apn.ParseEnvironment("DEVeloPment")
	if err != nil || env != apn.EnvironmentSandbox {
		t.Fatalf("ParseEnvironment(DEVeloPment): %v, %v", env, err)
	}
	if _, err := apn.ParseEnvironment("prodution"); !errors.Is(err, apn.ErrInvalidEnvironment) {
		t.Fatalf("expected ErrInvalidEnvironment, got %v", err)
	}
	ep, err := apn.DeviceEndpoint(apn.EnvironmentSandbox, token)
	if err != nil || ep != "https://api.sandbox.push.apple.com/3/device/"+normalized {
		t.Fatalf("DeviceEndpoint: got (%q, %v)", ep, err)
	}
}

func TestPayloadGoldenJSONAndRequestRoundTrip(t *testing.T) {
	t.Parallel()

	p := apn.NewAlertPayload("Example", "Test").
		WithSubtitle("Details").
		WithSound("example.aiff").
		WithBadge(0).
		WithThreadID("example-thread").
		WithCategory("EXAMPLE").
		WithMutableContent(true).
		WithContentAvailable(true).
		WithInterruptionLevel("passive")
	p, err := p.WithRelevanceScore(0.5)
	if err != nil {
		t.Fatalf("WithRelevanceScore: %v", err)
	}
	p, err = p.WithCustomField("count", 1)
	if err != nil {
		t.Fatalf("WithCustomField: %v", err)
	}

	req := apn.NewRequest(p)
	serialized, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var decoded apn.Request
	if err := json.Unmarshal(serialized, &decoded); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}

	payloadBytes, err := decoded.Payload.JSONBytes(decoded.PushType)
	if err != nil {
		t.Fatalf("JSONBytes: %v", err)
	}
	const wantGolden = `{"aps":{"alert":{"title":"Example","body":"Test","subtitle":"Details"},"badge":0,"sound":"example.aiff","thread-id":"example-thread","category":"EXAMPLE","mutable-content":1,"content-available":1,"interruption-level":"passive","relevance-score":0.5},"count":1}`
	if string(payloadBytes) != wantGolden {
		t.Fatalf("golden JSON mismatch:\n got: %s\nwant: %s", payloadBytes, wantGolden)
	}

	bgBytes, err := json.Marshal(apn.NewBackgroundPayload())
	if err != nil || string(bgBytes) != `{"aps":{"content-available":1}}` {
		t.Fatalf("background JSON mismatch: got (%s, %v)", bgBytes, err)
	}

	silentAlert := apn.NewAlertPayload("Example", "Test").WithoutSound()
	if silentAlert.APS().Sound != nil {
		t.Fatal("expected WithoutSound to clear sound")
	}

	var minimal apn.Request
	if err := json.Unmarshal([]byte(`{"payload":{"aps":{}}}`), &minimal); err != nil {
		t.Fatalf("unmarshal minimal request: %v", err)
	}
	if minimal.PushType != apn.PushTypeAlert {
		t.Fatalf("expected default PushTypeAlert, got %q", minimal.PushType)
	}
}

func TestPayloadByteBoundariesAndReservedFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pushType apn.PushType
		maxBytes int
	}{
		{apn.PushTypeAlert, 4096},
		{apn.PushTypeVoIP, 5120},
	}
	for _, tc := range cases {
		empty, err := apn.NewBackgroundPayload().WithCustomField("data", "")
		if err != nil {
			t.Fatalf("WithCustomField: %v", err)
		}
		overheadBytes, err := empty.JSONBytes(tc.pushType)
		if err != nil {
			t.Fatalf("overhead JSONBytes: %v", err)
		}
		overhead := len(overheadBytes)
		data := strings.Repeat("a", tc.maxBytes-overhead-len("ü")) + "ü"
		exact, err := empty.WithCustomField("data", data)
		if err != nil {
			t.Fatalf("exact WithCustomField: %v", err)
		}
		exactBytes, err := exact.JSONBytes(tc.pushType)
		if err != nil || len(exactBytes) != tc.maxBytes {
			t.Fatalf("%s exact boundary: len=%d err=%v", tc.pushType, len(exactBytes), err)
		}
		oversized, err := empty.WithCustomField("data", data+"a")
		if err != nil {
			t.Fatalf("oversized WithCustomField: %v", err)
		}
		_, err = oversized.JSONBytes(tc.pushType)
		var sizeErr *apn.PayloadTooLargeError
		if !errors.Is(err, apn.ErrPayloadTooLarge) || !errors.As(err, &sizeErr) ||
			sizeErr.Size != tc.maxBytes+1 || sizeErr.MaxBytes != tc.maxBytes {
			t.Fatalf("%s oversized: expected PayloadTooLargeError(%d/%d), got %v", tc.pushType, tc.maxBytes+1, tc.maxBytes, err)
		}
	}

	if _, err := apn.NewBackgroundPayload().WithCustomField("aps", map[string]any{}); !errors.Is(err, apn.ErrReservedPayloadKey) {
		t.Fatalf("expected ErrReservedPayloadKey, got %v", err)
	}
	var dup apn.Payload
	if err := json.Unmarshal([]byte(`{"aps":{},"aps":{}}`), &dup); err == nil {
		t.Fatal("expected duplicate aps key to fail unmarshal")
	}

	for _, score := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.01, 1.01} {
		if _, err := apn.NewBackgroundPayload().WithRelevanceScore(score); !errors.Is(err, apn.ErrInvalidRelevanceScore) {
			t.Fatalf("score %v: expected ErrInvalidRelevanceScore, got %v", score, err)
		}
	}
	var badScore apn.Payload
	if err := json.Unmarshal([]byte(`{"aps":{"relevance-score":1.01}}`), &badScore); err != nil {
		t.Fatalf("unmarshal payload with out-of-range score: %v", err)
	}
	if _, err := badScore.JSONBytes(apn.PushTypeAlert); !errors.Is(err, apn.ErrInvalidRelevanceScore) {
		t.Fatalf("expected ErrInvalidRelevanceScore on JSONBytes, got %v", err)
	}
}

func TestRejectsInvalidRequestHeaders(t *testing.T) {
	t.Parallel()

	for _, badPrio := range []apn.Priority{apn.PriorityImmediate, apn.PriorityLow} {
		p := badPrio
		req := apn.NewRequest(apn.NewBackgroundPayload())
		req.PushType = apn.PushTypeBackground
		req.Priority = &p
		var fe *apn.FieldError
		if err := req.Validate(); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "priority" {
			t.Fatalf("background priority %v: expected FieldError(priority), got %v", badPrio, err)
		}
	}

	for _, badPayload := range []apn.Payload{
		apn.NewAlertPayload("Example", "Not silent"),
		apn.NewBackgroundPayload().WithSound("default"),
		apn.NewBackgroundPayload().WithBadge(1),
		apn.NewBackgroundPayload().WithContentAvailable(false),
	} {
		req := apn.NewRequest(badPayload)
		req.PushType = apn.PushTypeBackground
		var fe *apn.FieldError
		if err := req.Validate(); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "payload" {
			t.Fatalf("expected FieldError(payload) for invalid background payload, got %v", err)
		}
	}

	conserve := apn.PriorityConservePower
	req := apn.NewRequest(apn.NewBackgroundPayload())
	req.PushType = apn.PushTypeBackground
	req.Priority = &conserve
	if err := req.Validate(); err != nil {
		t.Fatalf("valid background request failed: %v", err)
	}

	for _, badCollapse := range []string{"line\nbreak", "a b", "ü", strings.Repeat("a", 65)} {
		req.CollapseID = badCollapse
		var fe *apn.FieldError
		if err := req.Validate(); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "collapse_id" {
			t.Fatalf("collapse_id %q: expected FieldError(collapse_id), got %v", badCollapse, err)
		}
	}
	req.CollapseID = strings.Repeat("a", 64)
	req.APNsID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	if err := req.Validate(); err != nil {
		t.Fatalf("valid collapse_id + apns_id failed: %v", err)
	}
	req.APNsID = "ffffffffffff-ffff-ffff-ffffffff-ffff"
	var fe *apn.FieldError
	if err := req.Validate(); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "apns_id" {
		t.Fatalf("bad apns_id: expected FieldError(apns_id), got %v", err)
	}
	req.APNsID = ""
	req.Topic = "com.example.app\r\n"
	fe = nil
	if err := req.Validate(); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "topic" {
		t.Fatalf("bad topic: expected FieldError(topic), got %v", err)
	}
}

func TestValidatesTransportConfiguration(t *testing.T) {
	t.Parallel()

	_, der, _ := generateSyntheticP256(t)
	s, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	for _, badURL := range []string{
		"http://example.test",
		"https:///example.test",
		"https://user@example.test",
		"https://@example.test",
		"https://example.test?test",
		"https://example.test#",
		"https://example.test\\path",
		"https://example.test\t",
		"https://",
	} {
		if _, err := apn.NewClient(s, "com.example.app", apn.WithBaseURL(badURL)); !errors.Is(err, apn.ErrInvalidBaseURL) {
			t.Fatalf("WithBaseURL(%q): expected ErrInvalidBaseURL, got %v", badURL, err)
		}
	}

	for _, badLoopback := range []string{
		"http://example.test",
		"http://127.0.0.2",
		"http://127.1",
		"http://localhost.example.test",
		"http://%6cocalhost",
		"http://2130706433",
		"http://[::ffff:127.0.0.1]",
		"https://localhost",
	} {
		if _, err := apn.NewClient(s, "com.example.app", apn.WithInsecureLoopbackBaseURL(badLoopback)); !errors.Is(err, apn.ErrInvalidBaseURL) {
			t.Fatalf("WithInsecureLoopbackBaseURL(%q): expected ErrInvalidBaseURL, got %v", badLoopback, err)
		}
	}

	for _, goodLoopback := range []string{
		"http://localhost:443",
		"http://127.0.0.1",
		"http://[::1]:443/path",
	} {
		if _, err := apn.NewClient(s, "com.example.app", apn.WithInsecureLoopbackBaseURL(goodLoopback)); err != nil {
			t.Fatalf("WithInsecureLoopbackBaseURL(%q) failed: %v", goodLoopback, err)
		}
	}

	if _, err := apn.NewClient(s, "com.example.app", apn.WithBaseURL("https://example.test:443/prefix")); err != nil {
		t.Fatalf("valid HTTPS base URL failed: %v", err)
	}
	if _, err := apn.NewClient(s, "com.example.app", apn.WithMaxResponseBytes(0)); !errors.Is(err, apn.ErrInvalidResponseLimit) {
		t.Fatalf("expected ErrInvalidResponseLimit, got %v", err)
	}
	if int64(math.MaxInt) == math.MaxInt64 {
		if _, err := apn.NewClient(s, "com.example.app", apn.WithMaxResponseBytes(math.MaxInt)); !errors.Is(err, apn.ErrInvalidResponseLimit) {
			t.Fatalf("expected ErrInvalidResponseLimit for MaxInt, got %v", err)
		}
	}
	if _, err := apn.NewClient(s, "com.example.app", apn.WithTokenTTL(3600*time.Second)); !errors.Is(err, apn.ErrInvalidTokenTTL) {
		t.Fatalf("expected ErrInvalidTokenTTL, got %v", err)
	}
}

func TestStrictJSONParsingForRejectionPayloadAndRequest(t *testing.T) {
	t.Parallel()

	// Rejection parser rejects duplicate or case-folded fields so malformed JSON
	// never triggers ShouldRemoveToken().
	for _, body := range []string{
		`{"reason":"Other","reason":"BadDeviceToken"}`,
		`{"REASON":"BadDeviceToken"}`,
		`{"Reason":"Unregistered"}`,
		`{"reason":"Unregistered","timestamp":1,"timestamp":2}`,
		`{"reason":"Unregistered"} trailing`,
		`["BadDeviceToken"]`,
	} {
		rej := apn.ParseRejection(400, "id", []byte(body))
		if rej.ShouldRemoveToken() || rej.Reason != (apn.Reason{}) || rej.Timestamp != nil {
			t.Fatalf("body %s: expected fallback unknown rejection, got %+v", body, rej)
		}
	}

	// Request/Payload strict decoding rejects missing/null payload, null aps,
	// and case-folded nested fields attempting to erase sound.
	for _, badReq := range []string{
		`{}`,
		`null`,
		`{"payload":null}`,
		`{"payload":{"aps":null}}`,
		`{"payload":{"aps":{"alert":{"title":"T","body":"B"}}},"payload":{"aps":{}}}`,
	} {
		var req apn.Request
		if err := json.Unmarshal([]byte(badReq), &req); err == nil {
			t.Fatalf("expected Request unmarshal error for %s", badReq)
		}
	}

	// Case-folded "SOUND":null must NOT erase "sound":"default".
	var bgReq apn.Request
	raw := `{"push_type":"background","payload":{"aps":{"content-available":1,"sound":"default","SOUND":null}}}`
	if err := json.Unmarshal([]byte(raw), &bgReq); err != nil {
		t.Fatalf("unmarshal case-folded test: %v", err)
	}
	if err := bgReq.Validate(); !errors.Is(err, apn.ErrInvalidRequest) {
		t.Fatalf("expected background validation to reject payload with sound still set, got %v", err)
	}
}

func TestRedactionOmitsCredentialsEverywhere(t *testing.T) {
	t.Parallel()

	_, der, pemBytes := generateSyntheticP256(t)
	s, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cache, err := apn.NewTokenCache(s)
	if err != nil {
		t.Fatalf("cache: %v", err)
	}
	jwt, err := cache.TokenAt(1)
	if err != nil {
		t.Fatalf("TokenAt: %v", err)
	}
	client, err := apn.NewClient(s, "com.example.app", apn.WithBaseURL("https://example.test/"+jwt))
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	rejErr := &apn.RejectionError{
		Rejection: apn.Rejection{
			StatusCode: 400,
			Reason:     apn.NewReason(jwt),
			APNsID:     jwt,
		},
	}

	derB64 := base64.RawURLEncoding.EncodeToString(der)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("redaction check",
		"signer", s,
		"signer_val", *s,
		"cache", cache,
		"cache_val", *cache,
		"client", client,
		"client_val", *client,
		"reason", rejErr.Rejection.Reason,
		"rejection", rejErr.Rejection,
		"error", rejErr,
	)

	reasonJSON, _ := json.Marshal(rejErr.Rejection.Reason)
	reasonMapJSON, _ := json.Marshal(map[apn.Reason]int{rejErr.Rejection.Reason: 1})
	rejectionJSON, _ := json.Marshal(rejErr.Rejection)
	rejErrJSON, _ := json.Marshal(rejErr)
	rejErrValJSON, _ := json.Marshal(*rejErr)
	cacheJSON, _ := json.Marshal(cache)
	cacheValJSON, _ := json.Marshal(*cache)
	signerJSON, _ := json.Marshal(s)
	clientJSON, _ := json.Marshal(client)

	outputs := []string{
		fmt.Sprintf("%v %+v %#v %s", s, s, s, s),
		fmt.Sprintf("%v %+v %#v %s", *s, *s, *s, *s),
		fmt.Sprintf("%v %+v %#v %s", cache, cache, cache, cache),
		fmt.Sprintf("%v %+v %#v %s", *cache, *cache, *cache, *cache),
		fmt.Sprintf("%v %+v %#v %s", client, client, client, client),
		fmt.Sprintf("%v %+v %#v %s", *client, *client, *client, *client),
		fmt.Sprintf("%v %+v %#v %s", rejErr, rejErr, rejErr, rejErr),
		fmt.Sprintf("%v %+v %#v %s", *rejErr, *rejErr, *rejErr, *rejErr),
		fmt.Sprintf("%v %+v %#v %s", rejErr.Rejection, rejErr.Rejection, rejErr.Rejection, rejErr.Rejection),
		string(reasonJSON),
		string(reasonMapJSON),
		string(rejectionJSON),
		string(rejErrJSON),
		string(rejErrValJSON),
		string(cacheJSON),
		string(cacheValJSON),
		string(signerJSON),
		string(clientJSON),
		logBuf.String(),
	}
	for _, out := range outputs {
		if strings.Contains(out, "PRIVATE KEY") ||
			strings.Contains(out, string(pemBytes)) ||
			strings.Contains(out, derB64) ||
			strings.Contains(out, jwt) {
			t.Fatalf("redaction leaked sensitive material: %s", out)
		}
	}
}
