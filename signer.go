package apn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const (
	// MinTokenTTL is the minimum supported provider token lifetime (20 minutes,
	// matching Apple's refresh floor).
	MinTokenTTL = 1200 * time.Second

	// MaxTokenTTL is the maximum supported provider token lifetime (59 minutes,
	// staying inside Apple's 60-minute expiry window).
	MaxTokenTTL = 3540 * time.Second

	// DefaultTokenTTL is the default provider token lifetime (50 minutes).
	DefaultTokenTTL = 3000 * time.Second
)

// Signer signs APNs provider JWTs with an ECDSA P-256 PKCS#8 private key.
//
// Load a key with [NewSignerFromPKCS8PEM] or [NewSignerFromPKCS8DER].
// Signer is safe for concurrent use. String, GoString, Format, and LogValue
// show only the key and team identifiers and never print private key material.
type Signer struct {
	key    *ecdsa.PrivateKey
	keyID  string
	teamID string
}

// NewSignerFromPKCS8PEM loads a single-block PEM-encoded PKCS#8 P-256 private
// key, such as an APNs `.p8` file. Inputs containing multiple PEM blocks, PEM
// headers, trailing data, or non-P-256 keys are rejected with
// [ErrInvalidPrivateKey].
func NewSignerFromPKCS8PEM(pemData []byte, keyID, teamID string) (*Signer, error) {
	trimmed := strings.TrimSpace(string(pemData))
	if !strings.HasPrefix(trimmed, "-----BEGIN PRIVATE KEY-----") ||
		!strings.HasSuffix(trimmed, "-----END PRIVATE KEY-----") ||
		strings.Count(trimmed, "-----BEGIN ") != 1 ||
		strings.Count(trimmed, "-----END ") != 1 {
		return nil, ErrInvalidPrivateKey
	}

	block, rest := pem.Decode([]byte(trimmed))
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidPrivateKey
	}

	return NewSignerFromPKCS8DER(block.Bytes, keyID, teamID)
}

// NewSignerFromPKCS8DER loads a DER-encoded PKCS#8 P-256 private key.
func NewSignerFromPKCS8DER(der []byte, keyID, teamID string) (*Signer, error) {
	if err := validateSigningIdentifier("key_id", keyID); err != nil {
		return nil, err
	}
	if err := validateSigningIdentifier("team_id", teamID); err != nil {
		return nil, err
	}

	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ecKey == nil || ecKey.Curve != elliptic.P256() {
		return nil, ErrInvalidPrivateKey
	}

	return &Signer{
		key:    ecKey,
		keyID:  keyID,
		teamID: teamID,
	}, nil
}

func validateSigningIdentifier(field, value string) error {
	if len(value) == 0 || len(value) > 64 {
		return &FieldError{Err: ErrInvalidIdentifier, Field: field}
	}
	for i := range len(value) {
		b := value[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum {
			return &FieldError{Err: ErrInvalidIdentifier, Field: field}
		}
	}
	return nil
}

// KeyID returns the Apple key identifier (`kid`) configured on the signer.
func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

// TeamID returns the Apple team identifier (`iss`) configured on the signer.
func (s *Signer) TeamID() string {
	if s == nil {
		return ""
	}
	return s.teamID
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss string `json:"iss"`
	Iat int64  `json:"iat"`
}

// SignToken signs a compact RFC 7515 ES256 JWS token for a non-negative Unix
// timestamp in seconds, emitting a fixed 64-byte IEEE P1363 `(r || s)` signature.
func (s *Signer) SignToken(issuedAtUnixSecs int64) (string, error) {
	if s == nil || s.key == nil {
		return "", ErrInvalidPrivateKey
	}
	if issuedAtUnixSecs < 0 {
		return "", ErrInvalidIssuedAt
	}

	headerB64, err := encodeJWTPart(jwtHeader{Alg: "ES256", Kid: s.keyID})
	if err != nil {
		return "", err
	}
	claimsB64, err := encodeJWTPart(jwtClaims{Iss: s.teamID, Iat: issuedAtUnixSecs})
	if err != nil {
		return "", err
	}

	signingInput := headerB64 + "." + claimsB64
	digest := sha256.Sum256([]byte(signingInput))
	r, sigS, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil || r == nil || sigS == nil || r.BitLen() > 256 || sigS.BitLen() > 256 {
		return "", ErrSigningFailed
	}

	var rawSig [64]byte
	r.FillBytes(rawSig[0:32])
	sigS.FillBytes(rawSig[32:64])

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(rawSig[:]), nil
}

func encodeJWTPart(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", ErrSerializationFailed
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// String formats s safely with only the key and team identifiers.
func (s *Signer) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("apn.Signer{KeyID:%q, TeamID:%q}", s.keyID, s.teamID)
}

// GoString implements [fmt.GoStringer] without exposing private key material.
func (s *Signer) GoString() string {
	return s.String()
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s omit key material.
func (s *Signer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(s.String()))
}

// LogValue implements [slog.LogValuer] without exposing private key material.
func (s *Signer) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// TokenCacheOption configures a [TokenCache].
type TokenCacheOption func(*tokenCacheConfig) error

type tokenCacheConfig struct {
	ttlSecs uint64
	now     func() time.Time
}

// WithTokenCacheTTL sets the provider token lifetime between [MinTokenTTL]
// (1,200 seconds) and [MaxTokenTTL] (3,540 seconds) in whole seconds.
func WithTokenCacheTTL(ttl time.Duration) TokenCacheOption {
	return func(cfg *tokenCacheConfig) error {
		secs, err := validateTokenTTL(ttl)
		if err != nil {
			return err
		}
		cfg.ttlSecs = secs
		return nil
	}
}

func validateTokenTTL(ttl time.Duration) (uint64, error) {
	if ttl < MinTokenTTL || ttl > MaxTokenTTL || ttl%time.Second != 0 {
		return 0, ErrInvalidTokenTTL
	}
	return uint64(ttl / time.Second), nil
}

// TokenCache caches signed ES256 provider JWTs across concurrent callers for a
// bounded lifetime (50 minutes by default). It re-signs automatically on expiry
// or backward clock jumps and supports explicit [TokenCache.Invalidate].
//
// String, GoString, Format, and LogValue omit the cached JWT and signing key.
type TokenCache struct {
	signer  *Signer
	ttlSecs uint64
	now     func() time.Time

	mu       sync.Mutex
	hasToken bool
	issuedAt int64
	token    string
}

// NewTokenCache constructs a [TokenCache] with [DefaultTokenTTL] unless
// overridden by [WithTokenCacheTTL].
func NewTokenCache(signer *Signer, opts ...TokenCacheOption) (*TokenCache, error) {
	if signer == nil || signer.key == nil {
		return nil, ErrInvalidPrivateKey
	}
	cfg := tokenCacheConfig{
		ttlSecs: uint64(DefaultTokenTTL / time.Second),
		now:     time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	return &TokenCache{
		signer:  signer,
		ttlSecs: cfg.ttlSecs,
		now:     cfg.now,
	}, nil
}

// Token returns a cached or newly signed provider token for the current system time.
func (c *TokenCache) Token() (string, error) {
	if c == nil || c.signer == nil {
		return "", ErrInvalidPrivateKey
	}
	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}
	unix := nowFn().Unix()
	if unix < 0 {
		return "", ErrClockUnavailable
	}
	return c.TokenAt(unix)
}

// TokenAt returns a cached or newly signed provider token for the given
// non-negative Unix timestamp in seconds.
func (c *TokenCache) TokenAt(nowUnixSecs int64) (string, error) {
	if c == nil || c.signer == nil {
		return "", ErrInvalidPrivateKey
	}
	if nowUnixSecs < 0 {
		return "", ErrInvalidIssuedAt
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.hasToken && nowUnixSecs >= c.issuedAt && uint64(nowUnixSecs-c.issuedAt) < c.ttlSecs {
		return c.token, nil
	}

	tok, err := c.signer.SignToken(nowUnixSecs)
	if err != nil {
		return "", err
	}
	c.hasToken = true
	c.issuedAt = nowUnixSecs
	c.token = tok
	return tok, nil
}

// Invalidate clears any cached provider token so the next call signs a fresh JWT.
func (c *TokenCache) Invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.hasToken = false
	c.issuedAt = 0
	c.token = ""
	c.mu.Unlock()
}

// String formats c safely without exposing the signing key or cached JWT.
func (c *TokenCache) String() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("apn.TokenCache{TTLSecs:%d}", c.ttlSecs)
}

// GoString implements [fmt.GoStringer] without exposing secrets.
func (c *TokenCache) GoString() string {
	return c.String()
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s omit secrets.
func (c *TokenCache) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue implements [slog.LogValuer] without exposing secrets.
func (c *TokenCache) LogValue() slog.Value {
	return slog.StringValue(c.String())
}
