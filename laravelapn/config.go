package laravelapn

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// Config holds the Laravel for Go APNs settings. [New] reads `APNS_*`
// environment variables first and then applies any configure callbacks passed
// in code.
//
// String, GoString, Format, LogValue, MarshalText, and MarshalJSON redact
// private key material, key file paths, and custom base URLs.
type Config struct {
	// KeyID is the Apple APNs signing key ID (`APNS_KEY_ID`).
	KeyID string
	// TeamID is the Apple Developer team ID (`APNS_TEAM_ID`).
	TeamID string
	// Topic is the default `apns-topic` bundle identifier (`APNS_TOPIC`).
	Topic string
	// Environment selects Production or Sandbox (`APNS_ENVIRONMENT`, default Production).
	Environment apn.Environment
	// PrivateKeyPEM holds inline PKCS#8 `.p8` PEM bytes (`APNS_PRIVATE_KEY`).
	PrivateKeyPEM []byte
	// PrivateKeyPath points to a `.p8` PKCS#8 PEM file (`APNS_PRIVATE_KEY_PATH`).
	PrivateKeyPath string
	// BaseURL optionally overrides the APNs HTTPS origin (`APNS_BASE_URL`).
	BaseURL string
	// TokenTTL sets the provider token cache lifetime (`APNS_TOKEN_TTL`, default 50m).
	TokenTTL time.Duration
	// Timeout sets the whole-request timeout (`APNS_TIMEOUT`, default 15s).
	Timeout time.Duration
	// ConnectTimeout sets the connection timeout (`APNS_CONNECT_TIMEOUT`, default 5s).
	ConnectTimeout time.Duration
	// MaxResponseBytes caps response body bytes (`APNS_MAX_RESPONSE_BYTES`, default 65536).
	MaxResponseBytes int
	// Client optionally supplies a pre-built [*apn.Client] directly, bypassing
	// key loading and URL construction (useful for loopback HTTP/2 tests or
	// custom transports).
	Client *apn.Client

	envErr error
}

func defaultConfig() Config {
	return Config{
		Environment:      apn.EnvironmentProduction,
		TokenTTL:         apn.DefaultTokenTTL,
		Timeout:          apn.DefaultTimeout,
		ConnectTimeout:   apn.DefaultConnectTimeout,
		MaxResponseBytes: apn.DefaultMaxResponseBytes,
	}
}

func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	if raw, ok := env.Lookup("APNS_KEY_ID"); ok {
		c.KeyID = strings.TrimSpace(raw)
	}
	if raw, ok := env.Lookup("APNS_TEAM_ID"); ok {
		c.TeamID = strings.TrimSpace(raw)
	}
	if raw, ok := env.Lookup("APNS_TOPIC"); ok {
		c.Topic = strings.TrimSpace(raw)
	}
	if raw, ok := env.Lookup("APNS_ENVIRONMENT"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := apn.ParseEnvironment(strings.TrimSpace(raw))
		if err != nil {
			c.envErr = errors.Join(c.envErr, errors.New("APNS_ENVIRONMENT must be production, prod, sandbox, development, or dev"))
		} else {
			c.Environment = parsed
		}
	}
	if raw, ok := env.Lookup("APNS_PRIVATE_KEY"); ok && raw != "" {
		c.PrivateKeyPEM = []byte(raw)
	}
	if raw, ok := env.Lookup("APNS_PRIVATE_KEY_PATH"); ok {
		c.PrivateKeyPath = strings.TrimSpace(raw)
	}
	if raw, ok := env.Lookup("APNS_BASE_URL"); ok {
		c.BaseURL = strings.TrimSpace(raw)
	}
	if raw, ok := env.Lookup("APNS_TOKEN_TTL"); ok && strings.TrimSpace(raw) != "" {
		d, err := parsePositiveDuration(raw)
		if err != nil {
			c.envErr = errors.Join(c.envErr, fmt.Errorf("APNS_TOKEN_TTL: %w", err))
		} else {
			c.TokenTTL = d
		}
	}
	if raw, ok := env.Lookup("APNS_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		d, err := parsePositiveDuration(raw)
		if err != nil {
			c.envErr = errors.Join(c.envErr, fmt.Errorf("APNS_TIMEOUT: %w", err))
		} else {
			c.Timeout = d
		}
	}
	if raw, ok := env.Lookup("APNS_CONNECT_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		d, err := parsePositiveDuration(raw)
		if err != nil {
			c.envErr = errors.Join(c.envErr, fmt.Errorf("APNS_CONNECT_TIMEOUT: %w", err))
		} else {
			c.ConnectTimeout = d
		}
	}
	if raw, ok := env.Lookup("APNS_MAX_RESPONSE_BYTES"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n <= 0 {
			c.envErr = errors.Join(c.envErr, errors.New("APNS_MAX_RESPONSE_BYTES must be a positive integer"))
		} else {
			c.MaxResponseBytes = n
		}
	}
}

func parsePositiveDuration(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if secs <= 0 {
			return 0, errors.New("must be above zero")
		}
		d := time.Duration(secs) * time.Second
		if d/time.Second != time.Duration(secs) {
			return 0, errors.New("duration overflows")
		}
		return d, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, errors.New("must be a positive duration (such as 50m or 3000)")
	}
	return d, nil
}

func (c Config) loadPrivateKeyPEM() ([]byte, bool, error) {
	if len(c.PrivateKeyPEM) > 0 {
		return c.PrivateKeyPEM, true, nil
	}
	if c.PrivateKeyPath != "" {
		data, err := os.ReadFile(c.PrivateKeyPath)
		if err != nil {
			return nil, true, errors.New("could not read APNS_PRIVATE_KEY_PATH")
		}
		return data, true, nil
	}
	return nil, false, nil
}

// String formats c safely without revealing key material, file paths, or custom URLs.
func (c Config) String() string {
	endpoint := "Apple (" + c.Environment.String() + ")"
	if c.BaseURL != "" {
		endpoint = "custom endpoint (APNS_BASE_URL)"
	}
	return fmt.Sprintf(
		"laravelapn.Config{KeyID:%q, TeamID:%q, Topic:%q, Endpoint:%q, HasKey:%t, HasClient:%t, TokenTTL:%s, Timeout:%s, ConnectTimeout:%s, MaxResponseBytes:%d}",
		c.KeyID,
		c.TeamID,
		c.Topic,
		endpoint,
		len(c.PrivateKeyPEM) > 0 || c.PrivateKeyPath != "",
		c.Client != nil,
		c.TokenTTL,
		c.Timeout,
		c.ConnectTimeout,
		c.MaxResponseBytes,
	)
}

// GoString implements [fmt.GoStringer] safely.
func (c Config) GoString() string {
	return c.String()
}

// Format implements [fmt.Formatter] safely.
func (c Config) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue implements [slog.LogValuer] safely.
func (c Config) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (c Config) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// MarshalJSON implements [json.Marshaler] safely.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.String())
}
