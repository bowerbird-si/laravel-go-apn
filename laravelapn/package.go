package laravelapn

import (
	"errors"
	"fmt"
	"slices"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// Package installs APNs push notifications in a Laravel for Go application:
// the shared [*Service] and the [Channel] (`"apn"`).
//
// Its zero value installs the defaults. Package is immutable: [Package.Register]
// constructs fresh state for each application, so one Package value may be
// shared across applications and parallel tests.
type Package struct {
	configure []func(cfg *Config)
}

// New returns the Laravel for Go APNs package. Each configure callback modifies
// [Config] after reading `APNS_*` variables from the environment.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the APNs service and notification channel on app.
// Returning an error prevents the application from starting.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelapn: the package is nil: create it with New")
	}
	cfg := defaultConfig()
	cfg.readFrom(app.Env())
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := buildService(cfg, app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laravelapn: %w", err)
	}

	app.Services(svc)
	app.NotificationChannels(Channel)
	return nil
}

func buildService(cfg Config, env config.Environment) (*Service, error) {
	if cfg.envErr != nil {
		return nil, cfg.envErr
	}
	if cfg.Client != nil {
		return &Service{client: cfg.Client}, nil
	}

	if cfg.Timeout <= 0 {
		return nil, errors.New("APNS_TIMEOUT must be above zero")
	}
	if cfg.ConnectTimeout <= 0 {
		return nil, errors.New("APNS_CONNECT_TIMEOUT must be above zero")
	}
	if cfg.MaxResponseBytes <= 0 {
		return nil, apn.ErrInvalidResponseLimit
	}
	if cfg.TokenTTL < apn.MinTokenTTL || cfg.TokenTTL > apn.MaxTokenTTL || cfg.TokenTTL%time.Second != 0 {
		return nil, apn.ErrInvalidTokenTTL
	}
	if cfg.BaseURL != "" && !isLikelyValidHTTPSURL(cfg.BaseURL) {
		return nil, apn.ErrInvalidBaseURL
	}

	pemBytes, hasKey, keyErr := cfg.loadPrivateKeyPEM()
	missingCreds := !hasKey && cfg.KeyID == "" && cfg.TeamID == "" && cfg.Topic == ""
	if missingCreds {
		if env == config.Production {
			return nil, ErrNotConfigured
		}
		return &Service{err: ErrNotConfigured}, nil
	}
	if keyErr != nil {
		return nil, keyErr
	}
	if !hasKey {
		if env == config.Production {
			return nil, ErrNotConfigured
		}
		return &Service{err: ErrNotConfigured}, nil
	}

	signer, err := apn.NewSignerFromPKCS8PEM(pemBytes, cfg.KeyID, cfg.TeamID)
	if err != nil {
		return nil, err
	}

	opts := []apn.ClientOption{
		apn.WithEnvironment(cfg.Environment),
		apn.WithTokenTTL(cfg.TokenTTL),
		apn.WithTimeout(cfg.Timeout),
		apn.WithConnectTimeout(cfg.ConnectTimeout),
		apn.WithMaxResponseBytes(cfg.MaxResponseBytes),
	}
	if cfg.BaseURL != "" {
		opts = append(opts, apn.WithBaseURL(cfg.BaseURL))
	}

	client, err := apn.NewClient(signer, cfg.Topic, opts...)
	if err != nil {
		return nil, err
	}
	return &Service{client: client}, nil
}

func isLikelyValidHTTPSURL(raw string) bool {
	if len(raw) < len("https://a") {
		return false
	}
	if raw[0] != 'h' && raw[0] != 'H' {
		return false
	}
	scheme := raw[:8]
	if !(scheme == "https://" || (len(raw) >= 8 && (raw[0] == 'h' || raw[0] == 'H') &&
		(raw[1] == 't' || raw[1] == 'T') &&
		(raw[2] == 't' || raw[2] == 'T') &&
		(raw[3] == 'p' || raw[3] == 'P') &&
		(raw[4] == 's' || raw[4] == 'S') &&
		raw[5:8] == "://")) {
		return false
	}
	for i := range len(raw) {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == ' ' || b == '?' || b == '#' || b == '\\' {
			return false
		}
	}
	rest := raw[8:]
	for i := range len(rest) {
		if rest[i] == '/' {
			rest = rest[:i]
			break
		}
		if rest[i] == '@' {
			return false
		}
	}
	return rest != ""
}
