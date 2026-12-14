package apn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultTimeout is the default whole-request HTTP timeout (15 seconds).
	DefaultTimeout = 15 * time.Second
	// DefaultConnectTimeout is the default TCP/TLS connection timeout (5 seconds).
	DefaultConnectTimeout = 5 * time.Second
	// DefaultMaxResponseBytes is the default cap on APNs response body bytes (64 KiB).
	DefaultMaxResponseBytes = 65536
)

type usingHTTPSProxyKey struct{}

// Client is an HTTP/2 APNs provider client. It is safe for concurrent use and
// shares its HTTP/2 connection pool and provider [TokenCache] across goroutines.
//
// String, GoString, Format, LogValue, MarshalText, and MarshalJSON omit
// credentials, tokens, and URLs on both pointer and value receivers.
type Client struct {
	http             *http.Client
	proxyFunc        func(*http.Request) (*url.URL, error)
	baseURL          *url.URL
	defaultTopic     string
	maxResponseBytes int
	tokens           *TokenCache
}

// ClientOption configures a [Client].
type ClientOption func(*clientConfig)

type clientConfig struct {
	env              Environment
	baseURLRaw       string
	hasBaseURL       bool
	baseURLLoopback  bool
	tokenTTL         time.Duration
	timeout          time.Duration
	connectTimeout   time.Duration
	maxResponseBytes int
	tlsRootCAs       *x509.CertPool
	proxyFunc        func(*http.Request) (*url.URL, error)
}

// WithEnvironment selects [EnvironmentProduction] or [EnvironmentSandbox]. An
// explicit base URL option takes precedence.
func WithEnvironment(env Environment) ClientOption {
	return func(cfg *clientConfig) {
		cfg.env = env
	}
}

// WithBaseURL overrides the APNs origin with an HTTPS base URL.
//
// Userinfo, query strings, fragments, backslashes, spaces, and control
// characters are rejected. Any path acts as a prefix before `/3/device/<token>`.
func WithBaseURL(rawURL string) ClientOption {
	return func(cfg *clientConfig) {
		cfg.baseURLRaw = rawURL
		cfg.hasBaseURL = true
		cfg.baseURLLoopback = false
	}
}

// WithInsecureLoopbackBaseURL configures a plaintext HTTP/2 (`h2c`) loopback
// server strictly for local testing.
//
// Only `http://` on `127.0.0.1`, `[::1]`, or `localhost` is accepted; proxies
// are disabled and `localhost` is pinned to loopback addresses.
func WithInsecureLoopbackBaseURL(rawURL string) ClientOption {
	return func(cfg *clientConfig) {
		cfg.baseURLRaw = rawURL
		cfg.hasBaseURL = true
		cfg.baseURLLoopback = true
	}
}

// WithTokenTTL customizes the provider token cache lifetime (between
// [MinTokenTTL] and [MaxTokenTTL], in whole seconds).
func WithTokenTTL(ttl time.Duration) ClientOption {
	return func(cfg *clientConfig) {
		cfg.tokenTTL = ttl
	}
}

// WithTimeout sets the whole-request timeout, including response reading.
func WithTimeout(timeout time.Duration) ClientOption {
	return func(cfg *clientConfig) {
		cfg.timeout = timeout
	}
}

// WithConnectTimeout sets the TCP connection establishment timeout.
func WithConnectTimeout(timeout time.Duration) ClientOption {
	return func(cfg *clientConfig) {
		cfg.connectTimeout = timeout
	}
}

// WithMaxResponseBytes sets the maximum number of response body bytes to read
// for both 200 and error responses. Must be positive and less than math.MaxInt64.
func WithMaxResponseBytes(maxBytes int) ClientOption {
	return func(cfg *clientConfig) {
		cfg.maxResponseBytes = maxBytes
	}
}

// ValidateBaseURL validates an HTTPS APNs base URL against the same transport
// policy enforced by [WithBaseURL].
func ValidateBaseURL(rawURL string) error {
	_, err := parseBaseURL(rawURL, false)
	return err
}

// NewClient validates options and constructs an HTTP/2 [Client] with HTTP
// redirects disabled and strict HTTP/2 ALPN enforcement on TLS origins.
func NewClient(signer *Signer, defaultTopic string, opts ...ClientOption) (*Client, error) {
	if signer == nil || signer.key == nil {
		return nil, ErrInvalidPrivateKey
	}
	if err := ValidateTopic(defaultTopic); err != nil {
		return nil, err
	}

	cfg := clientConfig{
		env:              EnvironmentProduction,
		tokenTTL:         DefaultTokenTTL,
		timeout:          DefaultTimeout,
		connectTimeout:   DefaultConnectTimeout,
		maxResponseBytes: DefaultMaxResponseBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if cfg.maxResponseBytes <= 0 || int64(cfg.maxResponseBytes) == math.MaxInt64 {
		return nil, ErrInvalidResponseLimit
	}
	if cfg.timeout <= 0 || cfg.connectTimeout <= 0 {
		return nil, ErrClientBuildFailed
	}

	var baseURL *url.URL
	var err error
	if cfg.hasBaseURL {
		baseURL, err = parseBaseURL(cfg.baseURLRaw, cfg.baseURLLoopback)
		if err != nil {
			return nil, err
		}
	} else {
		if cfg.env != EnvironmentProduction && cfg.env != EnvironmentSandbox {
			return nil, ErrInvalidEnvironment
		}
		baseURL, err = parseBaseURL(cfg.env.Host(), false)
		if err != nil {
			return nil, err
		}
	}

	tokens, err := NewTokenCache(signer, WithTokenCacheTTL(cfg.tokenTTL))
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   cfg.connectTimeout,
		KeepAlive: 30 * time.Second,
	}

	var protocols http.Protocols
	transport := &http.Transport{
		TLSHandshakeTimeout: cfg.connectTimeout,
		ForceAttemptHTTP2:   true,
	}

	var proxyFn func(*http.Request) (*url.URL, error)
	if cfg.baseURLLoopback {
		protocols.SetUnencryptedHTTP2(true)
		transport.Protocols = &protocols
		transport.Proxy = nil
		if strings.EqualFold(baseURL.Hostname(), "localhost") {
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, splitErr
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
				if dialErr == nil {
					return conn, nil
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort("::1", port))
			}
		} else {
			transport.DialContext = dialer.DialContext
		}
	} else {
		proxyFn = cfg.proxyFunc
		if proxyFn == nil {
			proxyFn = http.ProxyFromEnvironment
		}
		originTLSConfig := &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2"},
			RootCAs:    cfg.tlsRootCAs,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if cs.NegotiatedProtocol != "h2" {
					return errors.New("apn: TLS peer did not negotiate HTTP/2 (h2)")
				}
				return nil
			},
		}
		proxyTLSConfig := &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    cfg.tlsRootCAs,
		}

		protocols.SetHTTP2(true)
		transport.Protocols = &protocols
		transport.Proxy = proxyFn
		transport.DialContext = dialer.DialContext
		// TLSClientConfig governs the inner APNs TLS connection after HTTP/HTTPS/SOCKS5 proxy tunneling.
		transport.TLSClientConfig = originTLSConfig
		// DialTLSContext handles both direct origin connections (strict h2 ALPN) and
		// outer https:// proxy connections (where Go clears ALPN before CONNECT).
		transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, dialErr := dialer.DialContext(ctx, network, addr)
			if dialErr != nil {
				return nil, dialErr
			}
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				_ = rawConn.Close()
				return nil, splitErr
			}
			var tlsCfg *tls.Config
			if viaHTTPSProxy, _ := ctx.Value(usingHTTPSProxyKey{}).(bool); viaHTTPSProxy {
				tlsCfg = proxyTLSConfig.Clone()
			} else {
				tlsCfg = originTLSConfig.Clone()
			}
			tlsCfg.ServerName = host
			tlsConn := tls.Client(rawConn, tlsCfg)
			if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
				_ = rawConn.Close()
				return nil, hsErr
			}
			return tlsConn, nil
		}
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   cfg.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{
		http:             httpClient,
		proxyFunc:        proxyFn,
		baseURL:          baseURL,
		defaultTopic:     defaultTopic,
		maxResponseBytes: cfg.maxResponseBytes,
		tokens:           tokens,
	}, nil
}

// Send validates deviceToken and req, signs or reuses the cached ES256 provider
// JWT, and sends the notification over HTTP/2 to APNs.
func (c *Client) Send(ctx context.Context, deviceToken string, req Request) (Response, error) {
	if c == nil || c.http == nil || c.tokens == nil {
		return Response{}, ErrClientBuildFailed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	device, err := NewDeviceToken(deviceToken)
	if err != nil {
		return Response{}, err
	}

	headers, payloadBytes, err := req.prepare(c.defaultTopic)
	if err != nil {
		return Response{}, err
	}

	endpoint := *c.baseURL
	prefix := strings.TrimRight(endpoint.Path, "/")
	endpoint.Path = prefix + "/3/device/" + device.Value()
	endpoint.RawPath = ""

	jwt, err := c.tokens.Token()
	if err != nil {
		return Response{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payloadBytes))
	if err != nil {
		return Response{}, ErrTransportFailed
	}
	if c.proxyFunc != nil {
		if proxyURL, proxyErr := c.proxyFunc(httpReq); proxyErr == nil && proxyURL != nil && strings.EqualFold(proxyURL.Scheme, "https") {
			httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), usingHTTPSProxyKey{}, true))
		}
	}
	for k, vals := range headers {
		httpReq.Header[k] = append([]string(nil), vals...)
	}
	httpReq.Header.Set("authorization", "bearer "+jwt)
	httpReq.Header.Set("content-type", "application/json")

	resp, err := c.http.Do(httpReq)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Response{}, fmt.Errorf("%w: %w", ErrTransportFailed, ctxErr)
		}
		return Response{}, ErrTransportFailed
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, int64(c.maxResponseBytes)+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Response{}, fmt.Errorf("%w: %w", ErrTransportFailed, ctxErr)
		}
		return Response{}, ErrTransportFailed
	}
	if len(body) > c.maxResponseBytes {
		return Response{}, &ResponseTooLargeError{MaxBytes: c.maxResponseBytes}
	}

	apnsID := resp.Header.Get("apns-id")
	apnsUniqueID := resp.Header.Get("apns-unique-id")
	if resp.StatusCode == http.StatusOK {
		return Response{
			APNsID:       apnsID,
			APNsUniqueID: apnsUniqueID,
		}, nil
	}
	return Response{}, &RejectionError{
		Rejection: ParseRejection(resp.StatusCode, apnsID, body),
	}
}

// InvalidateToken clears the client's cached provider JWT so the next [Client.Send]
// signs a fresh token (useful for recovery after [ReasonExpiredProviderToken]).
func (c *Client) InvalidateToken() {
	if c == nil || c.tokens == nil {
		return
	}
	c.tokens.Invalidate()
}

// String formats c safely without exposing credentials, tokens, or URLs.
func (c Client) String() string {
	return fmt.Sprintf("apn.Client{MaxResponseBytes:%d}", c.maxResponseBytes)
}

// GoString implements [fmt.GoStringer] without exposing secrets or URLs.
func (c Client) GoString() string {
	return c.String()
}

// Format implements [fmt.Formatter] so %v, %+v, %#v, and %s omit secrets and URLs.
func (c Client) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue implements [slog.LogValuer] without exposing secrets or URLs.
func (c Client) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (c Client) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// MarshalJSON implements [json.Marshaler] safely.
func (c Client) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.String())
}

func parseBaseURL(raw string, loopback bool) (*url.URL, error) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, ErrInvalidBaseURL
	}
	requiredScheme := "https"
	if loopback {
		requiredScheme = "http"
	}
	if !strings.EqualFold(scheme, requiredScheme) {
		return nil, ErrInvalidBaseURL
	}
	for i := range len(raw) {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == ' ' || b == '?' || b == '#' || b == '\\' {
			return nil, ErrInvalidBaseURL
		}
	}

	authority, _, _ := strings.Cut(rest, "/")
	if authority == "" || strings.Contains(authority, "@") {
		return nil, ErrInvalidBaseURL
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, ErrInvalidBaseURL
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, ErrInvalidBaseURL
	}
	if portStr := parsed.Port(); portStr != "" {
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return nil, ErrInvalidBaseURL
		}
	}

	if loopback {
		rawHost := authority
		if strings.HasPrefix(authority, "[") {
			endBracket := strings.IndexByte(authority, ']')
			if endBracket < 0 {
				return nil, ErrInvalidBaseURL
			}
			rawHost = authority[:endBracket+1]
			tail := authority[endBracket+1:]
			if tail != "" && !strings.HasPrefix(tail, ":") {
				return nil, ErrInvalidBaseURL
			}
		} else if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
			rawHost = authority[:colon]
		}
		switch {
		case rawHost == "127.0.0.1", rawHost == "[::1]", strings.EqualFold(rawHost, "localhost"):
			// allowed exact loopback literal
		default:
			return nil, ErrInvalidBaseURL
		}
	}

	parsed.Scheme = requiredScheme
	return parsed, nil
}
