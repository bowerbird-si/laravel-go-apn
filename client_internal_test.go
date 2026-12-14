package apn

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testSyntheticSigner(t *testing.T) *Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	s, err := NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return s
}

func withTestRootCAs(pool *x509.CertPool) ClientOption {
	return func(cfg *clientConfig) {
		cfg.tlsRootCAs = pool
	}
}

func withTestProxy(proxyURL *url.URL) ClientOption {
	return func(cfg *clientConfig) {
		cfg.proxyFunc = http.ProxyURL(proxyURL)
	}
}

// startNoALPNTLSServer accepts TLS 1.2+ handshakes WITHOUT advertising any ALPN
// protocol (NegotiatedProtocol == ""), verifying that the client's VerifyConnection
// aborts before writing any HTTP request bytes.
func startNoALPNTLSServer(t *testing.T, cert tls.Certificate) (string, *atomic.Int64) {
	t.Helper()
	var bytesAfterHandshake atomic.Int64
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Intentionally empty NextProtos: TLS handshake completes with NegotiatedProtocol == "".
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn := c.(*tls.Conn)
				if hsErr := tlsConn.Handshake(); hsErr != nil {
					return
				}
				buf := make([]byte, 64)
				_ = tlsConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, _ := tlsConn.Read(buf)
				if n > 0 {
					bytesAfterHandshake.Add(int64(n))
				}
			}(conn)
		}
	}()

	return "https://" + ln.Addr().String(), &bytesAfterHandshake
}

// startHTTPSConnectProxy runs a minimal TLS-wrapped HTTP CONNECT proxy (with no
// ALPN h2, matching standard HTTPS proxies) that tunnels to allowed targets.
func startHTTPSConnectProxy(t *testing.T, cert tls.Certificate) (*url.URL, *atomic.Int64) {
	t.Helper()
	var connects atomic.Int64
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("proxy tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, readErr := http.ReadRequest(br)
				if readErr != nil || req.Method != http.MethodConnect {
					return
				}
				connects.Add(1)
				target, dialErr := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if dialErr != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer target.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(target, br)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(c, target)
				}()
				wg.Wait()
			}(conn)
		}
	}()

	proxyURL, err := url.Parse("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return proxyURL, &connects
}

func TestHTTPSRequiresNegotiatedHTTP2ALPNAndSupportsHTTPSProxy(t *testing.T) {
	t.Parallel()

	signer := testSyntheticSigner(t)
	deviceToken := strings.Repeat("ab", 32)
	req := NewRequest(NewAlertPayload("Example", "TLS check"))

	// 1. Direct TLS server with h2 ALPN succeeds over HTTP/2.
	var h2Calls atomic.Int64
	h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2 over TLS, got %s", r.Proto)
		}
		h2Calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(h2Srv.Certificate())

	h2Client, err := NewClient(signer, "com.example.app", WithBaseURL(h2Srv.URL), withTestRootCAs(pool))
	if err != nil {
		t.Fatalf("NewClient(h2): %v", err)
	}
	if _, err := h2Client.Send(context.Background(), deviceToken, req); err != nil {
		t.Fatalf("TLS h2 Send failed: %v", err)
	}
	if h2Calls.Load() != 1 {
		t.Fatalf("expected 1 h2 call, got %d", h2Calls.Load())
	}

	// 2. Direct TLS server offering only http/1.1 ALPN fails before handler runs.
	var h1Calls atomic.Int64
	h1Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h1Calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	h1Srv.StartTLS()
	defer h1Srv.Close()
	pool.AddCert(h1Srv.Certificate())

	h1Client, err := NewClient(signer, "com.example.app", WithBaseURL(h1Srv.URL), withTestRootCAs(pool))
	if err != nil {
		t.Fatalf("NewClient(h1): %v", err)
	}
	if _, err := h1Client.Send(context.Background(), deviceToken, req); !errors.Is(err, ErrTransportFailed) {
		t.Fatalf("expected ErrTransportFailed for http/1.1 TLS peer, got %v", err)
	}
	if h1Calls.Load() != 0 {
		t.Fatalf("http/1.1 TLS server received %d requests", h1Calls.Load())
	}

	// 3. Direct TLS server completing handshake with NO ALPN (NegotiatedProtocol == "")
	// is rejected by client-side VerifyConnection before any HTTP bytes are written.
	noALPNURL, bytesAfterHS := startNoALPNTLSServer(t, h2Srv.TLS.Certificates[0])
	noALPNClient, err := NewClient(signer, "com.example.app", WithBaseURL(noALPNURL), withTestRootCAs(pool))
	if err != nil {
		t.Fatalf("NewClient(noALPN): %v", err)
	}
	if _, err := noALPNClient.Send(context.Background(), deviceToken, req); !errors.Is(err, ErrTransportFailed) {
		t.Fatalf("expected ErrTransportFailed for no-ALPN TLS peer, got %v", err)
	}
	if bytesAfterHS.Load() != 0 {
		t.Fatalf("no-ALPN TLS peer received %d HTTP bytes; authorization must never be sent without h2", bytesAfterHS.Load())
	}

	// 4. HTTPS CONNECT proxy (outer TLS without h2) succeeds to an h2 APNs origin.
	proxyURL, proxyConnects := startHTTPSConnectProxy(t, h2Srv.TLS.Certificates[0])
	proxiedClient, err := NewClient(signer, "com.example.app",
		WithBaseURL(h2Srv.URL),
		withTestRootCAs(pool),
		withTestProxy(proxyURL),
	)
	if err != nil {
		t.Fatalf("NewClient(proxied h2): %v", err)
	}
	if _, err := proxiedClient.Send(context.Background(), deviceToken, req); err != nil {
		t.Fatalf("proxied TLS h2 Send failed: %v", err)
	}
	if proxyConnects.Load() != 1 || h2Calls.Load() != 2 {
		t.Fatalf("expected 1 proxy CONNECT and 2 total h2 calls, got connects=%d h2=%d", proxyConnects.Load(), h2Calls.Load())
	}

	// 5. HTTPS CONNECT proxy to a no-ALPN origin STILL fails on the inner origin handshake.
	proxiedNoALPNClient, err := NewClient(signer, "com.example.app",
		WithBaseURL(noALPNURL),
		withTestRootCAs(pool),
		withTestProxy(proxyURL),
	)
	if err != nil {
		t.Fatalf("NewClient(proxied noALPN): %v", err)
	}
	if _, err := proxiedNoALPNClient.Send(context.Background(), deviceToken, req); !errors.Is(err, ErrTransportFailed) {
		t.Fatalf("expected ErrTransportFailed through proxy to no-ALPN origin, got %v", err)
	}
	if bytesAfterHS.Load() != 0 {
		t.Fatalf("no-ALPN origin behind HTTPS proxy received %d HTTP bytes", bytesAfterHS.Load())
	}
}

func TestTokenSamplesClockUnderLockPreventingDoubleRotation(t *testing.T) {
	t.Parallel()

	signer := testSyntheticSigner(t)
	var unixNow atomic.Int64
	unixNow.Store(1000)

	cache, err := NewTokenCache(signer, WithTokenCacheTTL(MinTokenTTL))
	if err != nil {
		t.Fatalf("NewTokenCache: %v", err)
	}
	cache.now = func() time.Time {
		return time.Unix(unixNow.Load(), 0)
	}

	// Hold the cache mutex while a waiter calls Token(). If Token() sampled
	// the clock before acquiring the mutex, the waiter would read 1000 and
	// treat the 2500 token as a clock rollback, replacing it. Because Token()
	// samples under the lock, the waiter reads 2500 after unlock and reuses
	// the freshly rotated token.
	cache.state.mu.Lock()
	rotatedTok, err := cache.tokenAtLocked(2500)
	if err != nil {
		cache.state.mu.Unlock()
		t.Fatalf("seed rotated token: %v", err)
	}

	waiterStarted := make(chan struct{})
	waiterDone := make(chan string, 1)
	go func() {
		close(waiterStarted)
		tok, tokErr := cache.Token()
		if tokErr != nil {
			t.Errorf("waiter Token: %v", tokErr)
			waiterDone <- ""
			return
		}
		waiterDone <- tok
	}()

	<-waiterStarted
	time.Sleep(15 * time.Millisecond)
	// Advance clock to match the rotation before releasing the lock.
	unixNow.Store(2500)
	cache.state.mu.Unlock()

	got := <-waiterDone
	if got != rotatedTok {
		t.Fatal("delayed waiter overwrote freshly rotated token instead of sampling clock under lock")
	}
}
