package apn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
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

func TestHTTPSRequiresNegotiatedHTTP2ALPN(t *testing.T) {
	t.Parallel()

	signer := testSyntheticSigner(t)
	deviceToken := strings.Repeat("ab", 32)
	req := NewRequest(NewAlertPayload("Example", "TLS check"))

	// 1. TLS server with h2 ALPN succeeds over HTTP/2.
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

	h2Pool := x509.NewCertPool()
	h2Pool.AddCert(h2Srv.Certificate())
	h2Client, err := NewClient(signer, "com.example.app", WithBaseURL(h2Srv.URL), withTestRootCAs(h2Pool))
	if err != nil {
		t.Fatalf("NewClient(h2): %v", err)
	}
	if _, err := h2Client.Send(context.Background(), deviceToken, req); err != nil {
		t.Fatalf("TLS h2 Send failed: %v", err)
	}
	if h2Calls.Load() != 1 {
		t.Fatalf("expected 1 h2 call, got %d", h2Calls.Load())
	}

	// 2. TLS server omitting ALPN (HTTP/1.1 only) fails before sending any request.
	var h1Calls atomic.Int64
	h1Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h1Calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	h1Srv.TLS = &tls.Config{
		NextProtos: nil,
	}
	h1Srv.StartTLS()
	defer h1Srv.Close()

	h1Pool := x509.NewCertPool()
	h1Pool.AddCert(h1Srv.Certificate())
	h1Client, err := NewClient(signer, "com.example.app", WithBaseURL(h1Srv.URL), withTestRootCAs(h1Pool))
	if err != nil {
		t.Fatalf("NewClient(h1): %v", err)
	}
	if _, err := h1Client.Send(context.Background(), deviceToken, req); !errors.Is(err, ErrTransportFailed) {
		t.Fatalf("expected ErrTransportFailed when TLS peer omits h2 ALPN, got %v", err)
	}
	if h1Calls.Load() != 0 {
		t.Fatalf("missing-ALPN TLS server received %d requests; authorization header must not be sent over HTTP/1.1", h1Calls.Load())
	}
}

func TestTokenSamplesClockUnderLockPreventingDoubleRotation(t *testing.T) {
	t.Parallel()

	signer := testSyntheticSigner(t)
	var clockCalls atomic.Int64
	var unixNow atomic.Int64
	unixNow.Store(1000)

	cache, err := NewTokenCache(signer, WithTokenCacheTTL(MinTokenTTL))
	if err != nil {
		t.Fatalf("NewTokenCache: %v", err)
	}
	cache.now = func() time.Time {
		clockCalls.Add(1)
		return time.Unix(unixNow.Load(), 0)
	}

	first, err := cache.Token()
	if err != nil {
		t.Fatalf("initial Token: %v", err)
	}

	// Advance past expiry and contend across goroutines; all concurrent callers
	// must observe the single freshly rotated token without a rollback re-sign.
	unixNow.Store(1000 + int64(MinTokenTTL/time.Second))

	const workers = 16
	results := make([]string, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			tok, tokErr := cache.Token()
			if tokErr != nil {
				t.Errorf("worker %d Token: %v", idx, tokErr)
				return
			}
			results[idx] = tok
		}(i)
	}
	close(start)
	wg.Wait()

	if results[0] == first {
		t.Fatal("expected token rotation after TTL expiry")
	}
	for i := 1; i < workers; i++ {
		if results[i] != results[0] {
			t.Fatalf("worker %d observed different token after rotation", i)
		}
	}
	if clockCalls.Load() != workers+1 {
		t.Fatalf("expected %d clock samples, got %d", workers+1, clockCalls.Load())
	}
}
