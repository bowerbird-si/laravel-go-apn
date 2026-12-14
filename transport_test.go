package apn_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

const testMessageID = "01234567-89ab-cdef-0123-456789abcdef"

func startH2CServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = &protocols
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestSendsSignedHTTP2RequestWithAllHeaders(t *testing.T) {
	t.Parallel()

	key, der, _ := generateSyntheticP256(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	token := strings.Repeat("ab", 32)
	wantPath := "/prefix/3/device/" + token

	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2, got %s", r.Proto)
		}
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != wantPath {
			t.Errorf("path: got %q, want %q", r.URL.Path, wantPath)
		}
		wantHeaders := map[string]string{
			"apns-topic":       "com.example.app",
			"apns-push-type":   "alert",
			"apns-priority":    "10",
			"apns-collapse-id": "example-notification",
			"apns-id":          testMessageID,
			"apns-expiration":  "1234",
			"content-type":     "application/json",
		}
		for name, want := range wantHeaders {
			if got := r.Header.Get(name); got != want {
				t.Errorf("header %s: got %q, want %q", name, got, want)
			}
		}

		auth := r.Header.Get("authorization")
		jwt, ok := strings.CutPrefix(auth, "bearer ")
		if !ok {
			t.Errorf("expected bearer authorization, got %q", auth)
		} else {
			iat := tokenIssuedAt(t, jwt)
			if iat <= 0 {
				t.Errorf("expected positive iat, got %d", iat)
			}
			verifyES256(t, &key.PublicKey, jwt, iat)
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("unmarshal body: %v", err)
		}
		apsMap := payload["aps"].(map[string]any)
		if apsMap["sound"] != "default" {
			t.Errorf("expected default sound, got %v", apsMap["sound"])
		}

		w.Header().Set("apns-id", testMessageID)
		w.Header().Set("apns-unique-id", "example-server-id")
		w.WriteHeader(http.StatusOK)
	}))

	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL+"/prefix/"))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	exp := uint64(1234)
	prio := apn.PriorityImmediate
	req := apn.NewRequest(apn.NewAlertPayload("Example", "Test"))
	req.APNsID = testMessageID
	req.Expiration = &exp
	req.Priority = &prio
	req.CollapseID = "example-notification"

	resp, err := client.Send(context.Background(), strings.ToUpper(token), req)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if resp.APNsID != testMessageID || resp.APNsUniqueID != "example-server-id" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestMapsAPNsRejectionsAndUsesBackgroundPriority(t *testing.T) {
	t.Parallel()

	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2, got %s", r.Proto)
		}
		if r.Header.Get("apns-topic") != "com.example.app.background" {
			t.Errorf("unexpected topic: %q", r.Header.Get("apns-topic"))
		}
		if r.Header.Get("apns-priority") != "5" {
			t.Errorf("expected background priority 5, got %q", r.Header.Get("apns-priority"))
		}
		if r.Header.Get("apns-push-type") != "background" {
			t.Errorf("expected background push type, got %q", r.Header.Get("apns-push-type"))
		}

		prefix := r.URL.Path[len("/3/device/") : len("/3/device/")+2]
		var status int
		var body string
		switch prefix {
		case "aa":
			status = http.StatusGone
			body = `{"reason":"Unregistered","timestamp":1234567890000}`
		case "bb":
			status = http.StatusBadRequest
			body = `{"reason":"BadDeviceToken"}`
		case "cc":
			status = http.StatusForbidden
			body = `{"reason":"ExpiredProviderToken"}`
		case "dd":
			status = http.StatusBadRequest
			body = `{"reason":"DeviceTokenNotForTopic"}`
		default:
			status = http.StatusServiceUnavailable
			body = `{"reason":"ExampleNewReason"}`
		}
		w.Header().Set("apns-id", testMessageID)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))

	_, der, _ := generateSyntheticP256(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	req := apn.NewRequest(apn.NewBackgroundPayload())
	req.PushType = apn.PushTypeBackground
	req.Topic = "com.example.app.background"

	ts := uint64(1234567890000)
	cases := []struct {
		device    string
		status    int
		reason    apn.Reason
		timestamp *uint64
		remove    bool
	}{
		{"aa", 410, apn.ReasonUnregistered, &ts, true},
		{"bb", 400, apn.ReasonBadDeviceToken, nil, true},
		{"cc", 403, apn.ReasonExpiredProviderToken, nil, false},
		{"dd", 400, apn.ReasonDeviceTokenNotForTopic, nil, true},
		{"ee", 503, apn.NewReason("ExampleNewReason"), nil, false},
	}

	for _, tc := range cases {
		_, err := client.Send(context.Background(), strings.Repeat(tc.device, 32), req)
		var rejErr *apn.RejectionError
		if !errors.Is(err, apn.ErrRejected) || !errors.As(err, &rejErr) {
			t.Fatalf("%s: expected RejectionError, got %v", tc.device, err)
		}
		rej := rejErr.Rejection
		if rej.StatusCode != tc.status || rej.Reason != tc.reason || rej.APNsID != testMessageID || rej.ShouldRemoveToken() != tc.remove {
			t.Fatalf("%s: unexpected rejection %+v", tc.device, rej)
		}
		if (rej.Timestamp == nil) != (tc.timestamp == nil) || (tc.timestamp != nil && *rej.Timestamp != *tc.timestamp) {
			t.Fatalf("%s: unexpected timestamp %v", tc.device, rej.Timestamp)
		}
	}
}

func TestRedirectTargetReceivesNoRequests(t *testing.T) {
	t.Parallel()

	var redirected atomic.Int64
	otherOrigin := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("location", otherOrigin.URL+"/redirect-target")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))

	_, der, _ := generateSyntheticP256(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	req := apn.NewRequest(apn.NewAlertPayload("Example", "Test"))
	_, err = client.Send(context.Background(), strings.Repeat("ab", 32), req)
	var rejErr *apn.RejectionError
	if !errors.As(err, &rejErr) || rejErr.Rejection.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 RejectionError, got %v", err)
	}
	if redirected.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", redirected.Load())
	}
}

func TestLimitsStreamedResponseBytesForSuccessAndRejection(t *testing.T) {
	t.Parallel()

	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.URL.Path[len("/3/device/"):]
		status := http.StatusOK
		if strings.HasPrefix(tok, "aa") {
			status = http.StatusBadRequest
		}
		lastChunk := "345"
		if strings.HasPrefix(tok, "bb") {
			lastChunk = "34"
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("12"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_, _ = w.Write([]byte(lastChunk))
	}))

	_, der, _ := generateSyntheticP256(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app",
		apn.WithInsecureLoopbackBaseURL(srv.URL),
		apn.WithMaxResponseBytes(4),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	req := apn.NewRequest(apn.NewAlertPayload("Example", "Test"))
	for _, prefix := range []string{"aa", "cc"} {
		_, err := client.Send(context.Background(), strings.Repeat(prefix, 32), req)
		var sizeErr *apn.ResponseTooLargeError
		if !errors.Is(err, apn.ErrResponseTooLarge) || !errors.As(err, &sizeErr) || sizeErr.MaxBytes != 4 {
			t.Fatalf("%s: expected ResponseTooLargeError(4), got %v", prefix, err)
		}
	}
	if _, err := client.Send(context.Background(), strings.Repeat("bb", 32), req); err != nil {
		t.Fatalf("exact 4-byte response failed: %v", err)
	}
}

func TestRejectsInvalidRequestBeforeContactingServer(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	_, der, _ := generateSyntheticP256(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	prio := apn.PriorityImmediate
	req := apn.NewRequest(apn.NewBackgroundPayload())
	req.PushType = apn.PushTypeBackground
	req.Priority = &prio

	if _, err := client.Send(context.Background(), "bad-token", req); !errors.Is(err, apn.ErrInvalidDeviceToken) {
		t.Fatalf("expected ErrInvalidDeviceToken, got %v", err)
	}
	var fe *apn.FieldError
	if _, err := client.Send(context.Background(), strings.Repeat("ab", 32), req); !errors.Is(err, apn.ErrInvalidRequest) || !errors.As(err, &fe) || fe.Field != "priority" {
		t.Fatalf("expected FieldError(priority), got %v", err)
	}
	req.Priority = nil
	req.Payload, err = req.Payload.WithCustomField("example", strings.Repeat("a", 4096))
	if err != nil {
		t.Fatalf("WithCustomField: %v", err)
	}
	if _, err := client.Send(context.Background(), strings.Repeat("ab", 32), req); !errors.Is(err, apn.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("server was contacted %d times for invalid requests", calls.Load())
	}
}

func TestSendsAllSevenPushTypesAndSupportsInvalidateAndCancellation(t *testing.T) {
	t.Parallel()

	var seenPushTypes []string
	var seenAuths []string
	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPushTypes = append(seenPushTypes, r.Header.Get("apns-push-type"))
		seenAuths = append(seenAuths, r.Header.Get("authorization"))
		w.WriteHeader(http.StatusOK)
	}))

	_, der, _ := generateSyntheticP256(t)
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	deviceToken := strings.Repeat("ab", 32)
	pushTypes := []struct {
		pt      apn.PushType
		payload apn.Payload
	}{
		{apn.PushTypeAlert, apn.NewAlertPayload("T", "B")},
		{apn.PushTypeBackground, apn.NewBackgroundPayload()},
		{apn.PushTypeLocation, apn.NewBackgroundPayload()},
		{apn.PushTypeVoIP, apn.NewBackgroundPayload()},
		{apn.PushTypeComplication, apn.NewBackgroundPayload()},
		{apn.PushTypeFileProvider, apn.NewBackgroundPayload()},
		{apn.PushTypePushToTalk, apn.NewBackgroundPayload()},
	}
	for i, tc := range pushTypes {
		if i == 1 {
			client.InvalidateToken()
		}
		req := apn.NewRequest(tc.payload)
		req.PushType = tc.pt
		if _, err := client.Send(context.Background(), deviceToken, req); err != nil {
			t.Fatalf("Send(%s): %v", tc.pt, err)
		}
	}

	if len(seenPushTypes) != len(pushTypes) {
		t.Fatalf("expected %d requests, got %d", len(pushTypes), len(seenPushTypes))
	}
	for i, tc := range pushTypes {
		if seenPushTypes[i] != string(tc.pt) {
			t.Fatalf("push_type[%d]: got %q, want %q", i, seenPushTypes[i], tc.pt)
		}
	}
	// InvalidateToken before request 1 must produce a fresh ES256 signature.
	if seenAuths[0] == seenAuths[1] {
		t.Fatal("expected InvalidateToken to produce a fresh JWT signature")
	}
	// Requests 1..6 reuse the cached token.
	for i := 2; i < len(seenAuths); i++ {
		if seenAuths[i] != seenAuths[1] {
			t.Fatalf("expected cached token reuse on request %d", i)
		}
	}

	// Canceled context fails with ErrTransportFailed + context.Canceled and no URL leakage.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = client.Send(ctx, deviceToken, apn.NewRequest(apn.NewAlertPayload("T", "B")))
	if !errors.Is(err, apn.ErrTransportFailed) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Send: expected ErrTransportFailed+context.Canceled, got %v", err)
	}
	if strings.Contains(err.Error(), srv.URL) || strings.Contains(err.Error(), deviceToken) {
		t.Fatalf("canceled Send error leaked URL or device token: %v", err)
	}
}
