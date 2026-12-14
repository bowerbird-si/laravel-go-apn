package laravelapn_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

func TestCookbookRecipes(t *testing.T) {
	t.Parallel()

	// 1. Background sync request recipe.
	bgPayload, err := apn.NewBackgroundPayload().WithCustomField("sync", true)
	if err != nil {
		t.Fatalf("background custom field: %v", err)
	}
	prio := apn.PriorityConservePower
	bgReq := apn.NewRequest(bgPayload)
	bgReq.PushType = apn.PushTypeBackground
	bgReq.Priority = &prio
	if err := bgReq.Validate(); err != nil {
		t.Fatalf("background validate: %v", err)
	}

	// 2. Standalone client recipe.
	_, pemBytes := syntheticPEM(t)
	env, err := apn.ParseEnvironment("sandbox")
	if err != nil {
		t.Fatalf("ParseEnvironment: %v", err)
	}
	signer, err := apn.NewSignerFromPKCS8PEM(pemBytes, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	if _, err := apn.NewClient(signer, "com.example.app", apn.WithEnvironment(env), apn.WithTokenTTL(45*time.Minute)); err != nil {
		t.Fatalf("standalone client: %v", err)
	}

	// 3. Direct send + pruning recipe against h2c loopback server.
	srv := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"reason":"Unregistered","timestamp":2000}`))
	}))
	client, err := apn.NewClient(signer, "com.example.app", apn.WithInsecureLoopbackBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("loopback client: %v", err)
	}
	alertPayload, err := apn.NewAlertPayload("Build finished", "Deployment succeeded").
		WithBadge(1).
		WithThreadID("deployments").
		WithCustomField("release", "0.1.0")
	if err != nil {
		t.Fatalf("alert custom field: %v", err)
	}
	imm := apn.PriorityImmediate
	alertReq := apn.NewRequest(alertPayload)
	alertReq.Priority = &imm
	alertReq.CollapseID = "deploy-status"

	_, err = client.Send(context.Background(), strings.Repeat("ab", 32), alertReq)
	var rejErr *apn.RejectionError
	if !errors.As(err, &rejErr) || !rejErr.Rejection.ShouldRemoveToken() {
		t.Fatalf("expected removable rejection, got %v", err)
	}
	if rejErr.Rejection.Timestamp == nil || *rejErr.Rejection.Timestamp < 1500 {
		t.Fatalf("expected timestamp >= 1500, got %v", rejErr.Rejection.Timestamp)
	}
}
