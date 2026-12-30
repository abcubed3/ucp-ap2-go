//go:build !js

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

func newTestMissionStack(t *testing.T) (*Studio, *missionAgent, http.Handler) {
	t.Helper()
	bus := demo.NewEventBus(128)
	studio, err := NewStudio(bus)
	if err != nil {
		t.Fatalf("NewStudio: %v", err)
	}
	t.Cleanup(func() { _ = studio.Close() })

	ag, err := newMissionAgent(t.Context(), studio, "", true)
	if err != nil {
		t.Fatalf("newMissionAgent: %v", err)
	}
	handler, err := newAppServer(studio, ag, demo.DefaultAllowedOrigins)
	if err != nil {
		t.Fatalf("newAppServer: %v", err)
	}
	return studio, ag, handler
}

func TestAutonomousHappyPathPrivacyAndDispute(t *testing.T) {
	studio, _, handler := newTestMissionStack(t)

	body, _ := json.Marshal(chatRequest{SessionID: "s-happy", Message: "Buy the Pour-Over Set"})
	req := httptest.NewRequest(http.MethodPost, "/api/chat", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/chat failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp ChatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal chat response: %v", err)
	}
	if !strings.Contains(resp.Reply, "settled") {
		t.Fatalf("expected settled reply, got: %s", resp.Reply)
	}
	if resp.State.Privacy == nil || !resp.State.Privacy.RedactedMerchantHidden || !resp.State.Privacy.UnusedInstrumentHidden {
		t.Fatalf("expected selective disclosure redactions verified, got: %+v", resp.State.Privacy)
	}
	if resp.State.Artifacts == nil || resp.State.Artifacts.CheckoutReceiptJWT == "" || resp.State.Artifacts.PaymentReceiptJWT == "" {
		t.Fatalf("expected signed checkout and payment receipts")
	}

	// Verify 5-step VerifyDispute audit passes.
	audit, err := studio.RunDisputeAudit(t.Context())
	if err != nil {
		t.Fatalf("RunDisputeAudit: %v", err)
	}
	if !audit.Passed || len(audit.Steps) != 5 {
		t.Fatalf("expected 5-step dispute audit PASS, got: %+v", audit)
	}

	// Verify replay attack is blocked with 409.
	replayRes, err := studio.ReplayLastMandate(t.Context())
	if err != nil {
		t.Fatalf("ReplayLastMandate: %v", err)
	}
	if blocked, _ := replayRes["blocked"].(bool); !blocked {
		t.Fatalf("expected replay attack blocked, got: %+v", replayRes)
	}
}

func TestOverBudgetRejectionAndDirectEscalation(t *testing.T) {
	studio, _, _ := newTestMissionStack(t)
	ctx := t.Context()

	if _, err := studio.EnsureDelegation(ctx); err != nil {
		t.Fatalf("EnsureDelegation: %v", err)
	}
	chk, err := studio.CreateCheckout(ctx, "SKU-CAMERA-PRO", 1) // $260 > $200 cap
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	res, err := studio.CompletePurchase(ctx, chk.ID, false)
	if err != nil {
		t.Fatalf("CompletePurchase autonomous: %v", err)
	}
	if res.Status != "escalation_required" || !res.EscalationRecommended {
		t.Fatalf("expected escalation_required for over-budget camera, got: %+v", res)
	}
	if snap := studio.Snapshot(); snap.Artifacts == nil || snap.Artifacts.RejectionReceiptJWT == "" {
		t.Fatalf("expected signed Rejection Receipt on over-budget failure")
	}

	// Escalate to Human-Present Direct approval.
	dirRes, err := studio.CompletePurchase(ctx, chk.ID, true)
	if err != nil {
		t.Fatalf("CompletePurchase direct: %v", err)
	}
	if dirRes.Status != "settled" || dirRes.Mode != "direct" {
		t.Fatalf("expected direct settlement, got: %+v", dirRes)
	}
	audit, err := studio.RunDisputeAudit(ctx)
	if err != nil || !audit.Passed {
		t.Fatalf("expected direct dispute audit pass, got err=%v audit=%+v", err, audit)
	}
}

func TestTamperPriceFailsClosed(t *testing.T) {
	studio, _, _ := newTestMissionStack(t)
	ctx := t.Context()

	studio.UpdateChaos(ChaosConfig{TamperPrice: true})
	chk, err := studio.CreateCheckout(ctx, "SKU-DESK-LAMP", 1)
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if !chk.Tampered {
		t.Fatalf("expected tampered checkout")
	}
	res, err := studio.CompletePurchase(ctx, chk.ID, false)
	if err != nil {
		t.Fatalf("CompletePurchase: %v", err)
	}
	if res.Status != "tamper_blocked" {
		t.Fatalf("expected tamper_blocked, got: %+v", res)
	}
}

func TestOTPChallengeFlow(t *testing.T) {
	studio, _, _ := newTestMissionStack(t)
	ctx := t.Context()

	studio.UpdateChaos(ChaosConfig{RequireOTP: true})
	chk, err := studio.CreateCheckout(ctx, "SKU-ESPRESSO-PRO", 1)
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	res, err := studio.CompletePurchase(ctx, chk.ID, false)
	if err != nil {
		t.Fatalf("CompletePurchase: %v", err)
	}
	if res.Status != "otp_required" || res.OTPChallenge == nil {
		t.Fatalf("expected otp_required, got: %+v", res)
	}
	badRes, err := studio.SubmitOTP(ctx, "000000")
	if err != nil || badRes.Status != "otp_invalid" {
		t.Fatalf("expected otp_invalid, got err=%v res=%+v", err, badRes)
	}
	okRes, err := studio.SubmitOTP(ctx, DemoOTPCode)
	if err != nil || okRes.Status != "settled" {
		t.Fatalf("expected settled after valid OTP, got err=%v res=%+v", err, okRes)
	}
}

func TestHTTPStateAndEmbeddedUI(t *testing.T) {
	_, _, handler := newTestMissionStack(t)

	for _, path := range []string{"/", "/demo-a11y.css", "/styles.css", "/app.js", "/api/state", "/healthz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, rec.Code)
		}
	}
}
