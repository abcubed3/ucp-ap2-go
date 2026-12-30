package main

import (
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

func TestRunLocalChatFlows(t *testing.T) {
	bus := demo.NewEventBus(128)
	studio, err := NewStudio(bus)
	if err != nil {
		t.Fatalf("NewStudio: %v", err)
	}
	t.Cleanup(func() { _ = studio.Close() })
	ctx := t.Context()

	// 1. Catalog browse.
	catResp, err := RunLocalChat(ctx, studio, "Browse catalog")
	if err != nil || !strings.Contains(catResp.Reply, "SKU-ESPRESSO-PRO") {
		t.Fatalf("unexpected catalog response: err=%v reply=%q", err, catResp.Reply)
	}

	// 2. Autonomous happy path + selective disclosure + dispute audit.
	buyResp, err := RunLocalChat(ctx, studio, "Buy the Pour-Over Set")
	if err != nil || !strings.Contains(buyResp.Reply, "settled") {
		t.Fatalf("unexpected buy response: err=%v reply=%q", err, buyResp.Reply)
	}
	if buyResp.State.Privacy == nil || !buyResp.State.Privacy.RedactedMerchantHidden || !buyResp.State.Privacy.UnusedInstrumentHidden {
		t.Fatalf("expected selective disclosure redactions, got %+v", buyResp.State.Privacy)
	}

	auditResp, err := RunLocalChat(ctx, studio, "Run 5-step dispute audit")
	if err != nil || !strings.Contains(auditResp.Reply, "PASSED") {
		t.Fatalf("unexpected audit response: err=%v reply=%q", err, auditResp.Reply)
	}

	// 3. Over-budget + Direct escalation.
	overResp, err := RunLocalChat(ctx, studio, "Buy the Compact Rangefinder Camera")
	if err != nil || !strings.Contains(overResp.Reply, "Autonomous limit reached") {
		t.Fatalf("expected over-budget response: err=%v reply=%q", err, overResp.Reply)
	}
	dirResp, err := RunLocalChat(ctx, studio, "Escalate to Human-Present Direct")
	if err != nil || !strings.Contains(dirResp.Reply, "Direct purchase settled") {
		t.Fatalf("expected direct escalation settled: err=%v reply=%q", err, dirResp.Reply)
	}

	// 4. OTP step-up challenge.
	studio.UpdateChaos(ChaosConfig{RequireOTP: true})
	otpStart, err := RunLocalChat(ctx, studio, "Buy the Desk Lamp")
	if err != nil || !strings.Contains(otpStart.Reply, "OTP step-up challenge") {
		t.Fatalf("expected OTP challenge: err=%v reply=%q", err, otpStart.Reply)
	}
	otpDone, err := RunLocalChat(ctx, studio, "submit otp "+DemoOTPCode)
	if err != nil || !strings.Contains(otpDone.Reply, "settled") {
		t.Fatalf("expected OTP settlement: err=%v reply=%q", err, otpDone.Reply)
	}
}
