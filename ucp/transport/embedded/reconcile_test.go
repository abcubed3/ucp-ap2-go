package embedded_test

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded"
)

func TestEffectiveActionDeadline(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	d, ok := embedded.EffectiveActionDeadline(now, 120*time.Second, now.Add(45*time.Second))
	if !ok || !d.Equal(now.Add(45*time.Second)) {
		t.Fatalf("clamped deadline = (%v, %v), want %v, true", d, ok, now.Add(45*time.Second))
	}

	d, ok = embedded.EffectiveActionDeadline(now, 30*time.Second, now.Add(120*time.Second))
	if !ok || !d.Equal(now.Add(30*time.Second)) {
		t.Fatalf("action-bounded deadline = (%v, %v), want %v, true", d, ok, now.Add(30*time.Second))
	}

	_, ok = embedded.EffectiveActionDeadline(now, 30*time.Second, now.Add(-1*time.Second))
	if ok {
		t.Fatal("expired checkout should report ok=false")
	}
}

func TestReconcileActionOutcomeDoneChainedDDCToChallengeToCompleted(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		var calls atomic.Int32

		// Step 1: First two polls still show DDC action_ddc_1 in complete_in_progress.
		// Third poll exposes chained 3DS challenge action_3ds_2.
		step1Outcome, err := embedded.ReconcileActionOutcome(
			ctx,
			func(context.Context, string) (*schema.Checkout, error) {
				n := calls.Add(1)
				if n < 3 {
					return &schema.Checkout{
						ID:          "chk_chain_1",
						Status:      "complete_in_progress",
						ContinueURL: "https://merchant.example/continue",
						Actions: map[string][]schema.PaymentAction{
							payment.ActionDeviceDataCollection: {{
								ID: "action_ddc_1",
								Config: schema.PaymentActionConfig{
									URL:                 "https://ddc.psp.example/collect",
									PaymentInstrumentID: "pi_1",
								},
							}},
						},
					}, nil
				}
				return &schema.Checkout{
					ID:          "chk_chain_1",
					Status:      "complete_in_progress",
					ContinueURL: "https://merchant.example/continue",
					Actions: map[string][]schema.PaymentAction{
						payment.ActionThreeDSChallenge: {{
							ID: "action_3ds_2",
							Config: schema.PaymentActionConfig{
								URL:                 "https://acs.bank.example/challenge",
								PaymentInstrumentID: "pi_1",
							},
						}},
					},
				}, nil
			},
			"chk_chain_1",
			"action_ddc_1",
			embedded.ActionTriggerDone,
			embedded.ReconcileConfig{
				PollInterval: 200 * time.Millisecond,
				MaxWait:      5 * time.Second,
				Clock:        time.Now,
			},
		)
		if err != nil {
			t.Fatalf("step 1 reconcile: %v", err)
		}
		if step1Outcome.Completed || step1Outcome.Polls != 3 || step1Outcome.ContinueURLFallback != "" {
			t.Fatalf("unexpected step1 outcome: %+v", step1Outcome)
		}
		if len(step1Outcome.NextActions[payment.ActionThreeDSChallenge]) != 1 ||
			step1Outcome.NextActions[payment.ActionThreeDSChallenge][0].ID != "action_3ds_2" {
			t.Fatalf("expected chained 3DS challenge action, got %+v", step1Outcome.NextActions)
		}

		// Step 2: Challenge action.done settles into completed status.
		step2Outcome, err := embedded.ReconcileActionOutcome(
			ctx,
			func(context.Context, string) (*schema.Checkout, error) {
				return &schema.Checkout{
					ID:     "chk_chain_1",
					Status: "completed",
				}, nil
			},
			"chk_chain_1",
			"action_3ds_2",
			embedded.ActionTriggerDone,
			embedded.ReconcileConfig{Clock: time.Now},
		)
		if err != nil {
			t.Fatalf("step 2 reconcile: %v", err)
		}
		if !step2Outcome.Completed || step2Outcome.Polls != 1 || step2Outcome.ContinueURLFallback != "" {
			t.Fatalf("unexpected step2 outcome: %+v", step2Outcome)
		}
	})
}

func TestReconcileActionOutcomeTimeoutFallbackAndSingleErrorGetCheckout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()

		// 1. action.done exhaustion clamps cleanly to checkout.expires_at and falls back to continue_url.
		exp := time.Now().Add(700 * time.Millisecond).Format(time.RFC3339Nano)
		doneTimeoutOutcome, err := embedded.ReconcileActionOutcome(
			ctx,
			func(context.Context, string) (*schema.Checkout, error) {
				return &schema.Checkout{
					ID:          "chk_fallback_1",
					Status:      "complete_in_progress",
					ExpiresAt:   exp,
					ContinueURL: "https://merchant.example/continue-fallback",
					Actions: map[string][]schema.PaymentAction{
						payment.ActionThreeDSChallenge: {{
							ID: "action_3ds_1",
							Config: schema.PaymentActionConfig{
								URL:                 "https://acs.bank.example/challenge",
								PaymentInstrumentID: "pi_1",
							},
						}},
					},
				}, nil
			},
			"chk_fallback_1",
			"action_3ds_1",
			embedded.ActionTriggerDone,
			embedded.ReconcileConfig{
				PollInterval: 300 * time.Millisecond,
				MaxWait:      30 * time.Second,
				Clock:        time.Now,
			},
		)
		if err != nil {
			t.Fatalf("done timeout reconcile: %v", err)
		}
		if doneTimeoutOutcome.Completed || doneTimeoutOutcome.ContinueURLFallback != "https://merchant.example/continue-fallback" {
			t.Fatalf("unexpected done timeout fallback: %+v", doneTimeoutOutcome)
		}

		// 2. action.error / timeout / dismissal MUST execute strictly 1 GetCheckout before returning continue_url.
		for _, trigger := range []embedded.ActionTrigger{
			embedded.ActionTriggerError,
			embedded.ActionTriggerTimeout,
			embedded.ActionTriggerDismissed,
		} {
			var calls atomic.Int32
			out, err := embedded.ReconcileActionOutcome(
				ctx,
				func(context.Context, string) (*schema.Checkout, error) {
					calls.Add(1)
					return &schema.Checkout{
						ID:          "chk_err_1",
						Status:      "complete_in_progress",
						ContinueURL: "https://merchant.example/continue-on-" + string(trigger),
					}, nil
				},
				"chk_err_1",
				"action_3ds_1",
				trigger,
				embedded.ReconcileConfig{Clock: time.Now},
			)
			if err != nil {
				t.Fatalf("trigger %s: %v", trigger, err)
			}
			if calls.Load() != 1 || out.Polls != 1 || out.Completed || out.ContinueURLFallback == "" {
				t.Fatalf("trigger %s unexpected result calls=%d out=%+v", trigger, calls.Load(), out)
			}
		}
	})
}
