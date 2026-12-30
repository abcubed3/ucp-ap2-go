package embedded_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/embedded"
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

type recordingPaymentActionHook struct {
	mu     sync.Mutex
	events []telemetry.PaymentActionEvent
}

func (h *recordingPaymentActionHook) OnDiscovery(context.Context, telemetry.DiscoveryEvent)     {}
func (h *recordingPaymentActionHook) OnNegotiate(context.Context, telemetry.NegotiateEvent)     {}
func (h *recordingPaymentActionHook) OnTransportCall(context.Context, telemetry.TransportEvent) {}
func (h *recordingPaymentActionHook) OnWebhook(context.Context, telemetry.WebhookEvent)         {}

func (h *recordingPaymentActionHook) StartPaymentAction(ctx context.Context, _, _ string) (context.Context, func(telemetry.PaymentActionEvent)) {
	return ctx, func(ev telemetry.PaymentActionEvent) {
		h.OnPaymentAction(ctx, ev)
	}
}

func (h *recordingPaymentActionHook) OnPaymentAction(_ context.Context, ev telemetry.PaymentActionEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, ev)
}

func (h *recordingPaymentActionHook) snapshot() []telemetry.PaymentActionEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]telemetry.PaymentActionEvent, len(h.events))
	copy(out, h.events)
	return out
}

func TestReconcileActionOutcomeDoneContinueURLFallbackValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		continueURL string
		wantValid   bool
	}{
		{name: "javascript_scheme", continueURL: "javascript:alert(1)", wantValid: false},
		{name: "data_scheme", continueURL: "data:text/html,<script>alert(1)</script>", wantValid: false},
		{name: "plaintext_http", continueURL: "http://merchant.example/continue", wantValid: false},
		{name: "userinfo_url", continueURL: "https://user:pass@merchant.example/continue", wantValid: false},
		{name: "malformed_url", continueURL: "://bad-url", wantValid: false},
		{name: "valid_https", continueURL: "https://merchant.example/continue-valid", wantValid: true},
	}

	modes := []struct {
		name    string
		expired bool
	}{
		{name: "expired_checkout", expired: true},
		{name: "max_wait_exhausted", expired: false},
	}

	for _, mode := range modes {
		for _, tc := range cases {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				synctest.Test(t, func(t *testing.T) {
					ctx := t.Context()
					hook := &recordingPaymentActionHook{}
					expiresAt := ""
					if mode.expired {
						expiresAt = time.Now().Add(-1 * time.Second).Format(time.RFC3339Nano)
					}

					out, err := embedded.ReconcileActionOutcome(
						ctx,
						func(context.Context, string) (*schema.Checkout, error) {
							return &schema.Checkout{
								ID:          "chk_validate_1",
								Status:      "complete_in_progress",
								ExpiresAt:   expiresAt,
								ContinueURL: tc.continueURL,
							}, nil
						},
						"chk_validate_1",
						"action_3ds_1",
						embedded.ActionTriggerDone,
						embedded.ReconcileConfig{
							PollInterval: 100 * time.Millisecond,
							MaxWait:      250 * time.Millisecond,
							Clock:        time.Now,
							ActionType:   telemetry.PaymentActionThreeDSChallenge,
							Telemetry:    hook,
						},
					)
					if err != nil {
						t.Fatalf("ReconcileActionOutcome: %v", err)
					}
					if out.Completed {
						t.Fatalf("expected Completed=false, got %+v", out)
					}

					events := hook.snapshot()
					if len(events) != 1 {
						t.Fatalf("got %d telemetry events, want 1", len(events))
					}
					ev := events[0]

					if tc.wantValid {
						if out.ContinueURLFallback != tc.continueURL {
							t.Fatalf("ContinueURLFallback = %q, want %q", out.ContinueURLFallback, tc.continueURL)
						}
						if ev.LifecycleEvent != telemetry.ActionEventFallbackContinueURL || ev.ActionURL != tc.continueURL || ev.Outcome != "fallback" {
							t.Fatalf("unexpected fallback telemetry event: %+v", ev)
						}
					} else {
						if out.ContinueURLFallback != "" {
							t.Fatalf("ContinueURLFallback = %q, want empty string for invalid URL", out.ContinueURLFallback)
						}
						if ev.ActionURL != "" {
							t.Fatalf("telemetry ActionURL = %q, want empty string for invalid URL", ev.ActionURL)
						}
						if ev.LifecycleEvent == telemetry.ActionEventFallbackContinueURL {
							t.Fatalf("telemetry emitted fallback event for invalid URL: %+v", ev)
						}
					}
				})
			})
		}
	}

	t.Run("completed_checkout_clears_fallback", func(t *testing.T) {
		t.Parallel()

		hook := &recordingPaymentActionHook{}
		out, err := embedded.ReconcileActionOutcome(
			t.Context(),
			func(context.Context, string) (*schema.Checkout, error) {
				return &schema.Checkout{
					ID:          "chk_done_1",
					Status:      "completed",
					ContinueURL: "https://merchant.example/continue-valid",
				}, nil
			},
			"chk_done_1",
			"action_3ds_1",
			embedded.ActionTriggerDone,
			embedded.ReconcileConfig{
				Clock:      time.Now,
				ActionType: telemetry.PaymentActionThreeDSChallenge,
				Telemetry:  hook,
			},
		)
		if err != nil {
			t.Fatalf("ReconcileActionOutcome: %v", err)
		}
		if !out.Completed || out.ContinueURLFallback != "" {
			t.Fatalf("unexpected completed outcome: %+v", out)
		}
		events := hook.snapshot()
		if len(events) != 1 || events[0].ActionURL != "" || events[0].LifecycleEvent != telemetry.ActionEventReconciled {
			t.Fatalf("unexpected telemetry events for completed checkout: %+v", events)
		}
	})
}

type staticEnvelopeHandler struct {
	raw []byte
}

func (h staticEnvelopeHandler) HandleEnvelope(context.Context, *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return &transport.RawCallResult{
		StatusCode: 200,
		RawBody:    h.raw,
	}, nil
}

func TestEnvelopeCheckoutFetcherValidatesContinueURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		continueURL   string
		allowLoopback bool
		wantErr       bool
	}{
		{name: "javascript_rejected", continueURL: "javascript:alert(1)", wantErr: true},
		{name: "data_rejected", continueURL: "data:text/html,hi", wantErr: true},
		{name: "http_rejected", continueURL: "http://merchant.example/continue", wantErr: true},
		{name: "userinfo_rejected", continueURL: "https://user:pass@merchant.example/continue", wantErr: true},
		{name: "loopback_rejected_by_default", continueURL: "http://127.0.0.1:8080/continue", allowLoopback: false, wantErr: true},
		{name: "loopback_allowed_when_enabled", continueURL: "http://127.0.0.1:8080/continue", allowLoopback: true, wantErr: false},
		{name: "https_allowed", continueURL: "https://merchant.example/continue", wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			raw, err := json.Marshal(schema.Checkout{
				ID:          "chk_env_1",
				Status:      "complete_in_progress",
				ContinueURL: tc.continueURL,
			})
			if err != nil {
				t.Fatalf("marshal checkout: %v", err)
			}

			opts := []transport.WrapperOption{
				transport.WithRequireUCPAgent(false),
				transport.WithWireValidationMode(transport.WireValidationRequestOnly),
			}
			if tc.allowLoopback {
				opts = append(opts, transport.WithAllowInsecureLoopback(true))
			}
			engine := transport.NewEnvelopeEngine(staticEnvelopeHandler{raw: raw}, opts...)
			fetcher := embedded.EnvelopeCheckoutFetcher(engine, transport.RequestMeta{})

			chk, err := fetcher.GetCheckout(t.Context(), "chk_env_1")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for continue_url %q, got checkout %+v", tc.continueURL, chk)
				}
				if !errors.Is(err, transport.ErrInvalidContinueURL) {
					t.Fatalf("err = %v, want errors.Is(ErrInvalidContinueURL)", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetCheckout(%q) unexpected error: %v", tc.continueURL, err)
			}
			if chk == nil || chk.ContinueURL != tc.continueURL || len(chk.WireJSON()) == 0 {
				t.Fatalf("unexpected checkout result: %+v", chk)
			}
		})
	}
}
