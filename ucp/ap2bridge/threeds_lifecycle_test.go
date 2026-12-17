package ap2bridge_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type recordingRedemptionStore struct {
	inner ap2bridge.RedemptionStore

	mu          sync.Mutex
	reserveTTLs []time.Duration
	commits     int
	releases    int
}

func (r *recordingRedemptionStore) Reserve(ctx context.Context, tenantID string, summary *ap2bridge.VerifiedSummary, ttl time.Duration) (ap2bridge.RedemptionLease, error) {
	r.mu.Lock()
	r.reserveTTLs = append(r.reserveTTLs, ttl)
	r.mu.Unlock()
	lease, err := r.inner.Reserve(ctx, tenantID, summary, ttl)
	if err != nil {
		return nil, err
	}
	return &recordingLease{parent: r, inner: lease}, nil
}

func (r *recordingRedemptionStore) Snapshot() (ttls []time.Duration, commits, releases int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.reserveTTLs...), r.commits, r.releases
}

type recordingLease struct {
	parent *recordingRedemptionStore
	inner  ap2bridge.RedemptionLease
}

func (l *recordingLease) Commit(ctx context.Context) error {
	if err := l.inner.Commit(ctx); err != nil {
		return err
	}
	l.parent.mu.Lock()
	l.parent.commits++
	l.parent.mu.Unlock()
	return nil
}

func (l *recordingLease) Release(ctx context.Context) error {
	if err := l.inner.Release(ctx); err != nil {
		return err
	}
	l.parent.mu.Lock()
	l.parent.releases++
	l.parent.mu.Unlock()
	return nil
}

type mutableThreeDSCheckoutService struct {
	mu          sync.Mutex
	checkout    *schema.Checkout
	completeCnt int
	updateCnt   int
}

func (s *mutableThreeDSCheckoutService) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *s.checkout
	return &cp, nil
}

func (s *mutableThreeDSCheckoutService) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checkout == nil || s.checkout.ID != id {
		return nil, transport.ErrNotFound
	}
	cp := *s.checkout
	return &cp, nil
}

func (s *mutableThreeDSCheckoutService) UpdateCheckout(_ context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateCnt++
	if s.checkout == nil || s.checkout.ID != id {
		return nil, transport.ErrNotFound
	}
	cp := *s.checkout
	return &cp, nil
}

func (s *mutableThreeDSCheckoutService) CompleteCheckout(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completeCnt++
	if s.checkout == nil || s.checkout.ID != id {
		return nil, transport.ErrNotFound
	}
	s.checkout.Status = "complete_in_progress"
	s.checkout.ContinueURL = "https://merchant.example/3ds-fallback"
	s.checkout.Actions = map[string][]schema.PaymentAction{
		payment.ActionThreeDSChallenge: {{
			ID: "act_3ds_1",
			Config: schema.PaymentActionConfig{
				URL:                 "https://acs.bank.example/challenge",
				PaymentInstrumentID: "pi_card_1",
				Extensions: map[string]json.RawMessage{
					"continue_url":    json.RawMessage(`"https://merchant.example/3ds-fallback"`),
					"timeout_seconds": json.RawMessage(`120`),
				},
			},
		}},
	}
	cp := *s.checkout
	return &cp, nil
}

func (s *mutableThreeDSCheckoutService) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checkout == nil || s.checkout.ID != id {
		return nil, transport.ErrNotFound
	}
	s.checkout.Status = "canceled"
	s.checkout.Actions = nil
	cp := *s.checkout
	return &cp, nil
}

func (s *mutableThreeDSCheckoutService) SetStatus(status string, order *schema.Order) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkout.Status = status
	s.checkout.Actions = nil
	if order != nil {
		s.checkout.Order = order
	}
}

func newThreeDSProfiles(t *testing.T, withAuthExt bool) (*discovery.Profile, *discovery.Profile, *ecdsa.PrivateKey, *ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	merchAP2Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	merchAP2JWK, err := signing.ECDSAPublicKeyToJWK("merch-ap2-1", &merchAP2Priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-ap2-1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	caps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
		}},
		schema.AP2MandateExtensionID: {{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
			Extends: []string{schema.CapabilityCheckoutID},
		}},
	}
	if withAuthExt {
		caps[schema.PaymentAuthenticationExtensionID] = []discovery.CapabilityEntry{{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/2026-08-25/specification/payment-authentication",
			Extends: []string{schema.CapabilityCheckoutID},
		}}
	}

	merchProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: caps,
		},
		Keys: []discovery.SigningKey{merchAP2JWK},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: caps,
		},
		Keys: []discovery.SigningKey{agentJWK},
	}
	return merchProf, agentProf, merchAP2Priv, agentPriv, userPriv
}

func TestCompleteInProgressFreezeAndGetCheckoutReconciliation(t *testing.T) {
	t.Parallel()

	for _, vertical := range []string{"shopping", "lodging", "food"} {
		t.Run(vertical, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				now := time.Now().UTC()
				checkoutExpiresAt := now.Add(10 * time.Minute) // Shorter than 15m cap -> Reserve should receive 10m.

				merchProf, agentProf, merchPriv, _, userPriv := newThreeDSProfiles(t, true)
				userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				redemption := &recordingRedemptionStore{
					inner: ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(time.Now)),
				}
				svc := &mutableThreeDSCheckoutService{
					checkout: &schema.Checkout{
						ID:        "chk_3ds_" + vertical + "_0123456789abcdef",
						Status:    "ready_for_complete",
						Currency:  "USD",
						ExpiresAt: checkoutExpiresAt.Format(time.RFC3339),
						LineItems: []schema.LineItem{{
							ID: "li_1",
							Item: schema.ItemRef{
								ID:    "sku_" + vertical,
								Title: vertical + " item",
								Price: 5000,
							},
							Quantity: 1,
							Totals:   []schema.Total{{Type: "total", Amount: 5000}},
						}},
						Totals: []schema.Total{{Type: "total", Amount: 5000}},
					},
				}

				sessStore := transport.NewMemoryCheckoutSessionStore(0, 0, time.Now)
				idemStore := transport.NewMemoryIdempotencyStore(0, time.Now)
				receiptSigner, err := vdc.NewCachedPublicKeySigner(merchPriv)
				if err != nil {
					t.Fatal(err)
				}

				wrappedSvc, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
					TenantID:             "https://merchant.example",
					MerchantSigner:       merchPriv,
					MerchantKeyID:        "merch-ap2-1",
					MerchantProfile:      merchProf,
					CheckoutSessionStore: sessStore,
					RedemptionStore:      redemption,
					ExpectedMerchantID:   "https://merchant.example",
					ExpectedAudience:     "https://merchant.example",
					VerifyOptions: verify.ChainVerifyOptions{
						Clock: time.Now,
					},
					ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
						return userJWK, nil, nil
					},
					IssueReceipts: func(_ context.Context, _ []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
						chkRcpt, rErr := receipt.SignCheckoutReceipt(receiptSigner, receipt.CheckoutReceipt{
							Status:    receipt.StatusSuccess,
							ISS:       "https://merchant.example",
							IAT:       time.Now().Unix(),
							Reference: summary.ClosedCheckoutReference,
							OrderID:   "ord_" + vertical,
						}, receipt.WithKeyID("merch-ap2-1"))
						return chkRcpt, "", rErr
					},
				})
				if err != nil {
					t.Fatal(err)
				}

				eng := transport.NewServiceWrapperFromHandlers(
					transport.Handlers{Checkout: wrappedSvc},
					transport.WithMerchantURL("https://merchant.example"),
					transport.WithServerProfiles(merchProf),
					transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
						return agentProf, nil
					}),
					transport.WithCheckoutSessionStore(sessStore),
					transport.WithIdempotencyStore(idemStore),
					transport.WithSpecRegistry(spec.DefaultRegistry()),
					transport.WithWireValidationMode(transport.WireValidationStrict),
					transport.WithClock(time.Now),
				).Engine()

				agentMeta := func(idemKey string) transport.RequestMeta {
					return transport.RequestMeta{
						Transport:       transport.TransportREST,
						AgentProfileURL: "https://agent.example/.well-known/ucp",
						IdempotencyKey:  idemKey,
					}
				}

				// 1. CreateCheckout -> AP2 merchant_authorization is signed.
				createRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation:  transport.OpCreateCheckout,
					RawRequest: []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_` + vertical + `"},"quantity":1}]}`),
					Meta:       agentMeta("idem-create-" + vertical),
				})
				if err != nil {
					t.Fatalf("CreateCheckout: %v", err)
				}
				if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchPriv.PublicKey, createRes.RawBody); err != nil {
					t.Fatalf("VerifyMerchantAuthorizationRaw(create): %v", err)
				}

				// 2. Mint CheckoutMandate bound to exact checkout JSON & invoke CompleteCheckout -> complete_in_progress.
				nowUnix := time.Now().Unix()
				cmTok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
					RawCheckout:       createRes.RawBody,
					MerchantPublicKey: &merchPriv.PublicKey,
					HolderSigner:      userPriv,
					Audience:          "https://merchant.example",
					Nonce:             svc.checkout.ID,
					IssuedAt:          nowUnix,
					ExpiresAt:         nowUnix + 300,
				})
				if err != nil {
					t.Fatalf("MintUCPCheckoutMandate: %v", err)
				}
				compBody, _ := json.Marshal(map[string]any{
					"ap2": map[string]any{
						"checkout_mandate": cmTok,
					},
				})

				compRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation:  transport.OpCompleteCheckout,
					ResourceID: svc.checkout.ID,
					RawRequest: compBody,
					Meta:       agentMeta("idem-comp-1"),
				})
				if err != nil {
					t.Fatalf("CompleteCheckout: %v", err)
				}

				var chkResp schema.Checkout
				if err := json.Unmarshal(compRes.RawBody, &chkResp); err != nil {
					t.Fatal(err)
				}
				if chkResp.Status != "complete_in_progress" {
					t.Fatalf("status = %q, want complete_in_progress", chkResp.Status)
				}
				if len(chkResp.Actions[payment.ActionThreeDSChallenge]) != 1 {
					t.Fatalf("expected 1 3DS challenge action, got %+v", chkResp.Actions)
				}
				if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchPriv.PublicKey, compRes.RawBody); err != nil {
					t.Fatalf("VerifyMerchantAuthorizationRaw(complete_in_progress): %v", err)
				}
				if blk, ok, _ := ap2bridge.ExtractAP2BlockFromJSON(compRes.RawBody); ok && blk != nil && (blk.CheckoutReceipt != "" || blk.PaymentReceipt != "") {
					t.Fatalf("expected no receipts while complete_in_progress, got %+v", blk)
				}

				// RedemptionLease should be held (not committed or released) with 10m TTL = min(expires_at-now, 15m).
				ttls, commits, releases := redemption.Snapshot()
				if len(ttls) != 1 || ttls[0] != 10*time.Minute || commits != 0 || releases != 0 {
					t.Fatalf("redemption snapshot = ttls:%v commits:%d releases:%d, want [10m], 0, 0", ttls, commits, releases)
				}

				// 3. While complete_in_progress: UpdateCheckout and new-key CompleteCheckout return 409 Conflict.
				if _, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation:  transport.OpUpdateCheckout,
					ResourceID: svc.checkout.ID,
					RawRequest: []byte(`{"currency":"USD"}`),
					Meta:       agentMeta("idem-upd-blocked"),
				}); !errors.Is(err, transport.ErrConflict) {
					t.Fatalf("UpdateCheckout while complete_in_progress err = %v, want ErrConflict", err)
				}
				if _, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation:  transport.OpCompleteCheckout,
					ResourceID: svc.checkout.ID,
					RawRequest: compBody,
					Meta:       agentMeta("idem-comp-2"),
				}); !errors.Is(err, transport.ErrConflict) {
					t.Fatalf("new CompleteCheckout while complete_in_progress err = %v, want ErrConflict", err)
				}
				if svc.updateCnt != 0 || svc.completeCnt != 1 {
					t.Fatalf("service mutation counts = update:%d complete:%d, want 0, 1", svc.updateCnt, svc.completeCnt)
				}

				// 4. Same Idempotency-Key + identical request replays cached complete_in_progress response.
				replayRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation:  transport.OpCompleteCheckout,
					ResourceID: svc.checkout.ID,
					RawRequest: compBody,
					Meta:       agentMeta("idem-comp-1"),
				})
				if err != nil {
					t.Fatalf("idempotent CompleteCheckout replay: %v", err)
				}
				if string(replayRes.RawBody) != string(compRes.RawBody) || svc.completeCnt != 1 {
					t.Fatalf("expected identical cached replay without calling service")
				}

				// 5. Out-of-band 3DS resolution transitions status -> completed; GetCheckout commits lease + issues receipt.
				svc.SetStatus("completed", &schema.Order{
					ID:           "ord_" + vertical,
					CheckoutID:   svc.checkout.ID,
					PermalinkURL: "https://merchant.example/orders/ord_" + vertical,
					Status:       "confirmed",
					Currency:     "USD",
					LineItems:    []schema.OrderLineItem{},
					Totals:       []schema.Total{{Type: "total", Amount: 5000}},
				})
				getRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation:  transport.OpGetCheckout,
					ResourceID: svc.checkout.ID,
					Meta:       agentMeta(""),
				})
				if err != nil {
					t.Fatalf("GetCheckout reconciliation: %v", err)
				}
				if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchPriv.PublicKey, getRes.RawBody); err != nil {
					t.Fatalf("VerifyMerchantAuthorizationRaw(completed GetCheckout): %v", err)
				}
				blk, ok, err := ap2bridge.ExtractAP2BlockFromJSON(getRes.RawBody)
				if err != nil || !ok || blk == nil || blk.CheckoutReceipt == "" {
					t.Fatalf("expected CheckoutReceipt on reconciled GetCheckout, got blk=%+v err=%v", blk, err)
				}
				if _, err := receipt.VerifyCheckoutReceipt(&merchPriv.PublicKey, blk.CheckoutReceipt, ""); err != nil {
					t.Fatalf("VerifyCheckoutReceipt: %v", err)
				}
				_, commits, releases = redemption.Snapshot()
				if commits != 1 || releases != 0 {
					t.Fatalf("after GetCheckout completed: commits=%d releases=%d, want 1, 0", commits, releases)
				}
			})
		})
	}
}

func TestCompleteInProgressReleaseOnIncompleteAndTTL15mCapAndUnnegotiatedActionsStrip(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		now := time.Now().UTC()

		// Notice withAuthExt = false: payment.authentication is NOT negotiated!
		// Actions returned by the backend service must be stripped BEFORE merchant_authorization signing.
		merchProf, agentProf, merchPriv, _, userPriv := newThreeDSProfiles(t, false)
		userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}

		redemption := &recordingRedemptionStore{
			inner: ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(time.Now)),
		}
		svc := &mutableThreeDSCheckoutService{
			checkout: &schema.Checkout{
				ID:        "chk_3ds_release_0123456789abcdef",
				Status:    "ready_for_complete",
				Currency:  "USD",
				ExpiresAt: now.Add(2 * time.Hour).Format(time.RFC3339), // Exceeds 15m -> capped at 15m.
				LineItems: []schema.LineItem{{
					ID:       "li_1",
					Item:     schema.ItemRef{ID: "sku_card", Title: "Card Item", Price: 3200},
					Quantity: 1,
					Totals:   []schema.Total{{Type: "total", Amount: 3200}},
				}},
				Totals: []schema.Total{{Type: "total", Amount: 3200}},
			},
		}

		sessStore := transport.NewMemoryCheckoutSessionStore(0, 0, time.Now)
		wrappedSvc, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
			TenantID:             "https://merchant.example",
			MerchantSigner:       merchPriv,
			MerchantKeyID:        "merch-ap2-1",
			MerchantProfile:      merchProf,
			CheckoutSessionStore: sessStore,
			RedemptionStore:      redemption,
			ExpectedMerchantID:   "https://merchant.example",
			ExpectedAudience:     "https://merchant.example",
			VerifyOptions:        verify.ChainVerifyOptions{Clock: time.Now},
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, nil, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		eng := transport.NewServiceWrapperFromHandlers(
			transport.Handlers{Checkout: wrappedSvc},
			transport.WithMerchantURL("https://merchant.example"),
			transport.WithServerProfiles(merchProf),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
			transport.WithCheckoutSessionStore(sessStore),
			transport.WithSpecRegistry(spec.DefaultRegistry()),
			transport.WithWireValidationMode(transport.WireValidationStrict),
			transport.WithClock(time.Now),
		).Engine()

		meta := transport.RequestMeta{
			Transport:       transport.TransportREST,
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		}
		createRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpCreateCheckout,
			RawRequest: []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_card"},"quantity":1}]}`),
			Meta:       meta,
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}

		nowUnix := time.Now().Unix()
		cmTok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
			RawCheckout:       createRes.RawBody,
			MerchantPublicKey: &merchPriv.PublicKey,
			HolderSigner:      userPriv,
			Audience:          "https://merchant.example",
			Nonce:             svc.checkout.ID,
			IssuedAt:          nowUnix,
			ExpiresAt:         nowUnix + 300,
		})
		if err != nil {
			t.Fatal(err)
		}
		compBody, _ := json.Marshal(map[string]any{"ap2": map[string]any{"checkout_mandate": cmTok}})
		compRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: svc.checkout.ID,
			RawRequest: compBody,
			Meta:       meta,
		})
		if err != nil {
			t.Fatalf("CompleteCheckout: %v", err)
		}
		top, err := schema.ParseTopLevelEnvelope(compRes.RawBody)
		if err != nil {
			t.Fatal(err)
		}
		if _, hasActions := top["actions"]; hasActions {
			t.Fatalf("expected unnegotiated actions field stripped, got body: %s", compRes.RawBody)
		}
		if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchPriv.PublicKey, compRes.RawBody); err != nil {
			t.Fatalf("VerifyMerchantAuthorizationRaw after stripping actions: %v", err)
		}
		ttls, commits, releases := redemption.Snapshot()
		if len(ttls) != 1 || ttls[0] != 15*time.Minute || commits != 0 || releases != 0 {
			t.Fatalf("TTL cap check failed: ttls=%v commits=%d releases=%d, want [15m], 0, 0", ttls, commits, releases)
		}

		// Out-of-band 3DS failure transitions status -> incomplete; GetCheckout releases lease and unfreezes updates.
		svc.SetStatus("incomplete", nil)
		if _, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: svc.checkout.ID,
			Meta:       meta,
		}); err != nil {
			t.Fatalf("GetCheckout after 3DS failure: %v", err)
		}
		_, commits, releases = redemption.Snapshot()
		if commits != 0 || releases != 1 {
			t.Fatalf("after incomplete GetCheckout: commits=%d releases=%d, want 0, 1", commits, releases)
		}
		if _, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpUpdateCheckout,
			ResourceID: svc.checkout.ID,
			RawRequest: []byte(`{"currency":"USD"}`),
			Meta:       meta,
		}); err != nil {
			t.Fatalf("UpdateCheckout after incomplete unfreeze: %v", err)
		}
	})
}

type rawEnvHandlerFunc func(context.Context, *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f rawEnvHandlerFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}

func TestWrapEnvelopeHandlerCompleteInProgressLifecycle(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	merchProf, _, merchPriv, _, userPriv := newThreeDSProfiles(t, true)
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	redemption := &recordingRedemptionStore{
		inner: ap2bridge.NewRedemptionGuard(),
	}
	sessStore := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
	receiptSigner, err := vdc.NewCachedPublicKeySigner(merchPriv)
	if err != nil {
		t.Fatal(err)
	}

	status := "ready_for_complete"
	next := rawEnvHandlerFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		switch env.Operation {
		case transport.OpCreateCheckout, transport.OpUpdateCheckout:
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    json.RawMessage(`{"id":"chk_raw_3ds_0123456789abcdef","status":"` + status + `","currency":"USD","line_items":[],"totals":[{"type":"total","amount":2500}]}`),
			}, nil
		case transport.OpCompleteCheckout:
			status = "complete_in_progress"
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"id":"chk_raw_3ds_0123456789abcdef","status":"complete_in_progress","currency":"USD","line_items":[],"totals":[{"type":"total","amount":2500}],"actions":{"dev.ucp.common.payment.three_ds_challenge":[{"id":"act_raw_1","config":{"url":"https://acs.bank.example/c","payment_instrument_id":"pi_1"}}]}}`),
			}, nil
		case transport.OpGetCheckout:
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(`{"id":"chk_raw_3ds_0123456789abcdef","status":"` + status + `","currency":"USD","line_items":[],"totals":[{"type":"total","amount":2500}]}`),
			}, nil
		default:
			return nil, transport.ErrNotFound
		}
	})

	wrapped, err := ap2bridge.WrapEnvelopeHandler(next, ap2bridge.CheckoutMiddlewareConfig{
		TenantID:             "https://merchant.example",
		MerchantSigner:       merchPriv,
		MerchantKeyID:        "merch-ap2-1",
		MerchantProfile:      merchProf,
		CheckoutSessionStore: sessStore,
		RedemptionStore:      redemption,
		ExpectedMerchantID:   "https://merchant.example",
		ExpectedAudience:     "https://merchant.example",
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, nil, nil
		},
		IssueReceipts: func(_ context.Context, _ []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			chkRcpt, rErr := receipt.SignCheckoutReceipt(receiptSigner, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       "https://merchant.example",
				IAT:       time.Now().Unix(),
				Reference: summary.ClosedCheckoutReference,
				OrderID:   "ord_raw_1",
			}, receipt.WithKeyID("merch-ap2-1"))
			return chkRcpt, "", rErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := transport.NewEnvelopeEngine(
		wrapped,
		transport.WithMerchantURL("https://merchant.example"),
		transport.WithServerProfiles(merchProf),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return merchProf, nil
		}),
		transport.WithCheckoutSessionStore(sessStore),
		transport.WithSpecRegistry(spec.DefaultRegistry()),
		transport.WithWireValidationMode(transport.WireValidationStrict),
	)

	meta := transport.RequestMeta{
		Transport:       transport.TransportREST,
		AgentProfileURL: "https://agent.example/.well-known/ucp",
	}
	createRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpCreateCheckout,
		RawRequest: []byte(`{"currency":"USD"}`),
		Meta:       meta,
	})
	if err != nil {
		t.Fatalf("raw CreateCheckout: %v", err)
	}

	nowUnix := time.Now().Unix()
	cmTok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       createRes.RawBody,
		MerchantPublicKey: &merchPriv.PublicKey,
		HolderSigner:      userPriv,
		Audience:          "https://merchant.example",
		Nonce:             "chk_raw_3ds_0123456789abcdef",
		IssuedAt:          nowUnix,
		ExpiresAt:         nowUnix + 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	compBody, _ := json.Marshal(map[string]any{"ap2": map[string]any{"checkout_mandate": cmTok}})
	if _, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_raw_3ds_0123456789abcdef",
		RawRequest: compBody,
		Meta:       meta,
	}); err != nil {
		t.Fatalf("raw CompleteCheckout: %v", err)
	}

	status = "completed"
	getRes, err := eng.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpGetCheckout,
		ResourceID: "chk_raw_3ds_0123456789abcdef",
		Meta:       meta,
	})
	if err != nil {
		t.Fatalf("raw GetCheckout: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchPriv.PublicKey, getRes.RawBody); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(raw GetCheckout): %v", err)
	}
	blk, ok, _ := ap2bridge.ExtractAP2BlockFromJSON(getRes.RawBody)
	if !ok || blk == nil || blk.CheckoutReceipt == "" {
		t.Fatalf("expected CheckoutReceipt on raw GetCheckout, got %+v", blk)
	}
	_, commits, releases := redemption.Snapshot()
	if commits != 1 || releases != 0 {
		t.Fatalf("raw commits=%d releases=%d, want 1, 0", commits, releases)
	}
}
