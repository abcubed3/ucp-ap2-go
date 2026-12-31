package ap2bridge_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"sync"
	"testing"
	"time"

	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/ucpcheck"
)

type spyCheckoutSessionStore struct {
	mu      sync.Mutex
	inner   transport.CheckoutSessionStore
	gets    []transport.SessionKey
	upserts []transport.SessionKey
	deletes []transport.SessionKey
}

func newSpyCheckoutSessionStore(clock func() time.Time) *spyCheckoutSessionStore {
	return &spyCheckoutSessionStore{
		inner: transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock),
	}
}

func (s *spyCheckoutSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	s.mu.Lock()
	s.gets = append(s.gets, key)
	s.mu.Unlock()
	return s.inner.Get(ctx, key)
}

func (s *spyCheckoutSessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	s.mu.Lock()
	s.upserts = append(s.upserts, key)
	s.mu.Unlock()
	return s.inner.UpsertAndLock(ctx, key, rec)
}

func (s *spyCheckoutSessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	s.mu.Lock()
	s.deletes = append(s.deletes, key)
	s.mu.Unlock()
	return s.inner.Delete(ctx, key)
}

func newAP2TestSession() *negotiate.NegotiatedSession {
	return &negotiate.NegotiatedSession{
		Version: schema.SpecVersion,
		Capabilities: map[string][]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion}},
			schema.AP2MandateExtensionID: {{Version: schema.SpecVersion}},
		},
		AP2Locked: true,
	}
}

func TestWrapCheckoutServiceNormalizedStaticMerchantKeys(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate merchant key: %v", err)
	}

	cases := []struct {
		name               string
		tenantID           string
		expectedMerchantID string
		wantMerchantKey    string
	}{
		{
			name:               "ExpectedMerchantIDNormalized",
			expectedMerchantID: "  https://Merchant.Example/  ",
			wantMerchantKey:    "https://merchant.example",
		},
		{
			name:               "TenantIDPrecedenceAndNormalized",
			tenantID:           "  https://Tenant-One.Example///  ",
			expectedMerchantID: "https://Merchant.Example/",
			wantMerchantKey:    "https://tenant-one.example",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := newSpyCheckoutSessionStore(clock)
			merchant := ucpcheck.NewMerchant("https://merchant.example", clock)
			wrapped, err := ap2bridge.WrapCheckoutService(merchant, ap2bridge.CheckoutMiddlewareConfig{
				MerchantSigner:       merchPriv,
				MerchantKeyID:        "merch-k1",
				TenantID:             tc.tenantID,
				ExpectedMerchantID:   tc.expectedMerchantID,
				CheckoutSessionStore: store,
				VerifyOptions:        verify.ChainVerifyOptions{Clock: clock},
			})
			if err != nil {
				t.Fatalf("WrapCheckoutService: %v", err)
			}

			// Standalone invocation without CallContext.MerchantID.
			ctx := transport.ContextWithCall(t.Context(), &transport.CallContext{
				Session: newAP2TestSession(),
			})

			chk, err := wrapped.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
				Currency:  "USD",
				LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
			})
			if err != nil {
				t.Fatalf("CreateCheckout: %v", err)
			}

			wantKey := transport.SessionKey{MerchantID: tc.wantMerchantKey, CheckoutID: chk.ID}
			if _, found, err := store.inner.Get(ctx, wantKey); err != nil || !found {
				t.Fatalf("store.Get(%+v) = found:%v err:%v, want found=true", wantKey, found, err)
			}

			if _, err := wrapped.GetCheckout(ctx, chk.ID); err != nil {
				t.Fatalf("GetCheckout: %v", err)
			}
			if _, err := wrapped.CancelCheckout(ctx, chk.ID); err != nil {
				t.Fatalf("CancelCheckout: %v", err)
			}

			if _, found, err := store.inner.Get(ctx, wantKey); err != nil || found {
				t.Fatalf("expected session deleted under %+v, got found=%v err=%v", wantKey, found, err)
			}
			for _, k := range store.upserts {
				if k != wantKey {
					t.Fatalf("unexpected upsert key %+v, want %+v", k, wantKey)
				}
			}
			if len(store.gets) == 0 || store.gets[0] != wantKey {
				t.Fatalf("expected first Get key %+v, got %+v", wantKey, store.gets)
			}
			if len(store.deletes) == 0 || store.deletes[0] != wantKey {
				t.Fatalf("expected first Delete key %+v, got %+v", wantKey, store.deletes)
			}
		})
	}
}

type stubEnvelopeHandler struct {
	fn func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)
}

func (h stubEnvelopeHandler) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return h.fn(ctx, env)
}

func TestWrapEnvelopeHandlerMerchantKeys(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate merchant key: %v", err)
	}

	makeBackend := func(checkoutID string) transport.EnvelopeHandler {
		return stubEnvelopeHandler{
			fn: func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				switch env.Operation {
				case transport.OpCancelCheckout:
					return &transport.RawCallResult{
						StatusCode: http.StatusOK,
						RawBody:    []byte(`{"id":"` + checkoutID + `","status":"canceled","currency":"USD","line_items":[],"totals":[{"type":"total","amount":2000}]}`),
					}, nil
				default:
					return &transport.RawCallResult{
						StatusCode: http.StatusOK,
						RawBody:    []byte(`{"id":"` + checkoutID + `","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":2000}]}`),
					}, nil
				}
			},
		}
	}

	t.Run("StandaloneNormalizedStaticConfig", func(t *testing.T) {
		t.Parallel()

		store := newSpyCheckoutSessionStore(clock)
		wrapped, err := ap2bridge.WrapEnvelopeHandler(makeBackend("chk_env_static"), ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:       merchPriv,
			MerchantKeyID:        "merch-k1",
			ExpectedMerchantID:   "  https://Merchant.Example/  ",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: clock},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		session := newAP2TestSession()
		if _, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		}); err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		if _, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: "chk_env_static",
			Session:    session,
		}); err != nil {
			t.Fatalf("GetCheckout: %v", err)
		}
		if _, err := wrapped.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
			Operation:  transport.OpCancelCheckout,
			ResourceID: "chk_env_static",
			Session:    session,
		}); err != nil {
			t.Fatalf("CancelCheckout: %v", err)
		}

		wantKey := transport.SessionKey{MerchantID: "https://merchant.example", CheckoutID: "chk_env_static"}
		for _, k := range append(append(store.gets, store.upserts...), store.deletes...) {
			if k != wantKey {
				t.Fatalf("unexpected store key %+v, want only %+v", k, wantKey)
			}
		}
		if _, found, err := store.inner.Get(t.Context(), wantKey); err != nil || found {
			t.Fatalf("expected session deleted, got found=%v err=%v", found, err)
		}
	})

	t.Run("CallContextMerchantIDDoesNotProbeOrDeleteEmptyOrStaticKeys", func(t *testing.T) {
		t.Parallel()

		store := newSpyCheckoutSessionStore(clock)
		// Pre-populate an empty-MerchantID sentinel record to verify it is never probed or deleted.
		emptyKey := transport.SessionKey{MerchantID: "", CheckoutID: "chk_shared"}
		if err := store.inner.UpsertAndLock(t.Context(), emptyKey, transport.CheckoutSessionRecord{
			Session:      newAP2TestSession(),
			AP2Locked:    true,
			CheckoutHash: "sentinel-empty-hash",
			Currency:     "USD",
			ExpiresAt:    now.Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("seed empty key: %v", err)
		}

		wrapped, err := ap2bridge.WrapEnvelopeHandler(makeBackend("chk_shared"), ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:       merchPriv,
			MerchantKeyID:        "merch-k1",
			CheckoutSessionStore: store,
			VerifyOptions:        verify.ChainVerifyOptions{Clock: clock},
		})
		if err != nil {
			t.Fatalf("WrapEnvelopeHandler: %v", err)
		}

		session := newAP2TestSession()
		ctx := transport.ContextWithCall(t.Context(), &transport.CallContext{
			MerchantID: "  https://Tenant-A.Example/  ",
			Session:    session,
		})

		if _, err := wrapped.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Session:   session,
		}); err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		if _, err := wrapped.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: "chk_shared",
			Session:    session,
		}); err != nil {
			t.Fatalf("GetCheckout: %v", err)
		}
		if _, err := wrapped.HandleEnvelope(ctx, &transport.OperationEnvelope{
			Operation:  transport.OpCancelCheckout,
			ResourceID: "chk_shared",
			Session:    session,
		}); err != nil {
			t.Fatalf("CancelCheckout: %v", err)
		}

		wantKey := transport.SessionKey{MerchantID: "https://tenant-a.example", CheckoutID: "chk_shared"}
		for _, k := range append(append(store.gets, store.upserts...), store.deletes...) {
			if k != wantKey {
				t.Fatalf("unexpected store key %+v (empty or static key probed/deleted), want only %+v", k, wantKey)
			}
		}

		// Sentinel record under empty MerchantID must remain untouched.
		if rec, found, err := store.inner.Get(t.Context(), emptyKey); err != nil || !found || rec.CheckoutHash != "sentinel-empty-hash" {
			t.Fatalf("empty-MerchantID sentinel record was altered or deleted: found=%v err=%v rec=%+v", found, err, rec)
		}
	})
}
