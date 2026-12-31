package ap2bridge_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func buildBenchRawCheckout(nItems int) []byte {
	items := make([]map[string]any, nItems)
	subtotal := int64(0)
	for i := range nItems {
		price := int64(1000 + (i%5)*250)
		subtotal += price
		items[i] = map[string]any{
			"id":       fmt.Sprintf("li_%03d", i),
			"quantity": 1,
			"item": map[string]any{
				"id":    fmt.Sprintf("sku_%03d", i),
				"title": fmt.Sprintf("Menu Item %03d with description", i),
				"price": price,
			},
			"totals": []map[string]any{
				{"type": "subtotal", "amount": price},
				{"type": "total", "amount": price},
			},
		}
	}
	tip := int64(500)
	payload := map[string]any{
		"id":         "chk_bench_0123456789abcdef",
		"status":     "ready_for_complete",
		"currency":   "USD",
		"line_items": items,
		"totals": []map[string]any{
			{"type": "subtotal", "amount": subtotal},
			{"type": "tip", "amount": tip},
			{"type": "total", "amount": subtotal + tip},
		},
		"dev.ucp.food.tip": map[string]any{
			"mode":          "custom",
			"custom_amount": tip,
			"currency":      "USD",
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return raw
}

func BenchmarkSignCheckoutRaw(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{10, 50, 100} {
		raw := buildBenchRawCheckout(n)
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := ap2bridge.SignCheckoutRaw(priv, raw, ap2bridge.WithKeyID("merch-1")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkMintUCPCheckoutMandate(b *testing.B) {
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{10, 50, 100} {
		raw := buildBenchRawCheckout(n)
		signed, _, err := ap2bridge.SignCheckoutRaw(merchPriv, raw, ap2bridge.WithKeyID("merch-1"))
		if err != nil {
			b.Fatal(err)
		}
		ctx := b.Context()
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
					RawCheckout:       signed,
					MerchantPublicKey: &merchPriv.PublicKey,
					HolderSigner:      holderPriv,
					IssuerKeyID:       "issuer-1",
					HolderKeyID:       "holder-1",
					Audience:          "https://merchant.example",
					Nonce:             "nonce-bench-123456",
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSignAndVerifyCheckout(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	chk := &schema.Checkout{
		ID:       "chk_bench_0123456789abcdef",
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 2500}},
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Quantity: 1,
			Item:     schema.ItemRef{ID: "sku_1", Title: "Widget", Price: 2500},
		}},
	}
	if _, err := ap2bridge.SignCheckout(priv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ap2bridge.SignCheckout(priv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
			b.Fatal(err)
		}
		if _, err := ap2bridge.VerifyMerchantAuthorization(&priv.PublicKey, chk); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCanonicalCheckoutWithoutAP2(b *testing.B) {
	raw, err := json.Marshal(map[string]any{
		"id":       "chk_bench_1",
		"status":   "ready_for_complete",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 1999}},
		"ap2":      map[string]any{"merchant_authorization": "hdr..sig"},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ap2bridge.CanonicalCheckoutWithoutAP2(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyCompletionRawPayload(b *testing.B) {
	fx := newAutonomousBridgeFixture(b, 25000)
	chk, req := fx.buildClosedCompletion(b, "chk_bench_raw", "jti_cc_bench", "jti_cp_bench", 14500)
	digest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		b.Fatalf("CheckoutDigest: %v", err)
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		b.Fatalf("Marshal CompleteCheckoutRequest: %v", err)
	}

	baseInput := ap2bridge.CompletionInput{
		PreviousSession:               fx.session,
		CurrentSession:                fx.session,
		ExpectedCheckoutDigest:        digest,
		ExpectedTotal:                 &mandate.Amount{Amount: 14500, Currency: "USD"},
		ExpectedSKUs:                  []string{"SKU-1"},
		UserPublicKey:                 fx.userJWK,
		AgentPublicKey:                fx.agentJWK,
		MerchantPublicKey:             &fx.merchantPriv.PublicKey,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		ExpectedNonce:                 chk.ID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
	}

	b.Run("RawPayload_NoStruct", func(b *testing.B) {
		in := baseInput
		in.CompleteRequestPayload = reqBytes
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			if _, err := ap2bridge.VerifyCompletion(ctx, in); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("TypedStruct_NoRaw", func(b *testing.B) {
		in := baseInput
		in.CompleteRequest = req
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			if _, err := ap2bridge.VerifyCompletion(ctx, in); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerifyMerchantAuthorizationWithProfile(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	jwk, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	prof := &discovery.Profile{
		Keys: []discovery.SigningKey{
			{Kty: jwk.Kty, Crv: jwk.Crv, X: jwk.X, Y: jwk.Y, Kid: "merch-1", Use: "sig", Alg: "ES256"},
		},
	}
	raw := buildBenchRawCheckout(10)
	signed, _, err := ap2bridge.SignCheckoutRaw(priv, raw, ap2bridge.WithKeyID("merch-1"))
	if err != nil {
		b.Fatal(err)
	}
	// Warm the JWK parse cache.
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(nil, signed, ap2bridge.WithProfile(prof)); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(nil, signed, ap2bridge.WithProfile(prof)); err != nil {
			b.Fatal(err)
		}
	}
}

type delayedStaticSessionStore struct {
	rec         transport.CheckoutSessionRecord
	getDelay    time.Duration
	deleteDelay time.Duration
}

func (s *delayedStaticSessionStore) Get(ctx context.Context, _ transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	if err := sleepWithContext(ctx, s.getDelay); err != nil {
		return transport.CheckoutSessionRecord{}, false, err
	}
	return s.rec, true, nil
}

func (s *delayedStaticSessionStore) UpsertAndLock(_ context.Context, _ transport.SessionKey, _ transport.CheckoutSessionRecord) error {
	return nil
}

func (s *delayedStaticSessionStore) Delete(ctx context.Context, _ transport.SessionKey) error {
	return sleepWithContext(ctx, s.deleteDelay)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func BenchmarkCompletionWithSimulatedRPCDelays(b *testing.B) {
	const rpcDelay = 2 * time.Millisecond

	fx := newAutonomousBridgeFixture(b, 50000)
	chk, req := fx.buildClosedCompletion(b, "chk_bench_rpc", "jti_cc_rpc", "jti_cp_rpc", 14500)
	digest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		b.Fatalf("CheckoutDigest: %v", err)
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		b.Fatalf("Marshal CompleteCheckoutRequest: %v", err)
	}

	completedChk := &schema.Checkout{
		UCP:      &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "sess_chk_bench_rpc"},
		ID:       chk.ID,
		Status:   "completed",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso", Price: 14500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 14500}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 14500}},
	}
	completedBytes, err := json.Marshal(completedChk)
	if err != nil {
		b.Fatalf("Marshal completed checkout: %v", err)
	}

	store := &delayedStaticSessionStore{
		rec: transport.CheckoutSessionRecord{
			Session:          fx.session,
			AP2Locked:        true,
			Status:           "ready_for_complete",
			CheckoutHash:     digest,
			TotalAmount:      14500,
			AuthorizedAmount: 14500,
			Currency:         "USD",
			LineItemSKUs:     []string{"SKU-1"},
			ExpiresAt:        fx.now.Add(time.Hour),
		},
		getDelay:    rpcDelay,
		deleteDelay: rpcDelay,
	}

	cfg := ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                fx.merchantPriv,
		MerchantKeyID:                 "merch-1",
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		CheckoutSessionStore:          store,
		RedemptionStore:               benchNopRedemptionStore{},
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(time.Minute) },
		},
		ResolveTrustAnchors: func(ctx context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			if err := sleepWithContext(ctx, rpcDelay); err != nil {
				return nil, nil, err
			}
			return fx.userJWK, fx.agentJWK, nil
		},
		IssueReceipts: func(ctx context.Context, _ []byte, _ *ap2bridge.VerifiedSummary) (string, string, error) {
			if err := sleepWithContext(ctx, rpcDelay); err != nil {
				return "", "", err
			}
			return "", "", nil
		},
	}

	b.Run("WrapCheckoutService_CompleteCheckout", func(b *testing.B) {
		svc := &funcCheckoutService{
			completeFn: func(_ context.Context, _ string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
				cp := *completedChk
				return &cp, nil
			},
		}
		wrapped, err := ap2bridge.WrapCheckoutService(svc, cfg)
		if err != nil {
			b.Fatalf("WrapCheckoutService: %v", err)
		}
		ctx := transport.ContextWithCall(b.Context(), &transport.CallContext{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
		})
		b.ReportAllocs()
		for b.Loop() {
			if _, err := wrapped.CompleteCheckout(ctx, chk.ID, req); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("WrapEnvelopeHandler_OpCompleteCheckout", func(b *testing.B) {
		next := &funcEnvelopeHandler{
			fn: func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    completedBytes,
				}, nil
			},
		}
		wrapped, err := ap2bridge.WrapEnvelopeHandler(next, cfg)
		if err != nil {
			b.Fatalf("WrapEnvelopeHandler: %v", err)
		}
		ctx := b.Context()
		env := &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			Session:    fx.session,
			Meta:       transport.RequestMeta{Operation: transport.OpCompleteCheckout, ResourceID: chk.ID},
			RawRequest: reqBytes,
		}
		b.ReportAllocs()
		for b.Loop() {
			if _, err := wrapped.HandleEnvelope(ctx, env); err != nil {
				b.Fatal(err)
			}
		}
	})
}
