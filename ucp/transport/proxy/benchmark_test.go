package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/proxy"
)

func BenchmarkRESTProxyGetCheckout(b *testing.B) {
	respBody := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD","totals":[{"type":"total","amount":1999}]}`)
	rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/json"}},
			Body:          io.NopCloser(bytes.NewReader(respBody)),
			ContentLength: int64(len(respBody)),
			Request:       req,
		}, nil
	})
	h, err := proxy.NewRESTProxyHandler(
		"https://upstream.example/ucp",
		proxy.WithRoundTripper(rt),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "https://proxy.example/checkout-sessions/chk_1", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}

type benchEnvelopeFunc func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f benchEnvelopeFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}

func BenchmarkEnvelopeEngineAP2CreateCheckout(b *testing.B) {
	_, merchantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return fixedNow }
	expiresAt := fixedNow.Add(30 * time.Minute).Format(time.RFC3339)
	rawBody := json.RawMessage(`{
		"id": "chk_bench_ap2",
		"status": "ready_for_complete",
		"currency": "USD",
		"expires_at": "` + expiresAt + `",
		"line_items": [
			{"id": "li_1", "item": {"id": "SKU-COFFEE-1", "title": "Single Origin Espresso Beans 1kg", "price": 2500}, "quantity": 2, "totals": [{"type": "total", "amount": 5000}]},
			{"id": "li_2", "item": {"id": "SKU-GRINDER-2", "title": "Conical Burr Coffee Grinder", "price": 12000}, "quantity": 1, "totals": [{"type": "total", "amount": 12000}]},
			{"id": "li_3", "item": {"id": "SKU-FILTERS-3", "title": "Unbleached Paper Filters (100ct)", "price": 500}, "quantity": 3, "totals": [{"type": "total", "amount": 1500}]}
		],
		"totals": [
			{"type": "subtotal", "amount": 18500},
			{"type": "discount", "amount": -1500},
			{"type": "shipping", "amount": 800},
			{"type": "tax", "amount": 1424},
			{"type": "total", "amount": 19224}
		]
	}`)

	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(P256): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-bench-k1", &agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout"}},
				ap2bridge.ExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/ap2",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
			},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	runBench := func(b *testing.B, deferPersist, clearMeta bool) {
		store := transport.NewMemoryCheckoutSessionStore(1024, 10*time.Minute, clock)
		backend := benchEnvelopeFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return &transport.RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    slices.Clone(rawBody),
			}, nil
		})
		wrapped, err := ap2bridge.WrapEnvelopeHandler(backend, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                  merchantPriv,
			MerchantKeyID:                   "merch-bench-1",
			ExpectedMerchantID:              "https://merchant.example",
			TenantID:                        "https://merchant.example",
			CheckoutSessionStore:            store,
			DeferEnvelopeSessionPersistence: deferPersist,
			VerifyOptions:                   verify.ChainVerifyOptions{Clock: clock},
		})
		if err != nil {
			b.Fatalf("WrapEnvelopeHandler: %v", err)
		}
		handler := wrapped
		if clearMeta {
			handler = benchEnvelopeFunc(func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				res, err := wrapped.HandleEnvelope(ctx, env)
				if res != nil {
					res.CheckoutMeta = nil
				}
				return res, err
			})
		}
		engine := transport.NewEnvelopeEngine(
			handler,
			transport.WithServerProfiles(prof),
			transport.WithMerchantURL("https://merchant.example"),
			transport.WithCheckoutSessionStore(store),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return prof, nil
			}),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		)

		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			_, err := engine.HandleEnvelope(b.Context(), &transport.OperationEnvelope{
				Operation: transport.OpCreateCheckout,
				Meta: transport.RequestMeta{
					AgentProfileURL: "https://agent.example/.well-known/ucp",
				},
			})
			if err != nil {
				b.Fatalf("HandleEnvelope: %v", err)
			}
		}
	}

	b.Run("BeforeDoubleWriteAndDigest", func(b *testing.B) {
		runBench(b, false, true)
	})
	b.Run("AfterSingleWriterAndDigestHandoff", func(b *testing.B) {
		runBench(b, true, false)
	})
}
