package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type checkoutSvc struct {
	gotReqID string
	gotReq   *schema.CreateCheckoutRequest
}

func (s *checkoutSvc) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.gotReqID = transport.RequestIDFromContext(ctx)
	s.gotReq = req
	return &schema.Checkout{
		ID:       "chk_proxy_p15",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: req.LineItems[0].Item.ID, Title: "Proxy Item", Price: 2500},
			Quantity: req.LineItems[0].Quantity,
			Totals:   []schema.Total{{Type: "subtotal", Amount: 2500 * req.LineItems[0].Quantity}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 2500 * req.LineItems[0].Quantity}},
		Extensions: map[string]json.RawMessage{
			"com.merchant.raw": json.RawMessage(`{"keep":1.000}`),
		},
	}, nil
}

func (s *checkoutSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *checkoutSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *checkoutSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *checkoutSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func TestProxyResponseSigningAfterAP2AndLegacyDownconvert(t *testing.T) {
	respPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(resp): %v", err)
	}
	ap2Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(ap2): %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Eagerly reject Ed25519 signer for proxy RFC 9421 response signing.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := proxy.NewRESTProxyHandler(
		"https://backend.example",
		proxy.WithSignResponses(signing.SignOptions{KeyID: "ed-k1", Signer: edPriv}),
	); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewRESTProxyHandler(Ed25519 response signer) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Canonical 2026-08-25 upstream REST service (completely unaware of 2026-01-11!).
	upstreamSvc := &checkoutSvc{}
	profCanonical, err := transport.BuildMerchantProfile(
		"https://backend.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: upstreamSvc},
		transport.WithProfileRESTEndpoint("https://backend.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(canonical): %v", err)
	}
	upstreamREST := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: upstreamSvc},
		rest.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return profCanonical, nil
			}),
		),
	)

	// Upstream wrapper injecting stale ETag / Content-Digest / Signature headers to prove proxy strips them before re-signing.
	var upstreamObservedVer string
	upstreamRT := rtFunc(func(r *http.Request) (*http.Response, error) {
		upstreamObservedVer = r.Header.Get(transport.HeaderNegotiatedVersion)
		rec := httptest.NewRecorder()
		upstreamREST.ServeHTTP(rec, r)
		resp := rec.Result()
		resp.Header.Set("ETag", `"stale-upstream-etag"`)
		resp.Header.Set("Content-Digest", "sha-256=:STALE:")
		resp.Header.Set("Signature", "sig1=:STALE:")
		resp.Header.Set("Signature-Input", `sig1=("@status")`)
		return resp, nil
	})

	ap2Ext := map[string][]discovery.CapabilityEntry{
		schema.AP2MandateExtensionID: {{
			Version: legacy.Version20260111,
			Spec:    "https://ucp.dev/2026-01-11/specification/ap2_mandate",
			Extends: []string{schema.CapabilityCheckoutID},
		}},
	}
	ap2JWK, err := signing.ECDSAPublicKeyToJWK("ap2-merchant-k1", &ap2Priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	profLegacy, err := transport.BuildMerchantProfile(
		"https://edge.example",
		legacy.Version20260111,
		transport.Handlers{Checkout: upstreamSvc},
		transport.WithProfileRESTEndpoint("https://edge.example/ucp"),
		transport.WithProfileSigningKeys(ap2JWK),
		transport.WithProfileExtensions(ap2Ext),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(legacy): %v", err)
	}

	proxyHandler, err := proxy.NewRESTProxyHandler(
		"https://backend.example",
		proxy.WithRoundTripper(upstreamRT),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithLegacyCodecs(),
		proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner: ap2Priv,
			MerchantKeyID:  "ap2-merchant-k1",
		}),
		proxy.WithSignResponses(signing.SignOptions{
			KeyID:             "proxy-resp-k1",
			PrivateKey:        respPriv,
			Clock:             clock,
			CoveredComponents: []string{"@status", "content-digest", "request-id", `"@method";req`, `"@authority";req`},
		}),
		proxy.WithWrapperOptions(
			transport.WithServerProfiles(profLegacy),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return profLegacy, nil
			}),
			transport.WithClock(clock),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	// Legacy 2026-01-11 client sends flat line_items with Request-Id.
	reqBody := []byte(`{"currency":"USD","line_items":[{"item_id":"sku_proxy_1","quantity":2}]}`)
	req := httptest.NewRequest(http.MethodPost, "https://edge.example/checkout-sessions", bytes.NewReader(reqBody))
	req.Host = "edge.example"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent", version="2026-01-11"`)
	req.Header.Set(transport.HeaderRequestID, "proxy-corr-777")

	rec := httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("proxy status = %d, want 201 (body=%s)", resp.StatusCode, body)
	}

	// 1. Upstream received canonical 2026-08-25 request + correlated Request-Id.
	if upstreamObservedVer != schema.SpecVersion {
		t.Fatalf("upstream UCP-Negotiated-Version = %q, want %q", upstreamObservedVer, schema.SpecVersion)
	}
	if upstreamSvc.gotReqID != "proxy-corr-777" {
		t.Fatalf("upstream Request-Id = %q, want proxy-corr-777", upstreamSvc.gotReqID)
	}
	if upstreamSvc.gotReq == nil || len(upstreamSvc.gotReq.LineItems) != 1 || upstreamSvc.gotReq.LineItems[0].Item.ID != "sku_proxy_1" {
		t.Fatalf("upstream did not receive canonical nested line_items: %+v", upstreamSvc.gotReq)
	}

	// 2. Echoed Request-Id & stripped stale ETag.
	if got := resp.Header.Get(transport.HeaderRequestID); got != "proxy-corr-777" {
		t.Fatalf("response Request-Id = %q, want proxy-corr-777", got)
	}
	if got := resp.Header.Get("ETag"); got != "" {
		t.Fatalf("expected stale upstream ETag stripped, got %q", got)
	}

	// 3. RFC 9421 response signature verifies over final spliced & down-converted body.
	verifyRes, err := signing.VerifyResponse(resp, req, signing.VerifyOptions{
		Resolver:           signing.StaticKeyResolver("proxy-resp-k1", &respPriv.PublicKey),
		Clock:              clock,
		RequiredComponents: []string{"@status", "content-digest", "request-id", `"@method";req`, `"@authority";req`},
	})
	if err != nil {
		t.Fatalf("VerifyResponse(proxy): %v", err)
	}

	// 4. AP2 merchant_authorization detached JWS MUST verify against the exact
	// down-converted 2026-01-11 wire JSON served to the agent (excluding "ap2")!
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&ap2Priv.PublicKey, verifyRes.Body); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(2026-01-11 wire JSON): %v (body=%s)", err, verifyRes.Body)
	}

	// 5. Verify wire body has 2026-01-11 array ucp.capabilities, flat line_items, and untouched merchant extension.
	var wire struct {
		UCP struct {
			Version      string            `json:"version"`
			Capabilities []json.RawMessage `json:"capabilities"`
		} `json:"ucp"`
		LineItems []struct {
			ItemID string `json:"item_id"`
		} `json:"line_items"`
	}
	if err := json.Unmarshal(verifyRes.Body, &wire); err != nil {
		t.Fatalf("unmarshal 2026-01-11 proxy response: %v", err)
	}
	if wire.UCP.Version != legacy.Version20260111 || len(wire.UCP.Capabilities) != 2 {
		t.Fatalf("unexpected 2026-01-11 ucp block: %+v", wire.UCP)
	}
	if len(wire.LineItems) != 1 || wire.LineItems[0].ItemID != "sku_proxy_1" {
		t.Fatalf("unexpected 2026-01-11 line_items: %+v", wire.LineItems)
	}
	if !bytes.Contains(verifyRes.Body, []byte(`{"keep":1.000}`)) {
		t.Fatalf("expected custom merchant extension preserved byte-for-byte, got %s", verifyRes.Body)
	}
}
