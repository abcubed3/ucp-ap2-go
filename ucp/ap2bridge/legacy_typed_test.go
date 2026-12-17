package ap2bridge_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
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
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type legacyTypedCheckoutSvc struct{}

func (legacyTypedCheckoutSvc) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{
		ID:       "chk_legacy_typed",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: req.LineItems[0].Item.ID, Title: "Typed Legacy Item", Price: 1500},
			Quantity: req.LineItems[0].Quantity,
			Totals:   []schema.Total{{Type: "subtotal", Amount: 1500 * req.LineItems[0].Quantity}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1500 * req.LineItems[0].Quantity}},
		Extensions: map[string]json.RawMessage{
			"com.merchant.raw": json.RawMessage(`{"keep":1.000}`),
		},
	}, nil
}

func (legacyTypedCheckoutSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (legacyTypedCheckoutSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (legacyTypedCheckoutSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (legacyTypedCheckoutSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

// TestWrapCheckoutServiceLegacyCodecSignsServedWireJSON covers the typed
// ap2bridge.WrapCheckoutService + transport.WithLegacyCodecs() path: the
// detached ap2.merchant_authorization and the stored CheckoutHash must both
// bind to the exact down-converted 2026-01-11 wire JSON served to the agent,
// not to the canonical 2026-08-25 encoding produced inside the service call.
func TestWrapCheckoutServiceLegacyCodecSignsServedWireJSON(t *testing.T) {
	ap2Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	store := transport.NewMemoryCheckoutSessionStore(0, time.Hour, clock)

	wrapped, err := ap2bridge.WrapCheckoutService(legacyTypedCheckoutSvc{}, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       ap2Priv,
		MerchantKeyID:        "ap2-merchant-k1",
		CheckoutSessionStore: store,
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}
	if _, ok := wrapped.(transport.CheckoutWireFinalizer); !ok {
		t.Fatal("wrapped checkout service must implement transport.CheckoutWireFinalizer")
	}

	ap2JWK, err := signing.ECDSAPublicKeyToJWK("ap2-merchant-k1", &ap2Priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	handlers := transport.Handlers{Checkout: wrapped}
	profLegacy, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		legacy.Version20260111,
		handlers,
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
		transport.WithProfileSigningKeys(ap2JWK),
		transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{
				Version: legacy.Version20260111,
				Spec:    "https://ucp.dev/2026-01-11/specification/ap2_mandate",
				Extends: []string{schema.CapabilityCheckoutID},
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(legacy): %v", err)
	}

	h := rest.NewHandlerFromHandlers(handlers, rest.WithWrapperOptions(
		transport.WithLegacyCodecs(),
		transport.WithServerProfiles(profLegacy),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return profLegacy, nil
		}),
		transport.WithCheckoutSessionStore(store),
		transport.WithClock(clock),
	))

	reqBody := []byte(`{"currency":"USD","line_items":[{"item_id":"sku_typed_1","quantity":2}]}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent", version="2026-01-11"`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", resp.StatusCode, body)
	}

	// The served body must be the legacy 2026-01-11 shape.
	var wire struct {
		UCP struct {
			Version      string            `json:"version"`
			Capabilities []json.RawMessage `json:"capabilities"`
		} `json:"ucp"`
		LineItems []struct {
			ItemID string `json:"item_id"`
		} `json:"line_items"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("unmarshal legacy response: %v (body=%s)", err, body)
	}
	if wire.UCP.Version != legacy.Version20260111 || len(wire.UCP.Capabilities) == 0 {
		t.Fatalf("unexpected legacy ucp block: %+v (body=%s)", wire.UCP, body)
	}
	if len(wire.LineItems) != 1 || wire.LineItems[0].ItemID != "sku_typed_1" {
		t.Fatalf("expected flat legacy line_items, got %+v (body=%s)", wire.LineItems, body)
	}

	// ap2.merchant_authorization must verify over the exact served legacy bytes.
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&ap2Priv.PublicKey, body); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(served 2026-01-11 JSON): %v (body=%s)", err, body)
	}

	// The stored session digest must match the served legacy bytes so that a
	// CartMandate bound to what the agent saw passes completion verification.
	wantDigest, err := ap2bridge.CheckoutDigest(body)
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	recd, found, err := store.Get(context.Background(), transport.SessionKey{CheckoutID: "chk_legacy_typed"})
	if err != nil || !found {
		t.Fatalf("store.Get: found=%v err=%v", found, err)
	}
	if recd.CheckoutHash != wantDigest {
		t.Fatalf("stored CheckoutHash = %q, want digest of served legacy JSON %q", recd.CheckoutHash, wantDigest)
	}
}

// TestWrapCheckoutServiceCanonicalWireUnchanged ensures the finalizer is a
// no-op for canonical 2026-08-25 sessions and non-AP2 sessions.
func TestWrapCheckoutServiceCanonicalWireUnchanged(t *testing.T) {
	ap2Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wrapped, err := ap2bridge.WrapCheckoutService(legacyTypedCheckoutSvc{}, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner: ap2Priv,
		MerchantKeyID:  "ap2-merchant-k1",
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}
	fin := wrapped.(transport.CheckoutWireFinalizer)
	raw := []byte(`{"id":"chk_x","status":"ready_for_complete","currency":"USD"}`)
	chk := &schema.Checkout{ID: "chk_x", Status: "ready_for_complete", Currency: "USD"}

	// Canonical version: unchanged.
	got, err := fin.FinalizeCheckoutWire(context.Background(), transport.OpCreateCheckout, schema.SpecVersion, chk, raw, nil)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("canonical FinalizeCheckoutWire = (%s, %v), want unchanged", got, err)
	}
	// Legacy version but no AP2 session: unchanged.
	got, err = fin.FinalizeCheckoutWire(context.Background(), transport.OpCreateCheckout, legacy.Version20260111, chk, raw, nil)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("non-AP2 legacy FinalizeCheckoutWire = (%s, %v), want unchanged", got, err)
	}
}
