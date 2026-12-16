package legacy_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

func TestCodec20260111RequestNormalizationAndResponseDownconvert(t *testing.T) {
	c := legacy.Codec20260111{}
	if c.Version() != legacy.Version20260111 {
		t.Fatalf("Version() = %q, want %q", c.Version(), legacy.Version20260111)
	}

	legacyCreateCheckout := []byte(`{
		"currency": "USD",
		"line_items": [
			{"item_id": "sku_shoe_1", "title": "Runner", "unit_price": 4500, "quantity": 2, "custom_li_ext": "keep"}
		],
		"buyer": {
			"full_name": "Ada Lovelace",
			"email": "ada@example.com",
			"phone": "+15551234567"
		},
		"fulfillment": {
			"shipping_address": {"street_address": "123 Main St", "country": "US"},
			"methods": [
				{"type": "shipping", "groups": [{"selected_option_id": "ship_fast"}]}
			]
		},
		"discount_codes": ["SAVE10"],
		"com.vendor.trace": {"flag": true}
	}`)

	var req schema.CreateCheckoutRequest
	if err := c.DecodeRequest(transport.OpCreateCheckout, legacyCreateCheckout, &req); err != nil {
		t.Fatalf("DecodeRequest(2026-01-11): %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("decoded CreateCheckoutRequest.Validate(): %v", err)
	}
	if len(req.LineItems) != 1 || req.LineItems[0].Item.ID != "sku_shoe_1" || req.LineItems[0].Item.Title != "Runner" || req.LineItems[0].Item.Price == nil || *req.LineItems[0].Item.Price != 4500 {
		t.Fatalf("unexpected normalized LineItems: %+v", req.LineItems)
	}
	if string(req.LineItems[0].Extensions["custom_li_ext"]) != `"keep"` {
		t.Fatalf("expected custom_li_ext preserved, got %+v", req.LineItems[0].Extensions)
	}
	if req.Buyer == nil || req.Buyer.FirstName != "Ada" || req.Buyer.LastName != "Lovelace" || req.Buyer.PhoneNumber != "+15551234567" {
		t.Fatalf("unexpected normalized Buyer: %+v", req.Buyer)
	}
	if req.Fulfillment == nil || req.Fulfillment.Destination == nil || req.Fulfillment.Destination.Country != "US" ||
		len(req.Fulfillment.Methods) != 1 || req.Fulfillment.Methods[0] != "shipping" || req.Fulfillment.SelectedOptionID != "ship_fast" {
		t.Fatalf("unexpected normalized Fulfillment: %+v", req.Fulfillment)
	}
	if req.Discounts == nil || len(req.Discounts.Codes) != 1 || req.Discounts.Codes[0] != "SAVE10" {
		t.Fatalf("unexpected normalized Discounts: %+v", req.Discounts)
	}
	if string(req.Extensions["com.vendor.trace"]) != `{"flag": true}` {
		t.Fatalf("expected top-level extension preserved, got %+v", req.Extensions)
	}

	// Down-convert canonical 2026-08-25 checkout response to 2026-01-11 wire JSON.
	canonicalResp := &schema.Checkout{
		UCP: &schema.UCPMeta{
			Version:   schema.SpecVersion,
			SessionID: "chk_legacy_1",
			Capabilities: map[string][]schema.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: "2026-01-11"}},
				schema.AP2MandateExtensionID: {{Version: "2026-01-11", Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
				"com.psp.card": {{ID: "h1", Version: "2026-01-11"}},
			},
			MapOrder: map[string][]string{"capabilities": {schema.CapabilityCheckoutID}},
		},
		ID:       "chk_legacy_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_shoe_1", Title: "Runner", Price: 4500},
			Quantity: 2,
			Totals:   []schema.Total{{Type: "subtotal", Amount: 9000}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 9000}},
		Extensions: map[string]json.RawMessage{
			"com.merchant.note": json.RawMessage(`"preserved"`),
		},
	}

	encoded, err := c.EncodeResponse(transport.OpCreateCheckout, canonicalResp)
	if err != nil {
		t.Fatalf("EncodeResponse(2026-01-11): %v", err)
	}

	var wire struct {
		UCP struct {
			Version         string            `json:"version"`
			Capabilities    []json.RawMessage `json:"capabilities"`
			PaymentHandlers []json.RawMessage `json:"payment_handlers"`
			MapOrder        any               `json:"map_order"`
		} `json:"ucp"`
		LineItems []struct {
			ID        string `json:"id"`
			ItemID    string `json:"item_id"`
			Title     string `json:"title"`
			UnitPrice int64  `json:"unit_price"`
			Quantity  int64  `json:"quantity"`
		} `json:"line_items"`
		MerchantNote string `json:"com.merchant.note"`
	}
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatalf("Unmarshal(2026-01-11 wire): %v (raw=%s)", err, encoded)
	}
	if wire.UCP.Version != legacy.Version20260111 {
		t.Fatalf("wire.UCP.Version = %q, want %q", wire.UCP.Version, legacy.Version20260111)
	}
	if len(wire.UCP.Capabilities) != 2 {
		t.Fatalf("expected 2 array capabilities, got %d (%s)", len(wire.UCP.Capabilities), encoded)
	}
	if len(wire.UCP.PaymentHandlers) != 1 {
		t.Fatalf("expected 1 array payment_handler, got %d", len(wire.UCP.PaymentHandlers))
	}
	if wire.UCP.MapOrder != nil {
		t.Fatalf("expected map_order omitted in 2026-01-11, got %v", wire.UCP.MapOrder)
	}
	if len(wire.LineItems) != 1 || wire.LineItems[0].ItemID != "sku_shoe_1" || wire.LineItems[0].UnitPrice != 4500 {
		t.Fatalf("unexpected 2026-01-11 flat line_items: %+v", wire.LineItems)
	}
	if wire.MerchantNote != "preserved" {
		t.Fatalf("custom merchant field lost: %s", encoded)
	}

	// Re-normalizing the 2026-01-11 response back to canonical 2026-08-25 must round-trip cleanly!
	var roundTrip schema.Checkout
	if err := c.DecodeRequest(transport.OpGetCheckout, encoded, &roundTrip); err != nil {
		t.Fatalf("round-trip DecodeRequest: %v", err)
	}
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("roundTrip.Validate(): %v", err)
	}
	if roundTrip.LineItems[0].Item.ID != "sku_shoe_1" || roundTrip.LineItems[0].Item.Price != 4500 {
		t.Fatalf("roundTrip line item mismatch: %+v", roundTrip.LineItems[0])
	}
	if len(roundTrip.UCP.Capabilities[schema.AP2MandateExtensionID]) != 1 ||
		len(roundTrip.UCP.Capabilities[schema.AP2MandateExtensionID][0].Extends) != 1 ||
		roundTrip.UCP.Capabilities[schema.AP2MandateExtensionID][0].Extends[0] != schema.CapabilityCheckoutID {
		t.Fatalf("roundTrip ucp.capabilities mismatch: %+v", roundTrip.UCP.Capabilities)
	}
}

func TestCodec20260408EnvelopeAndLegacyProfileNormalization(t *testing.T) {
	c := legacy.Codec20260408{}
	if c.Version() != legacy.Version20260408 {
		t.Fatalf("Version() = %q, want %q", c.Version(), legacy.Version20260408)
	}

	// Legacy profile with signing_keys, mixed-case capability keys, single-object capability, and legacy service object.
	legacyProfile := []byte(`{
		"ucp": {
			"version": "2026-04-08",
			"services": {
				"dev.ucp.shopping": {
					"version": "2026-04-08",
					"spec": "https://ucp.dev/2026-04-08/specification/overview",
					"rest": {"endpoint": "https://shop.example/ucp", "schema": "https://ucp.dev/2026-04-08/services/shopping/rest.openapi.json"}
				}
			},
			"capabilities": {
				"Dev.UCP.Shopping.Checkout": {"version": "2026-04-08"}
			},
			"payment_handlers": [
				{"name": "com.psp.card", "id": "h1", "version": "2026-04-08"}
			]
		},
		"signing_keys": [
			{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
		]
	}`)

	var prof schema.Profile
	if err := c.DecodeRequest("profile", legacyProfile, &prof); err != nil {
		t.Fatalf("DecodeRequest(profile): %v", err)
	}
	if len(prof.Keys) != 1 || prof.Keys[0].Kid != "k1" {
		t.Fatalf("expected signing_keys migrated to Keys: %+v", prof.Keys)
	}
	if len(prof.UCP.Services["dev.ucp.shopping"]) != 1 || prof.UCP.Services["dev.ucp.shopping"][0].Transport != "rest" {
		t.Fatalf("unexpected normalized Services: %+v", prof.UCP.Services)
	}
	if len(prof.UCP.Capabilities[schema.CapabilityCheckoutID]) != 1 {
		t.Fatalf("expected lowercased capability key, got %+v", prof.UCP.Capabilities)
	}
	if len(prof.UCP.PaymentHandlers["com.psp.card"]) != 1 {
		t.Fatalf("expected array payment_handlers normalized to map, got %+v", prof.UCP.PaymentHandlers)
	}

	// Legacy complete_checkout with payment_data.handler alias.
	var compReq schema.CompleteCheckoutRequest
	if err := c.DecodeRequest(transport.OpCompleteCheckout, []byte(`{"payment_data":{"handler":"h1","type":"card","token":"tok_1"}}`), &compReq); err != nil {
		t.Fatalf("DecodeRequest(complete_checkout): %v", err)
	}
	if compReq.PaymentData == nil || compReq.PaymentData.HandlerID != "h1" {
		t.Fatalf("expected handler -> handler_id normalization: %+v", compReq.PaymentData)
	}

	// Down-convert canonical response to 2026-04-08 keeps map-keyed capabilities and rewrites version.
	encoded, err := c.EncodeResponse(transport.OpCreateCheckout, &schema.Checkout{
		UCP: &schema.UCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]schema.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: "2026-04-08"}},
			},
		},
		ID:        "chk_408",
		Status:    "incomplete",
		Currency:  "USD",
		LineItems: []schema.LineItem{{ID: "li_1", Item: schema.ItemRef{ID: "sku_1", Title: "Hat", Price: 1200}, Quantity: 1, Totals: []schema.Total{{Type: "subtotal", Amount: 1200}}}},
		Totals:    []schema.Total{{Type: "total", Amount: 1200}},
	})
	if err != nil {
		t.Fatalf("EncodeResponse(2026-04-08): %v", err)
	}
	var chk408 schema.Checkout
	if err := json.Unmarshal(encoded, &chk408); err != nil {
		t.Fatalf("Unmarshal(2026-04-08): %v", err)
	}
	if chk408.UCP == nil || chk408.UCP.Version != legacy.Version20260408 {
		t.Fatalf("chk408.UCP.Version = %+v, want 2026-04-08", chk408.UCP)
	}
}

type legacyTestCheckoutSvc struct {
	lastCreate *schema.CreateCheckoutRequest
}

func (s *legacyTestCheckoutSvc) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.lastCreate = req
	item := schema.ItemRef{ID: "sku_default", Title: "Default", Price: 1000}
	var qty int64 = 1
	if len(req.LineItems) > 0 {
		item.ID = req.LineItems[0].Item.ID
		if req.LineItems[0].Item.Title != "" {
			item.Title = req.LineItems[0].Item.Title
		}
		if req.LineItems[0].Item.Price != nil {
			item.Price = *req.LineItems[0].Item.Price
		}
		qty = req.LineItems[0].Quantity
	}
	total := item.Price * qty
	return &schema.Checkout{
		ID:       "chk_legacy_e2e",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     item,
			Quantity: qty,
			Totals:   []schema.Total{{Type: "subtotal", Amount: total}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: total}},
	}, nil
}

func (s *legacyTestCheckoutSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *legacyTestCheckoutSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *legacyTestCheckoutSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *legacyTestCheckoutSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func TestEnvelopeEngineRoundTripWithLegacyCodecs(t *testing.T) {
	for _, ver := range []string{legacy.Version20260408, legacy.Version20260111} {
		t.Run(ver, func(t *testing.T) {
			svc := &legacyTestCheckoutSvc{}
			profCanonical, err := transport.BuildMerchantProfile(
				"https://shop.example",
				schema.SpecVersion,
				transport.Handlers{Checkout: svc},
				transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
			)
			if err != nil {
				t.Fatalf("BuildMerchantProfile(canonical): %v", err)
			}
			profLegacy, err := transport.BuildMerchantProfile(
				"https://shop.example",
				ver,
				transport.Handlers{Checkout: svc},
				transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
			)
			if err != nil {
				t.Fatalf("BuildMerchantProfile(%s): %v", ver, err)
			}

			wrap := transport.NewServiceWrapperFromHandlers(
				transport.Handlers{Checkout: svc},
				transport.WithServerProfiles(profCanonical, profLegacy),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return profLegacy, nil
				}),
				transport.WithLegacyCodecs(),
			)

			// Strict wire validation is ON by default — legacy request must normalize,
			// validate against canonical schema, invoke canonical Go handler, and
			// down-convert the response back to ver!
			rawReq := json.RawMessage(`{"currency":"USD","line_items":[{"item_id":"sku_legacy","title":"Legacy Item","unit_price":2500,"quantity":2}]}`)
			res, err := wrap.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
				Operation: transport.OpCreateCheckout,
				Meta: transport.RequestMeta{
					Transport:          transport.TransportREST,
					AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="` + ver + `"`,
				},
				RawRequest: rawReq,
			})
			if err != nil {
				t.Fatalf("HandleEnvelope(%s): %v", ver, err)
			}
			if svc.lastCreate == nil || len(svc.lastCreate.LineItems) != 1 || svc.lastCreate.LineItems[0].Item.ID != "sku_legacy" {
				t.Fatalf("canonical handler did not receive normalized request: %+v", svc.lastCreate)
			}

			top, err := schema.ParseTopLevelEnvelope(res.RawBody)
			if err != nil {
				t.Fatalf("ParseTopLevelEnvelope: %v", err)
			}
			var ucpProbe struct {
				Version      string          `json:"version"`
				Capabilities json.RawMessage `json:"capabilities"`
			}
			if err := json.Unmarshal(top["ucp"], &ucpProbe); err != nil {
				t.Fatalf("unmarshal ucp: %v", err)
			}
			if ucpProbe.Version != ver {
				t.Fatalf("response ucp.version = %q, want %q", ucpProbe.Version, ver)
			}
			if ver == legacy.Version20260111 && ucpProbe.Capabilities[0] != '[' {
				t.Fatalf("expected 2026-01-11 array capabilities, got %s", ucpProbe.Capabilities)
			}
		})
	}
}
