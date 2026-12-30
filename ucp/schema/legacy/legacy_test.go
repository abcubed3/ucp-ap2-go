package legacy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/schema/legacy"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/transport"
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
	for _, ver := range []string{legacy.Version20260408, legacy.Version20260123, legacy.Version20260111} {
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
			if (ver == legacy.Version20260408 || ver == legacy.Version20260123) && ucpProbe.Capabilities[0] != '{' {
				t.Fatalf("expected %s map-keyed capabilities, got %s", ver, ucpProbe.Capabilities)
			}
		})
	}
}

func TestGoogleMinifiedProfiles20260408And20260123(t *testing.T) {
	reg := spec.DefaultRegistry()

	googleMinified20260408 := []byte(`{"keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"},{"kty":"OKP","use":"enc","kid":"enc-x1","crv":"X25519","x":"QZ3G0FHgwBIWoN6xkQPPLxIqnU0qkWVqXQjvFeNJLH8"}],"signing_keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"},{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-only-k2","crv":"P-256","x":"wkUE7ivWrHuWf_El1I-tvVeTndU-1eLkz9udSUlKZX0","y":"k27hZyIchX41PBnP19_GwD4cjGexjyD6c7CGz-un9mo"}],"ucp":{"version":"2026-04-08","services":{"dev.ucp.shopping":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/overview","transport":"rest","schema":"https://ucp.dev/2026-04-08/services/shopping/rest.openapi.json"},{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/overview","transport":"mcp","schema":"https://ucp.dev/2026-04-08/services/shopping/mcp.openrpc.json"}]},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/checkout","schema":"https://ucp.dev/2026-04-08/schemas/shopping/checkout.json"}],"dev.ucp.shopping.cart":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/cart","schema":"https://ucp.dev/2026-04-08/schemas/shopping/cart.json"}],"dev.ucp.shopping.fulfillment":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/fulfillment","schema":"https://ucp.dev/2026-04-08/schemas/shopping/fulfillment.json","extends":"dev.ucp.shopping.checkout"}],"dev.ucp.common.loyalty":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/loyalty","schema":"https://ucp.dev/2026-04-08/schemas/common/loyalty.json","extends":"dev.ucp.shopping.checkout"}],"dev.ucp.shopping.discount":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/discount","schema":"https://ucp.dev/2026-04-08/schemas/shopping/discount.json","extends":["dev.ucp.shopping.cart","dev.ucp.shopping.checkout"]}]},"payment_handlers":{"com.google.pay":[{"id":"gpay_01_23","version":"2026-01-23","spec":"https://pay.google.com/gp/p/ucp/2026-01-23","schema":"https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json","available_instruments":[{"type":"card","constraints":{"brands":["visa","mastercard"]}}]}]}}}`)

	googleMinified20260123 := []byte(`{"keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"},{"kty":"OKP","use":"enc","kid":"enc-x1","crv":"X25519","x":"QZ3G0FHgwBIWoN6xkQPPLxIqnU0qkWVqXQjvFeNJLH8"}],"signing_keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"}],"ucp":{"version":"2026-01-23","services":{"dev.ucp.shopping":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/overview","transport":"rest","schema":"https://ucp.dev/2026-01-23/services/shopping/openapi.json"}]},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/checkout","schema":"https://ucp.dev/2026-01-23/schemas/shopping/checkout.json"}],"dev.ucp.shopping.fulfillment":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/fulfillment","schema":"https://ucp.dev/2026-01-23/schemas/shopping/fulfillment.json","extends":"dev.ucp.shopping.checkout"}]},"payment_handlers":{"com.google.pay":[{"id":"gpay_01_23","version":"2026-01-23","spec":"https://pay.google.com/gp/p/ucp/2026-01-23","schema":"https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json"}]}}}`)

	cases := []struct {
		name     string
		codec    schema.RawVersionCodec
		raw      []byte
		wantVer  string
		wantKeys int
		checkAI  bool
	}{
		{
			name:     "2026-04-08_google_minified",
			codec:    legacy.Codec20260408{},
			raw:      googleMinified20260408,
			wantVer:  legacy.Version20260408,
			wantKeys: 3, // sig-k1, enc-x1, plus merged sig-only-k2
			checkAI:  true,
		},
		{
			name:     "2026-01-23_google_minified",
			codec:    legacy.Codec20260123{},
			raw:      googleMinified20260123,
			wantVer:  legacy.Version20260123,
			wantKeys: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.codec.Version() != tc.wantVer {
				t.Fatalf("Version() = %q, want %q", tc.codec.Version(), tc.wantVer)
			}
			normalized, err := tc.codec.NormalizeRequestJSON("profile", tc.raw)
			if err != nil {
				t.Fatalf("NormalizeRequestJSON: %v", err)
			}
			if bytes.Contains(normalized, []byte(`"signing_keys"`)) {
				t.Fatalf("expected signing_keys removed after normalization: %s", normalized)
			}
			if err := reg.ValidateWirePayload(schema.SpecVersion, "profile", normalized); err != nil {
				t.Fatalf("canonical profile schema validation failed: %v\nnormalized=%s", err, normalized)
			}

			var prof schema.Profile
			if err := json.Unmarshal(normalized, &prof); err != nil {
				t.Fatalf("Unmarshal(normalized profile): %v", err)
			}
			if prof.UCP.Version != tc.wantVer {
				t.Fatalf("prof.UCP.Version = %q, want %q", prof.UCP.Version, tc.wantVer)
			}
			if len(prof.Keys) != tc.wantKeys {
				t.Fatalf("len(prof.Keys) = %d, want %d (keys=%+v)", len(prof.Keys), tc.wantKeys, prof.Keys)
			}
			if ext := prof.UCP.Capabilities[schema.FulfillmentExtensionID][0].Extends; len(ext) != 1 || ext[0] != schema.CapabilityCheckoutID {
				t.Fatalf("fulfillment extends = %v, want [%s]", ext, schema.CapabilityCheckoutID)
			}
			if tc.checkAI {
				if discExt := prof.UCP.Capabilities[schema.DiscountExtensionID][0].Extends; len(discExt) != 2 {
					t.Fatalf("discount extends = %v, want 2 parents", discExt)
				}
				cfgRaw := prof.UCP.PaymentHandlers["com.google.pay"][0].Config
				if !bytes.Contains(cfgRaw, []byte(`"available_instruments"`)) {
					t.Fatalf("expected available_instruments preserved inside config, got %s", cfgRaw)
				}
			}

			// Down-convert canonical profile back to legacy version and check dual-key output.
			prof.UCP.MapOrder = map[string][]string{"capabilities": {schema.CapabilityCheckoutID}}
			down, err := tc.codec.EncodeResponse("profile", &prof)
			if err != nil {
				t.Fatalf("EncodeResponse(profile): %v", err)
			}
			if bytes.Contains(down, []byte(`"map_order"`)) {
				t.Fatalf("expected map_order omitted in %s output: %s", tc.wantVer, down)
			}
			top, err := schema.ParseTopLevelEnvelope(down)
			if err != nil {
				t.Fatalf("ParseTopLevelEnvelope(down): %v", err)
			}
			if _, hasKeys := top["keys"]; !hasKeys {
				t.Fatalf("expected dual-key output to retain keys: %s", down)
			}
			rawSigKeys, hasSigKeys := top["signing_keys"]
			if !hasSigKeys {
				t.Fatalf("expected dual-key output to include signing_keys: %s", down)
			}
			var sigKeys []schema.SigningKey
			if err := json.Unmarshal(rawSigKeys, &sigKeys); err != nil {
				t.Fatalf("Unmarshal(signing_keys): %v", err)
			}
			for _, k := range sigKeys {
				if k.Use == "enc" {
					t.Fatalf("expected enc key filtered out of signing_keys, got %+v", sigKeys)
				}
			}
			if len(sigKeys) != tc.wantKeys-1 {
				t.Fatalf("len(signing_keys) = %d, want %d (sigKeys=%+v)", len(sigKeys), tc.wantKeys-1, sigKeys)
			}

			// Single-element extends collapsed to string; multi-element remains array.
			var ucpProbe struct {
				Version      string                       `json:"version"`
				Capabilities map[string][]json.RawMessage `json:"capabilities"`
			}
			if err := json.Unmarshal(top["ucp"], &ucpProbe); err != nil {
				t.Fatalf("Unmarshal(ucp): %v", err)
			}
			if ucpProbe.Version != tc.wantVer {
				t.Fatalf("down-converted ucp.version = %q, want %q", ucpProbe.Version, tc.wantVer)
			}
			fulTop, err := schema.ParseTopLevelEnvelope(ucpProbe.Capabilities[schema.FulfillmentExtensionID][0])
			if err != nil {
				t.Fatalf("ParseTopLevelEnvelope(fulfillment): %v", err)
			}
			if got := string(bytes.TrimSpace(fulTop["extends"])); got != `"`+schema.CapabilityCheckoutID+`"` {
				t.Fatalf("expected single-element extends collapsed to string, got %s", got)
			}
			if tc.checkAI {
				discTop, err := schema.ParseTopLevelEnvelope(ucpProbe.Capabilities[schema.DiscountExtensionID][0])
				if err != nil {
					t.Fatalf("ParseTopLevelEnvelope(discount): %v", err)
				}
				if got := bytes.TrimSpace(discTop["extends"]); len(got) == 0 || got[0] != '[' {
					t.Fatalf("expected multi-element extends preserved as array, got %s", got)
				}
			}

			// Round-trip back through NormalizeRequestJSON passes canonical validation.
			reNorm, err := tc.codec.NormalizeRequestJSON("profile", down)
			if err != nil {
				t.Fatalf("round-trip NormalizeRequestJSON: %v", err)
			}
			if err := reg.ValidateWirePayload(schema.SpecVersion, "profile", reNorm); err != nil {
				t.Fatalf("round-trip canonical validation failed: %v\nreNorm=%s", err, reNorm)
			}
		})
	}
}

func TestGooglePaymentHandlerAvailableInstrumentsWithExistingConfig(t *testing.T) {
	raw := []byte(`{
		"ucp": {
			"version": "2026-04-08",
			"services": {},
			"payment_handlers": {
				"com.google.pay": [{
					"id": "gpay",
					"version": "2026-01-23",
					"config": {"environment": "TEST"},
					"available_instruments": [{"type": "card"}]
				}]
			}
		},
		"signing_keys": null
	}`)
	norm, err := legacy.Codec20260408{}.NormalizeRequestJSON("profile", raw)
	if err != nil {
		t.Fatalf("NormalizeRequestJSON: %v", err)
	}
	if err := spec.DefaultRegistry().ValidateWirePayload(schema.SpecVersion, "profile", norm); err != nil {
		t.Fatalf("ValidateWirePayload: %v\nnorm=%s", err, norm)
	}
	var prof schema.Profile
	if err := json.Unmarshal(norm, &prof); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	cfg := string(prof.UCP.PaymentHandlers["com.google.pay"][0].Config)
	if !bytes.Contains([]byte(cfg), []byte(`"environment":"TEST"`)) || !bytes.Contains([]byte(cfg), []byte(`"available_instruments"`)) {
		t.Fatalf("expected config to retain environment and include available_instruments, got %s", cfg)
	}
}

func TestGoogleFulfillmentDestinationsAndAddressNormalization(t *testing.T) {
	raw := []byte(`{
		"currency": "USD",
		"line_items": [{"item": {"id": "product_12345"}, "quantity": 1}],
		"fulfillment": {
			"methods": [{
				"type": "shipping",
				"selected_destination_id": "addr_2",
				"destinations": [
					{
						"id": "addr_1",
						"address_locality": "Sunnyvale",
						"address_region": "CA",
						"postal_code": "94089",
						"address_country": "US"
					},
					{
						"id": "addr_2",
						"first_name": "Ada",
						"last_name": "Lovelace",
						"street_address": "1600 Amphitheatre Pkwy",
						"extended_address": "Suite 10",
						"address_locality": "Mountain View",
						"address_region": "CA",
						"postal_code": "94043",
						"address_country": "US",
						"phone_number": "+15551234567"
					}
				]
			}]
		}
	}`)

	for _, codec := range []schema.RawVersionCodec{legacy.Codec20260408{}, legacy.Codec20260123{}} {
		t.Run(codec.Version(), func(t *testing.T) {
			norm, err := codec.NormalizeRequestJSON(transport.OpCreateCheckout, raw)
			if err != nil {
				t.Fatalf("NormalizeRequestJSON: %v", err)
			}
			if err := spec.DefaultRegistry().ValidateOperationRequest(schema.SpecVersion, transport.OpCreateCheckout, norm); err != nil {
				t.Fatalf("ValidateOperationRequest failed: %v\nnorm=%s", err, norm)
			}
			var req schema.CreateCheckoutRequest
			if err := json.Unmarshal(norm, &req); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if req.Fulfillment == nil || req.Fulfillment.Destination == nil {
				t.Fatalf("expected destination extracted, got %+v", req.Fulfillment)
			}
			dst := req.Fulfillment.Destination
			if dst.Country != "US" || dst.Locality != "Mountain View" || dst.Region != "CA" || dst.PostalCode != "94043" || dst.StreetAddress != "1600 Amphitheatre Pkwy" {
				t.Fatalf("unexpected normalized destination: %+v", dst)
			}
		})
	}
}

func TestLegacyMessagesContentTranslation(t *testing.T) {
	codecs := []schema.RawVersionCodec{
		legacy.Codec20260408{},
		legacy.Codec20260123{},
		legacy.Codec20260111{},
	}
	canonical := []byte(`{"id":"chk_1","status":"incomplete","messages":[{"type":"error","code":"out_of_stock","severity":"recoverable","message":"Item out of stock"}]}`)
	legacyWire := []byte(`{"id":"chk_1","status":"incomplete","messages":[{"type":"error","code":"out_of_stock","severity":"recoverable","content":"Item out of stock"}]}`)

	for _, c := range codecs {
		t.Run(c.Version(), func(t *testing.T) {
			down, err := c.DownconvertResponseJSON(transport.OpCreateCheckout, canonical)
			if err != nil {
				t.Fatalf("DownconvertResponseJSON: %v", err)
			}
			if !bytes.Contains(down, []byte(`"content":"Item out of stock"`)) || bytes.Contains(down, []byte(`"message":`)) {
				t.Fatalf("expected message->content translation, got %s", down)
			}

			norm, err := c.NormalizeRequestJSON(transport.OpCreateCheckout, legacyWire)
			if err != nil {
				t.Fatalf("NormalizeRequestJSON: %v", err)
			}
			if !bytes.Contains(norm, []byte(`"message":"Item out of stock"`)) || bytes.Contains(norm, []byte(`"content":`)) {
				t.Fatalf("expected content->message translation, got %s", norm)
			}
		})
	}
}

func TestLegacy20260408FlowerShopProfileNormalization(t *testing.T) {
	flowerRaw := []byte(`{
		"ucp": {
			"version": "2026-04-08",
			"services": {
				"dev.ucp.shopping": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/overview",
						"transport": "rest",
						"endpoint": "https://127.0.0.1:8182",
						"schema": "https://ucp.dev/2026-04-08/services/shopping/rest.openapi.json"
					}
				]
			},
			"capabilities": {
				"dev.ucp.shopping.checkout": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/checkout",
						"schema": "https://ucp.dev/2026-04-08/schemas/shopping/checkout.json"
					}
				],
				"dev.ucp.shopping.cart": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/cart",
						"schema": "https://ucp.dev/2026-04-08/schemas/shopping/cart.json"
					}
				],
				"dev.ucp.shopping.order": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/order",
						"schema": "https://ucp.dev/2026-04-08/schemas/shopping/order.json"
					}
				],
				"dev.ucp.shopping.discount": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/discount",
						"schema": "https://ucp.dev/2026-04-08/schemas/shopping/discount.json",
						"extends": ["dev.ucp.shopping.checkout", "dev.ucp.shopping.cart"]
					}
				],
				"dev.ucp.shopping.fulfillment": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/fulfillment",
						"schema": "https://ucp.dev/2026-04-08/schemas/shopping/fulfillment.json",
						"extends": "dev.ucp.shopping.checkout"
					}
				],
				"dev.ucp.shopping.buyer_consent": [
					{
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/specification/buyer-consent",
						"schema": "https://ucp.dev/2026-04-08/schemas/shopping/buyer_consent.json",
						"extends": "dev.ucp.shopping.checkout"
					}
				]
			},
			"payment_handlers": {
				"dev.shopify.shop_pay": [
					{
						"id": "shop_pay",
						"name": "com.shopify.shop_pay",
						"version": "2026-04-08",
						"spec": "https://shopify.dev/docs/agents/checkout/shop-pay-handler",
						"config_schema": "https://shopify.dev/ucp/shop-pay-handler/2026-04-08/config.json",
						"instrument_schemas": [
							"https://shopify.dev/ucp/shop-pay-handler/2026-04-08/instrument.json"
						],
						"config": {"shop_id": "shop_1"}
					}
				],
				"com.google.pay": [
					{
						"id": "google_pay",
						"name": "com.google.pay",
						"version": "2026-04-08",
						"spec": "https://pay.google.com/gp/p/ucp/2026-04-08/",
						"config_schema": "https://pay.google.com/gp/p/ucp/2026-04-08/schemas/config.json",
						"instrument_schemas": [
							"https://pay.google.com/gp/p/ucp/2026-04-08/schemas/card_payment_instrument.json"
						],
						"config": {"api_version": 2}
					}
				],
				"dev.mock.payment_handler": [
					{
						"id": "mock_payment_handler",
						"name": "mock_payment_handler",
						"version": "2026-04-08",
						"spec": "https://ucp.dev/2026-04-08/schemas/mock_payment_handler/spec",
						"config": {}
					}
				]
			}
		},
		"signing_keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256", "x": "abc", "y": "def"}]
	}`)

	norm, err := (legacy.Codec20260408{}).NormalizeRequestJSON("profile", flowerRaw)
	if err != nil {
		t.Fatalf("NormalizeRequestJSON(profile): %v", err)
	}
	if err := spec.DefaultRegistry().ValidateWirePayload(schema.SpecVersion, "profile", norm); err != nil {
		t.Fatalf("ValidateWirePayload(profile): %v\nnorm=%s", err, norm)
	}
	var prof schema.Profile
	if err := json.Unmarshal(norm, &prof); err != nil {
		t.Fatalf("Unmarshal(norm): %v", err)
	}
	for _, capID := range []string{"dev.ucp.shopping.fulfillment", "dev.ucp.shopping.buyer_consent"} {
		entries := prof.UCP.Capabilities[capID]
		if len(entries) != 1 || !slices.Equal(entries[0].Extends, []string{schema.CapabilityCheckoutID}) {
			t.Fatalf("%s extends = %+v, want [%s]", capID, entries, schema.CapabilityCheckoutID)
		}
	}
	gpay := prof.UCP.PaymentHandlers["com.google.pay"]
	const wantSchema = "https://pay.google.com/gp/p/ucp/2026-04-08/schemas/config.json"
	if len(gpay) != 1 || gpay[0].Schema != wantSchema {
		t.Fatalf("com.google.pay schema = %+v, want %q", gpay, wantSchema)
	}
}

type countingRawCodec struct {
	inner            schema.RawVersionCodec
	normalizeCalls   atomic.Int64
	downconvertCalls atomic.Int64
	decodeCalls      atomic.Int64
	encodeCalls      atomic.Int64
}

func (c *countingRawCodec) Version() string { return c.inner.Version() }

func (c *countingRawCodec) DecodeRequest(op string, raw []byte, dst any) error {
	c.decodeCalls.Add(1)
	return c.inner.DecodeRequest(op, raw, dst)
}

func (c *countingRawCodec) EncodeResponse(op string, src any) ([]byte, error) {
	c.encodeCalls.Add(1)
	return c.inner.EncodeResponse(op, src)
}

func (c *countingRawCodec) NormalizeRequestJSON(op string, raw []byte) ([]byte, error) {
	c.normalizeCalls.Add(1)
	return c.inner.NormalizeRequestJSON(op, raw)
}

func (c *countingRawCodec) DownconvertResponseJSON(op string, canonicalRaw []byte) ([]byte, error) {
	c.downconvertCalls.Add(1)
	return c.inner.DownconvertResponseJSON(op, canonicalRaw)
}

func TestEnvelopeEngineLegacySinglePassTransformCount(t *testing.T) {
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
		legacy.Version20260111,
		transport.Handlers{Checkout: svc},
		transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(2026-01-11): %v", err)
	}

	counter := &countingRawCodec{inner: legacy.Codec20260111{}}
	reg := schema.DefaultCodecRegistry().Clone()
	reg.Register(counter)

	wrap := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{Checkout: svc},
		transport.WithServerProfiles(profCanonical, profLegacy),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return profLegacy, nil
		}),
		transport.WithCodecRegistry(reg),
	)

	origRaw := []byte(`{"currency":"USD","line_items":[{"item_id":"sku_count","title":"Counted Tea","unit_price":1200,"quantity":2}]}`)
	env := &transport.OperationEnvelope{
		Operation: transport.OpCreateCheckout,
		Meta: transport.RequestMeta{
			Transport:          transport.TransportREST,
			AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-01-11"`,
		},
		RawRequest: slices.Clone(origRaw),
	}

	res, err := wrap.HandleEnvelope(t.Context(), env)
	if err != nil {
		t.Fatalf("HandleEnvelope(2026-01-11): %v", err)
	}
	if !bytes.Equal(env.RawRequest, origRaw) {
		t.Fatalf("env.RawRequest was mutated: got %s, want %s", env.RawRequest, origRaw)
	}
	if got := counter.normalizeCalls.Load(); got != 1 {
		t.Fatalf("NormalizeRequestJSON calls = %d, want 1", got)
	}
	if got := counter.downconvertCalls.Load(); got != 1 {
		t.Fatalf("DownconvertResponseJSON calls = %d, want 1", got)
	}
	if got := counter.decodeCalls.Load(); got != 0 {
		t.Fatalf("DecodeRequest calls = %d, want 0 (canonical request should be reused)", got)
	}
	if got := counter.encodeCalls.Load(); got != 0 {
		t.Fatalf("EncodeResponse calls = %d, want 0 (canonical response should be retained before DownconvertResponseJSON)", got)
	}

	top, err := schema.ParseTopLevelEnvelope(res.RawBody)
	if err != nil {
		t.Fatalf("ParseTopLevelEnvelope(res): %v", err)
	}
	if !bytes.HasPrefix(bytes.TrimSpace(top["line_items"]), []byte("[")) {
		t.Fatalf("expected line_items array, got %s", top["line_items"])
	}
	if !bytes.Contains(top["line_items"], []byte(`"item_id":"sku_count"`)) {
		t.Fatalf("expected downconverted flat line_items, got %s", top["line_items"])
	}
}

type finalizingLegacyCheckoutSvc struct {
	legacyTestCheckoutSvc
	messages []schema.CheckoutMessage
	finalize func(raw []byte) ([]byte, error)
}

func (s *finalizingLegacyCheckoutSvc) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := s.legacyTestCheckoutSvc.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	chk.Messages = s.messages
	return chk, nil
}

func (s *finalizingLegacyCheckoutSvc) FinalizeCheckoutWire(
	_ context.Context,
	_, _ string,
	_ *schema.Checkout,
	raw []byte,
	_ *negotiate.NegotiatedSession,
) ([]byte, error) {
	if s.finalize != nil {
		return s.finalize(raw)
	}
	return raw, nil
}

type messagePreservingCodec struct {
	legacy.Codec20260111
}

func (c messagePreservingCodec) DownconvertResponseJSON(op string, canonicalRaw []byte) ([]byte, error) {
	down, err := c.Codec20260111.DownconvertResponseJSON(op, canonicalRaw)
	if err != nil {
		return nil, err
	}
	// Keep "message" key so processCheckoutResponse message sanitization splices res.RawBody.
	return bytes.ReplaceAll(down, []byte(`"content":`), []byte(`"message":`)), nil
}

func TestEnvelopeEngineLegacyPostDownconvertMutationsRevalidate(t *testing.T) {
	newEngine := func(t *testing.T, svc transport.CheckoutService, inner schema.RawVersionCodec) (*transport.ServiceWrapper, *countingRawCodec) {
		t.Helper()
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
			legacy.Version20260111,
			transport.Handlers{Checkout: svc},
			transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
		)
		if err != nil {
			t.Fatalf("BuildMerchantProfile(2026-01-11): %v", err)
		}
		counter := &countingRawCodec{inner: inner}
		reg := schema.DefaultCodecRegistry().Clone()
		reg.Register(counter)

		wrap := transport.NewServiceWrapperFromHandlers(
			transport.Handlers{Checkout: svc},
			transport.WithServerProfiles(profCanonical, profLegacy),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return profLegacy, nil
			}),
			transport.WithCodecRegistry(reg),
		)
		return wrap, counter
	}

	makeEnv := func() *transport.OperationEnvelope {
		return &transport.OperationEnvelope{
			Operation: transport.OpCreateCheckout,
			Meta: transport.RequestMeta{
				Transport:          transport.TransportREST,
				AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-01-11"`,
			},
			RawRequest: json.RawMessage(`{"currency":"USD","line_items":[{"item_id":"sku_mut","title":"Mutated Tea","unit_price":1500,"quantity":1}]}`),
		}
	}

	t.Run("CheckoutWireFinalizer_valid_mutation_revalidates", func(t *testing.T) {
		svc := &finalizingLegacyCheckoutSvc{
			finalize: func(raw []byte) ([]byte, error) {
				return schema.SpliceTopLevelFields(raw, map[string]json.RawMessage{
					"com.vendor.signed": json.RawMessage(`true`),
				})
			},
		}
		wrap, counter := newEngine(t, svc, legacy.Codec20260111{})
		res, err := wrap.HandleEnvelope(t.Context(), makeEnv())
		if err != nil {
			t.Fatalf("HandleEnvelope: %v", err)
		}
		if !bytes.Contains(res.RawBody, []byte(`"com.vendor.signed":true`)) {
			t.Fatalf("expected finalized extension in response: %s", res.RawBody)
		}
		// 1 for inbound request + 1 for unmarshalResponseUCPMeta + 1 for mutated response re-normalization.
		if got := counter.normalizeCalls.Load(); got != 3 {
			t.Fatalf("NormalizeRequestJSON calls = %d, want 3 (mutated response must re-normalize)", got)
		}
	})

	t.Run("CheckoutWireFinalizer_invalid_mutation_rejected", func(t *testing.T) {
		svc := &finalizingLegacyCheckoutSvc{
			finalize: func(raw []byte) ([]byte, error) {
				return schema.SpliceTopLevelFields(raw, map[string]json.RawMessage{
					"status": json.RawMessage(`"not_a_valid_status"`),
				})
			},
		}
		wrap, counter := newEngine(t, svc, legacy.Codec20260111{})
		_, err := wrap.HandleEnvelope(t.Context(), makeEnv())
		if !errors.Is(err, transport.ErrInvalidResponse) {
			t.Fatalf("HandleEnvelope error = %v, want %v", err, transport.ErrInvalidResponse)
		}
		if got := counter.normalizeCalls.Load(); got != 3 {
			t.Fatalf("NormalizeRequestJSON calls = %d, want 3", got)
		}
	})

	t.Run("messages_sanitization_splice_revalidates", func(t *testing.T) {
		svc := &finalizingLegacyCheckoutSvc{
			messages: []schema.CheckoutMessage{{
				Type:    "info",
				Code:    "contact_info",
				Message: "Contact buyer@example.com for details",
			}},
		}
		wrap, counter := newEngine(t, svc, messagePreservingCodec{})
		res, err := wrap.HandleEnvelope(t.Context(), makeEnv())
		if err != nil {
			t.Fatalf("HandleEnvelope: %v", err)
		}
		if bytes.Contains(res.RawBody, []byte("buyer@example.com")) {
			t.Fatalf("expected PII to be scrubbed from response: %s", res.RawBody)
		}
		// 1 for inbound request + 1 for spliced response re-normalization.
		if got := counter.normalizeCalls.Load(); got != 2 {
			t.Fatalf("NormalizeRequestJSON calls = %d, want 2 (spliced response must re-normalize)", got)
		}
	})
}

func TestLegacyBidirectionalBuyerConsentAndFulfillment(t *testing.T) {
	c := legacy.Codec20260408{}

	// 1. Legacy 2026-04-08 flat boolean consent -> canonical 2026-08-25 reverse-DNS map.
	legacyReq := []byte(`{
		"currency": "USD",
		"line_items": [{"item": {"id": "sku_1"}, "quantity": 1}],
		"buyer": {
			"email": "ada@example.com",
			"consent": {"analytics": true, "marketing": false, "sale_of_data": false, "preferences": true}
		},
		"fulfillment": {
			"methods": [{
				"id": "m1",
				"type": "shipping",
				"line_item_ids": ["li_1"],
				"destinations": [{"id": "d1", "type": "shipping_address", "address_country": "US", "address_locality": "NYC"}],
				"selected_destination_id": "d1",
				"groups": [{"id": "g1", "line_item_ids": ["li_1"], "selected_option_id": "ship_std"}]
			}]
		}
	}`)
	var req schema.CreateCheckoutRequest
	if err := c.DecodeRequest(transport.OpCreateCheckout, legacyReq, &req); err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	bc, ok, err := req.BuyerConsent()
	if err != nil || !ok {
		t.Fatalf("BuyerConsent() = (%+v, %v, %v)", bc, ok, err)
	}
	if g, found := bc.IsGranted(schema.ConsentPurposeAnalytics); !found || !g {
		t.Fatalf("analytics consent = (%v, %v), want (true, true)", g, found)
	}
	if g, found := bc.IsGranted(schema.ConsentPurposeSaleOrSharing); !found || g {
		t.Fatalf("sale_or_sharing consent = (%v, %v), want (false, true)", g, found)
	}
	// Structured methods[] preserved losslessly during normalization.
	methods, hasStruct, err := req.Fulfillment.StructuredMethods()
	if err != nil || !hasStruct || len(methods) != 1 || methods[0].ID != "m1" {
		t.Fatalf("StructuredMethods() lost during normalization: (%+v, %v, %v)", methods, hasStruct, err)
	}

	// 2. Canonical 2026-08-25 response -> legacy 2026-04-08 wire JSON.
	canonicalResp := []byte(`{
		"id": "chk_1",
		"status": "incomplete",
		"buyer": {
			"consent": {
				"dev.ucp.consent.analytics": {"granted": true, "source": "platform"},
				"dev.ucp.consent.sale_or_sharing": {"granted": false, "source": "business"}
			}
		},
		"fulfillment": {
			"methods": ["shipping"],
			"selected_option_id": "ship_std",
			"destination": {"country": "US", "locality": "Mountain View", "region": "CA"},
			"options": [{"id": "ship_std", "title": "Standard", "cost": {"amount": 500, "currency": "USD"}}]
		}
	}`)
	down, err := c.DownconvertResponseJSON(transport.OpCreateCheckout, canonicalResp)
	if err != nil {
		t.Fatalf("DownconvertResponseJSON: %v", err)
	}
	var wire struct {
		Buyer struct {
			Consent map[string]bool `json:"consent"`
		} `json:"buyer"`
		Fulfillment struct {
			Methods []struct {
				Type         string           `json:"type"`
				Destinations []map[string]any `json:"destinations"`
			} `json:"methods"`
		} `json:"fulfillment"`
	}
	if err := json.Unmarshal(down, &wire); err != nil {
		t.Fatalf("Unmarshal downconverted: %v\nraw=%s", err, down)
	}
	if !wire.Buyer.Consent["analytics"] || wire.Buyer.Consent["sale_of_data"] {
		t.Fatalf("unexpected downconverted buyer.consent: %+v", wire.Buyer.Consent)
	}
	if len(wire.Fulfillment.Methods) != 1 || wire.Fulfillment.Methods[0].Type != "shipping" {
		t.Fatalf("expected structured fulfillment.methods on downconvert, got %+v", wire.Fulfillment.Methods)
	}
	if wire.Fulfillment.Methods[0].Destinations[0]["address_country"] != "US" {
		t.Fatalf("expected Schema.org address_country in downconverted destination, got %+v", wire.Fulfillment.Methods[0].Destinations[0])
	}
}
