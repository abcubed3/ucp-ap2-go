package rest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type CheckoutSvc struct {
	lastReqID string
	lastReq   *schema.CreateCheckoutRequest
}

func (s *CheckoutSvc) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.lastReqID = transport.RequestIDFromContext(ctx)
	s.lastReq = req
	item := schema.ItemRef{ID: "sku_1", Title: "Widget", Price: 1500}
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
	return &schema.Checkout{
		ID:       "chk_rest_p15",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     item,
			Quantity: qty,
			Totals:   []schema.Total{{Type: "subtotal", Amount: item.Price * qty}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: item.Price * qty}},
	}, nil
}

func (s *CheckoutSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *CheckoutSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *CheckoutSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (s *CheckoutSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func TestRESTResponseSigningRequestIDAndLegacyCodecs(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	svc := &CheckoutSvc{}
	profCanonical, err := transport.BuildMerchantProfile(
		"https://shop.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: svc},
		transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(canonical): %v", err)
	}
	prof20260111, err := transport.BuildMerchantProfile(
		"https://shop.example",
		legacy.Version20260111,
		transport.Handlers{Checkout: svc},
		transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(2026-01-11): %v", err)
	}

	handler := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		rest.WithSignResponses(signing.SignOptions{
			KeyID:             "merchant-resp-k1",
			PrivateKey:        priv,
			Clock:             clock,
			CoveredComponents: []string{"@status", "content-digest", "request-id", `"@method";req`, `"@authority";req`},
		}),
		rest.WithWrapperOptions(
			transport.WithServerProfiles(profCanonical, prof20260111),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof20260111, nil
			}),
			transport.WithLegacyCodecs(),
			transport.WithClock(clock),
		),
	)

	// Send a 2026-01-11 legacy checkout request with flat line_items and explicit Request-Id.
	reqBody := []byte(`{"currency":"USD","line_items":[{"item_id":"sku_legacy_rest","title":"Cap","unit_price":1800,"quantity":1}]}`)
	req := httptest.NewRequest(http.MethodPost, "https://shop.example/checkout-sessions", bytes.NewReader(reqBody))
	req.Host = "shop.example"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent", version="2026-01-11"`)
	req.Header.Set(transport.HeaderRequestID, "rest-corr-2026")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", resp.StatusCode, rec.Body.String())
	}
	if got := resp.Header.Get(transport.HeaderRequestID); got != "rest-corr-2026" {
		t.Fatalf("response Request-Id = %q, want rest-corr-2026", got)
	}
	if svc.lastReqID != "rest-corr-2026" {
		t.Fatalf("handler ctx Request-Id = %q, want rest-corr-2026", svc.lastReqID)
	}
	if svc.lastReq == nil || len(svc.lastReq.LineItems) != 1 || svc.lastReq.LineItems[0].Item.ID != "sku_legacy_rest" {
		t.Fatalf("canonical handler did not receive normalized legacy request: %+v", svc.lastReq)
	}

	// Verify RFC 9421 response signature covering @status, content-digest, request-id, @method;req, @authority;req.
	vRes, err := signing.VerifyResponse(resp, req, signing.VerifyOptions{
		Resolver:           signing.StaticKeyResolver("merchant-resp-k1", &priv.PublicKey),
		Clock:              clock,
		RequiredComponents: []string{"@status", "content-digest", "request-id", `"@method";req`, `"@authority";req`},
	})
	if err != nil {
		t.Fatalf("VerifyResponse(REST): %v", err)
	}

	// Verify down-converted 2026-01-11 wire payload.
	var wire struct {
		UCP struct {
			Version      string            `json:"version"`
			Capabilities []json.RawMessage `json:"capabilities"`
		} `json:"ucp"`
		LineItems []struct {
			ItemID    string `json:"item_id"`
			UnitPrice int64  `json:"unit_price"`
		} `json:"line_items"`
	}
	if err := json.Unmarshal(vRes.Body, &wire); err != nil {
		t.Fatalf("unmarshal 2026-01-11 response: %v (body=%s)", err, vRes.Body)
	}
	if wire.UCP.Version != legacy.Version20260111 || len(wire.UCP.Capabilities) == 0 {
		t.Fatalf("unexpected 2026-01-11 ucp block: %+v", wire.UCP)
	}
	if len(wire.LineItems) != 1 || wire.LineItems[0].ItemID != "sku_legacy_rest" || wire.LineItems[0].UnitPrice != 1800 {
		t.Fatalf("unexpected 2026-01-11 line_items: %+v", wire.LineItems)
	}

	// Verify UCP-Negotiated-Version header routing (e.g. behind a reverse proxy without UCP-Agent).
	noAgentHandler := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		rest.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithLegacyCodecs(),
		),
	)
	req408 := httptest.NewRequest(http.MethodPost, "https://shop.example/checkout-sessions", bytes.NewReader([]byte(`{"currency":"USD","line_items":[{"item_id":"sku_408","quantity":1}]}`)))
	req408.Header.Set("Content-Type", "application/json")
	req408.Header.Set(transport.HeaderNegotiatedVersion, legacy.Version20260408)
	rec408 := httptest.NewRecorder()
	noAgentHandler.ServeHTTP(rec408, req408)
	if rec408.Code != http.StatusCreated {
		t.Fatalf("2026-04-08 via UCP-Negotiated-Version status = %d, want 201 (body=%s)", rec408.Code, rec408.Body.String())
	}
	if !transport.ValidateRequestID(rec408.Header().Get(transport.HeaderRequestID)) {
		t.Fatalf("expected auto-generated valid Request-Id on response, got %q", rec408.Header().Get(transport.HeaderRequestID))
	}
}

func TestRESTSignedRequestWithMinifiedGoogleLegacyProfiles(t *testing.T) {
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("g-sig-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	jwkBytes, err := json.Marshal(agentJWK)
	if err != nil {
		t.Fatalf("Marshal(agentJWK): %v", err)
	}

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	profileBodies := map[string]string{
		"/profiles/ucp.json":            `{"keys":[` + string(jwkBytes) + `,{"kty":"OKP","use":"enc","kid":"enc-x1","crv":"X25519","x":"QZ3G0FHgwBIWoN6xkQPPLxIqnU0qkWVqXQjvFeNJLH8"}],"signing_keys":[` + string(jwkBytes) + `],"ucp":{"version":"2026-04-08","services":{"dev.ucp.shopping":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/overview","transport":"rest","schema":"https://ucp.dev/2026-04-08/services/shopping/rest.openapi.json"}]},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/checkout","schema":"https://ucp.dev/2026-04-08/schemas/shopping/checkout.json"}],"dev.ucp.shopping.fulfillment":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/fulfillment","schema":"https://ucp.dev/2026-04-08/schemas/shopping/fulfillment.json","extends":"dev.ucp.shopping.checkout"}]},"payment_handlers":{"com.google.pay":[{"id":"gpay_01_23","version":"2026-01-23","spec":"https://pay.google.com/gp/p/ucp/2026-01-23","schema":"https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json","available_instruments":[{"type":"card"}]}]}}}`,
		"/profiles/2026-01-23/ucp.json": `{"keys":[` + string(jwkBytes) + `],"signing_keys":[` + string(jwkBytes) + `],"ucp":{"version":"2026-01-23","services":{"dev.ucp.shopping":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/overview","transport":"rest","schema":"https://ucp.dev/2026-01-23/services/shopping/openapi.json"}]},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/checkout","schema":"https://ucp.dev/2026-01-23/schemas/shopping/checkout.json"}],"dev.ucp.shopping.fulfillment":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/fulfillment","schema":"https://ucp.dev/2026-01-23/schemas/shopping/fulfillment.json","extends":"dev.ucp.shopping.checkout"}]},"payment_handlers":{"com.google.pay":[{"id":"gpay_01_23","version":"2026-01-23","spec":"https://pay.google.com/gp/p/ucp/2026-01-23","schema":"https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json"}]}}}`,
	}
	profSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := profileBodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(profSrv.Client()),
		discovery.WithLegacyCodecs(),
	)

	for _, tc := range []struct {
		version string
		path    string
	}{
		{legacy.Version20260408, "/profiles/ucp.json"},
		{legacy.Version20260123, "/profiles/2026-01-23/ucp.json"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			svc := &CheckoutSvc{}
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
				tc.version,
				transport.Handlers{Checkout: svc},
				transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
				transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
					schema.FulfillmentExtensionID: {{
						Version: tc.version,
						Spec:    "https://ucp.dev/" + tc.version + "/specification/fulfillment",
						Schema:  "https://ucp.dev/" + tc.version + "/schemas/shopping/fulfillment.json",
						Extends: []string{schema.CapabilityCheckoutID},
					}},
				}),
			)
			if err != nil {
				t.Fatalf("BuildMerchantProfile(%s): %v", tc.version, err)
			}

			handler := rest.NewHandlerFromHandlers(
				transport.Handlers{Checkout: svc},
				rest.WithVerifySignatures(signing.VerifyOptions{Clock: clock}),
				rest.WithWrapperOptions(
					transport.WithServerProfiles(profCanonical, profLegacy),
					transport.WithProfileFetcher(fetcher),
					transport.WithLegacyCodecs(),
					transport.WithClock(clock),
				),
			)

			reqBody := []byte(`{"currency":"USD","line_items":[{"item":{"id":"product_12345","title":"Shoes","price":5000},"quantity":1}],"fulfillment":{"methods":[{"type":"shipping","selected_destination_id":"addr_1","destinations":[{"id":"addr_1","address_locality":"Sunnyvale","address_region":"CA","postal_code":"94089","address_country":"US"}]}]}}`)
			req := httptest.NewRequest(http.MethodPost, "https://shop.example/checkout-sessions", bytes.NewReader(reqBody))
			req.Host = "shop.example"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("UCP-Agent", `profile="https://agent.example`+tc.path+`"`)
			if err := signing.SignRequest(req, signing.SignOptions{
				KeyID:      "g-sig-k1",
				PrivateKey: agentPriv,
				Clock:      clock,
			}); err != nil {
				t.Fatalf("SignRequest: %v", err)
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
			}
			if svc.lastReq == nil || svc.lastReq.Fulfillment == nil || svc.lastReq.Fulfillment.Destination == nil {
				t.Fatalf("expected normalized fulfillment destination, got %+v", svc.lastReq)
			}
			dst := svc.lastReq.Fulfillment.Destination
			if dst.Country != "US" || dst.Locality != "Sunnyvale" || dst.Region != "CA" {
				t.Fatalf("unexpected normalized destination: %+v", dst)
			}
			var top map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &top); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			var ucpProbe struct {
				Version      string                       `json:"version"`
				Capabilities map[string][]json.RawMessage `json:"capabilities"`
			}
			if err := json.Unmarshal(top["ucp"], &ucpProbe); err != nil {
				t.Fatalf("unmarshal ucp: %v", err)
			}
			if ucpProbe.Version != tc.version {
				t.Fatalf("response ucp.version = %q, want %q", ucpProbe.Version, tc.version)
			}
			fulTop, err := schema.ParseTopLevelEnvelope(ucpProbe.Capabilities[schema.FulfillmentExtensionID][0])
			if err != nil {
				t.Fatalf("ParseTopLevelEnvelope(fulfillment): %v", err)
			}
			if got := string(bytes.TrimSpace(fulTop["extends"])); got != `"`+schema.CapabilityCheckoutID+`"` {
				t.Fatalf("expected single-element extends collapsed to string, got %s", got)
			}
		})
	}
}
