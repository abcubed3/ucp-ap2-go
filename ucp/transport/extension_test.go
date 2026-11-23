package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

type stubA2ACommerceClient struct {
	endpoint string
	item     *schema.CatalogItem
}

func (s *stubA2ACommerceClient) SearchCatalog(_ context.Context, _ *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error] {
	return func(yield func(*schema.CatalogItem, error) bool) {
		yield(s.item, nil)
	}
}

func (s *stubA2ACommerceClient) LookupCatalogItem(_ context.Context, _ string) (*schema.CatalogItem, error) {
	return s.item, nil
}

func (s *stubA2ACommerceClient) SearchLocations(_ context.Context, _ *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	return func(func(*schema.Location, error) bool) {}
}

func (s *stubA2ACommerceClient) LookupLocation(_ context.Context, id string) (*schema.Location, error) {
	return &schema.Location{ID: id, Name: "A2A Store", Address: schema.PostalAddress{Country: "US"}}, nil
}

func (s *stubA2ACommerceClient) CreateCart(_ context.Context, _ *schema.CreateCartRequest) (*schema.Cart, error) {
	return &schema.Cart{ID: "cart_a2a", Status: "active", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) GetCart(_ context.Context, id string) (*schema.Cart, error) {
	return &schema.Cart{ID: id, Status: "active", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) UpdateCart(_ context.Context, id string, _ *schema.UpdateCartRequest) (*schema.Cart, error) {
	return &schema.Cart{ID: id, Status: "active", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) CancelCart(_ context.Context, id string) (*schema.Cart, error) {
	return &schema.Cart{ID: id, Status: "canceled", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_a2a", Status: "ready_for_complete", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "ready_for_complete", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) UpdateCheckout(_ context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "ready_for_complete", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) CompleteCheckout(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "completed", Currency: "USD"}, nil
}

func (s *stubA2ACommerceClient) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: id, Status: "canceled", Currency: "USD"}, nil
}

func TestTransportRegistryA2AAndEmbeddedBindings(t *testing.T) {
	ctx := t.Context()

	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string]discovery.ServiceEntry{
				DefaultShoppingService: {
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/overview",
					REST: &schema.TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint: "https://shop.merchant.example/ucp",
					},
					MCP: &schema.TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						Endpoint: "https://shop.merchant.example/mcp",
					},
					A2A: &schema.TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/a2a.agent.json",
						Endpoint: "https://shop.merchant.example/a2a",
					},
					Embedded: &schema.TransportBinding{
						Schema:         "https://ucp.dev/2026-08-25/services/shopping/embedded.json",
						ContinueURL:    "https://shop.merchant.example/embedded/checkout",
						AllowedOrigins: []string{"https://agent.example", "https://checkout.partner.example"},
					},
				},
			},
			Capabilities: []discovery.Capability{
				{
					Name:    schema.CapabilityCheckoutID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				},
			},
		},
	}

	gotTransports := SupportedTransports(profile, "")
	wantTransports := []TransportKind{TransportREST, TransportMCP, TransportA2A, TransportEmbedded}
	if !slices.Equal(gotTransports, wantTransports) {
		t.Fatalf("SupportedTransports = %v, want %v", gotTransports, wantTransports)
	}

	reg := NewTransportRegistry()
	var a2aCalledWith string
	if err := reg.RegisterA2A(DefaultShoppingService, A2ATransportAdapterFunc(func(_ context.Context, service string, binding *schema.TransportBinding, _ *discovery.Profile) (CommerceClient, error) {
		a2aCalledWith = service + ":" + binding.Endpoint
		return &stubA2ACommerceClient{
			endpoint: binding.Endpoint,
			item: &schema.CatalogItem{
				ID:    "a2a_sku_1",
				Title: "A2A Espresso",
				Price: schema.Money{Amount: 1999, Currency: "USD"},
			},
		}, nil
	})); err != nil {
		t.Fatalf("RegisterA2A: %v", err)
	}

	if err := reg.RegisterEmbedded(DefaultShoppingService, EmbeddedCheckoutAdapterFunc(func(_ context.Context, _ string, binding *schema.TransportBinding, chk *schema.Checkout) (*EmbeddedHandoffDescriptor, error) {
		return &EmbeddedHandoffDescriptor{
			ContinueURL:    chk.ContinueURL,
			AllowedOrigins: slices.Clone(binding.AllowedOrigins),
			SessionID:      chk.UCP.SessionID,
		}, nil
	})); err != nil {
		t.Fatalf("RegisterEmbedded: %v", err)
	}

	a2aClient, a2aBinding, err := reg.ResolveA2A(ctx, profile, DefaultShoppingService)
	if err != nil {
		t.Fatalf("ResolveA2A: %v", err)
	}
	if a2aCalledWith != "dev.ucp.shopping:https://shop.merchant.example/a2a" {
		t.Fatalf("unexpected A2A adapter binding: %q", a2aCalledWith)
	}
	if a2aBinding.Endpoint != "https://shop.merchant.example/a2a" {
		t.Fatalf("a2aBinding.Endpoint = %q", a2aBinding.Endpoint)
	}
	item, err := a2aClient.LookupCatalogItem(ctx, "a2a_sku_1")
	if err != nil || item.Title != "A2A Espresso" {
		t.Fatalf("a2aClient.LookupCatalogItem = (%+v, %v)", item, err)
	}

	chk := &schema.Checkout{
		UCP:         &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "sess_emb_1"},
		ID:          "chk_emb_1",
		Status:      "requires_escalation",
		ContinueURL: "https://shop.merchant.example/embedded/checkout?token=abc",
	}
	desc, err := reg.ResolveEmbedded(ctx, profile, "", chk)
	if err != nil {
		t.Fatalf("ResolveEmbedded: %v", err)
	}
	if desc.ContinueURL != chk.ContinueURL || desc.SessionID != "sess_emb_1" {
		t.Fatalf("unexpected EmbeddedHandoffDescriptor: %+v", desc)
	}
	if !slices.Equal(desc.AllowedOrigins, []string{"https://agent.example", "https://checkout.partner.example"}) {
		t.Fatalf("AllowedOrigins = %v", desc.AllowedOrigins)
	}

	// Reject insecure http or userinfo in continue_url.
	for _, badURL := range []string{
		"http://shop.merchant.example/embedded/checkout",
		"https://alice:secret@shop.merchant.example/embedded/checkout",
	} {
		badDesc := &EmbeddedHandoffDescriptor{ContinueURL: badURL, SessionID: "s1"}
		if err := badDesc.Validate(); !errors.Is(err, ErrInvalidContinueURL) {
			t.Fatalf("Validate(%q) err = %v, want ErrInvalidContinueURL", badURL, err)
		}
	}
}

type spyHook struct {
	telemetry.NopHook
	events []telemetry.TransportEvent
}

func (s *spyHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	s.events = append(s.events, ev)
}

type stubMerchantSvc struct {
	chk *schema.Checkout
	err error
}

func (s *stubMerchantSvc) SearchCatalog(context.Context, *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return &schema.CatalogSearchResponse{}, nil
}
func (s *stubMerchantSvc) LookupCatalogItem(context.Context, string) (*schema.CatalogItem, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) SearchLocations(context.Context, *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{}, nil
}
func (s *stubMerchantSvc) LookupLocation(context.Context, string) (*schema.Location, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) CreateCart(context.Context, *schema.CreateCartRequest) (*schema.Cart, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) GetCart(context.Context, string) (*schema.Cart, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) UpdateCart(context.Context, string, *schema.UpdateCartRequest) (*schema.Cart, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) CancelCart(context.Context, string) (*schema.Cart, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return s.chk, s.err
}
func (s *stubMerchantSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return s.chk, s.err
}
func (s *stubMerchantSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return s.chk, s.err
}
func (s *stubMerchantSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return s.chk, s.err
}
func (s *stubMerchantSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return s.chk, s.err
}

func TestServiceWrapperSessionLockAndPIIScrubbing(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
				{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"},
			},
		},
	}
	agentAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
				{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"},
			},
		},
	}
	agentNoAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}

	hook := &spyHook{}
	svc := &stubMerchantSvc{
		chk: &schema.Checkout{
			ID:       "chk_lock_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID: "li_1", ItemID: "sku_1", Title: "Widget", Quantity: 1,
				UnitPrice:  schema.Money{Amount: 1000, Currency: "USD"},
				TotalPrice: schema.Money{Amount: 1000, Currency: "USD"},
			}},
			Totals: []schema.Total{{Type: "total", Amount: 1000}},
		},
	}

	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithTelemetryHook(hook),
		WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
			if profileURL == "https://agent-downgrade.example/.well-known/ucp" {
				return agentNoAP2, nil
			}
			return agentAP2, nil
		}),
	)

	createRes, err := wrapper.CreateCheckout(ctx, RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-ap2.example/.well-known/ucp"`,
	}, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if createRes.Negotiated == nil || createRes.Negotiated.SessionID != "chk_lock_1" {
		t.Fatalf("unexpected negotiated meta: %+v", createRes.Negotiated)
	}

	// Attempt downgrade without AP2 extension -> must fail with ErrAP2SessionLockViolation.
	if _, err := wrapper.CompleteCheckout(ctx, RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-downgrade.example/.well-known/ucp"`,
	}, "chk_lock_1", &schema.CompleteCheckoutRequest{}); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("CompleteCheckout(downgrade) err = %v, want ErrAP2SessionLockViolation", err)
	}

	// RecoverableError containing accidental buyer PII must be scrubbed before returning.
	svc.chk = nil
	svc.err = &schema.RecoverableError{
		Code:      "payment_declined",
		Severity:  "recoverable",
		Message:   "Declined card 4111-1111-1111-1111 for ada@example.com phone 555-867-5309",
		Retryable: true,
	}
	recRes, err := wrapper.CompleteCheckout(ctx, RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-ap2.example/.well-known/ucp"`,
	}, "chk_lock_1", &schema.CompleteCheckoutRequest{})
	if err != nil {
		t.Fatalf("CompleteCheckout(recoverable) unexpected err = %v", err)
	}
	if recRes.Recoverable == nil {
		t.Fatal("expected Recoverable payload")
	}
	tErr := NewRecoverableError(recRes.Recoverable)
	for _, pii := range []string{"ada@example.com", "555-867-5309", "4111-1111-1111-1111"} {
		if strings.Contains(tErr.Error(), pii) || strings.Contains(recRes.Recoverable.Message, pii) {
			t.Fatalf("PII %q leaked in recoverable error: %q", pii, tErr.Error())
		}
	}
	if len(hook.events) != 3 || !hook.events[2].RecoverableDecline || hook.events[2].StatusCode != http.StatusOK {
		t.Fatalf("unexpected telemetry events: %+v", hook.events)
	}
}

func TestServiceWrapperOperationCapabilityEnforcement(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCatalogID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"},
				{Name: schema.CapabilityLocationID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/location"},
				{Name: schema.CapabilityCartID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"},
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}
	catalogOnlyAgent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCatalogID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"},
			},
		},
	}

	svc := &stubMerchantSvc{
		chk: &schema.Checkout{
			ID:       "chk_unauth",
			Status:   "ready_for_complete",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 100}},
		},
	}
	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return catalogOnlyAgent, nil
		}),
	)

	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://catalog-agent.example/.well-known/ucp"`,
	}

	// SearchCatalog is permitted because dev.ucp.shopping.catalog was negotiated.
	if _, err := wrapper.SearchCatalog(ctx, meta, &schema.CatalogSearchRequest{}); err != nil {
		t.Fatalf("SearchCatalog unexpected err = %v", err)
	}

	// CreateCart, CreateCheckout, and SearchLocations must be rejected with ErrUnsupportedCapability.
	if _, err := wrapper.CreateCart(ctx, meta, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{ItemID: "sku_1", Quantity: 1}},
	}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("CreateCart(catalog-only agent) err = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{
		Currency: "USD",
	}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("CreateCheckout(catalog-only agent) err = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := wrapper.SearchLocations(ctx, meta, &schema.LocationSearchRequest{}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("SearchLocations(catalog-only agent) err = %v, want ErrUnsupportedCapability", err)
	}
}

func TestDiscoverServiceBindingsRequiresServiceAuthority(t *testing.T) {
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string]discovery.ServiceEntry{
				DefaultShoppingService: {
					Version: schema.SpecVersion,
					REST: &schema.TransportBinding{
						Endpoint: "https://shop.merchant.example/ucp",
					},
				},
			},
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}
	if _, err := DiscoverServiceBindings(prof, DefaultShoppingService); !errors.Is(err, discovery.ErrAuthorityMismatch) {
		t.Fatalf("DiscoverServiceBindings(no spec/schema) err = %v, want ErrAuthorityMismatch", err)
	}
}

func TestServiceWrapperRefreshesStaleCheckoutRawJSON(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}

	var stored schema.Checkout
	if err := json.Unmarshal([]byte(`{
		"id":"chk_raw_1",
		"status":"ready_for_complete",
		"currency":"USD",
		"line_items":[{"id":"li_1","item_id":"sku_1","title":"Widget","quantity":1,"unit_price":{"amount":1000,"currency":"USD"},"total_price":{"amount":1000,"currency":"USD"}}],
		"totals":[{"type":"total","amount":1000}]
	}`), &stored); err != nil {
		t.Fatalf("Unmarshal initial checkout: %v", err)
	}
	if len(stored.RawJSON) == 0 {
		t.Fatal("expected non-empty initial stored.RawJSON")
	}

	svc := &stubMerchantSvc{chk: &stored}
	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`,
	}

	// 1. Stored checkout had UCP == nil; prepareSession/executeCheckoutCall injects UCP
	// and must refresh RawBody/RawJSON so "ucp" is emitted on the wire.
	res1, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if !bytes.Contains(res1.RawBody, []byte(`"ucp"`)) {
		t.Fatalf("expected injected ucp meta in wire RawBody, got %s", res1.RawBody)
	}

	// 2. Mutate stored.Status without clearing stored.RawJSON; wire output must emit updated status.
	stored.Status = "canceled"
	res2, err := wrapper.CancelCheckout(ctx, meta, "chk_raw_1")
	if err != nil {
		t.Fatalf("CancelCheckout: %v", err)
	}
	var wireChk schema.Checkout
	if err := json.Unmarshal(res2.RawBody, &wireChk); err != nil {
		t.Fatalf("Unmarshal wire response: %v", err)
	}
	if wireChk.Status != "canceled" {
		t.Fatalf("wire status = %q, want canceled (raw=%s)", wireChk.Status, res2.RawBody)
	}

	// 3. Verify non-stale signed RawJSON with detached ap2.merchant_authorization is preserved verbatim.
	var signedChk schema.Checkout
	signedWire := []byte(`{"id":"chk_raw_2","status":"ready_for_complete","currency":"USD","ucp":{"version":"2026-08-25","session_id":"chk_raw_2","capabilities":[{"name":"dev.ucp.shopping.checkout","version":"2026-08-25","spec":"https://ucp.dev/spec/checkout"}]},"line_items":[],"totals":[{"type":"total","amount":500}],"ap2":{"merchant_authorization":"hdr..sig"}}`)
	if err := json.Unmarshal(signedWire, &signedChk); err != nil {
		t.Fatalf("Unmarshal signedWire: %v", err)
	}
	svc.chk = &signedChk
	res3, err := wrapper.GetCheckout(ctx, meta, "chk_raw_2")
	if err != nil {
		t.Fatalf("GetCheckout(signed): %v", err)
	}
	if !bytes.Equal(res3.RawBody, signedWire) {
		t.Fatalf("expected non-stale signed RawJSON preserved verbatim:\ngot:  %s\nwant: %s", res3.RawBody, signedWire)
	}
}

func TestServiceWrapperBoundedSessionLRUEvictsUnlockedFirst(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
				{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"},
			},
		},
	}
	agentAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
	}
	agentPlain := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}

	svc := &stubMerchantSvc{}
	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithMaxSessions(3),
		WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
			if strings.Contains(profileURL, "ap2") {
				return agentAP2, nil
			}
			return agentPlain, nil
		}),
	)

	createSession := func(id, agentURL string) {
		t.Helper()
		svc.chk = &schema.Checkout{
			ID:       id,
			Status:   "ready_for_complete",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 100}},
		}
		if _, err := wrapper.CreateCheckout(ctx, RequestMeta{
			Transport:          TransportREST,
			AgentProfileHeader: fmt.Sprintf(`profile=%q`, agentURL),
		}, &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil {
			t.Fatalf("CreateCheckout(%s): %v", id, err)
		}
	}

	// Create 1 AP2-locked session first, then 2 unlocked sessions (filling capacity=3).
	createSession("chk_locked_1", "https://agent-ap2.example/.well-known/ucp")
	createSession("chk_plain_1", "https://agent-plain.example/.well-known/ucp")
	createSession("chk_plain_2", "https://agent-plain.example/.well-known/ucp")

	// Touch chk_plain_1 so chk_plain_2 becomes the oldest unlocked entry.
	svc.chk = &schema.Checkout{ID: "chk_plain_1", Status: "ready_for_complete", Currency: "USD", Totals: []schema.Total{{Type: "total", Amount: 100}}}
	if _, err := wrapper.GetCheckout(ctx, RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-plain.example/.well-known/ucp"`,
	}, "chk_plain_1"); err != nil {
		t.Fatalf("GetCheckout(chk_plain_1): %v", err)
	}

	// Creating a 4th session must evict chk_plain_2 (unlocked) rather than chk_locked_1 (AP2-locked)!
	createSession("chk_locked_2", "https://agent-ap2.example/.well-known/ucp")

	wrapper.sessionMu.Lock()
	totalSessions := len(wrapper.sessionMap)
	_, hasLocked1 := wrapper.sessionMap["chk_locked_1"]
	_, hasPlain1 := wrapper.sessionMap["chk_plain_1"]
	_, hasPlain2 := wrapper.sessionMap["chk_plain_2"]
	wrapper.sessionMu.Unlock()

	if totalSessions != 3 {
		t.Fatalf("sessionMap len = %d, want 3", totalSessions)
	}
	if !hasLocked1 || !hasPlain1 || hasPlain2 {
		t.Fatalf("unexpected eviction state: hasLocked1=%v hasPlain1=%v hasPlain2=%v", hasLocked1, hasPlain1, hasPlain2)
	}

	// Downgrading chk_locked_1 must STILL fail because its AP2 lock was preserved.
	if _, err := wrapper.GetCheckout(ctx, RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-plain.example/.well-known/ucp"`,
	}, "chk_locked_1"); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("GetCheckout(downgrade chk_locked_1) err = %v, want ErrAP2SessionLockViolation", err)
	}

	// Fill remaining unlocked slot with an AP2-locked session (evicts chk_plain_1).
	createSession("chk_locked_3", "https://agent-ap2.example/.well-known/ucp")

	// When all slots hold AP2-locked sessions, a new session must fail closed with
	// ErrCapacityExceeded rather than evicting an existing AP2 lock.
	svc.chk = &schema.Checkout{
		ID:       "chk_locked_4",
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 100}},
	}
	if _, err := wrapper.CreateCheckout(ctx, RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-ap2.example/.well-known/ucp"`,
	}, &schema.CreateCheckoutRequest{Currency: "USD"}); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("CreateCheckout(chk_locked_4 when full of AP2 locks) err = %v, want ErrCapacityExceeded", err)
	}

	wrapper.sessionMu.Lock()
	_, stillLocked1 := wrapper.sessionMap["chk_locked_1"]
	_, stillLocked2 := wrapper.sessionMap["chk_locked_2"]
	_, stillLocked3 := wrapper.sessionMap["chk_locked_3"]
	_, hasLocked4 := wrapper.sessionMap["chk_locked_4"]
	wrapper.sessionMu.Unlock()
	if !stillLocked1 || !stillLocked2 || !stillLocked3 || hasLocked4 {
		t.Fatalf("unexpected all-locked state: l1=%v l2=%v l3=%v l4=%v", stillLocked1, stillLocked2, stillLocked3, hasLocked4)
	}
}
