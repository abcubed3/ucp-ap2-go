package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/telemetry"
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

func (s *stubA2ACommerceClient) SearchCatalogPage(_ context.Context, _ *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return &schema.CatalogSearchResponse{Items: []schema.CatalogItem{*s.item}, Total: 1}, nil
}

func (s *stubA2ACommerceClient) LookupCatalog(_ context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	return &schema.CatalogLookupResponse{
		Items: []schema.CatalogLookupEntry{{Product: s.item, Inputs: req.IDs}},
	}, nil
}

func (s *stubA2ACommerceClient) GetProduct(_ context.Context, _ *schema.GetProductRequest) (*schema.CatalogItem, error) {
	return s.item, nil
}

func (s *stubA2ACommerceClient) LookupCatalogItem(_ context.Context, _ string) (*schema.CatalogItem, error) {
	return s.item, nil
}

func (s *stubA2ACommerceClient) SearchLocations(_ context.Context, _ *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	return func(func(*schema.Location, error) bool) {}
}

func (s *stubA2ACommerceClient) SearchLocationsPage(_ context.Context, _ *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{}, nil
}

func (s *stubA2ACommerceClient) LookupLocation(_ context.Context, id string) (*schema.Location, error) {
	return &schema.Location{ID: id, Name: "A2A Store", Address: schema.PostalAddress{Country: "US"}}, nil
}

func (s *stubA2ACommerceClient) LookupLocations(_ context.Context, _ *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	return &schema.LocationLookupResponse{Locations: []schema.Location{}}, nil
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
			Services: map[string][]discovery.ServiceBinding{
				DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint:  "https://shop.merchant.example/ucp",
					},
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "mcp",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						Endpoint:  "https://shop.merchant.example/mcp",
					},
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "a2a",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/a2a.agent.json",
						Endpoint:  "https://shop.merchant.example/a2a",
					},
					{
						Version:        schema.SpecVersion,
						Spec:           "https://ucp.dev/2026-08-25/specification/overview",
						Transport:      "embedded",
						Schema:         "https://ucp.dev/2026-08-25/services/shopping/embedded.json",
						ContinueURL:    "https://shop.merchant.example/embedded/checkout",
						AllowedOrigins: []string{"https://agent.example", "https://checkout.partner.example"},
					},
				},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {
					{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
					},
				},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}

	gotTransports := SupportedTransports(profile, "")
	wantTransports := []TransportKind{TransportREST, TransportMCP, TransportA2A, TransportEmbedded}
	if !slices.Equal(gotTransports, wantTransports) {
		t.Fatalf("SupportedTransports = %v, want %v", gotTransports, wantTransports)
	}

	reg := NewTransportRegistry()
	var a2aCalledWith string
	if err := reg.RegisterA2A(DefaultShoppingService, A2ATransportAdapterFunc(func(_ context.Context, service string, binding *schema.ServiceBinding, _ *discovery.Profile) (CommerceClient, error) {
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

	if err := reg.RegisterEmbedded(DefaultShoppingService, EmbeddedCheckoutAdapterFunc(func(_ context.Context, _ string, binding *schema.ServiceBinding, chk *schema.Checkout) (*EmbeddedHandoffDescriptor, error) {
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
	return &schema.CatalogSearchResponse{Items: []schema.CatalogItem{}}, nil
}
func (s *stubMerchantSvc) LookupCatalogItem(context.Context, string) (*schema.CatalogItem, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) SearchLocations(context.Context, *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{Locations: []schema.Location{}}, nil
}
func (s *stubMerchantSvc) LookupLocation(context.Context, string) (*schema.Location, error) {
	return nil, ErrNotFound
}
func (s *stubMerchantSvc) LookupLocations(context.Context, *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	return &schema.LocationLookupResponse{Locations: []schema.Location{}}, nil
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
	return normalizeStubCheckout(s.chk), s.err
}
func (s *stubMerchantSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return normalizeStubCheckout(s.chk), s.err
}
func (s *stubMerchantSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(s.chk), s.err
}
func (s *stubMerchantSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(s.chk), s.err
}
func (s *stubMerchantSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return normalizeStubCheckout(s.chk), s.err
}

func normalizeStubCheckout(chk *schema.Checkout) *schema.Checkout {
	if chk == nil {
		return nil
	}
	if chk.LineItems == nil {
		chk.LineItems = []schema.LineItem{}
	}
	if chk.Totals == nil {
		chk.Totals = []schema.Total{}
	}
	return chk
}

func TestServiceWrapperSessionLockAndPIIScrubbing(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"}},
			},
		},
	}
	agentAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"}},
			},
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-ap2-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}
	agentNoAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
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
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_1", Title: "Widget", Price: 1000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 1000}},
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
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				schema.CapabilityLocationID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/location"}},
				schema.CapabilityCartID:     {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}
	catalogOnlyAgent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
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
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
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
			Services: map[string][]discovery.ServiceBinding{
				DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Transport: "rest",
						Endpoint:  "https://shop.merchant.example/ucp",
					},
				},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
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
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}

	var stored schema.Checkout
	if err := json.Unmarshal([]byte(`{
		"id":"chk_raw_1",
		"status":"ready_for_complete",
		"currency":"USD",
		"line_items":[{"id":"li_1","item":{"id":"sku_1","title":"Widget","price":1000},"quantity":1,"totals":[{"type":"total","amount":1000}]}],
		"totals":[{"type":"total","amount":1000}]
	}`), &stored); err != nil {
		t.Fatalf("Unmarshal initial checkout: %v", err)
	}
	if len(stored.WireJSON()) == 0 {
		t.Fatal("expected non-empty initial stored.WireJSON()")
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

	// 1. Stored checkout had UCP == nil; ServiceWrapper populates UCP and marshals
	// freshly so "ucp" is emitted on the wire and recorded in WireJSON().
	res1, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if !bytes.Contains(res1.RawBody, []byte(`"ucp"`)) {
		t.Fatalf("expected injected ucp meta in wire RawBody, got %s", res1.RawBody)
	}
	if !bytes.Equal(stored.WireJSON(), res1.RawBody) {
		t.Fatalf("stored.WireJSON() mismatch:\ngot:  %s\nwant: %s", stored.WireJSON(), res1.RawBody)
	}

	// 2. Mutate stored.Status without clearing stored.WireJSON(); wire output must emit updated status.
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
	if !bytes.Equal(stored.WireJSON(), res2.RawBody) {
		t.Fatalf("stored.WireJSON() after CancelCheckout mismatch:\ngot:  %s\nwant: %s", stored.WireJSON(), res2.RawBody)
	}

	// 3. Verify signed checkout with pre-populated ucp, com.vendor.extra, and detached
	// ap2.merchant_authorization preserves RFC 8785 JCS canonical equivalence and extensions.
	var signedChk schema.Checkout
	signedWire := []byte(`{"id":"chk_raw_2","status":"ready_for_complete","currency":"USD","ucp":{"version":"2026-08-25","session_id":"chk_raw_2","capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-08-25","spec":"https://ucp.dev/spec/checkout"}]}},"line_items":[],"totals":[{"type":"total","amount":500}],"com.vendor.extra":{"loyalty_tier":"gold"},"ap2":{"merchant_authorization":"hdr..sig"}}`)
	if err := json.Unmarshal(signedWire, &signedChk); err != nil {
		t.Fatalf("Unmarshal signedWire: %v", err)
	}
	svc.chk = &signedChk
	res3, err := wrapper.GetCheckout(ctx, meta, "chk_raw_2")
	if err != nil {
		t.Fatalf("GetCheckout(signed): %v", err)
	}
	gotCanonExcl, err := jcs.CanonicalizeExcluding(res3.RawBody, "ap2")
	if err != nil {
		t.Fatalf("CanonicalizeExcluding(got): %v", err)
	}
	wantCanonExcl, err := jcs.CanonicalizeExcluding(signedWire, "ap2")
	if err != nil {
		t.Fatalf("CanonicalizeExcluding(want): %v", err)
	}
	if !bytes.Equal(gotCanonExcl, wantCanonExcl) {
		t.Fatalf("JCS canonical equivalence excluding ap2 failed:\ngot:  %s\nwant: %s", gotCanonExcl, wantCanonExcl)
	}
	top, err := schema.ParseTopLevelEnvelope(res3.RawBody)
	if err != nil {
		t.Fatalf("ParseTopLevelEnvelope: %v", err)
	}
	if _, ok := top["com.vendor.extra"]; !ok {
		t.Fatalf("expected com.vendor.extra preserved, got %s", res3.RawBody)
	}
	if !bytes.Contains(top["ap2"], []byte(`"hdr..sig"`)) {
		t.Fatalf("expected ap2.merchant_authorization preserved, got %s", res3.RawBody)
	}
}

func TestServiceWrapperBoundedSessionLRUEvictsUnlockedFirst(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"}},
			},
		},
	}
	agentAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-ap2-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}
	agentPlain := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}

	store := NewMemoryCheckoutSessionStore(3, DefaultSessionTTL, time.Now)
	svc := &stubMerchantSvc{}
	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithCheckoutSessionStore(store),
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

	_, hasLocked1, err := store.Get(ctx, SessionKey{CheckoutID: "chk_locked_1"})
	if err != nil {
		t.Fatalf("store.Get(chk_locked_1): %v", err)
	}
	_, hasPlain1, err := store.Get(ctx, SessionKey{CheckoutID: "chk_plain_1"})
	if err != nil {
		t.Fatalf("store.Get(chk_plain_1): %v", err)
	}
	_, hasPlain2, err := store.Get(ctx, SessionKey{CheckoutID: "chk_plain_2"})
	if err != nil {
		t.Fatalf("store.Get(chk_plain_2): %v", err)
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

	_, stillLocked1, _ := store.Get(ctx, SessionKey{CheckoutID: "chk_locked_1"})
	_, stillLocked2, _ := store.Get(ctx, SessionKey{CheckoutID: "chk_locked_2"})
	_, stillLocked3, _ := store.Get(ctx, SessionKey{CheckoutID: "chk_locked_3"})
	_, hasLocked4, _ := store.Get(ctx, SessionKey{CheckoutID: "chk_locked_4"})
	if !stillLocked1 || !stillLocked2 || !stillLocked3 || hasLocked4 {
		t.Fatalf("unexpected all-locked state: l1=%v l2=%v l3=%v l4=%v", stillLocked1, stillLocked2, stillLocked3, hasLocked4)
	}
}

func TestServiceWrapperTenThousandSequentialAP2Checkouts(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"}},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-ap2-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}

	svc := &stubMerchantSvc{}
	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithMaxSessions(128),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-ap2.example/.well-known/ucp"`,
	}

	for i := range 10000 {
		id := fmt.Sprintf("chk_seq_%d", i)
		svc.chk = &schema.Checkout{
			ID:       id,
			Status:   "ready_for_complete",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
		}
		if _, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil {
			t.Fatalf("CreateCheckout(%d): %v", i, err)
		}
		svc.chk = &schema.Checkout{
			ID:       id,
			Status:   "completed",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
		}
		if _, err := wrapper.CompleteCheckout(ctx, meta, id, &schema.CompleteCheckoutRequest{}); err != nil {
			t.Fatalf("CompleteCheckout(%d): %v", i, err)
		}
	}
}

func TestEnvelopeEngineFailClosedOnAP2CacheMissAndResolver(t *testing.T) {
	ctx := t.Context()
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"}},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-ap2-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}

	svc := &stubMerchantSvc{
		chk: &schema.Checkout{
			ID:       "chk_miss_1",
			Status:   "completed",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
		},
	}
	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent-ap2.example/.well-known/ucp"`,
	}

	// Without CheckoutStateResolver, cache miss on CompleteCheckout must fail closed with ErrAP2SessionStateUnknown (409).
	wrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	if _, err := wrapper.CompleteCheckout(ctx, meta, "chk_miss_1", &schema.CompleteCheckoutRequest{}); !errors.Is(err, ErrAP2SessionStateUnknown) {
		t.Fatalf("CompleteCheckout(cache miss) err = %v, want ErrAP2SessionStateUnknown", err)
	} else if got := HTTPStatusForError(err); got != http.StatusConflict {
		t.Fatalf("HTTPStatusForError(ErrAP2SessionStateUnknown) = %d, want 409", got)
	}

	// With CheckoutStateResolver returning the locked state, completion succeeds.
	resolvedWrapper := NewServiceWrapper(
		svc,
		WithMerchantProfile(merchantProf),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
		WithCheckoutStateResolver(func(_ context.Context, key SessionKey) (CheckoutSessionRecord, bool, error) {
			if key.CheckoutID == "chk_miss_1" {
				return CheckoutSessionRecord{AP2Locked: true}, true, nil
			}
			return CheckoutSessionRecord{}, false, nil
		}),
	)
	if _, err := resolvedWrapper.CompleteCheckout(ctx, meta, "chk_miss_1", &schema.CompleteCheckoutRequest{}); err != nil {
		t.Fatalf("CompleteCheckout(with CheckoutStateResolver): %v", err)
	}
}

type checkoutOnlySvc struct {
	chk *schema.Checkout
}

func (c *checkoutOnlySvc) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(c.chk), nil
}
func (c *checkoutOnlySvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return normalizeStubCheckout(c.chk), nil
}
func (c *checkoutOnlySvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(c.chk), nil
}
func (c *checkoutOnlySvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(c.chk), nil
}
func (c *checkoutOnlySvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return normalizeStubCheckout(c.chk), nil
}

func TestPartialHandlersAndBuildMerchantProfile(t *testing.T) {
	handlers := Handlers{
		Checkout: &checkoutOnlySvc{
			chk: &schema.Checkout{
				ID:       "chk_partial_1",
				Status:   "ready_for_complete",
				Currency: "USD",
				Totals:   []schema.Total{{Type: "total", Amount: 500}},
			},
		},
	}

	prof, err := BuildMerchantProfile(
		"http://127.0.0.1:8080",
		schema.SpecVersion,
		handlers,
		WithProfileRESTEndpoint("http://127.0.0.1:8080/ucp"),
		WithProfileAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	if len(prof.UCP.Capabilities) != 1 || len(prof.UCP.Capabilities[schema.CapabilityCheckoutID]) != 1 {
		t.Fatalf("unexpected capabilities: %+v", prof.UCP.Capabilities)
	}
	if prof.UCP.PaymentHandlers == nil {
		t.Fatal("expected non-nil empty PaymentHandlers map")
	}

	wrapper := NewServiceWrapperFromHandlers(
		handlers,
		WithMerchantProfile(prof),
		WithAllowInsecureLoopback(true),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return prof, nil
		}),
	)

	ops := wrapper.SupportedOperations()
	if len(ops) != 5 || !ops[OpCreateCheckout] || ops[OpCreateCart] || ops[OpSearchCatalog] {
		t.Fatalf("unexpected SupportedOperations: %v", ops)
	}

	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="http://127.0.0.1:9090/.well-known/ucp"`,
	}
	if _, err := wrapper.CreateCheckout(t.Context(), meta, &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil {
		t.Fatalf("CreateCheckout on checkout-only handler: %v", err)
	}
	if _, err := wrapper.CreateCart(t.Context(), meta, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
	}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("CreateCart on checkout-only handler err = %v, want ErrUnsupportedCapability", err)
	}
}

func TestSanitizeMessageLuhnPANPreservesTimestampsAndOrderIDs(t *testing.T) {
	msg := "Order ord_1234567890123456 at 1732991234567 failed for card 4111-1111-1111-1111 and non-luhn 4111-1111-1111-1112"
	got := SanitizeMessage(msg)

	if strings.Contains(got, "4111-1111-1111-1111") {
		t.Fatalf("Luhn-valid PAN was not redacted: %q", got)
	}
	if !strings.Contains(got, "1732991234567") {
		t.Fatalf("13-digit Unix timestamp was erroneously redacted: %q", got)
	}
	if !strings.Contains(got, "ord_1234567890123456") {
		t.Fatalf("order ID was erroneously redacted: %q", got)
	}
	if !strings.Contains(got, "4111-1111-1111-1112") {
		t.Fatalf("non-Luhn number was erroneously redacted: %q", got)
	}
}

func TestIdempotencyStoreJCSWhitespaceInvariance(t *testing.T) {
	ctx := t.Context()
	store := NewMemoryIdempotencyStore(16, time.Now)

	key := IdempotencyKey{
		MerchantID: "https://merchant.example",
		AgentScope: "https://agent.example/.well-known/ucp",
		Operation:  OpCreateCheckout,
		Key:        "idem-jcs-1",
	}

	reqCompact := []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`)
	reqSpaced := []byte("{\n  \"line_items\": [\n    { \"quantity\": 1, \"item\": { \"id\": \"sku_1\" } }\n  ],\n  \"currency\": \"USD\"\n}")
	reqDifferent := []byte(`{"currency":"EUR","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`)

	hash1, err := HashCanonicalRequest(reqCompact)
	if err != nil {
		t.Fatalf("HashCanonicalRequest(compact): %v", err)
	}
	hash2, err := HashCanonicalRequest(reqSpaced)
	if err != nil {
		t.Fatalf("HashCanonicalRequest(spaced): %v", err)
	}
	if hash1 != hash2 {
		t.Fatalf("JCS hashes differed across key order/whitespace: %x vs %x", hash1, hash2)
	}

	emptyHash, err := HashCanonicalRequest(nil)
	if err != nil {
		t.Fatalf("HashCanonicalRequest(nil): %v", err)
	}
	if emptyHash != sha256.Sum256(nil) {
		t.Fatalf("empty request hash = %x, want sha256(nil)", emptyHash)
	}

	lease, cached, err := store.Acquire(ctx, key, hash1, 30*time.Second)
	if err != nil || lease == nil || cached != nil {
		t.Fatalf("initial Acquire = (%v, %v, %v)", lease, cached, err)
	}

	// Concurrent in-flight Acquire with same hash returns ErrConflict.
	if _, _, err := store.Acquire(ctx, key, hash2, 30*time.Second); !errors.Is(err, ErrConflict) {
		t.Fatalf("in-flight Acquire err = %v, want ErrConflict", err)
	}

	if err := store.Complete(ctx, lease, CachedResponse{
		StatusCode: http.StatusCreated,
		Body:       json.RawMessage(`{"id":"chk_1"}`),
	}, time.Minute); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// Replay with whitespace/key-reordered equivalent payload returns cached response.
	lease2, cached2, err := store.Acquire(ctx, key, hash2, 30*time.Second)
	if err != nil || lease2 != nil || cached2 == nil || cached2.StatusCode != http.StatusCreated {
		t.Fatalf("replay Acquire = (%v, %v, %v)", lease2, cached2, err)
	}

	// Replay with semantically different payload returns ErrIdempotencyMismatch.
	hashDiff, _ := HashCanonicalRequest(reqDifferent)
	if _, _, err := store.Acquire(ctx, key, hashDiff, 30*time.Second); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("mismatched Acquire err = %v, want ErrIdempotencyMismatch", err)
	}

	// Abort releases an in-flight lease cleanly, and expired leases can be re-acquired.
	now := time.Unix(1_700_000_000, 0)
	clockStore := NewMemoryIdempotencyStore(2, func() time.Time { return now })
	keyAbort := IdempotencyKey{Operation: OpCreateCart, Key: "abort-1"}
	leaseAbort, _, err := clockStore.Acquire(ctx, keyAbort, hash1, 10*time.Second)
	if err != nil {
		t.Fatalf("Acquire(abort): %v", err)
	}
	if err := clockStore.Abort(ctx, leaseAbort); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	leaseReacq, _, err := clockStore.Acquire(ctx, keyAbort, hash1, 10*time.Second)
	if err != nil || leaseReacq == nil {
		t.Fatalf("Acquire after Abort = (%v, %v)", leaseReacq, err)
	}
	// Advance clock past lease expiry -> new caller takes over lease.
	now = now.Add(11 * time.Second)
	leaseTakeover, _, err := clockStore.Acquire(ctx, keyAbort, hash1, 10*time.Second)
	if err != nil || leaseTakeover == nil || leaseTakeover.Token == leaseReacq.Token {
		t.Fatalf("Acquire after expiry = (%v, %v)", leaseTakeover, err)
	}
	// Stale lease Complete returns ErrConflict.
	if err := clockStore.Complete(ctx, leaseReacq, CachedResponse{StatusCode: 200}, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Complete err = %v, want ErrConflict", err)
	}
	// Fill capacity=2 with in-flight leases -> 3rd Acquire returns ErrCapacityExceeded.
	if _, _, err := clockStore.Acquire(ctx, IdempotencyKey{Operation: OpCreateCart, Key: "k2"}, hash1, time.Minute); err != nil {
		t.Fatalf("Acquire(k2): %v", err)
	}
	if _, _, err := clockStore.Acquire(ctx, IdempotencyKey{Operation: OpCreateCart, Key: "k3"}, hash1, time.Minute); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("Acquire(k3 full in-flight) err = %v, want ErrCapacityExceeded", err)
	}
	// Complete takeover and verify k3 evicts completed entry once expired/completed.
	if err := clockStore.Complete(ctx, leaseTakeover, CachedResponse{StatusCode: 201}, time.Minute); err != nil {
		t.Fatalf("Complete(takeover): %v", err)
	}
	if _, _, err := clockStore.Acquire(ctx, IdempotencyKey{Operation: OpCreateCart, Key: "k3"}, hash1, time.Minute); err != nil {
		t.Fatalf("Acquire(k3 after completion): %v", err)
	}
}

func TestCheckoutSessionStoreTTLExpiryAndUpgrade(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_700_000_000, 0)
	store := NewMemoryCheckoutSessionStore(2, 30*time.Second, func() time.Time { return now })
	k1 := SessionKey{MerchantID: "m1", CheckoutID: "c1"}
	k2 := SessionKey{MerchantID: "m1", CheckoutID: "c2"}
	k3 := SessionKey{MerchantID: "m1", CheckoutID: "c3"}

	if err := store.UpsertAndLock(ctx, k1, CheckoutSessionRecord{AP2Locked: false}); err != nil {
		t.Fatalf("Upsert(k1 unlocked): %v", err)
	}
	// Upgrade unlocked -> locked succeeds.
	if err := store.UpsertAndLock(ctx, k1, CheckoutSessionRecord{AP2Locked: true}); err != nil {
		t.Fatalf("Upsert(k1 upgrade to locked): %v", err)
	}
	// Downgrade locked -> unlocked fails with ErrAP2SessionLockViolation.
	if err := store.UpsertAndLock(ctx, k1, CheckoutSessionRecord{AP2Locked: false}); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("Upsert(k1 downgrade) err = %v, want ErrAP2SessionLockViolation", err)
	}
	if err := store.UpsertAndLock(ctx, k2, CheckoutSessionRecord{AP2Locked: true, ExpiresAt: now.Add(5 * time.Second)}); err != nil {
		t.Fatalf("Upsert(k2): %v", err)
	}
	// Advance 10s so k2 expires while k1 (30s TTL) remains valid.
	now = now.Add(10 * time.Second)
	if _, found, err := store.Get(ctx, k2); err != nil || found {
		t.Fatalf("Get(expired k2) = (%v, %v), want false", found, err)
	}
	// Inserting k3 succeeds because expired k2 is purged, and Delete removes k1.
	if err := store.UpsertAndLock(ctx, k3, CheckoutSessionRecord{AP2Locked: true}); err != nil {
		t.Fatalf("Upsert(k3): %v", err)
	}
	if err := store.Delete(ctx, k1); err != nil {
		t.Fatalf("Delete(k1): %v", err)
	}
	if _, found, _ := store.Get(ctx, k1); found {
		t.Fatal("expected k1 deleted")
	}
}

func TestHTTPHelpersRetryDecodingAndVerifiedContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 1. BuildSafeHTTPClientWithOptions
		cDefault := BuildSafeHTTPClient(nil, false)
		if !errors.Is(cDefault.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
			t.Fatal("expected redirect blocking")
		}
		cLoopback := BuildSafeHTTPClientWithOptions(nil, false, true)
		if _, err := cLoopback.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "10.0.0.1:8080"); !errors.Is(err, discovery.ErrSSRFBlocked) {
			t.Fatalf("loopback client DialContext(10.0.0.1) err = %v, want ErrSSRFBlocked", err)
		}
		if _, err := cDefault.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "127.0.0.1:8080"); !errors.Is(err, discovery.ErrSSRFBlocked) {
			t.Fatalf("default client DialContext(127.0.0.1) err = %v, want ErrSSRFBlocked", err)
		}
		customNilTr := BuildSafeHTTPClientWithOptions(&http.Client{}, false, true)
		if customNilTr.Transport == nil {
			t.Fatal("expected Transport populated on custom client")
		}
		customTr := BuildSafeHTTPClientWithOptions(&http.Client{Transport: &http.Transport{}}, false, false)
		if customTr.Transport.(*http.Transport).DialContext == nil {
			t.Fatal("expected SSRF DialContext injected")
		}

		// 2. ParseRetryAfter variants
		now := time.Now()
		if _, ok := ParseRetryAfter("", now); ok {
			t.Fatal("empty Retry-After should be false")
		}
		if _, ok := ParseRetryAfter("-5", now); ok {
			t.Fatal("negative Retry-After should be false")
		}
		if d, ok := ParseRetryAfter("120", now); !ok || d != 30*time.Second {
			t.Fatalf("ParseRetryAfter(120) = (%v, %v), want 30s", d, ok)
		}
		httpDate := now.Add(5 * time.Second).UTC().Format(http.TimeFormat)
		if d, ok := ParseRetryAfter(httpDate, now); !ok || d <= 0 || d > 30*time.Second {
			t.Fatalf("ParseRetryAfter(HTTP-date) = (%v, %v)", d, ok)
		}

		// 3. DoHTTPWithRetry: retry 429 -> 200, redirect blocked, oversized body, ClassifyDecline.
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		var attempts int
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			switch r.URL.Path {
			case "/retry":
				if attempts == 1 {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"code":"rate_limited","message":"slow"}`))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"chk_ok","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[]}`))
			case "/redirect":
				w.Header().Set("Location", "https://evil.example/")
				w.WriteHeader(http.StatusFound)
			case "/big":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", 64)))
			case "/decline":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"code":"payment_declined","severity":"recoverable","message":"Card declined","continue_url":"http://127.0.0.1:8080/cont"}`))
			}
		}))

		hook := &spyHook{}
		cfg := HTTPClientConfig{
			HTTPClient:            srv.Client(),
			AllowInsecureLoopback: true,
			NegotiatedVersion:     schema.SpecVersion,
			AgentProfileURL:       "http://127.0.0.1:9000/.well-known/ucp",
			SigningKeyID:          "k1",
			SigningKey:            priv,
			Clock:                 time.Now,
			TelemetryHook:         hook,
			MaxResponseBytes:      32,
			RetryBackoffs:         []time.Duration{10 * time.Millisecond},
			JitterFunc:            func(d time.Duration) time.Duration { return d },
		}
		cfg.Normalize()

		// Big response fails MaxResponseBytes.
		if _, _, _, err := DoHTTPWithRetry(t.Context(), &cfg, TransportREST, OpGetCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/big", nil)
		}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("big body err = %v, want ErrInvalidRequest", err)
		}

		// Increase MaxResponseBytes for remaining checks.
		cfg.MaxResponseBytes = 4096
		status, _, body, err := DoHTTPWithRetry(t.Context(), &cfg, TransportREST, OpGetCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/retry", nil)
		})
		if err != nil || status != http.StatusOK || !bytes.Contains(body, []byte("chk_ok")) {
			t.Fatalf("retry DoHTTPWithRetry = (%d, %s, %v)", status, body, err)
		}

		// Redirect is blocked.
		if _, _, _, err := DoHTTPWithRetry(t.Context(), &cfg, TransportREST, OpGetCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/redirect", nil)
		}); !errors.Is(err, discovery.ErrRedirectBlocked) {
			t.Fatalf("redirect err = %v, want ErrRedirectBlocked", err)
		}

		// Recoverable decline with loopback continue_url succeeds with AllowInsecureLoopback.
		if _, _, _, err := DoHTTPWithRetry(t.Context(), &cfg, TransportREST, OpCompleteCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:8080/decline", nil)
		}); err != nil {
			t.Fatalf("decline DoHTTPWithRetry: %v", err)
		}

		// Custom ClassifyDecline callback.
		cfg.ClassifyDecline = func([]byte) (bool, string) { return true, "custom_code" }
		if _, _, _, err := DoHTTPWithRetry(t.Context(), &cfg, TransportREST, OpCompleteCheckout, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:8080/retry", nil)
		}); err != nil {
			t.Fatalf("ClassifyDecline DoHTTPWithRetry: %v", err)
		}

		// 4. Decoders, WriteJSONError, ContextWithVerifiedAgent, VerifyInboundHTTPRequestWithTelemetry.
		if _, _, err := TryDecodeRecoverableError([]byte(`not json`)); err != nil {
			t.Fatalf("non-JSON TryDecodeRecoverableError unexpected err: %v", err)
		}
		if _, err := DecodeCheckoutResponse([]byte(`{"code":"declined","severity":"recoverable","message":"bad","continue_url":"http://127.0.0.1/c"}`)); !errors.Is(err, ErrInvalidContinueURL) {
			t.Fatalf("DecodeCheckoutResponse(http loopback without opts) err = %v, want ErrInvalidContinueURL", err)
		}
		if _, err := DecodeCheckoutResponseWithOptions([]byte(`{"code":"declined","severity":"recoverable","message":"bad","continue_url":"http://127.0.0.1/c"}`), discovery.URLValidationOptions{AllowInsecureLoopback: true}); !errors.Is(err, ErrRecoverableDecline) {
			t.Fatalf("DecodeCheckoutResponseWithOptions err = %v, want ErrRecoverableDecline", err)
		}
		if out, err := DecodeJSONOrRecoverable[schema.Cart]([]byte(`{"id":"c1","status":"active","currency":"USD","line_items":[],"totals":[]}`)); err != nil || out.ID != "c1" {
			t.Fatalf("DecodeJSONOrRecoverable = (%+v, %v)", out, err)
		}
		if decErr := DecodeHTTPError(http.StatusConflict, []byte(`{"code":"ap2_session_state_unknown","message":"missing"}`)); !errors.Is(decErr, ErrAP2SessionStateUnknown) {
			t.Fatalf("DecodeHTTPError = %v, want ErrAP2SessionStateUnknown", decErr)
		}
		if decErr := DecodeHTTPError(http.StatusConflict, []byte(`{"code":"idempotency_mismatch","message":"diff"}`)); !errors.Is(decErr, ErrIdempotencyMismatch) {
			t.Fatalf("DecodeHTTPError = %v, want ErrIdempotencyMismatch", decErr)
		}

		for _, errCase := range []error{
			ErrAP2SessionStateUnknown,
			ErrSessionLocked,
			ErrMissingUCPAgent,
			ErrInvalidContinueURL,
			ErrUnsupportedCapability,
			ErrCapacityExceeded,
			ErrNotFound,
			ErrIdempotencyMismatch,
			ErrConflict,
			ErrUnauthorized,
			ErrUnprocessable,
			ErrInvalidRequest,
			NewStatusError(http.StatusBadGateway, "upstream_502", "bad gateway", nil),
		} {
			rec := httptest.NewRecorder()
			WriteJSONError(rec, errCase)
			if rec.Code != HTTPStatusForError(errCase) {
				t.Fatalf("WriteJSONError(%v) status = %d, want %d", errCase, rec.Code, HTTPStatusForError(errCase))
			}
		}

		if _, _, _, _, ok := VerifiedAgentFromContext(nil); ok { //nolint:staticcheck // testing nil context handling
			t.Fatal("nil context should not have verified agent")
		}
		vCtx := ContextWithVerifiedAgent(t.Context(), "https://agent.example/.well-known/ucp", &discovery.Profile{}, "kid-1", "2026-08-25")
		aURL, aProf, aKid, aVer, ok := VerifiedAgentFromContext(vCtx)
		if !ok || aURL != "https://agent.example/.well-known/ucp" || aProf == nil || aKid != "kid-1" || aVer != "2026-08-25" {
			t.Fatalf("VerifiedAgentFromContext = (%q, %v, %q, %q, %v)", aURL, aProf, aKid, aVer, ok)
		}

		badReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/ucp", strings.NewReader(`{}`))
		badReq.Header.Set("Signature-Input", `sig1=("@method");keyid="bad-k1"`)
		rejSpy := &sigRejectSpy{}
		if _, err := VerifyInboundHTTPRequestWithTelemetry(badReq, &signing.VerifyOptions{RequireContentDigest: true}, nil, TransportREST, OpCreateCheckout, rejSpy); !errors.Is(err, signing.ErrMissingSignature) {
			t.Fatalf("VerifyInboundHTTPRequestWithTelemetry err = %v, want ErrMissingSignature", err)
		}
		if len(rejSpy.events) != 1 || rejSpy.events[0].KeyID != "bad-k1" {
			t.Fatalf("expected SignatureRejectEvent with KeyID bad-k1, got %+v", rejSpy.events)
		}
	})
}

type sigRejectSpy struct {
	telemetry.NopHook
	events []telemetry.SignatureRejectEvent
}

func (s *sigRejectSpy) OnSignatureReject(_ context.Context, ev telemetry.SignatureRejectEvent) {
	s.events = append(s.events, ev)
}

func TestErrorsAndStatusMappingExhaustive(t *testing.T) {
	// RecoverableError & StatusError methods
	var nilRec *RecoverableError
	if nilRec.Error() != "<nil>" || nilRec.Unwrap() != nil {
		t.Fatal("nil RecoverableError methods unexpected")
	}
	r := NewRecoverableError(nil)
	if !errors.Is(r, ErrRecoverableDecline) || r.Unwrap() != nil {
		t.Fatal("NewRecoverableError(nil) mismatch")
	}
	var nilSt *StatusError
	if nilSt.Error() != "<nil>" || nilSt.Unwrap() != nil {
		t.Fatal("nil StatusError methods unexpected")
	}
	if s := NewStatusError(502, "", "", ErrConflict); !strings.Contains(s.Error(), "502") || !errors.Is(s, ErrConflict) {
		t.Fatalf("StatusError = %q", s.Error())
	}
	if s := NewStatusError(500, "", "", nil); s.Error() != "transport HTTP 500" {
		t.Fatalf("StatusError minimal = %q", s.Error())
	}

	cases := []struct {
		err  error
		want int
	}{
		{nil, http.StatusOK},
		{NewStatusError(http.StatusTeapot, "teapot", "short", nil), http.StatusTeapot},
		{ErrCapacityExceeded, http.StatusServiceUnavailable},
		{ErrNotFound, http.StatusNotFound},
		{ErrSessionLocked, http.StatusConflict},
		{ErrAP2SessionStateUnknown, http.StatusConflict},
		{ErrConflict, http.StatusConflict},
		{ErrIdempotencyMismatch, http.StatusConflict},
		{ErrUnauthorized, http.StatusUnauthorized},
		{signing.ErrMissingSignature, http.StatusUnauthorized},
		{signing.ErrMissingComponent, http.StatusUnauthorized},
		{verify.ErrSignatureInvalid, http.StatusUnauthorized},
		{verify.ErrExpired, http.StatusUnauthorized},
		{verify.ErrNotYetValid, http.StatusUnauthorized},
		{verify.ErrAlgDisallowed, http.StatusUnauthorized},
		{verify.ErrCritUnsupported, http.StatusUnauthorized},
		{verify.ErrCNFKeyMismatch, http.StatusUnauthorized},
		{verify.ErrDisclosureTampered, http.StatusUnauthorized},
		{verify.ErrMissingKeyBinding, http.StatusUnauthorized},
		{verify.ErrAudienceMismatch, http.StatusUnauthorized},
		{verify.ErrNonceMismatch, http.StatusUnauthorized},
		{vdc.ErrSignatureInvalid, http.StatusUnauthorized},
		{vdc.ErrExpired, http.StatusUnauthorized},
		{vdc.ErrNotYetValid, http.StatusUnauthorized},
		{vdc.ErrAlgDisallowed, http.StatusUnauthorized},
		{vdc.ErrCritUnsupported, http.StatusUnauthorized},
		{vdc.ErrCNFKeyMismatch, http.StatusUnauthorized},
		{vdc.ErrDisclosureTampered, http.StatusUnauthorized},
		{vdc.ErrMissingKeyBinding, http.StatusUnauthorized},
		{vdc.ErrAudienceMismatch, http.StatusUnauthorized},
		{vdc.ErrNonceMismatch, http.StatusUnauthorized},
		{mandate.ErrInvalidMandate, http.StatusBadRequest},
		{verify.ErrInvalidMandate, http.StatusBadRequest},
		{vdc.ErrInvalidJWK, http.StatusBadRequest},
		{vdc.ErrInvalidChain, http.StatusBadRequest},
		{vdc.ErrMalformedToken, http.StatusBadRequest},
		{vdc.ErrMissingAudienceOrNonce, http.StatusBadRequest},
		{vdc.ErrLowEntropyCheckoutJWT, http.StatusBadRequest},
		{verify.ErrMissingCheckoutBinding, http.StatusBadRequest},
		{ErrUnprocessable, http.StatusUnprocessableEntity},
		{verify.ErrCheckoutDigestMismatch, http.StatusUnprocessableEntity},
		{verify.ErrPaymentBindingMismatch, http.StatusUnprocessableEntity},
		{verify.ErrBudgetExceeded, http.StatusUnprocessableEntity},
		{verify.ErrMerchantDisallowed, http.StatusUnprocessableEntity},
		{verify.ErrInstrumentDisallowed, http.StatusUnprocessableEntity},
		{verify.ErrHumanApprovalRequired, http.StatusUnprocessableEntity},
		{errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		if got := HTTPStatusForError(tc.err); got != tc.want {
			t.Fatalf("HTTPStatusForError(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}

	if !errors.Is(sentinelForHTTPStatus(http.StatusNotFound), ErrNotFound) ||
		!errors.Is(sentinelForHTTPStatus(http.StatusUnauthorized), ErrUnauthorized) ||
		!errors.Is(sentinelForHTTPStatus(http.StatusConflict), ErrConflict) ||
		!errors.Is(sentinelForHTTPStatus(http.StatusUnprocessableEntity), ErrUnprocessable) ||
		!errors.Is(sentinelForHTTPStatus(http.StatusServiceUnavailable), ErrCapacityExceeded) ||
		!errors.Is(sentinelForHTTPStatus(http.StatusBadRequest), ErrInvalidRequest) ||
		sentinelForHTTPStatus(http.StatusInternalServerError) != nil {
		t.Fatal("sentinelForHTTPStatus mismatch")
	}
}

type rawEnvelopeFunc func(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)

func (f rawEnvelopeFunc) HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error) {
	return f(ctx, env)
}

func TestEnvelopeWrapperAllOperationsAndOptions(t *testing.T) {
	ctx := t.Context()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk, _ := signing.ECDSAPublicKeyToJWK("m-k1", &priv.PublicKey)

	svc := &stubMerchantSvc{
		chk: &schema.Checkout{
			ID:       "chk_full_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
		},
	}
	handlers := Handlers{Catalog: svc, Location: svc, Cart: svc, Checkout: svc}

	profV1, err := BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		handlers,
		WithProfileSigningKeys(jwk),
		WithProfilePaymentHandlers(map[string][]discovery.PaymentHandlerEntry{
			"com.example.card": {{ID: "card", Spec: "https://example.com/ucp/card"}},
		}),
		WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{
				Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
				Extends: []string{schema.CapabilityCheckoutID},
			}},
		}),
		WithProfileMapOrder(map[string][]string{
			"payment_handlers": {"com.example.card"},
		}),
		WithProfileRESTEndpoint("https://merchant.example/ucp"),
		WithProfileMCPEndpoint("https://merchant.example/mcp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	profV2 := discovery.CloneProfile(profV1)
	profV2.UCP.Version = "2027-01-15"

	var sawCallCtx bool
	wrapper := NewServiceWrapper(
		svc,
		WithServerProfiles(profV1, profV2),
		WithMerchantURL("https://merchant.example"),
		WithSpecRegistry(spec.DefaultRegistry()),
		WithCodecRegistry(schema.DefaultCodecRegistry()),
		WithIdempotencyStore(NewMemoryIdempotencyStore(32, time.Now)),
		WithRequireUCPAgent(true),
		WithAllowedOrigins([]string{"https://agent.example"}),
		WithClock(time.Now),
		WithMaxIdempotencyEntries(64),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return profV1, nil
		}),
	)
	if wrapper.Service() != svc || wrapper.Clock() == nil || wrapper.TelemetryHook() == nil || wrapper.AllowInsecureLoopback() || !wrapper.AP2Enabled() {
		t.Fatal("ServiceWrapper accessors unexpected")
	}

	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`,
		IdempotencyKey:     "idem-op-1",
	}
	// Exercise remaining ServiceWrapper methods + context helpers.
	ctxWithIdem := WithIdempotencyKey(ctx, "ctx-idem-1")
	if IdempotencyKeyFromContext(ctxWithIdem) != "ctx-idem-1" || IdempotencyKeyFromContext(nil) != "" { //nolint:staticcheck // testing nil context handling
		t.Fatal("IdempotencyKeyFromContext mismatch")
	}
	if _, err := wrapper.SearchCatalogPage(ctx, meta, nil); err != nil {
		t.Fatalf("SearchCatalogPage: %v", err)
	}
	if _, err := wrapper.LookupCatalogItem(ctx, meta, "sku_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LookupCatalogItem err = %v, want ErrNotFound", err)
	}
	if _, err := wrapper.SearchLocations(ctx, meta, nil); err != nil {
		t.Fatalf("SearchLocations: %v", err)
	}
	if _, err := wrapper.LookupLocation(ctx, meta, "loc_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LookupLocation err = %v, want ErrNotFound", err)
	}
	if _, err := wrapper.GetCart(ctx, meta, "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCart err = %v, want ErrNotFound", err)
	}
	if _, err := wrapper.UpdateCart(ctx, meta, "c1", &schema.UpdateCartRequest{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateCart err = %v, want ErrNotFound", err)
	}
	if _, err := wrapper.CancelCart(ctx, meta, "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CancelCart err = %v, want ErrNotFound", err)
	}
	if _, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if _, err := wrapper.UpdateCheckout(ctx, meta, "chk_full_1", &schema.UpdateCheckoutRequest{}); err != nil {
		t.Fatalf("UpdateCheckout: %v", err)
	}
	// Replay CreateCheckout with same IdempotencyKey hits IdempotencyStore cache.
	if res, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil || res.Value == nil || res.Value.ID != "chk_full_1" {
		t.Fatalf("CreateCheckout replay = (%+v, %v)", res, err)
	}

	// Test NewEnvelopeWrapper with MerchantProfileResolver, raw splice, and preserved signed ucp+ap2.
	signedRaw := []byte(`{"id":"chk_env_1","status":"ready_for_complete","currency":"USD","ucp":{"version":"2026-08-25","session_id":"chk_env_1","capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-08-25","spec":"https://ucp.dev/spec/checkout"}]}},"line_items":[],"totals":[{"type":"total","amount":900}],"com.vendor.extra":{"flag":true},"ap2":{"merchant_authorization":"hdr..sig"}}`)
	unsignRaw := []byte(`{"id":"chk_env_2","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":900}],"messages":[{"type":"warning","code":"card_warn","message":"Card 4111-1111-1111-1111 failed"}],"com.vendor.extra":{"flag":true}}`)
	var returnBody []byte
	envWrap := NewEnvelopeWrapper(
		rawEnvelopeFunc(func(callCtx context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
			if call, ok := CallFromContext(callCtx); ok && call.Session != nil {
				sawCallCtx = true
			}
			return &RawCallResult{RawBody: slices.Clone(returnBody)}, nil
		}),
		WithMerchantProfileResolver(func(context.Context, http.Header, RequestMeta) ([]*discovery.Profile, string, error) {
			return []*discovery.Profile{profV1}, "merchant-custom-id", nil
		}),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return profV1, nil
		}),
	)
	if len(envWrap.SupportedOperations()) != 20 {
		t.Fatalf("envWrap SupportedOperations len = %d, want 20", len(envWrap.SupportedOperations()))
	}

	// Case A: pre-signed "ucp" + "ap2.merchant_authorization" preserved byte-for-byte.
	returnBody = signedRaw
	resA, err := envWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		Meta:       RequestMeta{Transport: TransportREST, AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`},
		RawRequest: json.RawMessage(`{"currency":"USD"}`),
	})
	if err != nil || !sawCallCtx || !bytes.Equal(resA.RawBody, signedRaw) {
		t.Fatalf("envWrap signed preservation = (saw=%v, err=%v, body=%s)", sawCallCtx, err, resA.RawBody)
	}

	// Case B: missing "ucp" is spliced, PII in messages scrubbed, "com.vendor.extra" preserved.
	agentNoAP2Prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}
	_ = agentNoAP2Prof
	returnBody = unsignRaw
	resB, err := envWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		Meta:       RequestMeta{Transport: TransportREST, AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`},
		RawRequest: json.RawMessage(`{"currency":"USD"}`),
	})
	if err != nil {
		t.Fatalf("envWrap splice: %v", err)
	}
	if !bytes.Contains(resB.RawBody, []byte(`"ucp"`)) || !bytes.Contains(resB.RawBody, []byte(`"com.vendor.extra"`)) || bytes.Contains(resB.RawBody, []byte(`4111-1111-1111-1111`)) {
		t.Fatalf("unexpected spliced body: %s", resB.RawBody)
	}

	// Case C: UpdateCheckout with "ap2" in RawRequest on unknown session fails closed even without AP2 capability.
	if _, err := envWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpUpdateCheckout,
		ResourceID: "chk_unknown_ap2",
		Meta:       RequestMeta{Transport: TransportREST, AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`},
		RawRequest: json.RawMessage(`{"ap2":{"checkout_mandate":"jwt"}}`),
	}); !errors.Is(err, ErrAP2SessionStateUnknown) {
		t.Fatalf("UpdateCheckout with ap2 payload on cache miss err = %v, want ErrAP2SessionStateUnknown", err)
	}
}

func TestTransportRegistryGenericAdapterAndDefaultEmbedded(t *testing.T) {
	ctx := t.Context()
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint:  "https://shop.merchant.example/ucp",
					},
					{
						Version:     schema.SpecVersion,
						Spec:        "https://ucp.dev/2026-08-25/specification/overview",
						Transport:   "embedded",
						Schema:      "https://ucp.dev/2026-08-25/services/shopping/embedded.json",
						ContinueURL: "https://shop.merchant.example/embedded",
					},
				},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}

	reg := NewTransportRegistry()
	if err := reg.Register(DefaultShoppingService, &stubGenericAdapter{}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	client, _, err := reg.Bind(ctx, TransportREST, prof, "")
	if err != nil || client == nil {
		t.Fatalf("Bind = (%v, %v)", client, err)
	}
	desc, err := reg.ResolveEmbedded(ctx, prof, "", &schema.Checkout{ID: "chk_def_1"})
	if err != nil || desc.ContinueURL != "https://shop.merchant.example/embedded" || desc.SessionID != "chk_def_1" {
		t.Fatalf("default ResolveEmbedded = (%+v, %v)", desc, err)
	}
}

type stubGenericAdapter struct{}

func (s *stubGenericAdapter) Kind() TransportKind { return TransportREST }
func (s *stubGenericAdapter) Bind(context.Context, string, *schema.ServiceBinding, *discovery.Profile) (CommerceClient, error) {
	return &stubA2ACommerceClient{item: &schema.CatalogItem{ID: "x"}}, nil
}

func TestTypedEnvelopeAdapterAll13OpsAndEdgeCases(t *testing.T) {
	ctx := t.Context()
	item := &schema.CatalogItem{ID: "sku_1", Title: "Coffee", Price: schema.Money{Amount: 500, Currency: "USD"}}
	loc := &schema.Location{ID: "loc_1", Name: "HQ", Address: schema.PostalAddress{Country: "US"}}
	cart := &schema.Cart{
		ID: "cart_1", Status: "active", Currency: "USD",
		LineItems: []schema.LineItem{{ID: "li_1", Item: schema.ItemRef{ID: "sku_1", Title: "Coffee", Price: item.Price.Amount}, Quantity: 1, Totals: []schema.Total{{Type: "total", Amount: item.Price.Amount}}}},
		Totals:    []schema.Total{{Type: "total", Amount: 500}},
	}
	chk := &schema.Checkout{
		ID: "chk_typed_1", Status: "ready_for_complete", Currency: "USD",
		ContinueURL: "https://shop.example/cont",
		Totals:      []schema.Total{{Type: "total", Amount: 500}},
	}
	fullSvc := &fullStubMerchant{item: item, loc: loc, cart: cart, chk: chk}

	prof, err := BuildMerchantProfile(
		"https://shop.example",
		schema.SpecVersion,
		Handlers{Catalog: fullSvc, Location: fullSvc, Cart: fullSvc, Checkout: fullSvc},
		WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	// Add AP2 extension to profile for session lock coverage.
	prof.UCP.Capabilities[schema.AP2MandateExtensionID] = []discovery.CapabilityEntry{{
		Version: schema.SpecVersion,
		Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
		Extends: []string{schema.CapabilityCheckoutID},
	}}
	prof.Keys = []discovery.SigningKey{{
		Kty: "EC", Crv: "P-256", Kid: "agent-ap2-k1", Use: "sig",
		X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
		Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
	}}

	wrapper := NewServiceWrapper(
		fullSvc,
		WithMerchantProfile(prof),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return prof, nil
		}),
	)

	// Exercise ResolveAgentProfile & ResolveAgentProfileWithVersion directly.
	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`,
	}
	if u, p, err := wrapper.ResolveAgentProfile(ctx, meta); err != nil || u == "" || p == nil {
		t.Fatalf("ResolveAgentProfile = (%q, %v, %v)", u, p, err)
	}

	// Exercise HandleEnvelope directly across all 13 operations (decoding raw JSON via CodecRegistry).
	ops := []struct {
		op   string
		id   string
		body string
		idem string
	}{
		{OpSearchCatalog, "", `{"query":"coffee"}`, ""},
		{OpLookupCatalogItem, "sku_1", ``, ""},
		{OpSearchLocations, "", `{"country":"US"}`, ""},
		{OpLookupLocation, "loc_1", ``, ""},
		{OpCreateCart, "", `{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`, "idem-c1"},
		{OpGetCart, "cart_1", ``, ""},
		{OpUpdateCart, "cart_1", `{"line_items":[{"item":{"id":"sku_1"},"quantity":2}]}`, "idem-u1"},
		{OpCancelCart, "cart_1", ``, "idem-x1"},
		{OpCreateCheckout, "", `{"currency":"USD"}`, "idem-chk1"},
		{OpGetCheckout, "chk_typed_1", ``, ""},
		{OpUpdateCheckout, "chk_typed_1", `{}`, "idem-chku1"},
		{OpCompleteCheckout, "chk_typed_1", `{"ap2":{"checkout_mandate":"eyJhbGciOiJFUzI1NiJ9.e30.c2ln~"}}`, "idem-chkc1"},
		{OpCancelCheckout, "chk_typed_1", ``, "idem-chkx1"},
	}
	for _, tc := range ops {
		m := meta
		m.IdempotencyKey = tc.idem
		res, err := wrapper.HandleEnvelope(ctx, &OperationEnvelope{
			Operation:  tc.op,
			ResourceID: tc.id,
			Meta:       m,
			RawRequest: json.RawMessage(tc.body),
		})
		if err != nil {
			t.Fatalf("HandleEnvelope(%s): %v", tc.op, err)
		}
		if len(res.RawBody) == 0 {
			t.Fatalf("HandleEnvelope(%s) empty RawBody", tc.op)
		}
	}

	// Exercise invalid raw JSON, nil service wrapper, and ContinueURL validation errors.
	if _, err := wrapper.HandleEnvelope(ctx, &OperationEnvelope{
		Operation: OpCreateCart, Meta: meta, RawRequest: json.RawMessage(`{bad`),
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid JSON CreateCart err = %v, want ErrInvalidRequest", err)
	}
	if _, err := wrapper.HandleEnvelope(ctx, &OperationEnvelope{
		Operation: "unknown_op", Meta: meta,
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown op err = %v, want ErrInvalidRequest", err)
	}

	// Test VerifiedAgentFromContext reuse, conflict, and fallback fetch in EnvelopeEngine.
	vCtx := ContextWithVerifiedAgent(ctx, "https://agent.example/.well-known/ucp", prof, "k1", schema.SpecVersion)
	if _, err := wrapper.HandleEnvelope(vCtx, &OperationEnvelope{
		Operation: OpSearchCatalog,
		Meta:      RequestMeta{Transport: TransportMCP, AgentProfileURL: "https://other.example/.well-known/ucp"},
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("conflicting VerifiedAgent vs _meta.ucp.profile err = %v, want ErrInvalidRequest", err)
	}
	if _, err := wrapper.HandleEnvelope(vCtx, &OperationEnvelope{
		Operation: OpSearchCatalog,
		Meta:      RequestMeta{Transport: TransportMCP, AgentProfileURL: "https://agent.example/.well-known/ucp"},
	}); err != nil {
		t.Fatalf("matching VerifiedAgent reuse err = %v", err)
	}
	vCtxNilProf := ContextWithVerifiedAgent(ctx, "https://agent.example/.well-known/ucp", nil, "k1", "")
	if _, err := wrapper.HandleEnvelope(vCtxNilProf, &OperationEnvelope{
		Operation: OpSearchCatalog,
	}); err != nil {
		t.Fatalf("VerifiedAgent nil prof fallback fetch err = %v", err)
	}

	// Test nil/missing agent, resolver errors, and raw RecoverableError + headers caching.
	noAgentWrap := NewEnvelopeWrapper(
		rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"X-Custom": []string{"v1"}},
				Recoverable: &schema.RecoverableError{
					Code: "decline", Severity: "recoverable", Message: "Declined ada@example.com",
				},
			}, nil
		}),
		WithRequireUCPAgent(false),
	)
	idemMeta := RequestMeta{Transport: TransportREST, IdempotencyKey: "idem-rec-1"}
	r1, err := noAgentWrap.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpCreateCheckout, Meta: idemMeta, RawRequest: json.RawMessage(`{"currency":"USD"}`)})
	if err != nil || r1.Recoverable == nil || strings.Contains(r1.Recoverable.Message, "ada@example.com") {
		t.Fatalf("raw recoverable = (%+v, %v)", r1, err)
	}
	// Replay hits cache and reconstructs headers + recoverable via rawCallResultFromCached.
	r2, err := noAgentWrap.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpCreateCheckout, Meta: idemMeta, RawRequest: json.RawMessage(`{"currency":"USD"}`)})
	if err != nil || r2.Recoverable == nil || r2.Headers.Get("X-Custom") != "v1" {
		t.Fatalf("cached recoverable = (%+v, %v)", r2, err)
	}

	// Test resolveSessionFromMeta without merchantProfile when response carries ucp AP2 capability,
	// and version mismatch when merchantProfile is configured.
	noProfWrap := NewEnvelopeWrapper(
		rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				RawBody: json.RawMessage(`{"id":"chk_meta_1","status":"ready_for_complete","currency":"USD","ucp":{"version":"2026-08-25","capabilities":{"dev.ucp.common.payment.ap2_mandate":[{"version":"2026-08-25"}]}},"line_items":[],"totals":[{"type":"total","amount":100}]}`),
			}, nil
		}),
		WithRequireUCPAgent(false),
	)
	if _, err := noProfWrap.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpCreateCheckout, RawRequest: json.RawMessage(`{"currency":"USD"}`)}); err != nil {
		t.Fatalf("resolveSessionFromMeta CreateCheckout: %v", err)
	}
	// Version mismatch on raw checkout response.
	mismatchWrap := NewEnvelopeWrapper(
		rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				RawBody: json.RawMessage(`{"id":"chk_mm","status":"ready_for_complete","currency":"USD","ucp":{"version":"2099-01-01"}}`),
			}, nil
		}),
		WithMerchantProfile(prof),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) { return prof, nil }),
	)
	if _, err := mismatchWrap.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpCreateCheckout, Meta: meta, RawRequest: json.RawMessage(`{"currency":"USD"}`)}); !errors.Is(err, negotiate.ErrVersionMismatch) {
		t.Fatalf("version mismatch err = %v, want ErrVersionMismatch", err)
	}

	// Test ValidateContinueURL + GenerateIdempotencyKey + DoHTTPWithRetry exhaustion & cancel.
	if _, err := ValidateContinueURL("http://insecure.example"); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("ValidateContinueURL(http) err = %v", err)
	}
	if k, err := GenerateIdempotencyKey(); err != nil || len(k) != 32 {
		t.Fatalf("GenerateIdempotencyKey = (%q, %v)", k, err)
	}
	synctest.Test(t, func(t *testing.T) {
		srv503 := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		cfg := HTTPClientConfig{
			HTTPClient:            srv503.Client(),
			AllowInsecureLoopback: true,
			Clock:                 time.Now,
			RetryBackoffs:         []time.Duration{5 * time.Millisecond},
		}
		cfg.Normalize()
		if _, _, _, err := DoHTTPWithRetry(t.Context(), &cfg, TransportREST, OpGetCheckout, func(c context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(c, http.MethodGet, "http://127.0.0.1:8080/x", nil)
		}); !errors.Is(err, ErrRetryExhausted) {
			t.Fatalf("503 exhaustion err = %v, want ErrRetryExhausted", err)
		}

		// Canceled context aborts sleepWithContext.
		cancelCtx, cancel := context.WithCancel(t.Context())
		cfg.RetryBackoffs = []time.Duration{time.Second}
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()
		if _, _, _, err := DoHTTPWithRetry(cancelCtx, &cfg, TransportREST, OpGetCheckout, func(c context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(c, http.MethodGet, "http://127.0.0.1:8080/x", nil)
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled retry err = %v, want context.Canceled", err)
		}
	})
}

type fullStubMerchant struct {
	item *schema.CatalogItem
	loc  *schema.Location
	cart *schema.Cart
	chk  *schema.Checkout
}

func (f *fullStubMerchant) SearchCatalog(context.Context, *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return &schema.CatalogSearchResponse{Items: []schema.CatalogItem{*f.item}, Total: 1}, nil
}
func (f *fullStubMerchant) LookupCatalogItem(context.Context, string) (*schema.CatalogItem, error) {
	return f.item, nil
}
func (f *fullStubMerchant) SearchLocations(context.Context, *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{Locations: []schema.Location{*f.loc}}, nil
}
func (f *fullStubMerchant) LookupLocation(context.Context, string) (*schema.Location, error) {
	return f.loc, nil
}
func (f *fullStubMerchant) LookupLocations(context.Context, *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	return &schema.LocationLookupResponse{Locations: []schema.Location{*f.loc}}, nil
}
func (f *fullStubMerchant) CreateCart(context.Context, *schema.CreateCartRequest) (*schema.Cart, error) {
	return normalizeStubCart(f.cart), nil
}
func (f *fullStubMerchant) GetCart(context.Context, string) (*schema.Cart, error) {
	return normalizeStubCart(f.cart), nil
}
func (f *fullStubMerchant) UpdateCart(context.Context, string, *schema.UpdateCartRequest) (*schema.Cart, error) {
	return normalizeStubCart(f.cart), nil
}
func (f *fullStubMerchant) CancelCart(context.Context, string) (*schema.Cart, error) {
	return normalizeStubCart(f.cart), nil
}
func (f *fullStubMerchant) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(f.chk), nil
}
func (f *fullStubMerchant) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return normalizeStubCheckout(f.chk), nil
}
func (f *fullStubMerchant) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return normalizeStubCheckout(f.chk), nil
}
func (f *fullStubMerchant) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	cp := *normalizeStubCheckout(f.chk)
	cp.Status = "completed"
	return &cp, nil
}
func (f *fullStubMerchant) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	cp := *normalizeStubCheckout(f.chk)
	cp.Status = "canceled"
	return &cp, nil
}

func normalizeStubCart(c *schema.Cart) *schema.Cart {
	if c == nil {
		return nil
	}
	if c.LineItems == nil {
		c.LineItems = []schema.LineItem{}
	}
	if c.Totals == nil {
		c.Totals = []schema.Total{}
	}
	return c
}

func TestTransportValidationErrorPathsAndDiscoveryFetcher(t *testing.T) {
	ctx := t.Context()

	// 1. ServiceWrapper nil & empty-ID / nil-request validation paths.
	var nilWrap *ServiceWrapper
	if _, err := nilWrap.HandleEnvelope(ctx, &OperationEnvelope{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nilWrap.HandleEnvelope err = %v", err)
	}
	if _, _, err := nilWrap.ResolveAgentProfile(ctx, RequestMeta{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nilWrap.ResolveAgentProfile err = %v", err)
	}
	if nilWrap.Service() != nil || nilWrap.AllowInsecureLoopback() || nilWrap.AP2Enabled() || len(nilWrap.SupportedOperations()) != 0 {
		t.Fatal("nil ServiceWrapper accessors unexpected")
	}
	emptyWrap := NewServiceWrapper(nil)
	if len(emptyWrap.SupportedOperations()) != 0 {
		t.Fatalf("emptyWrap SupportedOperations = %v", emptyWrap.SupportedOperations())
	}
	if _, err := emptyWrap.CreateCheckout(ctx, RequestMeta{}, &schema.CreateCheckoutRequest{Currency: "USD"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("emptyWrap.CreateCheckout err = %v", err)
	}

	// Partial handler error paths via HandleEnvelope.
	partial := NewServiceWrapperFromHandlers(Handlers{Checkout: &checkoutOnlySvc{}})
	for _, op := range []string{OpSearchCatalog, OpLookupCatalogItem, OpSearchLocations, OpLookupLocation, OpCreateCart, OpGetCart, OpUpdateCart, OpCancelCart} {
		if _, err := partial.HandleEnvelope(ctx, &OperationEnvelope{
			Operation:  op,
			ResourceID: "x",
			Meta:       RequestMeta{AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`},
		}); !errors.Is(err, ErrUnsupportedCapability) {
			// Without agent profile resolver it fails before adapter unless requireAgent=false.
			_ = err
		}
	}
	partialOpen := NewServiceWrapperFromHandlers(Handlers{Checkout: &checkoutOnlySvc{}}, WithRequireUCPAgent(false), WithWireValidationMode(WireValidationDisabled))
	for _, op := range []string{OpSearchCatalog, OpLookupCatalogItem, OpSearchLocations, OpLookupLocation, OpCreateCart, OpGetCart, OpUpdateCart, OpCancelCart} {
		if _, err := partialOpen.HandleEnvelope(ctx, &OperationEnvelope{Operation: op, ResourceID: "x"}); !errors.Is(err, ErrUnsupportedCapability) {
			t.Fatalf("partialOpen.HandleEnvelope(%s) err = %v, want ErrUnsupportedCapability", op, err)
		}
	}
	noCheckoutOpen := NewServiceWrapperFromHandlers(Handlers{Catalog: &fullStubMerchant{}}, WithRequireUCPAgent(false), WithWireValidationMode(WireValidationDisabled))
	for _, op := range []string{OpCreateCheckout, OpGetCheckout, OpUpdateCheckout, OpCompleteCheckout, OpCancelCheckout} {
		if _, err := noCheckoutOpen.HandleEnvelope(ctx, &OperationEnvelope{Operation: op, ResourceID: "x"}); !errors.Is(err, ErrUnsupportedCapability) {
			t.Fatalf("noCheckoutOpen.HandleEnvelope(%s) err = %v, want ErrUnsupportedCapability", op, err)
		}
	}

	// Nil/empty validation on typed ServiceWrapper methods.
	w := NewServiceWrapper(&fullStubMerchant{
		item: &schema.CatalogItem{ID: "i1", Title: "T", Price: schema.Money{Amount: 100, Currency: "USD"}},
		loc:  &schema.Location{ID: "l1", Name: "L", Address: schema.PostalAddress{Country: "US"}},
		cart: &schema.Cart{ID: "c1", Status: "active", Currency: "USD"},
		chk:  &schema.Checkout{ID: "k1", Status: "ready_for_complete", Currency: "USD"},
	}, WithRequireUCPAgent(false))

	if _, err := w.LookupCatalogItem(ctx, RequestMeta{}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("LookupCatalogItem('') err = %v", err)
	}
	if _, err := w.LookupLocation(ctx, RequestMeta{}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("LookupLocation('') err = %v", err)
	}
	if _, err := w.CreateCart(ctx, RequestMeta{}, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CreateCart(nil) err = %v", err)
	}
	if _, err := w.GetCart(ctx, RequestMeta{}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("GetCart('') err = %v", err)
	}
	if _, err := w.UpdateCart(ctx, RequestMeta{}, "", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("UpdateCart('', nil) err = %v", err)
	}
	if _, err := w.CancelCart(ctx, RequestMeta{}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CancelCart('') err = %v", err)
	}
	if _, err := w.CreateCheckout(ctx, RequestMeta{}, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CreateCheckout(nil) err = %v", err)
	}
	if _, err := w.GetCheckout(ctx, RequestMeta{}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("GetCheckout('') err = %v", err)
	}
	if _, err := w.UpdateCheckout(ctx, RequestMeta{}, "", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("UpdateCheckout('', nil) err = %v", err)
	}
	if _, err := w.CompleteCheckout(ctx, RequestMeta{}, "", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CompleteCheckout('', nil) err = %v", err)
	}
	if _, err := w.CancelCheckout(ctx, RequestMeta{}, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CancelCheckout('') err = %v", err)
	}

	// Checkout continue_url & messages[0].continue_url validation.
	if err := validateCheckoutContinueURLs(&schema.Checkout{ContinueURL: "http://bad.example"}); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("validateCheckoutContinueURLs err = %v", err)
	}
	if err := validateCheckoutContinueURLs(&schema.Checkout{Messages: []schema.CheckoutMessage{{ContinueURL: "http://bad.example"}}}); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("validateCheckoutContinueURLs(message) err = %v", err)
	}

	// 2. Fetcher-backed ResolveAgentProfile inside synctest & resolver error paths.
	synctest.Test(t, func(t *testing.T) {
		prof := &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:  schema.SpecVersion,
				Services: map[string][]discovery.ServiceBinding{},
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
		}
		profBytes, _ := json.Marshal(prof)
		profSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(profBytes)
		}))
		fetcher := discovery.NewFetcher(discovery.WithHTTPClient(profSrv.Client()), discovery.WithAllowInsecureLoopback(true))
		fw := NewServiceWrapper(&fullStubMerchant{item: &schema.CatalogItem{ID: "i1"}}, WithProfileFetcher(fetcher), WithAllowInsecureLoopback(true))
		if _, gotProf, err := fw.ResolveAgentProfile(t.Context(), RequestMeta{
			AgentProfileURL: "http://127.0.0.1:9000/.well-known/ucp",
		}); err != nil || gotProf == nil {
			t.Fatalf("fetcher ResolveAgentProfile = (%v, %v)", gotProf, err)
		}
	})

	// Resolver returning error / nil profile, conflicting UCP-Agent vs _meta.ucp.profile.
	errWrap := NewServiceWrapper(&fullStubMerchant{}, WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
		return nil, errors.New("resolver failed")
	}))
	if _, _, err := errWrap.ResolveAgentProfile(ctx, RequestMeta{AgentProfileHeader: `profile="https://a.example/.well-known/ucp"`}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("resolver error err = %v", err)
	}
	nilProfWrap := NewServiceWrapper(&fullStubMerchant{}, WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
		return nil, nil
	}))
	if _, _, err := nilProfWrap.ResolveAgentProfile(ctx, RequestMeta{AgentProfileHeader: `profile="https://a.example/.well-known/ucp"`}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil profile err = %v", err)
	}
	if _, _, err := nilProfWrap.ResolveAgentProfile(ctx, RequestMeta{
		AgentProfileHeader: `profile="https://a.example/.well-known/ucp"`,
		AgentProfileURL:    "https://b.example/.well-known/ucp",
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("conflicting agent profile err = %v", err)
	}

	// 3. Extension / TransportRegistry error paths.
	var nilDesc *EmbeddedHandoffDescriptor
	if err := nilDesc.Validate(); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("nil EmbeddedHandoffDescriptor err = %v", err)
	}
	if err := (&EmbeddedHandoffDescriptor{ContinueURL: "https://shop.example/c", AllowedOrigins: []string{""}}).Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("empty origin err = %v", err)
	}
	if err := (&EmbeddedHandoffDescriptor{ContinueURL: "https://shop.example/c", AllowedOrigins: []string{"http://bad.example"}}).Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("http origin err = %v", err)
	}
	if _, err := DiscoverServiceBindings(nil, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("DiscoverServiceBindings(nil) err = %v", err)
	}
	if _, err := DiscoverServiceBindings(&discovery.Profile{}, ""); !errors.Is(err, ErrUnsupportedTransport) {
		t.Fatalf("DiscoverServiceBindings(missing svc) err = %v", err)
	}
	var nilReg *TransportRegistry
	if _, _, err := nilReg.ResolveA2A(ctx, nil, ""); !errors.Is(err, ErrUnsupportedTransport) {
		t.Fatalf("nilReg.ResolveA2A err = %v", err)
	}
	reg := NewTransportRegistry()
	if err := reg.Register("", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Register(nil) err = %v", err)
	}
	if err := reg.RegisterA2A("", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("RegisterA2A(nil) err = %v", err)
	}
	if err := reg.RegisterEmbedded("", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("RegisterEmbedded(nil) err = %v", err)
	}
	// Bind & ResolveA2A & ResolveEmbedded error branches.
	prof, err := BuildMerchantProfile("https://shop.merchant.example", "", Handlers{Checkout: &fullStubMerchant{}}, WithProfileRESTEndpoint("https://shop.merchant.example/ucp"))
	if err != nil {
		t.Fatalf("BuildMerchantProfile err = %v", err)
	}
	if _, _, err := reg.Bind(ctx, TransportMCP, prof, ""); !errors.Is(err, ErrUnsupportedTransport) {
		t.Fatalf("Bind(missing mcp) err = %v", err)
	}
	if _, _, err := reg.Bind(ctx, TransportREST, prof, ""); !errors.Is(err, ErrUnsupportedTransport) {
		t.Fatalf("Bind(no adapter) err = %v", err)
	}
	if _, _, err := reg.ResolveA2A(ctx, prof, ""); !errors.Is(err, ErrUnsupportedTransport) {
		t.Fatalf("ResolveA2A(missing a2a) err = %v", err)
	}
	profA2A := discovery.CloneProfile(prof)
	profA2A.UCP.Services[DefaultShoppingService] = append(profA2A.UCP.Services[DefaultShoppingService], discovery.ServiceBinding{
		Version:   schema.SpecVersion,
		Spec:      "https://ucp.dev/2026-08-25/specification/overview",
		Transport: "a2a",
		Schema:    "https://ucp.dev/2026-08-25/services/shopping/a2a.agent.json",
		Endpoint:  "https://shop.merchant.example/a2a",
	})
	if _, _, err := reg.ResolveA2A(ctx, profA2A, ""); !errors.Is(err, ErrUnsupportedTransport) {
		t.Fatalf("ResolveA2A(no adapter) err = %v", err)
	}
	_ = reg.Register(DefaultShoppingService, &stubA2AGenericAdapter{})
	if c, _, err := reg.ResolveA2A(ctx, profA2A, ""); err != nil || c == nil {
		t.Fatalf("ResolveA2A(generic fallback) = (%v, %v)", c, err)
	}
	if _, err := DiscoverServiceBindings(&discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Transport: "rest",
						Spec:      "https://other.example/spec",
					},
				},
			},
		},
	}, ""); !errors.Is(err, discovery.ErrAuthorityMismatch) {
		t.Fatalf("DiscoverServiceBindings(bad spec authority) err = %v", err)
	}
	if _, err := DiscoverServiceBindings(&discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Transport: "rest",
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Endpoint:  "http://127.0.0.1:8080/ucp",
					},
				},
			},
		},
	}, ""); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("DiscoverServiceBindings(http endpoint) err = %v", err)
	}

	// SpecRegistry request validation failure & CheckoutStateResolver error in EnvelopeEngine.
	specWrap := NewEnvelopeWrapper(
		rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{RawBody: json.RawMessage(`{}`)}, nil
		}),
		WithSpecRegistry(spec.DefaultRegistry()),
		WithRequireUCPAgent(false),
		WithCheckoutStateResolver(func(context.Context, SessionKey) (CheckoutSessionRecord, bool, error) {
			return CheckoutSessionRecord{}, false, errors.New("db down")
		}),
		WithMerchantProfileResolver(func(context.Context, http.Header, RequestMeta) ([]*discovery.Profile, string, error) {
			return nil, "", nil
		}),
	)
	if _, err := specWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCart,
		RawRequest: json.RawMessage(`{"currency":"USD"}`),
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("SpecRegistry invalid CreateCart err = %v, want ErrInvalidRequest", err)
	}
	if _, err := specWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCompleteCheckout,
		ResourceID: "chk_db_down",
		RawRequest: json.RawMessage(`{}`),
	}); err == nil {
		t.Fatal("expected CheckoutStateResolver error")
	}
	badProfWrap := NewEnvelopeWrapper(
		rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) { return nil, nil }),
		WithMerchantProfileResolver(func(context.Context, http.Header, RequestMeta) ([]*discovery.Profile, string, error) {
			return nil, "", errors.New("profile resolver boom")
		}),
	)
	if _, err := badProfWrap.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpSearchCatalog}); err == nil {
		t.Fatal("expected MerchantProfileResolver error")
	}
}

type stubA2AGenericAdapter struct{}

func (s *stubA2AGenericAdapter) Kind() TransportKind { return TransportA2A }

func TestCoverageGapDecodeAndWrapperHelpers(t *testing.T) {
	ctx := t.Context()

	// DecodeCheckoutResponseWithOptions branches.
	recRaw := []byte(`{"code":"auth_required","severity":"recoverable","message":"need auth"}`)
	if _, err := DecodeCheckoutResponseWithOptions(recRaw, discovery.URLValidationOptions{}); err == nil {
		t.Fatal("expected RecoverableError from DecodeCheckoutResponseWithOptions")
	}
	badRecRaw := []byte(`{"code":"auth_required","severity":"recoverable","message":"need auth","continue_url":"http://insecure.example/x"}`)
	if _, err := DecodeCheckoutResponseWithOptions(badRecRaw, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("bad recoverable continue_url err = %v", err)
	}
	if _, err := DecodeCheckoutResponseWithOptions([]byte(`{`), discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid json err = %v", err)
	}
	badChkRaw := []byte(`{"id":"chk_1","status":"requires_escalation","currency":"USD","continue_url":"http://insecure.example/c","line_items":[],"totals":[]}`)
	if _, err := DecodeCheckoutResponseWithOptions(badChkRaw, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("bad checkout continue_url err = %v", err)
	}

	// DecodeJSONOrRecoverableWithOptions branches.
	if _, err := DecodeJSONOrRecoverableWithOptions[schema.Cart](recRaw, discovery.URLValidationOptions{}); err == nil {
		t.Fatal("expected RecoverableError from DecodeJSONOrRecoverableWithOptions")
	}
	if _, err := DecodeJSONOrRecoverableWithOptions[schema.Cart](badRecRaw, discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("bad rec url err = %v", err)
	}
	if _, err := DecodeJSONOrRecoverableWithOptions[schema.Cart]([]byte(`{`), discovery.URLValidationOptions{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("bad json err = %v", err)
	}
	if c, err := DecodeJSONOrRecoverableWithOptions[schema.Cart]([]byte(`{"id":"cart_1"}`), discovery.URLValidationOptions{}); err != nil || c.ID != "cart_1" {
		t.Fatalf("DecodeJSONOrRecoverableWithOptions valid = (%+v, %v)", c, err)
	}

	// handleRecoverableRaw branches via EnvelopeWrapper.
	recWrap1 := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
		return nil, &RecoverableError{
			Code:        "escalate",
			Severity:    "recoverable",
			Message:     "bad continue url",
			ContinueURL: "http://insecure.example/c",
		}
	}), WithRequireUCPAgent(false))
	if _, err := recWrap1.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpCreateCheckout, RawRequest: json.RawMessage(`{"currency":"USD"}`)}); !errors.Is(err, ErrInvalidContinueURL) {
		t.Fatalf("handleRecoverableRaw invalid continue_url err = %v", err)
	}
	recWrap2 := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
		return nil, &schema.RecoverableError{
			Code:     "escalate",
			Severity: "recoverable",
			Message:  "ok",
		}
	}), WithRequireUCPAgent(false))
	if res, err := recWrap2.HandleEnvelope(ctx, &OperationEnvelope{Operation: OpCreateCheckout, RawRequest: json.RawMessage(`{"currency":"USD"}`)}); err != nil || res.StatusCode != http.StatusOK || res.Recoverable == nil {
		t.Fatalf("handleRecoverableRaw schema.RecoverableError = (%+v, %v)", res, err)
	}

	// ServiceWrapper nil/helper/validation paths.
	var nilWrap *ServiceWrapper
	if nilWrap.TelemetryHook() == nil || nilWrap.Clock() == nil || len(nilWrap.SupportedOperations()) != 0 || nilWrap.AllowInsecureLoopback() || nilWrap.AP2Enabled() {
		t.Fatal("expected nil ServiceWrapper getters to return safe defaults")
	}
	fullWrap := NewServiceWrapper(&fullStubMerchant{
		chk: &schema.Checkout{ID: "chk_miss", Status: "incomplete", Currency: "USD"},
	}, WithRequireUCPAgent(false))
	if len(fullWrap.SupportedOperations()) == 0 || fullWrap.Clock() == nil {
		t.Fatal("expected non-empty SupportedOperations and non-nil Clock")
	}
	meta := RequestMeta{}
	if _, err := fullWrap.CreateCart(ctx, meta, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CreateCart(nil) err = %v", err)
	}
	if _, err := fullWrap.UpdateCart(ctx, meta, "", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("UpdateCart(empty id) err = %v", err)
	}
	if _, err := fullWrap.CreateCheckout(ctx, meta, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CreateCheckout(nil) err = %v", err)
	}
	if _, err := fullWrap.UpdateCheckout(ctx, meta, "", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("UpdateCheckout(empty id) err = %v", err)
	}
	if _, err := fullWrap.CompleteCheckout(ctx, meta, "", nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CompleteCheckout(empty id) err = %v", err)
	}
	if _, err := fullWrap.CancelCheckout(ctx, meta, ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CancelCheckout(empty id) err = %v", err)
	}
	if res, err := fullWrap.CompleteCheckout(ctx, meta, "chk_miss", nil); err != nil || res == nil || res.Value == nil || res.Value.Status != "completed" {
		t.Fatalf("CompleteCheckout(nil req) = (%+v, %v)", res, err)
	}

	// ContextWithVerifiedAgent(nil) and WriteJSONError sentinel branches.
	vCtx := ContextWithVerifiedAgent(nil, "https://agent.example/ucp", nil, "k1", schema.SpecVersion) //nolint:staticcheck // testing nil context handling
	if u, _, kid, ver, ok := VerifiedAgentFromContext(vCtx); !ok || u != "https://agent.example/ucp" || kid != "k1" || ver != schema.SpecVersion {
		t.Fatalf("VerifiedAgentFromContext = (%q, %q, %q, %v)", u, kid, ver, ok)
	}
	if _, _, _, _, ok := VerifiedAgentFromContext(nil); ok { //nolint:staticcheck // testing nil context handling
		t.Fatal("VerifiedAgentFromContext(nil) expected false")
	}
	for _, e := range []error{ErrMissingUCPAgent, ErrInvalidContinueURL, ErrUnsupportedCapability, ErrCapacityExceeded} {
		rec := httptest.NewRecorder()
		WriteJSONError(rec, e)
		if rec.Code == 0 || rec.Body.Len() == 0 {
			t.Fatalf("WriteJSONError(%v) empty response", e)
		}
	}
}
func (s *stubA2AGenericAdapter) Bind(context.Context, string, *schema.ServiceBinding, *discovery.Profile) (CommerceClient, error) {
	return &stubA2ACommerceClient{item: &schema.CatalogItem{ID: "a2a"}}, nil
}

func TestWireValidationDefaultStrictAndModes(t *testing.T) {
	ctx := t.Context()
	validReq := json.RawMessage(`{"currency":"USD"}`)
	invalidReq := json.RawMessage(`{"currency":123}`)
	validResp := json.RawMessage(`{"id":"chk_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":100}]}`)
	invalidResp := json.RawMessage(`{"id":"chk_1","status":"incomplete","currency":"USD","totals":[{"type":"total","amount":100}]}`)

	// 1. Default NewEnvelopeWrapper (no WithSpecRegistry) enforces strict request + response validation
	// and aborts the idempotency lease when outbound validation fails.
	calls := 0
	returnValid := false
	strictWrap := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
		calls++
		if returnValid {
			return &RawCallResult{RawBody: slices.Clone(validResp)}, nil
		}
		return &RawCallResult{RawBody: slices.Clone(invalidResp)}, nil
	}), WithRequireUCPAgent(false))

	if _, err := strictWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: invalidReq,
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("default strict invalid request err = %v, want ErrInvalidRequest", err)
	}
	if calls != 0 {
		t.Fatalf("handler should not be called on invalid request, calls = %d", calls)
	}

	// Outbound failure must not commit idempotency record.
	idemMeta := RequestMeta{IdempotencyKey: "idem-strict-1"}
	if _, err := strictWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		Meta:       idemMeta,
		RawRequest: validReq,
	}); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("default strict invalid response err = %v, want ErrInvalidResponse", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 handler call, got %d", calls)
	}

	// Re-sending same idempotency key after aborted response validation must re-execute handler and succeed.
	returnValid = true
	res, err := strictWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		Meta:       idemMeta,
		RawRequest: validReq,
	})
	if err != nil || res == nil || calls != 2 {
		t.Fatalf("retry after aborted response validation = (%+v, %v, calls=%d)", res, err, calls)
	}
	// Replay now hits idempotency cache.
	if _, err := strictWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		Meta:       idemMeta,
		RawRequest: validReq,
	}); err != nil || calls != 2 {
		t.Fatalf("cached replay after valid commit = (err=%v, calls=%d)", err, calls)
	}

	// 2. WireValidationRequestOnly: rejects invalid request, permits invalid response.
	reqOnlyWrap := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
		return &RawCallResult{RawBody: slices.Clone(invalidResp)}, nil
	}), WithRequireUCPAgent(false), WithWireValidationMode(WireValidationRequestOnly))
	if _, err := reqOnlyWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: invalidReq,
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("RequestOnly invalid request err = %v, want ErrInvalidRequest", err)
	}
	if _, err := reqOnlyWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: validReq,
	}); err != nil {
		t.Fatalf("RequestOnly invalid response err = %v, want nil", err)
	}

	// 3. WireValidationWarnOnly emits request + response warnings to telemetry hook and callback,
	// while WireValidationDisabled and WithSpecRegistry(nil) emit zero warnings.
	for _, tc := range []struct {
		name         string
		opt          WrapperOption
		wantWarnings int
	}{
		{"WarnOnly", WithWireValidationMode(WireValidationWarnOnly), 2},
		{"Disabled", WithWireValidationMode(WireValidationDisabled), 0},
		{"NilRegistryOptOut", WithSpecRegistry(nil), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnHook := &wireValidationWarnSpyHook{}
			var cbEvents []telemetry.WireValidationWarningEvent
			w := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
				return &RawCallResult{RawBody: slices.Clone(invalidResp)}, nil
			}),
				WithRequireUCPAgent(false),
				WithTelemetryHook(warnHook),
				WithWireValidationWarningHandler(func(_ context.Context, ev telemetry.WireValidationWarningEvent) {
					cbEvents = append(cbEvents, ev)
				}),
				tc.opt,
			)
			if _, err := w.HandleEnvelope(ctx, &OperationEnvelope{
				Operation:  OpCreateCheckout,
				Meta:       RequestMeta{Transport: TransportMCP},
				RawRequest: invalidReq,
			}); err != nil {
				t.Fatalf("%s invalid req+resp err = %v, want nil", tc.name, err)
			}
			if len(warnHook.events) != tc.wantWarnings {
				t.Fatalf("%s telemetry warnings = %d (%+v), want %d", tc.name, len(warnHook.events), warnHook.events, tc.wantWarnings)
			}
			if len(cbEvents) != tc.wantWarnings {
				t.Fatalf("%s callback warnings = %d (%+v), want %d", tc.name, len(cbEvents), cbEvents, tc.wantWarnings)
			}
			if tc.wantWarnings == 2 {
				for _, got := range [][]telemetry.WireValidationWarningEvent{warnHook.events, cbEvents} {
					if got[0].Direction != "request" || got[1].Direction != "response" {
						t.Fatalf("directions = (%q, %q), want (request, response)", got[0].Direction, got[1].Direction)
					}
					for i, ev := range got {
						if ev.Transport != string(TransportMCP) || ev.Operation != OpCreateCheckout || ev.SpecVersion != schema.SpecVersion || ev.Err == nil {
							t.Fatalf("warning[%d] = %+v, want transport=mcp op=create_checkout spec=%s non-nil err", i, ev, schema.SpecVersion)
						}
					}
				}
			}
		})
	}

	// 4. WarnOnly with nil callback and a basic telemetry.Hook (without OnWireValidationWarning)
	// remains a safe no-op, and recoverable error responses also emit Direction="response" warnings.
	t.Run("WarnOnlyNoOpAndRecoverableResponse", func(t *testing.T) {
		noOpWrap := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{RawBody: slices.Clone(invalidResp)}, nil
		}), WithRequireUCPAgent(false), WithTelemetryHook(telemetry.Nop()), WithWireValidationMode(WireValidationWarnOnly))
		if _, err := noOpWrap.HandleEnvelope(ctx, &OperationEnvelope{
			Operation:  OpCreateCheckout,
			RawRequest: invalidReq,
		}); err != nil {
			t.Fatalf("WarnOnly with NopHook and nil callback err = %v, want nil", err)
		}

		// Recoverable response returned via res.Recoverable != nil with invalid RawBody.
		var recWarnings []telemetry.WireValidationWarningEvent
		recWrap := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				Recoverable: &schema.RecoverableError{Code: "requires_escalation", Severity: "recoverable", Message: "fix"},
				RawBody:     json.RawMessage(`{"unexpected":123}`),
			}, nil
		}),
			WithRequireUCPAgent(false),
			WithWireValidationMode(WireValidationWarnOnly),
			WithWireValidationWarningHandler(func(_ context.Context, ev telemetry.WireValidationWarningEvent) {
				recWarnings = append(recWarnings, ev)
			}),
		)
		res, err := recWrap.HandleEnvelope(ctx, &OperationEnvelope{
			Operation:  OpCreateCheckout,
			RawRequest: validReq,
		})
		if err != nil || res == nil || res.Recoverable == nil {
			t.Fatalf("WarnOnly recoverable response = (%+v, %v), want recoverable result with nil err", res, err)
		}
		if len(recWarnings) != 1 || recWarnings[0].Direction != "response" || recWarnings[0].Operation != OpCreateCheckout || recWarnings[0].Err == nil {
			t.Fatalf("recoverable response warnings = %+v, want 1 response warning", recWarnings)
		}
	})
}

type wireValidationWarnSpyHook struct {
	telemetry.NopHook
	events []telemetry.WireValidationWarningEvent
}

func (h *wireValidationWarnSpyHook) OnWireValidationWarning(_ context.Context, ev telemetry.WireValidationWarningEvent) {
	h.events = append(h.events, ev)
}

func TestWireValidationScrubbedRecoverableBeforeIdempotency(t *testing.T) {
	ctx := t.Context()

	// Valid recoverable error on create_checkout passes response validation and is committed to idempotency cache.
	recCalls := 0
	recWrap := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
		recCalls++
		return nil, &RecoverableError{
			Code:     "requires_escalation",
			Severity: "recoverable",
			Message:  "Card 4111-1111-1111-1111 requires 3DS",
		}
	}), WithRequireUCPAgent(false))

	env := &OperationEnvelope{
		Operation:  OpCreateCheckout,
		Meta:       RequestMeta{IdempotencyKey: "idem-rec-1"},
		RawRequest: json.RawMessage(`{"currency":"USD"}`),
	}
	res1, err := recWrap.HandleEnvelope(ctx, env)
	if err != nil || res1 == nil || res1.Recoverable == nil || recCalls != 1 {
		t.Fatalf("first recoverable call = (%+v, %v, calls=%d)", res1, err, recCalls)
	}
	if strings.Contains(res1.Recoverable.Message, "4111-1111-1111-1111") {
		t.Fatalf("expected scrubbed recoverable message, got %q", res1.Recoverable.Message)
	}
	res2, err := recWrap.HandleEnvelope(ctx, env)
	if err != nil || res2 == nil || res2.Recoverable == nil || recCalls != 1 {
		t.Fatalf("replayed recoverable call = (%+v, %v, calls=%d)", res2, err, recCalls)
	}

	// Recoverable error returned on get_checkout (where error response schema is not allowed) fails outbound validation.
	badRecWrap := NewEnvelopeWrapper(rawEnvelopeFunc(func(context.Context, *OperationEnvelope) (*RawCallResult, error) {
		return nil, &RecoverableError{
			Code:     "requires_escalation",
			Severity: "recoverable",
			Message:  "unexpected recoverable error on get_checkout",
		}
	}), WithRequireUCPAgent(false))
	if _, err := badRecWrap.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpGetCheckout,
		ResourceID: "chk_1",
	}); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("recoverable error on get_checkout err = %v, want ErrInvalidResponse", err)
	}
}

func TestCodecRegistryFailClosedAndOptInFallback(t *testing.T) {
	ctx := t.Context()
	const syntheticVersion = "2026-11-15"

	svc := &fullStubMerchant{
		chk: &schema.Checkout{
			ID:        "chk_v2",
			Status:    "incomplete",
			Currency:  "USD",
			LineItems: []schema.LineItem{},
			Totals:    []schema.Total{{Type: "total", Amount: 100}},
		},
	}
	profV2, err := BuildMerchantProfile(
		"https://shop.example",
		syntheticVersion,
		Handlers{Checkout: svc},
		WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	meta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-11-15"`,
	}
	env := &OperationEnvelope{
		Operation:   OpCreateCheckout,
		SpecVersion: syntheticVersion,
		Meta:        meta,
		RawRequest:  json.RawMessage(`{"currency":"USD"}`),
	}

	// 1. Default behavior: fail closed with ErrUnsupportedCodec when negotiated version has no registered codec.
	failClosedWrap := NewServiceWrapper(
		svc,
		WithMerchantProfile(profV2),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) { return profV2, nil }),
		WithWireValidationMode(WireValidationDisabled),
	)
	if _, err := failClosedWrap.HandleEnvelope(ctx, env); !errors.Is(err, ErrUnsupportedCodec) {
		t.Fatalf("unregistered version codec err = %v, want ErrUnsupportedCodec", err)
	}

	// 2. Explicit opt-in fallback succeeds.
	fallbackWrap := NewServiceWrapper(
		svc,
		WithMerchantProfile(profV2),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) { return profV2, nil }),
		WithWireValidationMode(WireValidationDisabled),
		WithAllowCodecFallback(true),
	)
	if res, err := fallbackWrap.HandleEnvelope(ctx, env); err != nil || res == nil {
		t.Fatalf("WithAllowCodecFallback(true) = (%+v, %v)", res, err)
	}

	// 3. Registering a VersionCodec for syntheticVersion succeeds without fallback.
	customCodecs := schema.NewCodecRegistry()
	customCodecs.Register(stubVersionCodec{version: syntheticVersion})
	registeredWrap := NewServiceWrapper(
		svc,
		WithMerchantProfile(profV2),
		WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) { return profV2, nil }),
		WithWireValidationMode(WireValidationDisabled),
		WithCodecRegistry(customCodecs),
	)
	if res, err := registeredWrap.HandleEnvelope(ctx, env); err != nil || res == nil {
		t.Fatalf("registered custom codec = (%+v, %v)", res, err)
	}
}

type stubVersionCodec struct{ version string }

func (c stubVersionCodec) Version() string { return c.version }
func (c stubVersionCodec) DecodeRequest(_ string, raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}
func (c stubVersionCodec) EncodeResponse(_ string, src any) ([]byte, error) {
	return json.Marshal(src)
}

func TestEmbeddedHandoffDescriptorECPAndProfileBinding(t *testing.T) {
	ctx := t.Context()

	prof, err := BuildMerchantProfile(
		"https://shop.merchant.example",
		schema.SpecVersion,
		Handlers{Checkout: &fullStubMerchant{}},
		WithProfileRESTEndpoint("https://shop.merchant.example/ucp"),
		WithProfileEmbeddedBinding(
			"https://shop.merchant.example/embedded/checkout?store=us",
			[]string{"https://host.platform.example"},
			json.RawMessage(`{"ec_version":"2026-08-25","delegate":["payment.credential","buyer.address"],"delegate_config":{"threeds":true}}`),
		),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(embedded): %v", err)
	}

	reg := NewTransportRegistry()
	desc, err := reg.ResolveEmbedded(ctx, prof, DefaultShoppingService, &schema.Checkout{
		ID:          "chk_ecp_1",
		Status:      "requires_escalation",
		ContinueURL: "https://shop.merchant.example/embedded/checkout?session=chk_ecp_1",
	})
	if err != nil {
		t.Fatalf("ResolveEmbedded: %v", err)
	}
	if desc.ECVersion != schema.SpecVersion {
		t.Fatalf("desc.ECVersion = %q, want %q", desc.ECVersion, schema.SpecVersion)
	}
	if !slices.Equal(desc.Delegate, []string{"payment.credential", "buyer.address"}) {
		t.Fatalf("desc.Delegate = %v", desc.Delegate)
	}
	if desc.DelegateConfig["threeds"] != true {
		t.Fatalf("desc.DelegateConfig = %+v", desc.DelegateConfig)
	}

	builtURL, err := desc.BuildContinueURL()
	if err != nil {
		t.Fatalf("BuildContinueURL: %v", err)
	}
	parsed, err := ParseHandoffURL(builtURL)
	if err != nil {
		t.Fatalf("ParseHandoffURL: %v", err)
	}
	if parsed.ContinueURL != "https://shop.merchant.example/embedded/checkout?session=chk_ecp_1" {
		t.Fatalf("parsed.ContinueURL = %q", parsed.ContinueURL)
	}
	if parsed.ECVersion != schema.SpecVersion || !slices.Equal(parsed.Delegate, desc.Delegate) {
		t.Fatalf("parsed mismatch: %+v", parsed)
	}

	// Reject wildcard, null, userinfo, and path suffixes on AllowedOrigins.
	for _, badOrigin := range []string{
		"*",
		"https://*.example.com",
		"null",
		"https://user@host.example",
		"https://host.example/path",
		"https://host.example/",
		"host.example",
	} {
		bad := &EmbeddedHandoffDescriptor{
			ContinueURL:    "https://shop.merchant.example/embedded",
			AllowedOrigins: []string{badOrigin},
		}
		if err := bad.Validate(); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Validate(badOrigin=%q) err = %v, want ErrInvalidRequest", badOrigin, err)
		}
	}
}

func TestMemoryIdempotencyStoreDualLRUAndExpiryHeap(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	store := NewMemoryIdempotencyStore(3, func() time.Time { return now })
	h := sha256.Sum256([]byte(`{"amount":100}`))
	resp := CachedResponse{StatusCode: http.StatusCreated, Body: []byte(`{"ok":true}`)}
	key := func(k string) IdempotencyKey {
		return IdempotencyKey{MerchantID: "m1", Operation: OpCreateCheckout, Key: k}
	}

	// Fill capacity=3 with in-flight leases with different expirations.
	l1, _, err := store.Acquire(ctx, key("k1"), h, 20*time.Second)
	if err != nil {
		t.Fatalf("Acquire(k1): %v", err)
	}
	if _, _, err := store.Acquire(ctx, key("k2"), h, 10*time.Second); err != nil {
		t.Fatalf("Acquire(k2): %v", err)
	}
	if _, _, err := store.Acquire(ctx, key("k3"), h, 30*time.Second); err != nil {
		t.Fatalf("Acquire(k3): %v", err)
	}

	// All 3 live in-flight -> 4th Acquire must fail with ErrCapacityExceeded.
	if _, _, err := store.Acquire(ctx, key("k4"), h, 30*time.Second); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("Acquire(k4 saturated) err = %v, want ErrCapacityExceeded", err)
	}

	// Advance clock past k2 (10s) only; expiry heap must evict k2 so k4 succeeds.
	now = now.Add(12 * time.Second)
	l4, _, err := store.Acquire(ctx, key("k4"), h, 30*time.Second)
	if err != nil {
		t.Fatalf("Acquire(k4 after k2 expiry): %v", err)
	}

	// Complete k4 (short TTL 5s) then k1 (long TTL 60s).
	// completedLRU is now [k1 (front), k4 (back)]; inFlightLRU has [k3].
	if err := store.Complete(ctx, l4, resp, 5*time.Second); err != nil {
		t.Fatalf("Complete(k4): %v", err)
	}
	if err := store.Complete(ctx, l1, resp, 60*time.Second); err != nil {
		t.Fatalf("Complete(k1): %v", err)
	}

	// Replay k4 to touch it in completedLRU -> k1 is now the oldest completed entry.
	if lease, cached, err := store.Acquire(ctx, key("k4"), h, 30*time.Second); err != nil || lease != nil || cached == nil {
		t.Fatalf("replay k4 = (%v, %v, %v)", lease, cached, err)
	}

	// Acquire k5 at capacity with no expired entries -> evicts oldest completed (k1), keeping k4 and in-flight k3.
	if _, _, err := store.Acquire(ctx, key("k5"), h, 10*time.Second); err != nil {
		t.Fatalf("Acquire(k5): %v", err)
	}
	// k4 must still be cached.
	if lease, cached, err := store.Acquire(ctx, key("k4"), h, 30*time.Second); err != nil || lease != nil || cached == nil {
		t.Fatalf("expected k4 still cached after k5 evicted k1: (%v, %v, %v)", lease, cached, err)
	}
	// k3 must still be in-flight (ErrConflict).
	if _, _, err := store.Acquire(ctx, key("k3"), h, 30*time.Second); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected k3 still in-flight, got err = %v", err)
	}

	// Advance clock by 6s (t+18s): k4 (completed, expires at t+17s) is now expired; k3 (t+30s) and k5 (t+22s) are live.
	now = now.Add(6 * time.Second)
	if _, _, err := store.Acquire(ctx, key("k6"), h, 60*time.Second); err != nil {
		t.Fatalf("Acquire(k6 after k4 expiry): %v", err)
	}

	// Advance clock by 15s (t+33s): both k3 (t+30s) and k5 (t+22s) are expired in-flight; k6 (t+78s) is live.
	// Take over k3 with a long lease (120s -> t+153s); heap.Fix must move k3 past k5.
	now = now.Add(15 * time.Second)
	if lease, _, err := store.Acquire(ctx, key("k3"), h, 120*time.Second); err != nil || lease == nil {
		t.Fatalf("takeover k3 = (%v, %v)", lease, err)
	}

	// Acquire k7 at capacity -> expiry heap must pop expired k5, keeping taken-over k3 and k6.
	if _, _, err := store.Acquire(ctx, key("k7"), h, 60*time.Second); err != nil {
		t.Fatalf("Acquire(k7 after k3 takeover): %v", err)
	}
	if _, _, err := store.Acquire(ctx, key("k3"), h, 30*time.Second); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected taken-over k3 to remain in-flight, got err = %v", err)
	}
}
