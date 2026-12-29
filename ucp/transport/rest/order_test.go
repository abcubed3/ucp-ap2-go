package rest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestRESTOrderLifecycleIdempotencyAndAccessControl(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	keyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	keyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(B): %v", err)
	}
	jwkA, _ := signing.ECDSAPublicKeyToJWK("agent-a-k1", &keyA.PublicKey)
	jwkB, _ := signing.ECDSAPublicKeyToJWK("agent-b-k1", &keyB.PublicKey)

	makeAgentProf := func(jwk discovery.SigningKey) *discovery.Profile {
		return &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version: schema.SpecVersion,
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
					schema.CapabilityOrderID:    {{Version: schema.SpecVersion}},
				},
			},
			Keys: []discovery.SigningKey{jwk},
		}
	}

	profA := makeAgentProf(jwkA)
	profB := makeAgentProf(jwkB)

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithClock(func() time.Time { return now }),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
			switch profileURL {
			case "https://agent-a.example/.well-known/ucp":
				return profA, nil
			case "https://agent-b.example/.well-known/ucp":
				return profB, nil
			default:
				return nil, transport.ErrNotFound
			}
		}),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}

	ts := httptest.NewTestServer(t, srv)
	clientA, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithHTTPClient(ts.Client()),
		rest.WithAgentProfileURL("https://agent-a.example/.well-known/ucp"),
		rest.WithSigningKey("agent-a-k1", keyA),
		rest.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(A): %v", err)
	}
	clientB, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithHTTPClient(ts.Client()),
		rest.WithAgentProfileURL("https://agent-b.example/.well-known/ucp"),
		rest.WithSigningKey("agent-b-k1", keyB),
		rest.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(B): %v", err)
	}

	// Create and complete checkout as Agent A to produce an Order.
	chk, err := clientA.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2},
		},
		Fulfillment: &schema.Fulfillment{
			Methods:          []string{"shipping"},
			SelectedOptionID: "ship_std",
			Destination:      &schema.PostalAddress{StreetAddress: "100 Main St", Locality: "NYC", Region: "NY", PostalCode: "10001", Country: "US"},
		},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	completed, err := clientA.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || completed.Order == nil {
		t.Fatalf("CompleteCheckout = (%+v, %v)", completed, err)
	}
	orderID := completed.Order.ID

	// 1. Agent A fetches Order via GET /orders/{id} with expectations & quantity breakdown.
	got, err := clientA.GetOrder(ctx, orderID)
	if err != nil {
		t.Fatalf("GetOrder(A): %v", err)
	}
	if got.ID != orderID || got.Status != "confirmed" {
		t.Fatalf("GetOrder = %+v, want confirmed %s", got, orderID)
	}
	if len(got.LineItems) != 1 || got.LineItems[0].Quantity.Total != 2 || got.LineItems[0].Quantity.Fulfilled != 0 {
		t.Fatalf("unexpected order line_items: %+v", got.LineItems)
	}
	if got.Fulfillment == nil || len(got.Fulfillment.Expectations) != 1 {
		t.Fatalf("expected initial fulfillment expectation on order: %+v", got.Fulfillment)
	}

	// 2. Agent B cannot enumerate, update, or cancel Agent A's order (403 Forbidden).
	if _, err := clientB.GetOrder(ctx, orderID); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("GetOrder(B) err = %v, want ErrForbidden", err)
	}
	if _, err := clientB.CancelOrder(ctx, orderID); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("CancelOrder(B) err = %v, want ErrForbidden", err)
	}

	// 3. Agent A updates order via PUT /orders/{id} with a partial shipment event and refund adjustment.
	updReq := *got
	updReq.Status = "processing"
	updReq.Fulfillment.Events = append(updReq.Fulfillment.Events, schema.FulfillmentEvent{
		ID:             "fevt_ship_1",
		OccurredAt:     now.Add(10 * time.Minute).Format(time.RFC3339),
		Type:           schema.FulfillmentEventShipped,
		LineItems:      []schema.OrderLineItemRef{{ID: got.LineItems[0].ID, Quantity: 1}},
		TrackingNumber: "1Z999AA101",
		TrackingURL:    "https://carrier.example/track/1Z999AA101",
		Carrier:        "UPS",
	})
	updReq.Adjustments = append(updReq.Adjustments, schema.OrderAdjustment{
		ID:          "adj_ref_1",
		Type:        schema.OrderAdjustmentTypeRefund,
		Status:      schema.OrderAdjustmentStatusCompleted,
		OccurredAt:  now.Add(15 * time.Minute).Format(time.RFC3339),
		Amount:      &schema.Money{Amount: 200, Currency: "USD"},
		LineItems:   []schema.OrderLineItemRef{{ID: got.LineItems[0].ID, Quantity: 1}},
		Description: "Loyalty adjustment",
	})

	idemCtx := transport.WithIdempotencyKey(ctx, "rest-upd-ord-1")
	updated, err := clientA.UpdateOrder(idemCtx, orderID, &updReq)
	if err != nil {
		t.Fatalf("UpdateOrder: %v", err)
	}
	if updated.LineItems[0].Quantity.Fulfilled != 1 || updated.LineItems[0].Status != schema.OrderLineItemStatusPartial {
		t.Fatalf("updated line item = %+v, want fulfilled=1 status=partial", updated.LineItems[0])
	}
	if len(updated.Fulfillment.Events) != 1 || len(updated.Adjustments) != 1 {
		t.Fatalf("expected 1 event and 1 adjustment, got events=%d adjustments=%d", len(updated.Fulfillment.Events), len(updated.Adjustments))
	}

	// Idempotent replay with same key & body succeeds; mismatch fails with 422.
	replayed, err := clientA.UpdateOrder(idemCtx, orderID, &updReq)
	if err != nil || replayed.ID != orderID {
		t.Fatalf("UpdateOrder replay = (%+v, %v)", replayed, err)
	}
	mismatchReq := updReq
	mismatchReq.Status = "fulfilled"
	if _, err := clientA.UpdateOrder(idemCtx, orderID, &mismatchReq); !errors.Is(err, transport.ErrIdempotencyMismatch) {
		t.Fatalf("UpdateOrder mismatch err = %v, want ErrIdempotencyMismatch", err)
	}

	// 4. Agent A cancels remaining unfulfilled quantity via POST /orders/{id}/cancel.
	cancelCtx := transport.WithIdempotencyKey(ctx, "rest-cancel-ord-1")
	canceled, err := clientA.CancelOrder(cancelCtx, orderID)
	if err != nil {
		t.Fatalf("CancelOrder: %v", err)
	}
	if canceled.Status != "canceled" {
		t.Fatalf("canceled.Status = %q, want canceled", canceled.Status)
	}
	if canceled.LineItems[0].Quantity.Total != 1 || canceled.LineItems[0].Quantity.Fulfilled != 1 {
		t.Fatalf("expected remaining unfulfilled quantity removed, got %+v", canceled.LineItems[0].Quantity)
	}
	if len(canceled.Fulfillment.Events) != 2 || canceled.Fulfillment.Events[1].Type != schema.FulfillmentEventCanceled {
		t.Fatalf("expected canceled fulfillment event appended, got %+v", canceled.Fulfillment.Events)
	}
	if len(canceled.Adjustments) != 2 || canceled.Adjustments[1].Type != schema.OrderAdjustmentTypeCancellation {
		t.Fatalf("expected cancellation adjustment appended, got %+v", canceled.Adjustments)
	}
}

func TestRESTOrderCapabilityFilteringReturns404WhenOrderHandlerNil(t *testing.T) {
	t.Parallel()

	merchant := ucpcheck.NewMerchant("https://merchant.example", nil)
	h := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: merchant}, // Order intentionally nil
		rest.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/orders/ord_1", ""},
		{http.MethodPut, "/orders/ord_1", `{"id":"ord_1","status":"processing","currency":"USD","line_items":[],"totals":[]}`},
		{http.MethodPost, "/orders/ord_1/cancel", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s status = %d, want 404 (Handlers.Order == nil)", tc.method, tc.path, rec.Code)
		}
	}
}

func TestRESTOrderLinkedIdentityOwnership(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithRequireUCPAgent(false),
		ucpcheck.WithIdentityLinking(ucpcheck.IdentityLinkingOptions{
			RequireLinkedIdentity: true,
		}),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.RegisterAccessToken("tok_buyer_a", &identity.LinkedIdentity{
		Subject: "buyer_a",
		Issuer:  "https://merchant.example",
		Scopes:  []string{identity.ScopeCheckoutManage, identity.ScopeOrderRead, identity.ScopeOrderManage},
	})
	srv.RegisterAccessToken("tok_buyer_b", &identity.LinkedIdentity{
		Subject: "buyer_b",
		Issuer:  "https://merchant.example",
		Scopes:  []string{identity.ScopeCheckoutManage, identity.ScopeOrderRead, identity.ScopeOrderManage},
	})

	ts := httptest.NewTestServer(t, srv)
	clientA, err := rest.NewClient("https://merchant.example/ucp", rest.WithHTTPClient(ts.Client()), rest.WithBearerToken("tok_buyer_a"))
	if err != nil {
		t.Fatalf("NewClient(A): %v", err)
	}
	clientB, err := rest.NewClient("https://merchant.example/ucp", rest.WithHTTPClient(ts.Client()), rest.WithBearerToken("tok_buyer_b"))
	if err != nil {
		t.Fatalf("NewClient(B): %v", err)
	}

	chk, err := clientA.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	comp, err := clientA.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp.Order == nil {
		t.Fatalf("CompleteCheckout = (%+v, %v)", comp, err)
	}

	// Buyer A succeeds; Buyer B gets 403 Forbidden.
	got, err := clientA.GetOrder(ctx, comp.Order.ID)
	if err != nil || got.ID != comp.Order.ID {
		t.Fatalf("GetOrder(buyer A) = (%+v, %v)", got, err)
	}
	if _, err := clientB.GetOrder(ctx, comp.Order.ID); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("GetOrder(buyer B) err = %v, want ErrForbidden", err)
	}
	rawOrd, _ := json.Marshal(got)
	var copyOrd schema.Order
	_ = json.Unmarshal(rawOrd, &copyOrd)
	if _, err := clientB.UpdateOrder(ctx, comp.Order.ID, &copyOrd); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("UpdateOrder(buyer B) err = %v, want ErrForbidden", err)
	}
}

func TestRESTSignedBodylessGETAndBodyPOSTDigestPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	keyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	jwkA, _ := signing.ECDSAPublicKeyToJWK("agent-a-k1", &keyA.PublicKey)
	profA := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogSearchID: {{Version: schema.SpecVersion}},
				schema.CapabilityCheckoutID:      {{Version: schema.SpecVersion}},
				schema.CapabilityOrderID:         {{Version: schema.SpecVersion}},
			},
		},
		Keys: []discovery.SigningKey{jwkA},
	}

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithClock(func() time.Time { return now }),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return profA, nil
		}),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}

	ts := httptest.NewTestServer(t, srv)
	clientA, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithHTTPClient(ts.Client()),
		rest.WithAgentProfileURL("https://agent-a.example/.well-known/ucp"),
		rest.WithSigningKey("agent-a-k1", keyA),
		rest.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	chk, err := clientA.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	comp, err := clientA.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp.Order == nil {
		t.Fatalf("CompleteCheckout = (%+v, %v)", comp, err)
	}

	// Bodyless GET /orders/{id} signed without Content-Digest must succeed (200).
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://merchant.example/ucp/orders/"+comp.Order.ID, nil)
	if err != nil {
		t.Fatalf("NewRequest(GET): %v", err)
	}
	getReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	if err := signing.SignRequest(getReq, signing.SignOptions{
		KeyID:             "agent-a-k1",
		PrivateKey:        keyA,
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{"@method", "@authority", "@path", "ucp-agent"},
	}); err != nil {
		t.Fatalf("SignRequest(GET): %v", err)
	}
	getReq.Header.Del("Content-Digest")
	getResp, err := ts.Client().Do(getReq)
	if err != nil {
		t.Fatalf("Do(GET): %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("signed bodyless GET without Content-Digest status = %d, want 200", getResp.StatusCode)
	}

	// Body-bearing POST /catalog/search signed without Content-Digest must be rejected (401).
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/ucp/catalog/search", bytes.NewBufferString(`{"limit":1}`))
	if err != nil {
		t.Fatalf("NewRequest(POST): %v", err)
	}
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	if err := signing.SignRequest(postReq, signing.SignOptions{
		KeyID:             "agent-a-k1",
		PrivateKey:        keyA,
		Clock:             func() time.Time { return now },
		CoveredComponents: []string{"@method", "@authority", "@path", "ucp-agent"},
	}); err != nil {
		t.Fatalf("SignRequest(POST): %v", err)
	}
	postReq.Header.Del("Content-Digest")
	postResp, err := ts.Client().Do(postReq)
	if err != nil {
		t.Fatalf("Do(POST): %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("signed POST without Content-Digest status = %d, want 401", postResp.StatusCode)
	}
}
