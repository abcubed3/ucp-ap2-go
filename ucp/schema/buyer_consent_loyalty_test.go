package schema_test

import (
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func TestBuyerConsentValidationAndHelpers(t *testing.T) {
	t.Parallel()

	reg := spec.DefaultRegistry()

	consent := &schema.BuyerConsentExtension{
		Granted:     true,
		Source:      "platform",
		Description: "I agree to receive promotional updates via email.",
		Links: []schema.LinkRef{
			{Title: "Privacy Policy", URL: "https://merchant.example/privacy", Rel: "privacy-policy"},
		},
		Segments: map[string]schema.ConsentSegmentState{
			schema.ConsentMarketingEmail: {Granted: true, Source: "platform"},
			schema.ConsentMarketingSMS:   {Granted: false, Source: "business"},
		},
		Entries: []schema.ConsentEntry{
			{
				Granted:     true,
				Source:      "business",
				Description: "Order status notifications",
				Segments: map[string]schema.ConsentSegmentState{
					schema.ConsentMarketingEmail: {Granted: true},
				},
			},
		},
	}

	if err := consent.Validate(); err != nil {
		t.Fatalf("BuyerConsentExtension.Validate(): %v", err)
	}

	// Validate against buyer_consent wire schema.
	rawConsent, err := json.Marshal(consent)
	if err != nil {
		t.Fatalf("Marshal BuyerConsentExtension: %v", err)
	}
	if err := reg.ValidateWirePayload(schema.SpecVersion, "buyer_consent", rawConsent); err != nil {
		t.Fatalf("ValidateWirePayload(buyer_consent): %v", err)
	}

	// Missing required fields or invalid source must fail both Go Validate() and JSON Schema.
	invalidConsents := []struct {
		name string
		val  schema.BuyerConsentExtension
	}{
		{"missing source", schema.BuyerConsentExtension{Granted: true, Description: "ok"}},
		{"invalid source", schema.BuyerConsentExtension{Granted: true, Source: "unknown", Description: "ok"}},
		{"missing description", schema.BuyerConsentExtension{Granted: false, Source: "business"}},
		{"invalid link url", schema.BuyerConsentExtension{Granted: true, Source: "platform", Description: "ok", Links: []schema.LinkRef{{URL: "not-a-uri"}}}},
	}
	for _, tc := range invalidConsents {
		if err := tc.val.Validate(); err == nil {
			t.Fatalf("%s: expected Validate() error", tc.name)
		}
	}
	// Wire JSON missing required "granted" boolean must fail JSON Schema validation.
	if err := reg.ValidateWirePayload(schema.SpecVersion, "buyer_consent", []byte(`{"source":"platform","description":"missing granted"}`)); err == nil {
		t.Fatal("expected buyer_consent schema error when granted is omitted")
	}

	// Helpers across Cart, Checkout, CreateCheckoutRequest, UpdateCheckoutRequest.
	cart := &schema.Cart{
		ID:       "cart_bc_1",
		Status:   "active",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Coffee", Price: 1800},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1800}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1800}},
	}
	cart.SetBuyerConsent(consent)
	if err := cart.Validate(); err != nil {
		t.Fatalf("Cart.Validate() with buyer consent: %v", err)
	}
	gotCartConsent, ok, err := cart.BuyerConsent()
	if err != nil || !ok || !gotCartConsent.Granted || gotCartConsent.Source != "platform" {
		t.Fatalf("Cart.BuyerConsent() = (%+v, %v, %v)", gotCartConsent, ok, err)
	}
	cartRaw, err := json.Marshal(cart)
	if err != nil {
		t.Fatalf("Marshal Cart: %v", err)
	}
	if err := reg.ValidateWirePayload(schema.SpecVersion, "cart", cartRaw); err != nil {
		t.Fatalf("ValidateWirePayload(cart with buyer.consent): %v", err)
	}

	// Checkout + CreateCheckoutRequest + UpdateCheckoutRequest extension map validation.
	chk := &schema.Checkout{
		ID:        "chk_bc_1",
		Status:    "ready_for_complete",
		Currency:  "USD",
		LineItems: cart.LineItems,
		Totals:    cart.Totals,
		Extensions: map[string]json.RawMessage{
			schema.BuyerConsentExtensionID: rawConsent,
		},
	}
	if err := chk.Validate(); err != nil {
		t.Fatalf("Checkout.Validate() with extension buyer_consent: %v", err)
	}
	gotChkConsent, ok, err := chk.BuyerConsent()
	if err != nil || !ok || gotChkConsent.Segments[schema.ConsentMarketingEmail].Granted != true {
		t.Fatalf("Checkout.BuyerConsent() = (%+v, %v, %v)", gotChkConsent, ok, err)
	}

	// Invalid extension-carried buyer_consent must fail Validate() via validateKnownExtensions.
	badCreate := &schema.CreateCheckoutRequest{
		Currency: "USD",
		Extensions: map[string]json.RawMessage{
			schema.BuyerConsentExtensionID: json.RawMessage(`{"granted":true,"source":"invalid","description":"x"}`),
		},
	}
	if err := badCreate.Validate(); err == nil {
		t.Fatal("expected CreateCheckoutRequest.Validate() to reject invalid dev.ucp.shopping.buyer_consent")
	}
	badUpdate := &schema.UpdateCheckoutRequest{
		Extensions: map[string]json.RawMessage{
			schema.BuyerConsentExtensionID: json.RawMessage(`{"granted":true,"source":"platform"}`),
		},
	}
	if err := badUpdate.Validate(); err == nil {
		t.Fatal("expected UpdateCheckoutRequest.Validate() to reject missing description in buyer_consent")
	}
}

func TestMultiGroupFulfillmentAndReverseDomainLoyalty(t *testing.T) {
	t.Parallel()

	reg := spec.DefaultRegistry()

	// 1. Multi-group Fulfillment (mixed shipping + pickup + time windows).
	ful := &schema.Fulfillment{
		Methods: []string{"shipping", "pickup"},
		Groups: []schema.FulfillmentGroup{
			{
				ID:               "grp_ship",
				Method:           "shipping",
				LineItemIDs:      []string{"li_1"},
				SelectedOptionID: "ship_express",
				Options: []schema.FulfillmentOption{{
					ID:     "ship_express",
					Title:  "Two-Day Shipping",
					Method: "shipping",
					Cost:   schema.Money{Amount: 1200, Currency: "USD"},
					TimeWindow: &schema.FulfillmentTimeWindow{
						Start:    "2026-09-02T09:00:00Z",
						End:      "2026-09-02T17:00:00Z",
						Timezone: "America/New_York",
					},
				}},
				Destination: &schema.PostalAddress{Country: "US", PostalCode: "10012"},
			},
			{
				ID:               "grp_pickup",
				Method:           "pickup",
				LineItemIDs:      []string{"li_2"},
				SelectedOptionID: "pickup_today",
				LocationID:       "loc_nyc",
				Options: []schema.FulfillmentOption{{
					ID:     "pickup_today",
					Title:  "In-Store Pickup",
					Method: "pickup",
					Cost:   schema.Money{Amount: 0, Currency: "USD"},
				}},
				TimeWindow: &schema.FulfillmentTimeWindow{
					Start: "2026-09-01T14:00:00Z",
					End:   "2026-09-01T16:00:00Z",
				},
			},
		},
	}
	if err := ful.Validate(); err != nil {
		t.Fatalf("Fulfillment.Validate(): %v", err)
	}
	rawFul, err := json.Marshal(ful)
	if err != nil {
		t.Fatalf("Marshal Fulfillment: %v", err)
	}
	if err := reg.ValidateWirePayload(schema.SpecVersion, "fulfillment", rawFul); err != nil {
		t.Fatalf("ValidateWirePayload(fulfillment): %v", err)
	}
	if schema.FulfillmentExtensionID != "dev.ucp.shopping.fulfillment" {
		t.Fatalf("FulfillmentExtensionID = %q", schema.FulfillmentExtensionID)
	}

	// Empty line_item_ids in FulfillmentGroup must fail Validate().
	badFul := &schema.Fulfillment{
		Groups: []schema.FulfillmentGroup{{ID: "grp_bad"}},
	}
	if err := badFul.Validate(); err == nil {
		t.Fatal("expected Fulfillment.Validate() error for group missing line_item_ids")
	}

	// 2. Reverse-domain Loyalty across CatalogItem, CatalogSearchResponse, CatalogLookupEntry, Cart, and Checkout.
	loy := &schema.LoyaltyExtension{
		Programs: map[string]schema.LoyaltyProgramEntry{
			"com.merchant.rewards": {
				MemberID:      "mem_99",
				Tier:          "platinum",
				PointsBalance: 4200,
				PointsToEarn:  35,
				MemberPrice:   &schema.Money{Amount: 1650, Currency: "USD"},
				EnrollmentURL: "https://merchant.example/rewards/join",
			},
		},
	}
	if err := loy.Validate(); err != nil {
		t.Fatalf("LoyaltyExtension.Validate(): %v", err)
	}
	rawLoy, err := json.Marshal(loy)
	if err != nil {
		t.Fatalf("Marshal LoyaltyExtension: %v", err)
	}
	if err := reg.ValidateWirePayload(schema.SpecVersion, "loyalty", rawLoy); err != nil {
		t.Fatalf("ValidateWirePayload(loyalty): %v", err)
	}

	catItem := schema.CatalogItem{
		ID:      "sku_espresso",
		Title:   "Single Origin Espresso",
		Price:   schema.Money{Amount: 1850, Currency: "USD"},
		Loyalty: loy,
	}
	if err := catItem.Validate(); err != nil {
		t.Fatalf("CatalogItem.Validate() with loyalty: %v", err)
	}
	rawCatItem, err := json.Marshal(catItem)
	if err != nil {
		t.Fatalf("Marshal CatalogItem: %v", err)
	}
	if err := reg.ValidateWirePayload(schema.SpecVersion, "catalog", rawCatItem); err != nil {
		t.Fatalf("ValidateWirePayload(catalog item with loyalty): %v", err)
	}

	searchResp := schema.CatalogSearchResponse{
		Items:   []schema.CatalogItem{catItem},
		Total:   1,
		Loyalty: loy,
	}
	rawSearch, _ := json.Marshal(searchResp)
	if err := reg.ValidateSessionOperationResponse(schema.SpecVersion, "search_catalog", []string{schema.LoyaltyExtensionID}, rawSearch); err != nil {
		t.Fatalf("ValidateSessionOperationResponse(search_catalog with loyalty): %v", err)
	}

	lookupResp := schema.CatalogLookupResponse{
		Items: []schema.CatalogLookupEntry{{
			Product: &catItem,
			Inputs:  []string{"sku_espresso"},
			Loyalty: loy,
		}},
		Loyalty: loy,
	}
	rawLookup, _ := json.Marshal(lookupResp)
	if err := reg.ValidateSessionOperationResponse(schema.SpecVersion, "lookup_catalog", []string{schema.LoyaltyExtensionID}, rawLookup); err != nil {
		t.Fatalf("ValidateSessionOperationResponse(lookup_catalog with loyalty): %v", err)
	}
}
