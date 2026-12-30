package schema_test

import (
	"encoding/json"
	"testing"

	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/spec"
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
		{"invalid link url", schema.BuyerConsentExtension{Granted: true, Source: "platform", Description: "ok", Links: []schema.LinkRef{{URL: "not-a-uri"}}}},
	}
	for _, tc := range invalidConsents {
		if err := tc.val.Validate(); err == nil {
			t.Fatalf("%s: expected Validate() error", tc.name)
		}
	}
	// Missing description is permitted on requests (ucp_request: "omit") but rejected by ValidateResponse().
	reqNoDesc := schema.BuyerConsentExtension{Granted: false, Source: "business"}
	if err := reqNoDesc.Validate(); err != nil {
		t.Fatalf("missing description should be allowed on requests: %v", err)
	}
	if err := reqNoDesc.ValidateResponse(); err == nil {
		t.Fatal("missing description: expected ValidateResponse() error")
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
			schema.BuyerConsentExtensionID: json.RawMessage(`{"granted":true,"source":"bogus"}`),
		},
	}
	if err := badUpdate.Validate(); err == nil {
		t.Fatal("expected UpdateCheckoutRequest.Validate() to reject invalid source in buyer_consent")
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

func TestCanonical20260825BuyerConsentPurposeMapAndSegments(t *testing.T) {
	t.Parallel()
	reg := spec.DefaultRegistry()

	// Canonical upstream 2026-08-25 reverse-DNS purpose map (no description on request).
	reqJSON := []byte(`{
		"dev.ucp.consent.analytics": {"granted": true, "source": "platform"},
		"dev.ucp.consent.marketing": {
			"granted": false,
			"source": "business",
			"segments": {
				"dev.ucp.consent.marketing.email": {"granted": true, "source": "platform"}
			}
		}
	}`)
	var bc schema.BuyerConsentExtension
	if err := json.Unmarshal(reqJSON, &bc); err != nil {
		t.Fatalf("Unmarshal canonical purpose map: %v", err)
	}
	if err := bc.Validate(); err != nil {
		t.Fatalf("Validate() on request purpose map: %v", err)
	}
	if err := bc.ValidateResponse(); err == nil {
		t.Fatal("expected ValidateResponse() to reject missing description on purpose map")
	}
	if err := reg.ValidateWirePayload(schema.SpecVersion, "buyer_consent", reqJSON); err != nil {
		t.Fatalf("ValidateWirePayload(buyer_consent) canonical map: %v", err)
	}

	// Segment overrides parent purpose.
	if granted, found := bc.IsGranted(schema.ConsentPurposeAnalytics); !found || !granted {
		t.Fatalf("IsGranted(analytics) = (%v, %v), want (true, true)", granted, found)
	}
	if granted, found := bc.IsGranted(schema.ConsentPurposeMarketing); !found || granted {
		t.Fatalf("IsGranted(marketing) = (%v, %v), want (false, true)", granted, found)
	}
	if granted, found := bc.IsGranted(schema.ConsentPurposeMarketing, schema.ConsentMarketingEmail); !found || !granted {
		t.Fatalf("IsGranted(marketing, email) = (%v, %v), want (true, true)", granted, found)
	}
	if granted, found := bc.IsGranted(schema.ConsentPurposeMarketing, schema.ConsentMarketingSMS); !found || granted {
		t.Fatalf("IsGranted(marketing, sms fallback) = (%v, %v), want (false, true)", granted, found)
	}

	// Re-marshaling purpose map must NOT emit spurious top-level "granted".
	enc, err := json.Marshal(bc)
	if err != nil {
		t.Fatalf("Marshal purpose map: %v", err)
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(enc, &rawMap); err != nil {
		t.Fatalf("Unmarshal re-encoded map: %v", err)
	}
	if _, hasGranted := rawMap["granted"]; hasGranted {
		t.Fatalf("purpose map must not emit top-level granted key: %s", enc)
	}
	if _, hasMkt := rawMap[schema.ConsentPurposeMarketing]; !hasMkt {
		t.Fatalf("purpose map lost %s: %s", schema.ConsentPurposeMarketing, enc)
	}

	// NewBuyerConsent + ValidateResponse() with descriptions.
	respBC, err := schema.NewBuyerConsent(map[string]schema.ConsentEntry{
		schema.ConsentPurposeMarketing: {
			Granted:     false,
			Source:      "business",
			Description: "Promotional messages",
			Segments: map[string]schema.ConsentSegmentState{
				schema.ConsentMarketingEmail: {
					Granted:     true,
					Source:      "platform",
					Description: "Promotional emails",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewBuyerConsent: %v", err)
	}
	if err := respBC.ValidateResponse(); err != nil {
		t.Fatalf("ValidateResponse() failed on complete response consent: %v", err)
	}

	// CompleteCheckoutRequest.BuyerConsent helper.
	comp := &schema.CompleteCheckoutRequest{}
	comp.SetBuyerConsent(respBC)
	gotComp, ok, err := comp.BuyerConsent()
	if err != nil || !ok {
		t.Fatalf("CompleteCheckoutRequest.BuyerConsent() = (%+v, %v, %v)", gotComp, ok, err)
	}
	if g, found := gotComp.IsGranted(schema.ConsentPurposeMarketing, schema.ConsentMarketingEmail); !found || !g {
		t.Fatalf("CompleteCheckoutRequest consent mismatch: (%v, %v)", g, found)
	}
}

func TestCanonical20260825LoyaltyMembershipMap(t *testing.T) {
	t.Parallel()
	var loy schema.LoyaltyExtension
	err := loy.SetMemberships(map[string]schema.LoyaltyMembership{
		"com.merchant.rewards": {
			ID:          "mem_1",
			Name:        "Merchant Rewards",
			DisplayID:   "****1234",
			Provisional: false,
			Tiers: []schema.MembershipTier{{
				ID:   "gold",
				Name: "Gold",
				Benefits: []schema.MembershipTierBenefit{{
					ID:          "free_ship",
					Description: "Free standard shipping",
				}},
			}},
			Rewards: []schema.MembershipReward{{
				Currency: schema.RewardCurrency{Name: "Stars", Code: "STR", DecimalPlaces: 0},
				EarningForecast: &schema.EarningForecast{
					Amount: 50,
					Breakdown: []schema.EarningBreakdown{{
						ID: "base", Amount: 50, Description: "Base earn rate",
					}},
				},
			}},
		},
	})
	if err != nil {
		t.Fatalf("SetMemberships: %v", err)
	}
	if err := loy.Validate(); err != nil {
		t.Fatalf("LoyaltyExtension.Validate(): %v", err)
	}
	raw, err := json.Marshal(loy)
	if err != nil {
		t.Fatalf("Marshal loyalty membership map: %v", err)
	}
	var rt schema.LoyaltyExtension
	if err := json.Unmarshal(raw, &rt); err != nil {
		t.Fatalf("Unmarshal loyalty membership map: %v", err)
	}
	memberships, ok, err := rt.Memberships()
	if err != nil || !ok || memberships["com.merchant.rewards"].Name != "Merchant Rewards" {
		t.Fatalf("Memberships() = (%+v, %v, %v)", memberships, ok, err)
	}
}
