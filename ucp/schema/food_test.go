package schema_test

import (
	"encoding/json"
	"errors"
	"math"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func int64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool    { return &v }

func TestFoodGeneratedTypesRoundTripAndDraftConformance(t *testing.T) {
	reg := spec.NewRegistry(spec.WithIncludeDraft(true))

	foodExt := &schema.FoodExtension{
		EstablishmentID:      "rest_99",
		CuisineTypes:         []string{"japanese", "ramen"},
		AcceptingOrders:      boolPtr(true),
		EstimatedPrepMinutes: int64Ptr(18),
		MenuItem: &schema.FoodMenuItemMetadata{
			ItemID:             "ramen_tonkotsu",
			DietaryTags:        []string{"spicy"},
			Allergens:          []string{"wheat", "soybeans", "eggs"},
			AllergenDisclaimer: "Prepared in a kitchen handling sesame and shellfish.",
			SpiceLevel:         "medium",
			PrepTimeMinutes:    int64Ptr(12),
			Nutrition:          &schema.FoodNutritionInfo{Calories: 860, ServingSize: "1 bowl"},
			Customizable:       true,
			ModifierGroups: []schema.FoodModifierGroup{{
				ID:            "grp_extras",
				Title:         "Add-ons",
				MinSelections: 0,
				MaxSelections: 4,
				Options: []schema.FoodModifierOption{{
					ID:          "opt_egg",
					Title:       "Ajitama Egg",
					PriceDelta:  int64Ptr(200),
					Currency:    "USD",
					MaxQuantity: 2,
					Available:   boolPtr(true),
				}},
			}},
		},
		Extensions: map[string]json.RawMessage{
			"com.vendor.kitchen_station": json.RawMessage(`"noodle_bar"`),
		},
	}

	foodCheckout := &schema.FoodCheckoutExtension{
		EstablishmentID:      "rest_99",
		EstablishmentName:    "Ramen House",
		OrderMode:            "scheduled",
		ScheduledAt:          "2026-11-15T20:00:00Z",
		EstimatedPrepMinutes: int64Ptr(18),
		ReadyAt:              "2026-11-15T19:55:00Z",
		KitchenInstructions:  "Broth on the side",
		UtensilsRequested:    boolPtr(false),
		NapkinsRequested:     boolPtr(true),
		AllergenNotes:        "No peanuts",
		ItemCustomizations: []schema.FoodLineItemCustomization{{
			LineItemID: "li_ramen_1",
			Modifiers: []schema.FoodModifierSelection{{
				GroupID:         "grp_extras",
				OptionID:        "opt_egg",
				Title:           "Ajitama Egg",
				Quantity:        2,
				UnitPriceDelta:  int64Ptr(200),
				TotalPriceDelta: int64Ptr(400),
				Currency:        "USD",
			}},
			SpecialInstructions: "Extra scallions",
			ForPerson:           "Ada",
		}},
		Extensions: map[string]json.RawMessage{
			"com.vendor.pos_ticket": json.RawMessage(`"T-104"`),
		},
	}

	foodFulfillment := &schema.FoodFulfillmentExtension{
		Type:                 "delivery",
		ScheduleMode:         "scheduled",
		ScheduledWindow:      &schema.FoodFulfillmentWindow{Start: "2026-11-15T20:00:00Z", End: "2026-11-15T20:15:00Z", Timezone: "America/Los_Angeles", Label: "8:00-8:15 PM"},
		EstimatedReadyAt:     "2026-11-15T19:55:00Z",
		EstimatedDeliveryAt:  "2026-11-15T20:10:00Z",
		HandoffPreference:    "leave_at_door",
		DeliveryInstructions: "Leave by the front planters",
		DropoffLocation:      &schema.FoodGeoPoint{Latitude: 37.7749, Longitude: -122.4194},
		LocationID:           "loc_sf_1",
		Contactless:          true,
		DeliveryFee:          int64Ptr(350),
		Currency:             "USD",
		Extensions: map[string]json.RawMessage{
			"com.vendor.courier_zone": json.RawMessage(`"soma"`),
		},
	}

	foodTip := &schema.FoodTipExtension{
		Mode:                      "preset",
		SelectedPresetID:          "tip_20",
		Amount:                    int64Ptr(440),
		PercentageBps:             int64Ptr(2000),
		Currency:                  "USD",
		Recipient:                 "courier",
		Timing:                    "pre_checkout",
		Taxable:                   false,
		EditablePostCheckout:      true,
		PostCheckoutWindowMinutes: 45,
		MinAmount:                 int64Ptr(0),
		MaxAmount:                 int64Ptr(5000),
		Presets: []schema.FoodTipPreset{
			{ID: "tip_15", Label: "15%", PercentageBps: int64Ptr(1500), Amount: 330},
			{ID: "tip_20", Label: "20%", PercentageBps: int64Ptr(2000), Amount: 440, Default: true},
		},
		Extensions: map[string]json.RawMessage{
			"com.vendor.tip_pool": json.RawMessage(`true`),
		},
	}

	// Validate each generated Food* struct with both Go Validate() and Draft 2020-12 schema.
	for _, tc := range []struct {
		stem string
		val  interface{ Validate() error }
	}{
		{"food", foodExt},
		{"food.checkout", foodCheckout},
		{"food.fulfillment", foodFulfillment},
		{"food.tip", foodTip},
	} {
		if err := tc.val.Validate(); err != nil {
			t.Fatalf("%s Validate(): %v", tc.stem, err)
		}
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("Marshal(%s): %v", tc.stem, err)
		}
		if err := reg.ValidateWirePayload(spec.BuiltinVersionDraft, tc.stem, raw); err != nil {
			t.Fatalf("Draft 2020-12 ValidateWirePayload(%s): %v\npayload: %s", tc.stem, err, raw)
		}
	}

	// Attach food extensions onto Checkout, CatalogItem, LineItem, Create/UpdateCheckoutRequest, and Order.
	chk := &schema.Checkout{
		ID:       "chk_food_rt",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_ramen_1",
			Item:     schema.ItemRef{ID: "ramen_tonkotsu", Title: "Tonkotsu Ramen", Price: 1800},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "subtotal", Amount: 2200}, {Type: "total", Amount: 2200}},
		}},
		Totals: []schema.Total{
			{Type: "subtotal", Amount: 2200},
			{Type: schema.TotalTypeFee, DisplayText: "Delivery fee", Amount: 350},
			{Type: schema.TotalTypeTip, DisplayText: "Courier tip", Amount: 440},
			{Type: "total", Amount: 2990},
		},
	}
	if err := schema.SetFoodCheckout(chk, foodCheckout); err != nil {
		t.Fatalf("SetFoodCheckout: %v", err)
	}
	if err := schema.SetFoodFulfillment(chk, foodFulfillment); err != nil {
		t.Fatalf("SetFoodFulfillment: %v", err)
	}
	if err := schema.SetFoodTip(chk, foodTip); err != nil {
		t.Fatalf("SetFoodTip: %v", err)
	}
	if err := schema.SetFoodLineItemCustomization(&chk.LineItems[0], &foodCheckout.ItemCustomizations[0]); err != nil {
		t.Fatalf("SetFoodLineItemCustomization: %v", err)
	}
	if err := chk.Validate(); err != nil {
		t.Fatalf("Checkout.Validate() with food extensions and tip/fee totals failed: %v", err)
	}
	if err := schema.ValidateFoodCheckoutTotals(chk); err != nil {
		t.Fatalf("ValidateFoodCheckoutTotals: %v", err)
	}

	// Round-trip via JSON marshal/unmarshal + SpliceTopLevelFields preserves unknown keys and food extensions.
	wire, err := json.Marshal(chk)
	if err != nil {
		t.Fatalf("Marshal Checkout: %v", err)
	}
	spliced, err := schema.SpliceTopLevelFields(wire, map[string]json.RawMessage{
		"com.merchant.raw_precision": json.RawMessage(`{"score":1.000}`),
	})
	if err != nil {
		t.Fatalf("SpliceTopLevelFields: %v", err)
	}
	var decoded schema.Checkout
	if err := json.Unmarshal(spliced, &decoded); err != nil {
		t.Fatalf("Unmarshal Checkout: %v", err)
	}
	if string(decoded.Extensions["com.merchant.raw_precision"]) != `{"score":1.000}` {
		t.Fatalf("custom merchant field altered: %s", decoded.Extensions["com.merchant.raw_precision"])
	}

	gotTip, ok, err := schema.GetFoodTip(&decoded)
	if err != nil || !ok || gotTip.Amount == nil || *gotTip.Amount != 440 || string(gotTip.Extensions["com.vendor.tip_pool"]) != "true" {
		t.Fatalf("GetFoodTip round-trip mismatch: (%+v, %v, %v)", gotTip, ok, err)
	}
	gotFul, ok, err := schema.GetFoodFulfillment(&decoded)
	if err != nil || !ok || gotFul.Type != "delivery" || gotFul.DeliveryFee == nil || *gotFul.DeliveryFee != 350 || string(gotFul.Extensions["com.vendor.courier_zone"]) != `"soma"` {
		t.Fatalf("GetFoodFulfillment round-trip mismatch: (%+v, %v, %v)", gotFul, ok, err)
	}
	gotFC, ok, err := schema.GetFoodCheckout(&decoded)
	if err != nil || !ok || gotFC.EstablishmentID != "rest_99" || gotFC.UtensilsRequested == nil || *gotFC.UtensilsRequested != false {
		t.Fatalf("GetFoodCheckout round-trip mismatch: (%+v, %v, %v)", gotFC, ok, err)
	}
	gotCust, ok, err := schema.GetFoodLineItemCustomization(&decoded.LineItems[0])
	if err != nil || !ok || len(gotCust.Modifiers) != 1 || gotCust.Modifiers[0].Quantity != 2 {
		t.Fatalf("GetFoodLineItemCustomization round-trip mismatch: (%+v, %v, %v)", gotCust, ok, err)
	}

	// CatalogItem menu metadata accessor round-trip.
	catItem := &schema.CatalogItem{
		ID:    "ramen_tonkotsu",
		Title: "Tonkotsu Ramen",
		Price: schema.Money{Amount: 1800, Currency: "USD"},
	}
	if err := catItem.SetFoodMenuItem(foodExt.MenuItem); err != nil {
		t.Fatalf("SetFoodMenuItem: %v", err)
	}
	gotMenu, ok, err := catItem.FoodMenuItem()
	if err != nil || !ok || len(gotMenu.Allergens) != 3 {
		t.Fatalf("FoodMenuItem mismatch: (%+v, %v, %v)", gotMenu, ok, err)
	}

	// Request & Order convenience accessors.
	createReq := &schema.CreateCheckoutRequest{Currency: "USD"}
	if err := createReq.SetFoodTipExtension(foodTip); err != nil {
		t.Fatalf("CreateCheckoutRequest.SetFoodTipExtension: %v", err)
	}
	if got, ok, err := createReq.FoodTipExtension(); err != nil || !ok || *got.Amount != 440 {
		t.Fatalf("CreateCheckoutRequest.FoodTipExtension: (%+v, %v, %v)", got, ok, err)
	}
	updateReq := &schema.UpdateCheckoutRequest{}
	if err := updateReq.SetFoodFulfillmentExtension(foodFulfillment); err != nil {
		t.Fatalf("UpdateCheckoutRequest.SetFoodFulfillmentExtension: %v", err)
	}
	if got, ok, err := updateReq.FoodFulfillmentExtension(); err != nil || !ok || got.Type != "delivery" {
		t.Fatalf("UpdateCheckoutRequest.FoodFulfillmentExtension: (%+v, %v, %v)", got, ok, err)
	}
	ord := &schema.Order{ID: "ord_food_1", Status: "confirmed", Currency: "USD"}
	if err := ord.SetFoodCheckoutExtension(foodCheckout); err != nil {
		t.Fatalf("Order.SetFoodCheckoutExtension: %v", err)
	}
	if got, ok, err := ord.FoodCheckoutExtension(); err != nil || !ok || got.EstablishmentID != "rest_99" {
		t.Fatalf("Order.FoodCheckoutExtension: (%+v, %v, %v)", got, ok, err)
	}

	// Clearing extensions with nil removes keys cleanly.
	if err := schema.SetFoodTip(&decoded, nil); err != nil {
		t.Fatalf("SetFoodTip(nil): %v", err)
	}
	if _, ok, err := schema.GetFoodTip(&decoded); err != nil || ok {
		t.Fatalf("expected cleared food tip to be absent, got ok=%v err=%v", ok, err)
	}

	// Invalid food extension inside Extensions map fails Checkout.Validate().
	badChk := *chk
	badChk.Extensions = map[string]json.RawMessage{
		schema.FoodTipExtensionID: json.RawMessage(`{"mode":"custom","amount":-10}`),
	}
	if err := badChk.Validate(); err == nil {
		t.Fatal("expected Checkout.Validate() to reject invalid dev.ucp.food.tip extension")
	}
}

func TestFoodTipCalculationAndTotalIntegrity(t *testing.T) {
	t.Run("CalculateFoodTipBps exact integer rounding and bounds", func(t *testing.T) {
		cases := []struct {
			base    int64
			bps     int64
			want    int64
			wantErr bool
		}{
			{base: 2000, bps: 1500, want: 300},
			{base: 2000, bps: 2000, want: 400},
			{base: 1235, bps: 1500, want: 185}, // 185.25 -> 185
			{base: 1237, bps: 1500, want: 186}, // 185.55 -> 186 (half-up)
			{base: 0, bps: 1800, want: 0},
			{base: 2500, bps: 0, want: 0},
			{base: -1, bps: 1500, wantErr: true},
			{base: 2000, bps: -1, wantErr: true},
			{base: 2000, bps: 10001, wantErr: true},
			{base: math.MaxInt64, bps: 1500, wantErr: true},
		}
		for _, tc := range cases {
			got, err := schema.CalculateFoodTipBps(tc.base, tc.bps)
			if (err != nil) != tc.wantErr {
				t.Fatalf("CalculateFoodTipBps(%d, %d) err = %v, wantErr %v", tc.base, tc.bps, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("CalculateFoodTipBps(%d, %d) = %d, want %d", tc.base, tc.bps, got, tc.want)
			}
		}
	})

	t.Run("ValidateFoodTipTotals consistency matrix", func(t *testing.T) {
		tests := []struct {
			name    string
			totals  []schema.Total
			curr    string
			tip     *schema.FoodTipExtension
			wantErr error
		}{
			{
				name: "valid preset matches tip total",
				totals: []schema.Total{
					{Type: "subtotal", Amount: 2000},
					{Type: schema.TotalTypeTip, Amount: 360},
					{Type: "total", Amount: 2360},
				},
				curr: "USD",
				tip: &schema.FoodTipExtension{
					Mode:             "preset",
					SelectedPresetID: "p18",
					Amount:           int64Ptr(360),
					Currency:         "USD",
					Presets:          []schema.FoodTipPreset{{ID: "p18", Label: "18%", Amount: 360}},
				},
			},
			{
				name: "valid custom tip matches tip total",
				totals: []schema.Total{
					{Type: "subtotal", Amount: 2000},
					{Type: schema.TotalTypeTip, Amount: 500},
					{Type: "total", Amount: 2500},
				},
				curr: "USD",
				tip: &schema.FoodTipExtension{
					Mode:         "custom",
					CustomAmount: int64Ptr(500),
					Amount:       int64Ptr(500),
					Currency:     "USD",
				},
			},
			{
				name: "valid none mode zero tip without tip row",
				totals: []schema.Total{
					{Type: "subtotal", Amount: 2000},
					{Type: "total", Amount: 2000},
				},
				curr: "USD",
				tip:  &schema.FoodTipExtension{Mode: "none", Amount: int64Ptr(0), Currency: "USD"},
			},
			{
				name: "valid post_checkout timing without pre-checkout tip row",
				totals: []schema.Total{
					{Type: "subtotal", Amount: 2000},
					{Type: "total", Amount: 2000},
				},
				curr: "USD",
				tip: &schema.FoodTipExtension{
					Mode:         "custom",
					CustomAmount: int64Ptr(300),
					Timing:       "post_checkout",
					Currency:     "USD",
				},
			},
			{
				name: "mismatched tip row vs extension amount",
				totals: []schema.Total{
					{Type: "subtotal", Amount: 2000},
					{Type: schema.TotalTypeTip, Amount: 200},
					{Type: "total", Amount: 2200},
				},
				curr:    "USD",
				tip:     &schema.FoodTipExtension{Mode: "custom", CustomAmount: int64Ptr(500), Currency: "USD"},
				wantErr: schema.ErrFoodTipMismatch,
			},
			{
				name: "missing tip row when pre-checkout tip is positive",
				totals: []schema.Total{
					{Type: "subtotal", Amount: 2000},
					{Type: "total", Amount: 2500},
				},
				curr:    "USD",
				tip:     &schema.FoodTipExtension{Mode: "custom", CustomAmount: int64Ptr(500), Currency: "USD"},
				wantErr: schema.ErrFoodTipMismatch,
			},
			{
				name: "amount conflicts with selected preset amount",
				totals: []schema.Total{
					{Type: schema.TotalTypeTip, Amount: 500},
					{Type: "total", Amount: 2500},
				},
				curr: "USD",
				tip: &schema.FoodTipExtension{
					Mode:             "preset",
					SelectedPresetID: "p15",
					Amount:           int64Ptr(500),
					Presets:          []schema.FoodTipPreset{{ID: "p15", Label: "15%", Amount: 300}},
				},
				wantErr: schema.ErrFoodTipMismatch,
			},
			{
				name: "unknown selected preset ID rejected",
				totals: []schema.Total{
					{Type: schema.TotalTypeTip, Amount: 300},
					{Type: "total", Amount: 2300},
				},
				curr: "USD",
				tip: &schema.FoodTipExtension{
					Mode:             "preset",
					SelectedPresetID: "missing",
					Presets:          []schema.FoodTipPreset{{ID: "p15", Label: "15%", Amount: 300}},
				},
				wantErr: schema.ErrFoodTipInvalid,
			},
			{
				name: "currency mismatch rejected",
				totals: []schema.Total{
					{Type: schema.TotalTypeTip, Amount: 300},
					{Type: "total", Amount: 2300},
				},
				curr:    "USD",
				tip:     &schema.FoodTipExtension{Mode: "custom", CustomAmount: int64Ptr(300), Currency: "EUR"},
				wantErr: schema.ErrFoodTipMismatch,
			},
			{
				name: "tip exceeding max_amount rejected",
				totals: []schema.Total{
					{Type: schema.TotalTypeTip, Amount: 6000},
					{Type: "total", Amount: 8000},
				},
				curr:    "USD",
				tip:     &schema.FoodTipExtension{Mode: "custom", CustomAmount: int64Ptr(6000), MaxAmount: int64Ptr(5000)},
				wantErr: schema.ErrFoodTipInvalid,
			},
			{
				name: "duplicate tip total rows rejected",
				totals: []schema.Total{
					{Type: schema.TotalTypeTip, Amount: 200},
					{Type: schema.TotalTypeTip, Amount: 300},
					{Type: "total", Amount: 2500},
				},
				curr:    "USD",
				tip:     &schema.FoodTipExtension{Mode: "custom", CustomAmount: int64Ptr(300)},
				wantErr: schema.ErrFoodTipMismatch,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				err := schema.ValidateFoodTipTotals(tc.totals, tc.curr, tc.tip)
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					return
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("ValidateFoodCheckoutRaw detects conflicting primary and shorthand tip keys", func(t *testing.T) {
		raw := []byte(`{
			"id": "chk_conflict",
			"currency": "USD",
			"totals": [{"type": "tip", "amount": 500}, {"type": "total", "amount": 2500}],
			"dev.ucp.food.tip": {"mode": "custom", "amount": 500},
			"food_tip": {"mode": "custom", "amount": 200}
		}`)
		if err := schema.ValidateFoodCheckoutRaw(raw); !errors.Is(err, schema.ErrFoodTipMismatch) {
			t.Fatalf("ValidateFoodCheckoutRaw(conflicting keys) = %v, want ErrFoodTipMismatch", err)
		}
	})
}
