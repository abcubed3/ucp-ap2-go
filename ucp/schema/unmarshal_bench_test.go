package schema_test

import (
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func benchmarkCheckoutJSON(withExtensions bool) []byte {
	discounts := &schema.DiscountsExtension{
		Codes: []string{"SAVE10"},
		Applied: []schema.AppliedDiscount{
			{
				Code:      "SAVE10",
				Title:     "10% Off",
				Amount:    185,
				Automatic: false,
				Method:    "each",
				Allocations: []schema.DiscountAllocation{
					{Target: "line_item", LineItemID: "li_1", Amount: 185},
				},
			},
		},
	}
	loyalty := &schema.LoyaltyExtension{
		Account: &schema.LoyaltyAccount{
			ProgramID:     "prog_gold",
			MemberID:      "mem_42",
			Tier:          "gold",
			PointsBalance: 2500,
			CurrencyValue: &schema.Money{Amount: 2500, Currency: "USD"},
		},
		Redemptions: []schema.LoyaltyRedemption{
			{
				ProgramID:      "prog_gold",
				PointsToRedeem: 500,
				DiscountAmount: &schema.Money{Amount: 500, Currency: "USD"},
				Status:         "applied",
			},
		},
		PointsEarned: 15,
	}
	fulfillment := &schema.Fulfillment{
		Methods:          []string{"shipping", "pickup"},
		SelectedOptionID: "ship_std",
		Options: []schema.FulfillmentOption{
			{
				ID:                "ship_std",
				Title:             "Standard Ground",
				Cost:              schema.Money{Amount: 500, Currency: "USD"},
				EstimatedDelivery: "3-5 business days",
			},
		},
		Destination: &schema.PostalAddress{
			StreetAddress: "100 Main St",
			Locality:      "New York",
			Region:        "NY",
			PostalCode:    "10001",
			Country:       "US",
		},
		LocationID: "loc_1",
	}
	lineItems := []schema.LineItem{
		{
			ID: "li_1",
			Item: schema.ItemRef{
				ID:    "item_1",
				Title: "Single Origin Espresso",
				Price: 1850,
			},
			Quantity: 2,
			Totals: []schema.Total{
				{Type: "subtotal", Amount: 3700},
				{Type: "total", Amount: 3700},
			},
		},
		{
			ID: "li_2",
			Item: schema.ItemRef{
				ID:    "item_2",
				Title: "Ceramic Pour-Over Dripper",
				Price: 2400,
			},
			Quantity: 1,
			Totals: []schema.Total{
				{Type: "subtotal", Amount: 2400},
				{Type: "total", Amount: 2400},
			},
		},
	}
	totals := []schema.Total{
		{Type: "subtotal", Amount: 6100},
		{Type: "discount", Amount: -185},
		{Type: "shipping", Amount: 500},
		{Type: "total", Amount: 6415},
	}
	ucpMeta := &schema.UCPMeta{
		Version:   schema.SpecVersion,
		SessionID: "sess_bench_1",
		Capabilities: map[string][]schema.CapabilityEntry{
			schema.CapabilityCheckoutID: {
				{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				},
			},
			schema.DiscountExtensionID: {
				{
					Version: schema.SpecVersion,
					Extends: []string{schema.CapabilityCheckoutID},
				},
			},
		},
	}

	chk := schema.Checkout{
		UCP:         ucpMeta,
		ID:          "chk_bench_1",
		Status:      "ready_for_complete",
		Currency:    "USD",
		LineItems:   lineItems,
		Totals:      totals,
		Buyer:       &schema.Buyer{FirstName: "Ada", LastName: "Lovelace", Email: "ada@example.com"},
		Fulfillment: fulfillment,
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{
				{
					ID:        "pi_1",
					HandlerID: "ap2_mandate",
					Type:      "ap2_mandate",
					Token:     "tok_123",
				},
			},
		},
		Discounts: discounts,
		Loyalty:   loyalty,
		Order: &schema.Order{
			UCP:          &schema.UCPMeta{Version: schema.SpecVersion},
			ID:           "ord_bench_1",
			CheckoutID:   "chk_bench_1",
			PermalinkURL: "https://shop.example.com/orders/ord_bench_1",
			Status:       "confirmed",
			Currency:     "USD",
			LineItems:    schema.OrderLineItemsFromCheckout(lineItems),
			Totals:       totals,
			Fulfillment:  schema.OrderFulfillmentFromFulfillment(fulfillment),
			Discounts:    discounts,
			Loyalty:      loyalty,
			CreatedAt:    "2026-08-25T12:00:00Z",
		},
	}

	if withExtensions {
		chk.Extensions = map[string]json.RawMessage{
			"com.vendor.checkout_meta": json.RawMessage(`{"channel":"agent","priority":1}`),
		}
		chk.UCP.Extensions = map[string]json.RawMessage{
			"com.vendor.ucp_trace": json.RawMessage(`"trace-123"`),
		}
		chk.LineItems[0].Extensions = map[string]json.RawMessage{
			"com.vendor.gift_wrap": json.RawMessage(`{"enabled":true,"note":"Enjoy"}`),
		}
		chk.Order.Extensions = map[string]json.RawMessage{
			"com.vendor.erp_id": json.RawMessage(`"ERP-9981"`),
		}
	}

	raw, err := json.Marshal(chk)
	if err != nil {
		panic(err)
	}
	return raw
}

func benchmarkProfileJSON(withExtensions bool) []byte {
	profile := schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]schema.ServiceBinding{
				"dev.ucp.shopping": {
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint:  "https://shop.example.com/ucp",
					},
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "mcp",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						Endpoint:  "https://shop.example.com/mcp",
					},
				},
			},
			Capabilities: map[string][]schema.CapabilityEntry{
				schema.CapabilityCheckoutID: {
					{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
						Schema:  "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json",
					},
				},
				schema.DiscountExtensionID: {
					{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/discount",
						Extends: []string{schema.CapabilityCheckoutID},
					},
				},
				schema.LoyaltyExtensionID: {
					{
						Version: schema.SpecVersion,
						Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
						Extends: []string{schema.CapabilityCheckoutID},
					},
				},
			},
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{},
		},
		Keys: []schema.SigningKey{
			{Kty: "EC", Crv: "P-256", Kid: "key-1", Use: "sig", Alg: "ES256", X: "abc", Y: "def"},
		},
	}

	if withExtensions {
		profile.Extensions = map[string]json.RawMessage{
			"com.vendor.merchant_tier": json.RawMessage(`"enterprise"`),
		}
		profile.UCP.Extensions = map[string]json.RawMessage{
			"com.vendor.region": json.RawMessage(`"us-east-1"`),
		}
		profile.UCP.Capabilities[schema.CapabilityCheckoutID][0].Extensions = map[string]json.RawMessage{
			"com.vendor.sla_ms": json.RawMessage(`250`),
		}
	}

	raw, err := json.Marshal(profile)
	if err != nil {
		panic(err)
	}
	return raw
}

func BenchmarkUnmarshal(b *testing.B) {
	checkoutPlain := benchmarkCheckoutJSON(false)
	checkoutExt := benchmarkCheckoutJSON(true)
	profilePlain := benchmarkProfileJSON(false)
	profileExt := benchmarkProfileJSON(true)

	b.Run("Checkout_NoExtensions", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(checkoutPlain)))
		for b.Loop() {
			var chk schema.Checkout
			if err := json.Unmarshal(checkoutPlain, &chk); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Checkout_WithExtensions", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(checkoutExt)))
		for b.Loop() {
			var chk schema.Checkout
			if err := json.Unmarshal(checkoutExt, &chk); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Profile_NoExtensions", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(profilePlain)))
		for b.Loop() {
			var p schema.Profile
			if err := json.Unmarshal(profilePlain, &p); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Profile_WithExtensions", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(profileExt)))
		for b.Loop() {
			var p schema.Profile
			if err := json.Unmarshal(profileExt, &p); err != nil {
				b.Fatal(err)
			}
		}
	})
}
