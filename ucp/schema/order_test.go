package schema_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func TestOrderLineItemQuantityFulfillmentStatus(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		qty  schema.OrderLineItemQuantity
		want string
	}{
		{name: "removed_zero", qty: schema.OrderLineItemQuantity{Total: 0, Fulfilled: 0}, want: schema.OrderLineItemStatusRemoved},
		{name: "processing", qty: schema.OrderLineItemQuantity{Total: 3, Fulfilled: 0}, want: schema.OrderLineItemStatusProcessing},
		{name: "partial", qty: schema.OrderLineItemQuantity{Total: 3, Fulfilled: 1}, want: schema.OrderLineItemStatusPartial},
		{name: "fulfilled_exact", qty: schema.OrderLineItemQuantity{Total: 3, Fulfilled: 3}, want: schema.OrderLineItemStatusFulfilled},
		{name: "fulfilled_over", qty: schema.OrderLineItemQuantity{Total: 2, Fulfilled: 3}, want: schema.OrderLineItemStatusFulfilled},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.qty.FulfillmentStatus(); got != tc.want {
				t.Fatalf("FulfillmentStatus(%+v) = %q, want %q", tc.qty, got, tc.want)
			}
		})
	}
}

func TestOrderLifecycleSchemaValidationAndExtensions(t *testing.T) {
	t.Parallel()

	ord := schema.Order{
		UCP:          &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "ord_life_1"},
		ID:           "ord_life_1",
		CheckoutID:   "chk_life_1",
		PermalinkURL: "https://merchant.example/orders/ord_life_1",
		Status:       "processing",
		Currency:     "USD",
		LineItems: []schema.OrderLineItem{
			{
				ID:   "li_1",
				Item: schema.ItemRef{ID: "sku_espresso", Title: "Espresso Beans", Price: 1850},
				Quantity: schema.OrderLineItemQuantity{
					Total:     2,
					Fulfilled: 1,
				},
				Totals:     []schema.Total{{Type: "total", Amount: 3700}},
				Status:     schema.OrderLineItemStatusPartial,
				Extensions: map[string]json.RawMessage{"com.vendor.backorder_eta": json.RawMessage(`"2026-09-02"`)},
			},
		},
		Totals: []schema.Total{
			{Type: "subtotal", Amount: 3700},
			{Type: "fulfillment", Amount: 500},
			{Type: "total", Amount: 4200},
		},
		Fulfillment: &schema.OrderFulfillment{
			Methods:          []string{"shipping"},
			SelectedOptionID: "ship_std",
			Destination: &schema.PostalAddress{
				StreetAddress: "123 Roastery Way",
				Locality:      "Seattle",
				Region:        "WA",
				PostalCode:    "98101",
				Country:       "US",
			},
			Expectations: []schema.FulfillmentExpectation{
				{
					ID:            "exp_1",
					LineItems:     []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
					MethodType:    "shipping",
					Destination:   &schema.PostalAddress{Country: "US", PostalCode: "98101"},
					Description:   "Standard Ground (3-5 days)",
					FulfillableOn: "now",
					Extensions:    map[string]json.RawMessage{"com.vendor.warehouse": json.RawMessage(`"SEA-1"`)},
				},
			},
			Events: []schema.FulfillmentEvent{
				{
					ID:             "fevt_1",
					OccurredAt:     "2026-08-25T14:30:00Z",
					Type:           schema.FulfillmentEventShipped,
					LineItems:      []schema.OrderLineItemRef{{ID: "li_1", Quantity: 1}},
					TrackingNumber: "1Z999AA10123456784",
					TrackingURL:    "https://carrier.example/track/1Z999AA10123456784",
					Carrier:        "UPS",
					Description:    "First bag shipped",
					Extensions:     map[string]json.RawMessage{"com.vendor.hub": json.RawMessage(`"PDX"`)},
				},
			},
		},
		Adjustments: []schema.OrderAdjustment{
			{
				ID:          "adj_1",
				Type:        schema.OrderAdjustmentTypeRefund,
				Status:      schema.OrderAdjustmentStatusCompleted,
				OccurredAt:  "2026-08-25T15:00:00Z",
				Amount:      &schema.Money{Amount: 500, Currency: "USD"},
				LineItems:   []schema.OrderLineItemRef{{ID: "li_1", Quantity: 1}},
				Description: "Shipping delay credit",
				Extensions:  map[string]json.RawMessage{"com.vendor.reason_code": json.RawMessage(`"SLA_DELAY"`)},
			},
		},
		CreatedAt:  "2026-08-25T12:00:00Z",
		UpdatedAt:  "2026-08-25T15:00:00Z",
		Extensions: map[string]json.RawMessage{"com.vendor.erp_id": json.RawMessage(`"ERP-42"`)},
	}

	if err := ord.Validate(); err != nil {
		t.Fatalf("Order.Validate(): %v", err)
	}

	raw, err := json.Marshal(ord)
	if err != nil {
		t.Fatalf("json.Marshal(Order): %v", err)
	}

	reg := spec.DefaultRegistry()
	for _, op := range []string{"get_order", "update_order", "cancel_order"} {
		if err := reg.ValidateOperationResponse(schema.SpecVersion, op, raw); err != nil {
			t.Fatalf("ValidateOperationResponse(%s): %v\npayload=%s", op, err, raw)
		}
	}
	if err := reg.ValidateOperationRequest(schema.SpecVersion, "update_order", raw); err != nil {
		t.Fatalf("ValidateOperationRequest(update_order): %v", err)
	}

	var decoded schema.Order
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Order): %v", err)
	}
	if decoded.LineItems[0].Quantity.FulfillmentStatus() != schema.OrderLineItemStatusPartial {
		t.Fatalf("decoded status = %q, want partial", decoded.LineItems[0].Quantity.FulfillmentStatus())
	}
	if string(decoded.LineItems[0].Extensions["com.vendor.backorder_eta"]) != `"2026-09-02"` {
		t.Fatalf("line_item extension lost: %v", decoded.LineItems[0].Extensions)
	}
	if len(decoded.Fulfillment.Expectations) != 1 || string(decoded.Fulfillment.Expectations[0].Extensions["com.vendor.warehouse"]) != `"SEA-1"` {
		t.Fatalf("expectation extension lost: %+v", decoded.Fulfillment.Expectations)
	}
	if len(decoded.Fulfillment.Events) != 1 || string(decoded.Fulfillment.Events[0].Extensions["com.vendor.hub"]) != `"PDX"` {
		t.Fatalf("event extension lost: %+v", decoded.Fulfillment.Events)
	}
	if len(decoded.Adjustments) != 1 || string(decoded.Adjustments[0].Extensions["com.vendor.reason_code"]) != `"SLA_DELAY"` {
		t.Fatalf("adjustment extension lost: %+v", decoded.Adjustments)
	}

	// Verify invalid order sub-objects fail both Go Validate() and spec.Registry.
	badPayloads := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "negative_quantity_total",
			raw:  `{"id":"ord_1","status":"confirmed","currency":"USD","line_items":[{"id":"li_1","item":{"id":"sku_1","title":"A","price":100},"quantity":{"total":-1,"fulfilled":0},"totals":[]}],"totals":[]}`,
			want: "minimum",
		},
		{
			name: "invalid_adjustment_type",
			raw:  `{"id":"ord_1","status":"confirmed","currency":"USD","line_items":[],"totals":[],"adjustments":[{"id":"adj_1","type":"unknown","status":"completed","occurred_at":"2026-08-25T12:00:00Z"}]}`,
			want: "enum",
		},
		{
			name: "invalid_expectation_method",
			raw:  `{"id":"ord_1","status":"confirmed","currency":"USD","line_items":[],"totals":[],"fulfillment":{"expectations":[{"id":"exp_1","line_items":[],"method_type":"teleport"}]}}`,
			want: "enum",
		},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if err := reg.ValidateOperationResponse(schema.SpecVersion, "get_order", []byte(tc.raw)); err == nil {
				t.Fatalf("expected spec validation failure for %s", tc.name)
			}
			var o schema.Order
			if err := json.Unmarshal([]byte(tc.raw), &o); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			err := o.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
}
