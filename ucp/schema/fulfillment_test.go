package schema_test

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestFulfillmentStructuredAndStringMethods(t *testing.T) {
	t.Parallel()

	t.Run("string enum round-trip", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"methods":["shipping","pickup"],"selected_option_id":"ship_std"}`)
		var f schema.Fulfillment
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if !slices.Equal(f.Methods, []string{"shipping", "pickup"}) {
			t.Fatalf("Methods = %v, want [shipping pickup]", f.Methods)
		}
		if _, ok, err := f.StructuredMethods(); err != nil || ok {
			t.Fatalf("StructuredMethods() = (%v, %v), want (false, nil)", ok, err)
		}
		if err := f.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		enc, err := json.Marshal(f)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var roundTrip schema.Fulfillment
		if err := jsonv2.Unmarshal(enc, &roundTrip); err != nil {
			t.Fatalf("jsonv2 Unmarshal: %v", err)
		}
		if !slices.Equal(roundTrip.Methods, []string{"shipping", "pickup"}) {
			t.Fatalf("roundTrip.Methods = %v", roundTrip.Methods)
		}
	})

	t.Run("structured method objects round-trip", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{
			"methods": [
				{
					"id": "method_1",
					"type": "shipping",
					"line_item_ids": ["li_1"],
					"destinations": [{"id": "dest_1", "address_country": "US", "address_locality": "San Francisco"}],
					"selected_destination_id": "dest_1",
					"groups": [{
						"id": "group_1",
						"line_item_ids": ["li_1"],
						"selected_option_id": "ship_std",
						"options": [{"id": "ship_std", "title": "Standard", "totals": [{"type": "total", "amount": 500}]}]
					}]
				}
			]
		}`)
		var f schema.Fulfillment
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if !slices.Equal(f.Methods, []string{"shipping"}) {
			t.Fatalf("Methods = %v, want [shipping]", f.Methods)
		}
		methods, ok, err := f.StructuredMethods()
		if err != nil || !ok || len(methods) != 1 {
			t.Fatalf("StructuredMethods() = (%+v, %v, %v)", methods, ok, err)
		}
		if methods[0].ID != "method_1" || methods[0].SelectedDestinationID != "dest_1" {
			t.Fatalf("unexpected method: %+v", methods[0])
		}
		if err := f.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		enc, err := json.Marshal(f)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(enc, &doc); err != nil {
			t.Fatalf("Unmarshal doc: %v", err)
		}
		var decodedMethods []schema.FulfillmentMethod
		if err := json.Unmarshal(doc["methods"], &decodedMethods); err != nil {
			t.Fatalf("expected structured methods objects on wire: %v (raw=%s)", err, string(doc["methods"]))
		}
		if len(decodedMethods) != 1 || decodedMethods[0].ID != "method_1" || len(decodedMethods[0].Groups) != 1 {
			t.Fatalf("decodedMethods = %+v", decodedMethods)
		}

		// OrderFulfillmentFromFulfillment must strip raw structured methods from Extensions.
		of := schema.OrderFulfillmentFromFulfillment(&f)
		if of == nil || !slices.Equal(of.Methods, []string{"shipping"}) {
			t.Fatalf("OrderFulfillment.Methods = %+v", of)
		}
		if _, hasRaw := of.Extensions["methods"]; hasRaw {
			t.Fatalf("OrderFulfillment.Extensions must not retain raw methods")
		}
	})

	t.Run("SetStructuredMethods and duplicate key rejection", func(t *testing.T) {
		t.Parallel()
		var f schema.Fulfillment
		err := f.SetStructuredMethods([]schema.FulfillmentMethod{
			{ID: "m1", Type: "pickup", LineItemIDs: []string{"li_1"}},
		})
		if err != nil {
			t.Fatalf("SetStructuredMethods: %v", err)
		}
		if !slices.Equal(f.Methods, []string{"pickup"}) {
			t.Fatalf("Methods = %v, want [pickup]", f.Methods)
		}
		var dup schema.Fulfillment
		if err := json.Unmarshal([]byte(`{"methods":[{"id":"m1","id":"m2","type":"shipping"}]}`), &dup); err == nil {
			t.Fatal("expected duplicate key error inside structured fulfillment.methods")
		}
		if err := jsonv2.Unmarshal([]byte(`{"methods":["shipping"],"methods":["pickup"]}`), &dup); err == nil {
			t.Fatal("expected duplicate key error on top-level methods")
		}
	})
}
