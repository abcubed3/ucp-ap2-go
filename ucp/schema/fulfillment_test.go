package schema_test

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"testing"

	"ucp.abcubed3.dev/schema"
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

	t.Run("available_methods typed destinations custom type and catalog filters", func(t *testing.T) {
		t.Parallel()
		var f schema.Fulfillment
		m := schema.FulfillmentMethod{
			ID:          "m_custom",
			Type:        "white_glove_delivery",
			LineItemIDs: []string{"li_1"},
			Groups: []schema.FulfillmentMethodGroup{{
				ID:               "g1",
				LineItemIDs:      []string{"li_1"},
				SelectedOptionID: "opt_wg",
				Options: []schema.FulfillmentMethodOption{{
					ID:                      "opt_wg",
					Title:                   "White Glove",
					Carrier:                 "AcmeFreight",
					EarliestFulfillmentTime: "2026-09-03T09:00:00Z",
					LatestFulfillmentTime:   "2026-09-05T17:00:00Z",
					Totals:                  []schema.Total{{Type: "total", Amount: 4500}},
				}},
			}},
		}
		if err := m.SetTypedDestinations([]schema.FulfillmentDestination{{
			ID:              "dest_ship_1",
			Type:            schema.DestinationTypeShippingAddress,
			StreetAddress:   "123 Market St",
			AddressLocality: "San Francisco",
			AddressRegion:   "CA",
			PostalCode:      "94105",
			AddressCountry:  "US",
		}}); err != nil {
			t.Fatalf("SetTypedDestinations: %v", err)
		}
		if err := f.SetStructuredMethods([]schema.FulfillmentMethod{m}); err != nil {
			t.Fatalf("SetStructuredMethods: %v", err)
		}
		f.AvailableMethods = []schema.FulfillmentAvailableMethod{{
			Type:        "shipping",
			LineItemIDs: []string{"li_1"},
			Description: "In stock for shipping",
		}}
		if err := f.Validate(); err != nil {
			t.Fatalf("Validate() open custom method + typed dest + available_methods: %v", err)
		}
		gotMethods, ok, err := f.StructuredMethods()
		if err != nil || !ok || len(gotMethods) != 1 {
			t.Fatalf("StructuredMethods = (%+v, %v, %v)", gotMethods, ok, err)
		}
		dests, err := gotMethods[0].TypedDestinations()
		if err != nil || len(dests) != 1 || dests[0].ToPostalAddress().Country != "US" {
			t.Fatalf("TypedDestinations = (%+v, %v)", dests, err)
		}

		// dependentRequired: destinations without type must fail.
		badMethod := schema.FulfillmentMethod{ID: "m_bad", Destinations: []map[string]any{{"id": "d1"}}}
		if err := badMethod.Validate(); err == nil {
			t.Fatal("expected Validation error when destinations present without type")
		}

		// BusinessFulfillmentConfig and PlatformFulfillmentConfig parsers.
		bizCfg, err := schema.ParseBusinessFulfillmentConfig(schema.CapabilityEntry{
			Version: schema.SpecVersion,
			Config:  json.RawMessage(`{"multi_destination":[{"method":"shipping"}],"method_combinations":[["shipping","pickup"]]}`),
		})
		if err != nil || len(bizCfg.MultiDestination) != 1 || len(bizCfg.MethodCombinations) != 1 {
			t.Fatalf("ParseBusinessFulfillmentConfig = (%+v, %v)", bizCfg, err)
		}
		if err := bizCfg.Validate(); err != nil {
			t.Fatalf("bizCfg.Validate(): %v", err)
		}
		platCfg, err := schema.ParsePlatformFulfillmentConfig(schema.CapabilityEntry{
			Version: schema.SpecVersion,
			Config:  json.RawMessage(`{"supports_multi_group":true}`),
		})
		if err != nil || !platCfg.SupportsMultiGroup {
			t.Fatalf("ParsePlatformFulfillmentConfig = (%+v, %v)", platCfg, err)
		}

		// Flat Fulfillment -> ToStructuredMethods.
		flat := &schema.Fulfillment{
			Methods:          []string{"shipping"},
			SelectedOptionID: "ship_std",
			Destination:      &schema.PostalAddress{Country: "US", PostalCode: "94043"},
			Options:          []schema.FulfillmentOption{{ID: "ship_std", Title: "Standard", Cost: schema.Money{Amount: 500, Currency: "USD"}}},
		}
		converted := flat.ToStructuredMethods([]string{"li_1"})
		if len(converted) != 1 || converted[0].Type != "shipping" || converted[0].Groups[0].SelectedOptionID != "ship_std" {
			t.Fatalf("ToStructuredMethods = %+v", converted)
		}

		// Catalog search filters round-trip.
		var sr schema.CatalogSearchRequest
		if err := sr.SetFulfillmentFilters(&schema.FulfillmentDestinationFilter{AddressCountry: "US", PostalCode: "94043"}, []string{"pickup"}); err != nil {
			t.Fatalf("SetFulfillmentFilters: %v", err)
		}
		gotDest, gotM, err := sr.FulfillmentFilters()
		if err != nil || gotDest == nil || gotDest.AddressCountry != "US" || !slices.Equal(gotM, []string{"pickup"}) {
			t.Fatalf("FulfillmentFilters = (%+v, %v, %v)", gotDest, gotM, err)
		}
	})
}
