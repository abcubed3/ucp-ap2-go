package schema_test

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestUnmarshalV2NullIsNoOp(t *testing.T) {
	t.Run("encoding/json_Checkout", func(t *testing.T) {
		wire := []byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[],"com.vendor.flag":true}`)
		var chk schema.Checkout
		if err := json.Unmarshal(wire, &chk); err != nil {
			t.Fatalf("initial Unmarshal: %v", err)
		}
		if err := json.Unmarshal([]byte(`  null  `), &chk); err != nil {
			t.Fatalf("Unmarshal null: %v", err)
		}
		if chk.ID != "chk_1" || chk.Status != "ready_for_complete" {
			t.Fatalf("null mutated Checkout fields: %+v", chk)
		}
		if string(chk.Extensions["com.vendor.flag"]) != "true" {
			t.Fatalf("null mutated Checkout Extensions: %v", chk.Extensions)
		}
		if !bytes.Equal(chk.WireJSON(), wire) {
			t.Fatalf("null mutated Checkout WireJSON: got %s, want %s", chk.WireJSON(), wire)
		}
	})

	t.Run("encoding/json/v2_Checkout", func(t *testing.T) {
		wire := []byte(`{"id":"chk_2","status":"completed","currency":"EUR","line_items":[],"totals":[],"com.vendor.k":"v"}`)
		var chk schema.Checkout
		if err := jsonv2.Unmarshal(wire, &chk); err != nil {
			t.Fatalf("initial jsonv2.Unmarshal: %v", err)
		}
		if err := jsonv2.Unmarshal([]byte(`null`), &chk); err != nil {
			t.Fatalf("jsonv2.Unmarshal null: %v", err)
		}
		if chk.ID != "chk_2" || chk.Currency != "EUR" {
			t.Fatalf("null mutated Checkout fields: %+v", chk)
		}
		if string(chk.Extensions["com.vendor.k"]) != `"v"` {
			t.Fatalf("null mutated Checkout Extensions: %v", chk.Extensions)
		}
		if !bytes.Equal(chk.WireJSON(), wire) {
			t.Fatalf("null mutated Checkout WireJSON: got %s, want %s", chk.WireJSON(), wire)
		}
	})

	t.Run("encoding/json/v2_ProfileUCPMeta", func(t *testing.T) {
		var ucpMeta schema.ProfileUCPMeta
		ucpMeta.Version = "2026-08-25"
		if err := jsonv2.Unmarshal([]byte(`null`), &ucpMeta); err != nil {
			t.Fatalf("jsonv2.Unmarshal null on ProfileUCPMeta: %v", err)
		}
		if ucpMeta.Version != "2026-08-25" {
			t.Fatalf("null mutated ProfileUCPMeta.Version: got %q", ucpMeta.Version)
		}
	})
}

func TestUnmarshalV2DuplicateKeys(t *testing.T) {
	raw := []byte(`{
		"id": "chk_first",
		"id": "chk_second",
		"status": "incomplete",
		"status": "completed",
		"currency": "USD",
		"line_items": [],
		"totals": [],
		"com.vendor.dup": 1,
		"com.vendor.dup": 2
	}`)

	var chk schema.Checkout
	if err := jsonv2.Unmarshal(raw, &chk); err == nil {
		t.Fatal("jsonv2.Unmarshal accepted duplicate keys, want error")
	}
	if err := json.Unmarshal(raw, &chk); err == nil {
		t.Fatal("json.Unmarshal accepted duplicate keys, want error")
	}
}

func TestUnmarshalV2CaseInsensitiveFieldMatching(t *testing.T) {
	raw := []byte(`{
		"id": "chk_canon",
		"status": "incomplete",
		"currency": "USD",
		"line_items": [],
		"totals": [{"type": "total", "amount": 10000}],
		"Totals": [{"type": "total", "amount": 1}]
	}`)

	for _, tc := range []struct {
		name      string
		unmarshal func([]byte, any) error
	}{
		{"encoding/json", json.Unmarshal},
		{"encoding/json/v2", func(b []byte, v any) error { return jsonv2.Unmarshal(b, v) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chk schema.Checkout
			if err := tc.unmarshal(raw, &chk); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if len(chk.Totals) != 1 || chk.Totals[0].Amount != 10000 {
				t.Fatalf("case-mismatched Totals overwrote canonical totals: %+v", chk.Totals)
			}
			if chk.Extensions["Totals"] == nil {
				t.Fatalf("expected mismatched-case Totals to stay in Extensions, got %v", chk.Extensions)
			}
		})
	}
}

func TestUnmarshalV2NilExtensionsWhenNoUnknownKeys(t *testing.T) {
	rawChk := benchmarkCheckoutJSON(false)
	var chk schema.Checkout
	if err := json.Unmarshal(rawChk, &chk); err != nil {
		t.Fatalf("Unmarshal Checkout: %v", err)
	}
	if chk.Extensions != nil {
		t.Fatalf("Checkout.Extensions = %v, want nil", chk.Extensions)
	}
	if chk.UCP == nil || chk.UCP.Extensions != nil {
		t.Fatalf("Checkout.UCP.Extensions = %v, want nil", chk.UCP.Extensions)
	}
	for capName, entries := range chk.UCP.Capabilities {
		for i, capMeta := range entries {
			if capMeta.Extensions != nil {
				t.Fatalf("Checkout.UCP.Capabilities[%q][%d].Extensions = %v, want nil", capName, i, capMeta.Extensions)
			}
		}
	}
	for i, li := range chk.LineItems {
		if li.Extensions != nil {
			t.Fatalf("Checkout.LineItems[%d].Extensions = %v, want nil", i, li.Extensions)
		}
	}
	if chk.Fulfillment == nil || chk.Fulfillment.Extensions != nil {
		t.Fatalf("Checkout.Fulfillment.Extensions = %v, want nil", chk.Fulfillment.Extensions)
	}
	if chk.Discounts == nil || chk.Discounts.Extensions != nil {
		t.Fatalf("Checkout.Discounts.Extensions = %v, want nil", chk.Discounts.Extensions)
	}
	if chk.Loyalty == nil || chk.Loyalty.Extensions != nil {
		t.Fatalf("Checkout.Loyalty.Extensions = %v, want nil", chk.Loyalty.Extensions)
	}
	if chk.Order == nil || chk.Order.Extensions != nil {
		t.Fatalf("Checkout.Order.Extensions = %v, want nil", chk.Order.Extensions)
	}

	rawProfile := benchmarkProfileJSON(false)
	var p schema.Profile
	if err := json.Unmarshal(rawProfile, &p); err != nil {
		t.Fatalf("Unmarshal Profile: %v", err)
	}
	if p.Extensions != nil {
		t.Fatalf("Profile.Extensions = %v, want nil", p.Extensions)
	}
	if p.UCP.Extensions != nil {
		t.Fatalf("Profile.UCP.Extensions = %v, want nil", p.UCP.Extensions)
	}
	for capName, entries := range p.UCP.Capabilities {
		for i, capMeta := range entries {
			if capMeta.Extensions != nil {
				t.Fatalf("Profile.UCP.Capabilities[%q][%d].Extensions = %v, want nil", capName, i, capMeta.Extensions)
			}
		}
	}
}

func TestUnmarshalV2DefensiveCloningOfExtensions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		unmarshal func([]byte, any) error
	}{
		{"encoding/json", json.Unmarshal},
		{"encoding/json/v2", func(b []byte, v any) error { return jsonv2.Unmarshal(b, v) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(`{"id":"chk_clone","status":"incomplete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"i1","title":"T","price":100},"quantity":1,"totals":[{"type":"total","amount":100}],"com.vendor.nested":{"secret":"keep"}}],"totals":[],"com.vendor.root":{"note":"original"}}`)
			var chk schema.Checkout
			if err := tc.unmarshal(input, &chk); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}

			// Overwrite the entire caller input slice.
			for i := range input {
				input[i] = 'X'
			}

			if got := string(chk.Extensions["com.vendor.root"]); got != `{"note":"original"}` {
				t.Fatalf("root extension aliased input buffer: got %s", got)
			}
			if got := string(chk.LineItems[0].Extensions["com.vendor.nested"]); got != `{"secret":"keep"}` {
				t.Fatalf("nested extension aliased input buffer: got %s", got)
			}
		})
	}
}

func TestUnmarshalV2CheckoutWireJSONFromDecoder(t *testing.T) {
	wire := []byte(`{"id":"chk_v2","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[],"com.vendor.ext":"ok"}`)
	wrapper := append([]byte(`{"checkout":`), wire...)
	wrapper = append(wrapper, '}')

	var env struct {
		Checkout schema.Checkout `json:"checkout"`
	}
	if err := jsonv2.Unmarshal(wrapper, &env); err != nil {
		t.Fatalf("jsonv2.Unmarshal wrapper: %v", err)
	}
	if !bytes.Equal(env.Checkout.WireJSON(), wire) {
		t.Fatalf("WireJSON() = %s, want %s", env.Checkout.WireJSON(), wire)
	}
	// Mutating wrapper buffer must not alter recorded wireJSON.
	for i := range wrapper {
		wrapper[i] = 'Z'
	}
	if !bytes.Equal(env.Checkout.WireJSON(), wire) {
		t.Fatalf("WireJSON() aliased input buffer: got %s", env.Checkout.WireJSON())
	}
}

func TestUnmarshalV2ErrorBehavior(t *testing.T) {
	cases := []struct {
		name       string
		checkoutIn string
		profileIn  string
	}{
		{"malformed", `{not-json`, `{not-json`},
		{"array", `[]`, `[]`},
		{"string", `"hello"`, `"hello"`},
		{"number", `123`, `123`},
		{"bool", `true`, `true`},
		{
			"field_type_mismatch",
			`{"id":123,"status":"incomplete","currency":"USD","line_items":[],"totals":[]}`,
			`{"ucp":123}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var chk1 schema.Checkout
			if err := json.Unmarshal([]byte(tc.checkoutIn), &chk1); err == nil {
				t.Fatalf("encoding/json.Unmarshal(%s) expected error", tc.checkoutIn)
			}
			var chk2 schema.Checkout
			if err := jsonv2.Unmarshal([]byte(tc.checkoutIn), &chk2); err == nil {
				t.Fatalf("encoding/json/v2.Unmarshal(%s) expected error", tc.checkoutIn)
			}
			var p1 schema.Profile
			if err := json.Unmarshal([]byte(tc.profileIn), &p1); err == nil {
				t.Fatalf("encoding/json.Unmarshal(%s) into Profile expected error", tc.profileIn)
			}
			var p2 schema.Profile
			if err := jsonv2.Unmarshal([]byte(tc.profileIn), &p2); err == nil {
				t.Fatalf("encoding/json/v2.Unmarshal(%s) into Profile expected error", tc.profileIn)
			}
		})
	}
}

func TestUnmarshalCheckoutSinglePassAllocBudget(t *testing.T) {
	raw := benchmarkCheckoutJSON(false)

	// Warm up any one-time reflection/type caches.
	var warm schema.Checkout
	if err := json.Unmarshal(raw, &warm); err != nil {
		t.Fatalf("warm Unmarshal: %v", err)
	}

	allocs := testing.AllocsPerRun(100, func() {
		var chk schema.Checkout
		if err := json.Unmarshal(raw, &chk); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
	})

	// Baseline double-pass encoding/json decoding required ~311 allocs/run on this
	// nested Checkout fixture; single-pass json/v2 decoding requires ~86 allocs/run.
	const maxSinglePassAllocs = 130
	if allocs > maxSinglePassAllocs {
		t.Fatalf("Checkout Unmarshal allocs/run = %.0f, exceeds single-pass budget %d (double-unmarshal regression?)", allocs, maxSinglePassAllocs)
	}
}

func TestUnmarshalV2NestedTypeMismatchDoesNotCorruptKeyspace(t *testing.T) {
	typeMismatchRaw := []byte(`{"ucp":{"version":"2026-08-25","services":{},"capabilities":{"dev.ucp.shopping.fulfillment":[{"version":"2026-04-08","extends":"dev.ucp.shopping.checkout"}]},"payment_handlers":{}}}`)
	for _, tc := range []struct {
		name      string
		unmarshal func([]byte, any) error
	}{
		{"encoding/json", json.Unmarshal},
		{"encoding/json/v2", func(b []byte, v any) error { return jsonv2.Unmarshal(b, v) }},
	} {
		t.Run("type_mismatch_"+tc.name, func(t *testing.T) {
			var p schema.Profile
			err := tc.unmarshal(typeMismatchRaw, &p)
			if err == nil {
				t.Fatal("expected error for string extends, got nil")
			}
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "keyspace") || strings.Contains(msg, "namespace") {
				t.Fatalf("error corrupted decoder namespace state: %v", err)
			}
			if !strings.Contains(msg, "extends") {
				t.Fatalf("expected error to mention extends, got: %v", err)
			}
		})
	}

	nestedDupRaw := []byte(`{"ucp":{"version":"2026-08-25","services":{},"capabilities":{"dev.ucp.shopping.fulfillment":[{"version":"2026-04-08","extends":["a"],"extends":["b"]}]},"payment_handlers":{}}}`)
	for _, tc := range []struct {
		name      string
		unmarshal func([]byte, any) error
	}{
		{"encoding/json", json.Unmarshal},
		{"encoding/json/v2", func(b []byte, v any) error { return jsonv2.Unmarshal(b, v) }},
	} {
		t.Run("nested_dup_key_"+tc.name, func(t *testing.T) {
			var p schema.Profile
			if err := tc.unmarshal(nestedDupRaw, &p); err == nil {
				t.Fatal("expected error for duplicate key inside nested CapabilityEntry, got nil")
			}
		})
	}
}
