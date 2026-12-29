package transport

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestExtractSingleLineItemSKU(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantSKU string
		wantOK  bool
	}{
		{
			name:    "item.id only",
			raw:     `{"id":"li_1","item":{"id":"SKU-1","title":"Coffee"}}`,
			wantSKU: "SKU-1",
			wantOK:  true,
		},
		{
			name:    "item.sku only",
			raw:     `{"id":"li_1","item":{"sku":"SKU-2"}}`,
			wantSKU: "SKU-2",
			wantOK:  true,
		},
		{
			name:    "item.id null falls back to item.sku",
			raw:     `{"id":"li_1","item":{"id":null,"sku":"SKU-3"}}`,
			wantSKU: "SKU-3",
			wantOK:  true,
		},
		{
			name:    "item.id takes precedence over item.sku",
			raw:     `{"id":"li_1","item":{"id":"SKU-ID","sku":"SKU-OTHER"}}`,
			wantSKU: "SKU-ID",
			wantOK:  true,
		},
		{
			name:    "top-level sku only",
			raw:     `{"id":"li_1","sku":"SKU-TOP"}`,
			wantSKU: "SKU-TOP",
			wantOK:  true,
		},
		{
			name:    "top-level item_id only",
			raw:     `{"id":"li_1","item_id":"SKU-ITEMID"}`,
			wantSKU: "SKU-ITEMID",
			wantOK:  true,
		},
		{
			name:    "all candidates agree",
			raw:     `{"item":{"id":"SKU-SAME"},"sku":"SKU-SAME","item_id":"SKU-SAME"}`,
			wantSKU: "SKU-SAME",
			wantOK:  true,
		},
		{
			name:    "null optional fields alongside valid sku",
			raw:     `{"item":null,"sku":"SKU-ONLY","item_id":null}`,
			wantSKU: "SKU-ONLY",
			wantOK:  true,
		},
		{
			name:   "conflicting item.id and sku",
			raw:    `{"item":{"id":"SKU-A"},"sku":"SKU-B"}`,
			wantOK: false,
		},
		{
			name:   "conflicting sku and item_id",
			raw:    `{"sku":"SKU-A","item_id":"SKU-B"}`,
			wantOK: false,
		},
		{
			name:   "missing all sku fields",
			raw:    `{"id":"li_1","quantity":1}`,
			wantOK: false,
		},
		{
			name:   "null item and null sku",
			raw:    `{"item":null,"sku":null,"item_id":null}`,
			wantOK: false,
		},
		{
			name:   "null line item",
			raw:    `null`,
			wantOK: false,
		},
		{
			name:   "whitespace-only item.id",
			raw:    `{"item":{"id":"   "}}`,
			wantOK: false,
		},
		{
			name:   "empty string sku alongside valid item.id",
			raw:    `{"item":{"id":"SKU-1"},"sku":""}`,
			wantOK: false,
		},
		{
			name:   "whitespace-only item_id",
			raw:    `{"item":{"id":"SKU-1"},"item_id":"\t\n"}`,
			wantOK: false,
		},
		{
			name:   "non-string sku",
			raw:    `{"sku":123}`,
			wantOK: false,
		},
		{
			name:   "non-object item",
			raw:    `{"item":"not-an-object","sku":"SKU-1"}`,
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSKU, gotOK := extractSingleLineItemSKU(json.RawMessage(tc.raw))
			if gotOK != tc.wantOK || gotSKU != tc.wantSKU {
				t.Fatalf("extractSingleLineItemSKU(%s) = (%q, %v), want (%q, %v)", tc.raw, gotSKU, gotOK, tc.wantSKU, tc.wantOK)
			}
		})
	}
}

func TestExtractLineItemSKUs(t *testing.T) {
	got := extractLineItemSKUs(json.RawMessage(`[{"item":{"id":"SKU-1"}},{"sku":"SKU-2"},{"item":{"id":null,"sku":"SKU-3"}}]`))
	want := []string{"SKU-1", "SKU-2", "SKU-3"}
	if !slices.Equal(got, want) {
		t.Fatalf("extractLineItemSKUs = %v, want %v", got, want)
	}

	if bad := extractLineItemSKUs(json.RawMessage(`[{"item":{"id":"SKU-1"}},{"item":{"id":"SKU-2"},"sku":"SKU-CONFLICT"}]`)); bad != nil {
		t.Fatalf("extractLineItemSKUs(conflicting) = %v, want nil", bad)
	}
	if empty := extractLineItemSKUs(json.RawMessage(`[]`)); empty != nil {
		t.Fatalf("extractLineItemSKUs(empty) = %v, want nil", empty)
	}
	if nullVal := extractLineItemSKUs(json.RawMessage(`null`)); nullVal != nil {
		t.Fatalf("extractLineItemSKUs(null) = %v, want nil", nullVal)
	}
}
