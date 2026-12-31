package ap2bridge

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

func TestExtractSingleLineItemSKU(t *testing.T) {
	t.Parallel()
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
			t.Parallel()
			gotSKU, gotOK := extractSingleLineItemSKU(json.RawMessage(tc.raw))
			if gotOK != tc.wantOK || gotSKU != tc.wantSKU {
				t.Fatalf("extractSingleLineItemSKU(%s) = (%q, %v), want (%q, %v)", tc.raw, gotSKU, gotOK, tc.wantSKU, tc.wantOK)
			}
		})
	}
}

func TestExtractLineItemSKUsFromRaw(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{
			name: "valid mixed formats",
			raw:  `[{"item":{"id":"SKU-1"}},{"sku":"SKU-2"},{"item":{"id":null,"sku":"SKU-3"}},{"item_id":"SKU-4"}]`,
			want: []string{"SKU-1", "SKU-2", "SKU-3", "SKU-4"},
		},
		{
			name: "conflicting candidates fail closed",
			raw:  `[{"item":{"id":"SKU-1"}},{"item":{"id":"SKU-2"},"sku":"SKU-CONFLICT"}]`,
			want: nil,
		},
		{
			name: "null element fails closed",
			raw:  `[{"item":{"id":"SKU-1"}},null]`,
			want: nil,
		},
		{
			name: "whitespace-only sku fails closed",
			raw:  `[{"item":{"id":"SKU-1"}},{"sku":"   "}]`,
			want: nil,
		},
		{
			name: "non-string sku fails closed",
			raw:  `[{"item":{"id":"SKU-1"}},{"sku":42}]`,
			want: nil,
		},
		{
			name: "empty array returns nil",
			raw:  `[]`,
			want: nil,
		},
		{
			name: "null returns nil",
			raw:  `null`,
			want: nil,
		},
		{
			name: "empty input returns nil",
			raw:  ``,
			want: nil,
		},
		{
			name: "malformed json returns nil",
			raw:  `[{"item":{"id":"SKU-1"}`,
			want: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := extractLineItemSKUsFromRaw(json.RawMessage(tc.raw))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("extractLineItemSKUsFromRaw(%s) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func buildBenchRawLineItems(n int) json.RawMessage {
	items := make([]map[string]any, n)
	for i := range n {
		price := int64(1000 + (i%5)*250)
		items[i] = map[string]any{
			"id":       fmt.Sprintf("li_%03d", i),
			"quantity": 1,
			"item": map[string]any{
				"id":    fmt.Sprintf("sku_%03d", i),
				"title": fmt.Sprintf("Menu Item %03d with description", i),
				"price": price,
			},
			"totals": []map[string]any{
				{"type": "subtotal", "amount": price},
				{"type": "total", "amount": price},
			},
		}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		panic(err)
	}
	return raw
}

func BenchmarkExtractLineItemSKUsFromRaw(b *testing.B) {
	for _, n := range []int{10, 50, 100} {
		raw := buildBenchRawLineItems(n)
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				skus := extractLineItemSKUsFromRaw(raw)
				if len(skus) != n {
					b.Fatalf("got %d skus, want %d", len(skus), n)
				}
			}
		})
	}
}
