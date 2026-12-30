package spec

import (
	"encoding/json"
	"fmt"
	"testing"
)

func buildCreateCheckoutResponsePayload(tb testing.TB, itemCount int) []byte {
	tb.Helper()

	lineItems := make([]map[string]any, itemCount)
	subtotal := 0
	for i := range itemCount {
		unitPrice := 1999 + (i%5)*250
		qty := 1 + (i % 3)
		lineTotal := unitPrice * qty
		subtotal += lineTotal
		lineItems[i] = map[string]any{
			"id": fmt.Sprintf("li_%03d", i+1),
			"item": map[string]any{
				"id":        fmt.Sprintf("sku_%03d", i+1),
				"title":     fmt.Sprintf("Sample Product %d", i+1),
				"price":     unitPrice,
				"image_url": fmt.Sprintf("https://cdn.example.com/items/sku_%03d.jpg", i+1),
			},
			"quantity": qty,
			"totals": []map[string]any{
				{
					"type":         "subtotal",
					"display_text": "Subtotal",
					"amount":       lineTotal,
				},
				{
					"type":         "total",
					"display_text": "Line Total",
					"amount":       lineTotal,
				},
			},
		}
	}

	tax := subtotal / 10
	payload := map[string]any{
		"id":       "chk_bench_001",
		"status":   "ready_for_complete",
		"currency": "USD",
		"ucp": map[string]any{
			"version":    BuiltinVersion20260825,
			"session_id": "sess_bench_001",
		},
		"line_items": lineItems,
		"totals": []map[string]any{
			{
				"type":         "subtotal",
				"display_text": "Subtotal",
				"amount":       subtotal,
			},
			{
				"type":         "tax",
				"display_text": "Estimated Tax",
				"amount":       tax,
			},
			{
				"type":         "total",
				"display_text": "Total",
				"amount":       subtotal + tax,
			},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		tb.Fatalf("marshal create_checkout response payload: %v", err)
	}
	return raw
}

func buildSearchCatalogResponsePayload(tb testing.TB, itemCount int) []byte {
	tb.Helper()

	items := make([]map[string]any, itemCount)
	for i := range itemCount {
		amount := 2500 + (i%10)*500
		items[i] = map[string]any{
			"id":                 fmt.Sprintf("prod_%03d", i+1),
			"sku":                fmt.Sprintf("SKU-%03d", i+1),
			"title":              fmt.Sprintf("Catalog Item %d", i+1),
			"description":        fmt.Sprintf("High-quality catalog item number %d.", i+1),
			"category":           "apparel",
			"in_stock":           true,
			"quantity_available": 25 + i,
			"image_url":          fmt.Sprintf("https://cdn.example.com/catalog/prod_%03d.jpg", i+1),
			"price": map[string]any{
				"amount":   amount,
				"currency": "USD",
			},
			"availability": map[string]any{
				"available": true,
				"status":    "in_stock",
				"quantity":  25 + i,
			},
			"media": []map[string]any{
				{
					"type":      "image",
					"url":       fmt.Sprintf("https://cdn.example.com/catalog/prod_%03d_main.jpg", i+1),
					"alt_text":  fmt.Sprintf("Catalog Item %d", i+1),
					"mime_type": "image/jpeg",
					"width":     800,
					"height":    600,
				},
			},
			"variants": []map[string]any{
				{
					"id":    fmt.Sprintf("var_%03d_m", i+1),
					"sku":   fmt.Sprintf("SKU-%03d-M", i+1),
					"title": "Medium",
					"options": map[string]any{
						"size":  "M",
						"color": "blue",
					},
					"price": map[string]any{
						"amount":   amount,
						"currency": "USD",
					},
					"availability": map[string]any{
						"available": true,
						"status":    "in_stock",
						"quantity":  10,
					},
				},
			},
		}
	}

	payload := map[string]any{
		"ucp": map[string]any{
			"version":    BuiltinVersion20260825,
			"session_id": "sess_bench_catalog",
		},
		"items":       items,
		"next_cursor": "cursor_next_page",
		"total":       itemCount,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		tb.Fatalf("marshal search_catalog response payload: %v", err)
	}
	return raw
}

func BenchmarkValidateCreateCheckoutResponse(b *testing.B) {
	reg := DefaultRegistry()
	for _, count := range []int{1, 20, 100} {
		payload := buildCreateCheckoutResponsePayload(b, count)
		if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "create_checkout", nil, payload); err != nil {
			b.Fatalf("warmup create_checkout (%d items): %v", count, err)
		}
		b.Run(fmt.Sprintf("items_%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "create_checkout", nil, payload); err != nil {
					b.Fatalf("ValidateSessionOperationResponse(create_checkout): %v", err)
				}
			}
		})
	}
}

func BenchmarkValidateSearchCatalogResponse(b *testing.B) {
	reg := DefaultRegistry()
	for _, count := range []int{1, 20, 100} {
		payload := buildSearchCatalogResponsePayload(b, count)
		if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "search_catalog", nil, payload); err != nil {
			b.Fatalf("warmup search_catalog (%d items): %v", count, err)
		}
		b.Run(fmt.Sprintf("items_%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "search_catalog", nil, payload); err != nil {
					b.Fatalf("ValidateSessionOperationResponse(search_catalog): %v", err)
				}
			}
		})
	}
}

func BenchmarkValidateSessionOperation_Parallel(b *testing.B) {
	reg := DefaultRegistry()
	payload := buildCreateCheckoutResponsePayload(b, 5)
	if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "create_checkout", []string{"dev.ucp.shopping.discount"}, payload); err != nil {
		b.Fatalf("warmup: %v", err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "create_checkout", []string{"dev.ucp.shopping.discount"}, payload); err != nil {
				b.Fatalf("validate: %v", err)
			}
		}
	})
}

func BenchmarkValidateSessionOperation_MultiKey_Parallel(b *testing.B) {
	reg := DefaultRegistry()
	checkoutResp := buildCreateCheckoutResponsePayload(b, 5)
	catalogResp := buildSearchCatalogResponsePayload(b, 5)
	checkoutReq := []byte(`{"currency":"USD","dev.ucp.shopping.discount":{"codes":["SAVE10"]}}`)
	catalogReq := []byte(`{"query":"shoes"}`)

	type benchCase struct {
		op      string
		isResp  bool
		exts    []string
		payload []byte
	}
	cases := []benchCase{
		{op: "create_checkout", isResp: false, exts: []string{"dev.ucp.shopping.discount"}, payload: checkoutReq},
		{op: "create_checkout", isResp: true, exts: []string{"dev.ucp.shopping.discount"}, payload: checkoutResp},
		{op: "create_checkout", isResp: true, exts: nil, payload: checkoutResp},
		{op: "get_checkout", isResp: true, exts: []string{"dev.ucp.common.loyalty"}, payload: checkoutResp},
		{op: "search_catalog", isResp: false, exts: nil, payload: catalogReq},
		{op: "search_catalog", isResp: true, exts: nil, payload: catalogResp},
	}

	validateCase := func(tc benchCase) error {
		if tc.isResp {
			return reg.ValidateSessionOperationResponse(BuiltinVersion20260825, tc.op, tc.exts, tc.payload)
		}
		return reg.ValidateSessionOperationRequest(BuiltinVersion20260825, tc.op, tc.exts, tc.payload)
	}

	for _, tc := range cases {
		if err := validateCase(tc); err != nil {
			b.Fatalf("warmup (%s, resp=%v): %v", tc.op, tc.isResp, err)
		}
	}

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		idx := 0
		for pb.Next() {
			tc := cases[idx%len(cases)]
			idx++
			if err := validateCase(tc); err != nil {
				b.Fatalf("validate (%s, resp=%v): %v", tc.op, tc.isResp, err)
			}
		}
	})
}

func BenchmarkValidateSessionOperation_UnknownExtensions(b *testing.B) {
	reg := DefaultRegistry()
	payload := buildCreateCheckoutResponsePayload(b, 5)
	exts := []string{"com.vendor.unknown_a", "com.vendor.unknown_b", "com.vendor.unknown_c"}
	b.ReportAllocs()
	for b.Loop() {
		if err := reg.ValidateSessionOperationResponse(BuiltinVersion20260825, "create_checkout", exts, payload); err != nil {
			b.Fatalf("validate: %v", err)
		}
	}
}

func BenchmarkVerifyLockJSON(b *testing.B) {
	bundle, err := LoadEmbeddedBundle(BuiltinVersion20260825)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := verifyLockJSON(bundle.Version, bundle.LockJSON, bundle.OperationsJSON, bundle.Schemas, bundle.Services); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseOpenRPCDocument(b *testing.B) {
	bundle, err := LoadEmbeddedBundle(BuiltinVersion20260825)
	if err != nil {
		b.Fatal(err)
	}
	raw := bundle.Services["shopping/mcp.openrpc.json"]
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseOpenRPCDocument(bundle.Version, "shopping/mcp.openrpc.json", raw); err != nil {
			b.Fatal(err)
		}
	}
}
