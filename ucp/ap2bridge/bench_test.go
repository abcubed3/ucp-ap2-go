package ap2bridge_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/schema"
)

func buildBenchRawCheckout(nItems int) []byte {
	items := make([]map[string]any, nItems)
	subtotal := int64(0)
	for i := range nItems {
		price := int64(1000 + (i%5)*250)
		subtotal += price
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
	tip := int64(500)
	payload := map[string]any{
		"id":         "chk_bench_0123456789abcdef",
		"status":     "ready_for_complete",
		"currency":   "USD",
		"line_items": items,
		"totals": []map[string]any{
			{"type": "subtotal", "amount": subtotal},
			{"type": "tip", "amount": tip},
			{"type": "total", "amount": subtotal + tip},
		},
		schema.FoodTipExtensionID: map[string]any{
			"mode":          "custom",
			"custom_amount": tip,
			"currency":      "USD",
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return raw
}

func BenchmarkSignCheckoutRaw(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{10, 50, 100} {
		raw := buildBenchRawCheckout(n)
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := ap2bridge.SignCheckoutRaw(priv, raw, ap2bridge.WithKeyID("merch-1")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkMintUCPCheckoutMandate(b *testing.B) {
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{10, 50, 100} {
		raw := buildBenchRawCheckout(n)
		signed, _, err := ap2bridge.SignCheckoutRaw(merchPriv, raw, ap2bridge.WithKeyID("merch-1"))
		if err != nil {
			b.Fatal(err)
		}
		ctx := b.Context()
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
					RawCheckout:       signed,
					MerchantPublicKey: &merchPriv.PublicKey,
					HolderSigner:      holderPriv,
					IssuerKeyID:       "issuer-1",
					HolderKeyID:       "holder-1",
					Audience:          "https://merchant.example",
					Nonce:             "nonce-bench-123456",
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSignAndVerifyCheckout(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	chk := &schema.Checkout{
		ID:       "chk_bench_0123456789abcdef",
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 2500}},
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Quantity: 1,
			Item:     schema.ItemRef{ID: "sku_1", Title: "Widget", Price: 2500},
		}},
	}
	if _, err := ap2bridge.SignCheckout(priv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ap2bridge.SignCheckout(priv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
			b.Fatal(err)
		}
		if _, err := ap2bridge.VerifyMerchantAuthorization(&priv.PublicKey, chk); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCanonicalCheckoutWithoutAP2(b *testing.B) {
	raw, err := json.Marshal(map[string]any{
		"id":       "chk_bench_1",
		"status":   "ready_for_complete",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 1999}},
		"ap2":      map[string]any{"merchant_authorization": "hdr..sig"},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ap2bridge.CanonicalCheckoutWithoutAP2(raw); err != nil {
			b.Fatal(err)
		}
	}
}
