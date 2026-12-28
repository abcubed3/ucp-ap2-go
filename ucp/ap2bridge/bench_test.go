package ap2bridge_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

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
