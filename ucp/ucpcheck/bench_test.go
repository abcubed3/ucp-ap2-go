package ucpcheck_test

import (
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func BenchmarkMerchantCheckoutLifecycle(b *testing.B) {
	ctx := b.Context()
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := ucpcheck.NewMerchant("https://bench.example", func() time.Time { return fixedNow })
	price := int64(1200)

	createReq := &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{{
			Item:     schema.ItemRefInput{ID: "SKU-1", Title: "Widget", Price: &price},
			Quantity: 1,
		}},
	}
	updateReq := &schema.UpdateCheckoutRequest{
		LineItems: []schema.LineItemInput{{
			Item:     schema.ItemRefInput{ID: "SKU-1", Title: "Widget", Price: &price},
			Quantity: 2,
		}},
	}
	completeReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "pi_bench",
			HandlerID: "mock_payment_handler",
			Type:      "card",
			Token:     "tok_ok_bench",
		},
	}

	b.ReportAllocs()
	for b.Loop() {
		chk, err := m.CreateCheckout(ctx, createReq)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := m.UpdateCheckout(ctx, chk.ID, updateReq); err != nil {
			b.Fatal(err)
		}
		if _, err := m.GetCheckout(ctx, chk.ID); err != nil {
			b.Fatal(err)
		}
		if _, err := m.CompleteCheckout(ctx, chk.ID, completeReq); err != nil {
			b.Fatal(err)
		}
	}
}
