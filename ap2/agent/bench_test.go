package agent_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/agent"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func BenchmarkMemoryMandateStoreGet(b *testing.B) {
	b.ReportAllocs()
	store := agent.NewMemoryMandateStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	id, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.sig~",
		OneShot:   false,
		ExpiresAt: now.Add(24 * time.Hour),
		CreatedAt: now,
	})
	if err != nil {
		b.Fatalf("Register: %v", err)
	}

	b.ResetTimer()
	for range b.N {
		if _, err := store.Get(ctx, id); err != nil {
			b.Fatalf("Get: %v", err)
		}
	}
}

func BenchmarkMemoryMandateStoreGetParallel(b *testing.B) {
	b.ReportAllocs()
	store := agent.NewMemoryMandateStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	ids := make([]agent.MandateHandleID, 16)
	for i := range ids {
		id, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  "hdr.pay.sig~",
			OneShot:   false,
			ExpiresAt: now.Add(24 * time.Hour),
			CreatedAt: now,
		})
		if err != nil {
			b.Fatalf("Register(%d): %v", i, err)
		}
		ids[i] = id
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			if _, err := store.Get(ctx, ids[i%len(ids)]); err != nil {
				b.Fatalf("Get: %v", err)
			}
			i++
		}
	})
}

func BenchmarkMemoryMandateStoreListActive(b *testing.B) {
	b.ReportAllocs()
	store := agent.NewMemoryMandateStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	for i := range 64 {
		if _, err := store.Register(ctx, agent.StoredMandate{
			Kind:      agent.KindOpenPayment,
			RawToken:  "hdr.pay.sig~",
			OneShot:   false,
			ExpiresAt: now.Add(24 * time.Hour),
			CreatedAt: now,
		}); err != nil {
			b.Fatalf("Register(%d): %v", i, err)
		}
	}

	b.ResetTimer()
	for range b.N {
		if _, err := store.ListActive(ctx, now); err != nil {
			b.Fatalf("ListActive: %v", err)
		}
	}
}

func BenchmarkMemoryMandateStoreLeaseLifecycle(b *testing.B) {
	b.ReportAllocs()
	store := agent.NewMemoryMandateStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	id, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.sig~",
		OneShot:   false,
		ExpiresAt: now.Add(24 * time.Hour),
		CreatedAt: now,
	})
	if err != nil {
		b.Fatalf("Register: %v", err)
	}
	amt := mandate.Amount{Currency: "USD", Amount: 100}

	b.ResetTimer()
	for range b.N {
		leaseID, err := store.AcquireSignLease(ctx, id, now, amt, "")
		if err != nil {
			b.Fatalf("AcquireSignLease: %v", err)
		}
		if err := store.AttachLeaseReference(ctx, id, leaseID, "ref_bench"); err != nil {
			b.Fatalf("AttachLeaseReference: %v", err)
		}
		if err := store.RecordReceipt(ctx, id, false, "ref_bench", now); err != nil {
			b.Fatalf("RecordReceipt: %v", err)
		}
	}
}

func BenchmarkMandateSignerSignAndRecordCheckout(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(merch): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("JWKFromPublicKey: %v", err)
	}

	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-bench",
		Clock:  fixedClock,
	})
	if err != nil {
		b.Fatalf("NewMandateSigner: %v", err)
	}

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme", Website: "https://acme.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_ok", Title: "Widget", Price: 1500}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(24 * time.Hour).Unix()).
		Build()
	if err != nil {
		b.Fatalf("OpenCheckout Build: %v", err)
	}
	ocTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
	if err != nil {
		b.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	chkHandle, err := signer.RegisterOpenCheckout(ctx, ocTok)
	if err != nil {
		b.Fatalf("RegisterOpenCheckout: %v", err)
	}

	okPayload := map[string]any{
		"id":       "chk_ok",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_1", "name": "Acme", "website": "https://acme.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_ok", "title": "Widget", "price": 1500}, "quantity": 1},
		},
	}
	okJWT, okHash, err := vdc.SignCheckoutJWT(merchPriv, okPayload, vdc.CheckoutJWTConfig{})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
	}

	b.ResetTimer()
	for i := range b.N {
		pres, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
			CheckoutJWT:  okJWT,
			CheckoutHash: okHash,
			Audience:     "https://acme.example",
			Nonce:        fmt.Sprintf("n_%d", i),
		})
		if err != nil {
			b.Fatalf("SignClosedCheckout: %v", err)
		}
		rej, err := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://acme.example", receipt.ErrCodeInvalidCredential, "retry", pres.ChainToken, receipt.WithIssuedAt(now.Unix()))
		if err != nil {
			b.Fatalf("IssueCheckoutRejectionReceipt: %v", err)
		}
		if _, _, err := signer.RecordCheckoutReceipt(ctx, chkHandle, &merchPriv.PublicKey, rej, nil); err != nil {
			b.Fatalf("RecordCheckoutReceipt: %v", err)
		}
	}
}

func BenchmarkMandateSignerSignAndRecordPayment(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(agent): %v", err)
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(proc): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("JWKFromPublicKey: %v", err)
	}

	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-bench",
		Clock:  fixedClock,
	})
	if err != nil {
		b.Fatalf("NewMandateSigner: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 100000000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(24 * time.Hour).Unix()).
		Build()
	if err != nil {
		b.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		b.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	payHandle, err := signer.RegisterOpenPayment(ctx, opTok)
	if err != nil {
		b.Fatalf("RegisterOpenPayment: %v", err)
	}

	b.ResetTimer()
	for i := range b.N {
		pres, err := signer.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
			Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme", Website: "https://acme.example"},
			PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 100},
			PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
			TransactionID:      "chk_hash_bench",
			OpenCheckoutSDHash: "oc_sd_hash",
			Audience:           "https://processor.example",
			Nonce:              fmt.Sprintf("n_%d", i),
		})
		if err != nil {
			b.Fatalf("SignClosedPayment: %v", err)
		}
		rej, err := receipt.IssuePaymentRejectionReceipt(procPriv, "https://processor.example", "pay_bench", receipt.ErrCodeInvalidCredential, "retry", pres.ChainToken, receipt.WithIssuedAt(now.Unix()))
		if err != nil {
			b.Fatalf("IssuePaymentRejectionReceipt: %v", err)
		}
		if _, _, err := signer.RecordPaymentReceipt(ctx, payHandle, &procPriv.PublicKey, rej, nil); err != nil {
			b.Fatalf("RecordPaymentReceipt: %v", err)
		}
	}
}
