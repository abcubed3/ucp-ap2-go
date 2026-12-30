package agent_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"strconv"
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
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

func populateStoreWithExhaustedHistory(b *testing.B, now time.Time, exhaustedCount, activeCount int) *agent.MemoryMandateStore {
	b.Helper()
	store := agent.NewMemoryMandateStore()
	ctx := b.Context()
	for i := range exhaustedCount {
		if _, err := store.Register(ctx, agent.StoredMandate{
			ID:        agent.MandateHandleID(fmt.Sprintf("mnd_exh_%d", i)),
			Kind:      agent.KindOpenCheckout,
			RawToken:  "hdr.pay.sig~",
			Status:    agent.StatusExhausted,
			OneShot:   true,
			ExpiresAt: now.Add(24 * time.Hour),
			CreatedAt: now,
		}); err != nil {
			b.Fatalf("Register exhausted(%d): %v", i, err)
		}
	}
	for i := range activeCount {
		if _, err := store.Register(ctx, agent.StoredMandate{
			ID:        agent.MandateHandleID(fmt.Sprintf("mnd_act_%d", i)),
			Kind:      agent.KindOpenPayment,
			RawToken:  "hdr.pay.sig~",
			OneShot:   false,
			ExpiresAt: now.Add(24 * time.Hour),
			CreatedAt: now,
		}); err != nil {
			b.Fatalf("Register active(%d): %v", i, err)
		}
	}
	return store
}

func BenchmarkMemoryMandateStoreListActiveWithExhaustedHistory(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	store := populateStoreWithExhaustedHistory(b, now, 50_000, 5)

	b.ResetTimer()
	for range b.N {
		got, err := store.ListActive(ctx, now)
		if err != nil {
			b.Fatalf("ListActive: %v", err)
		}
		if len(got) != 5 {
			b.Fatalf("expected 5 active handles, got %d", len(got))
		}
	}
}

func BenchmarkMemoryMandateStoreListActiveWithExhaustedHistoryExpiry(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	store := populateStoreWithExhaustedHistory(b, now, 50_000, 5)
	added := 0

	b.ResetTimer()
	for i := range b.N {
		if added >= 40_000 {
			b.StopTimer()
			store = populateStoreWithExhaustedHistory(b, now, 50_000, 5)
			added = 0
			b.StartTimer()
		}
		if _, err := store.Register(ctx, agent.StoredMandate{
			ID:        agent.MandateHandleID("mnd_exp_" + strconv.Itoa(i)),
			Kind:      agent.KindOpenCheckout,
			RawToken:  "hdr.pay.sig~",
			OneShot:   true,
			ExpiresAt: now.Add(-time.Second),
			CreatedAt: now.Add(-time.Minute),
		}); err != nil {
			b.Fatalf("Register expiring(%d): %v", i, err)
		}
		added++

		got, err := store.ListActive(ctx, now)
		if err != nil {
			b.Fatalf("ListActive: %v", err)
		}
		if len(got) != 5 {
			b.Fatalf("expected 5 active handles, got %d", len(got))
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
