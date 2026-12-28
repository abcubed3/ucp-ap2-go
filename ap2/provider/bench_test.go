package provider_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func BenchmarkMemoryPaymentTokenStoreReserveCommit(b *testing.B) {
	b.ReportAllocs()
	store := provider.NewMemoryPaymentTokenStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	b.ResetTimer()
	for i := range b.N {
		if i > 0 && i%50_000 == 0 {
			b.StopTimer()
			store = provider.NewMemoryPaymentTokenStore()
			b.StartTimer()
		}
		ref := fmt.Sprintf("ref_%d", i)
		_, err := store.Reserve(ctx, provider.BudgetReserveRequest{
			Record: provider.TokenRecord{
				ClosedPaymentReference: ref,
				TransactionID:          "txn_bench",
				BudgetKey:              "budget_bench",
				Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
				IssuedAt:               now,
				ExpiresAt:              now.Add(10 * time.Minute),
			},
			BudgetCurrency: "USD",
			BudgetMax:      1_000_000_000,
		}, now)
		if err != nil {
			b.Fatalf("Reserve: %v", err)
		}
		if _, err := store.Commit(ctx, ref); err != nil {
			b.Fatalf("Commit: %v", err)
		}
	}
}

func BenchmarkMemoryPaymentTokenStoreLookupParallel(b *testing.B) {
	b.ReportAllocs()
	store := provider.NewMemoryPaymentTokenStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	tokenIDs := make([]string, 32)
	for i := range tokenIDs {
		rec, err := store.Reserve(ctx, provider.BudgetReserveRequest{
			Record: provider.TokenRecord{
				ClosedPaymentReference: fmt.Sprintf("ref_%d", i),
				TransactionID:          "txn_bench",
				BudgetKey:              fmt.Sprintf("budget_%d", i%4),
				Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
				IssuedAt:               now,
				ExpiresAt:              now.Add(10 * time.Minute),
			},
		}, now)
		if err != nil {
			b.Fatalf("Reserve(%d): %v", i, err)
		}
		tokenIDs[i] = rec.TokenID
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			tok := tokenIDs[i%len(tokenIDs)]
			if _, ok, err := store.LookupByTokenID(ctx, tok); err != nil || !ok {
				b.Fatalf("LookupByTokenID(%s): ok=%v err=%v", tok, ok, err)
			}
			i++
		}
	})
}

func BenchmarkMemoryPaymentTokenStoreHasReferenceParallel(b *testing.B) {
	b.ReportAllocs()
	store := provider.NewMemoryPaymentTokenStore()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	refs := make([]string, 32)
	for i := range refs {
		ref := fmt.Sprintf("ref_%d", i)
		if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
			Record: provider.TokenRecord{
				ClosedPaymentReference: ref,
				TransactionID:          "txn_bench",
				Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
				IssuedAt:               now,
				ExpiresAt:              now.Add(10 * time.Minute),
			},
		}, now); err != nil {
			b.Fatalf("Reserve(%d): %v", i, err)
		}
		refs[i] = ref
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			if !store.HasReference(refs[i%len(refs)]) {
				b.Fatalf("expected HasReference true")
			}
			i++
		}
	})
}

func BenchmarkCredentialProviderIssueAndCommit(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(agent): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(cp): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("JWKFromPublicKey: %v", err)
	}

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-bench",
		Clock:  clk,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("NewCredentialProvider: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_bench"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 1_000_000_000}).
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

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_bench").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 100}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		b.Fatalf("PaymentMandate Build: %v", err)
	}

	// Pre-generate a pool of distinct chains so we measure CP issue/commit rather than agent signing.
	const poolSize = 64
	chains := make([]string, poolSize)
	receipts := make([]string, poolSize)
	for i := range poolSize {
		ch, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    fmt.Sprintf("n_%d", i),
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			b.Fatalf("DelegateMandate(%d): %v", i, err)
		}
		chains[i] = ch
		rec, err := receipt.IssuePaymentRejectionReceipt(mppPriv, "https://mpp.example", fmt.Sprintf("pay_%d", i), receipt.ErrCodeInvalidCredential, "bench", ch, receipt.WithIssuedAt(now.Unix()))
		if err != nil {
			b.Fatalf("IssuePaymentRejectionReceipt(%d): %v", i, err)
		}
		receipts[i] = rec
	}

	b.ResetTimer()
	for i := range b.N {
		idx := i % poolSize
		cred, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
			PaymentMandateChain:      chains[idx],
			ExpectedOpenCheckoutHash: "open_chk_bench",
		})
		if err != nil || rej != "" {
			// Pool exhausted once b.N > poolSize (duplicate reference by design); reset store for steady-state loop.
			if i >= poolSize {
				b.StopTimer()
				cp, err = provider.NewCredentialProvider(provider.CredentialProviderConfig{
					Issuer: "https://cp.example",
					Signer: cpPriv,
					KeyID:  "cp-bench",
					Clock:  clk,
					ChainVerifyBase: verify.ChainVerifyOptions{
						RootKey:                      &userPriv.PublicKey,
						AllowMissingExpectedAudNonce: true,
					},
				})
				if err != nil {
					b.Fatalf("NewCredentialProvider reset: %v", err)
				}
				b.StartTimer()
				cred, rej, err = cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
					PaymentMandateChain:      chains[idx],
					ExpectedOpenCheckoutHash: "open_chk_bench",
				})
			}
			if err != nil || rej != "" {
				b.Fatalf("IssuePaymentCredential: err=%v rej=%q", err, rej)
			}
		}
		_ = cred
		if _, err := cp.RecordPaymentReceipt(ctx, &mppPriv.PublicKey, receipts[idx], nil); err != nil {
			b.Fatalf("RecordPaymentReceipt: %v", err)
		}
	}
}

func BenchmarkParseCompositePaymentToken(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(agent): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(cp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("JWKFromPublicKey: %v", err)
	}

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-bench",
		Clock:  clk,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("NewCredentialProvider: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_bench"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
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
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_bench").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		b.Fatalf("PaymentMandate Build: %v", err)
	}
	chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_bench",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		b.Fatalf("DelegateMandate: %v", err)
	}
	cred, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      chain,
		ExpectedOpenCheckoutHash: "open_chk_bench",
	})
	if err != nil || rej != "" {
		b.Fatalf("IssuePaymentCredential: err=%v rej=%q", err, rej)
	}

	b.ResetTimer()
	for range b.N {
		if _, err := provider.ParseCompositePaymentToken(&cpPriv.PublicKey, cred.Token, now, nil); err != nil {
			b.Fatalf("ParseCompositePaymentToken: %v", err)
		}
	}
}
