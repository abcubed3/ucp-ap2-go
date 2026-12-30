package provider_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func TestParseCompositePaymentTokenSecurity(t *testing.T) {
	t.Parallel()
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	// 1. EXP == 0 must fail closed as expired (no never-expiring tokens).
	noExpPayload := []byte(`{"token_id":"tok_1","payment_mandate_chain":"ch","transaction_id":"tx","closed_payment_reference":"ref","iat":1783252800,"exp":0}`)
	noExpTok, err := vdc.SignJWS(cpPriv, vdc.JWSHeader{Typ: provider.TypCompositePaymentToken}, noExpPayload)
	if err != nil {
		t.Fatalf("SignJWS(noExp): %v", err)
	}
	if _, err := provider.ParseCompositePaymentToken(&cpPriv.PublicKey, noExpTok, now, nil); !errors.Is(err, verify.ErrExpired) {
		t.Fatalf("expected ErrExpired for exp==0, got %v", err)
	}

	// 2. Exact boundary now.Unix() == EXP must fail closed as expired.
	expBoundary := fmt.Sprintf(`{"token_id":"tok_1","payment_mandate_chain":"ch","transaction_id":"tx","closed_payment_reference":"ref","iat":%d,"exp":%d}`, now.Unix()-10, now.Unix())
	boundaryTok, err := vdc.SignJWS(cpPriv, vdc.JWSHeader{Typ: provider.TypCompositePaymentToken}, []byte(expBoundary))
	if err != nil {
		t.Fatalf("SignJWS(boundary): %v", err)
	}
	if _, err := provider.ParseCompositePaymentToken(&cpPriv.PublicKey, boundaryTok, now, nil); !errors.Is(err, verify.ErrExpired) {
		t.Fatalf("expected ErrExpired at exp boundary, got %v", err)
	}

	// 3. Duplicate JSON keys must fail closed.
	dupPayload := fmt.Sprintf(`{"token_id":"tok_1","token_id":"tok_2","payment_mandate_chain":"ch","transaction_id":"tx","closed_payment_reference":"ref","iat":%d,"exp":%d}`, now.Unix(), now.Unix()+60)
	dupTok, err := vdc.SignJWS(cpPriv, vdc.JWSHeader{Typ: provider.TypCompositePaymentToken}, []byte(dupPayload))
	if err != nil {
		t.Fatalf("SignJWS(dup): %v", err)
	}
	if _, err := provider.ParseCompositePaymentToken(&cpPriv.PublicKey, dupTok, now, nil); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid for duplicate JSON keys, got %v", err)
	}
}

func TestMemoryPaymentTokenStoreOverflowAndCurrency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	store := provider.NewMemoryPaymentTokenStore()
	if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_1",
			TransactionID:          "tx_1",
			BudgetKey:              "bk_1",
			Amount:                 mandate.Amount{Currency: "USD", Amount: math.MaxInt64 - 5},
			IssuedAt:               now,
			ExpiresAt:              now.Add(time.Minute),
		},
		BudgetMax: math.MaxInt64,
	}, now); err != nil {
		t.Fatalf("Reserve 1: %v", err)
	}

	// Overflow on reserved sum must fail closed with ErrBudgetExceeded.
	if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_2",
			TransactionID:          "tx_2",
			BudgetKey:              "bk_1",
			Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
			IssuedAt:               now,
			ExpiresAt:              now.Add(time.Minute),
		},
		BudgetMax: math.MaxInt64,
	}, now); !errors.Is(err, verify.ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded on overflow, got %v", err)
	}

	// Mixed currency without explicit BudgetCurrency must fail closed when BudgetMax > 0.
	if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_3",
			TransactionID:          "tx_3",
			BudgetKey:              "bk_1",
			Amount:                 mandate.Amount{Currency: "EUR", Amount: 1},
			IssuedAt:               now,
			ExpiresAt:              now.Add(time.Minute),
		},
		BudgetMax: math.MaxInt64,
	}, now); !errors.Is(err, verify.ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded on currency mismatch, got %v", err)
	}
}

func TestCredentialProviderConcurrentMaxOccurrences(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-race",
		Clock:  clk,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}

	maxOcc := int64(1)
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_race"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{
			Frequency:      mandate.FrequencyOnDemand,
			MaxOccurrences: &maxOcc,
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	const workers = 8
	chains := make([]string, workers)
	for i := range workers {
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(fmt.Sprintf("txn_%d", i)).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		ch, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    fmt.Sprintf("n_%d", i),
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate: %v", err)
		}
		chains[i] = ch
	}

	var approved atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(chain string) {
			defer wg.Done()
			if _, _, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      chain,
				ExpectedOpenCheckoutHash: "oc_race",
			}); err == nil {
				approved.Add(1)
			}
		}(chains[i])
	}
	wg.Wait()
	if approved.Load() != 1 {
		t.Fatalf("expected exactly 1 approved credential for MaxOccurrences=1, got %d", approved.Load())
	}
}

func TestMemoryPaymentTokenStoreDeterministicCommitClock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	issuedAt := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	storeCommitAt := time.Date(2026, 7, 5, 12, 5, 0, 0, time.UTC)
	providerNow := issuedAt
	providerCommitAt := issuedAt.Add(2 * time.Minute)

	// 1. Direct NewMemoryPaymentTokenStoreWithClock + Commit / CommitAt.
	store := provider.NewMemoryPaymentTokenStoreWithClock(func() time.Time { return storeCommitAt })
	if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_clk_1",
			TransactionID:          "tx_clk_1",
			BudgetKey:              "bk_clk_1",
			Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
			IssuedAt:               issuedAt,
			ExpiresAt:              issuedAt.Add(time.Hour),
		},
		BudgetMax: 1000,
	}, issuedAt); err != nil {
		t.Fatalf("Reserve 1: %v", err)
	}
	if _, err := store.Commit(ctx, "ref_clk_1"); err != nil {
		t.Fatalf("Commit 1: %v", err)
	}
	_, _, lastUsed, err := store.CommittedAndReservedSpend(ctx, "bk_clk_1")
	if err != nil || lastUsed == nil || !lastUsed.Equal(storeCommitAt) {
		t.Fatalf("expected lastUsed=%v, got %v (err=%v)", storeCommitAt, lastUsed, err)
	}

	explicitAt := time.Date(2026, 7, 5, 12, 7, 0, 0, time.UTC)
	if _, err := store.Reserve(ctx, provider.BudgetReserveRequest{
		Record: provider.TokenRecord{
			ClosedPaymentReference: "ref_clk_2",
			TransactionID:          "tx_clk_2",
			BudgetKey:              "bk_clk_1",
			Amount:                 mandate.Amount{Currency: "USD", Amount: 100},
			IssuedAt:               issuedAt,
			ExpiresAt:              issuedAt.Add(time.Hour),
		},
		BudgetMax: 1000,
	}, issuedAt); err != nil {
		t.Fatalf("Reserve 2: %v", err)
	}
	if _, err := store.CommitAt(ctx, "ref_clk_2", explicitAt); err != nil {
		t.Fatalf("CommitAt: %v", err)
	}
	_, _, lastUsed, err = store.CommittedAndReservedSpend(ctx, "bk_clk_1")
	if err != nil || lastUsed == nil || !lastUsed.Equal(explicitAt) {
		t.Fatalf("expected lastUsed=%v, got %v (err=%v)", explicitAt, lastUsed, err)
	}

	// 2. CredentialProvider.RecordPaymentReceipt stamps CommitAt with provider Clock.
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_clk"}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
		IssuedAt(issuedAt.Unix()).
		ExpiresAt(issuedAt.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("tx_clk_3").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(issuedAt.Unix()).
		ExpiresAt(issuedAt.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	chain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_clk",
		IssuedAt: issuedAt.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	cpStore := provider.NewMemoryPaymentTokenStore()
	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		Store:  cpStore,
		Clock:  func() time.Time { return providerNow },
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}
	cred, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      chain,
		ExpectedOpenCheckoutHash: "oc_clk",
	})
	if err != nil || rej != "" || cred == nil {
		t.Fatalf("IssuePaymentCredential: cred=%+v rej=%q err=%v", cred, rej, err)
	}
	tokRec, found, err := cpStore.LookupByTokenID(ctx, cred.TokenID)
	if err != nil || !found || tokRec.BudgetKey == "" {
		t.Fatalf("LookupByTokenID: found=%v rec=%+v err=%v", found, tokRec, err)
	}
	providerNow = providerCommitAt
	recJWT, err := receipt.IssuePaymentSuccessReceipt(mppPriv, "https://mpp.example", "pay_clk", "psp_1", "net_1", chain, receipt.WithIssuedAt(providerCommitAt.Unix()))
	if err != nil {
		t.Fatalf("IssuePaymentSuccessReceipt: %v", err)
	}
	if _, err := cp.RecordPaymentReceipt(ctx, &mppPriv.PublicKey, recJWT, nil); err != nil {
		t.Fatalf("RecordPaymentReceipt: %v", err)
	}
	_, _, lastUsed, err = cpStore.CommittedAndReservedSpend(ctx, tokRec.BudgetKey)
	if err != nil || lastUsed == nil || !lastUsed.Equal(providerCommitAt) {
		t.Fatalf("expected provider lastUsed=%v, got %v (err=%v)", providerCommitAt, lastUsed, err)
	}
}

func TestCredentialProviderRejectsMalleatedHighSMandateChain(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	maxOcc := int64(1)
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_malleate"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 1000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{
			Frequency:      mandate.FrequencyOnDemand,
			MaxOccurrences: &maxOcc,
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	pm1, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_malleate_1").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build(1): %v", err)
	}
	chain1, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_malleate_1",
		IssuedAt: now.Unix(),
	}, pm1)
	if err != nil {
		t.Fatalf("DelegateMandate(1): %v", err)
	}

	// Attack 1: malleate terminal PaymentMandate signature to high-S to bypass ErrDuplicateReference.
	malleatedTermChain := malleateChainHopHighS(t, chain1, 1)

	// Attack 2: malleate root OpenPaymentMandate signature to high-S and re-delegate with agentPriv
	// so sd_hash binds to the malleated root, attempting to obtain a fresh OpenPaymentSDHash budget key.
	malleatedRootTok := malleateChainHopHighS(t, opTok, 0)
	pm2, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_malleate_2").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build(2): %v", err)
	}
	malleatedRootChain, err := vdc.DelegateMandate(malleatedRootTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_malleate_2",
		IssuedAt: now.Unix(),
	}, pm2)
	if err != nil {
		t.Fatalf("DelegateMandate(malleated root): %v", err)
	}

	sharedStore := provider.NewMemoryPaymentTokenStore()
	cpStrict, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		Store:  sharedStore,
		Clock:  clk,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider(strict): %v", err)
	}

	// Initial canonical credential succeeds and exhausts the 1000-unit budget / 1 occurrence.
	cred, rej, err := cpStrict.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      chain1,
		ExpectedOpenCheckoutHash: "oc_malleate",
	})
	if err != nil || rej != "" || cred == nil {
		t.Fatalf("initial IssuePaymentCredential failed: cred=%+v rej=%q err=%v", cred, rej, err)
	}

	// Strict mode rejects both malleated chains at signature verification.
	if _, _, err := cpStrict.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      malleatedTermChain,
		ExpectedOpenCheckoutHash: "oc_malleate",
	}); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("malleated terminal chain (strict): got %v, want verify.ErrSignatureInvalid", err)
	}
	if _, _, err := cpStrict.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      malleatedRootChain,
		ExpectedOpenCheckoutHash: "oc_malleate",
	}); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("malleated root chain (strict): got %v, want verify.ErrSignatureInvalid", err)
	}

	// Defense in depth: even with AllowHighSECDSA=true, canonicalized ClosedPaymentReference and
	// OpenPaymentSDHash still block duplicate token issuance and budget/recurrence bypass.
	cpCompat, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		Store:  sharedStore,
		Clock:  clk,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
			AllowHighSECDSA:              true,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider(compat): %v", err)
	}
	if _, _, err := cpCompat.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      malleatedTermChain,
		ExpectedOpenCheckoutHash: "oc_malleate",
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) && !errors.Is(err, verify.ErrBudgetExceeded) && !errors.Is(err, provider.ErrDuplicateReference) {
		t.Fatalf("malleated terminal chain (compat): got %v, want budget/constraint/duplicate error", err)
	}
	if _, _, err := cpCompat.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      malleatedRootChain,
		ExpectedOpenCheckoutHash: "oc_malleate",
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) && !errors.Is(err, verify.ErrBudgetExceeded) && !errors.Is(err, verify.ErrRecurrenceExceeded) {
		t.Fatalf("malleated root chain (compat): got %v, want budget/constraint/recurrence error", err)
	}

	// Verify ErrDuplicateReference directly when budget headroom allows a second spend.
	opWide, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_dup"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build(wide): %v", err)
	}
	opWideTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, opWide, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2(wide): %v", err)
	}
	pmWide, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_dup_1").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build(wide): %v", err)
	}
	wideChain, err := vdc.DelegateMandate(opWideTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_dup_1",
		IssuedAt: now.Unix(),
	}, pmWide)
	if err != nil {
		t.Fatalf("DelegateMandate(wide): %v", err)
	}
	if _, rej, err := cpCompat.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      wideChain,
		ExpectedOpenCheckoutHash: "oc_dup",
	}); err != nil || rej != "" {
		t.Fatalf("initial wide IssuePaymentCredential failed: rej=%q err=%v", rej, err)
	}
	malleatedWideChain := malleateChainHopHighS(t, wideChain, 1)
	if _, _, err := cpCompat.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      malleatedWideChain,
		ExpectedOpenCheckoutHash: "oc_dup",
	}); !errors.Is(err, provider.ErrDuplicateReference) {
		t.Fatalf("malleated wide terminal chain (compat): got %v, want provider.ErrDuplicateReference", err)
	}
}

func malleateChainHopHighS(t *testing.T, chain string, hopIdx int) string {
	t.Helper()
	hops := strings.Split(chain, "~~")
	if hopIdx < 0 || hopIdx >= len(hops) {
		t.Fatalf("hopIdx %d out of range [0, %d)", hopIdx, len(hops))
	}
	jwtPart, rest, hasTilde := strings.Cut(hops[hopIdx], "~")
	parts := strings.Split(jwtPart, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	order := elliptic.P256().Params().N
	highS := new(big.Int).Sub(order, new(big.Int).SetBytes(sig[32:]))
	out := make([]byte, 64)
	copy(out[:32], sig[:32])
	highS.FillBytes(out[32:])
	malleatedJWT := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(out)
	if hasTilde {
		hops[hopIdx] = malleatedJWT + "~" + rest
	} else {
		hops[hopIdx] = malleatedJWT
	}
	return strings.Join(hops, "~~")
}

func TestCredentialProviderRecurrenceFrequencyUncommittedBurstAndRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, tc := range []struct {
		name       string
		frequency  string
		nextPeriod func(time.Time) time.Time
	}{
		{
			name:      "DAILY",
			frequency: mandate.FrequencyDaily,
			nextPeriod: func(ts time.Time) time.Time {
				return ts.AddDate(0, 0, 1)
			},
		},
		{
			name:      "MONTHLY",
			frequency: mandate.FrequencyMonthly,
			nextPeriod: func(ts time.Time) time.Time {
				return ts.AddDate(0, 1, 0)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
			var mu sync.Mutex
			clk := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			}
			setNow := func(ts time.Time) {
				mu.Lock()
				now = ts
				mu.Unlock()
			}

			userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(user): %v", err)
			}
			agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(agent): %v", err)
			}
			cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(cp): %v", err)
			}
			mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(mpp): %v", err)
			}
			agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
			if err != nil {
				t.Fatalf("JWKFromPublicKey: %v", err)
			}

			cpStore := provider.NewMemoryPaymentTokenStore()
			cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
				Issuer: "https://cp.example",
				Signer: cpPriv,
				KeyID:  "cp-rec",
				Store:  cpStore,
				Clock:  clk,
				ChainVerifyBase: verify.ChainVerifyOptions{
					RootKey:                      &userPriv.PublicKey,
					AllowMissingExpectedAudNonce: true,
				},
			})
			if err != nil {
				t.Fatalf("NewCredentialProvider: %v", err)
			}

			op, err := mandate.NewOpenPaymentMandateV2Builder().
				CNF(map[string]any{"jwk": agentJWK}).
				AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_rec_" + tc.name}).
				AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
				AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 10000}).
				AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: tc.frequency}).
				IssuedAt(now.Unix()).
				ExpiresAt(now.AddDate(1, 0, 0).Unix()).
				Build()
			if err != nil {
				t.Fatalf("OpenPayment Build: %v", err)
			}
			opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
			if err != nil {
				t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
			}

			delegate := func(txnID, nonce string) string {
				t.Helper()
				cur := clk()
				pm, err := mandate.NewPaymentMandateBuilder().
					TransactionID(txnID).
					Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
					PaymentAmount(mandate.Amount{Currency: "USD", Amount: 500}).
					PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
					IssuedAt(cur.Unix()).
					ExpiresAt(cur.Add(15 * time.Minute).Unix()).
					Build()
				if err != nil {
					t.Fatalf("PaymentMandate Build(%s): %v", txnID, err)
				}
				ch, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
					Audience: "https://cp.example",
					Nonce:    nonce,
					IssuedAt: cur.Unix(),
				}, pm)
				if err != nil {
					t.Fatalf("DelegateMandate(%s): %v", txnID, err)
				}
				return ch
			}

			// 1. First uncommitted credential succeeds.
			chain1 := delegate("txn_1", "n_1")
			cred1, rej1, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      chain1,
				ExpectedOpenCheckoutHash: "oc_rec_" + tc.name,
			})
			if err != nil || rej1 != "" || cred1 == nil {
				t.Fatalf("first issuance failed: cred=%+v rej=%q err=%v", cred1, rej1, err)
			}

			tok1, found, err := cpStore.LookupByTokenID(ctx, cred1.TokenID)
			if err != nil || !found {
				t.Fatalf("LookupByTokenID: found=%v err=%v", found, err)
			}
			_, _, lastUsed, err := cpStore.CommittedAndReservedSpend(ctx, tok1.BudgetKey)
			if err != nil || lastUsed == nil || !lastUsed.Equal(clk()) {
				t.Fatalf("expected active reservation lastUsed=%v, got %v (err=%v)", clk(), lastUsed, err)
			}

			// 2. Serial uncommitted burst within same period must fail with ErrRecurrenceExceeded
			// and emit a signed CP rejection receipt with unresolved_constraint.
			chain2 := delegate("txn_2", "n_2")
			_, rej2, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      chain2,
				ExpectedOpenCheckoutHash: "oc_rec_" + tc.name,
			})
			if !errors.Is(err, verify.ErrRecurrenceExceeded) {
				t.Fatalf("expected ErrRecurrenceExceeded on uncommitted burst, got %v", err)
			}
			if rej2 == "" {
				t.Fatalf("expected signed CP rejection receipt on recurrence rejection")
			}
			parsedRej, err := receipt.VerifyPaymentReceipt(&cpPriv.PublicKey, rej2, "")
			if err != nil {
				t.Fatalf("VerifyPaymentReceipt(rej2): %v", err)
			}
			if parsedRej.Error != receipt.ErrCodeUnresolvedConstraint {
				t.Fatalf("expected rejection error code %q, got %q", receipt.ErrCodeUnresolvedConstraint, parsedRej.Error)
			}

			// 3. Rollback via Error receipt restores recurrence availability within the same period.
			errRec1, err := receipt.IssuePaymentRejectionReceipt(
				mppPriv,
				"https://mpp.example",
				"pay_err_1",
				receipt.ErrCodeInvalidCredential,
				"issuer declined",
				chain1,
				receipt.WithIssuedAt(clk().Unix()),
			)
			if err != nil {
				t.Fatalf("IssuePaymentRejectionReceipt: %v", err)
			}
			if _, err := cp.RecordPaymentReceipt(ctx, &mppPriv.PublicKey, errRec1, nil); err != nil {
				t.Fatalf("RecordPaymentReceipt(Error): %v", err)
			}
			_, _, lastUsed, err = cpStore.CommittedAndReservedSpend(ctx, tok1.BudgetKey)
			if err != nil || lastUsed != nil {
				t.Fatalf("expected nil lastUsed after releasing sole reservation, got %v (err=%v)", lastUsed, err)
			}

			// 4. Retry within the same period now succeeds and commits.
			chain3 := delegate("txn_3", "n_3")
			cred3, rej3, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      chain3,
				ExpectedOpenCheckoutHash: "oc_rec_" + tc.name,
			})
			if err != nil || rej3 != "" || cred3 == nil {
				t.Fatalf("retry issuance after rollback failed: cred=%+v rej=%q err=%v", cred3, rej3, err)
			}
			period1Commit := clk().Add(2 * time.Minute)
			setNow(period1Commit)
			okRec3, err := receipt.IssuePaymentSuccessReceipt(
				mppPriv,
				"https://mpp.example",
				"pay_ok_3",
				"psp_3",
				"net_3",
				chain3,
				receipt.WithIssuedAt(period1Commit.Unix()),
			)
			if err != nil {
				t.Fatalf("IssuePaymentSuccessReceipt: %v", err)
			}
			if _, err := cp.RecordPaymentReceipt(ctx, &mppPriv.PublicKey, okRec3, nil); err != nil {
				t.Fatalf("RecordPaymentReceipt(Success): %v", err)
			}

			// 5. Next period issuance followed by Error receipt rollback must preserve Period 1's committed lastUsed.
			period2 := tc.nextPeriod(period1Commit)
			setNow(period2)
			chain4 := delegate("txn_4", "n_4")
			cred4, rej4, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      chain4,
				ExpectedOpenCheckoutHash: "oc_rec_" + tc.name,
			})
			if err != nil || rej4 != "" || cred4 == nil {
				t.Fatalf("period 2 issuance failed: cred=%+v rej=%q err=%v", cred4, rej4, err)
			}
			errRec4, err := receipt.IssuePaymentRejectionReceipt(
				mppPriv,
				"https://mpp.example",
				"pay_err_4",
				receipt.ErrCodeInvalidCredential,
				"temporary decline",
				chain4,
				receipt.WithIssuedAt(period2.Unix()),
			)
			if err != nil {
				t.Fatalf("IssuePaymentRejectionReceipt(4): %v", err)
			}
			if _, err := cp.RecordPaymentReceipt(ctx, &mppPriv.PublicKey, errRec4, nil); err != nil {
				t.Fatalf("RecordPaymentReceipt(Error 4): %v", err)
			}
			_, _, lastUsed, err = cpStore.CommittedAndReservedSpend(ctx, tok1.BudgetKey)
			if err != nil || lastUsed == nil || !lastUsed.Equal(period1Commit) {
				t.Fatalf("expected prior committed lastUsed=%v preserved after period 2 release, got %v (err=%v)", period1Commit, lastUsed, err)
			}

			// 6. Period 2 retry succeeds because period2 >= nextPeriod(period1Commit).
			chain5 := delegate("txn_5", "n_5")
			cred5, rej5, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
				PaymentMandateChain:      chain5,
				ExpectedOpenCheckoutHash: "oc_rec_" + tc.name,
			})
			if err != nil || rej5 != "" || cred5 == nil {
				t.Fatalf("period 2 retry failed: cred=%+v rej=%q err=%v", cred5, rej5, err)
			}
		})
	}
}

func TestCredentialProviderConcurrentRecurrenceFrequencyRace(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	for _, tc := range []struct {
		name         string
		frequency    string
		wantApproved int32
	}{
		{name: "MONTHLY_single_winner", frequency: mandate.FrequencyMonthly, wantApproved: 1},
		{name: "DAILY_single_winner", frequency: mandate.FrequencyDaily, wantApproved: 1},
		{name: "ON_DEMAND_allows_concurrent", frequency: mandate.FrequencyOnDemand, wantApproved: 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
				Issuer: "https://cp.example",
				Signer: cpPriv,
				KeyID:  "cp-freq-race",
				Clock:  clk,
				ChainVerifyBase: verify.ChainVerifyOptions{
					RootKey:                      &userPriv.PublicKey,
					AllowMissingExpectedAudNonce: true,
				},
			})
			if err != nil {
				t.Fatalf("NewCredentialProvider: %v", err)
			}

			op, err := mandate.NewOpenPaymentMandateV2Builder().
				CNF(map[string]any{"jwk": agentJWK}).
				AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_freq_race_" + tc.name}).
				AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
				AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 10000}).
				AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: tc.frequency}).
				IssuedAt(now.Unix()).
				ExpiresAt(now.Add(24 * time.Hour).Unix()).
				Build()
			if err != nil {
				t.Fatalf("OpenPayment Build: %v", err)
			}
			opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
			if err != nil {
				t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
			}

			const workers = 8
			chains := make([]string, workers)
			for i := range workers {
				pm, err := mandate.NewPaymentMandateBuilder().
					TransactionID(fmt.Sprintf("txn_%s_%d", tc.name, i)).
					Payee(mandate.Merchant{ID: "merch_1", Name: "Acme"}).
					PaymentAmount(mandate.Amount{Currency: "USD", Amount: 500}).
					PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
					IssuedAt(now.Unix()).
					ExpiresAt(now.Add(15 * time.Minute).Unix()).
					Build()
				if err != nil {
					t.Fatalf("PaymentMandate Build: %v", err)
				}
				ch, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
					Audience: "https://cp.example",
					Nonce:    fmt.Sprintf("n_%s_%d", tc.name, i),
					IssuedAt: now.Unix(),
				}, pm)
				if err != nil {
					t.Fatalf("DelegateMandate: %v", err)
				}
				chains[i] = ch
			}

			var approved atomic.Int32
			var recurrenceRejected atomic.Int32
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(workers)
			for i := range workers {
				go func(chain string) {
					defer wg.Done()
					<-start
					_, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
						PaymentMandateChain:      chain,
						ExpectedOpenCheckoutHash: "oc_freq_race_" + tc.name,
					})
					if err == nil {
						approved.Add(1)
						return
					}
					if errors.Is(err, verify.ErrRecurrenceExceeded) && rej != "" {
						recurrenceRejected.Add(1)
					}
				}(chains[i])
			}
			close(start)
			wg.Wait()

			if approved.Load() != tc.wantApproved {
				t.Fatalf("frequency=%s: expected %d approved credentials, got %d", tc.frequency, tc.wantApproved, approved.Load())
			}
			wantRejected := int32(workers) - tc.wantApproved
			if recurrenceRejected.Load() != wantRejected {
				t.Fatalf("frequency=%s: expected %d ErrRecurrenceExceeded rejections with receipts, got %d", tc.frequency, wantRejected, recurrenceRejected.Load())
			}
		})
	}
}
