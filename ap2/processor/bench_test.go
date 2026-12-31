package processor_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func BenchmarkVerifyAndSettlePayment(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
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

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_b", Name: "Bench Store", Website: "https://bench.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Stand", Price: 2500}},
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
	ocSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, ocTok)
	if err != nil {
		b.Fatalf("DigestTokenWithAlg: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: ocSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 3000}).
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

	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_bench",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_b", "name": "Bench Store", "website": "https://bench.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 2500}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_1", "title": "Stand", "price": 2500}, "quantity": 1},
		},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_b", Name: "Bench Store", Website: "https://bench.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 2500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		b.Fatalf("PaymentMandate Build: %v", err)
	}
	payChain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_bench",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		b.Fatalf("DelegateMandate: %v", err)
	}

	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-1",
		Clock:  fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("NewCredentialProvider: %v", err)
	}
	cpCred, rej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      payChain,
		ExpectedOpenCheckoutHash: ocSDHash,
	})
	if err != nil || rej != "" {
		b.Fatalf("IssuePaymentCredential: err=%v rej=%q", err, rej)
	}

	mpp, err := processor.New(processor.Config{
		Issuer:      "https://mpp.example",
		Signer:      mppPriv,
		KeyID:       "mpp-1",
		CPPublicKey: &cpPriv.PublicKey,
		Clock:       fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("processor.New: %v", err)
	}

	// Use Approved: false so replay guard doesn't block repeated iterations of the same fixture.
	declineAuth := func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
		return processor.AuthorizeDecision{
			Approved:         false,
			PaymentID:        "pay_bench",
			ErrorCode:        "invalid_credential",
			ErrorDescription: "bench decline",
		}, nil
	}

	req := processor.SettleRequest{
		PaymentToken:       cpCred.Token,
		CheckoutJWT:        chkJWT,
		OpenCheckoutSDHash: ocSDHash,
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer:         declineAuth,
	}

	b.ResetTimer()
	for range b.N {
		if _, err := mpp.VerifyAndSettlePayment(ctx, req); err != nil {
			b.Fatalf("VerifyAndSettlePayment: %v", err)
		}
	}
}

func BenchmarkVerifyAndSettlePaymentPreVerifiedRejection(b *testing.B) {
	b.ReportAllocs()
	ctx := b.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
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

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_bench"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 3000}).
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
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_bench",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_b", "name": "Bench Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 2500}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
	}
	wrongChkJWT, _, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_wrong",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_b", "name": "Bench Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 9999}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT(wrong): %v", err)
	}
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_b", Name: "Bench Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 2500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		b.Fatalf("PaymentMandate Build: %v", err)
	}
	payChain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_bench",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		b.Fatalf("DelegateMandate: %v", err)
	}
	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
		KeyID:  "cp-1",
		Clock:  fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("NewCredentialProvider: %v", err)
	}
	cpCred, _, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      payChain,
		ExpectedOpenCheckoutHash: "open_chk_bench",
	})
	if err != nil {
		b.Fatalf("IssuePaymentCredential: %v", err)
	}
	_ = chkJWT

	mpp, err := processor.New(processor.Config{
		Issuer:      "https://mpp.example",
		Signer:      mppPriv,
		KeyID:       "mpp-1",
		CPPublicKey: &cpPriv.PublicKey,
		Clock:       fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("processor.New: %v", err)
	}
	req := processor.SettleRequest{
		PaymentToken:      cpCred.Token,
		CheckoutJWT:       wrongChkJWT,
		MerchantPublicKey: &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			return processor.AuthorizeDecision{Approved: true}, nil
		},
	}

	b.ResetTimer()
	for range b.N {
		_, _ = mpp.VerifyAndSettlePayment(ctx, req)
	}
}

func benchmarkProcessorSettleRPC(b *testing.B, inlineChain bool, rpcDelay time.Duration) {
	ctx := b.Context()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(24 * time.Hour).Unix()).
		Build()
	ocTok, _ := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
	ocSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, ocTok)

	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: ocSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 3000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(24 * time.Hour).Unix()).
		Build()
	opTok, _ := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})

	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_rpc_bench",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_b", "name": "Bench Store", "website": "https://bench.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 2500}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
	}

	pm, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_b", Name: "Bench Store", Website: "https://bench.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 2500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	payChain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_rpc_bench",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		b.Fatalf("DelegateMandate: %v", err)
	}

	sleepCtx := func(ctx context.Context) error {
		if rpcDelay <= 0 {
			return nil
		}
		select {
		case <-time.After(rpcDelay):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	rootProv := vdc.KeyProviderFunc(func(ctx context.Context, _ vdc.JWSHeader, _ time.Time) (crypto.PublicKey, error) {
		if err := sleepCtx(ctx); err != nil {
			return nil, err
		}
		return &userPriv.PublicKey, nil
	})
	merchProv := vdc.KeyProviderFunc(func(ctx context.Context, _ vdc.JWSHeader, _ time.Time) (crypto.PublicKey, error) {
		if err := sleepCtx(ctx); err != nil {
			return nil, err
		}
		return &merchPriv.PublicKey, nil
	})
	tokResolver := func(ctx context.Context, _ string) (string, error) {
		if err := sleepCtx(ctx); err != nil {
			return "", err
		}
		return payChain, nil
	}

	mpp, err := processor.New(processor.Config{
		Issuer:        "https://mpp.example",
		Signer:        mppPriv,
		KeyID:         "mpp-1",
		Clock:         fixedClock,
		TokenResolver: tokResolver,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKeyProvider:              rootProv,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		b.Fatalf("processor.New: %v", err)
	}

	declineAuth := func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
		return processor.AuthorizeDecision{
			Approved:         false,
			PaymentID:        "pay_rpc_bench",
			ErrorCode:        "invalid_credential",
			ErrorDescription: "bench decline",
		}, nil
	}

	req := processor.SettleRequest{
		CheckoutJWT:         chkJWT,
		OpenCheckoutSDHash:  ocSDHash,
		MerchantKeyProvider: merchProv,
		Authorizer:          declineAuth,
	}
	if inlineChain {
		req.PaymentMandateChain = payChain
	} else {
		req.PaymentToken = "opaque_rpc_tok"
	}

	b.Run("SerialBaseline", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			chain := payChain
			if !inlineChain {
				resolved, err := tokResolver(ctx, req.PaymentToken)
				if err != nil {
					b.Fatalf("tokenResolver: %v", err)
				}
				chain = resolved
			}
			mPub, err := merchProv.ResolveKey(ctx, vdc.JWSHeader{}, now)
			if err != nil {
				b.Fatalf("merchProv: %v", err)
			}
			parsedJWT, err := vdc.VerifyCheckoutJWT(mPub, chkJWT, chkHash, vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{})
			if err != nil {
				b.Fatalf("VerifyCheckoutJWT: %v", err)
			}
			if _, err := verify.ExtractCheckoutContext(parsedJWT.Payload); err != nil {
				b.Fatalf("ExtractCheckoutContext: %v", err)
			}
			if _, err := verify.VerifyPaymentMandateChain(ctx, chain, verify.ChainVerifyOptions{
				RootKeyProvider:              rootProv,
				Clock:                        fixedClock,
				ExpectedTransactionID:        chkHash,
				ExpectedOpenCheckoutHash:     ocSDHash,
				AllowMissingExpectedAudNonce: true,
			}); err != nil {
				b.Fatalf("VerifyPaymentMandateChain: %v", err)
			}
		}
	})

	b.Run("Parallel", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := mpp.VerifyAndSettlePayment(ctx, req); err != nil {
				b.Fatalf("VerifyAndSettlePayment: %v", err)
			}
		}
	})
}

func BenchmarkVerifyAndSettlePayment_OpaqueToken_RPC0ms(b *testing.B) {
	benchmarkProcessorSettleRPC(b, false, 0)
}

func BenchmarkVerifyAndSettlePayment_OpaqueToken_RPC20ms(b *testing.B) {
	benchmarkProcessorSettleRPC(b, false, 20*time.Millisecond)
}

func BenchmarkVerifyAndSettlePayment_InlineChain_RPC0ms(b *testing.B) {
	benchmarkProcessorSettleRPC(b, true, 0)
}

func BenchmarkVerifyAndSettlePayment_InlineChain_RPC20ms(b *testing.B) {
	benchmarkProcessorSettleRPC(b, true, 20*time.Millisecond)
}
