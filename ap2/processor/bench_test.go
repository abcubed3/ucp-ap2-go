package processor_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/processor"
	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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
