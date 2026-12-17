package processor_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/agent"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/processor"
	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func TestFourRoleEndToEndAndDeclineRetry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cpPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	// 1. User delegates OpenCheckout + OpenPayment (max budget $30.00, Daily recurrence).
	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_4r", Name: "Four Role Store", Website: "https://fourrole.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Laptop Stand", Price: 2500}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(48 * time.Hour).Unix()).
		Build()
	ocTok, _ := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
	ocSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, ocTok)

	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: ocSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 3000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 3000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyDaily}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(48 * time.Hour).Unix()).
		Build()
	opTok, _ := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})

	// 2. Wire Shopping Agent, Credential Provider, and MPP Processor.
	agentSigner, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-1",
		Clock:  fixedClock,
	})
	if err != nil {
		t.Fatalf("NewMandateSigner: %v", err)
	}
	chkHandle, _ := agentSigner.RegisterOpenCheckout(t.Context(), ocTok)
	payHandle, _ := agentSigner.RegisterOpenPayment(t.Context(), opTok)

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
		t.Fatalf("NewCredentialProvider: %v", err)
	}

	var fanOutCount atomic.Int32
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
		OnReceiptIssued: func(_ context.Context, _ *processor.SettleResult) {
			fanOutCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("processor.New: %v", err)
	}

	// Merchant creates checkout_jwt.
	checkoutJSON := map[string]any{
		"id":       "chk_4r_1",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_4r", "name": "Four Role Store", "website": "https://fourrole.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 2500}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_1", "title": "Laptop Stand", "price": 2500}, "quantity": 1},
		},
	}
	chkJWT, chkHash, _ := vdc.SignCheckoutJWT(merchPriv, checkoutJSON, vdc.CheckoutJWTConfig{KeyID: "merch-1"})

	// Step A: Agent signs Checkout + Payment; MPP declines payment -> CP + Agent unlock via Error receipt!
	chkPres1, err := agentSigner.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  chkJWT,
		CheckoutHash: chkHash,
		Audience:     "https://fourrole.example",
		Nonce:        "n_4r_1",
	})
	if err != nil {
		t.Fatalf("SignClosedCheckout 1: %v", err)
	}
	chkRej1, _ := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://fourrole.example", receipt.ErrCodeInvalidCredential, "payment declined", chkPres1.ChainToken, receipt.WithIssuedAt(now.Unix()))
	_, _, err = agentSigner.RecordCheckoutReceipt(t.Context(), chkHandle, &merchPriv.PublicKey, chkRej1, nil)
	if err != nil {
		t.Fatalf("RecordCheckoutReceipt decline: %v", err)
	}

	payPres1, err := agentSigner.SignClosedPayment(t.Context(), payHandle, agent.SignPaymentInput{
		Payee:              mandate.Merchant{ID: "merch_4r", Name: "Four Role Store", Website: "https://fourrole.example"},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 2500},
		PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_card", Type: "card"},
		TransactionID:      chkHash,
		OpenCheckoutSDHash: ocSDHash,
		Audience:           "https://cp.example",
		Nonce:              "n_4r_1",
		PeriodKey:          "2026-07-10",
	})
	if err != nil {
		t.Fatalf("SignClosedPayment 1: %v", err)
	}

	cpCred1, rejCP, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      payPres1.ChainToken,
		ExpectedOpenCheckoutHash: ocSDHash,
	})
	if err != nil || rejCP != "" {
		t.Fatalf("IssuePaymentCredential 1: err=%v rej=%q", err, rejCP)
	}

	// Negative test: tampered payment amount/mismatch fails BEFORE Authorizer is invoked!
	authorizerCalled := false
	wrongCheckoutJWT, _, _ := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_other",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_4r", "name": "Four Role Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 9999}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	badRes, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentToken:       cpCred1.Token,
		CheckoutJWT:        wrongCheckoutJWT,
		OpenCheckoutSDHash: ocSDHash,
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			authorizerCalled = true
			return processor.AuthorizeDecision{Approved: true}, nil
		},
	})
	if !errors.Is(err, verify.ErrPaymentBindingMismatch) || badRes == nil || badRes.PaymentReceipt == "" || authorizerCalled {
		t.Fatalf("expected pre-authorizer fail-closed with signed rejection receipt, got err=%v authorizerCalled=%v", err, authorizerCalled)
	}

	// MPP runs Authorizer and returns Decline -> CP releases $25 budget + Agent unlocks via Error PaymentReceipt!
	declineRes, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentToken:       cpCred1.Token,
		CheckoutJWT:        chkJWT,
		OpenCheckoutSDHash: ocSDHash,
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			return processor.AuthorizeDecision{
				Approved:         false,
				PaymentID:        "pay_decl_1",
				ErrorCode:        receipt.ErrCodeInvalidCredential,
				ErrorDescription: "gateway temporary decline",
			}, nil
		},
	})
	if err != nil || declineRes.Approved {
		t.Fatalf("expected declined SettleResult, got approved=%v err=%v", declineRes.Approved, err)
	}
	if _, err := cp.RecordPaymentReceipt(t.Context(), &mppPriv.PublicKey, declineRes.PaymentReceipt, nil); err != nil {
		t.Fatalf("CP RecordPaymentReceipt(Error): %v", err)
	}
	if _, _, err := agentSigner.RecordPaymentReceipt(t.Context(), payHandle, &mppPriv.PublicKey, declineRes.PaymentReceipt, nil); err != nil {
		t.Fatalf("Agent RecordPaymentReceipt(Error): %v", err)
	}

	// Step B: Retry succeeds end-to-end and passes full 5-step verify.VerifyDispute!
	now = now.Add(time.Minute)
	chkPres2, err := agentSigner.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  chkJWT,
		CheckoutHash: chkHash,
		Audience:     "https://fourrole.example",
		Nonce:        "n_4r_2",
	})
	if err != nil {
		t.Fatalf("SignClosedCheckout retry: %v", err)
	}
	payPres2, err := agentSigner.SignClosedPayment(t.Context(), payHandle, agent.SignPaymentInput{
		Payee:              mandate.Merchant{ID: "merch_4r", Name: "Four Role Store", Website: "https://fourrole.example"},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 2500},
		PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_card", Type: "card"},
		TransactionID:      chkHash,
		OpenCheckoutSDHash: ocSDHash,
		Audience:           "https://cp.example",
		Nonce:              "n_4r_2",
		PeriodKey:          "2026-07-10",
	})
	if err != nil {
		t.Fatalf("SignClosedPayment retry: %v", err)
	}
	cpCred2, _, err := cp.IssuePaymentCredential(t.Context(), provider.IssueCredentialRequest{
		PaymentMandateChain:      payPres2.ChainToken,
		ExpectedOpenCheckoutHash: ocSDHash,
	})
	if err != nil {
		t.Fatalf("IssuePaymentCredential retry: %v", err)
	}
	okRes, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentToken:       cpCred2.Token,
		CheckoutJWT:        chkJWT,
		OpenCheckoutSDHash: ocSDHash,
		MerchantPublicKey:  &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			if in.Amount.Amount != 2500 || in.Amount.Currency != "USD" {
				t.Fatalf("unexpected authorize input amount: %+v", in.Amount)
			}
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             "pay_ok_2",
				PSPConfirmationID:     "psp_ok_2",
				NetworkConfirmationID: "net_ok_2",
			}, nil
		},
	})
	if err != nil || !okRes.Approved {
		t.Fatalf("VerifyAndSettlePayment retry: approved=%v err=%v", okRes.Approved, err)
	}
	if _, err := cp.RecordPaymentReceipt(t.Context(), &mppPriv.PublicKey, okRes.PaymentReceipt, nil); err != nil {
		t.Fatalf("CP RecordPaymentReceipt(Success): %v", err)
	}
	if _, _, err := agentSigner.RecordPaymentReceipt(t.Context(), payHandle, &mppPriv.PublicKey, okRes.PaymentReceipt, nil); err != nil {
		t.Fatalf("Agent RecordPaymentReceipt(Success): %v", err)
	}
	chkOKRec, _ := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://fourrole.example", "ord_4r_2", chkPres2.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if _, _, err := agentSigner.RecordCheckoutReceipt(t.Context(), chkHandle, &merchPriv.PublicKey, chkOKRec, nil); err != nil {
		t.Fatalf("Agent RecordCheckoutReceipt(Success): %v", err)
	}

	ev, err := verify.VerifyDispute(t.Context(), verify.DisputeBundle{
		CheckoutMandateToken: chkPres2.ChainToken,
		CheckoutReceiptJWT:   chkOKRec,
		PaymentMandateToken:  payPres2.ChainToken,
		PaymentReceiptJWT:    okRes.PaymentReceipt,
	}, verify.DisputeVerifyOptions{
		ChainOptions: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			MerchantPublicKey:            &merchPriv.PublicKey,
			Clock:                        fixedClock,
			AllowMissingExpectedAudNonce: true,
		},
		ProcessorKey:               &mppPriv.PublicKey,
		HasPaymentReferenceInStore: cp.Store().HasReference,
	})
	if err != nil {
		t.Fatalf("VerifyDispute end-to-end: %v", err)
	}
	if ev.CheckoutReceipt.OrderID != "ord_4r_2" || ev.PaymentReceipt.PaymentID != "pay_ok_2" {
		t.Fatalf("unexpected dispute receipt IDs: %+v / %+v", ev.CheckoutReceipt, ev.PaymentReceipt)
	}
	if fanOutCount.Load() != 3 {
		t.Fatalf("expected 3 fan-out notifications (bad + decline + success), got %d", fanOutCount.Load())
	}
}
