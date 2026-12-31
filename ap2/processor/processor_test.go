package processor_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/processor"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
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

func TestProcessor_ResolveChainTokenErrorPriorityBeforeSignedRejection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sentinelTokenErr := errors.New("vault token lookup failed")

	var receiptIssued atomic.Bool
	mpp, err := processor.New(processor.Config{
		Issuer: "https://mpp.example",
		Signer: mppPriv,
		KeyID:  "mpp-1",
		Clock:  fixedClock,
		TokenResolver: func(_ context.Context, _ string) (string, error) {
			// Delay token resolution so checkout binding fails much faster,
			// confirming resolveChainToken error still takes priority without issuing a rejection receipt.
			time.Sleep(10 * time.Millisecond)
			return "", sentinelTokenErr
		},
		OnReceiptIssued: func(_ context.Context, _ *processor.SettleResult) {
			receiptIssued.Store(true)
		},
	})
	if err != nil {
		t.Fatalf("processor.New: %v", err)
	}

	res, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentToken: "opaque_tok_err",
		// Missing both CheckoutJWT and ExpectedCheckoutHash -> immediate ErrMissingCheckoutBinding.
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			t.Fatalf("authorizer must not be called")
			return processor.AuthorizeDecision{}, nil
		},
	})
	if !errors.Is(err, sentinelTokenErr) {
		t.Fatalf("expected sentinelTokenErr priority, got %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil SettleResult on resolveChainToken error, got %+v", res)
	}
	if receiptIssued.Load() {
		t.Fatalf("OnReceiptIssued must not fire when resolveChainToken fails")
	}
}

func TestProcessor_OpaqueTokenNonSHA256SDAlgRecomputesDigestOnly(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

	chkJWT, _, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_sha384",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_384", "name": "SHA384 Store", "website": "https://sha384.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 4200}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-384"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	chkHash384, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA384, chkJWT)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(sha-384): %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash384).
		Payee(mandate.Merchant{ID: "merch_384", Name: "SHA384 Store", Website: "https://sha384.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 4200}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_384", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	payChain384, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		CNF:                 userJWK,
		SDAlg:               vdc.HashAlgSHA384,
		SelectivelyDisclose: []string{"payment_amount"},
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://mpp.example",
			Nonce:        "n_sha384",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate(sha-384): %v", err)
	}

	var merchKeyCalls atomic.Int32
	mpp, err := processor.New(processor.Config{
		Issuer: "https://mpp.example",
		Signer: mppPriv,
		KeyID:  "mpp-1",
		Clock:  fixedClock,
		TokenResolver: func(_ context.Context, tok string) (string, error) {
			if tok != "opaque_sha384" {
				return "", errors.New("unknown token")
			}
			return payChain384, nil
		},
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("processor.New: %v", err)
	}

	res, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentToken:         "opaque_sha384",
		CheckoutJWT:          chkJWT,
		ExpectedCheckoutHash: chkHash384,
		MerchantKeyProvider: vdc.KeyProviderFunc(func(_ context.Context, _ vdc.JWSHeader, _ time.Time) (crypto.PublicKey, error) {
			merchKeyCalls.Add(1)
			return &merchPriv.PublicKey, nil
		}),
		Authorizer: func(_ context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			if in.TransactionID != chkHash384 {
				t.Fatalf("unexpected transaction_id: got %q, want %q", in.TransactionID, chkHash384)
			}
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             "pay_sha384_ok",
				PSPConfirmationID:     "psp_384",
				NetworkConfirmationID: "net_384",
			}, nil
		},
	})
	if err != nil || !res.Approved {
		t.Fatalf("VerifyAndSettlePayment(sha-384 opaque): approved=%v err=%v", res != nil && res.Approved, err)
	}
	if merchKeyCalls.Load() != 1 {
		t.Fatalf("expected MerchantKeyProvider to be called once, got %d", merchKeyCalls.Load())
	}
}

func TestProcessor_InlineChainNonSHA256AndCheckoutPayloadSinglePass(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

	checkoutPayload := []byte(`{"totals":[{"amount":4200,"type":"total"}],"currency":"USD","merchant":{"id":"merch_384","name":"SHA384 Store","website":"https://sha384.example"},"id":"chk_inline_384"}`)
	canonPayload, err := jcs.Canonicalize(checkoutPayload)
	if err != nil {
		t.Fatalf("jcs.Canonicalize: %v", err)
	}
	chkHash384, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA384, string(canonPayload))
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(sha-384): %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash384).
		Payee(mandate.Merchant{ID: "merch_384", Name: "SHA384 Store", Website: "https://sha384.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 4200}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_384", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	payChain384, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		CNF:                 userJWK,
		SDAlg:               vdc.HashAlgSHA384,
		SelectivelyDisclose: []string{"payment_amount"},
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://mpp.example",
			Nonce:        "n_inline_384",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate(sha-384): %v", err)
	}

	mpp, err := processor.New(processor.Config{
		Issuer: "https://mpp.example",
		Signer: mppPriv,
		KeyID:  "mpp-1",
		Clock:  fixedClock,
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("processor.New: %v", err)
	}

	res, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentMandateChain:  payChain384,
		ExpectedCheckoutHash: chkHash384,
		CheckoutPayload:      checkoutPayload,
		Authorizer: func(_ context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			if in.TransactionID != chkHash384 {
				t.Fatalf("unexpected transaction_id: got %q, want %q", in.TransactionID, chkHash384)
			}
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             "pay_inline_384",
				PSPConfirmationID:     "psp_inline_384",
				NetworkConfirmationID: "net_inline_384",
			}, nil
		},
	})
	if err != nil || !res.Approved {
		t.Fatalf("VerifyAndSettlePayment(inline sha-384): approved=%v err=%v", res != nil && res.Approved, err)
	}
	parsedRec, err := receipt.VerifyPaymentReceipt(&mppPriv.PublicKey, res.PaymentReceipt, res.ClosedReference)
	if err != nil {
		t.Fatalf("VerifyPaymentReceipt: %v", err)
	}
	if parsedRec.PaymentID != "pay_inline_384" || parsedRec.Reference != res.VerifiedPayment.ClosedPaymentReference {
		t.Fatalf("unexpected receipt: %+v", parsedRec)
	}
}

type spyRoleObserver struct {
	mu     sync.Mutex
	events []telemetry.RoleEvent
}

func (s *spyRoleObserver) OnVerify(context.Context, telemetry.VerifyEvent) {}

func (s *spyRoleObserver) StartRoleOp(ctx context.Context, _, _ string) (context.Context, func(telemetry.RoleEvent)) {
	return ctx, func(ev telemetry.RoleEvent) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.events = append(s.events, ev)
	}
}

func TestVerifyAndSettlePaymentDeclineTelemetry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	mppPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(mpp): %v", err)
	}

	checkoutJSON := map[string]any{
		"id":       "chk_decl_obs",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_obs", "name": "Observer Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutJSON, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_obs", Name: "Observer Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(PaymentMandate): %v", err)
	}
	payChain, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://mpp.example",
			Nonce:        "n_decl_obs",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	spy := &spyRoleObserver{}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slogObs := telemetry.NewSlogObserver(logger)

	mpp, err := processor.New(processor.Config{
		Issuer:   "https://mpp.example",
		Signer:   mppPriv,
		KeyID:    "mpp-1",
		Clock:    fixedClock,
		Observer: telemetry.NewMultiObserver(spy, slogObs),
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:                      &userPriv.PublicKey,
			AllowMissingExpectedAudNonce: true,
		},
	})
	if err != nil {
		t.Fatalf("processor.New: %v", err)
	}

	res, err := mpp.VerifyAndSettlePayment(t.Context(), processor.SettleRequest{
		PaymentMandateChain: payChain,
		CheckoutJWT:         chkJWT,
		MerchantPublicKey:   &merchPriv.PublicKey,
		Authorizer: func(_ context.Context, _ processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			return processor.AuthorizeDecision{
				Approved:         false,
				PaymentID:        "pay_decl_obs",
				ErrorCode:        receipt.ErrCodeInvalidCredential,
				ErrorDescription: "insufficient funds",
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("VerifyAndSettlePayment decline returned unexpected Go error: %v", err)
	}
	if res == nil || res.Approved || res.PaymentReceipt == "" {
		t.Fatalf("expected declined SettleResult with signed receipt, got %+v", res)
	}

	spy.mu.Lock()
	events := append([]telemetry.RoleEvent(nil), spy.events...)
	spy.mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("recorded role events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Outcome != telemetry.OutcomeFailure {
		t.Fatalf("RoleEvent.Outcome = %q, want %q", ev.Outcome, telemetry.OutcomeFailure)
	}
	if ev.ReceiptStatus != receipt.StatusError {
		t.Fatalf("RoleEvent.ReceiptStatus = %q, want %q", ev.ReceiptStatus, receipt.StatusError)
	}
	if ev.ErrCode != receipt.ErrCodeInvalidCredential {
		t.Fatalf("RoleEvent.ErrCode = %q, want %q", ev.ErrCode, receipt.ErrCodeInvalidCredential)
	}
	if ev.Err != nil {
		t.Fatalf("RoleEvent.Err = %v, want nil for business decline", ev.Err)
	}

	var logEntry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &logEntry); err != nil {
		t.Fatalf("Unmarshal slog JSON (%q): %v", logBuf.String(), err)
	}
	if logEntry["level"] != "ERROR" {
		t.Fatalf("slog level = %v, want ERROR", logEntry["level"])
	}
	if logEntry["outcome"] != telemetry.OutcomeFailure {
		t.Fatalf("slog outcome = %v, want %q", logEntry["outcome"], telemetry.OutcomeFailure)
	}
	if logEntry["receipt_status"] != receipt.StatusError {
		t.Fatalf("slog receipt_status = %v, want %q", logEntry["receipt_status"], receipt.StatusError)
	}
	if logEntry["err_code"] != receipt.ErrCodeInvalidCredential {
		t.Fatalf("slog err_code = %v, want %q", logEntry["err_code"], receipt.ErrCodeInvalidCredential)
	}
}
