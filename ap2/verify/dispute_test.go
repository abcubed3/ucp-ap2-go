package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

type disputeFixture struct {
	now          time.Time
	userPriv     *ecdsa.PrivateKey
	agentPriv    *ecdsa.PrivateKey
	merchPriv    *ecdsa.PrivateKey
	procPriv     *ecdsa.PrivateKey
	roguePriv    *ecdsa.PrivateKey
	checkoutJSON map[string]any
	chkJWT       string
	chkHash      string
	direct       verify.DisputeBundle
	autonomous   verify.DisputeBundle
	baseOpts     verify.DisputeVerifyOptions
}

func buildDisputeFixture(t *testing.T) *disputeFixture {
	t.Helper()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	procPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	roguePriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	checkoutJSON := map[string]any{
		"id":       "chk_disp_1",
		"currency": "USD",
		"merchant": map[string]any{
			"id":      "merch_disp",
			"name":    "Dispute Merchant",
			"website": "https://merchant.example",
		},
		"totals": []map[string]any{{"type": "total", "amount": 5000}},
		"line_items": []map[string]any{
			{
				"item":     map[string]any{"id": "sku_a", "title": "Widget", "price": 5000},
				"quantity": 1,
			},
		},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutJSON, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}

	// Direct mandates + receipts.
	directChk, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("direct CheckoutMandate: %v", err)
	}
	directChkToken, err := vdc.IssueDirectCheckoutMandate(userPriv, directChk, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        "n_direct_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate: %v", err)
	}
	directChkRec, err := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://merchant.example", "ord_dir_1", directChkToken, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssueCheckoutSuccessReceipt direct: %v", err)
	}

	directPay, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_disp", Name: "Dispute Merchant", Website: "https://merchant.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 5000}).
		PaymentInstrument(mandate.PaymentInstrument{Type: "card", ID: "pm_1"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("direct PaymentMandate: %v", err)
	}
	directPayToken, err := vdc.IssueDirectPaymentMandate(userPriv, directPay, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://processor.example",
			Nonce:        "n_direct_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}
	directPayRec, err := receipt.IssuePaymentSuccessReceipt(procPriv, "https://processor.example", "pay_dir_1", "psp_1", "net_1", directPayToken, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssuePaymentSuccessReceipt direct: %v", err)
	}

	// Autonomous dSD-JWT chains + receipts.
	openChk, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_disp", Name: "Dispute Merchant", Website: "https://merchant.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_a", Title: "Widget", Price: 5000}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout Build: %v", err)
	}
	openChkToken, err := vdc.IssueOpenCheckoutMandateV2(userPriv, openChk, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	openChkSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkToken)

	closedChkChain, err := vdc.DelegateMandate(openChkToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n_auto_1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, directChk)
	if err != nil {
		t.Fatalf("DelegateMandate checkout: %v", err)
	}
	autoChkRec, err := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://merchant.example", "ord_auto_1", closedChkChain, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssueCheckoutSuccessReceipt auto: %v", err)
	}

	openPay, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{
			Currency: "USD",
			Max:      10000,
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	openPayToken, err := vdc.IssueOpenPaymentMandateV2(userPriv, openPay, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	closedPayChain, err := vdc.DelegateMandate(openPayToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://processor.example",
		Nonce:    "n_auto_1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, directPay)
	if err != nil {
		t.Fatalf("DelegateMandate payment: %v", err)
	}
	autoPayRec, err := receipt.IssuePaymentSuccessReceipt(procPriv, "https://processor.example", "pay_auto_1", "psp_2", "net_2", closedPayChain, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssuePaymentSuccessReceipt auto: %v", err)
	}

	return &disputeFixture{
		now:          now,
		userPriv:     userPriv,
		agentPriv:    agentPriv,
		merchPriv:    merchPriv,
		procPriv:     procPriv,
		roguePriv:    roguePriv,
		checkoutJSON: checkoutJSON,
		chkJWT:       chkJWT,
		chkHash:      chkHash,
		direct: verify.DisputeBundle{
			CheckoutMandateToken: directChkToken,
			CheckoutReceiptJWT:   directChkRec,
			PaymentMandateToken:  directPayToken,
			PaymentReceiptJWT:    directPayRec,
		},
		autonomous: verify.DisputeBundle{
			CheckoutMandateToken: closedChkChain,
			CheckoutReceiptJWT:   autoChkRec,
			PaymentMandateToken:  closedPayChain,
			PaymentReceiptJWT:    autoPayRec,
		},
		baseOpts: verify.DisputeVerifyOptions{
			ChainOptions: verify.ChainVerifyOptions{
				RootKey:                      &userPriv.PublicKey,
				MerchantPublicKey:            &merchPriv.PublicKey,
				Clock:                        fixedClock,
				AllowMissingExpectedAudNonce: true,
			},
			ProcessorKey: &procPriv.PublicKey,
		},
	}
}

func TestVerifyDispute_DirectAndAutonomousPass(t *testing.T) {
	t.Parallel()
	fix := buildDisputeFixture(t)

	evDirect, err := verify.VerifyDispute(t.Context(), fix.direct, fix.baseOpts)
	if err != nil {
		t.Fatalf("VerifyDispute direct failed: %v", err)
	}
	if evDirect.CheckoutReceipt.OrderID != "ord_dir_1" || evDirect.PaymentReceipt.PaymentID != "pay_dir_1" {
		t.Fatalf("unexpected direct receipt IDs: %+v / %+v", evDirect.CheckoutReceipt, evDirect.PaymentReceipt)
	}

	evAuto, err := verify.VerifyDispute(t.Context(), fix.autonomous, fix.baseOpts)
	if err != nil {
		t.Fatalf("VerifyDispute autonomous failed: %v", err)
	}
	if evAuto.CheckoutReceipt.OrderID != "ord_auto_1" || evAuto.PaymentReceipt.PaymentID != "pay_auto_1" {
		t.Fatalf("unexpected autonomous receipt IDs: %+v / %+v", evAuto.CheckoutReceipt, evAuto.PaymentReceipt)
	}
	if len(evAuto.Checkout.OpenMandates) != 1 || len(evAuto.Payment.OpenMandates) != 1 {
		t.Fatalf("expected 1 open mandate per chain, got %d / %d", len(evAuto.Checkout.OpenMandates), len(evAuto.Payment.OpenMandates))
	}
}

func TestVerifyDispute_StepAttributionMutations(t *testing.T) {
	t.Parallel()
	fix := buildDisputeFixture(t)

	assertStep := func(t *testing.T, err error, wantStep int, wantSentinel error) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected step %d error, got nil", wantStep)
		}
		var de *verify.DisputeError
		if !errors.As(err, &de) {
			t.Fatalf("expected *verify.DisputeError, got %T (%v)", err, err)
		}
		if de.Step != wantStep {
			t.Fatalf("expected Step=%d, got Step=%d (%v)", wantStep, de.Step, err)
		}
		if wantSentinel != nil && !errors.Is(err, wantSentinel) {
			t.Fatalf("expected sentinel %v, got %v", wantSentinel, err)
		}
	}

	t.Run("step_1_checkout_mandate_wrong_root_key", func(t *testing.T) {
		opts := fix.baseOpts
		opts.ChainOptions.RootKey = &fix.roguePriv.PublicKey
		_, err := verify.VerifyDispute(t.Context(), fix.autonomous, opts)
		assertStep(t, err, verify.DisputeStepCheckoutMandate, verify.ErrSignatureInvalid)
	})

	t.Run("step_2_tampered_checkout_jwt_merchant_signature", func(t *testing.T) {
		badJWT, badHash, err := vdc.SignCheckoutJWT(fix.roguePriv, fix.checkoutJSON, vdc.CheckoutJWTConfig{KeyID: "rogue"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		badClosed, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(badJWT).
			CheckoutHash(badHash).
			IssuedAt(fix.now.Unix()).
			ExpiresAt(fix.now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		userJWK, _ := vdc.JWKFromPublicKey(&fix.userPriv.PublicKey)
		tok, err := vdc.IssueDirectCheckoutMandate(fix.userPriv, badClosed, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: fix.userPriv,
				Audience:     "https://merchant.example",
				Nonce:        "n_step2",
				IssuedAt:     fix.now.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectCheckoutMandate: %v", err)
		}
		bundle := fix.direct
		bundle.CheckoutMandateToken = tok
		_, err = verify.VerifyDispute(t.Context(), bundle, fix.baseOpts)
		assertStep(t, err, verify.DisputeStepCheckoutJWT, verify.ErrSignatureInvalid)
	})

	t.Run("step_2_checkout_jwt_digest_mismatch", func(t *testing.T) {
		otherPayload := map[string]any{"id": "other", "currency": "USD", "totals": []map[string]any{{"type": "total", "amount": 5000}}}
		otherJWT, _, err := vdc.SignCheckoutJWT(fix.merchPriv, otherPayload, vdc.CheckoutJWTConfig{})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		badClosed, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(otherJWT).
			CheckoutHash(fix.chkHash). // mismatched hash!
			IssuedAt(fix.now.Unix()).
			ExpiresAt(fix.now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		userJWK, _ := vdc.JWKFromPublicKey(&fix.userPriv.PublicKey)
		tok, err := vdc.IssueDirectCheckoutMandate(fix.userPriv, badClosed, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: fix.userPriv,
				Audience:     "https://merchant.example",
				Nonce:        "n_step2b",
				IssuedAt:     fix.now.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectCheckoutMandate: %v", err)
		}
		bundle := fix.direct
		bundle.CheckoutMandateToken = tok
		_, err = verify.VerifyDispute(t.Context(), bundle, fix.baseOpts)
		assertStep(t, err, verify.DisputeStepCheckoutJWT, verify.ErrCheckoutDigestMismatch)
	})

	t.Run("step_3_rejection_error_checkout_receipt_rejected", func(t *testing.T) {
		rejRec, err := receipt.IssueCheckoutRejectionReceipt(fix.merchPriv, "https://merchant.example", receipt.ErrCodeUnresolvedConstraint, "rejected", fix.autonomous.CheckoutMandateToken, receipt.WithIssuedAt(fix.now.Unix()))
		if err != nil {
			t.Fatalf("IssueCheckoutRejectionReceipt: %v", err)
		}
		bundle := fix.autonomous
		bundle.CheckoutReceiptJWT = rejRec
		_, err = verify.VerifyDispute(t.Context(), bundle, fix.baseOpts)
		assertStep(t, err, verify.DisputeStepCheckoutReceipt, verify.ErrInvalidMandate)
	})

	t.Run("step_3_cross_session_checkout_receipt_swap", func(t *testing.T) {
		bundle := fix.autonomous
		bundle.CheckoutReceiptJWT = fix.direct.CheckoutReceiptJWT // valid merchant sig, wrong mandate ref!
		_, err := verify.VerifyDispute(t.Context(), bundle, fix.baseOpts)
		assertStep(t, err, verify.DisputeStepCheckoutReceipt, receipt.ErrMandateHashMismatch)
	})

	t.Run("step_4_payment_mandate_wrong_transaction_id_or_mode", func(t *testing.T) {
		bundle := fix.autonomous
		bundle.PaymentMandateToken = fix.direct.PaymentMandateToken // valid direct token, mismatches autonomous mode / open_checkout_sd_hash!
		_, err := verify.VerifyDispute(t.Context(), bundle, fix.baseOpts)
		assertStep(t, err, verify.DisputeStepPaymentMandate, nil)
	})

	t.Run("step_5_rejection_error_payment_receipt_rejected", func(t *testing.T) {
		rejPayRec, err := receipt.IssuePaymentRejectionReceipt(fix.procPriv, "https://processor.example", "pay_rej_1", receipt.ErrCodeInvalidCredential, "declined", fix.autonomous.PaymentMandateToken, receipt.WithIssuedAt(fix.now.Unix()))
		if err != nil {
			t.Fatalf("IssuePaymentRejectionReceipt: %v", err)
		}
		bundle := fix.autonomous
		bundle.PaymentReceiptJWT = rejPayRec
		_, err = verify.VerifyDispute(t.Context(), bundle, fix.baseOpts)
		assertStep(t, err, verify.DisputeStepPaymentReceipt, verify.ErrInvalidMandate)
	})

	t.Run("step_5_wrong_processor_signature", func(t *testing.T) {
		opts := fix.baseOpts
		opts.ProcessorKey = &fix.roguePriv.PublicKey
		_, err := verify.VerifyDispute(t.Context(), fix.direct, opts)
		assertStep(t, err, verify.DisputeStepPaymentReceipt, vdc.ErrSignatureInvalid)
	})
}
