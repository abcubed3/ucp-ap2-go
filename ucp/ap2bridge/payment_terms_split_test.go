package ap2bridge_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func TestVerifyCompletionSplitPaymentAndDepositSchedules(t *testing.T) {
	t.Parallel()

	f := newAutonomousBridgeFixture(t, 5000)
	now := f.now
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	issueDirectPair := func(t *testing.T, chk *schema.Checkout, authAmount int64, _ string) (string, string) {
		t.Helper()
		if _, err := ap2bridge.SignCheckout(f.merchantPriv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
			t.Fatalf("SignCheckout: %v", err)
		}
		ccTok, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
			RawCheckout:       chk.WireJSON(),
			MerchantPublicKey: &f.merchantPriv.PublicKey,
			HolderSigner:      f.userPriv,
			Audience:          f.merchantID,
			Nonce:             chk.ID,
			IssuedAt:          nbf,
			ExpiresAt:         exp,
		})
		if err != nil {
			t.Fatalf("MintUCPCheckoutMandate: %v", err)
		}
		_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
		if err != nil {
			t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
		}
		cp, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: f.merchantID, Name: f.merchantID}).
			PaymentAmount(mandate.Amount{Amount: authAmount, Currency: chk.Currency}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "inst_split", Type: "tokenized_card"}).
			IssuedAt(nbf).
			ExpiresAt(exp).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		cpTok, err := vdc.IssueDirectPaymentMandate(f.userPriv, cp, vdc.MandateIssueOptions{
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: f.userPriv,
				Audience:     f.merchantID,
				Nonce:        chk.ID,
				IssuedAt:     nbf,
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectPaymentMandate: %v", err)
		}
		return ccTok, cpTok
	}

	t.Run("split payment instruments sum matches authorized total", func(t *testing.T) {
		chk := &schema.Checkout{
			ID:       "chk_split_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Grinder", Price: 10000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 10000}},
			}},
			Totals: []schema.Total{{Type: "total", Amount: 10000}},
		}
		ccVDC, cpVDC := issueDirectPair(t, chk, 10000, "split_ok")

		req := &schema.CompleteCheckoutRequest{
			Instruments: []schema.PaymentInstrument{
				{ID: "i1", HandlerID: "card", Type: "card", Token: "tok_part_1", Amount: &schema.Money{Amount: 6000, Currency: "USD"}},
				{ID: "i2", HandlerID: "gpay", Type: payment.HandlerGooglePay, Token: "tok_part_2", Amount: &schema.Money{Amount: 4000, Currency: "USD"}},
			},
		}
		if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: ccVDC,
			PaymentMandate:  cpVDC,
		}); err != nil {
			t.Fatalf("EncodeExtension: %v", err)
		}

		sum, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 f.userJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		})
		if err != nil {
			t.Fatalf("VerifyCompletion(split ok): %v", err)
		}
		if sum.Amount.Amount != 10000 {
			t.Fatalf("sum.Amount = %+v, want 10000 USD", sum.Amount)
		}

		// Sum mismatch must fail closed with ErrPaymentBindingMismatch.
		req.Instruments[1].Amount.Amount = 3500
		if _, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 f.userJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		}); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("VerifyCompletion(split mismatch) err = %v, want ErrPaymentBindingMismatch", err)
		}

		// Raw PAN in split instrument must fail closed with ErrRawPANDetected.
		req.Instruments[1].Amount.Amount = 4000
		req.Instruments[1].Token = "4111-1111-1111-1111"
		if _, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 f.userJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		}); !errors.Is(err, payment.ErrRawPANDetected) {
			t.Fatalf("VerifyCompletion(split raw PAN) err = %v, want ErrRawPANDetected", err)
		}
	})

	t.Run("deposit schedule binds due_now and prevents full commitment drift", func(t *testing.T) {
		depTerms := &schema.PaymentTerms{
			Mode:       "deposit",
			Deposit:    &schema.Money{Amount: 2000, Currency: "USD"},
			ScheduleID: "sched_dep",
		}
		chk := &schema.Checkout{
			ID:       "chk_dep_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Espresso Machine", Price: 10000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 10000}},
			}},
			Totals:  []schema.Total{{Type: "total", Amount: 10000}},
			Payment: &schema.PaymentBlock{Terms: depTerms},
		}
		ccVDC, cpVDC := issueDirectPair(t, chk, 2000, "dep_ok")
		req := &schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				ID:         "card_1",
				HandlerID:  "card",
				Type:       "card",
				Token:      "tok_ok",
				Amount:     &schema.Money{Amount: 2000, Currency: "USD"},
				ScheduleID: "sched_dep",
			},
		}
		_ = schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: ccVDC,
			PaymentMandate:  cpVDC,
		})

		// Succeeds when deposit (2000) and commitment (10000) both match.
		sum, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			ExpectedTotal:                 &mandate.Amount{Amount: 2000, Currency: "USD"},
			ExpectedCommitmentTotal:       &mandate.Amount{Amount: 10000, Currency: "USD"},
			PaymentTerms:                  depTerms,
			UserPublicKey:                 f.userJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		})
		if err != nil {
			t.Fatalf("VerifyCompletion(deposit ok): %v", err)
		}
		if sum.Amount.Amount != 2000 {
			t.Fatalf("sum.Amount = %d, want 2000", sum.Amount.Amount)
		}

		// Attack: mutated full order total ($1,000 instead of $100) while keeping $20 deposit
		// MUST fail closed against ExpectedCommitmentTotal.
		mutatedChk := *chk
		mutatedChk.Totals = []schema.Total{{Type: "total", Amount: 100000}}
		mutCC, mutCP := issueDirectPair(t, &mutatedChk, 2000, "dep_mutated")
		mutReq := &schema.CompleteCheckoutRequest{PaymentData: req.PaymentData}
		_ = schema.EncodeExtension(&mutReq.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: mutCC,
			PaymentMandate:  mutCP,
		})
		if _, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      &mutatedChk,
			CompleteRequest:               mutReq,
			ExpectedTotal:                 &mandate.Amount{Amount: 2000, Currency: "USD"},
			ExpectedCommitmentTotal:       &mandate.Amount{Amount: 10000, Currency: "USD"},
			PaymentTerms:                  depTerms,
			UserPublicKey:                 f.userJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
			t.Fatalf("VerifyCompletion(mutated commitment) err = %v, want ErrCheckoutDigestMismatch", err)
		}
	})

	t.Run("autonomous deposit cannot bypass open payment max_amount via small deposit", func(t *testing.T) {
		// OpenPaymentMandate cap in fixture is 5000 USD ($50).
		// Attempt a $100 (10000) order with a $10 (1000) deposit -> MUST fail with ErrBudgetExceeded!
		depTerms := &schema.PaymentTerms{
			Mode:    "deposit",
			Deposit: &schema.Money{Amount: 1000, Currency: "USD"},
		}
		chk := &schema.Checkout{
			ID:       "chk_auto_dep",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Coffee", Price: 10000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 10000}},
			}},
			Totals:  []schema.Total{{Type: "total", Amount: 10000}},
			Payment: &schema.PaymentBlock{Terms: depTerms},
		}
		if _, err := ap2bridge.SignCheckout(f.merchantPriv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
			t.Fatalf("SignCheckout: %v", err)
		}
		req := f.buildClosedCompletionForCheckout(t, chk, "jti_cc_ad", "jti_cp_ad", 1000, nbf, exp)
		req.PaymentData.Amount = &schema.Money{Amount: 1000, Currency: "USD"}

		_, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 f.userJWK,
			AgentPublicKey:                f.agentJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		})
		if !errors.Is(err, verify.ErrBudgetExceeded) {
			t.Fatalf("VerifyCompletion(autonomous deposit budget drift) err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("installment schedule authorization", func(t *testing.T) {
		instTerms := &schema.PaymentTerms{
			Mode: "installments",
			Installments: []schema.InstallmentMilestone{
				{ID: "ms_1", Sequence: 1, Amount: schema.Money{Amount: 2500, Currency: "USD"}, DueDate: "2026-09-01T00:00:00Z"},
				{ID: "ms_2", Sequence: 2, Amount: schema.Money{Amount: 2500, Currency: "USD"}, DueDate: "2026-10-01T00:00:00Z"},
			},
		}
		chk := &schema.Checkout{
			ID:       "chk_inst_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Coffee", Price: 5000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 5000}},
			}},
			Totals:  []schema.Total{{Type: "total", Amount: 5000}},
			Payment: &schema.PaymentBlock{Terms: instTerms},
		}
		ccVDC, cpVDC := issueDirectPair(t, chk, 2500, "inst_ok")
		req := &schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				HandlerID:  "card",
				Type:       "card",
				Token:      "tok_inst",
				Amount:     &schema.Money{Amount: 2500, Currency: "USD"},
				ScheduleID: "ms_1",
			},
		}
		_ = schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: ccVDC,
			PaymentMandate:  cpVDC,
		})

		sum, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
			CurrentSession:                f.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 f.userJWK,
			MerchantPublicKey:             &f.merchantPriv.PublicKey,
			ExpectedMerchantID:            f.merchantID,
			ExpectedAudience:              f.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
		})
		if err != nil {
			t.Fatalf("VerifyCompletion(installments ok): %v", err)
		}
		if sum.Amount.Amount != 2500 {
			t.Fatalf("sum.Amount = %d, want 2500", sum.Amount.Amount)
		}
	})
}

type stubDepositCheckoutService struct {
	chk           *schema.Checkout
	completeN     int
	requireAction bool
}

func (s *stubDepositCheckoutService) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	cp := *s.chk
	return &cp, nil
}

func (s *stubDepositCheckoutService) GetCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	cp := *s.chk
	return &cp, nil
}

func (s *stubDepositCheckoutService) UpdateCheckout(_ context.Context, _ string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	cp := *s.chk
	return &cp, nil
}

func (s *stubDepositCheckoutService) CompleteCheckout(_ context.Context, _ string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	s.completeN++
	cp := *s.chk
	if s.requireAction && s.completeN == 1 {
		cp.Status = "incomplete"
		return &cp, nil
	}
	cp.Status = "completed"
	cp.OrderID = "ord_dep_1"
	cp.Order = &schema.Order{
		ID:       "ord_dep_1",
		Status:   "confirmed",
		Currency: cp.Currency,
		Totals:   cp.Totals,
		Payment:  cp.Payment,
	}
	return &cp, nil
}

func (s *stubDepositCheckoutService) CancelCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	cp := *s.chk
	cp.Status = "canceled"
	return &cp, nil
}

func TestWrapCheckoutServiceDepositAndNonCompletedLeaseRelease(t *testing.T) {
	t.Parallel()

	f := newAutonomousBridgeFixture(t, 10000)
	now := f.now
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	depTerms := &schema.PaymentTerms{
		Mode:       "deposit",
		Deposit:    &schema.Money{Amount: 2000, Currency: "USD"},
		ScheduleID: "sched_dep_mw",
	}
	svc := &stubDepositCheckoutService{
		requireAction: true,
		chk: &schema.Checkout{
			ID:       "chk_mw_dep",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "SKU-1", Title: "Roaster", Price: 8000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 8000}},
			}},
			Totals:  []schema.Total{{Type: "total", Amount: 8000}},
			Payment: &schema.PaymentBlock{Terms: depTerms},
		},
	}

	store := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, func() time.Time { return now })
	wrapped, err := ap2bridge.WrapCheckoutService(svc, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                f.merchantPriv,
		MerchantKeyID:                 "merch-1",
		ExpectedMerchantID:            f.merchantID,
		ExpectedAudience:              f.merchantID,
		CheckoutSessionStore:          store,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return f.userJWK, f.agentJWK, nil
		},
		VerifyOptions: verify.ChainVerifyOptions{Clock: func() time.Time { return now }},
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}

	ctx := transport.ContextWithCall(t.Context(), &transport.CallContext{
		Session: f.session,
	})
	created, err := wrapped.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}

	rec, found, err := store.Get(ctx, transport.SessionKey{MerchantID: f.merchantID, CheckoutID: created.ID})
	if err != nil || !found {
		t.Fatalf("store.Get = (%+v, %v, %v)", rec, found, err)
	}
	if rec.TotalAmount != 8000 || rec.AuthorizedAmount != 2000 || rec.PaymentMode != "deposit" {
		t.Fatalf("unexpected session record amounts: total=%d auth=%d mode=%q", rec.TotalAmount, rec.AuthorizedAmount, rec.PaymentMode)
	}

	req := f.buildClosedCompletionForCheckout(t, created, "jti_cc_mw_dep", "jti_cp_mw_dep", 2000, nbf, exp)
	req.PaymentData = nil
	req.Instruments = []schema.PaymentInstrument{
		{ID: "i1", HandlerID: "card", Type: "card", Token: "tok_a", Amount: &schema.Money{Amount: 1200, Currency: "USD"}, ScheduleID: "sched_dep_mw"},
		{ID: "i2", HandlerID: "gpay", Type: payment.HandlerGooglePay, Token: "tok_b", Amount: &schema.Money{Amount: 800, Currency: "USD"}, ScheduleID: "sched_dep_mw"},
	}

	// Turn 1: service returns incomplete; lease must be released and session preserved!
	inc, err := wrapped.CompleteCheckout(ctx, created.ID, req)
	if err != nil || inc.Status != "incomplete" {
		t.Fatalf("CompleteCheckout(incomplete) = (%+v, %v)", inc, err)
	}

	// Turn 2: retry using the SAME mandate JTI succeeds (not burned on incomplete attempt!).
	done, err := wrapped.CompleteCheckout(ctx, created.ID, req)
	if err != nil || done.Status != "completed" {
		t.Fatalf("CompleteCheckout(retry) = (%+v, %v)", done, err)
	}
}
