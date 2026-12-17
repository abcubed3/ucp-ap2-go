package agent_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/agent"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

type spySigner struct {
	inner     crypto.Signer
	signCalls int
}

func (s *spySigner) Public() crypto.PublicKey { return s.inner.Public() }
func (s *spySigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signCalls++
	return s.inner.Sign(rng, digest, opts)
}

func TestMandateSignerConstraintGuardDoubleSpendLockAndEscalation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentRawPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentSpy := &spySigner{inner: agentRawPriv}
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	procPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	roguePriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentRawPriv.PublicKey)

	var events []agent.AutonomousExecutionEvent
	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentSpy,
		Clock:  fixedClock,
		MaxTTL: 2 * time.Hour,
		OnAutonomousExecution: func(ev agent.AutonomousExecutionEvent) {
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewMandateSigner: %v", err)
	}

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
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
		ExpiresAt(now.Add(4 * time.Hour).Unix()).
		Build()
	ocTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	ocSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, ocTok)

	chkHandle, err := signer.RegisterOpenCheckout(t.Context(), ocTok)
	if err != nil {
		t.Fatalf("RegisterOpenCheckout: %v", err)
	}

	// Verify MaxTTL capped Expiry (2h instead of 4h).
	storedChk, _ := signer.Store().Get(t.Context(), chkHandle)
	if !storedChk.ExpiresAt.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("expected capped ExpiresAt %v, got %v", now.Add(2*time.Hour), storedChk.ExpiresAt)
	}

	// 1. Disallowed SKU must return *EscalationRequiredError WITHOUT invoking agent_sk.Sign or locking handle.
	badPayload := map[string]any{
		"id":       "chk_bad",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_1", "name": "Acme", "website": "https://acme.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 9999}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_bad", "title": "Rogue", "price": 9999}, "quantity": 1},
		},
	}
	badJWT, badHash, _ := vdc.SignCheckoutJWT(merchPriv, badPayload, vdc.CheckoutJWTConfig{})
	_, err = signer.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  badJWT,
		CheckoutHash: badHash,
		Audience:     "https://acme.example",
		Nonce:        "n_1",
	})
	var escErr *agent.EscalationRequiredError
	if !errors.As(err, &escErr) || !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("expected *EscalationRequiredError wrapping ErrUnresolvedConstraint, got %v", err)
	}
	if escErr.Action == nil || escErr.Action.SuggestedDirectCheckout == nil {
		t.Fatalf("expected populated Direct EscalationAction")
	}
	if agentSpy.signCalls != 0 {
		t.Fatalf("agent_sk.Sign must NOT be called when constraints fail (calls=%d)", agentSpy.signCalls)
	}

	// 2. Compliant checkout succeeds, acquires in-flight lock, and blocks overlapping sign attempts.
	okPayload := map[string]any{
		"id":       "chk_ok",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_1", "name": "Acme", "website": "https://acme.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_ok", "title": "Widget", "price": 1500}, "quantity": 1},
		},
	}
	okJWT, okHash, _ := vdc.SignCheckoutJWT(merchPriv, okPayload, vdc.CheckoutJWTConfig{})
	pres1, err := signer.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  okJWT,
		CheckoutHash: okHash,
		Audience:     "https://acme.example",
		Nonce:        "n_2",
	})
	if err != nil {
		t.Fatalf("SignClosedCheckout: %v", err)
	}
	if agentSpy.signCalls != 1 || len(events) != 1 {
		t.Fatalf("expected 1 sign call and 1 execution event, got sign=%d events=%d", agentSpy.signCalls, len(events))
	}

	// Second concurrent sign on same handle MUST fail with ErrDoubleSpendBlocked.
	_, err = signer.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  okJWT,
		CheckoutHash: okHash,
		Audience:     "https://acme.example",
		Nonce:        "n_3",
	})
	if !errors.Is(err, agent.ErrDoubleSpendBlocked) {
		t.Fatalf("expected ErrDoubleSpendBlocked while in-flight, got %v", err)
	}

	// 3. Forged Rejection Receipt signed by rogue key CANNOT unlock handle!
	forgedRej, _ := receipt.IssueCheckoutRejectionReceipt(roguePriv, "https://acme.example", receipt.ErrCodeUnresolvedConstraint, "forged", pres1.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if _, _, err := signer.RecordCheckoutReceipt(t.Context(), chkHandle, &merchPriv.PublicKey, forgedRej, nil); err == nil {
		t.Fatalf("expected forged rejection receipt to fail verification")
	}

	// Wrong reference Rejection Receipt signed by legitimate merchant CANNOT unlock handle!
	wrongRefRej, _ := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://acme.example", receipt.ErrCodeUnresolvedConstraint, "other session", ocTok, receipt.WithIssuedAt(now.Unix()))
	if _, _, err := signer.RecordCheckoutReceipt(t.Context(), chkHandle, &merchPriv.PublicKey, wrongRefRej, nil); !errors.Is(err, agent.ErrLeaseMismatch) {
		t.Fatalf("expected ErrLeaseMismatch for wrong reference rejection, got %v", err)
	}

	// Legitimate Rejection Receipt with matching reference unlocks handle AND surfaces EscalationAction.
	validRej, _ := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://acme.example", receipt.ErrCodeUnresolvedConstraint, "stock changed", pres1.ChainToken, receipt.WithIssuedAt(now.Unix()))
	_, escAction, err := signer.RecordCheckoutReceipt(t.Context(), chkHandle, &merchPriv.PublicKey, validRej, nil)
	if err != nil {
		t.Fatalf("RecordCheckoutReceipt valid rejection: %v", err)
	}
	if escAction == nil || escAction.ErrorCode != receipt.ErrCodeUnresolvedConstraint {
		t.Fatalf("expected unresolved_constraint EscalationAction, got %+v", escAction)
	}

	// Retry signing now succeeds and settles via Success receipt -> Exhausted.
	pres2, err := signer.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  okJWT,
		CheckoutHash: okHash,
		Audience:     "https://acme.example",
		Nonce:        "n_4",
	})
	if err != nil {
		t.Fatalf("retry SignClosedCheckout: %v", err)
	}
	okRec, _ := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://acme.example", "ord_1", pres2.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if _, _, err := signer.RecordCheckoutReceipt(t.Context(), chkHandle, &merchPriv.PublicKey, okRec, nil); err != nil {
		t.Fatalf("RecordCheckoutReceipt success: %v", err)
	}
	_, err = signer.SignClosedCheckout(t.Context(), chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  okJWT,
		CheckoutHash: okHash,
		Audience:     "https://acme.example",
		Nonce:        "n_5",
	})
	if !errors.Is(err, agent.ErrHandleExhausted) {
		t.Fatalf("expected ErrHandleExhausted on one-shot handle after Success receipt, got %v", err)
	}

	// 4. Recurring OpenPayment handle accumulates budget and checks recurrence window!
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: ocSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 2500}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyDaily, MaxOccurrences: ptrInt64(2)}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(72 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, _ := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	payHandle, err := signer.RegisterOpenPayment(t.Context(), opTok)
	if err != nil {
		t.Fatalf("RegisterOpenPayment: %v", err)
	}
	payPres, err := signer.SignClosedPayment(t.Context(), payHandle, agent.SignPaymentInput{
		Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme", Website: "https://acme.example"},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1500},
		PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
		TransactionID:      okHash,
		OpenCheckoutSDHash: ocSDHash,
		Audience:           "https://processor.example",
		Nonce:              "n_pay_1",
		PeriodKey:          "2026-07-05",
	})
	if err != nil {
		t.Fatalf("SignClosedPayment: %v", err)
	}
	payRec, _ := receipt.IssuePaymentSuccessReceipt(procPriv, "https://processor.example", "pay_1", "psp_1", "net_1", payPres.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if _, _, err := signer.RecordPaymentReceipt(t.Context(), payHandle, &procPriv.PublicKey, payRec, nil); err != nil {
		t.Fatalf("RecordPaymentReceipt: %v", err)
	}

	// Attempting another $15.00 payment (total $30.00 > $25.00 cumulative budget!) fails BEFORE signing even once next day.
	_, err = signer.SignClosedPayment(t.Context(), payHandle, agent.SignPaymentInput{
		Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme", Website: "https://acme.example"},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1500},
		PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
		TransactionID:      okHash,
		OpenCheckoutSDHash: ocSDHash,
		Audience:           "https://processor.example",
		Nonce:              "n_pay_2",
		PeriodKey:          "2026-07-06",
	})
	var escPay *agent.EscalationRequiredError
	if !errors.As(err, &escPay) || !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("expected *EscalationRequiredError wrapping ErrUnresolvedConstraint on cumulative budget, got %v", err)
	}
}

func ptrInt64(v int64) *int64 { return &v }
