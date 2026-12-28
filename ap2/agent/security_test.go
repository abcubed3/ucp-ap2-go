package agent_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/agent"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func TestMemoryMandateStoreSecurityHardening(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)

	store := agent.NewMemoryMandateStore()
	id, err := store.Register(ctx, agent.StoredMandate{
		Kind:      agent.KindOpenPayment,
		RawToken:  "hdr.pay.sig~",
		OneShot:   false,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Negative amount rejected.
	if _, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: -1}, ""); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle for negative amount, got %v", err)
	}

	leaseID, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: math.MaxInt64 - 10}, "")
	if err != nil {
		t.Fatalf("AcquireSignLease: %v", err)
	}
	if err := store.AttachLeaseReference(ctx, id, leaseID, "secret_ref_alpha"); err != nil {
		t.Fatalf("AttachLeaseReference: %v", err)
	}
	// Overwriting an already-attached ClosedReference must fail closed.
	if err := store.AttachLeaseReference(ctx, id, leaseID, "secret_ref_beta"); !errors.Is(err, agent.ErrLeaseMismatch) {
		t.Fatalf("expected ErrLeaseMismatch on reference overwrite, got %v", err)
	}
	// Idempotent re-attach of the same ClosedReference succeeds.
	if err := store.AttachLeaseReference(ctx, id, leaseID, "secret_ref_alpha"); err != nil {
		t.Fatalf("idempotent AttachLeaseReference: %v", err)
	}
	// ReleaseLeaseOnSignError must NOT unlock an attached lease.
	if err := store.ReleaseLeaseOnSignError(ctx, id, leaseID); !errors.Is(err, agent.ErrLeaseMismatch) {
		t.Fatalf("expected ErrLeaseMismatch releasing attached lease, got %v", err)
	}
	// Mismatched RecordReceipt error must NOT leak the active ClosedReference digest.
	err = store.RecordReceipt(ctx, id, false, "wrong_ref", now)
	if !errors.Is(err, agent.ErrLeaseMismatch) {
		t.Fatalf("expected ErrLeaseMismatch, got %v", err)
	}
	if strings.Contains(err.Error(), "secret_ref_alpha") {
		t.Fatalf("RecordReceipt error leaked expected ClosedReference: %v", err)
	}

	// Success commits MaxInt64-10.
	if err := store.RecordReceipt(ctx, id, true, "secret_ref_alpha", now); err != nil {
		t.Fatalf("RecordReceipt(success 1): %v", err)
	}
	// Currency mismatch rejected.
	if _, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "EUR", Amount: 100}, ""); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle on currency mismatch, got %v", err)
	}
	// PastSpend must saturate at math.MaxInt64 instead of overflowing negative.
	lease2, err := store.AcquireSignLease(ctx, id, now, mandate.Amount{Currency: "USD", Amount: 100}, "")
	if err != nil {
		t.Fatalf("AcquireSignLease 2: %v", err)
	}
	if err := store.AttachLeaseReference(ctx, id, lease2, "secret_ref_2"); err != nil {
		t.Fatalf("AttachLeaseReference 2: %v", err)
	}
	if err := store.RecordReceipt(ctx, id, true, "secret_ref_2", now); err != nil {
		t.Fatalf("RecordReceipt(success 2): %v", err)
	}
	got, err := store.Get(ctx, id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Usage.PastSpend != math.MaxInt64 {
		t.Fatalf("expected PastSpend saturated at MaxInt64, got %d", got.Usage.PastSpend)
	}

	// Mutating returned OpenCheckout/OpenPayment pointer copy does not affect store.
	chkID, err := store.Register(ctx, agent.StoredMandate{
		Kind:         agent.KindOpenCheckout,
		RawToken:     "hdr.chk.sig~",
		OpenCheckout: &mandate.OpenCheckoutMandate{VCT: mandate.VCTOpenCheckoutMandate},
		ExpiresAt:    now.Add(time.Hour),
		CreatedAt:    now,
	})
	if err != nil {
		t.Fatalf("Register checkout: %v", err)
	}
	copy1, err := store.Get(ctx, chkID)
	if err != nil {
		t.Fatalf("Get checkout: %v", err)
	}
	copy1.OpenCheckout.VCT = "mutated"
	copy2, err := store.Get(ctx, chkID)
	if err != nil {
		t.Fatalf("Get checkout 2: %v", err)
	}
	if copy2.OpenCheckout.VCT != mandate.VCTOpenCheckoutMandate {
		t.Fatalf("store OpenCheckout mutated via Get copy: %q", copy2.OpenCheckout.VCT)
	}
}

func TestMandateSignerPayloadMismatchExpiryCapAndKindConfusion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proc): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-sec",
		Clock:  fixedClock,
	})
	if err != nil {
		t.Fatalf("NewMandateSigner: %v", err)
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
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout Build: %v", err)
	}
	ocTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	chkHandle, err := signer.RegisterOpenCheckout(ctx, ocTok)
	if err != nil {
		t.Fatalf("RegisterOpenCheckout: %v", err)
	}

	// 1. Benign CheckoutPayload paired with tampered CheckoutJWT must fail closed.
	benignPayload := []byte(`{"id":"chk_ok","currency":"USD","merchant":{"id":"merch_1","name":"Acme","website":"https://acme.example"},"totals":[{"type":"total","amount":1500}],"line_items":[{"item":{"id":"sku_ok","title":"Widget","price":1500},"quantity":1}]}`)
	evilJWT, evilHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_evil",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_1", "name": "Acme", "website": "https://acme.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 99999}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_evil", "title": "Evil", "price": 99999}, "quantity": 1},
		},
	}, vdc.CheckoutJWTConfig{})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(evil): %v", err)
	}
	if _, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:     evilJWT,
		CheckoutHash:    evilHash,
		CheckoutPayload: benignPayload,
		Audience:        "https://acme.example",
		Nonce:           "n_1",
	}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("expected ErrCheckoutDigestMismatch for payload/JWT mismatch, got %v", err)
	}

	// 2. Mismatched CheckoutHash vs CheckoutJWT must fail closed.
	okJWT, _, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_ok",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_1", "name": "Acme", "website": "https://acme.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_ok", "title": "Widget", "price": 1500}, "quantity": 1},
		},
	}, vdc.CheckoutJWTConfig{})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(ok): %v", err)
	}
	if _, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:  okJWT,
		CheckoutHash: "tampered_hash",
		Audience:     "https://acme.example",
		Nonce:        "n_2",
	}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("expected ErrCheckoutDigestMismatch for tampered hash, got %v", err)
	}

	// 2b. CheckoutPayload with top-level "ap2" matching checkout_jwt (excluding "ap2") succeeds,
	// while any difference outside top-level "ap2" still fails closed.
	wireWithAP2 := []byte(`{"id":"chk_ok","currency":"USD","merchant":{"id":"merch_1","name":"Acme","website":"https://acme.example"},"totals":[{"type":"total","amount":1500}],"line_items":[{"item":{"id":"sku_ok","title":"Widget","price":1500},"quantity":1}],"ap2":{"merchant_authorization":"detached.sig"}}`)
	tamperedWithAP2 := []byte(`{"id":"chk_ok","currency":"USD","merchant":{"id":"merch_1","name":"Acme","website":"https://acme.example"},"totals":[{"type":"total","amount":1500}],"line_items":[{"item":{"id":"sku_evil","title":"Widget","price":1500},"quantity":1}],"ap2":{"merchant_authorization":"detached.sig"}}`)
	if _, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:     okJWT,
		CheckoutPayload: tamperedWithAP2,
		Audience:        "https://acme.example",
		Nonce:           "n_2b_bad",
	}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("expected ErrCheckoutDigestMismatch for tampered item with ap2 block, got %v", err)
	}
	wirePres, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:     okJWT,
		CheckoutPayload: wireWithAP2,
		Audience:        "https://acme.example",
		Nonce:           "n_2b_ok",
	})
	if err != nil {
		t.Fatalf("expected CheckoutPayload with matching top-level ap2 block to succeed, got %v", err)
	}
	okRej, err := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://acme.example", receipt.ErrCodeInvalidCredential, "unlock", wirePres.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssueCheckoutRejectionReceipt: %v", err)
	}
	if _, _, err := signer.RecordCheckoutReceipt(ctx, chkHandle, &merchPriv.PublicKey, okRej, nil); err != nil {
		t.Fatalf("RecordCheckoutReceipt: %v", err)
	}

	// 3. Cross-kind receipt confusion must fail closed.
	chkPres, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT: okJWT,
		Audience:    "https://acme.example",
		Nonce:       "n_3",
	})
	if err != nil {
		t.Fatalf("SignClosedCheckout: %v", err)
	}
	payRej, err := receipt.IssuePaymentRejectionReceipt(procPriv, "https://proc.example", "pay_1", receipt.ErrCodeInvalidCredential, "wrong kind", chkPres.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssuePaymentRejectionReceipt: %v", err)
	}
	if _, _, err := signer.RecordPaymentReceipt(ctx, chkHandle, &procPriv.PublicKey, payRej, nil); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle applying payment receipt to checkout handle, got %v", err)
	}

	// 4. OpenPayment ClosedExpiresAt beyond parent ExpiresAt must be capped.
	parentExp := now.Add(30 * time.Minute).Unix()
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_hash"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(parentExp).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	payHandle, err := signer.RegisterOpenPayment(ctx, opTok)
	if err != nil {
		t.Fatalf("RegisterOpenPayment: %v", err)
	}
	payPres, err := signer.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
		Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1000},
		PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
		TransactionID:      "txn_cap",
		OpenCheckoutSDHash: "oc_hash",
		Audience:           "https://proc.example",
		Nonce:              "n_cap",
		ClosedExpiresAt:    now.Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignClosedPayment: %v", err)
	}
	verified, err := verify.VerifyPaymentMandateChain(ctx, payPres.ChainToken, verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		ExpectedOpenCheckoutHash:     "oc_hash",
		Clock:                        fixedClock,
		AllowMissingExpectedAudNonce: true,
	})
	if err != nil {
		t.Fatalf("VerifyPaymentMandateChain: %v", err)
	}
	if verified.ClosedMandate.EXP > parentExp {
		t.Fatalf("ClosedPayment EXP %d exceeded parent OpenPayment EXP %d", verified.ClosedMandate.EXP, parentExp)
	}

	// Checkout receipt on payment handle must fail closed.
	chkRej, err := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://acme.example", receipt.ErrCodeInvalidCredential, "wrong kind", payPres.ChainToken, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		t.Fatalf("IssueCheckoutRejectionReceipt: %v", err)
	}
	if _, _, err := signer.RecordCheckoutReceipt(ctx, payHandle, &merchPriv.PublicKey, chkRej, nil); !errors.Is(err, agent.ErrInvalidHandle) {
		t.Fatalf("expected ErrInvalidHandle applying checkout receipt to payment handle, got %v", err)
	}
}

func TestMandateSignerConcurrentBudgetRace(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-race",
		Clock:  fixedClock,
	})
	if err != nil {
		t.Fatalf("NewMandateSigner: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_race"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 1000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 1000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand}).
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
	payHandle, err := signer.RegisterOpenPayment(ctx, opTok)
	if err != nil {
		t.Fatalf("RegisterOpenPayment: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	wins := make(chan *agent.SignedPresentation, workers)
	for range workers {
		go func() {
			defer wg.Done()
			pres, err := signer.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
				Payee:              mandate.Merchant{ID: "merch_1", Name: "Acme"},
				PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 1000},
				PaymentInstrument:  mandate.PaymentInstrument{ID: "pm_1", Type: "card"},
				TransactionID:      "txn_race",
				OpenCheckoutSDHash: "oc_race",
				Audience:           "https://proc.example",
				Nonce:              "n_race",
			})
			if err == nil {
				wins <- pres
			}
		}()
	}
	wg.Wait()
	close(wins)
	if len(wins) != 1 {
		t.Fatalf("expected exactly 1 winning concurrent SignClosedPayment, got %d", len(wins))
	}
}
