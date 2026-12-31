package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/telemetry"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func TestMultiHopScopeWideningAndFullV2Flows(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	subAgentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	subAgentJWK, _ := vdc.JWKFromPublicKey(&subAgentPriv.PublicKey)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

	checkoutPayload := map[string]any{
		"id":       "chk_v2_1",
		"currency": "USD",
		"merchant": map[string]any{
			"id":      "merch_1",
			"name":    "Acme Store",
			"website": "https://acme.example",
		},
		"totals": []map[string]any{{"type": "total", "amount": 15000}},
		"line_items": []map[string]any{
			{
				"item":     map[string]any{"id": "sku_1", "title": "Widget", "price": 15000},
				"quantity": 1,
			},
		},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}

	// Build 2-hop OpenCheckout -> ClosedCheckout.
	ocRoot, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 15000}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout Build: %v", err)
	}
	ocToken, err := vdc.IssueOpenCheckoutMandateV2(userPriv, ocRoot, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	openCheckoutSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, ocToken)

	closedChk, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build: %v", err)
	}
	chkChain, err := vdc.DelegateMandate(ocToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://acme.example",
		Nonce:    "nonce-auto-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, closedChk)
	if err != nil {
		t.Fatalf("DelegateMandate(chk): %v", err)
	}

	// Build 3-hop OpenPayment(max=10000) -> OpenPayment(max=20000) -> ClosedPayment(amount=15000)
	// to prove sub-delegation scope widening MUST fail closed!
	opRootNarrow, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openCheckoutSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store"}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "pi_1", Type: "card"}}}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment(narrow) Build: %v", err)
	}
	opRootTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, opRootNarrow, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	opWidened, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": subAgentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openCheckoutSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 20000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(30 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment(widened) Build: %v", err)
	}
	opMidChain, err := vdc.DelegateMandate(opRootTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "agent://sub-agent",
		Nonce:    "nonce-sub",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, opWidened)
	if err != nil {
		t.Fatalf("DelegateMandate(mid): %v", err)
	}

	closedPay, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}).
		PaymentAmount(mandate.Amount{Amount: 15000, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pi_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	payWidenedChain, err := vdc.DelegateMandate(opMidChain, subAgentPriv, vdc.DelegateHopOptions{
		Audience: "https://acme.example",
		Nonce:    "nonce-auto-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, closedPay)
	if err != nil {
		t.Fatalf("DelegateMandate(closed pay): %v", err)
	}

	_, err = verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
		CheckoutMandateChain: chkChain,
		PaymentMandateChain:  payWidenedChain,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		Clock:             fixedClock,
		ExpectedAudience:  "https://acme.example",
		ExpectedNonce:     "nonce-auto-1",
	})
	if !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("scope-widening attack: got %v, want ErrUnresolvedConstraint", err)
	}

	// Now build a valid 3-hop narrowing chain: Open(max=20000) -> Open(max=16000) -> Closed(15000).
	opRootWide, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openCheckoutSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 20000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store"}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "pi_1", Type: "card"}}}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	opRootWideTok, _ := vdc.IssueOpenPaymentMandateV2(userPriv, opRootWide, vdc.MandateIssueOptions{})
	opMidNarrow, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": subAgentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openCheckoutSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 16000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(30 * time.Minute).Unix()).
		Build()
	opMidNarrowChain, _ := vdc.DelegateMandate(opRootWideTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "agent://sub-agent",
		Nonce:    "nonce-sub",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, opMidNarrow)
	payValidChain, _ := vdc.DelegateMandate(opMidNarrowChain, subAgentPriv, vdc.DelegateHopOptions{
		Audience: "https://acme.example",
		Nonce:    "nonce-auto-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, closedPay)

	summary, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
		CheckoutMandateChain: chkChain,
		PaymentMandateChain:  payValidChain,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		Clock:             fixedClock,
		ExpectedAudience:  "https://acme.example",
		ExpectedNonce:     "nonce-auto-1",
	})
	if err != nil {
		t.Fatalf("VerifyAutonomousV2Context(valid 3-hop): %v", err)
	}
	if summary.Checkout.ChainDepth != 2 || summary.Payment.ChainDepth != 3 {
		t.Fatalf("unexpected chain depths: chk=%d pay=%d", summary.Checkout.ChainDepth, summary.Payment.ChainDepth)
	}

	// Direct v0.2 flow verification.
	dirChk, _ := vdc.IssueDirectCheckoutMandate(userPriv, closedChk, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://acme.example",
			Nonce:        "nonce-dir-1",
			IssuedAt:     now.Unix(),
		},
	})
	dirPay, _ := vdc.IssueDirectPaymentMandate(userPriv, closedPay, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://acme.example",
			Nonce:        "nonce-dir-1",
			IssuedAt:     now.Unix(),
		},
	})
	dirSummary, err := verify.VerifyDirectV2Context(t.Context(), verify.DirectV2Input{
		CheckoutMandateToken: dirChk,
		PaymentMandateToken:  dirPay,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		Clock:             fixedClock,
		ExpectedAudience:  "https://acme.example",
		ExpectedNonce:     "nonce-dir-1",
	})
	if err != nil {
		t.Fatalf("VerifyDirectV2Context: %v", err)
	}
	if dirSummary.CheckoutHash != chkHash {
		t.Fatalf("CheckoutHash = %q, want %q", dirSummary.CheckoutHash, chkHash)
	}
}

func TestVerifyPaymentMandateChainOpenPaymentSDHashInvariantAcrossDisclosures(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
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

	merchA := mandate.Merchant{ID: "merch_a", Name: "Merchant A"}
	merchB := mandate.Merchant{ID: "merch_b", Name: "Merchant B"}
	inst := mandate.PaymentInstrument{ID: "pi_1", Type: "card"}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_hash_inv"}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{merchA, merchB}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{inst}}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandateV2 Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	parts := strings.Split(opTok, "~")
	// Expected format: <issuer_jwt>~<d1>~<d2>~<d3>~
	if len(parts) < 5 {
		t.Fatalf("expected at least 3 disclosures in opTok, got %d parts", len(parts))
	}
	issuerJWT := parts[0]
	expectedDigest, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, issuerJWT)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(issuerJWT): %v", err)
	}

	// Build reordered presentation by swapping the first two trailing disclosures.
	reorderedParts := append([]string(nil), parts...)
	reorderedParts[1], reorderedParts[2] = reorderedParts[2], reorderedParts[1]
	opTokReordered := strings.Join(reorderedParts, "~")

	// Build subsetted presentations disclosing only merchA+inst or only merchB+inst.
	var discMerchA, discMerchB, discInst string
	for _, d := range parts[1 : len(parts)-1] {
		raw, decErr := base64.RawURLEncoding.DecodeString(d)
		if decErr != nil {
			t.Fatalf("decode disclosure: %v", decErr)
		}
		s := string(raw)
		switch {
		case strings.Contains(s, `"merch_a"`):
			discMerchA = d
		case strings.Contains(s, `"merch_b"`):
			discMerchB = d
		case strings.Contains(s, `"pi_1"`):
			discInst = d
		}
	}
	if discMerchA == "" || discMerchB == "" || discInst == "" {
		t.Fatalf("failed to locate expected disclosures: merchA=%q merchB=%q inst=%q", discMerchA, discMerchB, discInst)
	}
	opTokSubsetA := strings.Join([]string{issuerJWT, discMerchA, discInst, ""}, "~")
	opTokSubsetB := strings.Join([]string{issuerJWT, discMerchB, discInst, ""}, "~")

	delegateAndVerify := func(t *testing.T, presentedOP string, payee mandate.Merchant, txnID, nonce string) *verify.VerifiedPaymentChain {
		t.Helper()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID(txnID).
			Payee(payee).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
			PaymentInstrument(inst).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build(%s): %v", txnID, err)
		}
		chain, err := vdc.DelegateMandate(presentedOP, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://cp.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}, pm)
		if err != nil {
			t.Fatalf("DelegateMandate(%s): %v", txnID, err)
		}
		v, err := verify.VerifyPaymentMandateChain(t.Context(), chain, verify.ChainVerifyOptions{
			RootKey:                  &userPriv.PublicKey,
			Clock:                    fixedClock,
			ExpectedAudience:         "https://cp.example",
			ExpectedNonce:            nonce,
			ExpectedOpenCheckoutHash: "open_chk_hash_inv",
		})
		if err != nil {
			t.Fatalf("VerifyPaymentMandateChain(%s): %v", txnID, err)
		}
		return v
	}

	vBase := delegateAndVerify(t, opTok, merchA, "txn_base", "nonce_base")
	vReordered := delegateAndVerify(t, opTokReordered, merchA, "txn_reordered", "nonce_reordered")
	vSubsetA := delegateAndVerify(t, opTokSubsetA, merchA, "txn_subset_a", "nonce_subset_a")
	vSubsetB := delegateAndVerify(t, opTokSubsetB, merchB, "txn_subset_b", "nonce_subset_b")

	for name, got := range map[string]string{
		"base":      vBase.OpenPaymentSDHash,
		"reordered": vReordered.OpenPaymentSDHash,
		"subsetA":   vSubsetA.OpenPaymentSDHash,
		"subsetB":   vSubsetB.OpenPaymentSDHash,
	} {
		if got != expectedDigest {
			t.Errorf("%s OpenPaymentSDHash = %q, want immutable issuer JWT digest %q", name, got, expectedDigest)
		}
	}
}

func TestVerifyCheckoutMandateChainRejectsWithheldAcceptableItemsDisclosures(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	// Issue a restricted OpenCheckoutMandate allowing only sku_good.
	ocRoot, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_good", Title: "Authorized Widget", Price: 1000}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout Build: %v", err)
	}
	ocToken, err := vdc.IssueOpenCheckoutMandateV2(userPriv, ocRoot, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}

	// Strip all acceptable_items disclosures by filtering for an unrelated SKU.
	redactedOC, err := vdc.SelectMinimalMandateDisclosures(ocToken, 0, vdc.MandateDisclosureFilter{
		MerchantID: "merch_1",
		SKUs:       []string{"sku_evil"},
	})
	if err != nil {
		t.Fatalf("SelectMinimalMandateDisclosures: %v", err)
	}

	// Checkout cart contains unauthorized sku_evil.
	evilPayload := map[string]any{
		"id":       "chk_evil_1",
		"currency": "USD",
		"merchant": map[string]any{
			"id":      "merch_1",
			"name":    "Acme Store",
			"website": "https://acme.example",
		},
		"totals": []map[string]any{{"type": "total", "amount": 1000}},
		"line_items": []map[string]any{
			{
				"item":     map[string]any{"id": "sku_evil", "title": "Unauthorized Item", "price": 1000},
				"quantity": 1,
			},
		},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, evilPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	closedChk, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build: %v", err)
	}
	chkChain, err := vdc.DelegateMandate(redactedOC, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://acme.example",
		Nonce:    "nonce-redact-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, closedChk)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	_, err = verify.VerifyCheckoutMandateChain(t.Context(), chkChain, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		Clock:             fixedClock,
		ExpectedAudience:  "https://acme.example",
		ExpectedNonce:     "nonce-redact-1",
	})
	if !errors.Is(err, verify.ErrUnresolvedConstraint) {
		t.Fatalf("VerifyCheckoutMandateChain with stripped acceptable_items: got %v, want ErrUnresolvedConstraint", err)
	}
}

func TestVerifyPairedV2_CheckoutErrorTakesPriorityOverPaymentError(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	roguePriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	opts := verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		MerchantPublicKey:            &merchPriv.PublicKey,
		Clock:                        fixedClock,
		AllowMissingExpectedAudNonce: true,
	}

	// Both checkout and payment are invalid, with checkout failing with a distinct sentinel
	// (ErrSignatureInvalid via rogue signer) while payment is syntactically malformed.
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_prio",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 1000}},
	}, vdc.CheckoutJWTConfig{KeyID: "m1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	closedChk, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build: %v", err)
	}
	badRootChkTok, err := vdc.IssueDirectCheckoutMandate(roguePriv, closedChk, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        "n_prio",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate: %v", err)
	}

	if _, err := verify.VerifyDirectV2Context(t.Context(), verify.DirectV2Input{
		CheckoutMandateToken: badRootChkTok,
		PaymentMandateToken:  "not-a-valid-token",
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyDirectV2Context: expected checkout ErrSignatureInvalid priority, got %v", err)
	}

	if _, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
		CheckoutMandateChain: badRootChkTok,
		PaymentMandateChain:  "not-a-valid-token",
	}, opts); !errors.Is(err, verify.ErrSignatureInvalid) {
		t.Fatalf("VerifyAutonomousV2Context: expected checkout ErrSignatureInvalid priority, got %v", err)
	}
}

type recordingVerifyObserver struct {
	mu     sync.Mutex
	events []telemetry.VerifyEvent
}

func (o *recordingVerifyObserver) OnVerify(_ context.Context, ev telemetry.VerifyEvent) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, ev)
}

func (o *recordingVerifyObserver) snapshot() []telemetry.VerifyEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]telemetry.VerifyEvent, len(o.events))
	copy(out, o.events)
	return out
}

func TestPaymentVerificationSessionStagedLifecycleAndSecurity(t *testing.T) {
	t.Parallel()

	// 1. Verify PaymentVerificationSession does not expose ClosedMandate or OpenMandates
	// fields or methods prior to Finalize succeeding.
	sessType := reflect.TypeFor[verify.PaymentVerificationSession]()
	for i := range sessType.NumField() {
		f := sessType.Field(i)
		if f.IsExported() {
			t.Fatalf("PaymentVerificationSession must not export field %q", f.Name)
		}
	}
	sessPtrType := reflect.TypeFor[*verify.PaymentVerificationSession]()
	for _, forbidden := range []string{"ClosedMandate", "OpenMandates", "VerifiedChain"} {
		if _, ok := sessPtrType.MethodByName(forbidden); ok {
			t.Fatalf("PaymentVerificationSession must not expose method %q before Finalize", forbidden)
		}
	}

	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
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

	// Build an autonomous chain with pre-set payee, budget, amount_range, recurrence, and custom constraint.
	const customConstraintType = "payment.custom_stage_check"
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(mandate.Merchant{ID: "merch_locked", Name: "Locked Store"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_stage"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 2500}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyDaily}).
		AddConstraint(mandate.RawConstraint{Type: customConstraintType, Raw: []byte(`{"type":"payment.custom_stage_check"}`)}).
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
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_stage_1").
		Payee(mandate.Merchant{ID: "merch_locked", Name: "Locked Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	chainTok, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_stage",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	baseOpts := verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		Clock:                        fixedClock,
		AllowMissingExpectedAudNonce: true,
	}

	// Stage 1 succeeds without evaluating unknown custom constraint yet.
	sess, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain: %v", err)
	}
	if sess.SDAlg() != vdc.HashAlgSHA256 || sess.OpenPaymentSDHash() == "" || sess.ClosedPaymentReference() == "" {
		t.Fatalf("unexpected session metadata: sdAlg=%q openHash=%q closedRef=%q", sess.SDAlg(), sess.OpenPaymentSDHash(), sess.ClosedPaymentReference())
	}
	if sess.BudgetKey() != sess.OpenPaymentSDHash() {
		t.Fatalf("BudgetKey = %q, want OpenPaymentSDHash %q", sess.BudgetKey(), sess.OpenPaymentSDHash())
	}

	// Finalize with default registry fails closed on unknown custom constraint and returns nil VerifiedPaymentChain.
	if got, err := sess.Finalize(verify.PaymentFinalizeOptions{
		ExpectedTransactionID:    "txn_stage_1",
		ExpectedOpenCheckoutHash: "open_chk_stage",
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) || got != nil {
		t.Fatalf("Finalize with unknown constraint: got (%v, %v), want (nil, ErrUnresolvedConstraint)", got, err)
	}

	// Finalize with custom registry enforces ExpectedTransactionID, budget usage, and custom constraint.
	reg := verify.DefaultConstraintRegistry()
	customCalls := 0
	reg.RegisterPaymentEvaluator(customConstraintType, func(_ mandate.Constraint, _ *mandate.PaymentMandate, _ string, _ *verify.MandateUsageContext) error {
		customCalls++
		return nil
	})

	sess2, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain 2: %v", err)
	}
	if got, err := sess2.Finalize(verify.PaymentFinalizeOptions{
		ExpectedTransactionID:    "wrong_txn",
		ExpectedOpenCheckoutHash: "open_chk_stage",
		Registry:                 reg,
	}); !errors.Is(err, verify.ErrPaymentBindingMismatch) || got != nil {
		t.Fatalf("Finalize wrong transaction_id: got (%v, %v), want (nil, ErrPaymentBindingMismatch)", got, err)
	}

	// Exceeded past spend fails closed with nil VerifiedPaymentChain.
	sess3, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain 3: %v", err)
	}
	if got, err := sess3.Finalize(verify.PaymentFinalizeOptions{
		ExpectedTransactionID:    "txn_stage_1",
		ExpectedOpenCheckoutHash: "open_chk_stage",
		Registry:                 reg,
		Usage: &verify.MandateUsageContext{
			PastSpend: 2000, // 2000 + 1500 > 2500 budget
			Now:       now,
		},
	}); !errors.Is(err, verify.ErrUnresolvedConstraint) || got != nil {
		t.Fatalf("Finalize exceeded budget: got (%v, %v), want (nil, ErrUnresolvedConstraint)", got, err)
	}

	// Valid Finalize succeeds and returns VerifiedPaymentChain.
	customCalls = 0
	sess4, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain 4: %v", err)
	}
	verified, err := sess4.Finalize(verify.PaymentFinalizeOptions{
		ExpectedTransactionID:    "txn_stage_1",
		ExpectedOpenCheckoutHash: "open_chk_stage",
		Registry:                 reg,
		Usage: &verify.MandateUsageContext{
			PastSpend: 500, // 500 + 1500 <= 2500
			Now:       now,
		},
	})
	if err != nil || verified == nil || verified.ClosedMandate == nil {
		t.Fatalf("Finalize valid: got (%v, %v)", verified, err)
	}
	if customCalls != 1 {
		t.Fatalf("expected custom constraint evaluator called once, got %d", customCalls)
	}

	// Aborted session refuses Finalize.
	sess5, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain 5: %v", err)
	}
	sess5.Abort(errors.New("aborted"))
	if got, err := sess5.Finalize(verify.PaymentFinalizeOptions{Registry: reg}); !errors.Is(err, verify.ErrInvalidMandate) || got != nil {
		t.Fatalf("Finalize after Abort: got (%v, %v), want (nil, ErrInvalidMandate)", got, err)
	}

	// Pre-set claim mutation (payee mismatch) fails in Finalize.
	pmMutated, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_stage_bad_payee").
		Payee(mandate.Merchant{ID: "merch_evil", Name: "Evil Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate mutated Build: %v", err)
	}
	chainMutated, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_mut",
		IssuedAt: now.Unix(),
	}, pmMutated)
	if err != nil {
		t.Fatalf("DelegateMandate mutated: %v", err)
	}
	sessMut, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainMutated, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain mutated: %v", err)
	}
	if got, err := sessMut.Finalize(verify.PaymentFinalizeOptions{
		ExpectedTransactionID:    "txn_stage_bad_payee",
		ExpectedOpenCheckoutHash: "open_chk_stage",
		Registry:                 reg,
	}); !errors.Is(err, verify.ErrPresetClaimMismatch) || got != nil {
		t.Fatalf("Finalize mutated preset claim: got (%v, %v), want (nil, ErrPresetClaimMismatch)", got, err)
	}

	// Recurrence co-presence invariant (recurrence without budget) fails in Finalize.
	opBadRec, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_bad_rec"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyDaily}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(24 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment bad recurrence Build: %v", err)
	}
	opBadRecTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, opBadRec, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2 bad rec: %v", err)
	}
	chainBadRec, err := vdc.DelegateMandate(opBadRecTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_bad_rec",
		IssuedAt: now.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate bad rec: %v", err)
	}
	sessBadRec, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainBadRec, baseOpts)
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain bad rec: %v", err)
	}
	if got, err := sessBadRec.Finalize(verify.PaymentFinalizeOptions{}); !errors.Is(err, verify.ErrUnresolvedConstraint) || got != nil {
		t.Fatalf("Finalize recurrence co-presence violation: got (%v, %v), want (nil, ErrUnresolvedConstraint)", got, err)
	}
}

func TestPaymentVerificationSessionTelemetrySingleEvent(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	cur := t0
	clk := func() time.Time { return cur }

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_tel"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(t0.Unix()).
		ExpiresAt(t0.Add(24 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("txn_tel").
		Payee(mandate.Merchant{ID: "merch_1", Name: "Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1000}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_1", Type: "card"}).
		IssuedAt(t0.Unix()).
		ExpiresAt(t0.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	chainTok, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://cp.example",
		Nonce:    "n_tel",
		IssuedAt: t0.Unix(),
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	// 1. Staged success: single event spanning both stages.
	obs := &recordingVerifyObserver{}
	sess, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		Clock:                        clk,
		AllowMissingExpectedAudNonce: true,
		Observer:                     obs,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain: %v", err)
	}
	if len(obs.snapshot()) != 0 {
		t.Fatalf("expected 0 events before Finalize, got %d", len(obs.snapshot()))
	}
	cur = t0.Add(15 * time.Millisecond)
	if _, err := sess.Finalize(verify.PaymentFinalizeOptions{
		ExpectedTransactionID:    "txn_tel",
		ExpectedOpenCheckoutHash: "open_chk_tel",
	}); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	evs := obs.snapshot()
	if len(evs) != 1 || evs[0].Outcome != telemetry.OutcomeSuccess || evs[0].Duration != 15*time.Millisecond || evs[0].VCT != mandate.VCTOpenPaymentMandate {
		t.Fatalf("unexpected staged success telemetry event: %+v", evs)
	}

	// 2. Staged failure on Finalize: single failure event with accurate duration and ErrCode.
	cur = t0
	obsFail := &recordingVerifyObserver{}
	sessFail, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		Clock:                        clk,
		AllowMissingExpectedAudNonce: true,
		Observer:                     obsFail,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain(fail): %v", err)
	}
	cur = t0.Add(7 * time.Millisecond)
	if _, err := sessFail.Finalize(verify.PaymentFinalizeOptions{ExpectedTransactionID: "wrong"}); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
		t.Fatalf("Finalize(fail): got %v, want ErrPaymentBindingMismatch", err)
	}
	evsFail := obsFail.snapshot()
	if len(evsFail) != 1 || evsFail[0].Outcome != telemetry.OutcomeFailure || evsFail[0].Duration != 7*time.Millisecond || evsFail[0].ErrCode != verify.ErrorCode(verify.ErrPaymentBindingMismatch) {
		t.Fatalf("unexpected staged failure telemetry event: %+v", evsFail)
	}

	// 3. Staged Abort: single failure event, idempotent on second Abort.
	cur = t0
	obsAbort := &recordingVerifyObserver{}
	sessAbort, err := verify.ParseAndVerifyPaymentChain(t.Context(), chainTok, verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		Clock:                        clk,
		AllowMissingExpectedAudNonce: true,
		Observer:                     obsAbort,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifyPaymentChain(abort): %v", err)
	}
	cur = t0.Add(5 * time.Millisecond)
	sessAbort.Abort(verify.ErrCheckoutDigestMismatch)
	sessAbort.Abort(verify.ErrCheckoutDigestMismatch)
	evsAbort := obsAbort.snapshot()
	if len(evsAbort) != 1 || evsAbort[0].Outcome != telemetry.OutcomeFailure || evsAbort[0].Duration != 5*time.Millisecond {
		t.Fatalf("unexpected staged abort telemetry event: %+v", evsAbort)
	}

	// 4. VerifyPaymentMandateChain wrapper emits exactly 1 event.
	cur = t0
	obsWrap := &recordingVerifyObserver{}
	if _, err := verify.VerifyPaymentMandateChain(t.Context(), chainTok, verify.ChainVerifyOptions{
		RootKey:                      &userPriv.PublicKey,
		Clock:                        clk,
		AllowMissingExpectedAudNonce: true,
		ExpectedTransactionID:        "txn_tel",
		ExpectedOpenCheckoutHash:     "open_chk_tel",
		Observer:                     obsWrap,
	}); err != nil {
		t.Fatalf("VerifyPaymentMandateChain: %v", err)
	}
	if len(obsWrap.snapshot()) != 1 {
		t.Fatalf("expected 1 event from VerifyPaymentMandateChain, got %d", len(obsWrap.snapshot()))
	}
}

func TestExtractCheckoutContextFromCanonical(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"totals":[{"amount":2500,"type":"total"}],"currency":"USD","id":"chk_1","merchant":{"name":"Store","id":"m1"}}`)
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatalf("jcs.Canonicalize: %v", err)
	}
	ctx, err := verify.ExtractCheckoutContextFromCanonical(canon)
	if err != nil {
		t.Fatalf("ExtractCheckoutContextFromCanonical: %v", err)
	}
	if !ctx.HasTotal || ctx.TotalAmount != 2500 || ctx.Currency != "USD" || ctx.ID != "chk_1" {
		t.Fatalf("unexpected CheckoutContext: %+v", ctx)
	}
	if _, err := verify.ExtractCheckoutContextFromCanonical(nil); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("expected ErrCheckoutDigestMismatch on empty canonical payload, got %v", err)
	}
}
