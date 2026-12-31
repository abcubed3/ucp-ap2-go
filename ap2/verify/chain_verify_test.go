package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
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
