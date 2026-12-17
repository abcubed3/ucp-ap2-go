package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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
