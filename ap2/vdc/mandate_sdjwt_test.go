package vdc_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestCheckoutJWT_SigningAndEdDSAEntropy(t *testing.T) {
	t.Parallel()

	merchEC, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, merchEd, _ := ed25519.GenerateKey(rand.Reader)

	// 1. Default ECDSA signing works even with short checkout IDs.
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchEC, map[string]any{
		"id":       "chk_1",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 19900}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(ECDSA): %v", err)
	}
	if _, err := vdc.VerifyCheckoutJWT(&merchEC.PublicKey, chkJWT, chkHash, vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{}); err != nil {
		t.Fatalf("VerifyCheckoutJWT(ECDSA): %v", err)
	}

	// 2. EdDSA fails closed by default.
	highEntropy := map[string]any{
		"id":       "chk_1",
		"nonce":    "k9f2p8x1q4z7m3v6w0b5r8t2y",
		"currency": "USD",
	}
	if _, _, err := vdc.SignCheckoutJWT(merchEd, highEntropy, vdc.CheckoutJWTConfig{}); !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("expected ErrAlgDisallowed for EdDSA without AllowEdDSACheckoutJWT, got %v", err)
	}

	// 3. EdDSA with AllowEdDSACheckoutJWT=true STILL fails if entropy < 128 bits.
	lowEntropy := map[string]any{"id": "chk_1", "nonce": "short"}
	if _, _, err := vdc.SignCheckoutJWT(merchEd, lowEntropy, vdc.CheckoutJWTConfig{AllowEdDSACheckoutJWT: true}); !errors.Is(err, vdc.ErrLowEntropyCheckoutJWT) {
		t.Fatalf("expected ErrLowEntropyCheckoutJWT, got %v", err)
	}

	// 4. EdDSA with AllowEdDSACheckoutJWT=true and >= 128-bit entropy succeeds and verifies.
	edJWT, edHash, err := vdc.SignCheckoutJWT(merchEd, highEntropy, vdc.CheckoutJWTConfig{
		KeyID:                 "merch-ed",
		AllowEdDSACheckoutJWT: true,
	})
	if err != nil {
		t.Fatalf("SignCheckoutJWT(EdDSA high-entropy): %v", err)
	}
	if _, err := vdc.VerifyCheckoutJWT(merchEd.Public(), edJWT, edHash, vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{
		AllowEdDSACheckoutJWT: true,
	}); err != nil {
		t.Fatalf("VerifyCheckoutJWT(EdDSA high-entropy): %v", err)
	}

	// 5. Hash mismatch fails with ErrCheckoutJWTMismatch.
	if _, err := vdc.VerifyCheckoutJWT(&merchEC.PublicKey, chkJWT, "wrong-hash", vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{}); !errors.Is(err, vdc.ErrCheckoutJWTMismatch) {
		t.Fatalf("expected ErrCheckoutJWTMismatch, got %v", err)
	}
}

func TestMandateSDJWTIssuanceAndMinimalDisclosureRedaction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	cnf := map[string]any{"jwk": agentJWK}

	// 1. Issue OpenCheckoutMandate v0.2 with multiple merchants & acceptable_items.
	ocm, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(cnf).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{
				{ID: "merch_target", Name: "Target Store", Website: "https://target.example"},
				{ID: "merch_other", Name: "Other Store", Website: "https://other.example"},
			},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID: "req_shoes",
				AcceptableItems: []mandate.Item{
					{ID: "sku_keep", Title: "Blue Sneakers", Price: 12000},
					{ID: "sku_hide", Title: "Red Sneakers", Price: 12500},
				},
				Quantity: 1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout Build: %v", err)
	}

	ocToken, err := vdc.IssueOpenCheckoutMandateV2(userPriv, ocm, vdc.MandateIssueOptions{
		Issuer: "https://user.example",
		SDAlg:  vdc.HashAlgSHA256,
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}

	// Inspect OpenPaymentMandate issuer JWT payload to verify `allowed` uses {"...": "<digest>"} placeholders.
	opm, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(cnf).
		AddConstraint(mandate.PaymentReferenceConstraint{
			ConditionalTransactionID: "oc_sd_hash_placeholder",
		}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{
			Allowed: []mandate.Merchant{
				{ID: "merch_target", Name: "Target Store", Website: "https://target.example"},
				{ID: "merch_other", Name: "Other Store", Website: "https://other.example"},
			},
		}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{
			Allowed: []mandate.PaymentInstrument{
				{ID: "pi_visa", Type: "card", Description: "Visa 4242"},
				{ID: "pi_mc", Type: "card", Description: "MC 8888"},
			},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment Build: %v", err)
	}

	opToken, err := vdc.IssueOpenPaymentMandateV2(userPriv, opm, vdc.MandateIssueOptions{
		Issuer: "https://user.example",
		SDAlg:  vdc.HashAlgSHA384,
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	// Check raw issuer payload of OpenPaymentMandate has {"...": "<digest>"} placeholders rather than cleartext instruments.
	opIssuerJWT := strings.Split(opToken, "~")[0]
	rawPayBytes, _ := base64.RawURLEncoding.DecodeString(strings.Split(opIssuerJWT, ".")[1])
	var rawClaims map[string]any
	if err := json.Unmarshal(rawPayBytes, &rawClaims); err != nil {
		t.Fatalf("unmarshal op issuer payload: %v", err)
	}
	constraintsArr := rawClaims["constraints"].([]any)
	piConstraint := constraintsArr[2].(map[string]any)
	allowedPIs := piConstraint["allowed"].([]any)
	if len(allowedPIs) != 2 {
		t.Fatalf("expected 2 placeholder entries, got %d", len(allowedPIs))
	}
	for i, entry := range allowedPIs {
		m, ok := entry.(map[string]any)
		if !ok || len(m) != 1 || m["..."] == nil {
			t.Fatalf("allowed_payment_instruments.allowed[%d] is not a {'...': digest} placeholder: %#v", i, entry)
		}
	}

	// Redact OpenPaymentMandate to reveal only pi_visa and merch_target, then DelegateMandate with issuer_jwt_hash.
	minOP, err := vdc.SelectMinimalMandateDisclosures(opToken, 0, vdc.MandateDisclosureFilter{
		MerchantID:   "merch_target",
		InstrumentID: "pi_visa",
	})
	if err != nil {
		t.Fatalf("SelectMinimalMandateDisclosures(op): %v", err)
	}

	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_demo_1",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 12000}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}

	cm, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()

	pm, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_target", Name: "Target Store", Website: "https://target.example"}).
		PaymentAmount(mandate.Amount{Amount: 12000, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pi_visa", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()

	// Redact OpenCheckoutMandate and delegate Closed CheckoutMandate.
	minOC, err := vdc.SelectMinimalMandateDisclosures(ocToken, 0, vdc.MandateDisclosureFilter{
		MerchantID: "merch_target",
		SKUs:       []string{"sku_keep"},
	})
	if err != nil {
		t.Fatalf("SelectMinimalMandateDisclosures(oc): %v", err)
	}
	chkChain, err := vdc.DelegateMandate(minOC, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://target.example",
		Nonce:    "nonce-chk-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, cm)
	if err != nil {
		t.Fatalf("DelegateMandate(checkout): %v", err)
	}

	verifiedChk, err := vdc.VerifyChain(t.Context(), chkChain, vdc.VerifyChainOptions{
		RootKey:          &userPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://target.example",
		ExpectedNonce:    "nonce-chk-1",
	})
	if err != nil {
		t.Fatalf("VerifyChain(chkChain): %v", err)
	}
	// Verify merch_other and sku_hide were redacted!
	hop0Constraints := verifiedChk.Hops[0].Claims["constraints"].([]any)
	revealedMerchants := hop0Constraints[0].(map[string]any)["allowed"].([]any)
	if len(revealedMerchants) != 1 || revealedMerchants[0].(map[string]any)["id"] != "merch_target" {
		t.Fatalf("expected only merch_target revealed, got %#v", revealedMerchants)
	}
	revealedItems := hop0Constraints[1].(map[string]any)["items"].([]any)[0].(map[string]any)["acceptable_items"].([]any)
	if len(revealedItems) != 1 || revealedItems[0].(map[string]any)["id"] != "sku_keep" {
		t.Fatalf("expected only sku_keep revealed, got %#v", revealedItems)
	}

	// Delegate Closed PaymentMandate from redacted OpenPaymentMandate.
	payChain, err := vdc.DelegateMandate(minOP, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://mpp.example",
		Nonce:    "nonce-pay-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
		SDAlg:    vdc.HashAlgSHA384,
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate(payment): %v", err)
	}
	verifiedPay, err := vdc.VerifyChain(t.Context(), payChain, vdc.VerifyChainOptions{
		RootKey:          &userPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://mpp.example",
		ExpectedNonce:    "nonce-pay-1",
	})
	if err != nil {
		t.Fatalf("VerifyChain(payChain): %v", err)
	}
	hop0PayConstraints := verifiedPay.Hops[0].Claims["constraints"].([]any)
	revealedPIs := hop0PayConstraints[2].(map[string]any)["allowed"].([]any)
	if len(revealedPIs) != 1 || revealedPIs[0].(map[string]any)["id"] != "pi_visa" {
		t.Fatalf("expected only pi_visa revealed, got %#v", revealedPIs)
	}

	// Direct Checkout & Payment issuance with kb+jwt.
	dirChk, err := vdc.IssueDirectCheckoutMandate(userPriv, cm, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://target.example",
			Nonce:        "dir-nonce-1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate: %v", err)
	}
	if _, err := vdc.VerifyChain(t.Context(), dirChk, vdc.VerifyChainOptions{
		RootKey:          &userPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://target.example",
		ExpectedNonce:    "dir-nonce-1",
	}); err != nil {
		t.Fatalf("VerifyChain(dirChk): %v", err)
	}

	dirPay, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://mpp.example",
			Nonce:        "dir-nonce-2",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}
	if _, err := vdc.VerifyChain(t.Context(), dirPay, vdc.VerifyChainOptions{
		RootKey:          &userPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://mpp.example",
		ExpectedNonce:    "dir-nonce-2",
	}); err != nil {
		t.Fatalf("VerifyChain(dirPay): %v", err)
	}
}

func TestSelectMinimalMandateDisclosuresFiltersByInstrumentTypeAndRejectsEmptyAcceptableItemsIssuance(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	// Allowlist reuses ID "pi_shared" across two instrument types ("card" and "x402").
	opm, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_hash"}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{
			Allowed: []mandate.PaymentInstrument{
				{ID: "pi_shared", Type: "card"},
				{ID: "pi_shared", Type: "x402"},
			},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build OpenPaymentMandate: %v", err)
	}
	opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, opm, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	minOP, err := vdc.SelectMinimalMandateDisclosures(opTok, 0, vdc.MandateDisclosureFilter{
		InstrumentID:   "pi_shared",
		InstrumentType: "x402",
	})
	if err != nil {
		t.Fatalf("SelectMinimalMandateDisclosures: %v", err)
	}
	verified, err := vdc.VerifyChain(t.Context(), minOP, vdc.VerifyChainOptions{
		RootKey:                      &userPriv.PublicKey,
		Now:                          now,
		AllowMissingExpectedAudNonce: true,
	})
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	constraints := verified.Hops[0].Claims["constraints"].([]any)
	revealed := constraints[1].(map[string]any)["allowed"].([]any)
	if len(revealed) != 1 {
		t.Fatalf("expected 1 revealed instrument, got %d (%#v)", len(revealed), revealed)
	}
	inst := revealed[0].(map[string]any)
	if inst["id"] != "pi_shared" || inst["type"] != "x402" {
		t.Fatalf("expected (pi_shared, x402), got %#v", inst)
	}

	// IssueOpenCheckoutMandateV2 must reject empty AcceptableItems even when constructed directly.
	ocmEmpty := &mandate.OpenCheckoutMandate{
		VCT: mandate.VCTOpenCheckoutMandate,
		CNF: map[string]any{"jwk": agentJWK},
		TypedConstraints: mandate.ConstraintList{
			mandate.CheckoutLineItemsConstraint{
				Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{}, Quantity: 1}},
			},
		},
		IAT: now.Unix(),
		EXP: now.Add(1 * time.Hour).Unix(),
	}
	if _, err := vdc.IssueOpenCheckoutMandateV2(userPriv, ocmEmpty, vdc.MandateIssueOptions{}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("IssueOpenCheckoutMandateV2(empty acceptable_items): got %v, want ErrInvalidMandate", err)
	}
}
