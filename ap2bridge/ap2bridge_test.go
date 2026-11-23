package ap2bridge_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

func TestDetachedMerchantAuthExcludesAP2KeyAndPreservesDiscountsLoyalty(t *testing.T) {
	t.Parallel()

	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256) failed: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519) failed: %v", err)
	}

	rawWire := []byte(`{
		"ucp": {
			"version": "2026-08-25",
			"session_id": "sess_auth_1"
		},
		"id": "chk_100",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [
			{
				"id": "li_1",
				"item_id": "SKU-COFFEE-1",
				"title": "Single Origin Espresso",
				"quantity": 2,
				"unit_price": {"amount": 2000, "currency": "USD"},
				"total_price": {"amount": 4000, "currency": "USD"},
				"com.vendor.gift_wrap": true
			}
		],
		"totals": [
			{"type": "subtotal", "amount": 4000},
			{"type": "discount", "amount": -500},
			{"type": "total", "amount": 3500}
		],
		"discounts": {
			"codes": ["SAVE500"],
			"applied": [
				{
					"code": "SAVE500",
					"title": "$5 Off Beans",
					"amount": 500,
					"method": "across",
					"allocations": [{"target": "subtotal", "amount": 500}]
				}
			]
		},
		"loyalty": {
			"account": {
				"program_id": "prog_roaster",
				"member_id": "mem_42",
				"tier": "gold",
				"points_balance": 1200
			},
			"points_earned": 35
		},
		"dev.ucp.shopping.discount": {
			"codes": ["SAVE500"]
		},
		"dev.ucp.common.loyalty": {
			"points_earned": 35
		},
		"com.vendor.metadata": {
			"ap2": "nested-ap2-must-not-be-stripped",
			"weight_grams": 500.0
		}
	}`)

	var chk schema.Checkout
	if err := json.Unmarshal(rawWire, &chk); err != nil {
		t.Fatalf("Unmarshal checkout failed: %v", err)
	}

	sig, err := ap2bridge.SignCheckout(merchantPriv, &chk, ap2bridge.WithKeyID("merch-es256-1"))
	if err != nil {
		t.Fatalf("SignCheckout() failed: %v", err)
	}
	if parts := strings.Split(sig, "."); len(parts) != 3 || parts[1] != "" {
		t.Fatalf("expected detached JWS with empty middle segment, got %q", sig)
	}

	// Verify Discounts and Loyalty extensions are preserved intact.
	disc, ok, err := chk.DiscountsExtension()
	if err != nil || !ok || disc == nil || len(disc.Codes) != 1 || disc.Codes[0] != "SAVE500" {
		t.Fatalf("DiscountsExtension lost or corrupted: (%+v, %v, %v)", disc, ok, err)
	}
	loy, ok, err := chk.LoyaltyExtension()
	if err != nil || !ok || loy == nil || loy.Account == nil || loy.Account.MemberID != "mem_42" {
		t.Fatalf("LoyaltyExtension lost or corrupted: (%+v, %v, %v)", loy, ok, err)
	}

	// Build a discovery profile with signing_keys to test WithProfile resolution too.
	signingKey, err := signing.ECDSAPublicKeyToJWK("merch-es256-1", &merchantPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK() failed: %v", err)
	}
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{Version: schema.SpecVersion},
		SigningKeys: []discovery.SigningKey{
			signingKey,
		},
	}

	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchantPriv.PublicKey, &chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(explicit pub) failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(nil, &chk, ap2bridge.WithProfile(prof)); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(WithProfile) failed: %v", err)
	}

	// Mutating ONLY top-level "ap2" (plus reformatting JSON whitespace/key order) MUST still verify!
	var wireObj map[string]any
	if err := json.Unmarshal(chk.RawJSON, &wireObj); err != nil {
		t.Fatalf("Unmarshal signed RawJSON failed: %v", err)
	}
	wireObj["ap2"] = map[string]any{
		"merchant_authorization": sig,
		"checkout_mandate":       "dummy.checkout.mandate",
		"payment_mandate":        "dummy.payment.mandate",
	}
	reformatted, err := json.MarshalIndent(wireObj, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent failed: %v", err)
	}
	var chkMutatedAP2 schema.Checkout
	if err := json.Unmarshal(reformatted, &chkMutatedAP2); err != nil {
		t.Fatalf("Unmarshal reformatted failed: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchantPriv.PublicKey, &chkMutatedAP2); err != nil {
		t.Fatalf("mutating top-level ap2 should not invalidate merchant_authorization: %v", err)
	}

	// Mutating Discounts, Loyalty, or nested ap2 MUST fail verification!
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "tampered_discount",
			mutate: func(m map[string]any) {
				m["discounts"] = map[string]any{"codes": []string{"FREE999"}}
			},
		},
		{
			name: "tampered_loyalty",
			mutate: func(m map[string]any) {
				m["loyalty"] = map[string]any{"points_earned": 9999}
			},
		},
		{
			name: "tampered_nested_ap2",
			mutate: func(m map[string]any) {
				m["com.vendor.metadata"] = map[string]any{"ap2": "tampered", "weight_grams": 500}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cloned map[string]any
			if err := json.Unmarshal(chk.RawJSON, &cloned); err != nil {
				t.Fatalf("Unmarshal clone: %v", err)
			}
			tc.mutate(cloned)
			tamperedBytes, err := json.Marshal(cloned)
			if err != nil {
				t.Fatalf("Marshal tampered: %v", err)
			}
			if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchantPriv.PublicKey, tamperedBytes); !errors.Is(err, vdc.ErrSignatureInvalid) {
				t.Fatalf("expected ErrSignatureInvalid on %s, got %v", tc.name, err)
			}
		})
	}

	// Also verify EdDSA signing and verification over raw bytes.
	edSigned, edSig, err := ap2bridge.SignCheckoutRaw(edPriv, rawWire, ap2bridge.WithKeyID("merch-ed-1"))
	if err != nil {
		t.Fatalf("SignCheckoutRaw(EdDSA) failed: %v", err)
	}
	if edSig == "" {
		t.Fatal("expected non-empty EdDSA detached JWS")
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(edPub, edSigned); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(EdDSA) failed: %v", err)
	}
}

func TestSessionLockBlocksAP2Downgrade(t *testing.T) {
	t.Parallel()

	merchantProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{
					Name:    schema.CapabilityCheckoutID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				},
				{
					Name:    ap2bridge.ExtensionID,
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2",
					Extends: []string{schema.CapabilityCheckoutID},
				},
			},
		},
	}
	agentLockedProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
				{Name: ap2bridge.ExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
			},
		},
	}
	agentDowngradedProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
			},
		},
	}

	lockedSession, err := negotiate.Intersect(merchantProfile, agentLockedProfile)
	if err != nil {
		t.Fatalf("Intersect(locked) failed: %v", err)
	}
	if !lockedSession.AP2Locked {
		t.Fatal("expected AP2Locked=true")
	}
	downgradedSession, err := negotiate.Intersect(merchantProfile, agentDowngradedProfile)
	if err != nil {
		t.Fatalf("Intersect(downgraded) failed: %v", err)
	}
	if downgradedSession.AP2Locked {
		t.Fatal("expected downgradedSession AP2Locked=false")
	}

	redemptionCalled := false
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession: lockedSession,
		CurrentSession:  downgradedSession,
		RecordRedemption: func(context.Context, *verify.VerifiedSummary) error {
			redemptionCalled = true
			return nil
		},
	})
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("got err = %v, want negotiate.ErrAP2SessionLockViolation", err)
	}
	if redemptionCalled {
		t.Fatal("RecordRedemption must not be invoked when session lock fails")
	}

	// Nil CurrentSession after locked PreviousSession must also fail session lock.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession: lockedSession,
		CurrentSession:  nil,
	})
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("nil next session: got err = %v, want negotiate.ErrAP2SessionLockViolation", err)
	}

	// Nil CurrentSession without PreviousSession must also fail closed with ErrAP2NotNegotiated.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		CurrentSession: nil,
	})
	if !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("nil current session: got err = %v, want ErrAP2NotNegotiated", err)
	}

	// Unlocked CurrentSession even without PreviousSession must fail ErrAP2NotNegotiated.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		CurrentSession: downgradedSession,
	})
	if !errors.Is(err, ap2bridge.ErrAP2NotNegotiated) {
		t.Fatalf("unlocked current session: got err = %v, want ErrAP2NotNegotiated", err)
	}
}

type autonomousBridgeFixture struct {
	merchantID   string
	now          time.Time
	userPriv     *ecdsa.PrivateKey
	userJWK      *vdc.JWK
	agentPriv    ed25519.PrivateKey
	agentJWK     *vdc.JWK
	merchantPriv *ecdsa.PrivateKey
	openChk      string
	openPay      string
	session      *negotiate.NegotiatedSession
}

func newAutonomousBridgeFixture(t *testing.T, maxMinor int64) *autonomousBridgeFixture {
	t.Helper()
	now := time.Unix(1750000000, 0)
	merchantID := "shop.example.com"

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}

	nbf := now.Unix()
	exp := now.Add(1 * time.Hour).Unix()

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_bridge").
		Issuer("did:web:buyer.example").
		Subject("agent:assistant").
		MaxAmount(mandate.Money{AmountMinor: maxMinor, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedSKUs("SKU-1").
		IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate Build: %v", err)
	}
	ocClaims, _ := vdc.ClaimsMap(oc)
	ocClaims["jti"] = "jti_oc_bridge"
	ocClaims["iat"] = nbf
	ocClaims["nbf"] = nbf
	ocClaims["exp"] = exp
	ocRaw, err := vdc.IssueSDJWT(userPriv, ocClaims, vdc.IssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(oc): %v", err)
	}
	openChk, err := vdc.AttachKeyBinding(ocRaw, agentPriv, vdc.KeyBindingOptions{
		Audience: merchantID,
		Nonce:    "nonce-bridge",
		IssuedAt: nbf,
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding(oc): %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_bridge").
		Issuer("did:web:buyer.example").
		Subject("agent:assistant").
		PayerID("usr_1").
		MaxAmount(mandate.Money{AmountMinor: maxMinor, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedInstruments("tokenized_card", "card_4242").
		IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build: %v", err)
	}
	opClaims, _ := vdc.ClaimsMap(op)
	opClaims["jti"] = "jti_op_bridge"
	opClaims["iat"] = nbf
	opClaims["nbf"] = nbf
	opClaims["exp"] = exp
	opRaw, err := vdc.IssueSDJWT(userPriv, opClaims, vdc.IssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(op): %v", err)
	}
	openPay, err := vdc.AttachKeyBinding(opRaw, agentPriv, vdc.KeyBindingOptions{
		Audience: merchantID,
		Nonce:    "nonce-bridge",
		IssuedAt: nbf,
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding(op): %v", err)
	}

	session := &negotiate.NegotiatedSession{
		Version: schema.SpecVersion,
		CapabilityMap: map[string]discovery.Capability{
			schema.CapabilityCheckoutID: {Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
			ap2bridge.ExtensionID:       {Name: ap2bridge.ExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
		},
		AP2Locked: true,
	}

	return &autonomousBridgeFixture{
		merchantID:   merchantID,
		now:          now,
		userPriv:     userPriv,
		userJWK:      userJWK,
		agentPriv:    agentPriv,
		agentJWK:     agentJWK,
		merchantPriv: merchantPriv,
		openChk:      openChk,
		openPay:      openPay,
		session:      session,
	}
}

func (f *autonomousBridgeFixture) buildClosedCompletion(t *testing.T, checkoutID, ccJTI, cpJTI string, amountMinor int64) (*schema.Checkout, *schema.CompleteCheckoutRequest) {
	t.Helper()
	nbf := f.now.Unix()
	exp := f.now.Add(1 * time.Hour).Unix()

	chk := &schema.Checkout{
		UCP: &schema.UCPMeta{
			Version:   schema.SpecVersion,
			SessionID: "sess_" + checkoutID,
		},
		ID:       checkoutID,
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:         "li_1",
				ItemID:     "SKU-1",
				Title:      "Espresso",
				Quantity:   1,
				UnitPrice:  schema.Money{Amount: amountMinor, Currency: "USD"},
				TotalPrice: schema.Money{Amount: amountMinor, Currency: "USD"},
			},
		},
		Totals: []schema.Total{
			{Type: "total", Amount: amountMinor},
		},
		Discounts: &schema.DiscountsExtension{Codes: []string{"VIP"}},
	}

	if _, err := ap2bridge.SignCheckout(f.merchantPriv, chk, ap2bridge.WithKeyID("merch-1")); err != nil {
		t.Fatalf("SignCheckout(%s): %v", checkoutID, err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&f.merchantPriv.PublicKey, chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(%s): %v", checkoutID, err)
	}

	checkoutHash, err := ap2bridge.CheckoutDigest(chk.RawJSON)
	if err != nil {
		t.Fatalf("CheckoutDigest(%s): %v", checkoutID, err)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_" + checkoutID).
		CheckoutID(checkoutID).
		MerchantID(f.merchantID).
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(f.openChk)).
		Total(mandate.Money{AmountMinor: amountMinor, Currency: "USD"}).
		AddLineItem(mandate.LineItem{
			SKU:       "SKU-1",
			Quantity:  1,
			UnitPrice: mandate.Money{AmountMinor: amountMinor, Currency: "USD"},
		}).
		IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build: %v", err)
	}
	ccClaims, _ := vdc.ClaimsMap(cc)
	ccClaims["jti"] = ccJTI
	ccClaims["iat"] = nbf
	ccClaims["nbf"] = nbf
	ccClaims["exp"] = exp
	closedChk, err := vdc.IssueSDJWT(f.agentPriv, ccClaims, vdc.IssueOptions{IncludeJWK: true})
	if err != nil {
		t.Fatalf("IssueSDJWT(closedChk): %v", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_" + checkoutID).
		MerchantID(f.merchantID).
		CheckoutMandateHash(vdc.DigestToken(closedChk)).
		OpenPaymentMandateHash(vdc.DigestToken(f.openPay)).
		Amount(mandate.Money{AmountMinor: amountMinor, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card", Last4: "4242"}).
		IssuedAt(nbf).NotBefore(nbf).ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build: %v", err)
	}
	cpClaims, _ := vdc.ClaimsMap(cp)
	cpClaims["jti"] = cpJTI
	cpClaims["iat"] = nbf
	cpClaims["nbf"] = nbf
	cpClaims["exp"] = exp
	closedPay, err := vdc.IssueSDJWT(f.agentPriv, cpClaims, vdc.IssueOptions{IncludeJWK: true})
	if err != nil {
		t.Fatalf("IssueSDJWT(closedPay): %v", err)
	}

	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "card_4242",
			HandlerID: "ap2_mandate",
			Type:      "tokenized_card",
		},
	}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		OpenCheckoutMandate: f.openChk,
		OpenPaymentMandate:  f.openPay,
		CheckoutMandate:     closedChk,
		PaymentMandate:      closedPay,
	}); err != nil {
		t.Fatalf("EncodeExtension(ap2): %v", err)
	}
	return chk, req
}

func TestReplayAndCumulativeBudgetRejectedByRedemptionHook(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	guard := ap2bridge.NewRedemptionGuard()
	verifyOpts := verify.VerifyOptions{
		Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
	}

	chk1, req1 := fx.buildClosedCompletion(t, "chk_1", "jti_cc_1", "jti_cp_1", 15000)
	summary1, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:    fx.session,
		CurrentSession:     fx.session,
		Checkout:           chk1,
		CompleteRequest:    req1,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-bridge",
		VerifyOptions:      verifyOpts,
		RecordRedemption:   guard.RecordRedemption,
	})
	if err != nil {
		t.Fatalf("first VerifyCompletion(15000) failed: %v", err)
	}
	if summary1.Amount.AmountMinor != 15000 || summary1.ClosedCheckoutJTI != "jti_cc_1" {
		t.Fatalf("unexpected summary1: %+v", summary1)
	}

	// Replaying the exact same closed mandate pair MUST fail ErrReplayDetected.
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:    fx.session,
		CurrentSession:     fx.session,
		Checkout:           chk1,
		CompleteRequest:    req1,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-bridge",
		VerifyOptions:      verifyOpts,
		RecordRedemption:   guard.RecordRedemption,
	})
	if !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("replay attempt: got err = %v, want ErrReplayDetected", err)
	}

	// A second purchase of 12000 (under individual cap 25000) pushes cumulative spend to 27000 > 25000.
	chk2, req2 := fx.buildClosedCompletion(t, "chk_2", "jti_cc_2", "jti_cp_2", 12000)
	_, err = ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:    fx.session,
		CurrentSession:     fx.session,
		Checkout:           chk2,
		CompleteRequest:    req2,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-bridge",
		VerifyOptions:      verifyOpts,
		RecordRedemption:   guard.RecordRedemption,
	})
	if !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("cumulative overflow: got err = %v, want ErrCumulativeBudgetExceeded", err)
	}

	// Remaining budget (10000) must still succeed atomically after the rejected purchase.
	chk3, req3 := fx.buildClosedCompletion(t, "chk_3", "jti_cc_3", "jti_cp_3", 10000)
	summary3, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:    fx.session,
		CurrentSession:     fx.session,
		Checkout:           chk3,
		CompleteRequest:    req3,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-bridge",
		VerifyOptions:      verifyOpts,
		RecordRedemption:   guard.RecordRedemption,
	})
	if err != nil {
		t.Fatalf("remaining budget VerifyCompletion(10000) failed: %v", err)
	}
	if summary3.Amount.AmountMinor != 10000 {
		t.Fatalf("summary3 amount = %d, want 10000", summary3.Amount.AmountMinor)
	}
}

func TestVerifyCompletionDirectFlowAndTamperedCheckout(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	merchantID := "merchant.example.com"

	chk := &schema.Checkout{
		UCP:      &schema.UCPMeta{Version: schema.SpecVersion, SessionID: "sess_dir"},
		ID:       "chk_dir_bridge",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:         "li_dir",
				ItemID:     "SKU-DIR",
				Title:      "Roast",
				Quantity:   1,
				UnitPrice:  schema.Money{Amount: 4200, Currency: "USD"},
				TotalPrice: schema.Money{Amount: 4200, Currency: "USD"},
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 4200}},
	}
	if _, err := ap2bridge.SignCheckout(merchantPriv, chk); err != nil {
		t.Fatalf("SignCheckout: %v", err)
	}
	digest, err := ap2bridge.CheckoutDigest(chk.RawJSON)
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_dir_cc").
		CheckoutID(chk.ID).
		MerchantID(merchantID).
		CheckoutHash(digest).
		Total(mandate.Money{AmountMinor: 4200, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build: %v", err)
	}
	ccClaims, _ := vdc.ClaimsMap(cc)
	ccClaims["jti"] = "jti_dir_cc_1"
	ccClaims["exp"] = exp
	ccToken, err := vdc.IssueSDJWT(userPriv, ccClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(cc): %v", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_dir_cp").
		MerchantID(merchantID).
		CheckoutMandateHash(vdc.DigestToken(ccToken)).
		Amount(mandate.Money{AmountMinor: 4200, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card", Last4: "4242"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build: %v", err)
	}
	cpClaims, _ := vdc.ClaimsMap(cp)
	cpClaims["jti"] = "jti_dir_cp_1"
	cpClaims["exp"] = exp
	cpToken, err := vdc.IssueSDJWT(userPriv, cpClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(cp): %v", err)
	}

	session := &negotiate.NegotiatedSession{
		Version:   schema.SpecVersion,
		AP2Locked: true,
	}
	guard := ap2bridge.NewRedemptionGuard()
	in := ap2bridge.CompletionInput{
		PreviousSession: session,
		CurrentSession:  session,
		Checkout:        chk,
		AP2: &ap2bridge.AP2CheckoutBlock{
			CheckoutMandate: ccToken,
			PaymentMandate:  cpToken,
		},
		UserPublicKey:      userJWK,
		ExpectedMerchantID: merchantID,
		VerifyOptions: verify.VerifyOptions{
			Clock: func() time.Time { return now.Add(time.Minute) },
		},
		RecordRedemption: guard.RecordRedemption,
	}

	// Tampered checkout payload must fail before RecordRedemption is invoked.
	tamperedIn := in
	tamperedIn.CheckoutPayload = []byte(`{"id":"chk_dir_bridge","currency":"USD","totals":[{"type":"total","amount":1}]}`)
	if _, err := ap2bridge.VerifyCompletion(t.Context(), tamperedIn); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("tampered payload: got %v, want verify.ErrCheckoutDigestMismatch", err)
	}

	summary, err := ap2bridge.VerifyCompletion(t.Context(), in)
	if err != nil {
		t.Fatalf("VerifyCompletion(Direct) failed: %v", err)
	}
	if summary.Mode != "direct" || summary.Total.AmountMinor != 4200 {
		t.Fatalf("unexpected direct summary: %+v", summary)
	}

	// Direct replay must also be blocked by RedemptionGuard.
	if _, err := ap2bridge.VerifyCompletion(t.Context(), in); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("direct replay: got %v, want ErrReplayDetected", err)
	}
}

func TestCheckoutAndPaymentReceiptsRoundTrip(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	chk, req := fx.buildClosedCompletion(t, "chk_rcpt", "jti_cc_rcpt", "jti_cp_rcpt", 19900)

	summary, err := ap2bridge.VerifyCompletion(t.Context(), ap2bridge.CompletionInput{
		PreviousSession:    fx.session,
		CurrentSession:     fx.session,
		Checkout:           chk,
		CompleteRequest:    req,
		UserPublicKey:      fx.userJWK,
		AgentPublicKey:     fx.agentJWK,
		ExpectedMerchantID: fx.merchantID,
		ExpectedAudience:   fx.merchantID,
		ExpectedNonce:      "nonce-bridge",
		VerifyOptions: verify.VerifyOptions{
			Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
		},
	})
	if err != nil {
		t.Fatalf("VerifyCompletion() failed: %v", err)
	}

	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor) failed: %v", err)
	}

	order := schema.Order{
		UCP:        &schema.UCPMeta{Version: schema.SpecVersion},
		ID:         "ord_rcpt_1",
		CheckoutID: chk.ID,
		Status:     "confirmed",
		Currency:   "USD",
		LineItems:  chk.LineItems,
		Totals:     chk.Totals,
	}
	chk.Status = "completed"
	chk.OrderID = order.ID
	chk.Order = &order

	signedChkRcpt, err := receipt.SignCheckoutReceipt(fx.merchantPriv, receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_1",
		OrderID:             order.ID,
		MerchantID:          fx.merchantID,
		CheckoutMandateHash: summary.CheckoutMandateHash,
		Total:               summary.Total,
		IssuedAt:            fx.now.Add(2 * time.Minute).Unix(),
	}, receipt.WithKeyID("merch-1"))
	if err != nil {
		t.Fatalf("SignCheckoutReceipt() failed: %v", err)
	}

	signedPayRcpt, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_1",
		TransactionID:       "txn_1001",
		ProcessorID:         "proc.example",
		PaymentMandateHash:  summary.PaymentMandateHash,
		CheckoutReceiptHash: receipt.DigestReceipt(signedChkRcpt),
		Amount:              summary.Amount,
		Status:              receipt.StatusCaptured,
		IssuedAt:            fx.now.Add(2 * time.Minute).Unix(),
	}, receipt.WithKeyID("proc-1"))
	if err != nil {
		t.Fatalf("SignPaymentReceipt() failed: %v", err)
	}

	// Also attach mandate references in AP2 block on order/checkout so VerifyReceipts can derive hashes.
	if err := ap2bridge.AttachReceipts(chk, &order, signedChkRcpt, signedPayRcpt); err != nil {
		t.Fatalf("AttachReceipts() failed: %v", err)
	}

	// Attaching receipts onto "ap2" must preserve merchant_authorization!
	block, ok, err := ap2bridge.ExtractAP2Block(chk)
	if err != nil || !ok || block.MerchantAuthorization == "" {
		t.Fatalf("expected merchant_authorization preserved after AttachReceipts, got (%+v, %v, %v)", block, ok, err)
	}

	verified, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    chk,
		Order:                       &order,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if err != nil {
		t.Fatalf("VerifyReceipts() failed: %v", err)
	}
	if verified.Checkout.OrderID != order.ID || verified.Payment.TransactionID != "txn_1001" {
		t.Fatalf("unexpected verified receipts: %+v", verified)
	}
	if verified.CheckoutReceiptHash != receipt.DigestReceipt(signedChkRcpt) {
		t.Fatalf("CheckoutReceiptHash = %q, want %q", verified.CheckoutReceiptHash, receipt.DigestReceipt(signedChkRcpt))
	}

	// Tampered mandate hash must fail receipt verification.
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    chk,
		Order:                       &order,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: "tampered-checkout-mandate-hash",
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, receipt.ErrMandateHashMismatch) {
		t.Fatalf("tampered mandate hash: got %v, want receipt.ErrMandateHashMismatch", err)
	}

	// Mismatched order ID must fail receipt consistency.
	wrongOrder := order
	wrongOrder.ID = "ord_other"
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Order:                       &wrongOrder,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("wrong order ID: got %v, want ErrReceiptOrderMismatch", err)
	}

	// PaymentReceipt.Amount != CheckoutReceipt.Total must fail receipt consistency.
	mismatchedPayRcpt, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_mismatch",
		TransactionID:       "txn_1002",
		ProcessorID:         "proc.example",
		PaymentMandateHash:  summary.PaymentMandateHash,
		CheckoutReceiptHash: receipt.DigestReceipt(signedChkRcpt),
		Amount:              mandate.Money{AmountMinor: summary.Amount.AmountMinor - 100, Currency: summary.Amount.Currency},
		Status:              receipt.StatusCaptured,
		IssuedAt:            fx.now.Add(2 * time.Minute).Unix(),
	}, receipt.WithKeyID("proc-1"))
	if err != nil {
		t.Fatalf("SignPaymentReceipt(mismatch) failed: %v", err)
	}
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Order: &order,
		AP2: &ap2bridge.AP2CheckoutBlock{
			CheckoutReceipt: signedChkRcpt,
			PaymentReceipt:  mismatchedPayRcpt,
		},
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("mismatched payment receipt amount: got %v, want ErrReceiptOrderMismatch", err)
	}

	// Order.Totals disagreeing with CheckoutReceipt.Total must fail receipt consistency.
	wrongOrderTotal := order
	wrongOrderTotal.Totals = []schema.Total{{Type: "total", Amount: summary.Total.AmountMinor + 500}}
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Order:                       &wrongOrderTotal,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("wrong order total: got %v, want ErrReceiptOrderMismatch", err)
	}

	// Order.Currency disagreeing with CheckoutReceipt.Total.Currency must fail receipt consistency.
	wrongOrderCurr := order
	wrongOrderCurr.Currency = "EUR"
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Order:                       &wrongOrderCurr,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("wrong order currency: got %v, want ErrReceiptOrderMismatch", err)
	}

	// Checkout.Totals disagreeing with CheckoutReceipt.Total (when Order is nil) must fail receipt consistency.
	chkNoOrder := *chk
	chkNoOrder.Order = nil
	chkNoOrder.Totals = []schema.Total{{Type: "total", Amount: summary.Total.AmountMinor + 250}}
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    &chkNoOrder,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("wrong checkout total: got %v, want ErrReceiptOrderMismatch", err)
	}

	// Checkout.Currency disagreeing with CheckoutReceipt.Total.Currency must fail receipt consistency.
	chkWrongCurr := *chk
	chkWrongCurr.Order = nil
	chkWrongCurr.Totals = []schema.Total{{Type: "total", Amount: summary.Total.AmountMinor}}
	chkWrongCurr.Currency = "GBP"
	_, err = ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    &chkWrongCurr,
		MerchantPublicKey:           &fx.merchantPriv.PublicKey,
		ProcessorPublicKey:          processorPub,
		ExpectedCheckoutMandateHash: summary.CheckoutMandateHash,
		ExpectedPaymentMandateHash:  summary.PaymentMandateHash,
	})
	if !errors.Is(err, ap2bridge.ErrReceiptOrderMismatch) {
		t.Fatalf("wrong checkout currency: got %v, want ErrReceiptOrderMismatch", err)
	}
}

func TestRedemptionGuardBoundedEvictionAndZeroValue(t *testing.T) {
	t.Parallel()

	// 1. Zero-value &RedemptionGuard{} works out of the box with default bound.
	var zeroGuard ap2bridge.RedemptionGuard
	s1 := &verify.VerifiedSummary{
		ClosedCheckoutJTI:    "zero_cc_1",
		ClosedPaymentJTI:     "zero_cp_1",
		CheckoutMandateHash:  "zero_ch_1",
		PaymentMandateHash:   "zero_ph_1",
		OpenPaymentJTI:       "zero_op_1",
		OpenPaymentMaxAmount: mandate.Money{AmountMinor: 1000, Currency: "USD"},
		Amount:               mandate.Money{AmountMinor: 600, Currency: "USD"},
	}
	if err := zeroGuard.RecordRedemption(t.Context(), s1); err != nil {
		t.Fatalf("zeroGuard first redemption failed: %v", err)
	}
	if err := zeroGuard.RecordRedemption(t.Context(), s1); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("zeroGuard replay: got %v, want ErrReplayDetected", err)
	}
	s2 := &verify.VerifiedSummary{
		ClosedCheckoutJTI:    "zero_cc_2",
		ClosedPaymentJTI:     "zero_cp_2",
		OpenPaymentJTI:       "zero_op_1",
		OpenPaymentMaxAmount: mandate.Money{AmountMinor: 1000, Currency: "USD"},
		Amount:               mandate.Money{AmountMinor: 500, Currency: "USD"},
	}
	if err := zeroGuard.RecordRedemption(t.Context(), s2); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("zeroGuard budget overflow: got %v, want ErrCumulativeBudgetExceeded", err)
	}

	// 2. Bounded guard fails closed when full of unexpired entries and purges only after expiry.
	now := time.Unix(1750000000, 0).UTC()
	guard := ap2bridge.NewRedemptionGuard(
		ap2bridge.WithMaxRedemptions(2),
		ap2bridge.WithClock(func() time.Time { return now }),
	)
	rec := func(id string, openKey string, spend, maxCap int64, exp time.Time) *verify.VerifiedSummary {
		return &verify.VerifiedSummary{
			ClosedCheckoutJTI:       "cc_" + id,
			ClosedPaymentJTI:        "cp_" + id,
			CheckoutMandateHash:     "ch_" + id,
			PaymentMandateHash:      "ph_" + id,
			ClosedCheckoutExpiresAt: exp,
			ClosedPaymentExpiresAt:  exp,
			OpenPaymentExpiresAt:    exp,
			OpenPaymentJTI:          openKey,
			OpenPaymentMaxAmount:    mandate.Money{AmountMinor: maxCap, Currency: "USD"},
			Amount:                  mandate.Money{AmountMinor: spend, Currency: "USD"},
		}
	}

	exp1 := now.Add(10 * time.Minute)
	exp2 := now.Add(30 * time.Minute)
	r1 := rec("1", "op_1", 700, 1000, exp1)
	r2 := rec("2", "op_2", 700, 1000, exp2)
	r3 := rec("3", "op_3", 700, 1000, exp2)

	if err := guard.RecordRedemption(t.Context(), r1); err != nil {
		t.Fatalf("r1 failed: %v", err)
	}
	if err := guard.RecordRedemption(t.Context(), r2); err != nil {
		t.Fatalf("r2 failed: %v", err)
	}
	// At capacity 2, both r1 and r2 are retained and rejected on replay.
	if err := guard.RecordRedemption(t.Context(), r1); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r1 before expiry: got %v, want ErrReplayDetected", err)
	}
	if err := guard.RecordRedemption(t.Context(), r2); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r2 before expiry: got %v, want ErrReplayDetected", err)
	}

	// Inserting r3 while r1 and r2 are still unexpired MUST fail closed with ErrCapacityExceeded!
	if err := guard.RecordRedemption(t.Context(), r3); !errors.Is(err, ap2bridge.ErrCapacityExceeded) {
		t.Fatalf("r3 when full of unexpired entries: got %v, want ErrCapacityExceeded", err)
	}
	// Existing r1 and r2 remain protected against replay.
	if err := guard.RecordRedemption(t.Context(), r1); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r1 after failed r3: got %v, want ErrReplayDetected", err)
	}

	// Advance clock past r1's expiry (+ skew margin): r1 purges on write so r3 succeeds while r2 remains active.
	now = exp1.Add(10 * time.Minute)
	if err := guard.RecordRedemption(t.Context(), r3); err != nil {
		t.Fatalf("r3 after r1 expired failed: %v", err)
	}
	if err := guard.RecordRedemption(t.Context(), r2); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("r2 still unexpired: got %v, want ErrReplayDetected", err)
	}

	// 3. Two-phase Reserve / Release rolls back JTI and spend cleanly without clobbering concurrent reservations.
	resGuard := ap2bridge.NewRedemptionGuard(
		ap2bridge.WithClock(func() time.Time { return now }),
	)
	resA, err := resGuard.Reserve(t.Context(), rec("resA", "op_shared", 600, 1000, exp2))
	if err != nil {
		t.Fatalf("Reserve(A): %v", err)
	}
	resB, err := resGuard.Reserve(t.Context(), rec("resB", "op_shared", 400, 1000, exp2))
	if err != nil {
		t.Fatalf("Reserve(B): %v", err)
	}
	// Budget is now 1000/1000, so C must fail.
	if _, err := resGuard.Reserve(t.Context(), rec("resC", "op_shared", 100, 1000, exp2)); !errors.Is(err, ap2bridge.ErrCumulativeBudgetExceeded) {
		t.Fatalf("Reserve(C while full): got %v, want ErrCumulativeBudgetExceeded", err)
	}
	// Release A (failed downstream settlement) and commit B: 600 is freed, B's 400 remains spent.
	resA.Release()
	resB.Commit()
	resB.Release() // no-op after Commit
	// A can now be retried (and uses the 600 remaining budget).
	resA2, err := resGuard.Reserve(t.Context(), rec("resA", "op_shared", 600, 1000, exp2))
	if err != nil {
		t.Fatalf("Reserve(A retry after Release): %v", err)
	}
	resA2.Commit()
	// B remains committed and cannot be replayed.
	if _, err := resGuard.Reserve(t.Context(), rec("resB", "op_shared", 100, 1000, exp2)); !errors.Is(err, ap2bridge.ErrReplayDetected) {
		t.Fatalf("Reserve(B replay after Commit): got %v, want ErrReplayDetected", err)
	}
}

func TestCanonicalCheckoutConcurrentRaceSafe(t *testing.T) {
	t.Parallel()

	rawA := []byte(`{"b":2,"ap2":{"merchant_authorization":"sigA"},"a":1,"discounts":{"codes":["X"]}}`)
	rawB := []byte(`{"discounts":{"codes":["Y"]},"ap2":{"merchant_authorization":"sigB"},"a":9,"b":8}`)

	wantA, err := ap2bridge.CanonicalCheckoutWithoutAP2(rawA)
	if err != nil {
		t.Fatalf("CanonicalCheckoutWithoutAP2(rawA): %v", err)
	}
	wantB, err := ap2bridge.CanonicalCheckoutWithoutAP2(rawB)
	if err != nil {
		t.Fatalf("CanonicalCheckoutWithoutAP2(rawB): %v", err)
	}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 200 {
				var got []byte
				var want []byte
				var cErr error
				if (g+i)%2 == 0 {
					got, cErr = ap2bridge.CanonicalCheckoutWithoutAP2(rawA)
					want = wantA
				} else {
					got, cErr = ap2bridge.CanonicalCheckoutWithoutAP2(rawB)
					want = wantB
				}
				if cErr != nil {
					t.Errorf("CanonicalCheckoutWithoutAP2 error: %v", cErr)
					return
				}
				if !bytes.Equal(got, want) {
					t.Errorf("canonical mismatch (possible sync.Pool aliasing): got %s, want %s", got, want)
					return
				}
			}
		})
	}
	wg.Wait()
}
