package ap2_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2"
	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func deterministicEd25519Key(seedByte byte) ed25519.PrivateKey {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed[:])
}

type exampleCountingSigner struct {
	inner    crypto.Signer
	pubCalls int
}

func (s *exampleCountingSigner) Public() crypto.PublicKey {
	s.pubCalls++
	return s.inner.Public()
}

func (s *exampleCountingSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.inner.Sign(rng, digest, opts)
}

func Example_issueClosedCheckoutMandate() {
	agentPriv := deterministicEd25519Key(0x10)
	checkoutPayload := []byte(`{"id":"chk_ex_1","total":{"amount_minor":2500,"currency":"USD"}}`)
	checkoutHash, _ := jcs.DigestSHA256Base64URL(checkoutPayload)

	cc, _ := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_ex_1").
		CheckoutID("chk_ex_1").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		IssuedAt(1750000000).
		ExpiresAt(1750001800).
		Build()

	token, _ := vdc.IssueClosedCheckoutMandate(agentPriv, cc, vdc.MandateIssueOptions{
		IncludeJWK: true,
	})
	parsed, _ := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey: agentPriv.Public(),
		Now:       time.Unix(1750000100, 0),
	})

	fmt.Println(ap2.SpecVersion, parsed.Claims["mandate_type"], parsed.Claims["jti"])
	// Output:
	// v0.2 closed_checkout mnd_cc_ex_1
}

func Example_verifyAutonomousContext() {
	userPriv := deterministicEd25519Key(0x20)
	agentPriv := deterministicEd25519Key(0x30)
	userJWK, _ := vdc.JWKFromPublicKey(userPriv.Public())
	agentJWK, _ := vdc.JWKFromPublicKey(agentPriv.Public())

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_auto_ex","total":{"amount_minor":19900,"currency":"USD"}}`)
	checkoutHash, _ := jcs.DigestSHA256Base64URL(checkoutPayload)

	oc, _ := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_ex").
		Issuer("did:web:user.example").
		Subject("agent:shopper").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	openChkVDC, _ := vdc.IssueOpenCheckoutMandate(userPriv, oc, vdc.MandateIssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     "merchant.example.com",
			Nonce:        "nonce-ex",
			IssuedAt:     now.Unix(),
			HolderSigner: agentPriv,
		},
	})

	op, _ := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_ex").
		Issuer("did:web:user.example").
		Subject("agent:shopper").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		AllowedInstruments("card_visa_4242").
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	openPayVDC, _ := vdc.IssueOpenPaymentMandate(userPriv, op, vdc.MandateIssueOptions{
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     "merchant.example.com",
			Nonce:        "nonce-ex",
			IssuedAt:     now.Unix(),
			HolderSigner: agentPriv,
		},
	})

	cc, _ := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_ex").
		CheckoutID("chk_auto_ex").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(openChkVDC)).
		Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	closedChkVDC, _ := vdc.IssueClosedCheckoutMandate(agentPriv, cc, vdc.MandateIssueOptions{})

	cp, _ := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_ex").
		MerchantID("merchant.example.com").
		CheckoutMandateHash(vdc.DigestToken(closedChkVDC)).
		OpenPaymentMandateHash(vdc.DigestToken(openPayVDC)).
		Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	closedPayVDC, _ := vdc.IssueClosedPaymentMandate(agentPriv, cp, vdc.MandateIssueOptions{})

	summary, _ := verify.VerifyAutonomousContext(context.Background(), verify.AutonomousInput{
		OpenCheckoutVDC:    openChkVDC,
		OpenPaymentVDC:     openPayVDC,
		ClosedCheckoutVDC:  closedChkVDC,
		ClosedPaymentVDC:   closedPayVDC,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      userJWK,
		ExpectedMerchantID: "merchant.example.com",
		ExpectedAudience:   "merchant.example.com",
		ExpectedNonce:      "nonce-ex",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(time.Minute) },
	})

	fmt.Println(summary.Mode, summary.MerchantID, summary.Total.AmountMinor, summary.Total.Currency)
	// Output:
	// autonomous merchant.example.com 19900 USD
}

func Example_cachedPublicKeySigner() {
	raw := &exampleCountingSigner{inner: deterministicEd25519Key(0x40)}
	cached, _ := vdc.NewCachedPublicKeySigner(raw)

	tok1, _ := vdc.SignJWS(cached, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"seq":1}`))
	tok2, _ := vdc.SignJWS(cached, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"seq":2}`))
	parsed, _ := vdc.VerifyJWS(cached.Public(), tok2, vdc.JWSVerifyOptions{ExpectedTyp: "JWT"})

	fmt.Println(raw.pubCalls, parsed.Header.Alg, tok1 != "")
	// Output:
	// 1 EdDSA true
}

func Example_signPaymentReceipt() {
	merchantPriv := deterministicEd25519Key(0x50)
	processorPriv := deterministicEd25519Key(0x60)

	chkReceiptTok, _ := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_1",
		OrderID:             "ord_1",
		MerchantID:          "merchant.example.com",
		CheckoutMandateHash: "chk_mnd_hash_1",
		Total:               mandate.Money{AmountMinor: 4990, Currency: "USD"},
		IssuedAt:            1750000000,
	}, receipt.WithKeyID("merchant-key-1"))

	payReceiptTok, _ := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_1",
		TransactionID:       "txn_1",
		ProcessorID:         "psp.example.com",
		PaymentMandateHash:  "pay_mnd_hash_1",
		CheckoutReceiptHash: receipt.DigestReceipt(chkReceiptTok),
		Amount:              mandate.Money{AmountMinor: 4990, Currency: "USD"},
		Status:              receipt.StatusCaptured,
		IssuedAt:            1750000001,
	}, receipt.WithKeyID("psp-key-1"))

	verified, _ := receipt.VerifyPaymentReceipt(
		processorPriv.Public(),
		payReceiptTok,
		"pay_mnd_hash_1",
		receipt.DigestReceipt(chkReceiptTok),
	)

	fmt.Println(verified.Status, verified.Amount.AmountMinor, verified.Amount.Currency)
	// Output:
	// captured 4990 USD
}

func Example_verifyAutonomousV2ChainAndDispute() {
	userPriv := deterministicEd25519Key(0x50)
	agentPriv := deterministicEd25519Key(0x60)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	procPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(agentPriv.Public())

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutJSON := map[string]any{
		"id":       "chk_v2_ex",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_ex", "name": "Example Store"},
		"totals":   []map[string]any{{"type": "total", "amount": 4990}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_ex", "price": 4990}, "quantity": 1},
		},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutJSON, vdc.CheckoutJWTConfig{KeyID: "merch-ex-1"})
	if err != nil {
		fmt.Println("SignCheckoutJWT:", err)
		return
	}

	openChk, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_ex", Name: "Example Store"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_ex",
				AcceptableItems: []mandate.Item{{ID: "sku_ex", Title: "Example Item", Price: 4990}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		fmt.Println("openChk:", err)
		return
	}
	openChkTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, openChk, vdc.MandateIssueOptions{})
	if err != nil {
		fmt.Println("IssueOpenCheckoutMandateV2:", err)
		return
	}
	openChkSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkTok)

	closedChk, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		fmt.Println("closedChk:", err)
		return
	}
	chkChain, err := vdc.DelegateMandate(openChkTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "nonce-v2-ex",
		IssuedAt: now.Unix(),
	}, closedChk)
	if err != nil {
		fmt.Println("DelegateMandate chk:", err)
		return
	}
	chkRec, err := receipt.IssueCheckoutSuccessReceipt(merchPriv, "https://merchant.example", "ord_v2_ex", chkChain, receipt.WithIssuedAt(now.Unix()))
	if err != nil {
		fmt.Println("chkRec:", err)
		return
	}

	openPay, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	openPayTok, _ := vdc.IssueOpenPaymentMandateV2(userPriv, openPay, vdc.MandateIssueOptions{})

	closedPay, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_ex", Name: "Example Store"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 4990}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pm_ex", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	payChain, _ := vdc.DelegateMandate(openPayTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://processor.example",
		Nonce:    "nonce-v2-ex",
		IssuedAt: now.Unix(),
	}, closedPay)
	payRec, _ := receipt.IssuePaymentSuccessReceipt(procPriv, "https://processor.example", "pay_v2_ex", "psp_ex", "net_ex", payChain, receipt.WithIssuedAt(now.Unix()))

	ev, err := verify.VerifyDispute(context.Background(), verify.DisputeBundle{
		CheckoutMandateToken: chkChain,
		CheckoutReceiptJWT:   chkRec,
		PaymentMandateToken:  payChain,
		PaymentReceiptJWT:    payRec,
	}, verify.DisputeVerifyOptions{
		ChainOptions: verify.ChainVerifyOptions{
			RootKey:                      userPriv.Public(),
			MerchantPublicKey:            &merchPriv.PublicKey,
			Clock:                        func() time.Time { return now.Add(time.Minute) },
			AllowMissingExpectedAudNonce: true,
		},
		ProcessorKey: &procPriv.PublicKey,
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(ev.Mode, ev.CheckoutReceipt.OrderID, ev.PaymentReceipt.PaymentID)
	// Output:
	// autonomous ord_v2_ex pay_v2_ex
}
