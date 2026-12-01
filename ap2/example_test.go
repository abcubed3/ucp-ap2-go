package ap2_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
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
