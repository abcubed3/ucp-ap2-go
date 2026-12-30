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

	"ap2.abcubed3.dev"
	"ap2.abcubed3.dev/a2a"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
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

func Example_issueDirectCheckoutMandate() {
	userPriv := deterministicEd25519Key(0x10)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	checkoutPayload := []byte(`{"id":"chk_ex_1","currency":"USD","totals":[{"type":"total","amount":2500}]}`)
	checkoutJWT, checkoutHash, _ := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})

	cc, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(1750000000).
		ExpiresAt(1750001800).
		Build()

	token, _ := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
		IncludeJWK: true,
		JTI:        "mnd_cc_ex_1",
	})
	parsed, _ := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey: userPriv.Public(),
		Now:       time.Unix(1750000100, 0),
	})

	fmt.Println(ap2.SpecVersion, parsed.Claims["vct"], parsed.Claims["jti"])
	// Output:
	// v0.2 mandate.checkout.1 mnd_cc_ex_1
}

func Example_verifyAutonomousContext() {
	userPriv := deterministicEd25519Key(0x20)
	agentPriv := deterministicEd25519Key(0x30)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(agentPriv.Public())

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_auto_ex","currency":"USD","merchant":{"id":"merchant.example.com","name":"Merchant"},"line_items":[{"id":"li_1","item":{"id":"sku_ex","price":19900},"quantity":1}],"totals":[{"type":"total","amount":19900}]}`)
	checkoutJWT, checkoutHash, _ := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merchant.example.com", Name: "Merchant"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "sku_ex", Title: "Coffee"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	openChkVDC, _ := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
	openChkSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkVDC)

	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 25000}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	openPayVDC, _ := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})

	cc, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	chkChain, _ := vdc.DelegateMandate(openChkVDC, agentPriv, vdc.DelegateHopOptions{
		Audience: "merchant.example.com",
		Nonce:    "nonce-ex",
		IssuedAt: now.Unix(),
	}, cc)

	cp, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Merchant"}).
		PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	payChain, _ := vdc.DelegateMandate(openPayVDC, agentPriv, vdc.DelegateHopOptions{
		Audience: "merchant.example.com",
		Nonce:    "nonce-ex",
		IssuedAt: now.Unix(),
	}, cp)

	summary, _ := verify.VerifyAutonomousContext(context.Background(), verify.AutonomousV2Input{
		CheckoutMandateChain: chkChain,
		PaymentMandateChain:  payChain,
	}, verify.ChainVerifyOptions{
		RootKey:           userPriv.Public(),
		MerchantPublicKey: &merchPriv.PublicKey,
		CheckoutPayload:   checkoutPayload,
		ExpectedTotal:     &mandate.Amount{Amount: 19900, Currency: "USD"},
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "nonce-ex",
		Clock:             func() time.Time { return now.Add(time.Minute) },
	})

	fmt.Println(summary.Mode, summary.Checkout.Checkout.ID, summary.Payment.ClosedMandate.PaymentAmount.Amount, summary.Payment.ClosedMandate.PaymentAmount.Currency)
	// Output:
	// autonomous chk_auto_ex 19900 USD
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
	processorPriv := deterministicEd25519Key(0x60)

	payReceiptTok, _ := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "psp.example.com",
		IAT:                   1750000001,
		Reference:             "pay_mnd_ref_1",
		PaymentID:             "pay_1",
		PSPConfirmationID:     "psp_conf_1",
		NetworkConfirmationID: "net_conf_1",
	}, receipt.WithKeyID("psp-key-1"))

	verified, _ := receipt.VerifyPaymentReceipt(
		processorPriv.Public(),
		payReceiptTok,
		"pay_mnd_ref_1",
	)

	fmt.Println(verified.Status, verified.PaymentID, verified.Reference)
	// Output:
	// Success pay_1 pay_mnd_ref_1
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

func Example_verifyDirectContext() {
	userPriv := deterministicEd25519Key(0x70)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_dir_ex","currency":"USD","totals":[{"type":"total","amount":19900}]}`)
	checkoutJWT, checkoutHash, _ := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})

	cc, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	directChkVDC, _ := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "nonce-dir-ex",
			IssuedAt:     now.Unix(),
		},
	})

	cp, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Example Store"}).
		PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	directPayVDC, _ := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "nonce-dir-ex",
			IssuedAt:     now.Unix(),
		},
	})

	summary, err := verify.VerifyDirectContext(context.Background(), verify.DirectV2Input{
		CheckoutMandateToken: directChkVDC,
		PaymentMandateToken:  directPayVDC,
	}, verify.ChainVerifyOptions{
		RootKey:                userPriv.Public(),
		MerchantPublicKey:      &merchPriv.PublicKey,
		ExpectedCheckoutDigest: checkoutHash,
		ExpectedTotal:          &mandate.Amount{Amount: 19900, Currency: "USD"},
		ExpectedAudience:       "merchant.example.com",
		ExpectedNonce:          "nonce-dir-ex",
		Clock:                  func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(summary.Mode, summary.CheckoutHash == checkoutHash, summary.Payment.ClosedMandate.PaymentAmount.Amount)
	// Output:
	// direct true 19900
}

func Example_issueRejectionReceipts() {
	userPriv := deterministicEd25519Key(0x71)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	procPriv := deterministicEd25519Key(0x72)

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_rej_ex","currency":"USD","totals":[{"type":"total","amount":4900}]}`)
	checkoutJWT, checkoutHash, _ := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})

	cc, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	chkTok, _ := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{})

	cp, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Example Store"}).
		PaymentAmount(mandate.Amount{Amount: 4900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	payTok, _ := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{})

	chkRej, _ := receipt.IssueCheckoutRejectionReceipt(
		merchPriv,
		"merchant.example.com",
		"out_of_stock",
		"item unavailable",
		chkTok,
		receipt.WithKeyID("merch-k1"),
		receipt.WithIssuedAt(now.Unix()),
	)
	payRej, _ := receipt.IssuePaymentRejectionReceipt(
		procPriv,
		"psp.example.com",
		"pay_rej_1",
		"insufficient_funds",
		"declined by issuer",
		payTok,
		receipt.WithKeyID("psp-k1"),
		receipt.WithIssuedAt(now.Unix()),
	)

	chkRef, _ := receipt.MandateReference(chkTok)
	payRef, _ := receipt.MandateReference(payTok)
	vChk, _ := receipt.VerifyCheckoutReceipt(&merchPriv.PublicKey, chkRej, chkRef)
	vPay, _ := receipt.VerifyPaymentReceipt(procPriv.Public(), payRej, payRef)

	fmt.Println(vChk.Status, vChk.Error, vPay.Status, vPay.Error)
	// Output:
	// Error out_of_stock Error insufficient_funds
}

func Example_a2aV1DataParts() {
	mandateParts, err := a2a.EncodeV1MandateDataParts(a2a.V1Mandates{
		CheckoutMandateSDJWT: "eyJ.chk.sig~",
		PaymentMandateSDJWT:  "eyJ.pay.sig~",
	})
	if err != nil {
		fmt.Println("encode mandates:", err)
		return
	}
	extractedMandates, err := a2a.ExtractMandatesFromDataParts(mandateParts)
	if err != nil {
		fmt.Println("extract mandates:", err)
		return
	}

	receiptParts, err := a2a.EncodeV1ReceiptDataParts(a2a.V1Receipts{
		CheckoutReceipt: "eyJ.chkrcpt.sig",
		PaymentReceipt:  "eyJ.payrcpt.sig",
	})
	if err != nil {
		fmt.Println("encode receipts:", err)
		return
	}
	extractedReceipts, err := a2a.ExtractReceiptsFromDataParts(receiptParts)
	if err != nil {
		fmt.Println("extract receipts:", err)
		return
	}

	fmt.Println(
		len(mandateParts),
		extractedMandates.CheckoutMandateSDJWT,
		len(receiptParts),
		extractedReceipts.PaymentReceipt,
	)
	// Output:
	// 2 eyJ.chk.sig~ 2 eyJ.payrcpt.sig
}
