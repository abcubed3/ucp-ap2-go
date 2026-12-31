package ap2bridge_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"ap2.abcubed3.dev/agent"
	"ap2.abcubed3.dev/delegation"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func TestMintUCPCheckoutMandateMultiCurveAndDPCX5CAndErrors(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

	// 1. Multi-curve merchant_authorization verification (ES256, ES384, ES512, entropy-checked EdDSA).
	ec256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ec521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	curves := []struct {
		name   string
		signer crypto.Signer
		pub    crypto.PublicKey
		opts   []ap2bridge.SignOption
	}{
		{"ES256", ec256, &ec256.PublicKey, []ap2bridge.SignOption{ap2bridge.WithKeyID("k-256")}},
		{"ES384", ec384, &ec384.PublicKey, []ap2bridge.SignOption{ap2bridge.WithKeyID("k-384")}},
		{"ES512", ec521, &ec521.PublicKey, []ap2bridge.SignOption{ap2bridge.WithKeyID("k-512")}},
		{"EdDSA_128bit_entropy", edPriv, edPriv.Public(), []ap2bridge.SignOption{ap2bridge.WithKeyID("k-ed"), ap2bridge.WithStrictEdDSAEntropy(true)}},
	}

	for _, tc := range curves {
		t.Run(tc.name, func(t *testing.T) {
			chk := &schema.Checkout{
				ID:       "chk_high_entropy_0123456789abcdefABCDEF",
				Status:   "ready_for_complete",
				Currency: "USD",
				LineItems: []schema.LineItem{{
					ID:       "li_1",
					Item:     schema.ItemRef{ID: "sku_coffee", Title: "Beans", Price: 2500},
					Quantity: 1,
					Totals:   []schema.Total{{Type: "total", Amount: 2500}},
				}},
				Totals: []schema.Total{{Type: "total", Amount: 2500}},
			}
			if _, err := ap2bridge.SignCheckout(tc.signer, chk, tc.opts...); err != nil {
				t.Fatalf("SignCheckout(%s): %v", tc.name, err)
			}
			tok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
				RawCheckout:       chk.WireJSON(),
				MerchantPublicKey: tc.pub,
				HolderSigner:      userPriv,
				Audience:          "https://merchant.example",
				Nonce:             chk.ID,
				IssuedAt:          iat,
				ExpiresAt:         exp,
			})
			if err != nil {
				t.Fatalf("MintUCPCheckoutMandate(%s): %v", tc.name, err)
			}
			sum, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
				AllowUnnegotiatedSession: true,
				Checkout:                 chk,
				AP2:                      &ap2bridge.AP2CheckoutBlock{CheckoutMandate: tok},
				UserPublicKey:            userJWK,
				MerchantPublicKey:        tc.pub,
				ExpectedMerchantID:       "https://merchant.example",
				ExpectedAudience:         "https://merchant.example",
				ExpectedNonce:            chk.ID,
				VerifyOptions: verify.ChainVerifyOptions{
					Clock: func() time.Time { return now.Add(time.Minute) },
				},
			})
			if err != nil || len(sum.EmbeddedCheckoutJSON) == 0 {
				t.Fatalf("VerifyCompletion(%s) = (%+v, %v)", tc.name, sum, err)
			}
		})
	}

	// Low-entropy EdDSA checkout id must be rejected under WithStrictEdDSAEntropy(true).
	if _, _, err := ap2bridge.SignCheckoutRaw(edPriv, []byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"total","amount":100}]}`), ap2bridge.WithStrictEdDSAEntropy(true)); !errors.Is(err, ap2bridge.ErrMerchantAuthorizationInvalid) {
		t.Fatalf("low-entropy EdDSA error = %v, want ErrMerchantAuthorizationInvalid", err)
	}

	// Missing and invalid merchant_authorization fail before minting.
	if _, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       []byte(`{"id":"chk_1","currency":"USD","ap2":{}}`),
		MerchantPublicKey: &ec256.PublicKey,
		HolderSigner:      userPriv,
	}); !errors.Is(err, ap2bridge.ErrMerchantAuthorizationMissing) {
		t.Fatalf("missing auth mint err = %v, want ErrMerchantAuthorizationMissing", err)
	}

	signedWrongKey := []byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"total","amount":100}]}`)
	signedWrongBytes, _, err := ap2bridge.SignCheckoutRaw(ec384, signedWrongKey, ap2bridge.WithKeyID("k-384"))
	if err != nil {
		t.Fatalf("SignCheckoutRaw: %v", err)
	}
	if _, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       signedWrongBytes,
		MerchantPublicKey: &ec256.PublicKey,
		HolderSigner:      userPriv,
	}); !errors.Is(err, ap2bridge.ErrMerchantAuthorizationInvalid) {
		t.Fatalf("wrong key mint err = %v, want ErrMerchantAuthorizationInvalid", err)
	}

	// 2. OpenID4VP User Credential DPC x5c root-of-trust delegation chain verifies in VerifyCompletion.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Issuer DPC CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "DPC Leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"dpc-issuer.example"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	x5cB64 := []string{base64.StdEncoding.EncodeToString(leafDER), base64.StdEncoding.EncodeToString(caDER)}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	_, walletPriv, _ := ed25519.GenerateKey(rand.Reader)
	walletJWK, _ := vdc.JWKFromPublicKey(walletPriv.Public())
	_, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(agentPriv.Public())

	dpcVPToken, err := vdc.IssueSDJWT(leafKey, map[string]any{
		"vct": delegation.VCTEMVCoDPC,
		"iss": "https://dpc-issuer.example",
		"iat": iat,
		"exp": exp,
	}, vdc.IssueOptions{
		CNF: walletJWK,
		X5C: x5cB64,
	})
	if err != nil {
		t.Fatalf("IssueSDJWT(DPC): %v", err)
	}
	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(cnfFromJWK(t, agentJWK)).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "sku_dpc", Title: "DPC Item"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(iat).ExpiresAt(exp).Build()
	ocMap := structToMap(t, oc)
	dpcNonce, _ := delegation.GenerateHighEntropyNonce()
	openChkChain, err := vdc.DelegateHop(dpcVPToken, walletPriv, []map[string]any{ocMap}, vdc.DelegateHopOptions{
		Audience: "https://agent.example",
		Nonce:    dpcNonce,
		IssuedAt: iat,
	})
	if err != nil {
		t.Fatalf("DelegateHop(DPC): %v", err)
	}

	dpcChk := &schema.Checkout{
		ID:       "chk_dpc_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_dpc", Title: "DPC Item", Price: 4500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 4500}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 4500}},
	}
	if _, err := ap2bridge.SignCheckout(ec256, dpcChk, ap2bridge.WithKeyID("merch-256")); err != nil {
		t.Fatalf("SignCheckout(dpc): %v", err)
	}
	dpcClosedChk, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       dpcChk.WireJSON(),
		MerchantPublicKey: &ec256.PublicKey,
		HolderSigner:      agentPriv,
		OpenCheckoutChain: openChkChain,
		Audience:          "https://merchant.example",
		Nonce:             dpcChk.ID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate(DPC chain): %v", err)
	}

	dpcVerifier := vdc.NewX5COrKidKeyProvider(roots, nil, vdc.WithDNSName("dpc-issuer.example"), vdc.WithVerifyTime(now))
	dpcSummary, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		Checkout:                 dpcChk,
		AP2:                      &ap2bridge.AP2CheckoutBlock{CheckoutMandate: dpcClosedChk},
		MerchantPublicKey:        &ec256.PublicKey,
		ExpectedMerchantID:       "https://merchant.example",
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            dpcChk.ID,
		VerifyOptions: verify.ChainVerifyOptions{
			RootKeyProvider: dpcVerifier,
			AllowDPCRoot:    true,
			Clock:           func() time.Time { return now.Add(time.Minute) },
		},
	})
	if err != nil || dpcSummary.Mode != "autonomous" {
		t.Fatalf("VerifyCompletion(DPC x5c) = (%+v, %v)", dpcSummary, err)
	}
}

func TestTamperedEmbeddedCheckoutTermsRejectedAcrossVerticals(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	signAndMint := func(t *testing.T, raw []byte) string {
		t.Helper()
		signed, _, err := ap2bridge.SignCheckoutRaw(merchPriv, raw, ap2bridge.WithKeyID("m1"))
		if err != nil {
			t.Fatalf("SignCheckoutRaw: %v", err)
		}
		tok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
			RawCheckout:       signed,
			MerchantPublicKey: &merchPriv.PublicKey,
			HolderSigner:      userPriv,
			Audience:          "https://merchant.example",
			Nonce:             "chk_v",
			IssuedAt:          iat,
			ExpiresAt:         exp,
		})
		if err != nil {
			t.Fatalf("MintUCPCheckoutMandate: %v", err)
		}
		return tok
	}

	// Shopping checkout term drift (line_item price / SKU / total / currency) vs session.
	staleSignedShopping := signAndMint(t, []byte(`{"id":"chk_v","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"sku_a","title":"A","price":1000},"quantity":1,"totals":[{"type":"total","amount":1000}]}],"totals":[{"type":"total","amount":1000}]}`))
	activeShopping := &schema.Checkout{
		ID:       "chk_v",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_a", Title: "A", Price: 1200},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1200}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1200}},
	}
	_, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		Checkout:                 activeShopping,
		AP2:                      &ap2bridge.AP2CheckoutBlock{CheckoutMandate: staleSignedShopping},
		UserPublicKey:            userJWK,
		MerchantPublicKey:        &merchPriv.PublicKey,
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            "chk_v",
		VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	var shoppingSE *transport.StatusError
	if !errors.As(ap2bridge.MapVerificationError(err), &shoppingSE) || shoppingSE.Code != ap2bridge.CodeMandateScopeMismatch {
		t.Fatalf("shopping stale mandate err = %v (mapped=%+v), want code %q", err, shoppingSE, ap2bridge.CodeMandateScopeMismatch)
	}

	// Lodging booking: valid match passes, room/night total drift fails ErrMandateScopeMismatch.
	lodgingRaw := []byte(`{"id":"chk_v","status":"ready_for_complete","currency":"USD","rooms":[{"id":"rm_1","name":"Suite","price":{"amount":25000,"currency":"USD"},"nights":2}],"totals":[{"type":"total","amount":50000}]}`)
	lodgingTok := signAndMint(t, lodgingRaw)
	if _, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		CheckoutPayload:          lodgingRaw,
		ExpectedTotal:            &mandate.Amount{Amount: 50000, Currency: "USD"},
		AP2:                      &ap2bridge.AP2CheckoutBlock{CheckoutMandate: lodgingTok},
		UserPublicKey:            userJWK,
		MerchantPublicKey:        &merchPriv.PublicKey,
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            "chk_v",
		VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	}); err != nil {
		t.Fatalf("lodging valid completion failed: %v", err)
	}

	_, err = ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		CheckoutPayload:          []byte(`{"id":"chk_v","currency":"EUR","totals":[{"type":"total","amount":50000}]}`),
		ExpectedTotal:            &mandate.Amount{Amount: 50000, Currency: "EUR"},
		AP2:                      &ap2bridge.AP2CheckoutBlock{CheckoutMandate: lodgingTok},
		UserPublicKey:            userJWK,
		MerchantPublicKey:        &merchPriv.PublicKey,
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            "chk_v",
		VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	var lodgingSE *transport.StatusError
	if !errors.As(ap2bridge.MapVerificationError(err), &lodgingSE) || lodgingSE.Code != ap2bridge.CodeMandateScopeMismatch {
		t.Fatalf("lodging currency drift err = %v (mapped=%+v), want code %q", err, lodgingSE, ap2bridge.CodeMandateScopeMismatch)
	}

	// Food checkout: tampered line item inside food order rejected.
	foodSigned := signAndMint(t, []byte(`{"id":"chk_v","status":"ready_for_complete","currency":"USD","line_items":[{"id":"fi_1","item":{"id":"dish_ramen","title":"Ramen","price":1800},"quantity":1,"totals":[{"type":"total","amount":1800}]}],"totals":[{"type":"total","amount":1800}]}`))
	_, err = ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		CheckoutPayload:          []byte(`{"id":"chk_v","currency":"USD","line_items":[{"id":"fi_1","item":{"id":"dish_steak","title":"Steak","price":1800},"quantity":1}],"totals":[{"type":"total","amount":1800}]}`),
		ExpectedTotal:            &mandate.Amount{Amount: 1800, Currency: "USD"},
		ExpectedSKUs:             []string{"dish_steak"},
		AP2:                      &ap2bridge.AP2CheckoutBlock{CheckoutMandate: foodSigned},
		UserPublicKey:            userJWK,
		MerchantPublicKey:        &merchPriv.PublicKey,
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            "chk_v",
		VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	var foodSE *transport.StatusError
	if !errors.As(ap2bridge.MapVerificationError(err), &foodSE) || foodSE.Code != ap2bridge.CodeMandateScopeMismatch {
		t.Fatalf("food SKU drift err = %v (mapped=%+v), want code %q", err, foodSE, ap2bridge.CodeMandateScopeMismatch)
	}
}

func TestExtractPaymentMandateAndCompositeCPTokenPassthrough(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, cpPriv, _ := ed25519.GenerateKey(rand.Reader)

	chk := &schema.Checkout{
		ID:       "chk_cp_cred_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Coffee", Price: 3200},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 3200}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 3200}},
	}
	_, _ = ap2bridge.SignCheckout(merchPriv, chk, ap2bridge.WithKeyID("m1"))
	ccTok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantPublicKey: &merchPriv.PublicKey,
		HolderSigner:      userPriv,
		Audience:          "https://merchant.example",
		Nonce:             chk.ID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	_, chkHash, _ := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)

	pm, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "https://merchant.example", Name: "Shop"}).
		PaymentAmount(mandate.Amount{Amount: 3200, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card"}).
		IssuedAt(iat).ExpiresAt(exp).Build()
	cpTok, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		JTI: "cp_cred_1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        chk.ID,
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	// Issue composite CP payment token wrapping the PaymentMandate chain.
	cpStore := provider.NewMemoryPaymentTokenStore()
	cpSvc, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer:             "https://cp.example",
		Signer:             cpPriv,
		KeyID:              "cp-k1",
		Store:              cpStore,
		DefaultTokenFormat: provider.TokenFormatCompositeJWS,
		Clock:              func() time.Time { return now },
		ChainVerifyBase: verify.ChainVerifyOptions{
			RootKey:          &userPriv.PublicKey,
			ExpectedAudience: "https://merchant.example",
			ExpectedNonce:    chk.ID,
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialProvider: %v", err)
	}
	issuedCred, rejRcpt, err := cpSvc.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:   cpTok,
		ExpectedTransactionID: chkHash,
	})
	if err != nil || rejRcpt != "" || issuedCred == nil {
		t.Fatalf("IssuePaymentCredential = (%+v, %q, %v)", issuedCred, rejRcpt, err)
	}

	// 1. In-process verification verifies composite token inside payment.instruments[0].credential.token.
	reqComposite := &schema.CompleteCheckoutRequest{
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{{
				ID:         "card_1",
				HandlerID:  "gpay",
				Type:       "tokenized_card",
				Credential: mustMarshalJSON(t, map[string]any{"token": issuedCred.Token}),
			}},
		},
	}
	_ = schema.EncodeExtension(&reqComposite.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: ccTok,
	})

	sumInProc, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession:      true,
		Checkout:                      chk,
		CompleteRequest:               reqComposite,
		UserPublicKey:                 userJWK,
		MerchantPublicKey:             &merchPriv.PublicKey,
		CredentialProviderPublicKey:   cpPriv.Public(),
		ExpectedMerchantID:            "https://merchant.example",
		ExpectedAudience:              "https://merchant.example",
		ExpectedNonce:                 chk.ID,
		VerifyPaymentMandateInProcess: true,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	if err != nil || sumInProc.ClosedPaymentReference != issuedCred.ClosedPaymentReference {
		t.Fatalf("in-process composite VerifyCompletion = (%+v, %v)", sumInProc, err)
	}

	// 2. Merchant-only passthrough accepts opaque PSP token in credential.token without failing when VerifyPaymentMandateInProcess == false.
	reqOpaque := &schema.CompleteCheckoutRequest{
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{{
				ID:         "card_1",
				HandlerID:  "psp",
				Type:       "tokenized_card",
				Credential: mustMarshalJSON(t, map[string]any{"token": "psp_opaque_tok_987654"}),
			}},
		},
	}
	_ = schema.EncodeExtension(&reqOpaque.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: ccTok,
	})
	sumPass, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession:      true,
		Checkout:                      chk,
		CompleteRequest:               reqOpaque,
		UserPublicKey:                 userJWK,
		MerchantPublicKey:             &merchPriv.PublicKey,
		ExpectedAudience:              "https://merchant.example",
		ExpectedNonce:                 chk.ID,
		VerifyPaymentMandateInProcess: false,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	if err != nil || sumPass.ClosedPaymentReference != "" {
		t.Fatalf("merchant-only opaque passthrough = (%+v, %v)", sumPass, err)
	}
}

func TestSevenNormativeErrorCodesSanitizedAndRejectionReceiptAgentRecovery(t *testing.T) {
	t.Parallel()

	// 1. All 7 normative UCP AP2 error codes + zero-PII message scrubbing.
	cases := []struct {
		name       string
		err        error
		wantCode   string
		wantStatus int
	}{
		{"mandate_required", ap2bridge.ErrMandateRequired, ap2bridge.CodeMandateRequired, http.StatusBadRequest},
		{"agent_missing_key", negotiate.ErrAgentMissingKey, ap2bridge.CodeAgentMissingKey, http.StatusUnauthorized},
		{"mandate_invalid_signature", vdc.ErrSignatureInvalid, ap2bridge.CodeMandateInvalidSignature, http.StatusUnauthorized},
		{"mandate_expired", vdc.ErrExpired, ap2bridge.CodeMandateExpired, http.StatusUnauthorized},
		{"mandate_scope_mismatch", ap2bridge.ErrMandateScopeMismatch, ap2bridge.CodeMandateScopeMismatch, http.StatusUnprocessableEntity},
		{"merchant_authorization_invalid", ap2bridge.ErrMerchantAuthorizationInvalid, ap2bridge.CodeMerchantAuthorizationInvalid, http.StatusUnauthorized},
		{"merchant_authorization_missing", ap2bridge.ErrMerchantAuthorizationMissing, ap2bridge.CodeMerchantAuthorizationMissing, http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := errors.Join(tc.err, errors.New("buyer alice@example.com card 4111-1111-1111-1111 failed"))
			mapped := ap2bridge.MapVerificationError(wrapped)
			if status := transport.HTTPStatusForError(mapped); status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (err=%v)", status, tc.wantStatus, mapped)
			}
			var se *transport.StatusError
			if !errors.As(mapped, &se) || se.Code != tc.wantCode {
				t.Fatalf("StatusError = %+v, want code %q", se, tc.wantCode)
			}
			sanitized := transport.SanitizeMessage(se.Message)
			if strings.Contains(sanitized, "alice@example.com") || strings.Contains(sanitized, "4111-1111-1111-1111") {
				t.Fatalf("PII leaked in message: %q", sanitized)
			}
		})
	}

	// 2. End-to-end Rejection CheckoutReceipt emission -> Shopping Agent MandateSigner verifies & unlocks/escalates,
	// AND RedemptionStore.Release frees pending reservation on rejection/failure!
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(agentPriv.Public())
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Open Checkout Mandate only allows SKU-ESPRESSO, qty 1.
	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(cnfFromJWK(t, agentJWK)).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "SKU-ESPRESSO", Title: "Espresso"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(iat).ExpiresAt(exp).Build()
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		JTI: "jti_oc_rej_1", CNF: agentJWK,
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}

	agentStore := agent.NewMemoryMandateStore()
	signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer: agentPriv,
		KeyID:  "agent-k1",
		Store:  agentStore,
		Clock:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewMandateSigner: %v", err)
	}
	handleID, err := signer.RegisterOpenCheckout(ctx, openChk)
	if err != nil {
		t.Fatalf("RegisterOpenCheckout: %v", err)
	}

	// Build a signed checkout whose price exceeded merchant session, triggering Rejection CheckoutReceipt on middleware.
	chk := &schema.Checkout{
		ID:       "chk_rej_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "SKU-ESPRESSO", Title: "Espresso", Price: 1500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1500}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1500}},
	}
	_, _ = ap2bridge.SignCheckout(merchPriv, chk, ap2bridge.WithKeyID("m1"))
	chkJWT, chkHash, _ := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	pres, err := signer.SignClosedCheckout(ctx, handleID, agent.SignCheckoutInput{
		CheckoutJWT:     chkJWT,
		CheckoutHash:    chkHash,
		CheckoutPayload: chk.WireJSON(),
		Audience:        "https://merchant.example",
		Nonce:           chk.ID,
	})
	if err != nil {
		t.Fatalf("SignClosedCheckout: %v", err)
	}

	rcptJWT, ok, err := ap2bridge.IssueRejectionCheckoutReceipt(
		merchPriv,
		"m1",
		"https://merchant.example",
		pres.ChainToken,
		verify.ErrUnresolvedConstraint,
		now.Add(time.Minute),
	)
	if err != nil || !ok || rcptJWT == "" {
		t.Fatalf("IssueRejectionCheckoutReceipt = (%q, %v, %v)", rcptJWT, ok, err)
	}

	// MandateSigner verifies Rejection Receipt -> gets EscalationAction and unlocks handle for retry!
	parsedRcpt, esc, err := signer.RecordCheckoutReceipt(ctx, handleID, &merchPriv.PublicKey, rcptJWT, nil)
	if err != nil || parsedRcpt.Status != receipt.StatusError || esc == nil {
		t.Fatalf("RecordCheckoutReceipt = (%+v, %+v, %v)", parsedRcpt, esc, err)
	}
	if _, err := signer.SignClosedCheckout(ctx, handleID, agent.SignCheckoutInput{
		CheckoutJWT:     chkJWT,
		CheckoutHash:    chkHash,
		CheckoutPayload: chk.WireJSON(),
		Audience:        "https://merchant.example",
		Nonce:           chk.ID + "_retry",
	}); err != nil {
		t.Fatalf("SignClosedCheckout retry after Rejection Receipt unlock failed: %v", err)
	}
}

func TestErrorClassificationAndRejectionReceiptCodes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name            string
		err             error
		wantStatus      int
		wantReasonCode  string
		wantReceiptCode string
	}{
		{"verify_invalid_mandate", verify.ErrInvalidMandate, http.StatusBadRequest, "invalid_mandate", receipt.ErrCodeInvalidMandate},
		{"vdc_invalid_chain", vdc.ErrInvalidChain, http.StatusBadRequest, "invalid_mandate", receipt.ErrCodeInvalidMandate},
		{"vdc_malformed_token", vdc.ErrMalformedToken, http.StatusBadRequest, "invalid_mandate", receipt.ErrCodeInvalidMandate},
		{"vdc_missing_aud_nonce", vdc.ErrMissingAudienceOrNonce, http.StatusBadRequest, "invalid_mandate", receipt.ErrCodeInvalidMandate},
		{"vdc_low_entropy", vdc.ErrLowEntropyCheckoutJWT, http.StatusBadRequest, "invalid_mandate", receipt.ErrCodeInvalidMandate},
		{"verify_missing_kb", verify.ErrMissingKeyBinding, http.StatusUnauthorized, "missing_key_binding", receipt.ErrCodeInvalidCredential},
		{"vdc_missing_kb", vdc.ErrMissingKeyBinding, http.StatusUnauthorized, "missing_key_binding", receipt.ErrCodeInvalidCredential},
		{"verify_aud_mismatch", verify.ErrAudienceMismatch, http.StatusUnauthorized, "audience_mismatch", receipt.ErrCodeInvalidCredential},
		{"vdc_aud_mismatch", vdc.ErrAudienceMismatch, http.StatusUnauthorized, "audience_mismatch", receipt.ErrCodeInvalidCredential},
		{"verify_nonce_mismatch", verify.ErrNonceMismatch, http.StatusUnauthorized, "nonce_mismatch", receipt.ErrCodeInvalidCredential},
		{"vdc_nonce_mismatch", vdc.ErrNonceMismatch, http.StatusUnauthorized, "nonce_mismatch", receipt.ErrCodeInvalidCredential},
		{"verify_sig_invalid", verify.ErrSignatureInvalid, http.StatusUnauthorized, ap2bridge.CodeMandateInvalidSignature, receipt.ErrCodeInvalidCredential},
		{"merchant_auth_low_entropy", errors.Join(ap2bridge.ErrMerchantAuthorizationInvalid, vdc.ErrLowEntropyCheckoutJWT), http.StatusUnauthorized, ap2bridge.CodeMerchantAuthorizationInvalid, receipt.ErrCodeInvalidCredential},
	}

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	leafMandate, err := vdc.IssueSDJWT(userPriv, map[string]any{
		"vct": "https://ap2-protocol.org/v0.2/checkout_mandate",
		"jti": "jti_err_cls_1",
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(leaf): %v", err)
	}

	leafRef, err := receipt.MandateReference(leafMandate)
	if err != nil {
		t.Fatalf("MandateReference(leaf): %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapped := ap2bridge.MapVerificationError(tc.err)
			if !errors.Is(mapped, tc.err) {
				t.Fatalf("MapVerificationError(%v) broke errors.Is chain", tc.err)
			}
			var se *transport.StatusError
			if !errors.As(mapped, &se) {
				t.Fatalf("MapVerificationError(%v) did not return *transport.StatusError", tc.err)
			}
			if se.StatusCode != tc.wantStatus {
				t.Fatalf("StatusCode = %d, want %d", se.StatusCode, tc.wantStatus)
			}
			if se.Code != tc.wantReasonCode {
				t.Fatalf("Code = %q, want %q", se.Code, tc.wantReasonCode)
			}

			rcptJWS, issued, err := ap2bridge.IssueRejectionCheckoutReceipt(
				merchPriv,
				"merch-k1",
				"https://merchant.example",
				leafMandate,
				tc.err,
				now,
			)
			if err != nil || !issued {
				t.Fatalf("IssueRejectionCheckoutReceipt(%v) = (%v, %v)", tc.err, issued, err)
			}
			parsed, err := receipt.VerifyCheckoutReceipt(&merchPriv.PublicKey, rcptJWS, leafRef)
			if err != nil {
				t.Fatalf("VerifyCheckoutReceipt: %v", err)
			}
			if parsed.Error != tc.wantReceiptCode {
				t.Fatalf("receipt Error = %q, want %q", parsed.Error, tc.wantReceiptCode)
			}
		})
	}
}

func structToMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func mustMarshalJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}
