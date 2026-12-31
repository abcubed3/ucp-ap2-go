package ap2bridge_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/provider"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/schema"
)

func TestExtractCompositeWithoutCPKeyLeavesCompositeNil(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(other): %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("chk_hash_123").
		Payee(mandate.Merchant{ID: "https://merchant.example", Name: "Shop"}).
		PaymentAmount(mandate.Amount{Amount: 1500, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card"}).
		IssuedAt(iat).ExpiresAt(exp).Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	pmChain, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		JTI: "pm_1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        "chk_1",
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	// Build a composite token with a forged outer transaction_id signed by an attacker key.
	forgedPayload, err := json.Marshal(provider.CompositePaymentToken{
		TokenID:                "tok_forged",
		ISS:                    "https://evil.example",
		PaymentMandateChain:    pmChain,
		TransactionID:          "forged_txn_id",
		ClosedPaymentReference: "forged_ref",
		IAT:                    iat,
		EXP:                    exp,
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	forgedTok, err := vdc.SignJWS(otherPriv, vdc.JWSHeader{Typ: provider.TypCompositePaymentToken}, forgedPayload)
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}

	req := &schema.CompleteCheckoutRequest{
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{{
				ID:         "card_1",
				HandlerID:  "gpay",
				Type:       "tokenized_card",
				Credential: mustMarshalJSON(t, map[string]any{"token": forgedTok}),
			}},
		},
	}

	// 1. Without CP public key: extracts only inner dSD-JWT chain; Composite MUST stay nil.
	ext, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CompleteRequest: req,
	}, nil, now)
	if err != nil {
		t.Fatalf("ExtractPaymentMandateFromRequest(no cpPub): %v", err)
	}
	if ext == nil || ext.Token != pmChain {
		t.Fatalf("expected inner pmChain to be extracted, got %+v", ext)
	}
	if ext.Composite != nil {
		t.Fatalf("expected Composite to be nil when CP key is absent, got %+v", ext.Composite)
	}

	// 2. Duplicate JSON keys inside unverified composite wrapper must not extract.
	dupHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"` + provider.TypCompositePaymentToken + `"}`))
	dupPay := base64.RawURLEncoding.EncodeToString([]byte(`{"payment_mandate_chain":"` + pmChain + `","payment_mandate_chain":"evil"}`))
	dupSig := base64.RawURLEncoding.EncodeToString([]byte("sig"))
	dupReq := &schema.CompleteCheckoutRequest{
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{{
				ID:         "card_1",
				HandlerID:  "gpay",
				Type:       "tokenized_card",
				Credential: mustMarshalJSON(t, map[string]any{"token": dupHdr + "." + dupPay + "." + dupSig}),
			}},
		},
	}
	dupExt, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CompleteRequest: dupReq,
	}, nil, now)
	if err != nil || dupExt != nil {
		t.Fatalf("expected duplicate-key unverified wrapper to be ignored, got (%+v, %v)", dupExt, err)
	}

	// 3. With CP public key: forged composite JWS signature MUST fail closed.
	_, err = ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CompleteRequest:             req,
		CredentialProviderPublicKey: &cpPriv.PublicKey,
	}, nil, now)
	if !errors.Is(err, ap2bridge.ErrMandateInvalidSignature) {
		t.Fatalf("expected ErrMandateInvalidSignature for forged composite token, got %v", err)
	}
	_ = ctx
}

func TestVerifyCompletionMissingCheckoutBindingWithoutMerchantKey(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}

	chk := &schema.Checkout{
		ID:       "chk_bind_1",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Coffee", Price: 1200},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1200}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1200}},
	}
	if _, err := ap2bridge.SignCheckout(merchPriv, chk, ap2bridge.WithKeyID("m1")); err != nil {
		t.Fatalf("SignCheckout: %v", err)
	}
	chkJWT, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}
	cm, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(iat).ExpiresAt(exp).Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build: %v", err)
	}
	ccTok, err := vdc.IssueDirectCheckoutMandate(userPriv, cm, vdc.MandateIssueOptions{
		JTI: "cc_bind_1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "https://merchant.example",
			Nonce:        chk.ID,
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate: %v", err)
	}

	req := &schema.CompleteCheckoutRequest{}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: ccTok,
	}); err != nil {
		t.Fatalf("EncodeExtension: %v", err)
	}

	// 1. Supplying CheckoutPayload without a merchant key succeeds by binding the payload (without AllowMissingCheckoutPayload).
	sum, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		CheckoutPayload:          chk.WireJSON(),
		CompleteRequest:          req,
		UserPublicKey:            userJWK,
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            chk.ID,
		VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	if err != nil || sum == nil {
		t.Fatalf("VerifyCompletion with CheckoutPayload failed: sum=%+v err=%v", sum, err)
	}

	// 2. Omitting CheckoutPayload, MerchantPublicKey, and ExpectedCheckoutDigest+ExpectedTotal fails closed with ErrMissingCheckoutBinding.
	_, err = ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
		AllowUnnegotiatedSession: true,
		CompleteRequest:          req,
		UserPublicKey:            userJWK,
		ExpectedAudience:         "https://merchant.example",
		ExpectedNonce:            chk.ID,
		VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
	})
	if !errors.Is(err, verify.ErrMissingCheckoutBinding) {
		t.Fatalf("expected ErrMissingCheckoutBinding when payload and merchant key omitted, got %v", err)
	}
}

func TestExtractPaymentMandateRejectsUnverifiedRawWhenCPKeyConfigured(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reqRaw := &schema.CompleteCheckoutRequest{
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{{
				ID:         "card_1",
				HandlerID:  "gpay",
				Type:       "tokenized_card",
				Credential: mustMarshalJSON(t, map[string]any{"token": "hdr.pay.sig~kb"}),
			}},
		},
	}
	if _, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CompleteRequest:             reqRaw,
		CredentialProviderPublicKey: &cpPriv.PublicKey,
	}, nil, now); !errors.Is(err, ap2bridge.ErrMandateInvalidSignature) {
		t.Fatalf("expected ErrMandateInvalidSignature for raw chain with CP key, got %v", err)
	}

	reqJSONObj := &schema.CompleteCheckoutRequest{
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{{
				ID:         "card_1",
				HandlerID:  "gpay",
				Type:       "tokenized_card",
				Credential: mustMarshalJSON(t, map[string]any{"payment_mandate_chain": "hdr.pay.sig~kb"}),
			}},
		},
	}
	if _, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CompleteRequest:             reqJSONObj,
		CredentialProviderPublicKey: &cpPriv.PublicKey,
	}, nil, now); !errors.Is(err, ap2bridge.ErrMandateInvalidSignature) {
		t.Fatalf("expected ErrMandateInvalidSignature for JSON composite with CP key, got %v", err)
	}

	blk := &ap2bridge.AP2CheckoutBlock{PaymentMandate: "hdr.pay.sig~kb"}
	ext, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CredentialProviderPublicKey: &cpPriv.PublicKey,
	}, blk, now)
	if err != nil || ext != nil {
		t.Fatalf("expected legacy ap2.payment_mandate fallback disabled when CP key set, got (%+v, %v)", ext, err)
	}
}

func TestVerifyCompletionEmbeddedCheckoutOmittedFinancialFieldsFailClosed(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	iat := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}

	buildEmbeddedMandate := func(t *testing.T, embeddedPayload map[string]any, nonce string) (string, string) {
		t.Helper()
		rawEmb, err := json.Marshal(embeddedPayload)
		if err != nil {
			t.Fatalf("json.Marshal(embedded): %v", err)
		}
		signedEmb, _, err := ap2bridge.SignCheckoutRaw(merchPriv, rawEmb, ap2bridge.WithKeyID("m1"))
		if err != nil {
			t.Fatalf("SignCheckoutRaw: %v", err)
		}
		var embObj map[string]any
		if err := json.Unmarshal(signedEmb, &embObj); err != nil {
			t.Fatalf("json.Unmarshal(signedEmb): %v", err)
		}

		// Sign a valid checkout_jwt carrying matching total & currency so VerifyCheckoutMandateChain
		// passes and verification reaches verifyEmbeddedCheckoutTerms on the embedded checkout object.
		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
			"id":       "chk_emb_outer",
			"currency": "USD",
			"totals":   []map[string]any{{"type": "total", "amount": 5000}},
		}, vdc.CheckoutJWTConfig{KeyID: "m1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}

		claims := map[string]any{
			"vct":           mandate.VCTCheckoutMandate,
			"checkout_jwt":  chkJWT,
			"checkout_hash": chkHash,
			"checkout":      embObj,
			"iat":           iat,
			"exp":           exp,
		}
		sdTok, err := vdc.IssueSDJWT(userPriv, claims, vdc.IssueOptions{
			CNF: userJWK,
		})
		if err != nil {
			t.Fatalf("IssueSDJWT: %v", err)
		}
		ccTok, err := vdc.AttachKeyBinding(sdTok, userPriv, vdc.KeyBindingOptions{
			Audience: "https://merchant.example",
			Nonce:    nonce,
			IssuedAt: iat,
		})
		if err != nil {
			t.Fatalf("AttachKeyBinding: %v", err)
		}
		return ccTok, chkHash
	}

	rejectCases := []struct {
		name            string
		embeddedPayload map[string]any
		expectedTotal   *mandate.Amount
		expectedCommit  *mandate.Amount
	}{
		{
			name:            "omitted_totals_and_currency_with_expected_total",
			embeddedPayload: map[string]any{"id": "chk_emb_1", "line_items": []any{}},
			expectedTotal:   &mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "subtotal_only_with_expected_total",
			embeddedPayload: map[string]any{
				"id":       "chk_emb_2",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "subtotal", "amount": 5000}},
			},
			expectedTotal: &mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "omitted_currency_with_expected_total",
			embeddedPayload: map[string]any{
				"id":     "chk_emb_3",
				"totals": []map[string]any{{"type": "total", "amount": 5000}},
			},
			expectedTotal: &mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "zero_total_with_nonzero_expected_total",
			embeddedPayload: map[string]any{
				"id":       "chk_emb_4",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "total", "amount": 0}},
			},
			expectedTotal: &mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "omitted_currency_with_expected_commitment_total",
			embeddedPayload: map[string]any{
				"id":     "chk_emb_5",
				"totals": []map[string]any{{"type": "total", "amount": 5000}},
			},
			expectedTotal:  &mandate.Amount{Amount: 5000, Currency: "USD"},
			expectedCommit: &mandate.Amount{Amount: 5000, Currency: "USD"},
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nonce := "nonce_" + tc.name
			ccTok, chkHash := buildEmbeddedMandate(t, tc.embeddedPayload, nonce)
			req := &schema.CompleteCheckoutRequest{}
			if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
				CheckoutMandate: ccTok,
			}); err != nil {
				t.Fatalf("EncodeExtension: %v", err)
			}

			_, err := ap2bridge.VerifyCompletion(ctx, ap2bridge.CompletionInput{
				AllowUnnegotiatedSession: true,
				CompleteRequest:          req,
				ExpectedCheckoutDigest:   chkHash,
				ExpectedTotal:            tc.expectedTotal,
				ExpectedCommitmentTotal:  tc.expectedCommit,
				UserPublicKey:            userJWK,
				MerchantPublicKey:        &merchPriv.PublicKey,
				ExpectedAudience:         "https://merchant.example",
				ExpectedNonce:            nonce,
				RequireEmbeddedCheckout:  true,
				VerifyOptions:            verify.ChainVerifyOptions{Clock: func() time.Time { return now.Add(time.Minute) }},
			})
			if !errors.Is(err, ap2bridge.ErrMandateScopeMismatch) {
				t.Fatalf("%s: got err=%v, want ErrMandateScopeMismatch", tc.name, err)
			}
		})
	}
}

func TestExtractPaymentMandateAllowLegacyOptIn(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(cp): %v", err)
	}
	blk := &ap2bridge.AP2CheckoutBlock{PaymentMandate: "  hdr.pay.sig~kb  "}

	t.Run("disabled_by_default_without_cp_key", func(t *testing.T) {
		t.Parallel()
		ext, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{}, blk, now)
		if err != nil || ext != nil {
			t.Fatalf("got (%+v, %v), want (nil, nil)", ext, err)
		}
	})

	t.Run("enabled_without_cp_key_extracts_legacy_field", func(t *testing.T) {
		t.Parallel()
		ext, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
			AllowLegacyAP2PaymentMandate: true,
		}, blk, now)
		if err != nil {
			t.Fatalf("ExtractPaymentMandateFromRequest: %v", err)
		}
		if ext == nil || ext.Source != "ap2.payment_mandate" || ext.Token != "hdr.pay.sig~kb" {
			t.Fatalf("got %+v, want Source=%q Token=%q", ext, "ap2.payment_mandate", "hdr.pay.sig~kb")
		}
	})

	t.Run("cp_key_blocks_legacy_even_when_opted_in", func(t *testing.T) {
		t.Parallel()
		ext, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
			AllowLegacyAP2PaymentMandate: true,
			CredentialProviderPublicKey:  &cpPriv.PublicKey,
		}, blk, now)
		if err != nil || ext != nil {
			t.Fatalf("got (%+v, %v), want (nil, nil)", ext, err)
		}
	})

	t.Run("verify_completion_strict_vs_legacy_opt_in", func(t *testing.T) {
		t.Parallel()
		fx := newAutonomousBridgeFixture(t, 25000)
		chk, req := fx.buildClosedCompletion(t, "chk_legacy_optin", "jti_cc_leg", "jti_cp_leg", 12000)

		baseIn := ap2bridge.CompletionInput{
			PreviousSession:               fx.session,
			CurrentSession:                fx.session,
			Checkout:                      chk,
			CompleteRequest:               req,
			UserPublicKey:                 fx.userJWK,
			AgentPublicKey:                fx.agentJWK,
			MerchantPublicKey:             &fx.merchantPriv.PublicKey,
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
			},
		}

		if _, err := ap2bridge.VerifyCompletion(t.Context(), baseIn); !errors.Is(err, ap2bridge.ErrMandateRequired) {
			t.Fatalf("strict mode VerifyCompletion err = %v, want ErrMandateRequired", err)
		}

		optIn := baseIn
		optIn.AllowLegacyAP2PaymentMandate = true
		if _, err := ap2bridge.VerifyCompletion(t.Context(), optIn); err != nil {
			t.Fatalf("legacy opt-in VerifyCompletion err = %v, want nil", err)
		}
	})
}
