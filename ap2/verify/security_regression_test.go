package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

func TestVerifySecurityRegressions(t *testing.T) {
	t.Parallel()

	t.Run("ExpectedTotalRejectsZeroAndMissingTotal", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
		userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

		cases := []struct {
			name    string
			payload string
		}{
			{"zero_total", `{"id":"chk_zero","currency":"USD","totals":[{"type":"total","amount":0}]}`},
			{"missing_total", `{"id":"chk_nototal","currency":"USD","totals":[]}`},
			{"missing_currency", `{"id":"chk_nocur","totals":[{"type":"total","amount":5000}]}`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, []byte(tc.payload), vdc.CheckoutJWTConfig{KeyID: "m1"})
				if err != nil {
					t.Fatalf("SignCheckoutJWT: %v", err)
				}
				cc, err := mandate.NewCheckoutMandateBuilder().
					CheckoutJWT(chkJWT).
					CheckoutHash(chkHash).
					IssuedAt(now.Unix()).
					ExpiresAt(now.Add(15 * time.Minute).Unix()).
					Build()
				if err != nil {
					t.Fatalf("CheckoutMandate Build: %v", err)
				}
				tok, err := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
					CNF: userJWK,
					KeyBinding: &vdc.KeyBindingOptions{
						HolderSigner: userPriv,
						Audience:     "https://m.example",
						Nonce:        "n1",
						IssuedAt:     now.Unix(),
					},
				})
				if err != nil {
					t.Fatalf("IssueDirectCheckoutMandate: %v", err)
				}
				_, err = verify.VerifyCheckoutMandateChain(t.Context(), tok, verify.ChainVerifyOptions{
					RootKey:           &userPriv.PublicKey,
					MerchantPublicKey: &merchPriv.PublicKey,
					ExpectedTotal:     &mandate.Amount{Amount: 5000, Currency: "USD"},
					ExpectedAudience:  "https://m.example",
					ExpectedNonce:     "n1",
					Clock:             func() time.Time { return now },
				})
				if !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
					t.Fatalf("%s: got %v, want ErrCheckoutDigestMismatch", tc.name, err)
				}
			})
		}
	})

	t.Run("CrossMandateRejectsZeroTotalMismatch", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
		userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

		payload := []byte(`{"id":"chk_zero_cross","currency":"USD","totals":[{"type":"total","amount":0}]}`)
		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, payload, vdc.CheckoutJWTConfig{KeyID: "m1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		cc, _ := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(chkJWT).
			CheckoutHash(chkHash).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		ccTok, _ := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "https://m.example",
				Nonce:        "n2",
				IssuedAt:     now.Unix(),
			},
		})
		cp, _ := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "m1", Name: "M"}).
			PaymentAmount(mandate.Amount{Amount: 9999, Currency: "USD"}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pi1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		cpTok, _ := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "https://m.example",
				Nonce:        "n2",
				IssuedAt:     now.Unix(),
			},
		})
		_, err = verify.VerifyDirectContext(t.Context(), verify.DirectV2Input{
			CheckoutMandateToken: ccTok,
			PaymentMandateToken:  cpTok,
		}, verify.ChainVerifyOptions{
			RootKey:           &userPriv.PublicKey,
			MerchantPublicKey: &merchPriv.PublicKey,
			ExpectedAudience:  "https://m.example",
			ExpectedNonce:     "n2",
			Clock:             func() time.Time { return now },
		})
		if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("expected ErrPaymentBindingMismatch for 0 vs 9999, got %v", err)
		}
	})

	t.Run("ExtractCheckoutContextRejectsDuplicateTotalsNegativeAndDuplicateKeys", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"duplicate_total_entries", `{"id":"c1","currency":"USD","totals":[{"type":"total","amount":100},{"type":"total","amount":9999}]}`},
			{"negative_total", `{"id":"c1","currency":"USD","totals":[{"type":"total","amount":-100}]}`},
			{"negative_line_item_qty", `{"id":"c1","currency":"USD","line_items":[{"id":"sku1","quantity":-1}]}`},
			{"duplicate_json_key", `{"id":"c1","id":"c2","currency":"USD"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if _, err := verify.ExtractCheckoutContext([]byte(tc.raw)); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
					t.Fatalf("%s: got %v, want ErrCheckoutDigestMismatch", tc.name, err)
				}
			})
		}
	})

	t.Run("MaxFlowRejectsNegativeCartQuantityAndOverflow", func(t *testing.T) {
		t.Parallel()
		reqs := []mandate.LineItemRequirements{
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "SKU1", Title: "One"}}, Quantity: 1},
		}
		err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: 1},
			{ID: "SKU_EVIL", Quantity: -1},
		}, reqs)
		if !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("negative cart quantity: got %v, want ErrUnresolvedConstraint", err)
		}

		err = verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "SKU1", Quantity: math.MaxInt64},
			{ID: "SKU1", Quantity: 1},
		}, reqs)
		if !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("cart overflow: got %v, want ErrUnresolvedConstraint", err)
		}
	})

	t.Run("PresetPaymentInstrumentExtensionTamperRejected", func(t *testing.T) {
		t.Parallel()
		open := &mandate.OpenPaymentMandate{
			VCT: mandate.VCTOpenPaymentMandate,
			CNF: map[string]any{"jwk": map[string]any{"kty": "EC"}},
			PaymentInstrument: &mandate.PaymentInstrument{
				ID:   "pi_x402",
				Type: "x402",
				Extensions: map[string]json.RawMessage{
					"network":       json.RawMessage(`"base-mainnet"`),
					"payee_address": json.RawMessage(`"0xGOOD"`),
				},
			},
			TypedConstraints: mandate.ConstraintList{
				mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_1"},
			},
		}
		closed := &mandate.PaymentMandate{
			VCT:           mandate.VCTPaymentMandate,
			TransactionID: "tx_1",
			Payee:         mandate.Merchant{ID: "m1", Name: "M"},
			PaymentAmount: mandate.Amount{Amount: 100, Currency: "USD"},
			PaymentInstrument: mandate.PaymentInstrument{
				ID:   "pi_x402",
				Type: "x402",
				Extensions: map[string]json.RawMessage{
					"network":       json.RawMessage(`"base-mainnet"`),
					"payee_address": json.RawMessage(`"0xEVIL"`),
				},
			},
		}
		if err := verify.CheckPresetPaymentClaims(open, closed); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("tampered extension: got %v, want ErrPresetClaimMismatch", err)
		}
		// Canonical formatting difference must still pass.
		closed.PaymentInstrument.Extensions["payee_address"] = json.RawMessage(` "0xGOOD" `)
		if err := verify.CheckPresetPaymentClaims(open, closed); err != nil {
			t.Fatalf("canonical equal extension failed: %v", err)
		}
		// Missing extension must fail closed.
		delete(closed.PaymentInstrument.Extensions, "payee_address")
		if err := verify.CheckPresetPaymentClaims(open, closed); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("missing extension: got %v, want ErrPresetClaimMismatch", err)
		}
	})

	t.Run("PaymentConstraintsRejectEmptyCurrencyEmptyInstAndNegativeUses", func(t *testing.T) {
		t.Parallel()
		reg := verify.DefaultConstraintRegistry()
		closed := &mandate.PaymentMandate{
			VCT:               mandate.VCTPaymentMandate,
			TransactionID:     "tx_1",
			Payee:             mandate.Merchant{ID: "m1", Name: "M"},
			PaymentAmount:     mandate.Amount{Amount: 100, Currency: "USD"},
			PaymentInstrument: mandate.PaymentInstrument{ID: "pi_1", Type: "card"},
		}
		opEmptyCur := &mandate.OpenPaymentMandate{
			VCT: mandate.VCTOpenPaymentMandate,
			TypedConstraints: mandate.ConstraintList{
				mandate.PaymentAmountRangeConstraint{Currency: "", Max: 500},
			},
		}
		if err := reg.EvaluatePayment(opEmptyCur, closed, "oc_1", nil); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("empty amount_range currency: got %v, want ErrUnresolvedConstraint", err)
		}

		maxOcc := int64(3)
		opNegUses := &mandate.OpenPaymentMandate{
			VCT: mandate.VCTOpenPaymentMandate,
			TypedConstraints: mandate.ConstraintList{
				mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 500},
				mandate.PaymentBudgetConstraint{Currency: "USD", Max: 1000},
				mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyOnDemand, MaxOccurrences: &maxOcc},
			},
		}
		if err := reg.EvaluatePayment(opNegUses, closed, "oc_1", &verify.MandateUsageContext{
			PastSpend: 0,
			TotalUses: -1,
		}); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("negative TotalUses: got %v, want ErrUnresolvedConstraint", err)
		}
	})
}

func TestCheckoutJWTOmittedFinancialFieldsFailClosed(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}

	// Verify ExtractCheckoutContext sets HasTotal accurately.
	for _, tc := range []struct {
		name     string
		raw      string
		wantHas  bool
		wantAmt  int64
		wantCurr string
	}{
		{"omitted_fields", `{"id":"chk_1","line_items":[]}`, false, 0, ""},
		{"subtotal_only", `{"id":"chk_2","currency":"USD","totals":[{"type":"subtotal","amount":5000}]}`, false, 0, "USD"},
		{"zero_total", `{"id":"chk_3","currency":"USD","totals":[{"type":"total","amount":0}]}`, true, 0, "USD"},
		{"nonzero_total", `{"id":"chk_4","currency":"USD","totals":[{"type":"total","amount":5000}]}`, true, 5000, "USD"},
	} {
		got, err := verify.ExtractCheckoutContext([]byte(tc.raw))
		if err != nil {
			t.Fatalf("ExtractCheckoutContext(%s): %v", tc.name, err)
		}
		if got.HasTotal != tc.wantHas || got.TotalAmount != tc.wantAmt || got.Currency != tc.wantCurr {
			t.Fatalf("ExtractCheckoutContext(%s) = {HasTotal:%v TotalAmount:%d Currency:%q}, want {%v %d %q}",
				tc.name, got.HasTotal, got.TotalAmount, got.Currency, tc.wantHas, tc.wantAmt, tc.wantCurr)
		}
	}

	issueDirectPair := func(t *testing.T, payload any, payAmt mandate.Amount, nonce string) (string, string) {
		t.Helper()
		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, payload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		cc, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(chkJWT).
			CheckoutHash(chkHash).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("CheckoutMandate Build: %v", err)
		}
		ccTok, err := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "https://merchant.example",
				Nonce:        nonce,
				IssuedAt:     now.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectCheckoutMandate: %v", err)
		}
		cp, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Shop"}).
			PaymentAmount(payAmt).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pi_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		cpTok, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
			CNF: userJWK,
			KeyBinding: &vdc.KeyBindingOptions{
				HolderSigner: userPriv,
				Audience:     "https://merchant.example",
				Nonce:        nonce,
				IssuedAt:     now.Unix(),
			},
		})
		if err != nil {
			t.Fatalf("IssueDirectPaymentMandate: %v", err)
		}
		return ccTok, cpTok
	}

	issueAutonomousPair := func(t *testing.T, payload map[string]any, payAmt mandate.Amount, nonce string) (string, string) {
		t.Helper()
		autoPayload := make(map[string]any, len(payload)+1)
		for k, v := range payload {
			autoPayload[k] = v
		}
		autoPayload["line_items"] = []map[string]any{{"id": "sku_1", "quantity": 1}}

		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, autoPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		oc, err := mandate.NewOpenCheckoutMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.CheckoutLineItemsConstraint{
				Items: []mandate.LineItemRequirements{{
					ID:              "req_1",
					AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Item"}},
					Quantity:        1,
				}},
			}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("OpenCheckout Build: %v", err)
		}
		ocTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
		}
		ocHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, ocTok)
		if err != nil {
			t.Fatalf("DigestTokenWithAlg(oc): %v", err)
		}
		cc, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(chkJWT).
			CheckoutHash(chkHash).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("CheckoutMandate Build: %v", err)
		}
		chkChain, err := vdc.DelegateMandate(ocTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://merchant.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}, cc)
		if err != nil {
			t.Fatalf("DelegateMandate(chk): %v", err)
		}
		op, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: ocHash}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("OpenPayment Build: %v", err)
		}
		opTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{})
		if err != nil {
			t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
		}
		cp, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Shop"}).
			PaymentAmount(payAmt).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pi_1", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatalf("PaymentMandate Build: %v", err)
		}
		payChain, err := vdc.DelegateMandate(opTok, agentPriv, vdc.DelegateHopOptions{
			Audience: "https://merchant.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}, cp)
		if err != nil {
			t.Fatalf("DelegateMandate(pay): %v", err)
		}
		return chkChain, payChain
	}

	omittedCases := []struct {
		name    string
		payload map[string]any
		payAmt  mandate.Amount
	}{
		{
			name:    "minimal_omitted_fields",
			payload: map[string]any{"id": "chk_omitted_fields_1", "line_items": []any{}},
			payAmt:  mandate.Amount{Amount: 99999, Currency: "EUR"},
		},
		{
			name: "non_total_type_subtotal_only",
			payload: map[string]any{
				"id":       "chk_subtotal_only",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "subtotal", "amount": 5000}},
			},
			payAmt: mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "omitted_currency",
			payload: map[string]any{
				"id":     "chk_no_currency",
				"totals": []map[string]any{{"type": "total", "amount": 5000}},
			},
			payAmt: mandate.Amount{Amount: 5000, Currency: "USD"},
		},
		{
			name: "zero_total_with_nonzero_payment",
			payload: map[string]any{
				"id":       "chk_zero_mismatch",
				"currency": "USD",
				"totals":   []map[string]any{{"type": "total", "amount": 0}},
			},
			payAmt: mandate.Amount{Amount: 99999, Currency: "USD"},
		},
	}

	for _, tc := range omittedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nonce := "nonce-" + tc.name
			dirChk, dirPay := issueDirectPair(t, tc.payload, tc.payAmt, nonce)

			// 1. VerifyCheckoutMandateChain with ExpectedTotal must return ErrCheckoutDigestMismatch.
			_, err := verify.VerifyCheckoutMandateChain(ctx, dirChk, verify.ChainVerifyOptions{
				RootKey:           &userPriv.PublicKey,
				MerchantPublicKey: &merchPriv.PublicKey,
				ExpectedTotal:     &mandate.Amount{Amount: 5000, Currency: "USD"},
				ExpectedAudience:  "https://merchant.example",
				ExpectedNonce:     nonce,
				Clock:             fixedClock,
			})
			if !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
				t.Fatalf("VerifyCheckoutMandateChain(%s): got %v, want ErrCheckoutDigestMismatch", tc.name, err)
			}

			// 2. VerifyDirectV2Context without ExpectedTotal must still return ErrPaymentBindingMismatch.
			_, err = verify.VerifyDirectV2Context(ctx, verify.DirectV2Input{
				CheckoutMandateToken: dirChk,
				PaymentMandateToken:  dirPay,
			}, verify.ChainVerifyOptions{
				RootKey:           &userPriv.PublicKey,
				MerchantPublicKey: &merchPriv.PublicKey,
				ExpectedAudience:  "https://merchant.example",
				ExpectedNonce:     nonce,
				Clock:             fixedClock,
			})
			if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
				t.Fatalf("VerifyDirectV2Context(%s): got %v, want ErrPaymentBindingMismatch", tc.name, err)
			}

			// 3. VerifyAutonomousV2Context without ExpectedTotal must also return ErrPaymentBindingMismatch.
			autoChk, autoPay := issueAutonomousPair(t, tc.payload, tc.payAmt, nonce+"-auto")
			_, err = verify.VerifyAutonomousV2Context(ctx, verify.AutonomousV2Input{
				CheckoutMandateChain: autoChk,
				PaymentMandateChain:  autoPay,
			}, verify.ChainVerifyOptions{
				RootKey:           &userPriv.PublicKey,
				MerchantPublicKey: &merchPriv.PublicKey,
				ExpectedAudience:  "https://merchant.example",
				ExpectedNonce:     nonce + "-auto",
				Clock:             fixedClock,
			})
			if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
				t.Fatalf("VerifyAutonomousV2Context(%s): got %v, want ErrPaymentBindingMismatch", tc.name, err)
			}
		})
	}

	t.Run("ExpectedTotalEmptyCurrencyFailsClosed", func(t *testing.T) {
		t.Parallel()
		payload := map[string]any{
			"id":     "chk_empty_cur",
			"totals": []map[string]any{{"type": "total", "amount": 5000}},
		}
		dirChk, _ := issueDirectPair(t, payload, mandate.Amount{Amount: 5000, Currency: "USD"}, "nonce-empty-cur")
		_, err := verify.VerifyCheckoutMandateChain(ctx, dirChk, verify.ChainVerifyOptions{
			RootKey:           &userPriv.PublicKey,
			MerchantPublicKey: &merchPriv.PublicKey,
			ExpectedTotal:     &mandate.Amount{Amount: 5000, Currency: ""},
			ExpectedAudience:  "https://merchant.example",
			ExpectedNonce:     "nonce-empty-cur",
			Clock:             fixedClock,
		})
		if !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
			t.Fatalf("ExpectedTotal with empty currency: got %v, want ErrCheckoutDigestMismatch", err)
		}
	})

	t.Run("ValidZeroDollarFreeCheckoutSucceeds", func(t *testing.T) {
		t.Parallel()
		payload := map[string]any{
			"id":       "chk_free_0",
			"currency": "USD",
			"totals":   []map[string]any{{"type": "total", "amount": 0}},
		}
		dirChk, dirPay := issueDirectPair(t, payload, mandate.Amount{Amount: 0, Currency: "USD"}, "nonce-free")
		if _, err := verify.VerifyDirectV2Context(ctx, verify.DirectV2Input{
			CheckoutMandateToken: dirChk,
			PaymentMandateToken:  dirPay,
		}, verify.ChainVerifyOptions{
			RootKey:           &userPriv.PublicKey,
			MerchantPublicKey: &merchPriv.PublicKey,
			ExpectedTotal:     &mandate.Amount{Amount: 0, Currency: "USD"},
			ExpectedAudience:  "https://merchant.example",
			ExpectedNonce:     "nonce-free",
			Clock:             fixedClock,
		}); err != nil {
			t.Fatalf("valid $0 free checkout failed: %v", err)
		}
	})

	t.Run("RequireCheckoutMerchantOptIn", func(t *testing.T) {
		t.Parallel()
		payloadNoMerchant := map[string]any{
			"id":       "chk_ucp_no_merchant",
			"currency": "USD",
			"totals":   []map[string]any{{"type": "total", "amount": 2500}},
		}
		dirChk, dirPay := issueDirectPair(t, payloadNoMerchant, mandate.Amount{Amount: 2500, Currency: "USD"}, "nonce-merch")

		// Default (RequireCheckoutMerchant: false) preserves UCP compatibility.
		if _, err := verify.VerifyDirectV2Context(ctx, verify.DirectV2Input{
			CheckoutMandateToken: dirChk,
			PaymentMandateToken:  dirPay,
		}, verify.ChainVerifyOptions{
			RootKey:           &userPriv.PublicKey,
			MerchantPublicKey: &merchPriv.PublicKey,
			ExpectedAudience:  "https://merchant.example",
			ExpectedNonce:     "nonce-merch",
			Clock:             fixedClock,
		}); err != nil {
			t.Fatalf("default UCP checkout without merchant should pass, got: %v", err)
		}

		// Opt-in strict mode rejects missing merchant.
		_, err := verify.VerifyDirectV2Context(ctx, verify.DirectV2Input{
			CheckoutMandateToken: dirChk,
			PaymentMandateToken:  dirPay,
		}, verify.ChainVerifyOptions{
			RootKey:                 &userPriv.PublicKey,
			MerchantPublicKey:       &merchPriv.PublicKey,
			RequireCheckoutMerchant: true,
			ExpectedAudience:        "https://merchant.example",
			ExpectedNonce:           "nonce-merch",
			Clock:                   fixedClock,
		})
		if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("RequireCheckoutMerchant=true: got %v, want ErrPaymentBindingMismatch", err)
		}
	})
}
