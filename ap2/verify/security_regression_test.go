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

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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
