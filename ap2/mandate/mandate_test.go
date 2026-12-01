package mandate_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

func TestMandateBuildersAndOmitzeroJSON(t *testing.T) {
	t.Parallel()

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_1").
		Issuer("did:web:user.example").
		Subject("agent:assistant").
		MaxAmount(mandate.Money{AmountMinor: 5000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		IssuedAt(1700000000).
		ExpiresAt(1700003600).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate Build() failed: %v", err)
	}

	ocJSON, err := json.Marshal(oc)
	if err != nil {
		t.Fatalf("json.Marshal(OpenCheckoutMandate) failed: %v", err)
	}
	if strings.Contains(string(ocJSON), "not_before") || strings.Contains(string(ocJSON), "cart_items") {
		t.Fatalf("expected zero optional fields omitted via omitzero, got %s", ocJSON)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_1").
		CheckoutID("chk_1").
		MerchantID("merchant.example.com").
		CheckoutHash("abc123").
		Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		AddLineItem(mandate.LineItem{
			SKU:       "SKU-1",
			Quantity:  2,
			UnitPrice: mandate.Money{AmountMinor: 1250, Currency: "USD"},
		}).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build() failed: %v", err)
	}
	if cc.MandateType != mandate.TypeClosedCheckout {
		t.Fatalf("MandateType = %q, want %q", cc.MandateType, mandate.TypeClosedCheckout)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_1").
		MaxAmount(mandate.Money{AmountMinor: 5000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		AllowedInstruments("tokenized_card").
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build() failed: %v", err)
	}
	if op.MandateType != mandate.TypeOpenPayment {
		t.Fatalf("MandateType = %q, want %q", op.MandateType, mandate.TypeOpenPayment)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_1").
		MerchantID("merchant.example.com").
		CheckoutMandateHash("hash_cc_1").
		Amount(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card", Last4: "4242"}).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build() failed: %v", err)
	}
	cpJSON, err := json.Marshal(cp)
	if err != nil {
		t.Fatalf("json.Marshal(ClosedPaymentMandate) failed: %v", err)
	}
	if strings.Contains(string(cpJSON), "open_payment_mandate_hash") || strings.Contains(string(cpJSON), "payer_id") {
		t.Fatalf("expected zero optional fields omitted via omitzero, got %s", cpJSON)
	}
}

func TestMandateValidationErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		fn   func() error
	}{
		{
			name: "negative_money",
			fn: func() error {
				return mandate.Money{AmountMinor: -1, Currency: "USD"}.Validate()
			},
		},
		{
			name: "lowercase_currency",
			fn: func() error {
				return mandate.Money{AmountMinor: 100, Currency: "usd"}.Validate()
			},
		},
		{
			name: "short_currency",
			fn: func() error {
				return mandate.Money{AmountMinor: 100, Currency: "US"}.Validate()
			},
		},
		{
			name: "missing_closed_checkout_hash",
			fn: func() error {
				_, err := mandate.NewClosedCheckoutMandateBuilder().
					MandateID("m1").
					CheckoutID("c1").
					MerchantID("m.example").
					Total(mandate.Money{AmountMinor: 100, Currency: "USD"}).
					Build()
				return err
			},
		},
		{
			name: "zero_closed_payment_amount",
			fn: func() error {
				_, err := mandate.NewClosedPaymentMandateBuilder().
					MandateID("m2").
					MerchantID("m.example").
					CheckoutMandateHash("h1").
					Amount(mandate.Money{AmountMinor: 0, Currency: "USD"}).
					Instrument(mandate.PaymentInstrument{ID: "i1", Type: "card"}).
					Build()
				return err
			},
		},
		{
			name: "inverted_time_window",
			fn: func() error {
				_, err := mandate.NewOpenCheckoutMandateBuilder().
					MandateID("m3").
					NotBefore(200).
					ExpiresAt(100).
					Build()
				return err
			},
		},
		{
			name: "empty_open_checkout_mandate_type",
			fn: func() error {
				m := &mandate.OpenCheckoutMandate{
					MandateID: "m_oc",
				}
				return m.Validate()
			},
		},
		{
			name: "wrong_open_checkout_mandate_type",
			fn: func() error {
				m := &mandate.OpenCheckoutMandate{
					MandateType: mandate.TypeOpenPayment,
					MandateID:   "m_oc",
				}
				return m.Validate()
			},
		},
		{
			name: "empty_closed_checkout_mandate_type",
			fn: func() error {
				m := &mandate.ClosedCheckoutMandate{
					MandateID:    "m_cc",
					CheckoutID:   "chk_1",
					MerchantID:   "merchant.example",
					CheckoutHash: "hash_1",
					Total:        mandate.Money{AmountMinor: 100, Currency: "USD"},
				}
				return m.Validate()
			},
		},
		{
			name: "wrong_closed_checkout_mandate_type",
			fn: func() error {
				m := &mandate.ClosedCheckoutMandate{
					MandateType:  mandate.TypeOpenCheckout,
					MandateID:    "m_cc",
					CheckoutID:   "chk_1",
					MerchantID:   "merchant.example",
					CheckoutHash: "hash_1",
					Total:        mandate.Money{AmountMinor: 100, Currency: "USD"},
				}
				return m.Validate()
			},
		},
		{
			name: "empty_open_payment_mandate_type",
			fn: func() error {
				m := &mandate.OpenPaymentMandate{
					MandateID: "m_op",
				}
				return m.Validate()
			},
		},
		{
			name: "wrong_open_payment_mandate_type",
			fn: func() error {
				m := &mandate.OpenPaymentMandate{
					MandateType: mandate.TypeClosedPayment,
					MandateID:   "m_op",
				}
				return m.Validate()
			},
		},
		{
			name: "empty_closed_payment_mandate_type",
			fn: func() error {
				m := &mandate.ClosedPaymentMandate{
					MandateID:           "m_cp",
					MerchantID:          "merchant.example",
					CheckoutMandateHash: "hash_cc",
					Amount:              mandate.Money{AmountMinor: 100, Currency: "USD"},
					Instrument:          mandate.PaymentInstrument{ID: "card_1", Type: "card"},
				}
				return m.Validate()
			},
		},
		{
			name: "wrong_closed_payment_mandate_type",
			fn: func() error {
				m := &mandate.ClosedPaymentMandate{
					MandateType:         mandate.TypeClosedCheckout,
					MandateID:           "m_cp",
					MerchantID:          "merchant.example",
					CheckoutMandateHash: "hash_cc",
					Amount:              mandate.Money{AmountMinor: 100, Currency: "USD"},
					Instrument:          mandate.PaymentInstrument{ID: "card_1", Type: "card"},
				}
				return m.Validate()
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.fn()
			if !errors.Is(err, mandate.ErrInvalidMandate) {
				t.Fatalf("got err = %v, want ErrInvalidMandate", err)
			}
		})
	}
}

func TestMandateBuilderSettersAndComprehensiveValidation(t *testing.T) {
	t.Parallel()

	if !(mandate.PaymentInstrument{}).IsZero() {
		t.Fatal("zero PaymentInstrument.IsZero() = false")
	}
	if (mandate.PaymentInstrument{ID: "x"}).IsZero() {
		t.Fatal("non-zero PaymentInstrument.IsZero() = true")
	}
	if !(mandate.Constraints{}).IsZero() {
		t.Fatal("zero Constraints.IsZero() = false")
	}
	if (mandate.Constraints{RequiresHumanApproval: true}).IsZero() {
		t.Fatal("non-zero Constraints.IsZero() = true")
	}

	item := mandate.LineItem{
		SKU:       "SKU-1",
		Name:      "Coffee",
		Quantity:  1,
		UnitPrice: mandate.Money{AmountMinor: 1200, Currency: "USD"},
	}
	c := mandate.Constraints{
		MaxAmount:             mandate.Money{AmountMinor: 5000, Currency: "USD"},
		AllowedMerchants:      []string{"merchant.example.com"},
		AllowedInstruments:    []string{"card_1"},
		AllowedSKUs:           []string{"SKU-1"},
		ExpiresAt:             1750003600,
		RequiresHumanApproval: false,
	}

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_full").
		Issuer("did:web:user.example").
		Subject("agent:shopper").
		PromptSummary("Buy coffee").
		Constraints(c).
		AllowedSKUs("SKU-1", "SKU-2").
		AddCartItem(item).
		IssuedAt(1750000000).
		NotBefore(1750000010).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate full Build() failed: %v", err)
	}
	if oc.PromptSummary != "Buy coffee" || len(oc.CartItems) != 1 || len(oc.Constraints.AllowedSKUs) != 2 {
		t.Fatalf("unexpected OpenCheckoutMandate: %+v", oc)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_full").
		CheckoutID("chk_1").
		MerchantID("merchant.example.com").
		CheckoutHash("chk_hash").
		OpenCheckoutMandateHash("oc_hash").
		Total(mandate.Money{AmountMinor: 1200, Currency: "USD"}).
		AddLineItem(item).
		ShippingAddress("123 Main St").
		IssuedAt(1750000000).
		NotBefore(1750000010).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate full Build() failed: %v", err)
	}
	if cc.OpenCheckoutMandateHash != "oc_hash" || cc.ShippingAddress != "123 Main St" {
		t.Fatalf("unexpected ClosedCheckoutMandate: %+v", cc)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_full").
		Issuer("did:web:user.example").
		Subject("agent:shopper").
		PayerID("payer_1").
		Constraints(c).
		IssuedAt(1750000000).
		NotBefore(1750000010).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate full Build() failed: %v", err)
	}
	if op.PayerID != "payer_1" || op.Issuer != "did:web:user.example" || op.Subject != "agent:shopper" {
		t.Fatalf("unexpected OpenPaymentMandate: %+v", op)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_full").
		MerchantID("merchant.example.com").
		CheckoutMandateHash("cc_hash").
		OpenPaymentMandateHash("op_hash").
		Amount(mandate.Money{AmountMinor: 1200, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		PayerID("payer_1").
		IssuedAt(1750000000).
		NotBefore(1750000010).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate full Build() failed: %v", err)
	}
	if cp.OpenPaymentMandateHash != "op_hash" || cp.PayerID != "payer_1" {
		t.Fatalf("unexpected ClosedPaymentMandate: %+v", cp)
	}

	invalidCases := []struct {
		name string
		fn   func() error
	}{
		{"nil_oc", func() error { return (*mandate.OpenCheckoutMandate)(nil).Validate() }},
		{"nil_cc", func() error { return (*mandate.ClosedCheckoutMandate)(nil).Validate() }},
		{"nil_op", func() error { return (*mandate.OpenPaymentMandate)(nil).Validate() }},
		{"nil_cp", func() error { return (*mandate.ClosedPaymentMandate)(nil).Validate() }},
		{"oc_missing_id", func() error { return (&mandate.OpenCheckoutMandate{MandateType: mandate.TypeOpenCheckout}).Validate() }},
		{"op_missing_id", func() error { return (&mandate.OpenPaymentMandate{MandateType: mandate.TypeOpenPayment}).Validate() }},
		{"cc_missing_id", func() error { return (&mandate.ClosedCheckoutMandate{MandateType: mandate.TypeClosedCheckout}).Validate() }},
		{"cc_missing_checkout_id", func() error {
			return (&mandate.ClosedCheckoutMandate{MandateType: mandate.TypeClosedCheckout, MandateID: "m1"}).Validate()
		}},
		{"cc_missing_merchant", func() error {
			return (&mandate.ClosedCheckoutMandate{MandateType: mandate.TypeClosedCheckout, MandateID: "m1", CheckoutID: "c1"}).Validate()
		}},
		{"cc_bad_total", func() error {
			return (&mandate.ClosedCheckoutMandate{
				MandateType: mandate.TypeClosedCheckout, MandateID: "m1", CheckoutID: "c1", MerchantID: "m", CheckoutHash: "h",
				Total: mandate.Money{AmountMinor: -1, Currency: "USD"},
			}).Validate()
		}},
		{"cc_bad_line_item", func() error {
			return (&mandate.ClosedCheckoutMandate{
				MandateType: mandate.TypeClosedCheckout, MandateID: "m1", CheckoutID: "c1", MerchantID: "m", CheckoutHash: "h",
				Total:     mandate.Money{AmountMinor: 100, Currency: "USD"},
				LineItems: []mandate.LineItem{{SKU: "S1", Quantity: 0, UnitPrice: mandate.Money{AmountMinor: 100, Currency: "USD"}}},
			}).Validate()
		}},
		{"oc_bad_cart_item", func() error {
			return (&mandate.OpenCheckoutMandate{
				MandateType: mandate.TypeOpenCheckout, MandateID: "m1",
				CartItems: []mandate.LineItem{{SKU: ""}},
			}).Validate()
		}},
		{"oc_bad_cart_item_price", func() error {
			return (&mandate.OpenCheckoutMandate{
				MandateType: mandate.TypeOpenCheckout, MandateID: "m1",
				CartItems: []mandate.LineItem{{SKU: "S1", Quantity: 1, UnitPrice: mandate.Money{Currency: "bad"}}},
			}).Validate()
		}},
		{"cp_missing_id", func() error { return (&mandate.ClosedPaymentMandate{MandateType: mandate.TypeClosedPayment}).Validate() }},
		{"cp_missing_merchant", func() error {
			return (&mandate.ClosedPaymentMandate{MandateType: mandate.TypeClosedPayment, MandateID: "m1"}).Validate()
		}},
		{"cp_missing_chk_hash", func() error {
			return (&mandate.ClosedPaymentMandate{MandateType: mandate.TypeClosedPayment, MandateID: "m1", MerchantID: "m"}).Validate()
		}},
		{"cp_bad_amount", func() error {
			return (&mandate.ClosedPaymentMandate{
				MandateType: mandate.TypeClosedPayment, MandateID: "m1", MerchantID: "m", CheckoutMandateHash: "h",
				Amount: mandate.Money{AmountMinor: 100, Currency: "bad"},
			}).Validate()
		}},
		{"cp_missing_instrument_id", func() error {
			return (&mandate.ClosedPaymentMandate{
				MandateType: mandate.TypeClosedPayment, MandateID: "m1", MerchantID: "m", CheckoutMandateHash: "h",
				Amount: mandate.Money{AmountMinor: 100, Currency: "USD"},
			}).Validate()
		}},
		{"cp_missing_instrument_type", func() error {
			return (&mandate.ClosedPaymentMandate{
				MandateType: mandate.TypeClosedPayment, MandateID: "m1", MerchantID: "m", CheckoutMandateHash: "h",
				Amount:     mandate.Money{AmountMinor: 100, Currency: "USD"},
				Instrument: mandate.PaymentInstrument{ID: "card_1"},
			}).Validate()
		}},
		{"constraints_zero_max_amount_with_currency", func() error {
			return mandate.Constraints{MaxAmount: mandate.Money{AmountMinor: 0, Currency: "USD"}}.Validate()
		}},
		{"constraints_bad_max_amount", func() error {
			return mandate.Constraints{MaxAmount: mandate.Money{AmountMinor: -5, Currency: "USD"}}.Validate()
		}},
		{"constraints_empty_merchant", func() error {
			return mandate.Constraints{AllowedMerchants: []string{""}}.Validate()
		}},
		{"constraints_empty_instrument", func() error {
			return mandate.Constraints{AllowedInstruments: []string{""}}.Validate()
		}},
		{"constraints_empty_sku", func() error {
			return mandate.Constraints{AllowedSKUs: []string{""}}.Validate()
		}},
		{"constraints_negative_exp", func() error {
			return mandate.Constraints{ExpiresAt: -1}.Validate()
		}},
		{"negative_issued_at", func() error {
			return (&mandate.OpenPaymentMandate{MandateType: mandate.TypeOpenPayment, MandateID: "m1", IssuedAt: -1}).Validate()
		}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.fn(); !errors.Is(err, mandate.ErrInvalidMandate) {
				t.Fatalf("%s: got %v, want ErrInvalidMandate", tc.name, err)
			}
		})
	}
}
