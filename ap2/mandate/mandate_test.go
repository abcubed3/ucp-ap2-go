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
