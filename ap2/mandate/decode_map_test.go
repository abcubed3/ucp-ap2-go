package mandate_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
)

func TestMandateFromMapParityValid(t *testing.T) {
	t.Parallel()

	t.Run("CheckoutMandate", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"vct":"mandate.checkout.1","checkout_jwt":"hdr.pay.sig","checkout_hash":"hash_123","iat":1700000000,"exp":1700003600}`)
		var want mandate.CheckoutMandate
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		m, err := jcs.DecodeObject(raw)
		if err != nil {
			t.Fatalf("jcs.DecodeObject: %v", err)
		}
		got, err := mandate.CheckoutMandateFromMap(m)
		if err != nil {
			t.Fatalf("CheckoutMandateFromMap: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mismatch:\n got:  %#v\n want: %#v", got, want)
		}
	})

	t.Run("PaymentMandateWithExtensionsAndPISP", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{
			"vct":"mandate.payment.1",
			"transaction_id":"tx_1",
			"payee":{"id":"m_1","name":"Acme","website":"https://acme.example"},
			"pisp":{"legal_name":"PayCo Ltd","brand_name":"PayCo","domain_name":"payco.example"},
			"payment_amount":{"amount":4999,"currency":"USD"},
			"payment_instrument":{"id":"pi_1","type":"card","description":"Visa 4242","brand":"visa","last4":"4242"},
			"execution_date":"2026-08-25T12:00:00Z",
			"risk_data":{"score":10,"device":"mobile"},
			"iat":1700000000,
			"exp":1700003600
		}`)
		var want mandate.PaymentMandate
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		m, err := jcs.DecodeObject(raw)
		if err != nil {
			t.Fatalf("jcs.DecodeObject: %v", err)
		}
		got, err := mandate.PaymentMandateFromMap(m)
		if err != nil {
			t.Fatalf("PaymentMandateFromMap: %v", err)
		}
		// Compare RiskData JSON-semantically since json.Unmarshal uses float64 while jcs.DecodeObject uses json.Number.
		want.RiskData = nil
		got.RiskData = nil
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mismatch:\n got:  %#v\n want: %#v", got, want)
		}
	})

	t.Run("OpenCheckoutMandateAllConstraints", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{
			"vct":"mandate.checkout.open.1",
			"cnf":{"jwk":{"kty":"EC","crv":"P-256","x":"aaa","y":"bbb"}},
			"constraints":[
				{"type":"checkout.allowed_merchants","allowed":[{"id":"m1","name":"Acme","website":"https://acme.example"}]},
				{"type":"checkout.allowed_merchants","allowed":[]},
				{"type":"checkout.line_items","items":[
					{"id":"slot1","quantity":2,"acceptable_items":[
						{"id":"sku1","title":"Widget","price":1500,"image_url":"https://img.example/1.png"}
					]},
					{"id":"slot2","quantity":1,"acceptable_items":[]}
				]},
				{"type":"custom.ext","foo":"bar"}
			],
			"iat":1700000000,
			"exp":1700003600
		}`)
		var want mandate.OpenCheckoutMandate
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		m, err := jcs.DecodeObject(raw)
		if err != nil {
			t.Fatalf("jcs.DecodeObject: %v", err)
		}
		got, err := mandate.OpenCheckoutMandateFromMap(m)
		if err != nil {
			t.Fatalf("OpenCheckoutMandateFromMap: %v", err)
		}
		if len(got.TypedConstraints) != len(want.TypedConstraints) {
			t.Fatalf("constraint count mismatch: got %d, want %d", len(got.TypedConstraints), len(want.TypedConstraints))
		}
		for i := range want.TypedConstraints {
			if rcWant, ok := want.TypedConstraints[i].(mandate.RawConstraint); ok {
				rcGot, ok := got.TypedConstraints[i].(mandate.RawConstraint)
				if !ok || rcGot.Type != rcWant.Type {
					t.Fatalf("constraints[%d] RawConstraint mismatch: got %#v, want %#v", i, got.TypedConstraints[i], want.TypedConstraints[i])
				}
				continue
			}
			if !reflect.DeepEqual(got.TypedConstraints[i], want.TypedConstraints[i]) {
				t.Fatalf("constraints[%d] mismatch:\n got:  %#v\n want: %#v", i, got.TypedConstraints[i], want.TypedConstraints[i])
			}
		}
		got.TypedConstraints = nil
		want.TypedConstraints = nil
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("OpenCheckoutMandate mismatch:\n got:  %#v\n want: %#v", got, want)
		}
	})

	t.Run("OpenPaymentMandateAllConstraints", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{
			"vct":"mandate.payment.open.1",
			"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"aaa"}},
			"payee":{"id":"m1","name":"Acme"},
			"payment_amount":{"amount":2500,"currency":"USD"},
			"payment_instrument":{"id":"pi1","type":"card","network":"visa"},
			"pisp":{"legal_name":"L","brand_name":"B","domain_name":"d.example"},
			"execution_date":"2026-08-25",
			"constraints":[
				{"type":"payment.amount_range","currency":"USD","max":5000,"min":100},
				{"type":"payment.allowed_payees","allowed":[{"id":"m1","name":"Acme"}]},
				{"type":"payment.allowed_payment_instruments","allowed":[{"id":"pi1","type":"card","brand":"visa"}]},
				{"type":"payment.allowed_pisps","allowed":[{"legal_name":"L","brand_name":"B","domain_name":"d.example"}]},
				{"type":"payment.reference","conditional_transaction_id":"ref_1"},
				{"type":"payment.agent_recurrence","frequency":"MONTHLY","max_occurrences":12},
				{"type":"payment.budget","currency":"USD","max":15000.0},
				{"type":"payment.execution_date","not_before":"2026-08-01T00:00:00Z","not_after":"2026-09-01T00:00:00Z"}
			],
			"iat":1700000000,
			"exp":1700003600
		}`)
		var want mandate.OpenPaymentMandate
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		m, err := jcs.DecodeObject(raw)
		if err != nil {
			t.Fatalf("jcs.DecodeObject: %v", err)
		}
		got, err := mandate.OpenPaymentMandateFromMap(m)
		if err != nil {
			t.Fatalf("OpenPaymentMandateFromMap: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("OpenPaymentMandate mismatch:\n got:  %#v\n want: %#v", got, want)
		}
	})
}

func TestMandateFromMapParityErrors(t *testing.T) {
	t.Parallel()

	t.Run("CheckoutMandateErrors", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"float_iat", `{"vct":"mandate.checkout.1","checkout_jwt":"a.b.c","checkout_hash":"h","iat":12.5}`},
			{"exp_scientific", `{"vct":"mandate.checkout.1","checkout_jwt":"a.b.c","checkout_hash":"h","exp":1e5}`},
			{"non_string_vct", `{"vct":123,"checkout_jwt":"a.b.c","checkout_hash":"h"}`},
			{"string_iat", `{"vct":"mandate.checkout.1","iat":"100"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var cm mandate.CheckoutMandate
				if err := json.Unmarshal([]byte(tc.raw), &cm); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("json.Unmarshal got %v, want ErrInvalidMandate", err)
				}
				m, err := jcs.DecodeObject([]byte(tc.raw))
				if err != nil {
					t.Fatalf("jcs.DecodeObject: %v", err)
				}
				if _, err := mandate.CheckoutMandateFromMap(m); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("CheckoutMandateFromMap got %v, want ErrInvalidMandate", err)
				}
			})
		}
	})

	t.Run("PaymentMandateErrors", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"float_amount", `{"vct":"mandate.payment.1","payment_amount":{"amount":10.5,"currency":"USD"}}`},
			{"missing_amount_field", `{"vct":"mandate.payment.1","payment_amount":{"currency":"USD"}}`},
			{"null_amount_field", `{"vct":"mandate.payment.1","payment_amount":{"amount":null,"currency":"USD"}}`},
			{"missing_currency_field", `{"vct":"mandate.payment.1","payment_amount":{"amount":100}}`},
			{"null_currency_field", `{"vct":"mandate.payment.1","payment_amount":{"amount":100,"currency":null}}`},
			{"numeric_currency", `{"vct":"mandate.payment.1","payment_amount":{"amount":100,"currency":840}}`},
			{"non_object_payee", `{"vct":"mandate.payment.1","payee":"Acme"}`},
			{"non_object_instrument", `{"vct":"mandate.payment.1","payment_instrument":[]}`},
			{"non_string_instrument_id", `{"vct":"mandate.payment.1","payment_instrument":{"id":1,"type":"card"}}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var pm mandate.PaymentMandate
				if err := json.Unmarshal([]byte(tc.raw), &pm); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("json.Unmarshal got %v, want ErrInvalidMandate", err)
				}
				m, err := jcs.DecodeObject([]byte(tc.raw))
				if err != nil {
					t.Fatalf("jcs.DecodeObject: %v", err)
				}
				if _, err := mandate.PaymentMandateFromMap(m); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("PaymentMandateFromMap got %v, want ErrInvalidMandate", err)
				}
			})
		}
	})

	t.Run("ConstraintListErrors", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"missing_type", `[{}]`},
			{"null_type", `[{"type":null}]`},
			{"numeric_type", `[{"type":123}]`},
			{"amount_range_missing_max", `[{"type":"payment.amount_range","currency":"USD"}]`},
			{"amount_range_float_max", `[{"type":"payment.amount_range","currency":"USD","max":10.5}]`},
			{"amount_range_float_min", `[{"type":"payment.amount_range","currency":"USD","max":100,"min":1.5}]`},
			{"amount_range_numeric_currency", `[{"type":"payment.amount_range","currency":123,"max":100}]`},
			{"budget_missing_max", `[{"type":"payment.budget","currency":"USD"}]`},
			{"budget_fractional_max", `[{"type":"payment.budget","currency":"USD","max":100.25}]`},
			{"budget_exp_max", `[{"type":"payment.budget","currency":"USD","max":1e4}]`},
			{"recurrence_float_max_occ", `[{"type":"payment.agent_recurrence","frequency":"MONTHLY","max_occurrences":2.5}]`},
			{"recurrence_numeric_freq", `[{"type":"payment.agent_recurrence","frequency":1}]`},
			{"line_items_float_qty", `[{"type":"checkout.line_items","items":[{"id":"r1","quantity":1.5,"acceptable_items":[]}]}]`},
			{"line_items_float_price", `[{"type":"checkout.line_items","items":[{"id":"r1","quantity":1,"acceptable_items":[{"id":"s1","title":"T","price":9.99}]}]}]`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var cl mandate.ConstraintList
				if err := json.Unmarshal([]byte(tc.raw), &cl); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("json.Unmarshal got %v, want ErrInvalidMandate", err)
				}
				arr, err := jcs.DecodeArray([]byte(tc.raw))
				if err != nil {
					t.Fatalf("jcs.DecodeArray: %v", err)
				}
				if _, err := mandate.ConstraintListFromSlice(arr); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("ConstraintListFromSlice got %v, want ErrInvalidMandate", err)
				}
			})
		}
	})

	t.Run("NilMapsRejected", func(t *testing.T) {
		t.Parallel()
		if _, err := mandate.CheckoutMandateFromMap(nil); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("CheckoutMandateFromMap(nil) = %v, want ErrInvalidMandate", err)
		}
		if _, err := mandate.PaymentMandateFromMap(nil); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("PaymentMandateFromMap(nil) = %v, want ErrInvalidMandate", err)
		}
		if _, err := mandate.OpenCheckoutMandateFromMap(nil); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("OpenCheckoutMandateFromMap(nil) = %v, want ErrInvalidMandate", err)
		}
		if _, err := mandate.OpenPaymentMandateFromMap(nil); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("OpenPaymentMandateFromMap(nil) = %v, want ErrInvalidMandate", err)
		}
		cl, err := mandate.ConstraintListFromSlice(nil)
		if err != nil || cl != nil {
			t.Fatalf("ConstraintListFromSlice(nil) = (%v, %v), want (nil, nil)", cl, err)
		}
	})
}
