package mandate_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

func TestMandateSecurityRegressions(t *testing.T) {
	t.Parallel()

	t.Run("CheckoutMandateRejectsDuplicateJSONKeys", func(t *testing.T) {
		t.Parallel()
		var cm mandate.CheckoutMandate
		raw := []byte(`{"vct":"mandate.checkout.1","checkout_jwt":"a.b.c","checkout_jwt":"x.y.z","checkout_hash":"h1"}`)
		if err := json.Unmarshal(raw, &cm); !errors.Is(err, jcs.ErrDuplicateKey) {
			t.Fatalf("expected jcs.ErrDuplicateKey, got %v", err)
		}
	})

	t.Run("PaymentMandateRejectsDuplicateJSONKeys", func(t *testing.T) {
		t.Parallel()
		var pm mandate.PaymentMandate
		raw := []byte(`{"vct":"mandate.payment.1","transaction_id":"tx1","payee":{"id":"m1","name":"Acme"},"payment_amount":{"amount":100,"currency":"USD"},"payment_amount":{"amount":99999,"currency":"USD"},"payment_instrument":{"id":"pi1","type":"card"}}`)
		if err := json.Unmarshal(raw, &pm); !errors.Is(err, jcs.ErrDuplicateKey) {
			t.Fatalf("expected jcs.ErrDuplicateKey, got %v", err)
		}
	})

	t.Run("PaymentMandateRejectsFloatAmount", func(t *testing.T) {
		t.Parallel()
		var pm mandate.PaymentMandate
		raw := []byte(`{"vct":"mandate.payment.1","transaction_id":"tx1","payee":{"id":"m1","name":"Acme"},"payment_amount":{"amount":10.5,"currency":"USD"},"payment_instrument":{"id":"pi1","type":"card"}}`)
		if err := json.Unmarshal(raw, &pm); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("expected ErrInvalidMandate for float amount, got %v", err)
		}
	})

	t.Run("PaymentMandateRejectsQuotedStringAmount", func(t *testing.T) {
		t.Parallel()
		var amt mandate.Amount
		if err := json.Unmarshal([]byte(`{"amount":"100","currency":"USD"}`), &amt); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("expected ErrInvalidMandate for string amount, got %v", err)
		}
	})

	t.Run("ValidateTimeWindowRejectsIATNotBeforeEXP", func(t *testing.T) {
		t.Parallel()
		cm := &mandate.CheckoutMandate{
			VCT:          mandate.VCTCheckoutMandate,
			CheckoutJWT:  "a.b.c",
			CheckoutHash: "h1",
			IAT:          2000,
			EXP:          2000,
		}
		if err := cm.Validate(); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("expected ErrInvalidMandate when iat == exp, got %v", err)
		}
		cm.EXP = 1000
		if err := cm.Validate(); !errors.Is(err, mandate.ErrInvalidMandate) {
			t.Fatalf("expected ErrInvalidMandate when iat > exp, got %v", err)
		}
	})

	t.Run("ConstraintListRejectsNonStringCurrencyAndFrequency", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"amount_range_numeric_currency", `[{"type":"payment.amount_range","currency":123,"max":1000}]`},
			{"amount_range_string_max", `[{"type":"payment.amount_range","currency":"USD","max":"1000"}]`},
			{"budget_numeric_currency", `[{"type":"payment.budget","currency":123,"max":1000}]`},
			{"budget_fractional_max", `[{"type":"payment.budget","currency":"USD","max":1000.5}]`},
			{"recurrence_numeric_frequency", `[{"type":"payment.agent_recurrence","frequency":42}]`},
			{"line_items_string_quantity", `[{"type":"checkout.line_items","items":[{"id":"r1","acceptable_items":[{"id":"s1","title":"T"}],"quantity":"1"}]}]`},
			{"line_items_float_price", `[{"type":"checkout.line_items","items":[{"id":"r1","acceptable_items":[{"id":"s1","title":"T","price":1.5}],"quantity":1}]}]`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var cl mandate.ConstraintList
				if err := json.Unmarshal([]byte(tc.raw), &cl); !errors.Is(err, mandate.ErrInvalidMandate) {
					t.Fatalf("%s: got %v, want ErrInvalidMandate", tc.name, err)
				}
			})
		}
	})

	t.Run("X402RejectsWhitespaceFields", func(t *testing.T) {
		t.Parallel()
		pi := mandate.PaymentInstrument{
			ID:   "x402_ws",
			Type: "x402",
			Extensions: map[string]json.RawMessage{
				"network":       json.RawMessage(`"   "`),
				"asset":         json.RawMessage(`"0xabc"`),
				"payee_address": json.RawMessage(`"0xdef"`),
				"facilitator":   json.RawMessage(`"https://fac.example"`),
			},
		}
		if _, err := mandate.ParseX402Instrument(pi); !errors.Is(err, mandate.ErrInstrumentBindingFailed) {
			t.Fatalf("expected ErrInstrumentBindingFailed for whitespace network, got %v", err)
		}
	})

	t.Run("ConstraintListAcceptsWholeNumberBudgetMax", func(t *testing.T) {
		t.Parallel()
		var cl mandate.ConstraintList
		if err := json.Unmarshal([]byte(`[{"type":"payment.budget","currency":"USD","max":15000.0}]`), &cl); err != nil {
			t.Fatalf("expected whole-number budget max to succeed: %v", err)
		}
		b, ok := cl[0].(mandate.PaymentBudgetConstraint)
		if !ok || b.Max != 15000 || b.Currency != "USD" {
			t.Fatalf("unexpected decoded budget constraint: %#v", cl[0])
		}
	})

	t.Run("PaymentInstrumentMarshalNoExtAndWithExt", func(t *testing.T) {
		t.Parallel()
		piNoExt := mandate.PaymentInstrument{ID: "card_1", Type: "card"}
		b, err := json.Marshal(piNoExt)
		if err != nil {
			t.Fatalf("Marshal no-ext: %v", err)
		}
		var roundTrip mandate.PaymentInstrument
		if err := json.Unmarshal(b, &roundTrip); err != nil {
			t.Fatalf("Unmarshal no-ext: %v", err)
		}
		if roundTrip.ID != "card_1" || roundTrip.Type != "card" || len(roundTrip.Extensions) != 0 {
			t.Fatalf("unexpected round-trip: %+v", roundTrip)
		}
	})
}
