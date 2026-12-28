package payment

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestSecurityValidateRawJSONNoPANBypasses(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"duplicate_key", `{"token":"4111111111111111","token":"tok_safe"}`},
		{"trailing_json", `{"ok":1} {"pan":"4111111111111111"}`},
		{"object_key_pan", `{"4111111111111111":true}`},
		{"scientific_notation", `{"n":4.111111111111111e15}`},
		{"underscore_prefix", `{"t":"card_4111111111111111"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRawJSONNoPAN([]byte(tc.raw)); err == nil {
				t.Fatalf("ValidateRawJSONNoPAN(%s) = nil, want error", tc.raw)
			}
		})
	}
}

func TestSecurityExtractCompletionInstrumentsAndSplits(t *testing.T) {
	req := &schema.CompleteCheckoutRequest{
		Instruments: []schema.PaymentInstrument{
			{ID: "i1", HandlerID: "h1", Type: "card", Token: "tok_safe", Amount: &schema.Money{Amount: 1000, Currency: "USD"}},
		},
		PaymentData: &schema.PaymentInstrument{
			ID: "i2", HandlerID: "h1", Type: "card", Token: "4111111111111111", Amount: &schema.Money{Amount: 1000, Currency: "USD"},
		},
	}
	insts := ExtractCompletionInstruments(req)
	if len(insts) != 2 {
		t.Fatalf("len(ExtractCompletionInstruments) = %d, want 2", len(insts))
	}
	if err := ValidateSplitInstruments(insts, 1000, "USD", nil); !errors.Is(err, ErrRawPANDetected) {
		t.Fatalf("ValidateSplitInstruments err = %v, want ErrRawPANDetected", err)
	}

	// Mixed currency split when checkout currency is empty must fail.
	mixed := []schema.PaymentInstrument{
		{ID: "a", HandlerID: "h", Type: "card", Token: "tok_a", Amount: &schema.Money{Amount: 500, Currency: "USD"}},
		{ID: "b", HandlerID: "h", Type: "card", Token: "tok_b", Amount: &schema.Money{Amount: 500, Currency: "EUR"}},
	}
	if err := ValidateSplitInstruments(mixed, 1000, "", nil); err == nil {
		t.Fatal("expected mixed-currency split rejection")
	}

	// Negative total with nil terms must fail.
	if _, err := ResolvePaymentTerms([]schema.Total{{Type: "total", Amount: -500}}, nil, "USD"); err == nil {
		t.Fatal("expected negative total rejection")
	}

	// ValidateInstrument must reject PAN in ID / extensions key.
	if err := ValidateInstrument(&schema.PaymentInstrument{
		ID: "4111111111111111", HandlerID: "h", Type: "card", Token: "tok_ok",
		Extensions: map[string]json.RawMessage{"ok": json.RawMessage(`true`)},
	}); !errors.Is(err, ErrRawPANDetected) {
		t.Fatalf("expected ErrRawPANDetected for PAN in inst.ID, got %v", err)
	}
}
