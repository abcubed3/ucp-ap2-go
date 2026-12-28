package payment

import (
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func BenchmarkValidateRawJSONNoPAN(b *testing.B) {
	raw := []byte(`{"type":"network_token_credential","token":"tok_abc123def456","cryptogram":"cry_xyz","expiry_month":12,"expiry_year":2030,"last4":"4242"}`)
	b.ReportAllocs()
	for b.Loop() {
		if err := ValidateRawJSONNoPAN(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateInstrument(b *testing.B) {
	inst := &schema.PaymentInstrument{
		ID:         "inst_1",
		HandlerID:  "com.google.pay",
		Type:       "card",
		Token:      "tok_abc123def456",
		Credential: json.RawMessage(`{"type":"com.google.pay","payment_method_token":"tok_gpay_99"}`),
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := ValidateInstrument(inst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateSplitInstruments(b *testing.B) {
	insts := []schema.PaymentInstrument{
		{ID: "i1", HandlerID: "h1", Type: "card", Token: "tok_1", Amount: &schema.Money{Amount: 600, Currency: "USD"}},
		{ID: "i2", HandlerID: "h1", Type: "gift_card", Token: "tok_2", Amount: &schema.Money{Amount: 400, Currency: "USD"}},
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := ValidateSplitInstruments(insts, 1000, "USD", nil); err != nil {
			b.Fatal(err)
		}
	}
}
