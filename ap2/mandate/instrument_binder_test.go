package mandate_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

func TestInstrumentBinderX402AndNonceDerivation(t *testing.T) {
	t.Parallel()

	chainToken := "eyJhbGciOiJFUzI1NiJ9.e30.sig~~eyJhbGciOiJFUzI1NiJ9.e30.sig2~"
	raw32, hexNonce := mandate.DeriveMandateNonce32(chainToken)
	if raw32 == ([32]byte{}) || len(hexNonce) != 66 || hexNonce[:2] != "0x" {
		t.Fatalf("unexpected 32-byte nonce derivation: %x / %q", raw32, hexNonce)
	}

	reg := mandate.DefaultInstrumentBinderRegistry()
	pm := &mandate.PaymentMandate{
		VCT:           mandate.VCTPaymentMandate,
		TransactionID: "txn_x402",
		Payee:         mandate.Merchant{ID: "m_x", Name: "X402 Merchant"},
		PaymentAmount: mandate.Amount{Currency: "USD", Amount: 1250},
		PaymentInstrument: mandate.PaymentInstrument{
			ID:   "x402_1",
			Type: "x402",
			Extensions: map[string]json.RawMessage{
				"network":             json.RawMessage(`"base-sepolia"`),
				"asset":               json.RawMessage(`"0x036CbD53842c5426634e7929541eC2318f3dCF7e"`),
				"payee_address":       json.RawMessage(`"0x70997970C51812dc3A010C7d01b50e0d17dc79C8"`),
				"facilitator":         json.RawMessage(`"https://facilitator.x402.example"`),
				"authorization_nonce": json.RawMessage(`"` + hexNonce + `"`),
			},
		},
	}
	if err := reg.ValidateAndBind(pm.PaymentInstrument, pm, chainToken); err != nil {
		t.Fatalf("ValidateAndBind x402 failed: %v", err)
	}

	// Nonce mismatch must fail closed.
	pm.PaymentInstrument.Extensions["authorization_nonce"] = json.RawMessage(`"0x0000000000000000000000000000000000000000000000000000000000000001"`)
	if err := reg.ValidateAndBind(pm.PaymentInstrument, pm, chainToken); !errors.Is(err, mandate.ErrInstrumentBindingFailed) {
		t.Fatalf("expected ErrInstrumentBindingFailed on nonce mismatch, got %v", err)
	}

	// Missing required extension field must fail closed.
	delete(pm.PaymentInstrument.Extensions, "facilitator")
	if err := reg.ValidateAndBind(pm.PaymentInstrument, pm, chainToken); !errors.Is(err, mandate.ErrInstrumentBindingFailed) {
		t.Fatalf("expected ErrInstrumentBindingFailed on missing facilitator, got %v", err)
	}
}
