package mandate_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestMandateBuildersAndOmitzeroJSON(t *testing.T) {
	t.Parallel()

	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x22 + byte(i)
	}
	agentJWK, err := vdc.JWKFromPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "m1", Name: "Merchant One"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "SKU-1", Title: "Coffee", Price: 1250}},
				Quantity:        2,
			}},
		}).
		IssuedAt(1700000000).
		ExpiresAt(1700003600).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate Build() failed: %v", err)
	}
	if oc.VCT != mandate.VCTOpenCheckoutMandate {
		t.Fatalf("VCT = %q, want %q", oc.VCT, mandate.VCTOpenCheckoutMandate)
	}
	ocJSON, err := json.Marshal(oc)
	if err != nil {
		t.Fatalf("json.Marshal(OpenCheckoutMandate) failed: %v", err)
	}
	if !strings.Contains(string(ocJSON), `"mandate.checkout.open.1"`) {
		t.Fatalf("expected vct in marshaled JSON: %s", ocJSON)
	}

	cc, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT("hdr.payload.sig").
		CheckoutHash("abc123").
		IssuedAt(1700000000).
		ExpiresAt(1700003600).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build() failed: %v", err)
	}
	if cc.VCT != mandate.VCTCheckoutMandate {
		t.Fatalf("VCT = %q, want %q", cc.VCT, mandate.VCTCheckoutMandate)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash_1"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 5000}).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build() failed: %v", err)
	}
	if op.VCT != mandate.VCTOpenPaymentMandate {
		t.Fatalf("VCT = %q, want %q", op.VCT, mandate.VCTOpenPaymentMandate)
	}
	opJSON, err := json.Marshal(op)
	if err != nil {
		t.Fatalf("json.Marshal(OpenPaymentMandate) failed: %v", err)
	}
	if strings.Contains(string(opJSON), "pisp") || strings.Contains(string(opJSON), "execution_date") {
		t.Fatalf("expected zero optional fields omitted via omitzero, got %s", opJSON)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID("tx_hash_1").
		Payee(mandate.Merchant{ID: "m1", Name: "Merchant One"}).
		PaymentAmount(mandate.Amount{Amount: 2500, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card"}).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build() failed: %v", err)
	}
	cpJSON, err := json.Marshal(cp)
	if err != nil {
		t.Fatalf("json.Marshal(PaymentMandate) failed: %v", err)
	}
	if strings.Contains(string(cpJSON), "pisp") || strings.Contains(string(cpJSON), "risk_data") {
		t.Fatalf("expected zero optional fields omitted via omitzero, got %s", cpJSON)
	}
}

func TestMandateValidationErrors(t *testing.T) {
	t.Parallel()

	if !(mandate.PaymentInstrument{}).IsZero() {
		t.Fatal("zero PaymentInstrument.IsZero() = false")
	}
	if (mandate.PaymentInstrument{ID: "x"}).IsZero() {
		t.Fatal("non-zero PaymentInstrument.IsZero() = true")
	}
	if !(mandate.Merchant{}).IsZero() {
		t.Fatal("zero Merchant.IsZero() = false")
	}

	tests := []struct {
		name string
		fn   func() error
	}{
		{"nil_oc", func() error { return (*mandate.OpenCheckoutMandate)(nil).Validate() }},
		{"nil_cc", func() error { return (*mandate.CheckoutMandate)(nil).Validate() }},
		{"nil_op", func() error { return (*mandate.OpenPaymentMandate)(nil).Validate() }},
		{"nil_cp", func() error { return (*mandate.PaymentMandate)(nil).Validate() }},
		{"negative_amount", func() error { return mandate.Amount{Amount: -1, Currency: "USD"}.Validate() }},
		{"lowercase_currency", func() error { return mandate.Amount{Amount: 100, Currency: "usd"}.Validate() }},
		{"short_currency", func() error { return mandate.Amount{Amount: 100, Currency: "US"}.Validate() }},
		{"missing_checkout_jwt", func() error {
			_, err := mandate.NewCheckoutMandateBuilder().CheckoutHash("h1").Build()
			return err
		}},
		{"missing_checkout_hash", func() error {
			_, err := mandate.NewCheckoutMandateBuilder().CheckoutJWT("a.b.c").Build()
			return err
		}},
		{"missing_tx_id", func() error {
			_, err := mandate.NewPaymentMandateBuilder().
				Payee(mandate.Merchant{ID: "m1", Name: "M"}).
				PaymentAmount(mandate.Amount{Amount: 100, Currency: "USD"}).
				PaymentInstrument(mandate.PaymentInstrument{ID: "i1", Type: "card"}).
				Build()
			return err
		}},
		{"bad_amount_currency", func() error {
			_, err := mandate.NewPaymentMandateBuilder().
				TransactionID("tx1").
				Payee(mandate.Merchant{ID: "m1", Name: "M"}).
				PaymentAmount(mandate.Amount{Amount: 100, Currency: "bad"}).
				PaymentInstrument(mandate.PaymentInstrument{ID: "i1", Type: "card"}).
				Build()
			return err
		}},
		{"missing_instrument_type", func() error {
			_, err := mandate.NewPaymentMandateBuilder().
				TransactionID("tx1").
				Payee(mandate.Merchant{ID: "m1", Name: "M"}).
				PaymentAmount(mandate.Amount{Amount: 100, Currency: "USD"}).
				PaymentInstrument(mandate.PaymentInstrument{ID: "i1"}).
				Build()
			return err
		}},
		{"oc_missing_cnf", func() error {
			_, err := mandate.NewOpenCheckoutMandateV2Builder().
				AddConstraint(mandate.CheckoutLineItemsConstraint{
					Items: []mandate.LineItemRequirements{{ID: "li_1", AcceptableItems: []mandate.Item{{ID: "s1", Title: "S1"}}, Quantity: 1}},
				}).
				Build()
			return err
		}},
		{"oc_missing_line_items_constraint", func() error {
			_, err := mandate.NewOpenCheckoutMandateV2Builder().
				CNF(map[string]any{"jwk": map[string]any{"kty": "OKP"}}).
				Build()
			return err
		}},
		{"op_missing_reference_constraint", func() error {
			_, err := mandate.NewOpenPaymentMandateV2Builder().
				CNF(map[string]any{"jwk": map[string]any{"kty": "OKP"}}).
				Build()
			return err
		}},
		{"negative_iat", func() error {
			return (&mandate.CheckoutMandate{VCT: mandate.VCTCheckoutMandate, CheckoutJWT: "a.b.c", CheckoutHash: "h", IAT: -1}).Validate()
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.fn()
			if !errors.Is(err, mandate.ErrInvalidMandate) {
				t.Fatalf("%s: got err = %v, want ErrInvalidMandate", tc.name, err)
			}
		})
	}
}
