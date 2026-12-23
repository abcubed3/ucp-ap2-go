package mandate_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

func TestV2MandatesAndCoreTypesRoundTrip(t *testing.T) {
	t.Parallel()

	cnf := map[string]any{
		"jwk": map[string]any{"kty": "EC", "crv": "P-256", "x": "abc", "y": "def"},
	}

	t.Run("CheckoutMandate", func(t *testing.T) {
		t.Parallel()
		cm, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT("hdr.pay.sig").
			CheckoutHash("hash_b64url").
			IssuedAt(1750000000).
			ExpiresAt(1750000900).
			Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		raw, err := json.Marshal(cm)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var got mandate.CheckoutMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if got.VCT != mandate.VCTCheckoutMandate || got.CheckoutJWT != "hdr.pay.sig" || got.CheckoutHash != "hash_b64url" {
			t.Fatalf("unexpected decoded CheckoutMandate: %+v", got)
		}
	})

	t.Run("OpenCheckoutMandate", func(t *testing.T) {
		t.Parallel()
		ocm, err := mandate.NewOpenCheckoutMandateV2Builder().
			CNF(cnf).
			AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
				Allowed: []mandate.Merchant{{ID: "m_1", Name: "Acme", Website: "https://acme.example"}},
			}).
			AddConstraint(mandate.CheckoutLineItemsConstraint{
				Items: []mandate.LineItemRequirements{{
					ID:              "req_1",
					AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 1999}},
					Quantity:        2,
				}},
			}).
			IssuedAt(1750000000).
			ExpiresAt(1750003600).
			Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		raw, err := json.Marshal(ocm)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if bytes.Contains(raw, []byte(`"mandate_type"`)) {
			t.Fatalf("v0.2 JSON must not emit legacy mandate_type: %s", raw)
		}
		var got mandate.OpenCheckoutMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("Validate round-trip: %v", err)
		}
		if len(got.TypedConstraints) != 2 {
			t.Fatalf("TypedConstraints len = %d, want 2", len(got.TypedConstraints))
		}
	})

	t.Run("PaymentMandateAndLosslessExtensions", func(t *testing.T) {
		t.Parallel()
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID("hash_b64url").
			Payee(mandate.Merchant{ID: "m_1", Name: "Acme", Website: "https://acme.example"}).
			PISP(mandate.PISP{LegalName: "Acme Pay Ltd", BrandName: "AcmePay", DomainName: "pay.acme.example"}).
			PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
			PaymentInstrument(mandate.PaymentInstrument{
				ID:          "pi_1",
				Type:        "x402",
				Description: "USDC Base",
				Extensions: map[string]json.RawMessage{
					"network":       json.RawMessage(`"base-mainnet"`),
					"payee_address": json.RawMessage(`"0xabc"`),
				},
			}).
			ExecutionDate("2026-06-01T12:00:00Z").
			RiskData(map[string]any{"device_score": 98}).
			IssuedAt(1750000000).
			ExpiresAt(1750000900).
			Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		raw, err := json.Marshal(pm)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var got mandate.PaymentMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if string(got.PaymentInstrument.Extensions["payee_address"]) != `"0xabc"` {
			t.Fatalf("lost extension key: %+v", got.PaymentInstrument.Extensions)
		}
	})

	t.Run("OpenPaymentMandateAll8ConstraintsAndRaw", func(t *testing.T) {
		t.Parallel()
		minAmt := int64(100)
		maxOcc := int64(5)
		opm, err := mandate.NewOpenPaymentMandateV2Builder().
			CNF(cnf).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minAmt, Max: 50000}).
			AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: "m_1", Name: "Acme"}}}).
			AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "pi_1", Type: "card"}}}).
			AddConstraint(mandate.PaymentAllowedPISPsConstraint{Allowed: []mandate.PISP{{LegalName: "L", BrandName: "B", DomainName: "d.example"}}}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash"}).
			AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyMonthly, MaxOccurrences: &maxOcc}).
			AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 100000}).
			AddConstraint(mandate.PaymentExecutionDateConstraint{NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-07-01T00:00:00Z"}).
			Payee(mandate.Merchant{ID: "m_1", Name: "Acme"}).
			IssuedAt(1750000000).
			ExpiresAt(1750003600).
			Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		raw, err := json.Marshal(opm)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var got mandate.OpenPaymentMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if len(got.TypedConstraints) != 8 {
			t.Fatalf("TypedConstraints len = %d, want 8", len(got.TypedConstraints))
		}

		// Unknown constraint type round-trips as RawConstraint.
		withUnknown := `{"vct":"mandate.checkout.open.1","cnf":{"jwk":{"kty":"EC"}},"constraints":[{"type":"checkout.line_items","items":[{"id":"r1","acceptable_items":[{"id":"sku_1","title":"Widget","price":100}],"quantity":1}]},{"type":"com.example.custom","limit":42}]}`
		var ocm mandate.OpenCheckoutMandate
		if err := json.Unmarshal([]byte(withUnknown), &ocm); err != nil {
			t.Fatalf("Unmarshal unknown constraint: %v", err)
		}
		if _, ok := ocm.TypedConstraints[1].(mandate.RawConstraint); !ok {
			t.Fatalf("expected RawConstraint, got %T", ocm.TypedConstraints[1])
		}
	})
}

func TestStrictAmountAndDuplicateKeyRejection(t *testing.T) {
	t.Parallel()

	var amt mandate.Amount
	if err := json.Unmarshal([]byte(`{"amount":19.99,"currency":"USD"}`), &amt); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("expected ErrInvalidMandate for float amount, got %v", err)
	}
	if err := json.Unmarshal([]byte(`{"amount":100,"amount":200,"currency":"USD"}`), &amt); !errors.Is(err, jcs.ErrDuplicateKey) {
		t.Fatalf("expected jcs.ErrDuplicateKey, got %v", err)
	}

	var ocm mandate.OpenCheckoutMandate
	// Missing checkout.line_items fails Validate.
	if _, err := mandate.NewOpenCheckoutMandateV2Builder().CNF(map[string]any{"jwk": map[string]any{}}).Build(); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("expected ErrInvalidMandate for missing checkout.line_items, got %v", err)
	}
	// Missing cnf fails Validate.
	if _, err := mandate.NewOpenCheckoutMandateV2Builder().AddConstraint(mandate.CheckoutLineItemsConstraint{
		Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 100}}, Quantity: 1}},
	}).Build(); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("expected ErrInvalidMandate for missing cnf, got %v", err)
	}
	// Empty acceptable_items fails OpenCheckoutMandateV2Builder.Build.
	if _, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": map[string]any{}}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{}, Quantity: 1}},
		}).Build(); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("expected ErrInvalidMandate for empty acceptable_items on build, got %v", err)
	}
	_ = ocm
}
