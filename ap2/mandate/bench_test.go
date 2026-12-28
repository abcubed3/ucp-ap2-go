package mandate_test

import (
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

func benchmarkCNF() map[string]any {
	return map[string]any{
		"jwk": map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
			"y":   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
		},
	}
}

func BenchmarkCheckoutMandateBuilder(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		cm, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT("eyJhbGciOiJFUzI1NiJ9.e30.sig").
			CheckoutHash("hash_b64url").
			IssuedAt(1750000000).
			ExpiresAt(1750000900).
			Build()
		if err != nil || cm == nil {
			b.Fatalf("Build failed: %v", err)
		}
	}
}

func BenchmarkOpenCheckoutMandateV2Builder(b *testing.B) {
	cnf := benchmarkCNF()
	allowed := []mandate.Merchant{{ID: "m_1", Name: "Acme Store", Website: "https://acme.example"}}
	items := []mandate.LineItemRequirements{{
		ID:              "req_1",
		AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 1999}},
		Quantity:        2,
	}}
	b.ReportAllocs()
	for b.Loop() {
		ocm, err := mandate.NewOpenCheckoutMandateV2Builder().
			CNF(cnf).
			AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{Allowed: allowed}).
			AddConstraint(mandate.CheckoutLineItemsConstraint{Items: items}).
			IssuedAt(1750000000).
			ExpiresAt(1750003600).
			Build()
		if err != nil || ocm == nil {
			b.Fatalf("Build failed: %v", err)
		}
	}
}

func BenchmarkPaymentMandateBuilder(b *testing.B) {
	payee := mandate.Merchant{ID: "m_1", Name: "Acme", Website: "https://acme.example"}
	amt := mandate.Amount{Amount: 19900, Currency: "USD"}
	inst := mandate.PaymentInstrument{ID: "pi_1", Type: "card"}
	b.ReportAllocs()
	for b.Loop() {
		pm, err := mandate.NewPaymentMandateBuilder().
			TransactionID("hash_b64url").
			Payee(payee).
			PaymentAmount(amt).
			PaymentInstrument(inst).
			IssuedAt(1750000000).
			ExpiresAt(1750000900).
			Build()
		if err != nil || pm == nil {
			b.Fatalf("Build failed: %v", err)
		}
	}
}

func BenchmarkOpenPaymentMandateV2Builder(b *testing.B) {
	cnf := benchmarkCNF()
	minAmt := int64(100)
	maxOcc := int64(5)
	b.ReportAllocs()
	for b.Loop() {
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
			IssuedAt(1750000000).
			ExpiresAt(1750003600).
			Build()
		if err != nil || opm == nil {
			b.Fatalf("Build failed: %v", err)
		}
	}
}

func BenchmarkOpenCheckoutMandateRoundTrip(b *testing.B) {
	ocm, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(benchmarkCNF()).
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
		b.Fatalf("Build failed: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		raw, err := json.Marshal(ocm)
		if err != nil {
			b.Fatalf("Marshal failed: %v", err)
		}
		var got mandate.OpenCheckoutMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			b.Fatalf("Unmarshal failed: %v", err)
		}
	}
}

func BenchmarkOpenPaymentMandateRoundTrip(b *testing.B) {
	minAmt := int64(100)
	maxOcc := int64(5)
	opm, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(benchmarkCNF()).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minAmt, Max: 50000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: "m_1", Name: "Acme"}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "pi_1", Type: "card"}}}).
		AddConstraint(mandate.PaymentAllowedPISPsConstraint{Allowed: []mandate.PISP{{LegalName: "L", BrandName: "B", DomainName: "d.example"}}}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "oc_sd_hash"}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: mandate.FrequencyMonthly, MaxOccurrences: &maxOcc}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 100000}).
		AddConstraint(mandate.PaymentExecutionDateConstraint{NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-07-01T00:00:00Z"}).
		IssuedAt(1750000000).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		b.Fatalf("Build failed: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		raw, err := json.Marshal(opm)
		if err != nil {
			b.Fatalf("Marshal failed: %v", err)
		}
		var got mandate.OpenPaymentMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			b.Fatalf("Unmarshal failed: %v", err)
		}
	}
}

func BenchmarkPaymentMandateRoundTrip(b *testing.B) {
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID("hash_b64url").
		Payee(mandate.Merchant{ID: "m_1", Name: "Acme", Website: "https://acme.example"}).
		PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "pi_1", Type: "card"}).
		IssuedAt(1750000000).
		ExpiresAt(1750000900).
		Build()
	if err != nil {
		b.Fatalf("Build failed: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		raw, err := json.Marshal(pm)
		if err != nil {
			b.Fatalf("Marshal failed: %v", err)
		}
		var got mandate.PaymentMandate
		if err := json.Unmarshal(raw, &got); err != nil {
			b.Fatalf("Unmarshal failed: %v", err)
		}
	}
}

func BenchmarkPaymentInstrumentMarshalNoExt(b *testing.B) {
	pi := mandate.PaymentInstrument{ID: "card_1", Type: "card", Description: "Visa 4242"}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := json.Marshal(pi); err != nil {
			b.Fatalf("Marshal failed: %v", err)
		}
	}
}

func BenchmarkPaymentInstrumentMarshalWithExt(b *testing.B) {
	pi := mandate.PaymentInstrument{
		ID:   "x402_1",
		Type: "x402",
		Extensions: map[string]json.RawMessage{
			"network":       json.RawMessage(`"base-mainnet"`),
			"asset":         json.RawMessage(`"0x036CbD53842c5426634e7929541eC2318f3dCF7e"`),
			"payee_address": json.RawMessage(`"0x70997970C51812dc3A010C7d01b50e0d17dc79C8"`),
			"facilitator":   json.RawMessage(`"https://facilitator.x402.example"`),
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := json.Marshal(pi); err != nil {
			b.Fatalf("Marshal failed: %v", err)
		}
	}
}

func BenchmarkConstraintListUnmarshal(b *testing.B) {
	raw := []byte(`[
		{"type":"checkout.allowed_merchants","allowed":[{"id":"m_1","name":"Acme","website":"https://acme.example"}]},
		{"type":"checkout.line_items","items":[{"id":"r1","acceptable_items":[{"id":"sku_1","title":"Widget","price":1999}],"quantity":2}]},
		{"type":"payment.amount_range","currency":"USD","min":100,"max":50000},
		{"type":"payment.budget","currency":"USD","max":100000},
		{"type":"payment.reference","conditional_transaction_id":"oc_sd_hash_1"}
	]`)
	b.ReportAllocs()
	for b.Loop() {
		var cl mandate.ConstraintList
		if err := json.Unmarshal(raw, &cl); err != nil {
			b.Fatalf("Unmarshal failed: %v", err)
		}
	}
}

func BenchmarkDeriveMandateNonce32(b *testing.B) {
	chain := "eyJhbGciOiJFUzI1NiJ9.e30.sig~~eyJhbGciOiJFUzI1NiJ9.e30.sig2~"
	b.ReportAllocs()
	for b.Loop() {
		_, _ = mandate.DeriveMandateNonce32(chain)
	}
}

func BenchmarkInstrumentBinderX402(b *testing.B) {
	chain := "eyJhbGciOiJFUzI1NiJ9.e30.sig~~eyJhbGciOiJFUzI1NiJ9.e30.sig2~"
	_, hexNonce := mandate.DeriveMandateNonce32(chain)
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
	b.ReportAllocs()
	for b.Loop() {
		if err := reg.ValidateAndBind(pm.PaymentInstrument, pm, chain); err != nil {
			b.Fatalf("ValidateAndBind failed: %v", err)
		}
	}
}
