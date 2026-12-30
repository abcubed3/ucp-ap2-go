package schema_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/spec"
)

func TestRichDescriptionPolicyAttributionAndContext(t *testing.T) {
	t.Parallel()

	// RichDescription accepts both string and object shapes.
	var dStr schema.RichDescription
	if err := json.Unmarshal([]byte(`"30-day returns"`), &dStr); err != nil {
		t.Fatalf("Unmarshal string RichDescription: %v", err)
	}
	if dStr.Plain != "30-day returns" || dStr.String() != "30-day returns" {
		t.Fatalf("unexpected dStr: %+v", dStr)
	}
	var dObj schema.RichDescription
	if err := json.Unmarshal([]byte(`{"markdown":"**Free** returns"}`), &dObj); err != nil {
		t.Fatalf("Unmarshal object RichDescription: %v", err)
	}
	if dObj.Markdown != "**Free** returns" || dObj.String() != "**Free** returns" {
		t.Fatalf("unexpected dObj: %+v", dObj)
	}
	if err := (&schema.RichDescription{}).Validate(); err == nil {
		t.Fatal("expected empty RichDescription to fail Validate()")
	}

	// Policy, Attribution, BuyerContext round-trip on Checkout.
	chk := schema.Checkout{
		ID:       "chk_ctx_1",
		Status:   "incomplete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Hat", Price: 1500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1500}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1500}},
		Context: &schema.BuyerContext{
			AddressCountry: "US",
			Language:       "en-US",
			Intent:         "gift",
			Eligibility:    []string{"com.example.student"},
			Payment:        []schema.PaymentPreference{{Handler: "com.google.pay", Types: []string{"card"}}},
		},
		Attribution: map[string]string{"utm_source": "agent", "click_id": "abc123"},
		Policies: []schema.Policy{{
			Type:        schema.PolicyTypeReturn,
			Description: schema.NewPlainDescription("30-day returns"),
			AppliesTo:   []string{"$.line_items[0]"},
			URL:         "https://merchant.example/returns",
		}},
		Discounts: &schema.DiscountsExtension{
			Applied: []schema.AppliedDiscount{{
				Title:       "Student 10%",
				Amount:      150,
				Automatic:   true,
				Priority:    1,
				Provisional: true,
				Eligibility: "com.example.student",
			}},
		},
	}
	if err := chk.Validate(); err != nil {
		t.Fatalf("Checkout.Validate(): %v", err)
	}
	raw, err := json.Marshal(chk)
	if err != nil {
		t.Fatalf("Marshal Checkout: %v", err)
	}
	var rt schema.Checkout
	if err := json.Unmarshal(raw, &rt); err != nil {
		t.Fatalf("Unmarshal Checkout: %v", err)
	}
	if rt.Context == nil || len(rt.Context.Eligibility) != 1 || rt.Attribution["utm_source"] != "agent" || len(rt.Policies) != 1 {
		t.Fatalf("round-trip lost context/attribution/policies: %+v", rt)
	}
	if rt.Discounts == nil || len(rt.Discounts.Applied) != 1 || !rt.Discounts.Applied[0].Provisional || rt.Discounts.Applied[0].Priority != 1 {
		t.Fatalf("round-trip lost AppliedDiscount fields: %+v", rt.Discounts)
	}
}

func TestPaymentInstrumentIntegerAmountAndSelectableTerms(t *testing.T) {
	t.Parallel()

	// Integer minor-unit PaymentInstrument.amount.
	var inst schema.PaymentInstrument
	if err := json.Unmarshal([]byte(`{"id":"pi_1","handler_id":"h1","type":"card","amount":2500}`), &inst); err != nil {
		t.Fatalf("Unmarshal integer amount PaymentInstrument: %v", err)
	}
	if err := inst.Validate(); err != nil {
		t.Fatalf("Validate integer amount PaymentInstrument: %v", err)
	}
	if amt, ok := inst.AmountMinorUnits(); !ok || amt != 2500 {
		t.Fatalf("AmountMinorUnits() = (%d, %v), want (2500, true)", amt, ok)
	}
	encInst, err := json.Marshal(inst)
	if err != nil {
		t.Fatalf("Marshal integer amount PaymentInstrument: %v", err)
	}
	if !bytes.Contains(encInst, []byte(`"amount":2500`)) || bytes.Contains(encInst, []byte(`"currency":""`)) {
		t.Fatalf("expected integer wire amount without empty currency, got %s", encInst)
	}
	chkWithIntAmt := schema.Checkout{
		ID:       "chk_int_amt",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Hat", Price: 2500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 2500}},
		}},
		Totals:  []schema.Total{{Type: "total", Amount: 2500}},
		Payment: &schema.PaymentBlock{Instruments: []schema.PaymentInstrument{inst}},
	}
	rawChkInt, err := json.Marshal(chkWithIntAmt)
	if err != nil {
		t.Fatalf("Marshal checkout with integer amount instrument: %v", err)
	}
	if err := spec.DefaultRegistry().ValidateWirePayload(schema.SpecVersion, "checkout", rawChkInt); err != nil {
		t.Fatalf("ValidateWirePayload(checkout with integer amount instrument): %v\nraw=%s", err, rawChkInt)
	}

	// SelectablePaymentTerm array on PaymentBlock.
	rawPB := []byte(`{
		"selected_term_id": "deposit_50",
		"terms": [
			{
				"id": "pay_now",
				"title": "Pay now",
				"schedules": [{"id":"s1","type":"immediate","description":"Due now","amount":10000}]
			},
			{
				"id": "deposit_50",
				"title": "50% Deposit",
				"schedules": [
					{"id":"s1","type":"immediate","description":"Due at checkout","amount":5000},
					{"id":"s2","type":"on_shipment","description":{"plain":"Due on shipment"},"amount":5000}
				]
			}
		]
	}`)
	var pb schema.PaymentBlock
	if err := json.Unmarshal(rawPB, &pb); err != nil {
		t.Fatalf("Unmarshal PaymentBlock selectable terms: %v", err)
	}
	if err := pb.Validate(); err != nil {
		t.Fatalf("Validate PaymentBlock selectable terms: %v", err)
	}
	terms, ok, err := pb.SelectableTerms()
	if err != nil || !ok || len(terms) != 2 {
		t.Fatalf("SelectableTerms() = (%+v, %v, %v)", terms, ok, err)
	}
	enc, err := json.Marshal(pb)
	if err != nil {
		t.Fatalf("Marshal PaymentBlock selectable terms: %v", err)
	}
	var rt schema.PaymentBlock
	if err := json.Unmarshal(enc, &rt); err != nil {
		t.Fatalf("Unmarshal re-encoded PaymentBlock: %v", err)
	}
	if rtTerms, ok, err := rt.SelectableTerms(); err != nil || !ok || len(rtTerms) != 2 {
		t.Fatalf("re-encoded SelectableTerms() = (%+v, %v, %v)", rtTerms, ok, err)
	}

	// IdentityLinkingConfig supports canonical 2026-08-25 map-based scopes and providers.
	idCfg, err := schema.ParseIdentityLinkingConfig(schema.CapabilityEntry{
		Version: schema.SpecVersion,
		Config: json.RawMessage(`{
			"scopes": {"dev.ucp.shopping.order:read": {"description": "View orders"}},
			"providers": {"com.idp": [{"type": "oauth2", "auth_url": "https://idp.example", "required_claims": ["email"]}]}
		}`),
	})
	if err != nil {
		t.Fatalf("ParseIdentityLinkingConfig map form: %v", err)
	}
	if _, ok := idCfg.Scopes["dev.ucp.shopping.order:read"]; !ok {
		t.Fatalf("missing parsed scope: %+v", idCfg.Scopes)
	}
	if len(idCfg.ProviderMechanisms["com.idp"]) != 1 || idCfg.ProviderMechanisms["com.idp"][0].AuthURL != "https://idp.example" {
		t.Fatalf("unexpected ProviderMechanisms: %+v", idCfg.ProviderMechanisms)
	}
}
