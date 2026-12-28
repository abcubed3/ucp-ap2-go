package schema_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestSecurityParseAndSpliceStrictJSON(t *testing.T) {
	t.Run("duplicate_top_level_key", func(t *testing.T) {
		raw := []byte(`{"id":"chk_1","ap2":{"x":1},"ap2":null}`)
		if _, err := schema.ParseTopLevelEnvelope(raw); err == nil {
			t.Fatal("ParseTopLevelEnvelope accepted duplicate key")
		}
		if _, err := schema.SpliceTopLevelFields(raw, nil); err == nil {
			t.Fatal("SpliceTopLevelFields accepted duplicate key")
		}
	})

	t.Run("trailing_tokens", func(t *testing.T) {
		raw := []byte(`{"id":"chk_1"} {"id":"chk_2"}`)
		if _, err := schema.ParseTopLevelEnvelope(raw); err == nil {
			t.Fatal("ParseTopLevelEnvelope accepted trailing tokens")
		}
		if _, err := schema.SpliceTopLevelFields(raw, nil); err == nil {
			t.Fatal("SpliceTopLevelFields accepted trailing tokens")
		}
	})

	t.Run("case_insensitive_extension_collision", func(t *testing.T) {
		chk := schema.Checkout{
			ID:       "chk_1",
			Status:   "incomplete",
			Currency: "USD",
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
			Extensions: map[string]json.RawMessage{
				"Totals": json.RawMessage(`[{"type":"total","amount":1}]`),
			},
		}
		if _, err := json.Marshal(&chk); err == nil {
			t.Fatal("expected error for case-insensitive extension collision")
		}
	})
}

func TestSecurityFoodUnicodeEscapeBypass(t *testing.T) {
	raw := []byte(`{"dev.ucp.food.\u0074ip":{"mode":"custom","custom_amount":500,"currency":"EUR"},"currency":"USD","totals":[{"type":"\u0074ip","amount":-500},{"type":"total","amount":1000}]}`)
	if err := schema.ValidateFoodCheckoutRaw(raw); err == nil {
		t.Fatal("ValidateFoodCheckoutRaw bypassed via \\u escape")
	}

	rawShort := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD","line_items":[],"totals":[],"food_tip":{"mode":"custom","custom_amount":-10}}`)
	var chk schema.Checkout
	if err := json.Unmarshal(rawShort, &chk); err != nil {
		t.Fatal(err)
	}
	if err := chk.Validate(); err == nil {
		t.Fatal("Checkout.Validate did not validate short food_tip key")
	}
}

func TestSecurityLodgingAndFormatValidation(t *testing.T) {
	// ResolveLineItemIndex must handle RFC 9535 whitespace forms.
	if idx, ok := schema.ResolveLineItemIndex(`$ .line_items[ 7 ]`); !ok || idx != 7 {
		t.Fatalf("ResolveLineItemIndex whitespace = (%d, %v), want (7, true)", idx, ok)
	}
	// GuestOccupancy must reject children==0 with children_ages present.
	occ := &schema.GuestOccupancy{Adults: 1, Children: 0, ChildrenAges: []int64{5}}
	if err := schema.ValidateGuestOccupancy(occ); err == nil {
		t.Fatal("ValidateGuestOccupancy allowed children_ages when children==0")
	}
	// ExtractDisclosures must strip non-HTTPS PolicyURL/ContinueURL.
	chk := &schema.Checkout{
		ID:       "chk_1",
		Status:   "incomplete",
		Currency: "USD",
		Messages: []schema.Message{
			{Type: "warning", Presentation: schema.MessagePresentationDisclosure, Code: "c", Message: "m", ContinueURL: "javascript:alert(1)"},
		},
	}
	discs, err := schema.ExtractDisclosures(chk)
	if err != nil {
		t.Fatal(err)
	}
	if len(discs) != 1 || discs[0].PolicyURL != "" {
		t.Fatalf("unsafe PolicyURL leaked in disclosure: %+v", discs)
	}
	// Stay period beyond 292 years must not overflow time.Duration.
	stay := &schema.StayPeriod{CheckIn: "1900-01-01", CheckOut: "2300-01-01", Nights: 1}
	if err := schema.ValidateStayPeriod(stay); err == nil {
		t.Fatal("expected nights mismatch for 400-year span")
	}
	_ = bytes.Equal
}
