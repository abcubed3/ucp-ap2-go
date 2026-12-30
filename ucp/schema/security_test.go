package schema_test

import (
	"encoding/json"
	"testing"

	"ucp.abcubed3.dev/schema"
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
