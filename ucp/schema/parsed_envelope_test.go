package schema_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"ucp.abcubed3.dev/schema"
)

func TestParsedEnvelopeSpliceParity(t *testing.T) {
	base := []byte("  {\n  \"z_custom\": { \"keep\" : 1 , \"spaces\" : [ 1 , 2 ] },\n  \"id\": \"chk_1\",\n  \"messages\": [{\"type\":\"info\",\"message\":\"hi\"}],\n  \"actions\": [{\"type\":\"3ds\"}]\n}  ")

	cases := []struct {
		name     string
		raw      []byte
		updates  map[string]json.RawMessage
		removals []string
	}{
		{
			name: "no-op preserves raw bytes",
			raw:  base,
		},
		{
			name: "update existing field preserves untouched bytes and wire order",
			raw:  base,
			updates: map[string]json.RawMessage{
				"messages": json.RawMessage(`[{"type":"info","message":"redacted"}]`),
			},
		},
		{
			name: "insert multiple new keys sorted lexicographically",
			raw:  base,
			updates: map[string]json.RawMessage{
				"ucp": json.RawMessage(`{"version":"2026-08-25"}`),
				"ap2": json.RawMessage(`{"merchant_authorization":"hdr..sig"}`),
			},
		},
		{
			name:     "remove existing key",
			raw:      base,
			removals: []string{"actions"},
		},
		{
			name:     "remove missing key still compacts like SpliceTopLevelFields",
			raw:      base,
			removals: []string{"does_not_exist"},
		},
		{
			name: "update takes precedence over removal of same key",
			raw:  base,
			updates: map[string]json.RawMessage{
				"actions": json.RawMessage(`[]`),
			},
			removals: []string{"actions", "messages"},
		},
		{
			name: "empty object with new keys",
			raw:  []byte(`{}`),
			updates: map[string]json.RawMessage{
				"b": json.RawMessage(`2`),
				"a": json.RawMessage(`1`),
			},
		},
		{
			name:     "remove all keys",
			raw:      []byte(`{"a":1,"b":2}`),
			removals: []string{"a", "b"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := schema.SpliceTopLevelFields(tc.raw, tc.updates, tc.removals...)
			if err != nil {
				t.Fatalf("SpliceTopLevelFields: %v", err)
			}
			env, err := schema.ParseEnvelope(tc.raw)
			if err != nil {
				t.Fatalf("ParseEnvelope: %v", err)
			}
			got, err := env.Splice(tc.updates, tc.removals...)
			if err != nil {
				t.Fatalf("ParsedEnvelope.Splice: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("ParsedEnvelope.Splice mismatch:\ngot:  %s\nwant: %s", got, want)
			}
		})
	}
}

func TestParsedEnvelopeStrictErrors(t *testing.T) {
	t.Run("duplicate_top_level_key", func(t *testing.T) {
		raw := []byte(`{"id":"chk_1","ap2":{"x":1},"ap2":null}`)
		if _, err := schema.ParseEnvelope(raw); err == nil {
			t.Fatal("ParseEnvelope accepted duplicate top-level key")
		}
	})

	t.Run("trailing_tokens", func(t *testing.T) {
		raw := []byte(`{"id":"chk_1"} {"id":"chk_2"}`)
		if _, err := schema.ParseEnvelope(raw); err == nil {
			t.Fatal("ParseEnvelope accepted trailing tokens")
		}
	})

	t.Run("non_object", func(t *testing.T) {
		for _, raw := range [][]byte{nil, []byte(""), []byte("[]"), []byte(`"str"`), []byte("123")} {
			if _, err := schema.ParseEnvelope(raw); err == nil {
				t.Fatalf("ParseEnvelope(%q) accepted non-object", raw)
			}
		}
	})

	t.Run("invalid_update_json", func(t *testing.T) {
		env, err := schema.ParseEnvelope([]byte(`{"id":"chk_1"}`))
		if err != nil {
			t.Fatalf("ParseEnvelope: %v", err)
		}
		if _, err := env.Splice(map[string]json.RawMessage{"ucp": json.RawMessage(`{bad`)}); err == nil {
			t.Fatal("ParsedEnvelope.Splice accepted invalid JSON update")
		}
		if _, err := env.Splice(map[string]json.RawMessage{"ucp": nil}); err == nil {
			t.Fatal("ParsedEnvelope.Splice accepted empty JSON update")
		}
	})

	t.Run("nil_envelope_methods", func(t *testing.T) {
		var env *schema.ParsedEnvelope
		if _, ok := env.Get("id"); ok {
			t.Fatal("nil.Get should return false")
		}
		if env.Has("id") {
			t.Fatal("nil.Has should return false")
		}
		if env.Len() != 0 {
			t.Fatalf("nil.Len = %d, want 0", env.Len())
		}
		if env.Map() != nil {
			t.Fatal("nil.Map should return nil")
		}
		if _, err := env.Splice(nil); err == nil {
			t.Fatal("nil.Splice should return error")
		}
	})
}

func TestValidateFoodCheckoutEnvelope(t *testing.T) {
	t.Run("nil_envelope", func(t *testing.T) {
		if err := schema.ValidateFoodCheckoutEnvelope(nil); err != nil {
			t.Fatalf("ValidateFoodCheckoutEnvelope(nil) = %v", err)
		}
	})

	t.Run("non_food_fast_path", func(t *testing.T) {
		env, err := schema.ParseEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"total","amount":2500}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutEnvelope(env); err != nil {
			t.Fatalf("ValidateFoodCheckoutEnvelope(non-food) = %v", err)
		}
	})

	t.Run("valid_food_tip", func(t *testing.T) {
		env, err := schema.ParseEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"tip","amount":500},{"type":"total","amount":2500}],"dev.ucp.food.tip":{"mode":"custom","custom_amount":500,"currency":"USD"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutEnvelope(env); err != nil {
			t.Fatalf("ValidateFoodCheckoutEnvelope(valid food) = %v", err)
		}
	})

	t.Run("conflicting_primary_and_shorthand", func(t *testing.T) {
		env, err := schema.ParseEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"tip","amount":500},{"type":"total","amount":2500}],"dev.ucp.food.tip":{"mode":"custom","custom_amount":500,"currency":"USD"},"food_tip":{"mode":"custom","custom_amount":300,"currency":"USD"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutEnvelope(env); !errors.Is(err, schema.ErrFoodTipMismatch) {
			t.Fatalf("ValidateFoodCheckoutEnvelope(conflicting) = %v, want ErrFoodTipMismatch", err)
		}
	})

	t.Run("unicode_escape_bypass_in_key_and_totals", func(t *testing.T) {
		raw := []byte(`{"dev.ucp.food.\u0074ip":{"mode":"custom","custom_amount":500,"currency":"EUR"},"currency":"USD","totals":[{"type":"\u0074ip","amount":-500},{"type":"total","amount":1000}]}`)
		env, err := schema.ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutEnvelope(env); err == nil {
			t.Fatal("ValidateFoodCheckoutEnvelope bypassed via \\u escape in key/totals")
		}

		rawTotalsOnly := []byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"\u0074ip","amount":-500},{"type":"total","amount":1000}]}`)
		envTotalsOnly, err := schema.ParseEnvelope(rawTotalsOnly)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutEnvelope(envTotalsOnly); err == nil {
			t.Fatal("ValidateFoodCheckoutEnvelope bypassed via \\u escape in totals without tip key")
		}
	})
}
