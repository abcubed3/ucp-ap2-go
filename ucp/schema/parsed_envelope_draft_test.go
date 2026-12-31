//go:build ucpdraft

package schema_test

import (
	"errors"
	"testing"

	"ucp.abcubed3.dev/schema"
)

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

func TestValidateFoodCheckoutTopLevelEnvelope(t *testing.T) {
	t.Run("nil_envelope", func(t *testing.T) {
		if err := schema.ValidateFoodCheckoutTopLevelEnvelope(nil); err != nil {
			t.Fatalf("ValidateFoodCheckoutTopLevelEnvelope(nil) = %v", err)
		}
	})

	t.Run("non_food_fast_path", func(t *testing.T) {
		env, err := schema.ParseOrderedTopLevelEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"total","amount":2500}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutTopLevelEnvelope(env); err != nil {
			t.Fatalf("ValidateFoodCheckoutTopLevelEnvelope(non-food) = %v", err)
		}
	})

	t.Run("valid_food_tip", func(t *testing.T) {
		env, err := schema.ParseOrderedTopLevelEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"tip","amount":500},{"type":"total","amount":2500}],"dev.ucp.food.tip":{"mode":"custom","custom_amount":500,"currency":"USD"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutTopLevelEnvelope(env); err != nil {
			t.Fatalf("ValidateFoodCheckoutTopLevelEnvelope(valid food) = %v", err)
		}
	})

	t.Run("conflicting_primary_and_shorthand", func(t *testing.T) {
		env, err := schema.ParseOrderedTopLevelEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"tip","amount":500},{"type":"total","amount":2500}],"dev.ucp.food.tip":{"mode":"custom","custom_amount":500,"currency":"USD"},"food_tip":{"mode":"custom","custom_amount":300,"currency":"USD"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutTopLevelEnvelope(env); !errors.Is(err, schema.ErrFoodTipMismatch) {
			t.Fatalf("ValidateFoodCheckoutTopLevelEnvelope(conflicting) = %v, want ErrFoodTipMismatch", err)
		}
	})

	t.Run("unicode_escape_bypass_in_key_and_totals", func(t *testing.T) {
		raw := []byte(`{"dev.ucp.food.\u0074ip":{"mode":"custom","custom_amount":500,"currency":"EUR"},"currency":"USD","totals":[{"type":"\u0074ip","amount":-500},{"type":"total","amount":1000}]}`)
		env, err := schema.ParseOrderedTopLevelEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutTopLevelEnvelope(env); err == nil {
			t.Fatal("ValidateFoodCheckoutTopLevelEnvelope bypassed via \\u escape in key/totals")
		}

		rawTotalsOnly := []byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"\u0074ip","amount":-500},{"type":"total","amount":1000}]}`)
		envTotalsOnly, err := schema.ParseOrderedTopLevelEnvelope(rawTotalsOnly)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.ValidateFoodCheckoutTopLevelEnvelope(envTotalsOnly); err == nil {
			t.Fatal("ValidateFoodCheckoutTopLevelEnvelope bypassed via \\u escape in totals without tip key")
		}
	})
}
