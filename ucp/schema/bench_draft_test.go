//go:build ucpdraft

package schema_test

import (
	"testing"

	"ucp.abcubed3.dev/schema"
)

func BenchmarkValidateFoodCheckoutRaw(b *testing.B) {
	nonFood := benchmarkCheckoutJSON(false)
	b.Run("NonFoodFastPath", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := schema.ValidateFoodCheckoutRaw(nonFood); err != nil {
				b.Fatal(err)
			}
		}
	})
	food := []byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"tip","amount":500},{"type":"total","amount":2500}],"dev.ucp.food.tip":{"mode":"custom","custom_amount":500,"currency":"USD"}}`)
	b.Run("FoodTip", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := schema.ValidateFoodCheckoutRaw(food); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkValidateFoodCheckoutEnvelope(b *testing.B) {
	nonFoodEnv, err := schema.ParseEnvelope(benchmarkCheckoutJSON(false))
	if err != nil {
		b.Fatal(err)
	}
	b.Run("NonFoodFastPath", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := schema.ValidateFoodCheckoutEnvelope(nonFoodEnv); err != nil {
				b.Fatal(err)
			}
		}
	})
	foodEnv, err := schema.ParseEnvelope([]byte(`{"id":"chk_1","currency":"USD","totals":[{"type":"tip","amount":500},{"type":"total","amount":2500}],"dev.ucp.food.tip":{"mode":"custom","custom_amount":500,"currency":"USD"}}`))
	if err != nil {
		b.Fatal(err)
	}
	b.Run("FoodTip", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := schema.ValidateFoodCheckoutEnvelope(foodEnv); err != nil {
				b.Fatal(err)
			}
		}
	})
}
