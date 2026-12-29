package schema_test

import (
	"encoding/json"
	"testing"

	"ucp.abcubed3.dev/schema"
)

func BenchmarkParseTopLevelEnvelope(b *testing.B) {
	raw := benchmarkCheckoutJSON(true)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := schema.ParseTopLevelEnvelope(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSpliceTopLevelFields(b *testing.B) {
	raw := benchmarkCheckoutJSON(true)
	updates := map[string]json.RawMessage{
		"ucp": json.RawMessage(`{"version":"2026-08-25","capabilities":{}}`),
	}
	b.Run("NoOp", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := schema.SpliceTopLevelFields(raw, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("UpdateOne", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := schema.SpliceTopLevelFields(raw, updates); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkMarshalCheckoutWithExtensions(b *testing.B) {
	var chk schema.Checkout
	if err := json.Unmarshal(benchmarkCheckoutJSON(true), &chk); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := json.Marshal(&chk); err != nil {
			b.Fatal(err)
		}
	}
}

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

func BenchmarkParsedEnvelopeSplice(b *testing.B) {
	raw := benchmarkCheckoutJSON(true)
	env, err := schema.ParseEnvelope(raw)
	if err != nil {
		b.Fatal(err)
	}
	updates := map[string]json.RawMessage{
		"ucp": json.RawMessage(`{"version":"2026-08-25","capabilities":{}}`),
	}
	b.Run("NoOp", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := env.Splice(nil); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("UpdateOne", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := env.Splice(updates); err != nil {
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
