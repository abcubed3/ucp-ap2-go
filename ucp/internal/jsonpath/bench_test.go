package jsonpath

import "testing"

func BenchmarkValidateJSONPath(b *testing.B) {
	cases := []struct {
		name string
		expr string
	}{
		{"Simple", "$.line_items[0]"},
		{"Slice", "$.line_items[0:10:2].totals[0]"},
		{"Filter", "$[?@.price >= 100 && @.currency == 'USD'].id"},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := Validate(tc.expr); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
