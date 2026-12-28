package transport

import (
	"bytes"
	"testing"
)

func BenchmarkCloneAnyMap(b *testing.B) {
	m := map[string]any{
		"name":   "widget",
		"qty":    2,
		"nested": map[string]any{"a": "b", "c": []any{1, 2, 3}},
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = cloneAnyMap(m)
	}
}

func BenchmarkValidateResourceID(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if err := ValidateResourceID("chk_01J9XYZ1234567890"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadLimitedWithHint(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), 4096)
	b.ReportAllocs()
	for b.Loop() {
		r := bytes.NewReader(payload)
		if _, err := ReadLimitedWithHint(r, 1<<20, int64(len(payload))); err != nil {
			b.Fatal(err)
		}
	}
}
