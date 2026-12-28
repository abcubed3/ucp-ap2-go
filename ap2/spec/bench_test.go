package spec_test

import (
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/spec"
)

func BenchmarkSpecLoad(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := spec.Load(); err != nil {
			b.Fatalf("Load: %v", err)
		}
	}
}

func BenchmarkSpecDefaultRegistry(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := spec.DefaultRegistry(); err != nil {
			b.Fatalf("DefaultRegistry: %v", err)
		}
	}
}

func BenchmarkSpecRegistryAccess(b *testing.B) {
	reg, err := spec.DefaultRegistry()
	if err != nil {
		b.Fatalf("DefaultRegistry: %v", err)
	}
	b.Run("Schema", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := reg.Schema(spec.SchemaCheckoutMandate); err != nil {
				b.Fatalf("Schema: %v", err)
			}
		}
	})
	b.Run("Names", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = reg.Names()
		}
	})
	b.Run("SchemaID", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := reg.SchemaID(spec.SchemaCheckoutMandate); err != nil {
				b.Fatalf("SchemaID: %v", err)
			}
		}
	})
}
