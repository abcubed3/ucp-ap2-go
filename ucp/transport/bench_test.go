package transport

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"testing"
	"time"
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

func BenchmarkMemoryIdempotencyStoreAcquireInFlightSaturated(b *testing.B) {
	ctx := b.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time { return now }
	reqHash := sha256.Sum256([]byte(`{"currency":"USD"}`))
	resp := CachedResponse{StatusCode: http.StatusCreated, Body: []byte(`{"id":"chk_1"}`)}

	for _, n := range []int{256, 1024, 4096, 16384} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			store := NewMemoryIdempotencyStore(n, clock)
			for i := range n - 1 {
				key := IdempotencyKey{
					MerchantID: "https://merchant.example",
					Operation:  OpCreateCheckout,
					Key:        fmt.Sprintf("inflight_%d", i),
				}
				if _, _, err := store.Acquire(ctx, key, reqHash, time.Hour); err != nil {
					b.Fatalf("seed inflight %d: %v", i, err)
				}
			}
			seedLease, _, err := store.Acquire(ctx, IdempotencyKey{
				MerchantID: "https://merchant.example",
				Operation:  OpCreateCheckout,
				Key:        "completed_seed",
			}, reqHash, time.Hour)
			if err != nil {
				b.Fatalf("seed completed: %v", err)
			}
			if err := store.Complete(ctx, seedLease, resp, time.Hour); err != nil {
				b.Fatalf("complete seed: %v", err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			var seq int
			for b.Loop() {
				seq++
				key := IdempotencyKey{
					MerchantID: "https://merchant.example",
					Operation:  OpCreateCheckout,
					Key:        fmt.Sprintf("idem_%d", seq),
				}
				lease, _, err := store.Acquire(ctx, key, reqHash, time.Hour)
				if err != nil {
					b.Fatalf("Acquire(%d): %v", seq, err)
				}
				if err := store.Complete(ctx, lease, resp, time.Hour); err != nil {
					b.Fatalf("Complete(%d): %v", seq, err)
				}
			}
		})
	}
}
