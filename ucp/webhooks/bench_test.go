package webhooks

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkMemoryDeduplicationStoreTryAcquireAtCapacity(b *testing.B) {
	store := NewMemoryDeduplicationStore(defaultDedupCap, time.Now)
	for i := range defaultDedupCap {
		id := fmt.Sprintf("init_%d", i)
		lease, ok, err := store.TryAcquire(b.Context(), "https://merchant.example", id, 30*time.Second)
		if err != nil || !ok {
			b.Fatalf("seed %d: ok=%v err=%v", i, ok, err)
		}
		if err := lease.MarkProcessed(b.Context(), 24*time.Hour); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	var n int
	for b.Loop() {
		n++
		id := fmt.Sprintf("evt_%d", n)
		lease, ok, err := store.TryAcquire(b.Context(), "https://merchant.example", id, 30*time.Second)
		if err != nil || !ok {
			b.Fatalf("TryAcquire(%s): ok=%v err=%v", id, ok, err)
		}
		if err := lease.MarkProcessed(b.Context(), 24*time.Hour); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMemoryDeduplicationStoreTryAcquireInFlightSaturated(b *testing.B) {
	ctx := b.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time { return now }

	for _, n := range []int{256, 1024, 4096, 16384} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			store := NewMemoryDeduplicationStore(n, clock)
			for i := range n - 1 {
				id := fmt.Sprintf("inflight_%d", i)
				if _, ok, err := store.TryAcquire(ctx, "https://merchant.example", id, time.Hour); err != nil || !ok {
					b.Fatalf("seed inflight %d: ok=%v err=%v", i, ok, err)
				}
			}
			seedLease, ok, err := store.TryAcquire(ctx, "https://merchant.example", "processed_seed", time.Hour)
			if err != nil || !ok {
				b.Fatalf("seed processed: ok=%v err=%v", ok, err)
			}
			if err := seedLease.MarkProcessed(ctx, 24*time.Hour); err != nil {
				b.Fatalf("mark processed seed: %v", err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			var seq int
			for b.Loop() {
				seq++
				id := fmt.Sprintf("evt_%d", seq)
				lease, ok, err := store.TryAcquire(ctx, "https://merchant.example", id, time.Hour)
				if err != nil || !ok {
					b.Fatalf("TryAcquire(%s): ok=%v err=%v", id, ok, err)
				}
				if err := lease.MarkProcessed(ctx, 24*time.Hour); err != nil {
					b.Fatalf("MarkProcessed(%s): %v", id, err)
				}
			}
		})
	}
}

func BenchmarkParseInboundWebhookPayload(b *testing.B) {
	raw := []byte(`{"event_id":"evt_1","event_type":"order.created","occurred_at":"2026-12-28T00:00:00Z","merchant_id":"https://merchant.example","order_id":"ord_1"}`)
	now := time.Unix(1_700_000_000, 0).UTC()
	b.ReportAllocs()
	for b.Loop() {
		if _, _, _, err := parseInboundWebhookPayload(raw, "evt_1", now, "https://merchant.example"); err != nil {
			b.Fatal(err)
		}
	}
}
