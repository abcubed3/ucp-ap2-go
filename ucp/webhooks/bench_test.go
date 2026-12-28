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
