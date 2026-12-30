package a2a

import (
	"fmt"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/transport"
)

func BenchmarkClassifyA2ADeclineJSONFastPath(b *testing.B) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t1","status":{"state":"completed"}}}`)
	opts := discovery.URLValidationOptions{}
	b.ReportAllocs()
	for b.Loop() {
		if ok, _ := classifyA2ADeclineJSON(body, opts); ok {
			b.Fatal("unexpected decline")
		}
	}
}

func BenchmarkMemoryTaskStorePutCheckoutSaturated(b *testing.B) {
	ctx := b.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time { return now }

	for _, n := range []int{256, 1024, 4096, 16384} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			store := NewMemoryTaskStore(n, clock)
			for i := range n {
				rec := TaskRecord{
					Task:      Task{ID: fmt.Sprintf("init_%d", i), Status: TaskStatus{State: TaskStateWorking}},
					Operation: transport.OpCreateCheckout,
				}
				if err := store.Put(ctx, rec, time.Hour); err != nil {
					b.Fatalf("seed %d: %v", i, err)
				}
			}

			b.ReportAllocs()
			b.ResetTimer()
			var seq int
			for b.Loop() {
				seq++
				rec := TaskRecord{
					Task:      Task{ID: fmt.Sprintf("chk_%d", seq), Status: TaskStatus{State: TaskStateWorking}},
					Operation: transport.OpCreateCheckout,
				}
				if err := store.Put(ctx, rec, time.Hour); err != nil {
					b.Fatalf("Put(%d): %v", seq, err)
				}
			}
		})
	}
}
