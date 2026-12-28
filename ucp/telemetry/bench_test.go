package telemetry

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func BenchmarkNopHookStartTransportCall(b *testing.B) {
	ctx := context.Background()
	h := Nop()
	ev := TransportEvent{
		Role:       "server",
		Transport:  "rest",
		Operation:  "get_checkout",
		StatusCode: 200,
		Duration:   time.Millisecond,
	}
	b.ReportAllocs()
	for b.Loop() {
		_, end := StartTransportCall(ctx, h, "server", "rest", "get_checkout")
		end(ev)
	}
}

func BenchmarkSlogHookOnTransportCall(b *testing.B) {
	ctx := context.Background()
	h := NewSlogHook(slog.New(slog.NewTextHandler(io.Discard, nil)))
	ev := TransportEvent{
		Role:       "server",
		Transport:  "rest",
		Operation:  "get_checkout",
		RequestID:  "req_123",
		StatusCode: 200,
		Duration:   time.Millisecond,
	}
	b.ReportAllocs()
	for b.Loop() {
		h.OnTransportCall(ctx, ev)
	}
}
