package ucpotel_test

import (
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"go.opentelemetry.io/otel/attribute"
)

func TestRequestIDSpanCorrelationAndZeroMetricCardinality(t *testing.T) {
	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	// 1. Valid Request-Id recorded on span ONLY, never on duration histogram metrics.
	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:        "server",
		Transport:   "rest",
		Operation:   "create_checkout",
		SpecVersion: "2026-08-25",
		RequestID:   "req-valid.123_ABC",
		StatusCode:  201,
		Duration:    10 * time.Millisecond,
	})
	// 2. Malicious / oversized Request-Id MUST be dropped from spans too.
	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:        "server",
		Transport:   "rest",
		Operation:   "create_checkout",
		SpecVersion: "2026-08-25",
		RequestID:   "bad\r\nLog-Injected: true",
		StatusCode:  201,
		Duration:    10 * time.Millisecond,
	})
	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:        "server",
		Transport:   "rest",
		Operation:   "create_checkout",
		SpecVersion: "2026-08-25",
		RequestID:   strings.Repeat("x", 129),
		StatusCode:  201,
		Duration:    10 * time.Millisecond,
	})
	// 3. Valid and invalid Request-Id on webhook spans ONLY, never on webhook counter metrics.
	h.OnWebhook(t.Context(), ucptelemetry.WebhookEvent{
		Direction:  "outbound",
		EventType:  "order.updated",
		StatusCode: 200,
		RequestID:  "wh-req-99.ok",
		Duration:   5 * time.Millisecond,
	})
	h.OnWebhook(t.Context(), ucptelemetry.WebhookEvent{
		Direction:  "inbound",
		EventType:  "order.updated",
		StatusCode: 200,
		RequestID:  "bad whitespace id",
		Duration:   5 * time.Millisecond,
	})

	spans := tp.recorded()
	if len(spans) != 5 {
		t.Fatalf("recorded spans = %d, want 5", len(spans))
	}
	if v, ok := spans[0].Attributes[attribute.Key("ucp.request_id")]; !ok || v.AsString() != "req-valid.123_ABC" {
		t.Fatalf("span[0] ucp.request_id = (%v, %v), want req-valid.123_ABC", v, ok)
	}
	if _, ok := spans[1].Attributes[attribute.Key("ucp.request_id")]; ok {
		t.Fatalf("span[1] must omit CRLF-injected ucp.request_id, got %+v", spans[1].Attributes)
	}
	if _, ok := spans[2].Attributes[attribute.Key("ucp.request_id")]; ok {
		t.Fatalf("span[2] must omit oversized ucp.request_id, got %+v", spans[2].Attributes)
	}
	if v, ok := spans[3].Attributes[attribute.Key("ucp.request_id")]; !ok || v.AsString() != "wh-req-99.ok" {
		t.Fatalf("span[3] ucp.request_id = (%v, %v), want wh-req-99.ok", v, ok)
	}
	if _, ok := spans[4].Attributes[attribute.Key("ucp.request_id")]; ok {
		t.Fatalf("span[4] must omit invalid webhook ucp.request_id, got %+v", spans[4].Attributes)
	}

	hist := mp.histograms[ucpotel.MetricServerDuration]
	if hist == nil || len(hist.points) != 3 {
		t.Fatalf("expected 3 server duration histogram points, got %+v", hist)
	}
	for i, pt := range hist.points {
		if pt.Attrs.HasValue(attribute.Key("ucp.request_id")) {
			t.Fatalf("metric point[%d] must NEVER carry unbounded ucp.request_id attribute", i)
		}
	}

	cnt := mp.counters[ucpotel.MetricWebhookDeliveries]
	if cnt == nil || len(cnt.points) != 2 {
		t.Fatalf("expected 2 webhook delivery counter points, got %+v", cnt)
	}
	for i, pt := range cnt.points {
		if pt.Attrs.HasValue(attribute.Key("ucp.request_id")) {
			t.Fatalf("webhook counter point[%d] must NEVER carry unbounded ucp.request_id attribute", i)
		}
	}
}
