package ucpotel_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/verify"
	ucpotel "ucp.abcubed3.dev/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"ucp.abcubed3.dev/signing"
	ucptelemetry "ucp.abcubed3.dev/telemetry"
)

// --- API-only trace & metric spies (zero otel/sdk imports) ---

type recordedSpan struct {
	Name         string
	SpanContext  trace.SpanContext
	ParentSpanID trace.SpanID
	StartTime    time.Time
	EndTime      time.Time
	Ended        bool
	Attributes   map[attribute.Key]attribute.Value
	StatusCode   codes.Code
	StatusDesc   string
	Errors       []error
	Events       []string
}

type spyTracerProvider struct {
	tracenoop.TracerProvider
	mu    sync.Mutex
	seq   atomic.Uint64
	spans []*recordedSpan
}

func (p *spyTracerProvider) Tracer(string, ...trace.TracerOption) trace.Tracer {
	return &spyTracer{tp: p}
}

func (p *spyTracerProvider) recorded() []*recordedSpan {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*recordedSpan, len(p.spans))
	copy(out, p.spans)
	return out
}

type spyTracer struct {
	tracenoop.Tracer
	tp *spyTracerProvider
}

func (t *spyTracer) Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	cfg := trace.NewSpanStartConfig(opts...)
	parentSC := trace.SpanContextFromContext(ctx)

	n := t.tp.seq.Add(1)
	var traceID trace.TraceID
	if !cfg.NewRoot() && parentSC.IsValid() {
		traceID = parentSC.TraceID()
	} else {
		traceID[0] = 0x1a
		traceID[15] = byte(n)
	}
	var spanID trace.SpanID
	spanID[0] = 0x2b
	spanID[7] = byte(n)

	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
		TraceState: parentSC.TraceState(),
	})

	attrs := make(map[attribute.Key]attribute.Value, len(cfg.Attributes()))
	for _, kv := range cfg.Attributes() {
		attrs[kv.Key] = kv.Value
	}

	rec := &recordedSpan{
		Name:         name,
		SpanContext:  sc,
		ParentSpanID: parentSC.SpanID(),
		StartTime:    cfg.Timestamp(),
		Attributes:   attrs,
	}
	t.tp.mu.Lock()
	t.tp.spans = append(t.tp.spans, rec)
	t.tp.mu.Unlock()

	sp := &spySpan{tp: t.tp, rec: rec}
	return trace.ContextWithSpan(ctx, sp), sp
}

type spySpan struct {
	tracenoop.Span
	tp  *spyTracerProvider
	rec *recordedSpan
}

func (s *spySpan) SpanContext() trace.SpanContext       { return s.rec.SpanContext }
func (s *spySpan) IsRecording() bool                    { return !s.rec.Ended }
func (s *spySpan) TracerProvider() trace.TracerProvider { return s.tp }

func (s *spySpan) SetAttributes(kv ...attribute.KeyValue) {
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	for _, a := range kv {
		s.rec.Attributes[a.Key] = a.Value
	}
}

func (s *spySpan) SetStatus(code codes.Code, desc string) {
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.StatusCode = code
	s.rec.StatusDesc = desc
}

func (s *spySpan) RecordError(err error, _ ...trace.EventOption) {
	if err == nil {
		return
	}
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.Errors = append(s.rec.Errors, err)
}

func (s *spySpan) AddEvent(name string, _ ...trace.EventOption) {
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.Events = append(s.rec.Events, name)
}

func (s *spySpan) End(opts ...trace.SpanEndOption) {
	cfg := trace.NewSpanEndConfig(opts...)
	s.tp.mu.Lock()
	defer s.tp.mu.Unlock()
	s.rec.EndTime = cfg.Timestamp()
	s.rec.Ended = true
}

type recordedInt64Point struct {
	Value int64
	Attrs attribute.Set
}

type recordedFloat64Point struct {
	Value float64
	Attrs attribute.Set
}

type spyMeterProvider struct {
	metricnoop.MeterProvider
	mu         sync.Mutex
	counters   map[string]*spyInt64Counter
	histograms map[string]*spyFloat64Histogram
}

func newSpyMeterProvider() *spyMeterProvider {
	return &spyMeterProvider{
		counters:   make(map[string]*spyInt64Counter),
		histograms: make(map[string]*spyFloat64Histogram),
	}
}

func (p *spyMeterProvider) Meter(string, ...metric.MeterOption) metric.Meter {
	return &spyMeter{mp: p}
}

type spyMeter struct {
	metricnoop.Meter
	mp *spyMeterProvider
}

func (m *spyMeter) Int64Counter(name string, opts ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	cfg := metric.NewInt64CounterConfig(opts...)
	m.mp.mu.Lock()
	defer m.mp.mu.Unlock()
	c := &spyInt64Counter{name: name, unit: cfg.Unit(), mp: m.mp}
	m.mp.counters[name] = c
	return c, nil
}

func (m *spyMeter) Float64Histogram(name string, opts ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	cfg := metric.NewFloat64HistogramConfig(opts...)
	m.mp.mu.Lock()
	defer m.mp.mu.Unlock()
	h := &spyFloat64Histogram{name: name, unit: cfg.Unit(), mp: m.mp}
	m.mp.histograms[name] = h
	return h, nil
}

type spyInt64Counter struct {
	metricnoop.Int64Counter
	name   string
	unit   string
	mp     *spyMeterProvider
	points []recordedInt64Point
}

func (c *spyInt64Counter) Add(_ context.Context, incr int64, opts ...metric.AddOption) {
	cfg := metric.NewAddConfig(opts)
	c.mp.mu.Lock()
	defer c.mp.mu.Unlock()
	c.points = append(c.points, recordedInt64Point{Value: incr, Attrs: cfg.Attributes()})
}

type spyFloat64Histogram struct {
	metricnoop.Float64Histogram
	name   string
	unit   string
	mp     *spyMeterProvider
	points []recordedFloat64Point
}

func (h *spyFloat64Histogram) Record(_ context.Context, val float64, opts ...metric.RecordOption) {
	cfg := metric.NewRecordConfig(opts)
	h.mp.mu.Lock()
	defer h.mp.mu.Unlock()
	h.points = append(h.points, recordedFloat64Point{Value: val, Attrs: cfg.Attributes()})
}

type customPropagator struct {
	headerKey string
}

func (p customPropagator) Inject(ctx context.Context, carrier propagation.TextMapCarrier) {
	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() {
		carrier.Set(p.headerKey, sc.TraceID().String()+"-"+sc.SpanID().String())
	}
}

func (p customPropagator) Extract(ctx context.Context, carrier propagation.TextMapCarrier) context.Context {
	if carrier.Get(p.headerKey) == "" {
		return ctx
	}
	var tid trace.TraceID
	var sid trace.SpanID
	tid[0] = 0xaa
	sid[0] = 0xbb
	return trace.ContextWithRemoteSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	}))
}

func (p customPropagator) Fields() []string { return []string{p.headerKey} }

// --- Tests ---

func TestHookActiveSpanParentingAndClockTimestamps(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()

	baseTime := time.Unix(1750001000, 0).UTC()
	var step int
	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
		ucpotel.WithInstrumentationName("custom.ucpotel"),
		ucpotel.WithInstrumentationVersion("0.1.0"),
		ucpotel.WithClock(func() time.Time {
			ts := baseTime.Add(time.Duration(step) * 10 * time.Millisecond)
			step++
			return ts
		}),
	)

	// Start TransportCall (root) -> Negotiate -> Discovery -> AP2Bridge -> Webhook.
	trCtx, endTr := ucptelemetry.StartTransportCall(t.Context(), h, "server", "rest", "complete_checkout")
	negCtx, endNeg := ucptelemetry.StartNegotiate(trCtx, h, "https://shop.example.com", "https://agent.example.com/profile")
	discCtx, endDisc := ucptelemetry.StartDiscovery(negCtx, h, "https://agent.example.com")
	if !trace.SpanContextFromContext(discCtx).IsValid() {
		t.Fatal("expected active SpanContext inside StartDiscovery ctx")
	}
	endDisc(ucptelemetry.DiscoveryEvent{
		SpecVersion: "2026-08-25",
		CacheHit:    true,
		Revalidated: true,
		StatusCode:  304,
	})
	endNeg(ucptelemetry.NegotiateEvent{
		SpecVersion:        "2026-08-25",
		CacheOutcome:       ucptelemetry.CacheOutcomeHit,
		AP2Locked:          true,
		ActiveCapabilities: []string{"dev.ucp.shopping.checkout"},
	})
	ap2Ctx, endAP2 := ucptelemetry.StartAP2Bridge(trCtx, h, "complete", "autonomous")
	if !trace.SpanContextFromContext(ap2Ctx).IsValid() {
		t.Fatal("expected active SpanContext inside StartAP2Bridge ctx")
	}
	endAP2(ucptelemetry.AP2BridgeEvent{Outcome: "success"})
	// Double invocation of callback must be a no-op.
	endAP2(ucptelemetry.AP2BridgeEvent{Outcome: "failure", ReasonCode: "replay_detected"})

	whCtx, endWh := ucptelemetry.StartWebhook(trCtx, h, "outbound", "order.created")
	if !trace.SpanContextFromContext(whCtx).IsValid() {
		t.Fatal("expected active SpanContext inside StartWebhook ctx")
	}
	endWh(ucptelemetry.WebhookEvent{EventID: "evt_1", Attempt: 1, StatusCode: 200})

	endTr(ucptelemetry.TransportEvent{
		SpecVersion:  "2026-08-25",
		CacheOutcome: ucptelemetry.CacheOutcomeHit,
		StatusCode:   200,
	})

	spans := tp.recorded()
	if len(spans) != 5 {
		t.Fatalf("recorded spans = %d, want 5", len(spans))
	}
	trSpan, negSpan, discSpan, ap2Span, whSpan := spans[0], spans[1], spans[2], spans[3], spans[4]

	// All child spans share the transport span's TraceID and point to their parent's SpanID.
	rootTID := trSpan.SpanContext.TraceID()
	for _, sp := range spans[1:] {
		if sp.SpanContext.TraceID() != rootTID {
			t.Fatalf("span %q traceID = %s, want %s", sp.Name, sp.SpanContext.TraceID(), rootTID)
		}
		if !sp.Ended {
			t.Fatalf("span %q was not ended", sp.Name)
		}
	}
	if negSpan.ParentSpanID != trSpan.SpanContext.SpanID() {
		t.Fatalf("negotiate parent = %s, want transport %s", negSpan.ParentSpanID, trSpan.SpanContext.SpanID())
	}
	if discSpan.ParentSpanID != negSpan.SpanContext.SpanID() {
		t.Fatalf("discovery parent = %s, want negotiate %s", discSpan.ParentSpanID, negSpan.SpanContext.SpanID())
	}
	if ap2Span.ParentSpanID != trSpan.SpanContext.SpanID() {
		t.Fatalf("ap2bridge parent = %s, want transport %s", ap2Span.ParentSpanID, trSpan.SpanContext.SpanID())
	}
	if whSpan.ParentSpanID != trSpan.SpanContext.SpanID() {
		t.Fatalf("webhook parent = %s, want transport %s", whSpan.ParentSpanID, trSpan.SpanContext.SpanID())
	}

	// Verify Start/End timestamps came from WithClock in call order:
	// 0: StartTransportCall, 1: StartNegotiate, 2: StartDiscovery, 3: endDisc,
	// 4: endNeg, 5: StartAP2Bridge, 6: endAP2, 7: StartWebhook, 8: endWh, 9: endTr.
	if !trSpan.StartTime.Equal(baseTime) || !trSpan.EndTime.Equal(baseTime.Add(90*time.Millisecond)) {
		t.Fatalf("transport timestamps = [%v, %v], want [%v, %v]", trSpan.StartTime, trSpan.EndTime, baseTime, baseTime.Add(90*time.Millisecond))
	}
	if !discSpan.StartTime.Equal(baseTime.Add(20*time.Millisecond)) || !discSpan.EndTime.Equal(baseTime.Add(30*time.Millisecond)) {
		t.Fatalf("discovery timestamps = [%v, %v], want [%v, %v]", discSpan.StartTime, discSpan.EndTime, baseTime.Add(20*time.Millisecond), baseTime.Add(30*time.Millisecond))
	}
	if ap2Span.Name != ucpotel.SpanAP2Bridge {
		t.Fatalf("ap2 span name = %q, want %q", ap2Span.Name, ucpotel.SpanAP2Bridge)
	}

	// Verify server duration carries ucp.status_code and ucp.version.
	srvHist := mp.histograms[ucpotel.MetricServerDuration]
	if srvHist == nil || srvHist.unit != "s" || len(srvHist.points) != 1 {
		t.Fatalf("unexpected server duration histogram: %+v", srvHist)
	}
	if srvHist.points[0].Value != 0.09 {
		t.Fatalf("server duration = %v, want 0.09", srvHist.points[0].Value)
	}
	if v, ok := srvHist.points[0].Attrs.Value("ucp.status_code"); !ok || v.AsInt64() != 200 {
		t.Fatalf("server duration missing ucp.status_code=200: %v", srvHist.points[0].Attrs)
	}
	if v, ok := srvHist.points[0].Attrs.Value("ucp.version"); !ok || v.AsString() != "2026-08-25" {
		t.Fatalf("server duration missing ucp.version=2026-08-25: %v", srvHist.points[0].Attrs)
	}
}

func TestHookPropagationHTTPAndMCPMeta(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	h := ucpotel.NewHook(ucpotel.WithTracerProvider(tp))

	// 1. W3C HTTP Extract -> active child span -> InjectHTTP round-trip.
	inboundTP := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	inHdr := http.Header{
		"Traceparent": []string{inboundTP},
		"Tracestate":  []string{"vendor=ucp"},
	}
	extractedCtx := ucptelemetry.ExtractHTTP(nil, h, inHdr) //nolint:staticcheck // testing nil context fallback
	sc := trace.SpanContextFromContext(extractedCtx)
	if !sc.IsValid() || sc.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("ExtractHTTP failed to restore W3C TraceID: %+v", sc)
	}

	callCtx, endCall := ucptelemetry.StartTransportCall(extractedCtx, h, "client", "rest", "create_checkout")
	outHdr := http.Header{}
	ucptelemetry.InjectHTTP(callCtx, h, outHdr)
	endCall(ucptelemetry.TransportEvent{StatusCode: 201})

	outTP := outHdr.Get("traceparent")
	if !strings.HasPrefix(outTP, "00-4bf92f3577b34da6a3ce929d0e0e4736-") || outTP == inboundTP {
		t.Fatalf("InjectHTTP traceparent = %q, want same traceID with new child spanID", outTP)
	}
	if outHdr.Get("tracestate") != "vendor=ucp" {
		t.Fatalf("InjectHTTP tracestate = %q, want vendor=ucp", outHdr.Get("tracestate"))
	}

	// 2. MCP _meta Extract -> active child span -> InjectMeta round-trip.
	inMeta := map[string]any{
		"Traceparent": "00-11111111111111111111111111111111-2222222222222222-01",
		"tracestate":  "mcp=true",
		"nonstring":   42,
	}
	metaCtx := ucptelemetry.ExtractMeta(nil, h, inMeta) //nolint:staticcheck // testing nil context fallback
	msc := trace.SpanContextFromContext(metaCtx)
	if !msc.IsValid() || msc.TraceID().String() != "11111111111111111111111111111111" {
		t.Fatalf("ExtractMeta failed to restore W3C TraceID: %+v", msc)
	}
	mcpCallCtx, endMCP := ucptelemetry.StartTransportCall(metaCtx, h, "client", "mcp", "complete_checkout")
	outMeta := map[string]any{}
	ucptelemetry.InjectMeta(mcpCallCtx, h, outMeta)
	endMCP(ucptelemetry.TransportEvent{StatusCode: 200})

	gotMetaTP, _ := outMeta["traceparent"].(string)
	if !strings.HasPrefix(gotMetaTP, "00-11111111111111111111111111111111-") {
		t.Fatalf("InjectMeta traceparent = %q, want preserved traceID", gotMetaTP)
	}
	if outMeta["tracestate"] != "mcp=true" {
		t.Fatalf("InjectMeta tracestate = %v, want mcp=true", outMeta["tracestate"])
	}

	// 3. Nil/empty header & meta guards.
	if got := ucptelemetry.ExtractHTTP(t.Context(), h, http.Header{}); got == nil {
		t.Fatal("ExtractHTTP returned nil context")
	}
	if got := ucptelemetry.ExtractMeta(t.Context(), h, map[string]any{}); got == nil {
		t.Fatal("ExtractMeta returned nil context")
	}
	ucptelemetry.InjectHTTP(nil, h, http.Header{})    //nolint:staticcheck // testing nil context fallback
	ucptelemetry.InjectMeta(nil, h, map[string]any{}) //nolint:staticcheck // testing nil context fallback

	// 4. WithPropagator override.
	customHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithPropagator(customPropagator{headerKey: "x-custom-trace"}),
	)
	customCtx := ucptelemetry.ExtractHTTP(t.Context(), customHook, http.Header{"X-Custom-Trace": []string{"abc"}})
	if !trace.SpanContextFromContext(customCtx).IsValid() {
		t.Fatal("WithPropagator failed to extract via custom propagator")
	}
	customOut := map[string]any{}
	ucptelemetry.InjectMeta(customCtx, customHook, customOut)
	if _, ok := customOut["x-custom-trace"].(string); !ok {
		t.Fatalf("WithPropagator failed to inject via custom propagator: %+v", customOut)
	}
}

func TestHookDiscoveryMetricsURLScrubbingAndRejectionCounters(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	// 1. Discovery metrics across both StartDiscovery and OnDiscovery + userinfo/length scrubbing.
	longSecretURL := "https://user:s3cr3t@shop.example.com/" + strings.Repeat("a", 600)
	_, endDisc := ucptelemetry.StartDiscovery(t.Context(), h, longSecretURL)
	endDisc(ucptelemetry.DiscoveryEvent{
		CacheHit:    true,
		Revalidated: false,
		StatusCode:  200,
	})
	h.OnDiscovery(t.Context(), ucptelemetry.DiscoveryEvent{
		BaseURL:     "https://alice:pw@merchant.example.com",
		CacheHit:    true,
		Revalidated: true,
		StatusCode:  304,
		Duration:    4 * time.Millisecond,
	})
	h.OnDiscovery(t.Context(), ucptelemetry.DiscoveryEvent{
		BaseURL:      "https://merchant.example.com",
		CacheOutcome: ucptelemetry.CacheOutcomeNegativeHit,
		Err:          errors.New("404"),
		StatusCode:   404,
		Duration:     2 * time.Millisecond,
	})
	h.OnDiscovery(t.Context(), ucptelemetry.DiscoveryEvent{
		BaseURL:      "https://merchant.example.com",
		CacheOutcome: "unbounded_outcome_999",
		StatusCode:   500,
		Duration:     3 * time.Millisecond,
	})

	// 2. Negotiate URL scrubbing on both StartNegotiate and OnNegotiate.
	_, endNeg := ucptelemetry.StartNegotiate(t.Context(), h, "https://muser:mpass@shop.example.com", "https://auser:apass@agent.example.com/p")
	endNeg(ucptelemetry.NegotiateEvent{SpecVersion: "2026-08-25"})
	h.OnNegotiate(t.Context(), ucptelemetry.NegotiateEvent{
		MerchantURL:  "https://tok:sec@m.example",
		AgentProfile: "https://tok2:sec2@a.example",
		Duration:     time.Millisecond,
	})

	// 3. Rejection, MCP session, AP2 bridge, and client duration counters.
	ucptelemetry.RecordSignatureReject(t.Context(), h, ucptelemetry.SignatureRejectEvent{
		Transport: "rest",
		Err:       signing.ErrInvalidSignature,
	})
	ucptelemetry.RecordSignatureReject(t.Context(), h, ucptelemetry.SignatureRejectEvent{
		Transport:  "mcp",
		ReasonCode: "untrusted_high_cardinality_reason_42",
	})

	ucptelemetry.RecordMCPSession(t.Context(), h, ucptelemetry.MCPSessionEvent{
		Event:     "created",
		SessionID: "sess_1",
	})
	ucptelemetry.RecordMCPSession(t.Context(), h, ucptelemetry.MCPSessionEvent{
		Event: "untrusted_event_99",
	})

	ucptelemetry.RecordAP2Bridge(t.Context(), h, ucptelemetry.AP2BridgeEvent{
		Operation:  "complete",
		Mode:       "autonomous",
		ReasonCode: "replay_detected",
		Duration:   5 * time.Millisecond,
	})
	ucptelemetry.RecordAP2Bridge(t.Context(), h, ucptelemetry.AP2BridgeEvent{
		Operation: "verify",
		Mode:      "direct",
		Err:       verify.ErrBudgetExceeded,
		Duration:  5 * time.Millisecond,
	})
	ucptelemetry.RecordAP2Bridge(t.Context(), h, ucptelemetry.AP2BridgeEvent{
		Operation:  "verify",
		Outcome:    "weird_outcome",
		ReasonCode: "untrusted_reason_999",
	})

	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:        "client",
		Transport:   "mcp",
		Operation:   "create_checkout",
		SpecVersion: "2026-08-25",
		StatusCode:  201,
		Duration:    15 * time.Millisecond,
	})

	// Check URL scrubbing & 512-byte truncation on spans.
	spans := tp.recorded()
	for _, sp := range spans {
		for _, k := range []attribute.Key{"ucp.base_url", "ucp.merchant_url", "ucp.agent_profile"} {
			if v, ok := sp.Attributes[k]; ok {
				s := v.AsString()
				if strings.Contains(s, "s3cr3t") || strings.Contains(s, "pw") ||
					strings.Contains(s, "mpass") || strings.Contains(s, "apass") ||
					strings.Contains(s, "sec") {
					t.Fatalf("span %q leaked userinfo in %s: %q", sp.Name, k, s)
				}
				if len(s) > 512 {
					t.Fatalf("span %q %s length = %d, want <= 512", sp.Name, k, len(s))
				}
			}
		}
	}

	// Verify MetricDiscoveryCacheHits alongside MetricDiscoveryRequests.
	hits := mp.counters[ucpotel.MetricDiscoveryCacheHits]
	if hits == nil || hits.unit != "{hit}" || len(hits.points) != 2 {
		t.Fatalf("unexpected discovery cache_hits counter: %+v", hits)
	}
	reqs := mp.counters[ucpotel.MetricDiscoveryRequests]
	if reqs == nil || reqs.unit != "{request}" || len(reqs.points) != 4 {
		t.Fatalf("unexpected discovery requests counter: %+v", reqs)
	}
	wantOutcomes := []string{"hit", "revalidated", "negative_hit", "other"}
	for i, want := range wantOutcomes {
		if v, _ := reqs.points[i].Attrs.Value("ucp.cache.outcome"); v.AsString() != want {
			t.Fatalf("requests[%d] ucp.cache.outcome = %q, want %q", i, v.AsString(), want)
		}
	}

	// Verify MetricSignatureRejections.
	rej := mp.counters[ucpotel.MetricSignatureRejections]
	if rej == nil || rej.unit != "{rejection}" || len(rej.points) != 2 {
		t.Fatalf("unexpected signature rejections counter: %+v", rej)
	}
	if v, _ := rej.points[0].Attrs.Value("ucp.reject.reason"); v.AsString() != "invalid_signature" {
		t.Fatalf("rejection[0] reason = %q, want invalid_signature", v.AsString())
	}
	if v, _ := rej.points[1].Attrs.Value("ucp.reject.reason"); v.AsString() != "other" {
		t.Fatalf("rejection[1] reason = %q, want other", v.AsString())
	}

	// Verify MetricMCPSessions.
	mcpCtr := mp.counters[ucpotel.MetricMCPSessions]
	if mcpCtr == nil || mcpCtr.unit != "{event}" || len(mcpCtr.points) != 2 {
		t.Fatalf("unexpected mcp sessions counter: %+v", mcpCtr)
	}
	if v, _ := mcpCtr.points[0].Attrs.Value("ucp.mcp.event"); v.AsString() != "created" {
		t.Fatalf("mcp[0] event = %q, want created", v.AsString())
	}
	if v, _ := mcpCtr.points[1].Attrs.Value("ucp.mcp.event"); v.AsString() != "other" {
		t.Fatalf("mcp[1] event = %q, want other", v.AsString())
	}

	// Verify MetricAP2BridgeCompletions.
	ap2Ctr := mp.counters[ucpotel.MetricAP2BridgeCompletions]
	if ap2Ctr == nil || ap2Ctr.unit != "{completion}" || len(ap2Ctr.points) != 3 {
		t.Fatalf("unexpected ap2bridge completions counter: %+v", ap2Ctr)
	}
	if v, _ := ap2Ctr.points[0].Attrs.Value("ucp.outcome"); v.AsString() != "failure" {
		t.Fatalf("ap2[0] outcome = %q, want failure", v.AsString())
	}
	if v, _ := ap2Ctr.points[0].Attrs.Value("ucp.reason"); v.AsString() != "replay_detected" {
		t.Fatalf("ap2[0] reason = %q, want replay_detected", v.AsString())
	}
	if v, _ := ap2Ctr.points[1].Attrs.Value("ucp.reason"); v.AsString() != "budget_exceeded" {
		t.Fatalf("ap2[1] reason = %q, want budget_exceeded", v.AsString())
	}
	if v, _ := ap2Ctr.points[2].Attrs.Value("ucp.outcome"); v.AsString() != "other" {
		t.Fatalf("ap2[2] outcome = %q, want other", v.AsString())
	}
	if v, _ := ap2Ctr.points[2].Attrs.Value("ucp.reason"); v.AsString() != "other" {
		t.Fatalf("ap2[2] reason = %q, want other", v.AsString())
	}

	// Verify client duration carries ucp.status_code and ucp.version.
	cliHist := mp.histograms[ucpotel.MetricClientDuration]
	if cliHist == nil || cliHist.unit != "s" || len(cliHist.points) != 1 {
		t.Fatalf("unexpected client duration histogram: %+v", cliHist)
	}
	if v, _ := cliHist.points[0].Attrs.Value("ucp.status_code"); v.AsInt64() != 201 {
		t.Fatalf("client duration status_code = %d, want 201", v.AsInt64())
	}
	if v, _ := cliHist.points[0].Attrs.Value("ucp.version"); v.AsString() != "2026-08-25" {
		t.Fatalf("client duration version = %q, want 2026-08-25", v.AsString())
	}
}

func TestHookIdentityLinkingBoundedAttributes(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:           "server",
		Transport:      "rest",
		Operation:      "create_checkout",
		SpecVersion:    "2026-08-25",
		StatusCode:     201,
		IdentityLinked: true,
		AuthOutcome:    ucptelemetry.AuthOutcomeAuthenticated,
		Duration:       12 * time.Millisecond,
	})
	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:           "server",
		Transport:      "rest",
		Operation:      "create_checkout",
		SpecVersion:    "2026-08-25",
		StatusCode:     403,
		IdentityLinked: false,
		AuthOutcome:    ucptelemetry.AuthOutcomeInsufficientScope,
		Duration:       5 * time.Millisecond,
	})
	h.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:           "server",
		Transport:      "mcp",
		Operation:      "create_checkout",
		SpecVersion:    "2026-08-25",
		StatusCode:     401,
		IdentityLinked: false,
		AuthOutcome:    "Bearer raw_secret_tok_999_alice@example.com",
		Duration:       4 * time.Millisecond,
	})

	spans := tp.recorded()
	if len(spans) != 3 {
		t.Fatalf("recorded spans = %d, want 3", len(spans))
	}
	if v, ok := spans[0].Attributes["ucp.identity_linked"]; !ok || !v.AsBool() {
		t.Fatalf("span[0] ucp.identity_linked = %v (ok=%v), want true", v, ok)
	}
	if v, ok := spans[0].Attributes["ucp.auth_outcome"]; !ok || v.AsString() != ucptelemetry.AuthOutcomeAuthenticated {
		t.Fatalf("span[0] ucp.auth_outcome = %q, want authenticated", v.AsString())
	}
	if v, ok := spans[1].Attributes["ucp.auth_outcome"]; !ok || v.AsString() != ucptelemetry.AuthOutcomeInsufficientScope {
		t.Fatalf("span[1] ucp.auth_outcome = %q, want insufficient_scope", v.AsString())
	}
	if v, ok := spans[2].Attributes["ucp.auth_outcome"]; !ok || v.AsString() != "other" {
		t.Fatalf("span[2] untrusted ucp.auth_outcome = %q, want bounded \"other\"", v.AsString())
	}

	srvHist := mp.histograms[ucpotel.MetricServerDuration]
	if srvHist == nil || len(srvHist.points) != 3 {
		t.Fatalf("unexpected server duration histogram: %+v", srvHist)
	}
	for i, pt := range srvHist.points {
		for _, kv := range pt.Attrs.ToSlice() {
			if strings.Contains(kv.Value.String(), "raw_secret_tok") || strings.Contains(kv.Value.String(), "alice@example.com") {
				t.Fatalf("metric point[%d] leaked secret/PII in %s=%s", i, kv.Key, kv.Value.String())
			}
		}
	}
	if v, _ := srvHist.points[2].Attrs.Value("ucp.auth_outcome"); v.AsString() != "other" {
		t.Fatalf("metric point[2] ucp.auth_outcome = %q, want other", v.AsString())
	}
}

func ExampleNewHook() {
	fixed := time.Unix(1750000000, 0).UTC()
	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tracenoop.NewTracerProvider()),
		ucpotel.WithMeterProvider(metricnoop.NewMeterProvider()),
		ucpotel.WithPropagator(propagation.TraceContext{}),
		ucpotel.WithClock(func() time.Time { return fixed }),
	)

	inHdr := http.Header{
		"Traceparent": []string{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
	}
	ctx := ucptelemetry.ExtractHTTP(context.Background(), h, inHdr)
	callCtx, endCall := ucptelemetry.StartTransportCall(ctx, h, "client", "rest", "create_checkout")
	outHdr := http.Header{}
	ucptelemetry.InjectHTTP(callCtx, h, outHdr)
	endCall(ucptelemetry.TransportEvent{SpecVersion: "2026-08-25", StatusCode: 201})

	fmt.Println(outHdr.Get("traceparent"))
	// Output:
	// 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
}

func TestHookAP2CodesAndEmbeddedActionBoundedTelemetry(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	fixedNow := time.Unix(1750000200, 0).UTC()

	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
		ucpotel.WithClock(func() time.Time { return fixedNow }),
	)

	// 1. All 7 normative UCP AP2 error codes + open-set fallback to "other".
	ap2Reasons := []string{
		"mandate_required",
		"agent_missing_key",
		"mandate_invalid_signature",
		"mandate_expired",
		"mandate_scope_mismatch",
		"merchant_authorization_invalid",
		"merchant_authorization_missing",
	}
	for _, code := range ap2Reasons {
		_, endBridge := ucptelemetry.StartAP2Bridge(t.Context(), h, "complete_checkout", "autonomous")
		endBridge(ucptelemetry.AP2BridgeEvent{
			Operation:  "complete_checkout",
			Mode:       "autonomous",
			Outcome:    "failure",
			ReasonCode: code,
		})
	}
	_, endCustomBridge := ucptelemetry.StartAP2Bridge(t.Context(), h, "complete_checkout", "autonomous")
	endCustomBridge(ucptelemetry.AP2BridgeEvent{
		Operation:  "complete_checkout",
		Mode:       "autonomous",
		Outcome:    "failure",
		ReasonCode: "custom_unbounded_ap2_reason_xyz",
	})

	bridgeCounter := mp.counters[ucpotel.MetricAP2BridgeCompletions]
	if bridgeCounter == nil || len(bridgeCounter.points) != len(ap2Reasons)+1 {
		t.Fatalf("bridge counter points = %+v", bridgeCounter)
	}
	for i, code := range ap2Reasons {
		if v, _ := bridgeCounter.points[i].Attrs.Value("ucp.reason"); v.AsString() != code {
			t.Fatalf("point[%d] ucp.reason = %q, want %q", i, v.AsString(), code)
		}
	}
	if v, _ := bridgeCounter.points[len(ap2Reasons)].Attrs.Value("ucp.reason"); v.AsString() != "other" {
		t.Fatalf("unbounded AP2 reason mapped to %q, want other", v.AsString())
	}

	// 2. Payment Authentication / Embedded Action lifecycle + credential URL scrubbing + open-set diagnostic fallback.
	parentCtx, parentSpan := tp.Tracer("host").Start(t.Context(), "embedded.action.flow")
	actCtx, endReady := ucptelemetry.StartPaymentAction(parentCtx, h, "dev.ucp.common.payment.three_ds_challenge", ucptelemetry.ActionEventReady)
	if trace.SpanContextFromContext(actCtx).TraceID() != parentSpan.SpanContext().TraceID() {
		t.Fatal("StartPaymentAction broke active trace parenting")
	}
	endReady(ucptelemetry.PaymentActionEvent{
		ActionType:     "dev.ucp.common.payment.three_ds_challenge",
		LifecycleEvent: ucptelemetry.ActionEventReady,
		ActionURL:      "https://user:secret@acs.example/challenge?token=abc",
		Outcome:        "success",
	})

	ucptelemetry.RecordPaymentAction(parentCtx, h, ucptelemetry.PaymentActionEvent{
		ActionType:     ucptelemetry.PaymentActionDeviceDataCollection,
		LifecycleEvent: ucptelemetry.ActionEventError,
		DiagnosticCode: "issuer_acs_custom_99",
		ActionURL:      "https://user:secret@acs.example/ddc",
		Outcome:        "failure",
	})
	parentSpan.End()

	spans := tp.recorded()
	if len(spans) < 11 {
		t.Fatalf("recorded spans = %d, expected >= 11", len(spans))
	}
	readySpan := spans[9]
	if readySpan.Name != ucpotel.SpanPaymentAction || readySpan.ParentSpanID != parentSpan.SpanContext().SpanID() {
		t.Fatalf("readySpan unexpected: %+v", readySpan)
	}
	if readySpan.Attributes["ucp.payment.action_type"].AsString() != "three_ds_challenge" ||
		readySpan.Attributes["ucp.payment.lifecycle_event"].AsString() != ucptelemetry.ActionEventReady {
		t.Fatalf("readySpan attributes = %+v", readySpan.Attributes)
	}
	scrubbedURL := readySpan.Attributes["url.full"].AsString()
	if strings.Contains(scrubbedURL, "user") || strings.Contains(scrubbedURL, "secret") || !strings.Contains(scrubbedURL, "acs.example/challenge") {
		t.Fatalf("url.full not scrubbed properly: %q", scrubbedURL)
	}

	errSpan := spans[10]
	if errSpan.Attributes["ucp.payment.diagnostic_code"].AsString() != "other" {
		t.Fatalf("open-set diagnostic_code = %q, want other", errSpan.Attributes["ucp.payment.diagnostic_code"].AsString())
	}
	if !slices.Contains(errSpan.Events, "payment.action.diagnostic") {
		t.Fatalf("expected payment.action.diagnostic span event for open-set diagnostic code, got %v", errSpan.Events)
	}

	actCounter := mp.counters[ucpotel.MetricPaymentActions]
	if actCounter == nil || len(actCounter.points) != 2 {
		t.Fatalf("payment actions counter points = %+v", actCounter)
	}
	for i, pt := range actCounter.points {
		for _, kv := range pt.Attrs.ToSlice() {
			if strings.Contains(kv.Value.String(), "secret") || strings.Contains(kv.Value.String(), "issuer_acs_custom_99") || kv.Key == "url.full" {
				t.Fatalf("metric point[%d] leaked URL or unbounded diagnostic in %s=%s", i, kv.Key, kv.Value.String())
			}
		}
	}
	if v, _ := actCounter.points[1].Attrs.Value("ucp.payment.diagnostic_code"); v.AsString() != "other" {
		t.Fatalf("metric point[1] diagnostic_code = %q, want other", v.AsString())
	}
}

func TestHookWireValidationWarnings(t *testing.T) {
	t.Parallel()

	tp := &spyTracerProvider{}
	mp := newSpyMeterProvider()
	h := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	// 1. Active transport span receives span event and bounded counter increment.
	spanCtx, endCall := ucptelemetry.StartTransportCall(t.Context(), h, "server", "rest", "create_checkout")
	ucptelemetry.RecordWireValidationWarning(spanCtx, h, ucptelemetry.WireValidationWarningEvent{
		Transport:   "rest",
		Operation:   "create_checkout",
		Direction:   "request",
		SpecVersion: "2026-08-25",
		Err:         errors.New(`raw payload {"card":"4111111111111111"}`),
	})
	ucptelemetry.RecordWireValidationWarning(spanCtx, h, ucptelemetry.WireValidationWarningEvent{
		Transport:   "custom_untrusted_transport_payload",
		Operation:   "custom_untrusted_op_secret",
		Direction:   "sideways_raw_json",
		SpecVersion: "not-a-version-secret",
		Err:         errors.New("unbounded error"),
	})
	endCall(ucptelemetry.TransportEvent{SpecVersion: "2026-08-25", StatusCode: http.StatusCreated})

	// 2. Context without an active span (and nil context) still increments counter safely.
	ucptelemetry.RecordWireValidationWarning(t.Context(), h, ucptelemetry.WireValidationWarningEvent{
		Transport:   "mcp",
		Operation:   "complete_checkout",
		Direction:   "response",
		SpecVersion: "2026-04-08",
		Err:         errors.New("missing field"),
	})
	//nolint:staticcheck // intentionally verifying nil context safety
	ucptelemetry.RecordWireValidationWarning(nil, h, ucptelemetry.WireValidationWarningEvent{
		Transport:   "a2a",
		Operation:   "get_order",
		Direction:   "response",
		SpecVersion: "2026-08-25",
	})

	warnCounter := mp.counters[ucpotel.MetricWireValidationWarnings]
	if warnCounter == nil || len(warnCounter.points) != 4 {
		t.Fatalf("wire validation warnings counter = %+v, want 4 points", warnCounter)
	}
	if warnCounter.unit != "{warning}" {
		t.Fatalf("wire validation warnings unit = %q, want {warning}", warnCounter.unit)
	}

	// Point 0: valid bounded labels.
	pt0 := warnCounter.points[0]
	if v, _ := pt0.Attrs.Value("ucp.transport"); v.AsString() != "rest" {
		t.Fatalf("pt0 ucp.transport = %q, want rest", v.AsString())
	}
	if v, _ := pt0.Attrs.Value("ucp.operation"); v.AsString() != "create_checkout" {
		t.Fatalf("pt0 ucp.operation = %q, want create_checkout", v.AsString())
	}
	if v, _ := pt0.Attrs.Value("ucp.direction"); v.AsString() != "request" {
		t.Fatalf("pt0 ucp.direction = %q, want request", v.AsString())
	}
	if v, _ := pt0.Attrs.Value("ucp.version"); v.AsString() != "2026-08-25" {
		t.Fatalf("pt0 ucp.version = %q, want 2026-08-25", v.AsString())
	}

	// Point 1: untrusted/unbounded values mapped to "other" with no raw payload leakage.
	pt1 := warnCounter.points[1]
	for _, key := range []attribute.Key{"ucp.transport", "ucp.operation", "ucp.direction", "ucp.version"} {
		if v, _ := pt1.Attrs.Value(key); v.AsString() != "other" {
			t.Fatalf("pt1 %s = %q, want other", key, v.AsString())
		}
	}
	for i, pt := range warnCounter.points {
		for _, kv := range pt.Attrs.ToSlice() {
			if strings.Contains(kv.Value.String(), "4111111111111111") ||
				strings.Contains(kv.Value.String(), "secret") ||
				strings.Contains(kv.Value.String(), "raw_json") {
				t.Fatalf("metric point[%d] leaked raw payload in %s=%s", i, kv.Key, kv.Value.String())
			}
		}
	}

	// Active transport span recorded the warning span events.
	spans := tp.recorded()
	if len(spans) != 1 {
		t.Fatalf("recorded spans = %d, want 1", len(spans))
	}
	warnEvents := 0
	for _, evName := range spans[0].Events {
		if evName == "ucp.wire_validation.warning" {
			warnEvents++
		}
	}
	if warnEvents != 2 {
		t.Fatalf("span warning events = %d (%v), want 2", warnEvents, spans[0].Events)
	}
}
