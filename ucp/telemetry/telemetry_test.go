package telemetry

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

type ctxKey struct{}

type postHocSpy struct {
	NopHook
	disc      []DiscoveryEvent
	neg       []NegotiateEvent
	transport []TransportEvent
	webhook   []WebhookEvent
}

func (s *postHocSpy) OnDiscovery(_ context.Context, ev DiscoveryEvent) {
	s.disc = append(s.disc, ev)
}

func (s *postHocSpy) OnNegotiate(_ context.Context, ev NegotiateEvent) {
	s.neg = append(s.neg, ev)
}

func (s *postHocSpy) OnTransportCall(_ context.Context, ev TransportEvent) {
	s.transport = append(s.transport, ev)
}

func (s *postHocSpy) OnWebhook(_ context.Context, ev WebhookEvent) {
	s.webhook = append(s.webhook, ev)
}

type eventSpy struct {
	postHocSpy
	sigRejects  []SignatureRejectEvent
	mcpSessions []MCPSessionEvent
	ap2Bridges  []AP2BridgeEvent
}

func (s *eventSpy) OnSignatureReject(_ context.Context, ev SignatureRejectEvent) {
	s.sigRejects = append(s.sigRejects, ev)
}

func (s *eventSpy) OnMCPSession(_ context.Context, ev MCPSessionEvent) {
	s.mcpSessions = append(s.mcpSessions, ev)
}

func (s *eventSpy) OnAP2Bridge(_ context.Context, ev AP2BridgeEvent) {
	s.ap2Bridges = append(s.ap2Bridges, ev)
}

type spanPropSpy struct {
	postHocSpy
	spanStarts []string
	discEnded  []DiscoveryEvent
	negEnded   []NegotiateEvent
	trEnded    []TransportEvent
	whEnded    []WebhookEvent
	ap2Ended   []AP2BridgeEvent
	returnNil  bool
}

func (s *spanPropSpy) StartDiscovery(ctx context.Context, baseURL string) (context.Context, func(DiscoveryEvent)) {
	s.spanStarts = append(s.spanStarts, "discovery:"+baseURL)
	if s.returnNil {
		return context.WithValue(ctx, ctxKey{}, "disc"), nil
	}
	return context.WithValue(ctx, ctxKey{}, "disc"), func(ev DiscoveryEvent) {
		s.discEnded = append(s.discEnded, ev)
	}
}

func (s *spanPropSpy) StartNegotiate(ctx context.Context, merchantURL, agentProfile string) (context.Context, func(NegotiateEvent)) {
	s.spanStarts = append(s.spanStarts, "negotiate:"+merchantURL+":"+agentProfile)
	if s.returnNil {
		return context.WithValue(ctx, ctxKey{}, "neg"), nil
	}
	return context.WithValue(ctx, ctxKey{}, "neg"), func(ev NegotiateEvent) {
		s.negEnded = append(s.negEnded, ev)
	}
}

func (s *spanPropSpy) StartTransportCall(ctx context.Context, role, transportName, op string) (context.Context, func(TransportEvent)) {
	s.spanStarts = append(s.spanStarts, "transport:"+role+":"+transportName+":"+op)
	if s.returnNil {
		return context.WithValue(ctx, ctxKey{}, "tr"), nil
	}
	return context.WithValue(ctx, ctxKey{}, "tr"), func(ev TransportEvent) {
		s.trEnded = append(s.trEnded, ev)
	}
}

func (s *spanPropSpy) StartWebhook(ctx context.Context, direction, eventType string) (context.Context, func(WebhookEvent)) {
	s.spanStarts = append(s.spanStarts, "webhook:"+direction+":"+eventType)
	if s.returnNil {
		return context.WithValue(ctx, ctxKey{}, "wh"), nil
	}
	return context.WithValue(ctx, ctxKey{}, "wh"), func(ev WebhookEvent) {
		s.whEnded = append(s.whEnded, ev)
	}
}

func (s *spanPropSpy) StartAP2Bridge(ctx context.Context, op, mode string) (context.Context, func(AP2BridgeEvent)) {
	s.spanStarts = append(s.spanStarts, "ap2:"+op+":"+mode)
	if s.returnNil {
		return context.WithValue(ctx, ctxKey{}, "ap2"), nil
	}
	return context.WithValue(ctx, ctxKey{}, "ap2"), func(ev AP2BridgeEvent) {
		s.ap2Ended = append(s.ap2Ended, ev)
	}
}

func (s *spanPropSpy) ExtractHTTP(ctx context.Context, h http.Header) context.Context {
	if tp := h.Get("traceparent"); tp != "" {
		return context.WithValue(ctx, ctxKey{}, tp)
	}
	return ctx
}

func (s *spanPropSpy) InjectHTTP(ctx context.Context, h http.Header) {
	if val, ok := ctx.Value(ctxKey{}).(string); ok {
		h.Set("traceparent", val)
	}
}

func (s *spanPropSpy) ExtractMeta(ctx context.Context, meta map[string]any) context.Context {
	if tp, ok := meta["traceparent"].(string); ok && tp != "" {
		return context.WithValue(ctx, ctxKey{}, tp)
	}
	return ctx
}

func (s *spanPropSpy) InjectMeta(ctx context.Context, meta map[string]any) {
	if val, ok := ctx.Value(ctxKey{}).(string); ok {
		meta["traceparent"] = val
	}
}

func TestNopAndSafeHelpers(t *testing.T) {
	if Safe(nil) != Nop() {
		t.Fatal("Safe(nil) should return Nop()")
	}
	spy := &postHocSpy{}
	if Safe(spy) != spy {
		t.Fatal("Safe(non-nil) should return original hook")
	}

	ctx := t.Context()
	nop := Nop()
	nop.OnDiscovery(ctx, DiscoveryEvent{})
	nop.OnNegotiate(ctx, NegotiateEvent{})
	nop.OnTransportCall(ctx, TransportEvent{})
	nop.OnWebhook(ctx, WebhookEvent{})

	// All top-level helpers must be panic-free with nil hook and Nop().
	for _, h := range []Hook{nil, nop} {
		_, endDisc := StartDiscovery(ctx, h, "https://m.example")
		endDisc(DiscoveryEvent{CacheOutcome: CacheOutcomeHit})
		_, endNeg := StartNegotiate(ctx, h, "https://m.example", "https://a.example")
		endNeg(NegotiateEvent{SpecVersion: "2026-08-25"})
		_, endTr := StartTransportCall(ctx, h, "client", "rest", "create_checkout")
		endTr(TransportEvent{SpecVersion: "2026-08-25"})
		_, endWh := StartWebhook(ctx, h, "outbound", "order.created")
		endWh(WebhookEvent{})
		_, endAP2 := StartAP2Bridge(ctx, h, "complete", "autonomous")
		endAP2(AP2BridgeEvent{})

		hdr := http.Header{}
		if got := ExtractHTTP(ctx, h, hdr); got != ctx {
			t.Fatal("ExtractHTTP fallback modified context")
		}
		InjectHTTP(ctx, h, hdr)
		InjectHTTP(ctx, h, nil)
		meta := map[string]any{}
		if got := ExtractMeta(ctx, h, meta); got != ctx {
			t.Fatal("ExtractMeta fallback modified context")
		}
		InjectMeta(ctx, h, meta)
		InjectMeta(ctx, h, nil)

		RecordSignatureReject(ctx, h, SignatureRejectEvent{ReasonCode: "invalid_signature"})
		RecordWireValidationWarning(ctx, h, WireValidationWarningEvent{Transport: "rest", Operation: "create_checkout", Direction: "request"})
		RecordTaskStoreWarning(ctx, h, TaskStoreWarningEvent{Transport: "a2a", Operation: "create_checkout", TaskID: "t1"})
		RecordMCPSession(ctx, h, MCPSessionEvent{Event: "created"})
		RecordAP2Bridge(ctx, h, AP2BridgeEvent{Operation: "complete"})
	}

	// Hook without OnWireValidationWarning / OnTaskStoreWarning must be a safe no-op.
	RecordWireValidationWarning(ctx, spy, WireValidationWarningEvent{
		Transport:   "rest",
		Operation:   "create_checkout",
		Direction:   "request",
		SpecVersion: "2026-08-25",
		Err:         errors.New("schema mismatch"),
	})
	RecordTaskStoreWarning(ctx, spy, TaskStoreWarningEvent{
		Transport:  "a2a",
		Operation:  "create_checkout",
		TaskID:     "ucp-checkout-1",
		ResourceID: "chk_1",
		Err:        errors.New("redis timeout"),
	})

	// Hook implementing OnWireValidationWarning receives the event.
	warnSpy := &wireWarnSpy{}
	warnErr := errors.New("missing line_items")
	RecordWireValidationWarning(ctx, warnSpy, WireValidationWarningEvent{
		Transport:   "mcp",
		Operation:   "create_checkout",
		Direction:   "response",
		SpecVersion: "2026-08-25",
		Err:         warnErr,
	})
	if len(warnSpy.warnings) != 1 ||
		warnSpy.warnings[0].Transport != "mcp" ||
		warnSpy.warnings[0].Operation != "create_checkout" ||
		warnSpy.warnings[0].Direction != "response" ||
		warnSpy.warnings[0].SpecVersion != "2026-08-25" ||
		!errors.Is(warnSpy.warnings[0].Err, warnErr) {
		t.Fatalf("unexpected wire validation warnings: %+v", warnSpy.warnings)
	}

	// Hook implementing OnTaskStoreWarning receives the event.
	tsSpy := &taskStoreWarnSpy{}
	tsErr := errors.New("redis connection refused")
	RecordTaskStoreWarning(ctx, tsSpy, TaskStoreWarningEvent{
		Transport:  "a2a",
		Operation:  "cancel_checkout",
		TaskID:     "ucp-checkout-chk_2",
		ResourceID: "chk_2",
		Err:        tsErr,
	})
	if len(tsSpy.warnings) != 1 ||
		tsSpy.warnings[0].Transport != "a2a" ||
		tsSpy.warnings[0].Operation != "cancel_checkout" ||
		tsSpy.warnings[0].TaskID != "ucp-checkout-chk_2" ||
		tsSpy.warnings[0].ResourceID != "chk_2" ||
		!errors.Is(tsSpy.warnings[0].Err, tsErr) {
		t.Fatalf("unexpected task store warnings: %+v", tsSpy.warnings)
	}
}

type wireWarnSpy struct {
	NopHook
	warnings []WireValidationWarningEvent
}

func (s *wireWarnSpy) OnWireValidationWarning(_ context.Context, ev WireValidationWarningEvent) {
	s.warnings = append(s.warnings, ev)
}

type taskStoreWarnSpy struct {
	NopHook
	warnings []TaskStoreWarningEvent
}

func (s *taskStoreWarnSpy) OnTaskStoreWarning(_ context.Context, ev TaskStoreWarningEvent) {
	s.warnings = append(s.warnings, ev)
}

func TestStartFallbackToPostHocHook(t *testing.T) {
	ctx := t.Context()
	spy := &eventSpy{}

	gotCtx, endDisc := StartDiscovery(ctx, spy, "https://merchant.example")
	if gotCtx != ctx {
		t.Fatal("post-hoc fallback should preserve ctx")
	}
	endDisc(DiscoveryEvent{SpecVersion: "2026-08-25", CacheOutcome: CacheOutcomeMiss, StatusCode: 200})
	if len(spy.disc) != 1 || spy.disc[0].BaseURL != "https://merchant.example" || spy.disc[0].CacheOutcome != CacheOutcomeMiss {
		t.Fatalf("unexpected discovery fallback events: %+v", spy.disc)
	}

	_, endNeg := StartNegotiate(ctx, spy, "https://merchant.example", "https://agent.example")
	endNeg(NegotiateEvent{SpecVersion: "2026-08-25", AP2Locked: true})
	if len(spy.neg) != 1 || spy.neg[0].MerchantURL != "https://merchant.example" || spy.neg[0].AgentProfile != "https://agent.example" || !spy.neg[0].AP2Locked {
		t.Fatalf("unexpected negotiate fallback events: %+v", spy.neg)
	}

	_, endTr := StartTransportCall(ctx, spy, "server", "mcp", "complete_checkout")
	endTr(TransportEvent{SpecVersion: "2026-08-25", StatusCode: 200, Duration: 5 * time.Millisecond})
	if len(spy.transport) != 1 || spy.transport[0].Role != "server" || spy.transport[0].Transport != "mcp" || spy.transport[0].Operation != "complete_checkout" {
		t.Fatalf("unexpected transport fallback events: %+v", spy.transport)
	}

	_, endWh := StartWebhook(ctx, spy, "inbound", "order.updated")
	endWh(WebhookEvent{StatusCode: 202})
	if len(spy.webhook) != 1 || spy.webhook[0].Direction != "inbound" || spy.webhook[0].EventType != "order.updated" {
		t.Fatalf("unexpected webhook fallback events: %+v", spy.webhook)
	}

	_, endAP2 := StartAP2Bridge(ctx, spy, "verify", "autonomous")
	endAP2(AP2BridgeEvent{Outcome: "success"})
	if len(spy.ap2Bridges) != 1 || spy.ap2Bridges[0].Operation != "verify" || spy.ap2Bridges[0].Mode != "autonomous" {
		t.Fatalf("unexpected AP2 bridge fallback events: %+v", spy.ap2Bridges)
	}

	errBoom := errors.New("boom")
	RecordSignatureReject(ctx, spy, SignatureRejectEvent{Transport: "rest", ReasonCode: "invalid_signature", Err: errBoom})
	RecordMCPSession(ctx, spy, MCPSessionEvent{Event: "rejected", SessionID: "s1", ReasonCode: "unauthorized", Err: errBoom})
	if len(spy.sigRejects) != 1 || spy.sigRejects[0].ReasonCode != "invalid_signature" {
		t.Fatalf("unexpected signature reject events: %+v", spy.sigRejects)
	}
	if len(spy.mcpSessions) != 1 || spy.mcpSessions[0].SessionID != "s1" {
		t.Fatalf("unexpected mcp session events: %+v", spy.mcpSessions)
	}
}

func TestSpanHookAndPropagationHookDelegation(t *testing.T) {
	ctx := t.Context()
	spy := &spanPropSpy{}

	dCtx, endDisc := StartDiscovery(ctx, spy, "https://m.example")
	if dCtx.Value(ctxKey{}) != "disc" {
		t.Fatalf("StartDiscovery ctx value = %v, want disc", dCtx.Value(ctxKey{}))
	}
	endDisc(DiscoveryEvent{BaseURL: "https://m.example", SpecVersion: "2026-08-25", CacheOutcome: CacheOutcomeHit})

	nCtx, endNeg := StartNegotiate(ctx, spy, "https://m.example", "https://a.example")
	if nCtx.Value(ctxKey{}) != "neg" {
		t.Fatalf("StartNegotiate ctx value = %v, want neg", nCtx.Value(ctxKey{}))
	}
	endNeg(NegotiateEvent{SpecVersion: "2026-08-25"})

	tCtx, endTr := StartTransportCall(ctx, spy, "client", "rest", "get_checkout")
	if tCtx.Value(ctxKey{}) != "tr" {
		t.Fatalf("StartTransportCall ctx value = %v, want tr", tCtx.Value(ctxKey{}))
	}
	endTr(TransportEvent{SpecVersion: "2026-08-25"})

	wCtx, endWh := StartWebhook(ctx, spy, "outbound", "order.created")
	if wCtx.Value(ctxKey{}) != "wh" {
		t.Fatalf("StartWebhook ctx value = %v, want wh", wCtx.Value(ctxKey{}))
	}
	endWh(WebhookEvent{StatusCode: 200})

	aCtx, endAP2 := StartAP2Bridge(ctx, spy, "complete", "direct")
	if aCtx.Value(ctxKey{}) != "ap2" {
		t.Fatalf("StartAP2Bridge ctx value = %v, want ap2", aCtx.Value(ctxKey{}))
	}
	endAP2(AP2BridgeEvent{Outcome: "success"})

	if len(spy.spanStarts) != 5 || len(spy.discEnded) != 1 || len(spy.negEnded) != 1 ||
		len(spy.trEnded) != 1 || len(spy.whEnded) != 1 || len(spy.ap2Ended) != 1 {
		t.Fatalf("SpanHook callbacks incomplete: starts=%v", spy.spanStarts)
	}
	if len(spy.disc) != 0 || len(spy.neg) != 0 || len(spy.transport) != 0 || len(spy.webhook) != 0 {
		t.Fatal("SpanHook path should delegate to Start*, not fallback On*")
	}

	// Nil end callback returned by SpanHook must not panic.
	nilEndSpy := &spanPropSpy{returnNil: true}
	_, f1 := StartDiscovery(ctx, nilEndSpy, "u")
	f1(DiscoveryEvent{})
	_, f2 := StartNegotiate(ctx, nilEndSpy, "m", "a")
	f2(NegotiateEvent{})
	_, f3 := StartTransportCall(ctx, nilEndSpy, "r", "t", "o")
	f3(TransportEvent{})
	_, f4 := StartWebhook(ctx, nilEndSpy, "d", "e")
	f4(WebhookEvent{})
	_, f5 := StartAP2Bridge(ctx, nilEndSpy, "o", "m")
	f5(AP2BridgeEvent{})

	// PropagationHook round-trips for HTTP headers and MCP _meta.
	inHdr := http.Header{"Traceparent": []string{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}}
	pCtx := ExtractHTTP(ctx, spy, inHdr)
	outHdr := http.Header{}
	InjectHTTP(pCtx, spy, outHdr)
	if outHdr.Get("traceparent") != inHdr.Get("traceparent") {
		t.Fatalf("HTTP propagation mismatch: got %q, want %q", outHdr.Get("traceparent"), inHdr.Get("traceparent"))
	}

	inMeta := map[string]any{"traceparent": "00-11111111111111111111111111111111-2222222222222222-01"}
	mCtx := ExtractMeta(ctx, spy, inMeta)
	outMeta := map[string]any{}
	InjectMeta(mCtx, spy, outMeta)
	if outMeta["traceparent"] != inMeta["traceparent"] {
		t.Fatalf("Meta propagation mismatch: got %v, want %v", outMeta["traceparent"], inMeta["traceparent"])
	}
}
