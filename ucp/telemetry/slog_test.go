package telemetry_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"ucp.abcubed3.dev/telemetry"
)

type capturedRecord struct {
	Level   slog.Level
	Message string
	Attrs   map[string]any
}

type captureHandler struct {
	mu       sync.Mutex
	minLevel slog.Level
	records  []capturedRecord
}

func newCaptureHandler(minLevel slog.Level) *captureHandler {
	return &captureHandler{minLevel: minLevel}
}

func (h *captureHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= h.minLevel
}

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedRecord{
		Level:   r.Level,
		Message: r.Message,
		Attrs:   attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureHandler) all() []capturedRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedRecord, len(h.records))
	copy(out, h.records)
	return out
}

func TestSlogHookLevelsAndAttributes(t *testing.T) {
	ch := newCaptureHandler(slog.LevelDebug)
	logger := slog.New(ch)
	hook := telemetry.NewSlogHook(logger, telemetry.WithSlogDebug(true))
	ctx := t.Context()

	// Normal transport call -> Info
	hook.OnTransportCall(ctx, telemetry.TransportEvent{
		Role:       "client",
		Transport:  "rest",
		Operation:  "create_checkout",
		RequestID:  "req-ok-1",
		StatusCode: http.StatusOK,
		Duration:   25 * time.Millisecond,
	})
	// Recoverable decline -> Warn
	hook.OnTransportCall(ctx, telemetry.TransportEvent{
		Role:               "client",
		Transport:          "rest",
		Operation:          "complete_checkout",
		RequestID:          "req-warn-1",
		StatusCode:         http.StatusOK,
		RecoverableDecline: true,
		DeclineCode:        "insufficient_funds",
		Duration:           10 * time.Millisecond,
	})
	// Failure -> Error
	hook.OnTransportCall(ctx, telemetry.TransportEvent{
		Role:       "client",
		Transport:  "a2a",
		Operation:  "get_checkout",
		RequestID:  "req-err-1",
		StatusCode: http.StatusNotFound,
		Duration:   5 * time.Millisecond,
		Err:        errors.New("not found"),
	})
	// Signature rejection -> Error
	telemetry.RecordSignatureReject(ctx, hook, telemetry.SignatureRejectEvent{
		Transport:  "rest",
		Operation:  "create_checkout",
		ReasonCode: "invalid_signature",
		KeyID:      "k1",
		Err:        errors.New("bad sig"),
	})
	// MCP session lifecycle -> Debug
	telemetry.RecordMCPSession(ctx, hook, telemetry.MCPSessionEvent{
		Event:     "created",
		SessionID: "sess-123",
	})
	// Webhook retry -> Warn
	hook.OnWebhook(ctx, telemetry.WebhookEvent{
		Direction:  "outbound",
		EventType:  "order.created",
		RequestID:  "wh-1",
		Attempt:    2,
		StatusCode: http.StatusServiceUnavailable,
		Duration:   15 * time.Millisecond,
	})
	// Payment action emitted -> Debug
	telemetry.RecordPaymentAction(ctx, hook, telemetry.PaymentActionEvent{
		ActionType:     telemetry.PaymentActionThreeDSChallenge,
		LifecycleEvent: telemetry.ActionEventEmitted,
		Outcome:        "ok",
		ActionURL:      "https://user:secret@acs.example/challenge?token=xyz",
	})

	recs := ch.all()
	if len(recs) != 7 {
		t.Fatalf("got %d log records, want 7", len(recs))
	}

	// Verify normal call record
	if recs[0].Level != slog.LevelInfo || recs[0].Message != "ucp.transport" {
		t.Fatalf("rec[0] = (%v, %q), want (INFO, ucp.transport)", recs[0].Level, recs[0].Message)
	}
	if recs[0].Attrs["request_id"] != "req-ok-1" ||
		recs[0].Attrs["operation"] != "create_checkout" ||
		recs[0].Attrs["transport"] != "rest" ||
		recs[0].Attrs["status_code"] != int64(http.StatusOK) ||
		recs[0].Attrs["duration"] != 25*time.Millisecond {
		t.Fatalf("unexpected rec[0] attrs: %+v", recs[0].Attrs)
	}

	if recs[1].Level != slog.LevelWarn {
		t.Fatalf("recoverable decline level = %v, want WARN", recs[1].Level)
	}
	if recs[2].Level != slog.LevelError {
		t.Fatalf("transport error level = %v, want ERROR", recs[2].Level)
	}
	if recs[3].Level != slog.LevelError || recs[3].Message != "ucp.signature_reject" {
		t.Fatalf("signature reject = (%v, %q), want (ERROR, ucp.signature_reject)", recs[3].Level, recs[3].Message)
	}
	if recs[4].Level != slog.LevelDebug || recs[4].Message != "ucp.mcp_session" {
		t.Fatalf("mcp session = (%v, %q), want (DEBUG, ucp.mcp_session)", recs[4].Level, recs[4].Message)
	}
	if recs[5].Level != slog.LevelWarn || recs[5].Message != "ucp.webhook" {
		t.Fatalf("webhook retry = (%v, %q), want (WARN, ucp.webhook)", recs[5].Level, recs[5].Message)
	}
	if recs[6].Level != slog.LevelDebug || recs[6].Message != "ucp.payment_action" {
		t.Fatalf("payment action = (%v, %q), want (DEBUG, ucp.payment_action)", recs[6].Level, recs[6].Message)
	}
	if actionURL, _ := recs[6].Attrs["action_url"].(string); strings.Contains(actionURL, "secret") || strings.Contains(actionURL, "token=xyz") {
		t.Fatalf("action_url leaked credentials/query: %q", actionURL)
	}
}

func TestSlogHookPIIRedactionAndInvalidRequestID(t *testing.T) {
	ch := newCaptureHandler(slog.LevelDebug)
	hook := telemetry.NewSlogHook(slog.New(ch))

	hook.OnTransportCall(t.Context(), telemetry.TransportEvent{
		Role:       "client",
		Transport:  "rest",
		Operation:  "complete_checkout",
		RequestID:  "bad\r\nX-Injected: evil",
		StatusCode: http.StatusUnauthorized,
		Err:        errors.New("Authorization: Bearer secret-tok-123 for alice@example.com card 4111111111111111 https://u:p@host.example/x"),
	})

	recs := ch.all()
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if got := recs[0].Attrs["request_id"]; got != "" {
		t.Fatalf("invalid request_id was not rejected: %q", got)
	}
	errStr, _ := recs[0].Attrs["error"].(string)
	for _, leaked := range []string{"secret-tok-123", "alice@example.com", "4111111111111111", "u:p@"} {
		if strings.Contains(errStr, leaked) {
			t.Fatalf("error log leaked %q: %q", leaked, errStr)
		}
	}
}

type spyContextKey struct{}

type spySpanHook struct {
	telemetry.NopHook
	mu              sync.Mutex
	transportCalls  int
	sigRejects      int
	mcpSessions     int
	ap2Bridges      int
	paymentActions  int
	extractedHeader bool
	injectedHeader  bool
	order           *[]string
	name            string
}

func (s *spySpanHook) StartTransportCall(ctx context.Context, _, _, _ string) (context.Context, func(telemetry.TransportEvent)) {
	ctx = context.WithValue(ctx, spyContextKey{}, s.name)
	return ctx, func(telemetry.TransportEvent) {
		s.mu.Lock()
		s.transportCalls++
		if s.order != nil {
			*s.order = append(*s.order, s.name)
		}
		s.mu.Unlock()
	}
}

func (s *spySpanHook) StartDiscovery(ctx context.Context, _ string) (context.Context, func(telemetry.DiscoveryEvent)) {
	return ctx, func(telemetry.DiscoveryEvent) {}
}

func (s *spySpanHook) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(telemetry.NegotiateEvent)) {
	return ctx, func(telemetry.NegotiateEvent) {}
}

func (s *spySpanHook) StartWebhook(ctx context.Context, _, _ string) (context.Context, func(telemetry.WebhookEvent)) {
	return ctx, func(telemetry.WebhookEvent) {}
}

func (s *spySpanHook) StartAP2Bridge(ctx context.Context, _, _ string) (context.Context, func(telemetry.AP2BridgeEvent)) {
	return ctx, func(telemetry.AP2BridgeEvent) {
		s.mu.Lock()
		s.ap2Bridges++
		s.mu.Unlock()
	}
}

func (s *spySpanHook) ExtractHTTP(ctx context.Context, _ http.Header) context.Context {
	s.mu.Lock()
	s.extractedHeader = true
	s.mu.Unlock()
	return ctx
}

func (s *spySpanHook) InjectHTTP(_ context.Context, h http.Header) {
	s.mu.Lock()
	s.injectedHeader = true
	s.mu.Unlock()
	h.Set("X-Spy", s.name)
}

func (s *spySpanHook) ExtractMeta(ctx context.Context, _ map[string]any) context.Context { return ctx }
func (s *spySpanHook) InjectMeta(_ context.Context, meta map[string]any) {
	meta["spy"] = s.name
}

func (s *spySpanHook) OnSignatureReject(context.Context, telemetry.SignatureRejectEvent) {
	s.mu.Lock()
	s.sigRejects++
	s.mu.Unlock()
}

func (s *spySpanHook) OnMCPSession(context.Context, telemetry.MCPSessionEvent) {
	s.mu.Lock()
	s.mcpSessions++
	s.mu.Unlock()
}

func (s *spySpanHook) OnAP2Bridge(context.Context, telemetry.AP2BridgeEvent) {
	s.mu.Lock()
	s.ap2Bridges++
	s.mu.Unlock()
}

func (s *spySpanHook) StartPaymentAction(ctx context.Context, _, _ string) (context.Context, func(telemetry.PaymentActionEvent)) {
	return ctx, func(telemetry.PaymentActionEvent) {
		s.mu.Lock()
		s.paymentActions++
		s.mu.Unlock()
	}
}

func (s *spySpanHook) OnPaymentAction(context.Context, telemetry.PaymentActionEvent) {
	s.mu.Lock()
	s.paymentActions++
	s.mu.Unlock()
}

func TestMultiHookFanOutAndFlattening(t *testing.T) {
	// 0 active hooks -> Nop
	if _, ok := telemetry.NewMultiHook(nil, telemetry.Nop(), telemetry.NopHook{}).(telemetry.NopHook); !ok {
		t.Fatal("NewMultiHook(nil, nop) did not return NopHook")
	}

	// 1 active hook -> unwrapped directly
	ch := newCaptureHandler(slog.LevelDebug)
	slogHook := telemetry.NewSlogHook(slog.New(ch))
	if got := telemetry.NewMultiHook(nil, slogHook, telemetry.Nop()); got != slogHook {
		t.Fatal("NewMultiHook with 1 active hook did not return it directly")
	}

	// 2+ active hooks -> fan-out across SpanHook, PropagationHook, EventHook, PaymentActionHook
	var order []string
	spy := &spySpanHook{name: "spy", order: &order}
	composed := telemetry.NewMultiHook(spy, telemetry.NewMultiHook(slogHook))

	hdr := make(http.Header)
	ctx := telemetry.ExtractHTTP(t.Context(), composed, hdr)
	telemetry.InjectHTTP(ctx, composed, hdr)
	if !spy.extractedHeader || !spy.injectedHeader || hdr.Get("X-Spy") != "spy" {
		t.Fatalf("propagation fan-out failed: extracted=%v injected=%v hdr=%v", spy.extractedHeader, spy.injectedHeader, hdr)
	}

	spanCtx, end := telemetry.StartTransportCall(ctx, composed, "client", "rest", "search_catalog")
	if spanCtx.Value(spyContextKey{}) != "spy" {
		t.Fatal("StartTransportCall did not preserve span context from SpanHook")
	}
	end(telemetry.TransportEvent{
		Role:       "client",
		Transport:  "rest",
		Operation:  "search_catalog",
		RequestID:  "req-multi-1",
		StatusCode: http.StatusOK,
	})

	telemetry.RecordSignatureReject(ctx, composed, telemetry.SignatureRejectEvent{ReasonCode: "missing_sig"})
	telemetry.RecordMCPSession(ctx, composed, telemetry.MCPSessionEvent{Event: "created"})
	_, endBridge := telemetry.StartAP2Bridge(ctx, composed, "verify", "autonomous")
	endBridge(telemetry.AP2BridgeEvent{Outcome: "success"})
	_, endPA := telemetry.StartPaymentAction(ctx, composed, telemetry.PaymentActionThreeDSChallenge, telemetry.ActionEventDone)
	endPA(telemetry.PaymentActionEvent{Outcome: "ok"})

	if spy.transportCalls != 1 || spy.sigRejects != 1 || spy.mcpSessions != 1 || spy.ap2Bridges != 1 || spy.paymentActions != 1 {
		t.Fatalf("spy counts = (%d,%d,%d,%d,%d), want (1,1,1,1,1)",
			spy.transportCalls, spy.sigRejects, spy.mcpSessions, spy.ap2Bridges, spy.paymentActions)
	}
	if got := len(ch.all()); got != 5 {
		t.Fatalf("slogHook received %d records, want 5", got)
	}
}

type wireWarnCountHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.WireValidationWarningEvent
}

func (h *wireWarnCountHook) OnWireValidationWarning(_ context.Context, ev telemetry.WireValidationWarningEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func TestSlogHookAndMultiHookWireValidationWarning(t *testing.T) {
	ch := newCaptureHandler(slog.LevelWarn)
	slogHook := telemetry.NewSlogHook(slog.New(ch))
	spy := &wireWarnCountHook{}
	composed := telemetry.NewMultiHook(spy, slogHook)

	ev := telemetry.WireValidationWarningEvent{
		Transport:   "rest",
		Operation:   "create_checkout",
		Direction:   "request",
		SpecVersion: "2026-08-25",
		Err:         errors.New("invalid email alice@example.com in payload"),
	}
	telemetry.RecordWireValidationWarning(t.Context(), composed, ev)

	if len(spy.events) != 1 || spy.events[0].Direction != "request" || spy.events[0].Operation != "create_checkout" {
		t.Fatalf("spy events = %+v, want 1 request warning", spy.events)
	}
	recs := ch.all()
	if len(recs) != 1 {
		t.Fatalf("slog records = %d, want 1", len(recs))
	}
	if recs[0].Level != slog.LevelWarn || recs[0].Message != "ucp.wire_validation_warning" {
		t.Fatalf("slog record = (%v, %q), want (WARN, ucp.wire_validation_warning)", recs[0].Level, recs[0].Message)
	}
	if recs[0].Attrs["transport"] != "rest" ||
		recs[0].Attrs["operation"] != "create_checkout" ||
		recs[0].Attrs["direction"] != "request" ||
		recs[0].Attrs["spec_version"] != "2026-08-25" {
		t.Fatalf("unexpected slog attrs: %+v", recs[0].Attrs)
	}
	if errStr, _ := recs[0].Attrs["error"].(string); strings.Contains(errStr, "alice@example.com") {
		t.Fatalf("slog error attr leaked PII: %q", errStr)
	}
}

type taskStoreWarnCountHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TaskStoreWarningEvent
}

func (h *taskStoreWarnCountHook) OnTaskStoreWarning(_ context.Context, ev telemetry.TaskStoreWarningEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func TestSlogHookAndMultiHookTaskStoreWarning(t *testing.T) {
	ch := newCaptureHandler(slog.LevelWarn)
	slogHook := telemetry.NewSlogHook(slog.New(ch))
	spy := &taskStoreWarnCountHook{}
	composed := telemetry.NewMultiHook(spy, slogHook)

	ev := telemetry.TaskStoreWarningEvent{
		Transport:  "a2a",
		Operation:  "create_checkout",
		TaskID:     "ucp-checkout-chk_1",
		ResourceID: "chk_1",
		Err:        errors.New("redis failed for buyer@example.com"),
	}
	telemetry.RecordTaskStoreWarning(t.Context(), composed, ev)

	if len(spy.events) != 1 || spy.events[0].TaskID != "ucp-checkout-chk_1" || spy.events[0].Operation != "create_checkout" {
		t.Fatalf("spy events = %+v, want 1 task store warning", spy.events)
	}
	recs := ch.all()
	if len(recs) != 1 {
		t.Fatalf("slog records = %d, want 1", len(recs))
	}
	if recs[0].Level != slog.LevelWarn || recs[0].Message != "ucp.task_store_warning" {
		t.Fatalf("slog record = (%v, %q), want (WARN, ucp.task_store_warning)", recs[0].Level, recs[0].Message)
	}
	if recs[0].Attrs["transport"] != "a2a" ||
		recs[0].Attrs["operation"] != "create_checkout" ||
		recs[0].Attrs["task_id"] != "ucp-checkout-chk_1" ||
		recs[0].Attrs["resource_id"] != "chk_1" {
		t.Fatalf("unexpected slog attrs: %+v", recs[0].Attrs)
	}
	if errStr, _ := recs[0].Attrs["error"].(string); strings.Contains(errStr, "buyer@example.com") {
		t.Fatalf("slog error attr leaked PII: %q", errStr)
	}
}
