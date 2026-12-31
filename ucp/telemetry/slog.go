package telemetry

import (
	"context"
	"log/slog"
	"net/http"

	"ucp.abcubed3.dev/internal/pii"
)

// SlogOption configures a [*SlogHook].
type SlogOption func(*SlogHook)

// WithSlogDebug enables verbose lifecycle metadata logging on a [*SlogHook].
func WithSlogDebug(enabled bool) SlogOption {
	return func(h *SlogHook) {
		h.debug = enabled
	}
}

// SlogHook implements [Hook], [EventHook], and payment-action recording using
// Go standard library [log/slog]. Normal operations log at Info, retries and
// recoverable declines at Warn, errors and signature rejections at Error, and
// verbose lifecycle metadata at Debug.
type SlogHook struct {
	logger *slog.Logger
	debug  bool
}

var (
	_ Hook      = (*SlogHook)(nil)
	_ EventHook = (*SlogHook)(nil)
)

// NewSlogHook constructs a [*SlogHook] backed by logger. If logger is nil,
// [slog.Default] is used.
func NewSlogHook(logger *slog.Logger, opts ...SlogOption) *SlogHook {
	if logger == nil {
		logger = slog.Default()
	}
	h := &SlogHook{logger: logger}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

func (h *SlogHook) effectiveLogger() *slog.Logger {
	if h == nil || h.logger == nil {
		return nil
	}
	return h.logger
}

func (h *SlogHook) verbose(ctx context.Context, l *slog.Logger) bool {
	return h.debug || l.Enabled(ctx, slog.LevelDebug)
}

func isRetryableHTTPStatus(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// OnDiscovery implements [Hook].
func (h *SlogHook) OnDiscovery(ctx context.Context, ev DiscoveryEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	switch {
	case ev.Err != nil:
		level = slog.LevelError
	case isRetryableHTTPStatus(ev.StatusCode):
		level = slog.LevelWarn
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [8]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("base_url", pii.ScrubURL(ev.BaseURL)),
		slog.Int("status_code", ev.StatusCode),
		slog.Duration("duration", ev.Duration),
	)
	if ev.CacheOutcome != "" {
		attrs = append(attrs, slog.String("cache_outcome", pii.SanitizeMessage(ev.CacheOutcome)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	if h.verbose(ctx, l) {
		if ev.SpecVersion != "" {
			attrs = append(attrs, slog.String("spec_version", pii.SanitizeMessage(ev.SpecVersion)))
		}
		attrs = append(attrs,
			slog.Bool("cache_hit", ev.CacheHit),
			slog.Bool("revalidated", ev.Revalidated),
		)
	}
	l.LogAttrs(ctx, level, "ucp.discovery", attrs...)
}

// OnNegotiate implements [Hook].
func (h *SlogHook) OnNegotiate(ctx context.Context, ev NegotiateEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	if ev.Err != nil {
		level = slog.LevelError
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [9]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("merchant_url", pii.ScrubURL(ev.MerchantURL)),
		slog.String("agent_profile", pii.ScrubURL(ev.AgentProfile)),
		slog.Bool("ap2_locked", ev.AP2Locked),
		slog.Duration("duration", ev.Duration),
	)
	if ev.SpecVersion != "" {
		attrs = append(attrs, slog.String("spec_version", pii.SanitizeMessage(ev.SpecVersion)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	if h.verbose(ctx, l) {
		if ev.CacheOutcome != "" {
			attrs = append(attrs, slog.String("cache_outcome", pii.SanitizeMessage(ev.CacheOutcome)))
		}
		if len(ev.ActiveCapabilities) > 0 {
			attrs = append(attrs, slog.Int("active_capabilities", len(ev.ActiveCapabilities)))
		}
		if len(ev.ActiveExtensions) > 0 {
			attrs = append(attrs, slog.Int("active_extensions", len(ev.ActiveExtensions)))
		}
	}
	l.LogAttrs(ctx, level, "ucp.negotiate", attrs...)
}

// OnTransportCall implements [Hook].
func (h *SlogHook) OnTransportCall(ctx context.Context, ev TransportEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	switch {
	case ev.Err != nil:
		level = slog.LevelError
	case ev.RecoverableDecline || isRetryableHTTPStatus(ev.StatusCode):
		level = slog.LevelWarn
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [12]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("role", pii.SanitizeMessage(ev.Role)),
		slog.String("transport", pii.SanitizeMessage(ev.Transport)),
		slog.String("operation", pii.SanitizeMessage(ev.Operation)),
		slog.String("request_id", pii.SanitizeRequestID(ev.RequestID)),
		slog.Int("status_code", ev.StatusCode),
		slog.Duration("duration", ev.Duration),
	)
	if ev.RecoverableDecline {
		attrs = append(attrs, slog.Bool("recoverable_decline", true))
		if ev.DeclineCode != "" {
			attrs = append(attrs, slog.String("decline_code", pii.SanitizeMessage(ev.DeclineCode)))
		}
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	if h.verbose(ctx, l) {
		if ev.SpecVersion != "" {
			attrs = append(attrs, slog.String("spec_version", pii.SanitizeMessage(ev.SpecVersion)))
		}
		if ev.CacheOutcome != "" {
			attrs = append(attrs, slog.String("cache_outcome", pii.SanitizeMessage(ev.CacheOutcome)))
		}
		if ev.AuthOutcome != "" {
			attrs = append(attrs, slog.String("auth_outcome", pii.SanitizeMessage(ev.AuthOutcome)))
		}
		attrs = append(attrs, slog.Bool("identity_linked", ev.IdentityLinked))
	}
	l.LogAttrs(ctx, level, "ucp.transport", attrs...)
}

// OnWebhook implements [Hook].
func (h *SlogHook) OnWebhook(ctx context.Context, ev WebhookEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	switch {
	case ev.Err != nil:
		level = slog.LevelError
	case ev.Attempt > 1 || isRetryableHTTPStatus(ev.StatusCode):
		level = slog.LevelWarn
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [8]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("direction", pii.SanitizeMessage(ev.Direction)),
		slog.String("event_type", pii.SanitizeMessage(ev.EventType)),
		slog.String("request_id", pii.SanitizeRequestID(ev.RequestID)),
		slog.Int("attempt", ev.Attempt),
		slog.Int("status_code", ev.StatusCode),
		slog.Duration("duration", ev.Duration),
	)
	if ev.EventID != "" {
		attrs = append(attrs, slog.String("event_id", pii.SanitizeMessage(ev.EventID)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	l.LogAttrs(ctx, level, "ucp.webhook", attrs...)
}

// OnSignatureReject implements [EventHook].
func (h *SlogHook) OnSignatureReject(ctx context.Context, ev SignatureRejectEvent) {
	l := h.effectiveLogger()
	if l == nil || !l.Enabled(ctx, slog.LevelError) {
		return
	}
	var buf [5]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("transport", pii.SanitizeMessage(ev.Transport)),
		slog.String("operation", pii.SanitizeMessage(ev.Operation)),
		slog.String("reason_code", pii.SanitizeMessage(ev.ReasonCode)),
	)
	if ev.KeyID != "" {
		attrs = append(attrs, slog.String("key_id", pii.SanitizeMessage(ev.KeyID)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	l.LogAttrs(ctx, slog.LevelError, "ucp.signature_reject", attrs...)
}

// OnMCPSession implements [EventHook].
func (h *SlogHook) OnMCPSession(ctx context.Context, ev MCPSessionEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelDebug
	switch {
	case ev.Err != nil:
		level = slog.LevelError
	case ev.ReasonCode != "":
		level = slog.LevelWarn
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [4]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs, slog.String("event", pii.SanitizeMessage(ev.Event)))
	if ev.SessionID != "" {
		attrs = append(attrs, slog.String("session_id", pii.SanitizeRequestID(ev.SessionID)))
	}
	if ev.ReasonCode != "" {
		attrs = append(attrs, slog.String("reason_code", pii.SanitizeMessage(ev.ReasonCode)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	l.LogAttrs(ctx, level, "ucp.mcp_session", attrs...)
}

// OnAP2Bridge implements [EventHook].
func (h *SlogHook) OnAP2Bridge(ctx context.Context, ev AP2BridgeEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	switch {
	case ev.Err != nil:
		level = slog.LevelError
	case ev.Outcome == "failure":
		level = slog.LevelWarn
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [6]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("operation", pii.SanitizeMessage(ev.Operation)),
		slog.String("mode", pii.SanitizeMessage(ev.Mode)),
		slog.String("outcome", pii.SanitizeMessage(ev.Outcome)),
		slog.Duration("duration", ev.Duration),
	)
	if ev.ReasonCode != "" {
		attrs = append(attrs, slog.String("reason_code", pii.SanitizeMessage(ev.ReasonCode)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	l.LogAttrs(ctx, level, "ucp.ap2_bridge", attrs...)
}

// OnPaymentAction records payment-action lifecycle telemetry via [RecordPaymentAction].
func (h *SlogHook) OnPaymentAction(ctx context.Context, ev PaymentActionEvent) {
	l := h.effectiveLogger()
	if l == nil {
		return
	}
	level := slog.LevelInfo
	switch {
	case ev.Err != nil:
		level = slog.LevelError
	case ev.Outcome == "error" || ev.Outcome == "fallback" || ev.LifecycleEvent == ActionEventError || ev.LifecycleEvent == ActionEventFallbackContinueURL:
		level = slog.LevelWarn
	case ev.LifecycleEvent == ActionEventEmitted || ev.LifecycleEvent == ActionEventReady:
		level = slog.LevelDebug
	}
	if !l.Enabled(ctx, level) {
		return
	}
	var buf [7]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("action_type", pii.SanitizeMessage(ev.ActionType)),
		slog.String("lifecycle_event", pii.SanitizeMessage(ev.LifecycleEvent)),
		slog.String("outcome", pii.SanitizeMessage(ev.Outcome)),
		slog.Duration("duration", ev.Duration),
	)
	if ev.DiagnosticCode != "" {
		attrs = append(attrs, slog.String("diagnostic_code", pii.SanitizeMessage(ev.DiagnosticCode)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	if h.verbose(ctx, l) && ev.ActionURL != "" {
		attrs = append(attrs, slog.String("action_url", pii.ScrubURL(ev.ActionURL)))
	}
	l.LogAttrs(ctx, level, "ucp.payment_action", attrs...)
}

// OnWireValidationWarning logs non-fatal wire validation warnings at Warn level
// via [RecordWireValidationWarning].
func (h *SlogHook) OnWireValidationWarning(ctx context.Context, ev WireValidationWarningEvent) {
	l := h.effectiveLogger()
	if l == nil || !l.Enabled(ctx, slog.LevelWarn) {
		return
	}
	var buf [5]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("transport", pii.SanitizeMessage(ev.Transport)),
		slog.String("operation", pii.SanitizeMessage(ev.Operation)),
		slog.String("direction", pii.SanitizeMessage(ev.Direction)),
	)
	if ev.SpecVersion != "" {
		attrs = append(attrs, slog.String("spec_version", pii.SanitizeMessage(ev.SpecVersion)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	l.LogAttrs(ctx, slog.LevelWarn, "ucp.wire_validation_warning", attrs...)
}

// OnTaskStoreWarning logs non-fatal A2A task-store persistence warnings at Warn
// level via [RecordTaskStoreWarning].
func (h *SlogHook) OnTaskStoreWarning(ctx context.Context, ev TaskStoreWarningEvent) {
	l := h.effectiveLogger()
	if l == nil || !l.Enabled(ctx, slog.LevelWarn) {
		return
	}
	var buf [5]slog.Attr
	attrs := buf[:0]
	attrs = append(attrs,
		slog.String("transport", pii.SanitizeMessage(ev.Transport)),
		slog.String("operation", pii.SanitizeMessage(ev.Operation)),
	)
	if ev.TaskID != "" {
		attrs = append(attrs, slog.String("task_id", pii.SanitizeRequestID(ev.TaskID)))
	}
	if ev.ResourceID != "" {
		attrs = append(attrs, slog.String("resource_id", pii.SanitizeMessage(ev.ResourceID)))
	}
	if ev.Err != nil {
		attrs = append(attrs, slog.String("error", pii.SanitizeMessage(ev.Err.Error())))
	}
	l.LogAttrs(ctx, slog.LevelWarn, "ucp.task_store_warning", attrs...)
}
