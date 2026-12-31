// Package telemetry defines zero-dependency observability hooks for UCP
// discovery, capability negotiation, transport calls, order webhooks,
// signature rejections, MCP sessions, and AP2 bridge operations.
package telemetry

import (
	"context"
	"net/http"
	"time"
)

// Cache outcome values recorded on DiscoveryEvent.CacheOutcome (and optionally
// NegotiateEvent.CacheOutcome / TransportEvent.CacheOutcome).
const (
	CacheOutcomeHit         = "hit"
	CacheOutcomeRevalidated = "revalidated"
	CacheOutcomeMiss        = "miss"
	CacheOutcomeNegativeHit = "negative_hit"
	CacheOutcomeError       = "error"
)

// Bounded authentication outcome values recorded on TransportEvent.AuthOutcome.
// Never populate AuthOutcome with raw tokens, client secrets, or user PII.
const (
	AuthOutcomeNone              = "none"
	AuthOutcomeAuthenticated     = "authenticated"
	AuthOutcomeMissingToken      = "missing_token" // #nosec G101 -- bounded telemetry enum label
	AuthOutcomeInvalidToken      = "invalid_token" // #nosec G101 -- bounded telemetry enum label
	AuthOutcomeExpiredToken      = "expired_token" // #nosec G101 -- bounded telemetry enum label
	AuthOutcomeInsufficientScope = "insufficient_scope"
)

// DiscoveryEvent records a /.well-known/ucp profile discovery attempt.
type DiscoveryEvent struct {
	BaseURL      string
	SpecVersion  string
	CacheHit     bool
	Revalidated  bool
	CacheOutcome string
	StatusCode   int
	Duration     time.Duration
	Err          error
}

// NegotiateEvent records a server-selects capability and extension negotiation.
type NegotiateEvent struct {
	MerchantURL        string
	AgentProfile       string
	SpecVersion        string
	CacheOutcome       string
	ActiveCapabilities []string
	ActiveExtensions   []string
	AP2Locked          bool
	Duration           time.Duration
	Err                error
}

// TransportEvent records a REST or MCP commerce operation call.
type TransportEvent struct {
	Role               string
	Transport          string
	Operation          string
	SpecVersion        string
	RequestID          string
	CacheOutcome       string
	StatusCode         int
	RecoverableDecline bool
	DeclineCode        string
	IdentityLinked     bool
	AuthOutcome        string
	Duration           time.Duration
	Err                error
}

// WebhookEvent records an outbound or inbound order lifecycle webhook event.
type WebhookEvent struct {
	Direction  string
	EventID    string
	EventType  string
	RequestID  string
	Attempt    int
	StatusCode int
	Duration   time.Duration
	Err        error
}

// SignatureRejectEvent records an inbound RFC 9421, Content-Digest, or
// pre-wrapper transport rejection.
type SignatureRejectEvent struct {
	Transport  string
	Operation  string
	ReasonCode string
	KeyID      string
	Err        error
}

// WireValidationWarningEvent records a non-fatal wire schema or normalization
// validation error emitted in WireValidationWarnOnly mode.
type WireValidationWarningEvent struct {
	Transport   string
	Operation   string
	Direction   string
	SpecVersion string
	Err         error
}

// TaskStoreWarningEvent records a non-fatal, non-unauthorized A2A
// TaskStore.Put error suppressed under best-effort persistence mode.
type TaskStoreWarningEvent struct {
	Transport  string
	Operation  string
	TaskID     string
	ResourceID string
	Err        error
}

// MCPSessionEvent records an MCP session lifecycle or validation event.
type MCPSessionEvent struct {
	Event      string
	SessionID  string
	ReasonCode string
	Err        error
}

// AP2BridgeEvent records an AP2 checkout signing, mandate verification,
// redemption, or receipt operation.
type AP2BridgeEvent struct {
	Operation  string
	Mode       string
	Outcome    string
	ReasonCode string
	Duration   time.Duration
	Err        error
}

// Payment Action types and Embedded Action lifecycle event names recorded on
// [PaymentActionEvent].
const (
	PaymentActionDeviceDataCollection = "device_data_collection"
	PaymentActionThreeDSChallenge     = "three_ds_challenge"

	ActionEventEmitted             = "action.emitted"
	ActionEventReady               = "action.ready"
	ActionEventDone                = "action.done"
	ActionEventError               = "action.error"
	ActionEventReconciled          = "action.reconciled"
	ActionEventFallbackContinueURL = "action.fallback_continue_url"
)

// PaymentActionEvent records a dev.ucp.common.payment.authentication / Embedded
// Action Protocol lifecycle event.
type PaymentActionEvent struct {
	ActionType     string
	LifecycleEvent string
	DiagnosticCode string
	ActionURL      string
	Outcome        string
	Duration       time.Duration
	Err            error
}

// PaymentActionHook is an optional extension of [Hook] for recording
// payment.authentication and Embedded Action Protocol lifecycle telemetry.
type PaymentActionHook interface {
	Hook
	StartPaymentAction(ctx context.Context, actionType, lifecycleEvent string) (context.Context, func(PaymentActionEvent))
	OnPaymentAction(ctx context.Context, ev PaymentActionEvent)
}

// Hook receives read-only telemetry notifications from UCP subsystems.
type Hook interface {
	OnDiscovery(ctx context.Context, ev DiscoveryEvent)
	OnNegotiate(ctx context.Context, ev NegotiateEvent)
	OnTransportCall(ctx context.Context, ev TransportEvent)
	OnWebhook(ctx context.Context, ev WebhookEvent)
}

// SpanHook is an optional extension of [Hook] that creates active trace spans
// in ctx before an operation executes and closes them via the returned callback.
type SpanHook interface {
	Hook
	StartDiscovery(ctx context.Context, baseURL string) (context.Context, func(DiscoveryEvent))
	StartNegotiate(ctx context.Context, merchantURL, agentProfile string) (context.Context, func(NegotiateEvent))
	StartTransportCall(ctx context.Context, role, transportName, op string) (context.Context, func(TransportEvent))
	StartWebhook(ctx context.Context, direction, eventType string) (context.Context, func(WebhookEvent))
	StartAP2Bridge(ctx context.Context, op, mode string) (context.Context, func(AP2BridgeEvent))
}

// PropagationHook is an optional extension interface for extracting and
// injecting distributed trace context across HTTP headers and MCP _meta maps.
type PropagationHook interface {
	ExtractHTTP(ctx context.Context, h http.Header) context.Context
	InjectHTTP(ctx context.Context, h http.Header)
	ExtractMeta(ctx context.Context, meta map[string]any) context.Context
	InjectMeta(ctx context.Context, meta map[string]any)
}

// EventHook is an optional extension of [Hook] for security, MCP session, and
// AP2 bridge telemetry events.
type EventHook interface {
	Hook
	OnSignatureReject(ctx context.Context, ev SignatureRejectEvent)
	OnMCPSession(ctx context.Context, ev MCPSessionEvent)
	OnAP2Bridge(ctx context.Context, ev AP2BridgeEvent)
}

// NopHook is a zero-allocation no-op implementation of [Hook].
type NopHook struct{}

// OnDiscovery implements [Hook].
func (NopHook) OnDiscovery(context.Context, DiscoveryEvent) {}

// OnNegotiate implements [Hook].
func (NopHook) OnNegotiate(context.Context, NegotiateEvent) {}

// OnTransportCall implements [Hook].
func (NopHook) OnTransportCall(context.Context, TransportEvent) {}

// OnWebhook implements [Hook].
func (NopHook) OnWebhook(context.Context, WebhookEvent) {}

var defaultNop Hook = NopHook{}

// Nop returns a shared zero-allocation no-op [Hook].
func Nop() Hook {
	return defaultNop
}

// Safe returns h if non-nil, or a shared zero-allocation no-op [Hook] otherwise.
func Safe(h Hook) Hook {
	if h == nil {
		return defaultNop
	}
	return h
}

var (
	nopDiscoveryEnd     = func(DiscoveryEvent) {}
	nopNegotiateEnd     = func(NegotiateEvent) {}
	nopTransportEnd     = func(TransportEvent) {}
	nopWebhookEnd       = func(WebhookEvent) {}
	nopAP2BridgeEnd     = func(AP2BridgeEvent) {}
	nopPaymentActionEnd = func(PaymentActionEvent) {}
)

func isNopHook(h Hook) bool {
	if h == nil {
		return true
	}
	_, ok := h.(NopHook)
	return ok
}

// StartDiscovery starts an active discovery span when h implements [SpanHook],
// or falls back to calling h.OnDiscovery when the returned callback is invoked.
func StartDiscovery(ctx context.Context, h Hook, baseURL string) (context.Context, func(DiscoveryEvent)) {
	if isNopHook(h) {
		return ctx, nopDiscoveryEnd
	}
	safe := Safe(h)
	if sh, ok := safe.(SpanHook); ok {
		spanCtx, end := sh.StartDiscovery(ctx, baseURL)
		if end == nil {
			return spanCtx, nopDiscoveryEnd
		}
		return spanCtx, end
	}
	return ctx, func(ev DiscoveryEvent) {
		if ev.BaseURL == "" {
			ev.BaseURL = baseURL
		}
		safe.OnDiscovery(ctx, ev)
	}
}

// StartNegotiate starts an active negotiation span when h implements [SpanHook],
// or falls back to calling h.OnNegotiate when the returned callback is invoked.
func StartNegotiate(ctx context.Context, h Hook, merchantURL, agentProfile string) (context.Context, func(NegotiateEvent)) {
	if isNopHook(h) {
		return ctx, nopNegotiateEnd
	}
	safe := Safe(h)
	if sh, ok := safe.(SpanHook); ok {
		spanCtx, end := sh.StartNegotiate(ctx, merchantURL, agentProfile)
		if end == nil {
			return spanCtx, nopNegotiateEnd
		}
		return spanCtx, end
	}
	return ctx, func(ev NegotiateEvent) {
		if ev.MerchantURL == "" {
			ev.MerchantURL = merchantURL
		}
		if ev.AgentProfile == "" {
			ev.AgentProfile = agentProfile
		}
		safe.OnNegotiate(ctx, ev)
	}
}

// StartTransportCall starts an active transport span when h implements [SpanHook],
// or falls back to calling h.OnTransportCall when the returned callback is invoked.
func StartTransportCall(ctx context.Context, h Hook, role, transportName, op string) (context.Context, func(TransportEvent)) {
	if isNopHook(h) {
		return ctx, nopTransportEnd
	}
	safe := Safe(h)
	if sh, ok := safe.(SpanHook); ok {
		spanCtx, end := sh.StartTransportCall(ctx, role, transportName, op)
		if end == nil {
			return spanCtx, nopTransportEnd
		}
		return spanCtx, end
	}
	return ctx, func(ev TransportEvent) {
		if ev.Role == "" {
			ev.Role = role
		}
		if ev.Transport == "" {
			ev.Transport = transportName
		}
		if ev.Operation == "" {
			ev.Operation = op
		}
		safe.OnTransportCall(ctx, ev)
	}
}

// StartWebhook starts an active webhook span when h implements [SpanHook],
// or falls back to calling h.OnWebhook when the returned callback is invoked.
func StartWebhook(ctx context.Context, h Hook, direction, eventType string) (context.Context, func(WebhookEvent)) {
	if isNopHook(h) {
		return ctx, nopWebhookEnd
	}
	safe := Safe(h)
	if sh, ok := safe.(SpanHook); ok {
		spanCtx, end := sh.StartWebhook(ctx, direction, eventType)
		if end == nil {
			return spanCtx, nopWebhookEnd
		}
		return spanCtx, end
	}
	return ctx, func(ev WebhookEvent) {
		if ev.Direction == "" {
			ev.Direction = direction
		}
		if ev.EventType == "" {
			ev.EventType = eventType
		}
		safe.OnWebhook(ctx, ev)
	}
}

// StartAP2Bridge starts an active AP2 bridge span when h implements [SpanHook],
// or falls back to an optional OnAP2Bridge handler (or no-op) when invoked.
func StartAP2Bridge(ctx context.Context, h Hook, op, mode string) (context.Context, func(AP2BridgeEvent)) {
	if isNopHook(h) {
		return ctx, nopAP2BridgeEnd
	}
	safe := Safe(h)
	if sh, ok := safe.(SpanHook); ok {
		spanCtx, end := sh.StartAP2Bridge(ctx, op, mode)
		if end == nil {
			return spanCtx, nopAP2BridgeEnd
		}
		return spanCtx, end
	}
	return ctx, func(ev AP2BridgeEvent) {
		if ev.Operation == "" {
			ev.Operation = op
		}
		if ev.Mode == "" {
			ev.Mode = mode
		}
		RecordAP2Bridge(ctx, safe, ev)
	}
}

// ExtractHTTP extracts distributed trace context from h when it implements
// [PropagationHook], returning ctx unchanged otherwise.
func ExtractHTTP(ctx context.Context, h Hook, hdr http.Header) context.Context {
	if ph, ok := Safe(h).(PropagationHook); ok {
		return ph.ExtractHTTP(ctx, hdr)
	}
	return ctx
}

// InjectHTTP injects distributed trace context into hdr when h implements
// [PropagationHook], acting as a no-op otherwise.
func InjectHTTP(ctx context.Context, h Hook, hdr http.Header) {
	if hdr == nil {
		return
	}
	if ph, ok := Safe(h).(PropagationHook); ok {
		ph.InjectHTTP(ctx, hdr)
	}
}

// ExtractMeta extracts distributed trace context from an MCP _meta map when h
// implements [PropagationHook], returning ctx unchanged otherwise.
func ExtractMeta(ctx context.Context, h Hook, meta map[string]any) context.Context {
	if ph, ok := Safe(h).(PropagationHook); ok {
		return ph.ExtractMeta(ctx, meta)
	}
	return ctx
}

// InjectMeta injects distributed trace context into an MCP _meta map when h
// implements [PropagationHook], acting as a no-op otherwise.
func InjectMeta(ctx context.Context, h Hook, meta map[string]any) {
	if meta == nil {
		return
	}
	if ph, ok := Safe(h).(PropagationHook); ok {
		ph.InjectMeta(ctx, meta)
	}
}

// RecordSignatureReject delivers ev when h implements OnSignatureReject, or
// acts as a no-op otherwise.
func RecordSignatureReject(ctx context.Context, h Hook, ev SignatureRejectEvent) {
	if eh, ok := Safe(h).(interface {
		OnSignatureReject(context.Context, SignatureRejectEvent)
	}); ok {
		eh.OnSignatureReject(ctx, ev)
	}
}

// RecordWireValidationWarning delivers ev when h implements
// OnWireValidationWarning, or acts as a no-op otherwise.
func RecordWireValidationWarning(ctx context.Context, h Hook, ev WireValidationWarningEvent) {
	if wh, ok := Safe(h).(interface {
		OnWireValidationWarning(context.Context, WireValidationWarningEvent)
	}); ok {
		wh.OnWireValidationWarning(ctx, ev)
	}
}

// RecordTaskStoreWarning delivers ev when h implements OnTaskStoreWarning, or
// acts as a no-op otherwise.
func RecordTaskStoreWarning(ctx context.Context, h Hook, ev TaskStoreWarningEvent) {
	if wh, ok := Safe(h).(interface {
		OnTaskStoreWarning(context.Context, TaskStoreWarningEvent)
	}); ok {
		wh.OnTaskStoreWarning(ctx, ev)
	}
}

// RecordMCPSession delivers ev when h implements OnMCPSession, or acts as a
// no-op otherwise.
func RecordMCPSession(ctx context.Context, h Hook, ev MCPSessionEvent) {
	if eh, ok := Safe(h).(interface {
		OnMCPSession(context.Context, MCPSessionEvent)
	}); ok {
		eh.OnMCPSession(ctx, ev)
	}
}

// RecordAP2Bridge delivers ev when h implements OnAP2Bridge, or acts as a
// no-op otherwise.
func RecordAP2Bridge(ctx context.Context, h Hook, ev AP2BridgeEvent) {
	if eh, ok := Safe(h).(interface {
		OnAP2Bridge(context.Context, AP2BridgeEvent)
	}); ok {
		eh.OnAP2Bridge(ctx, ev)
	}
}

// StartPaymentAction starts an active payment-action lifecycle span when h
// implements [PaymentActionHook], or falls back to RecordPaymentAction when the
// returned callback runs.
func StartPaymentAction(ctx context.Context, h Hook, actionType, lifecycleEvent string) (context.Context, func(PaymentActionEvent)) {
	if isNopHook(h) {
		return ctx, nopPaymentActionEnd
	}
	safe := Safe(h)
	if ph, ok := safe.(PaymentActionHook); ok {
		spanCtx, end := ph.StartPaymentAction(ctx, actionType, lifecycleEvent)
		if end == nil {
			return spanCtx, nopPaymentActionEnd
		}
		return spanCtx, end
	}
	return ctx, func(ev PaymentActionEvent) {
		if ev.ActionType == "" {
			ev.ActionType = actionType
		}
		if ev.LifecycleEvent == "" {
			ev.LifecycleEvent = lifecycleEvent
		}
		RecordPaymentAction(ctx, safe, ev)
	}
}

// RecordPaymentAction delivers ev when h implements OnPaymentAction, or acts as
// a no-op otherwise.
func RecordPaymentAction(ctx context.Context, h Hook, ev PaymentActionEvent) {
	if ph, ok := Safe(h).(interface {
		OnPaymentAction(context.Context, PaymentActionEvent)
	}); ok {
		ph.OnPaymentAction(ctx, ev)
	}
}
