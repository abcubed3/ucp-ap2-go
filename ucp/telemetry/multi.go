package telemetry

import (
	"context"
	"net/http"
)

// MultiHook fans out telemetry events, active span lifecycles, and trace
// context propagation to multiple [Hook] implementations.
type MultiHook struct {
	hooks []Hook
}

var (
	_ Hook              = (*MultiHook)(nil)
	_ SpanHook          = (*MultiHook)(nil)
	_ PropagationHook   = (*MultiHook)(nil)
	_ EventHook         = (*MultiHook)(nil)
	_ PaymentActionHook = (*MultiHook)(nil)
)

// NewMultiHook composes hooks into a single [Hook]. Nil and [NopHook] entries
// are ignored, nested [*MultiHook] values are flattened, 0 active hooks return
// [Nop], and 1 active hook is returned directly without wrapper overhead.
func NewMultiHook(hooks ...Hook) Hook {
	flat := make([]Hook, 0, len(hooks))
	for _, h := range hooks {
		if h == nil {
			continue
		}
		if _, isNop := h.(NopHook); isNop {
			continue
		}
		if mh, ok := h.(*MultiHook); ok {
			if mh != nil {
				flat = append(flat, mh.hooks...)
			}
			continue
		}
		flat = append(flat, h)
	}
	switch len(flat) {
	case 0:
		return Nop()
	case 1:
		return flat[0]
	default:
		return &MultiHook{hooks: flat}
	}
}

// OnDiscovery implements [Hook].
func (m *MultiHook) OnDiscovery(ctx context.Context, ev DiscoveryEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		h.OnDiscovery(ctx, ev)
	}
}

// OnNegotiate implements [Hook].
func (m *MultiHook) OnNegotiate(ctx context.Context, ev NegotiateEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		h.OnNegotiate(ctx, ev)
	}
}

// OnTransportCall implements [Hook].
func (m *MultiHook) OnTransportCall(ctx context.Context, ev TransportEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		h.OnTransportCall(ctx, ev)
	}
}

// OnWebhook implements [Hook].
func (m *MultiHook) OnWebhook(ctx context.Context, ev WebhookEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		h.OnWebhook(ctx, ev)
	}
}

// StartDiscovery implements [SpanHook].
func (m *MultiHook) StartDiscovery(ctx context.Context, baseURL string) (context.Context, func(DiscoveryEvent)) {
	if m == nil || len(m.hooks) == 0 {
		return ctx, func(DiscoveryEvent) {}
	}
	ends := make([]func(DiscoveryEvent), 0, len(m.hooks))
	for _, h := range m.hooks {
		var end func(DiscoveryEvent)
		ctx, end = StartDiscovery(ctx, h, baseURL)
		ends = append(ends, end)
	}
	return ctx, func(ev DiscoveryEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// StartNegotiate implements [SpanHook].
func (m *MultiHook) StartNegotiate(ctx context.Context, merchantURL, agentProfile string) (context.Context, func(NegotiateEvent)) {
	if m == nil || len(m.hooks) == 0 {
		return ctx, func(NegotiateEvent) {}
	}
	ends := make([]func(NegotiateEvent), 0, len(m.hooks))
	for _, h := range m.hooks {
		var end func(NegotiateEvent)
		ctx, end = StartNegotiate(ctx, h, merchantURL, agentProfile)
		ends = append(ends, end)
	}
	return ctx, func(ev NegotiateEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// StartTransportCall implements [SpanHook].
func (m *MultiHook) StartTransportCall(ctx context.Context, role, transportName, op string) (context.Context, func(TransportEvent)) {
	if m == nil || len(m.hooks) == 0 {
		return ctx, func(TransportEvent) {}
	}
	ends := make([]func(TransportEvent), 0, len(m.hooks))
	for _, h := range m.hooks {
		var end func(TransportEvent)
		ctx, end = StartTransportCall(ctx, h, role, transportName, op)
		ends = append(ends, end)
	}
	return ctx, func(ev TransportEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// StartWebhook implements [SpanHook].
func (m *MultiHook) StartWebhook(ctx context.Context, direction, eventType string) (context.Context, func(WebhookEvent)) {
	if m == nil || len(m.hooks) == 0 {
		return ctx, func(WebhookEvent) {}
	}
	ends := make([]func(WebhookEvent), 0, len(m.hooks))
	for _, h := range m.hooks {
		var end func(WebhookEvent)
		ctx, end = StartWebhook(ctx, h, direction, eventType)
		ends = append(ends, end)
	}
	return ctx, func(ev WebhookEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// StartAP2Bridge implements [SpanHook].
func (m *MultiHook) StartAP2Bridge(ctx context.Context, op, mode string) (context.Context, func(AP2BridgeEvent)) {
	if m == nil || len(m.hooks) == 0 {
		return ctx, func(AP2BridgeEvent) {}
	}
	ends := make([]func(AP2BridgeEvent), 0, len(m.hooks))
	for _, h := range m.hooks {
		var end func(AP2BridgeEvent)
		ctx, end = StartAP2Bridge(ctx, h, op, mode)
		ends = append(ends, end)
	}
	return ctx, func(ev AP2BridgeEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// ExtractHTTP implements [PropagationHook].
func (m *MultiHook) ExtractHTTP(ctx context.Context, hdr http.Header) context.Context {
	if m == nil {
		return ctx
	}
	for _, h := range m.hooks {
		ctx = ExtractHTTP(ctx, h, hdr)
	}
	return ctx
}

// InjectHTTP implements [PropagationHook].
func (m *MultiHook) InjectHTTP(ctx context.Context, hdr http.Header) {
	if m == nil || hdr == nil {
		return
	}
	for _, h := range m.hooks {
		InjectHTTP(ctx, h, hdr)
	}
}

// ExtractMeta implements [PropagationHook].
func (m *MultiHook) ExtractMeta(ctx context.Context, meta map[string]any) context.Context {
	if m == nil {
		return ctx
	}
	for _, h := range m.hooks {
		ctx = ExtractMeta(ctx, h, meta)
	}
	return ctx
}

// InjectMeta implements [PropagationHook].
func (m *MultiHook) InjectMeta(ctx context.Context, meta map[string]any) {
	if m == nil || meta == nil {
		return
	}
	for _, h := range m.hooks {
		InjectMeta(ctx, h, meta)
	}
}

// OnSignatureReject implements [EventHook].
func (m *MultiHook) OnSignatureReject(ctx context.Context, ev SignatureRejectEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		RecordSignatureReject(ctx, h, ev)
	}
}

// OnMCPSession implements [EventHook].
func (m *MultiHook) OnMCPSession(ctx context.Context, ev MCPSessionEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		RecordMCPSession(ctx, h, ev)
	}
}

// OnAP2Bridge implements [EventHook].
func (m *MultiHook) OnAP2Bridge(ctx context.Context, ev AP2BridgeEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		RecordAP2Bridge(ctx, h, ev)
	}
}

// StartPaymentAction implements [PaymentActionHook].
func (m *MultiHook) StartPaymentAction(ctx context.Context, actionType, lifecycleEvent string) (context.Context, func(PaymentActionEvent)) {
	if m == nil || len(m.hooks) == 0 {
		return ctx, func(PaymentActionEvent) {}
	}
	ends := make([]func(PaymentActionEvent), 0, len(m.hooks))
	for _, h := range m.hooks {
		var end func(PaymentActionEvent)
		ctx, end = StartPaymentAction(ctx, h, actionType, lifecycleEvent)
		ends = append(ends, end)
	}
	return ctx, func(ev PaymentActionEvent) {
		for i := len(ends) - 1; i >= 0; i-- {
			ends[i](ev)
		}
	}
}

// OnPaymentAction implements [PaymentActionHook].
func (m *MultiHook) OnPaymentAction(ctx context.Context, ev PaymentActionEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		RecordPaymentAction(ctx, h, ev)
	}
}

// OnWireValidationWarning forwards non-fatal wire validation warnings to every
// composed hook that implements OnWireValidationWarning.
func (m *MultiHook) OnWireValidationWarning(ctx context.Context, ev WireValidationWarningEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		RecordWireValidationWarning(ctx, h, ev)
	}
}

// OnTaskStoreWarning forwards non-fatal A2A task-store persistence warnings to
// every composed hook that implements OnTaskStoreWarning.
func (m *MultiHook) OnTaskStoreWarning(ctx context.Context, ev TaskStoreWarningEvent) {
	if m == nil {
		return
	}
	for _, h := range m.hooks {
		RecordTaskStoreWarning(ctx, h, ev)
	}
}
