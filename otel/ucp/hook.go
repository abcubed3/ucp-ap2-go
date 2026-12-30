// Package ucpotel adapts ucp/telemetry.Hook, SpanHook, PropagationHook, and
// EventHook events into OpenTelemetry spans, metrics, and W3C trace context
// propagation.
package ucpotel

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"ap2.abcubed3.dev/verify"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/signing"
	ucptelemetry "ucp.abcubed3.dev/telemetry"
)

// OpenTelemetry span, metric, and instrumentation defaults for UCP subsystems.
const (
	DefaultInstrumentationName = "ucp.abcubed3.dev/otel"

	SpanDiscoveryFetch     = "ucp.discovery.fetch"
	SpanNegotiateIntersect = "ucp.negotiate.intersect"
	SpanTransportCall      = "ucp.transport.call"
	SpanWebhookDeliver     = "ucp.webhook.deliver"
	SpanAP2Bridge          = "ucp.ap2bridge.complete"
	SpanPaymentAction      = "ucp.payment.action"

	MetricDiscoveryCacheHits     = "ucp.discovery.cache_hits"
	MetricDiscoveryRequests      = "ucp.discovery.requests"
	MetricClientDuration         = "ucp.client.duration"
	MetricServerDuration         = "ucp.server.duration"
	MetricWebhookDeliveries      = "ucp.webhook.deliveries"
	MetricSignatureRejections    = "ucp.signature.rejections"
	MetricMCPSessions            = "ucp.mcp.sessions"
	MetricAP2BridgeCompletions   = "ucp.ap2bridge.completions"
	MetricPaymentActions         = "ucp.payment.actions"
	MetricWireValidationWarnings = "ucp.wire_validation.warnings"
)

// Option configures a UCP OpenTelemetry hook created by [NewHook].
type Option func(*config)

type config struct {
	tp         trace.TracerProvider
	mp         metric.MeterProvider
	propagator propagation.TextMapPropagator
	name       string
	version    string
	clock      func() time.Time
}

// WithTracerProvider configures the [trace.TracerProvider] used to emit spans.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(c *config) {
		if tp != nil {
			c.tp = tp
		}
	}
}

// WithMeterProvider configures the [metric.MeterProvider] used to record metrics.
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(c *config) {
		if mp != nil {
			c.mp = mp
		}
	}
}

// WithPropagator configures the [propagation.TextMapPropagator] used by
// [ucptelemetry.PropagationHook] methods (defaults deterministically to
// [propagation.TraceContext]).
func WithPropagator(p propagation.TextMapPropagator) Option {
	return func(c *config) {
		if p != nil {
			c.propagator = p
		}
	}
}

// WithInstrumentationName overrides the OpenTelemetry instrumentation scope name.
func WithInstrumentationName(name string) Option {
	return func(c *config) {
		if name != "" {
			c.name = name
		}
	}
}

// WithInstrumentationVersion sets the OpenTelemetry instrumentation scope version.
func WithInstrumentationVersion(version string) Option {
	return func(c *config) { c.version = version }
}

// WithClock configures the clock used to compute span start and end timestamps
// (defaults to [time.Now]).
func WithClock(clock func() time.Time) Option {
	return func(c *config) {
		if clock != nil {
			c.clock = clock
		}
	}
}

type hook struct {
	tracer                 trace.Tracer
	propagator             propagation.TextMapPropagator
	discoveryCacheHits     metric.Int64Counter
	discoveryRequests      metric.Int64Counter
	clientDuration         metric.Float64Histogram
	serverDuration         metric.Float64Histogram
	webhookDeliveries      metric.Int64Counter
	signatureRejections    metric.Int64Counter
	mcpSessions            metric.Int64Counter
	ap2BridgeCompletions   metric.Int64Counter
	paymentActions         metric.Int64Counter
	wireValidationWarnings metric.Int64Counter
	clock                  func() time.Time
}

var (
	_ ucptelemetry.Hook              = (*hook)(nil)
	_ ucptelemetry.SpanHook          = (*hook)(nil)
	_ ucptelemetry.PropagationHook   = (*hook)(nil)
	_ ucptelemetry.EventHook         = (*hook)(nil)
	_ ucptelemetry.PaymentActionHook = (*hook)(nil)
)

// NewHook constructs a [ucptelemetry.Hook] (also implementing
// [ucptelemetry.SpanHook], [ucptelemetry.PropagationHook], and
// [ucptelemetry.EventHook]) emitting UCP spans and metrics.
func NewHook(opts ...Option) ucptelemetry.Hook {
	cfg := config{
		tp:         otel.GetTracerProvider(),
		mp:         otel.GetMeterProvider(),
		propagator: propagation.TraceContext{},
		name:       DefaultInstrumentationName,
		clock:      time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	var tracerOpts []trace.TracerOption
	var meterOpts []metric.MeterOption
	if cfg.version != "" {
		tracerOpts = append(tracerOpts, trace.WithInstrumentationVersion(cfg.version))
		meterOpts = append(meterOpts, metric.WithInstrumentationVersion(cfg.version))
	}

	tracer := cfg.tp.Tracer(cfg.name, tracerOpts...)
	meter := cfg.mp.Meter(cfg.name, meterOpts...)

	discoveryCacheHits := mustCounter(meter.Int64Counter(
		MetricDiscoveryCacheHits,
		metric.WithDescription("Total UCP discovery profile cache hits"),
		metric.WithUnit("{hit}"),
	))
	discoveryRequests := mustCounter(meter.Int64Counter(
		MetricDiscoveryRequests,
		metric.WithDescription("Total UCP discovery profile fetch requests"),
		metric.WithUnit("{request}"),
	))
	clientDuration := mustHistogram(meter.Float64Histogram(
		MetricClientDuration,
		metric.WithDescription("Duration of client-side UCP transport operation calls"),
		metric.WithUnit("s"),
	))
	serverDuration := mustHistogram(meter.Float64Histogram(
		MetricServerDuration,
		metric.WithDescription("Duration of server-side UCP transport operation calls"),
		metric.WithUnit("s"),
	))
	webhookDeliveries := mustCounter(meter.Int64Counter(
		MetricWebhookDeliveries,
		metric.WithDescription("Total UCP order lifecycle webhook delivery events"),
		metric.WithUnit("{delivery}"),
	))
	signatureRejections := mustCounter(meter.Int64Counter(
		MetricSignatureRejections,
		metric.WithDescription("Total inbound UCP signature and pre-handler rejections"),
		metric.WithUnit("{rejection}"),
	))
	mcpSessions := mustCounter(meter.Int64Counter(
		MetricMCPSessions,
		metric.WithDescription("Total MCP session lifecycle events"),
		metric.WithUnit("{event}"),
	))
	ap2BridgeCompletions := mustCounter(meter.Int64Counter(
		MetricAP2BridgeCompletions,
		metric.WithDescription("Total AP2 bridge completions"),
		metric.WithUnit("{completion}"),
	))
	paymentActions := mustCounter(meter.Int64Counter(
		MetricPaymentActions,
		metric.WithDescription("Total UCP payment.authentication / Embedded Action events"),
		metric.WithUnit("{event}"),
	))
	wireValidationWarnings := mustCounter(meter.Int64Counter(
		MetricWireValidationWarnings,
		metric.WithDescription("Total non-fatal UCP wire validation warnings emitted in warn-only mode"),
		metric.WithUnit("{warning}"),
	))

	return &hook{
		tracer:                 tracer,
		propagator:             cfg.propagator,
		discoveryCacheHits:     discoveryCacheHits,
		discoveryRequests:      discoveryRequests,
		clientDuration:         clientDuration,
		serverDuration:         serverDuration,
		webhookDeliveries:      webhookDeliveries,
		signatureRejections:    signatureRejections,
		mcpSessions:            mcpSessions,
		ap2BridgeCompletions:   ap2BridgeCompletions,
		paymentActions:         paymentActions,
		wireValidationWarnings: wireValidationWarnings,
		clock:                  cfg.clock,
	}
}

func mustCounter(c metric.Int64Counter, err error) metric.Int64Counter {
	if err != nil {
		otel.Handle(err)
	}
	return c
}

func mustHistogram(h metric.Float64Histogram, err error) metric.Float64Histogram {
	if err != nil {
		otel.Handle(err)
	}
	return h
}

// ExtractHTTP extracts distributed trace context from HTTP headers into ctx.
func (h *hook) ExtractHTTP(ctx context.Context, hdr http.Header) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(hdr) == 0 {
		return ctx
	}
	return h.propagator.Extract(ctx, propagation.HeaderCarrier(hdr))
}

// InjectHTTP injects distributed trace context from ctx into HTTP headers.
func (h *hook) InjectHTTP(ctx context.Context, hdr http.Header) {
	if hdr == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	h.propagator.Inject(ctx, propagation.HeaderCarrier(hdr))
}

// ExtractMeta extracts distributed trace context from an MCP _meta map into ctx.
func (h *hook) ExtractMeta(ctx context.Context, meta map[string]any) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(meta) == 0 {
		return ctx
	}
	return h.propagator.Extract(ctx, metaCarrier(meta))
}

// InjectMeta injects distributed trace context from ctx into an MCP _meta map.
func (h *hook) InjectMeta(ctx context.Context, meta map[string]any) {
	if meta == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	h.propagator.Inject(ctx, metaCarrier(meta))
}

// StartDiscovery starts an active "ucp.discovery.fetch" span in ctx and returns
// a callback that finishes the span and records discovery metrics.
func (h *hook) StartDiscovery(ctx context.Context, baseURL string) (context.Context, func(ucptelemetry.DiscoveryEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := h.now()
	scrubbedBase := discovery.ScrubURLForTelemetry(baseURL)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanDiscoveryFetch,
		trace.WithTimestamp(start),
		trace.WithAttributes(attribute.String("ucp.base_url", scrubbedBase)),
	)

	var once sync.Once
	return spanCtx, func(ev ucptelemetry.DiscoveryEvent) {
		once.Do(func() {
			if ev.BaseURL == "" {
				ev.BaseURL = baseURL
			}
			h.finishDiscovery(spanCtx, span, ev, h.now())
		})
	}
}

// OnDiscovery records a "ucp.discovery.fetch" span and discovery metrics.
func (h *hook) OnDiscovery(ctx context.Context, ev ucptelemetry.DiscoveryEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	scrubbedBase := discovery.ScrubURLForTelemetry(ev.BaseURL)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanDiscoveryFetch,
		trace.WithTimestamp(start),
		trace.WithAttributes(attribute.String("ucp.base_url", scrubbedBase)),
	)
	h.finishDiscovery(spanCtx, span, ev, end)
}

func (h *hook) finishDiscovery(ctx context.Context, span trace.Span, ev ucptelemetry.DiscoveryEvent, end time.Time) {
	outcome := discoveryCacheOutcome(ev)
	attrs := []attribute.KeyValue{
		attribute.String("ucp.base_url", discovery.ScrubURLForTelemetry(ev.BaseURL)),
		attribute.Bool("ucp.cache_hit", ev.CacheHit),
		attribute.Bool("ucp.revalidated", ev.Revalidated),
		attribute.String("ucp.cache.outcome", outcome),
		attribute.Int("ucp.status_code", ev.StatusCode),
	}
	if ev.SpecVersion != "" {
		attrs = append(attrs, attribute.String("ucp.version", ev.SpecVersion))
	}
	span.SetAttributes(attrs...)
	finishSpan(span, ev.Err, end)

	if ev.CacheHit && h.discoveryCacheHits != nil {
		h.discoveryCacheHits.Add(
			ctx,
			1,
			metric.WithAttributes(attribute.Bool("ucp.revalidated", ev.Revalidated)),
		)
	}
	if h.discoveryRequests != nil {
		h.discoveryRequests.Add(
			ctx,
			1,
			metric.WithAttributes(attribute.String("ucp.cache.outcome", outcome)),
		)
	}
}

// StartNegotiate starts an active "ucp.negotiate.intersect" span in ctx and
// returns a callback that finishes the span.
func (h *hook) StartNegotiate(ctx context.Context, merchantURL, agentProfile string) (context.Context, func(ucptelemetry.NegotiateEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := h.now()
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanNegotiateIntersect,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.merchant_url", discovery.ScrubURLForTelemetry(merchantURL)),
			attribute.String("ucp.agent_profile", discovery.ScrubURLForTelemetry(agentProfile)),
		),
	)

	var once sync.Once
	return spanCtx, func(ev ucptelemetry.NegotiateEvent) {
		once.Do(func() {
			if ev.MerchantURL == "" {
				ev.MerchantURL = merchantURL
			}
			if ev.AgentProfile == "" {
				ev.AgentProfile = agentProfile
			}
			h.finishNegotiate(span, ev, h.now())
		})
	}
}

// OnNegotiate records a "ucp.negotiate.intersect" span.
func (h *hook) OnNegotiate(ctx context.Context, ev ucptelemetry.NegotiateEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	_, span := h.tracer.Start(
		ctx,
		SpanNegotiateIntersect,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.merchant_url", discovery.ScrubURLForTelemetry(ev.MerchantURL)),
			attribute.String("ucp.agent_profile", discovery.ScrubURLForTelemetry(ev.AgentProfile)),
		),
	)
	h.finishNegotiate(span, ev, end)
}

func (h *hook) finishNegotiate(span trace.Span, ev ucptelemetry.NegotiateEvent, end time.Time) {
	attrs := []attribute.KeyValue{
		attribute.String("ucp.merchant_url", discovery.ScrubURLForTelemetry(ev.MerchantURL)),
		attribute.String("ucp.agent_profile", discovery.ScrubURLForTelemetry(ev.AgentProfile)),
		attribute.Bool("ucp.ap2_locked", ev.AP2Locked),
		attribute.StringSlice("ucp.active_capabilities", ev.ActiveCapabilities),
		attribute.StringSlice("ucp.active_extensions", ev.ActiveExtensions),
	}
	if ev.SpecVersion != "" {
		attrs = append(attrs, attribute.String("ucp.version", ev.SpecVersion))
	}
	if ev.CacheOutcome != "" {
		attrs = append(attrs, attribute.String("ucp.cache.outcome", boundedCacheOutcome(ev.CacheOutcome)))
	}
	span.SetAttributes(attrs...)
	finishSpan(span, ev.Err, end)
}

// StartTransportCall starts an active "ucp.transport.call" span in ctx and
// returns a callback that finishes the span and records duration metrics.
func (h *hook) StartTransportCall(ctx context.Context, role, transportName, op string) (context.Context, func(ucptelemetry.TransportEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := h.now()
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanTransportCall,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.role", role),
			attribute.String("ucp.transport", transportName),
			attribute.String("ucp.operation", op),
		),
	)

	var once sync.Once
	return spanCtx, func(ev ucptelemetry.TransportEvent) {
		once.Do(func() {
			if ev.Role == "" {
				ev.Role = role
			}
			if ev.Transport == "" {
				ev.Transport = transportName
			}
			if ev.Operation == "" {
				ev.Operation = op
			}
			h.finishTransportCall(spanCtx, span, ev, start, h.now())
		})
	}
}

// OnTransportCall records a "ucp.transport.call" span and records
// "ucp.server.duration" (when ev.Role == "server") or "ucp.client.duration"
// (when ev.Role != "server") in seconds.
func (h *hook) OnTransportCall(ctx context.Context, ev ucptelemetry.TransportEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanTransportCall,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.role", ev.Role),
			attribute.String("ucp.transport", ev.Transport),
			attribute.String("ucp.operation", ev.Operation),
		),
	)
	h.finishTransportCall(spanCtx, span, ev, start, end)
}

func (h *hook) finishTransportCall(ctx context.Context, span trace.Span, ev ucptelemetry.TransportEvent, start, end time.Time) {
	attrs := []attribute.KeyValue{
		attribute.String("ucp.role", ev.Role),
		attribute.String("ucp.transport", ev.Transport),
		attribute.String("ucp.operation", ev.Operation),
		attribute.Int("ucp.status_code", ev.StatusCode),
		attribute.Bool("ucp.recoverable_decline", ev.RecoverableDecline),
		attribute.String("ucp.decline_code", ev.DeclineCode),
		attribute.Bool("ucp.identity_linked", ev.IdentityLinked),
	}
	if ev.SpecVersion != "" {
		attrs = append(attrs, attribute.String("ucp.version", ev.SpecVersion))
	}
	if ev.CacheOutcome != "" {
		attrs = append(attrs, attribute.String("ucp.cache.outcome", boundedCacheOutcome(ev.CacheOutcome)))
	}
	if ev.AuthOutcome != "" {
		attrs = append(attrs, attribute.String("ucp.auth_outcome", boundedAuthOutcome(ev.AuthOutcome)))
	}
	if validRequestID(ev.RequestID) {
		// Record Request-Id on spans only (never on metrics to avoid unbounded cardinality).
		attrs = append(attrs, attribute.String("ucp.request_id", ev.RequestID))
	}
	span.SetAttributes(attrs...)
	finishSpan(span, ev.Err, end)

	dur := ev.Duration
	if dur <= 0 {
		dur = max(end.Sub(start), 0)
	}
	durAttrs := []attribute.KeyValue{
		attribute.String("ucp.transport", ev.Transport),
		attribute.String("ucp.operation", ev.Operation),
		attribute.Bool("ucp.recoverable_decline", ev.RecoverableDecline),
		attribute.Int("ucp.status_code", ev.StatusCode),
		attribute.String("ucp.version", ev.SpecVersion),
		attribute.Bool("ucp.identity_linked", ev.IdentityLinked),
	}
	if ev.AuthOutcome != "" {
		durAttrs = append(durAttrs, attribute.String("ucp.auth_outcome", boundedAuthOutcome(ev.AuthOutcome)))
	}
	durOpt := metric.WithAttributes(durAttrs...)
	durSec := max(dur.Seconds(), 0)
	if ev.Role == "server" {
		if h.serverDuration != nil {
			h.serverDuration.Record(ctx, durSec, durOpt)
		}
	} else if h.clientDuration != nil {
		h.clientDuration.Record(ctx, durSec, durOpt)
	}
}

// StartWebhook starts an active "ucp.webhook.deliver" span in ctx and returns a
// callback that finishes the span and increments "ucp.webhook.deliveries".
func (h *hook) StartWebhook(ctx context.Context, direction, eventType string) (context.Context, func(ucptelemetry.WebhookEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := h.now()
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanWebhookDeliver,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.webhook.direction", direction),
			attribute.String("ucp.webhook.event_type", eventType),
		),
	)

	var once sync.Once
	return spanCtx, func(ev ucptelemetry.WebhookEvent) {
		once.Do(func() {
			if ev.Direction == "" {
				ev.Direction = direction
			}
			if ev.EventType == "" {
				ev.EventType = eventType
			}
			h.finishWebhook(spanCtx, span, ev, h.now())
		})
	}
}

// OnWebhook records a "ucp.webhook.deliver" span and increments
// "ucp.webhook.deliveries".
func (h *hook) OnWebhook(ctx context.Context, ev ucptelemetry.WebhookEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanWebhookDeliver,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.webhook.direction", ev.Direction),
			attribute.String("ucp.webhook.event_type", ev.EventType),
		),
	)
	h.finishWebhook(spanCtx, span, ev, end)
}

func (h *hook) finishWebhook(ctx context.Context, span trace.Span, ev ucptelemetry.WebhookEvent, end time.Time) {
	attrs := []attribute.KeyValue{
		attribute.String("ucp.webhook.direction", ev.Direction),
		attribute.String("ucp.webhook.event_id", ev.EventID),
		attribute.String("ucp.webhook.event_type", ev.EventType),
		attribute.Int("ucp.webhook.attempt", ev.Attempt),
		attribute.Int("ucp.status_code", ev.StatusCode),
	}
	if validRequestID(ev.RequestID) {
		attrs = append(attrs, attribute.String("ucp.request_id", ev.RequestID))
	}
	span.SetAttributes(attrs...)
	finishSpan(span, ev.Err, end)

	if h.webhookDeliveries != nil {
		outcome := "success"
		if ev.Err != nil || ev.StatusCode >= 400 {
			outcome = "failure"
		}
		h.webhookDeliveries.Add(
			ctx,
			1,
			metric.WithAttributes(
				attribute.String("ucp.webhook.direction", ev.Direction),
				attribute.String("ucp.webhook.event_type", boundedWebhookEventType(ev.EventType)),
				attribute.String("ucp.outcome", outcome),
				attribute.Int("ucp.status_code", ev.StatusCode),
			),
		)
	}
}

// StartAP2Bridge starts an active "ucp.ap2bridge.complete" span in ctx and
// returns a callback that finishes the span and increments
// "ucp.ap2bridge.completions".
func (h *hook) StartAP2Bridge(ctx context.Context, op, mode string) (context.Context, func(ucptelemetry.AP2BridgeEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := h.now()
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanAP2Bridge,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.operation", op),
			attribute.String("ucp.mode", mode),
		),
	)

	var once sync.Once
	return spanCtx, func(ev ucptelemetry.AP2BridgeEvent) {
		once.Do(func() {
			if ev.Operation == "" {
				ev.Operation = op
			}
			if ev.Mode == "" {
				ev.Mode = mode
			}
			h.finishAP2Bridge(spanCtx, span, ev, h.now())
		})
	}
}

// OnAP2Bridge records a "ucp.ap2bridge.complete" span and increments
// "ucp.ap2bridge.completions".
func (h *hook) OnAP2Bridge(ctx context.Context, ev ucptelemetry.AP2BridgeEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanAP2Bridge,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.operation", ev.Operation),
			attribute.String("ucp.mode", ev.Mode),
		),
	)
	h.finishAP2Bridge(spanCtx, span, ev, end)
}

// StartPaymentAction starts an active "ucp.payment.action" span in ctx and
// returns a callback finishing the span and incrementing "ucp.payment.actions".
func (h *hook) StartPaymentAction(ctx context.Context, actionType, lifecycleEvent string) (context.Context, func(ucptelemetry.PaymentActionEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := h.now()
	bType := boundedPaymentActionType(actionType)
	bEvent := boundedActionLifecycleEvent(lifecycleEvent)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanPaymentAction,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.payment.action_type", bType),
			attribute.String("ucp.payment.lifecycle_event", bEvent),
		),
	)
	var once sync.Once
	return spanCtx, func(ev ucptelemetry.PaymentActionEvent) {
		once.Do(func() {
			if ev.ActionType == "" {
				ev.ActionType = actionType
			}
			if ev.LifecycleEvent == "" {
				ev.LifecycleEvent = lifecycleEvent
			}
			h.finishPaymentAction(spanCtx, span, ev, h.now())
		})
	}
}

// OnPaymentAction records a "ucp.payment.action" span and increments
// "ucp.payment.actions" with strictly bounded label values.
func (h *hook) OnPaymentAction(ctx context.Context, ev ucptelemetry.PaymentActionEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	spanCtx, span := h.tracer.Start(
		ctx,
		SpanPaymentAction,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.payment.action_type", boundedPaymentActionType(ev.ActionType)),
			attribute.String("ucp.payment.lifecycle_event", boundedActionLifecycleEvent(ev.LifecycleEvent)),
		),
	)
	h.finishPaymentAction(spanCtx, span, ev, end)
}

func (h *hook) finishPaymentAction(ctx context.Context, span trace.Span, ev ucptelemetry.PaymentActionEvent, end time.Time) {
	bType := boundedPaymentActionType(ev.ActionType)
	bEvent := boundedActionLifecycleEvent(ev.LifecycleEvent)
	bDiag := boundedActionDiagnosticCode(ev.DiagnosticCode)
	bOutcome := boundedActionOutcome(ev)

	spanAttrs := []attribute.KeyValue{
		attribute.String("ucp.payment.action_type", bType),
		attribute.String("ucp.payment.lifecycle_event", bEvent),
		attribute.String("ucp.payment.diagnostic_code", bDiag),
		attribute.String("ucp.outcome", bOutcome),
	}
	if scrubbed := discovery.ScrubURLForTelemetry(ev.ActionURL); scrubbed != "" {
		spanAttrs = append(spanAttrs, attribute.String("url.full", scrubbed))
	}
	span.SetAttributes(spanAttrs...)

	if rawDiag := strings.TrimSpace(ev.DiagnosticCode); rawDiag != "" && bDiag == "other" {
		if len(rawDiag) > 64 {
			rawDiag = rawDiag[:64]
		}
		span.AddEvent("payment.action.diagnostic", trace.WithAttributes(
			attribute.String("ucp.payment.raw_diagnostic", rawDiag),
		))
	}

	var spanErr error
	if ev.Err != nil {
		spanErr = ev.Err
	} else if bOutcome == "failure" {
		span.SetStatus(codes.Error, cmpOrString(bDiag, bEvent))
		span.End(trace.WithTimestamp(end))
		goto recordMetric
	}
	finishSpan(span, spanErr, end)

recordMetric:
	if h.paymentActions != nil {
		h.paymentActions.Add(
			ctx,
			1,
			metric.WithAttributes(
				attribute.String("ucp.payment.action_type", bType),
				attribute.String("ucp.payment.lifecycle_event", bEvent),
				attribute.String("ucp.payment.diagnostic_code", bDiag),
				attribute.String("ucp.outcome", bOutcome),
			),
		)
	}
}

func (h *hook) finishAP2Bridge(ctx context.Context, span trace.Span, ev ucptelemetry.AP2BridgeEvent, end time.Time) {
	outcome := boundedAP2Outcome(ev)
	reason := boundedAP2Reason(ev.ReasonCode, ev.Err)
	span.SetAttributes(
		attribute.String("ucp.operation", ev.Operation),
		attribute.String("ucp.mode", ev.Mode),
		attribute.String("ucp.outcome", outcome),
		attribute.String("ucp.reason", reason),
	)
	finishSpan(span, ev.Err, end)

	if h.ap2BridgeCompletions != nil {
		h.ap2BridgeCompletions.Add(
			ctx,
			1,
			metric.WithAttributes(
				attribute.String("ucp.outcome", outcome),
				attribute.String("ucp.reason", reason),
			),
		)
	}
}

// OnSignatureReject increments "ucp.signature.rejections" with bounded
// attribute "ucp.reject.reason".
func (h *hook) OnSignatureReject(ctx context.Context, ev ucptelemetry.SignatureRejectEvent) {
	if ctx == nil {
		ctx = context.Background()
	}
	if h.signatureRejections != nil {
		h.signatureRejections.Add(
			ctx,
			1,
			metric.WithAttributes(
				attribute.String("ucp.reject.reason", boundedRejectReason(ev.ReasonCode, ev.Err)),
			),
		)
	}
}

// OnMCPSession increments "ucp.mcp.sessions" with bounded attribute
// "ucp.mcp.event".
func (h *hook) OnMCPSession(ctx context.Context, ev ucptelemetry.MCPSessionEvent) {
	if ctx == nil {
		ctx = context.Background()
	}
	if h.mcpSessions != nil {
		h.mcpSessions.Add(
			ctx,
			1,
			metric.WithAttributes(
				attribute.String("ucp.mcp.event", boundedMCPEvent(ev.Event)),
			),
		)
	}
}

// OnWireValidationWarning increments "ucp.wire_validation.warnings" with
// bounded attributes and attaches a span event to the active span in ctx.
func (h *hook) OnWireValidationWarning(ctx context.Context, ev ucptelemetry.WireValidationWarningEvent) {
	if ctx == nil {
		ctx = context.Background()
	}
	attrs := []attribute.KeyValue{
		attribute.String("ucp.transport", boundedTransport(ev.Transport)),
		attribute.String("ucp.operation", boundedOperation(ev.Operation)),
		attribute.String("ucp.direction", boundedWireValidationDirection(ev.Direction)),
		attribute.String("ucp.version", boundedSpecVersion(ev.SpecVersion)),
	}
	if h.wireValidationWarnings != nil {
		h.wireValidationWarnings.Add(ctx, 1, metric.WithAttributes(attrs...))
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("ucp.wire_validation.warning", trace.WithAttributes(attrs...))
	}
}

type metaCarrier map[string]any

func (m metaCarrier) Get(key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	for k, raw := range m {
		if strings.EqualFold(k, key) {
			if v, ok := raw.(string); ok {
				return v
			}
		}
	}
	return ""
}

func (m metaCarrier) Set(key, value string) {
	m[key] = value
}

func (m metaCarrier) Keys() []string {
	keys := make([]string, 0, len(m))
	for k, raw := range m {
		if _, ok := raw.(string); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

func discoveryCacheOutcome(ev ucptelemetry.DiscoveryEvent) string {
	if ev.CacheOutcome != "" {
		return boundedCacheOutcome(ev.CacheOutcome)
	}
	switch {
	case ev.Err != nil:
		return ucptelemetry.CacheOutcomeError
	case ev.Revalidated:
		return ucptelemetry.CacheOutcomeRevalidated
	case ev.CacheHit:
		return ucptelemetry.CacheOutcomeHit
	default:
		return ucptelemetry.CacheOutcomeMiss
	}
}

func boundedCacheOutcome(outcome string) string {
	switch outcome {
	case "",
		ucptelemetry.CacheOutcomeHit,
		ucptelemetry.CacheOutcomeRevalidated,
		ucptelemetry.CacheOutcomeMiss,
		ucptelemetry.CacheOutcomeNegativeHit,
		ucptelemetry.CacheOutcomeError:
		return outcome
	default:
		return "other"
	}
}

func boundedAuthOutcome(outcome string) string {
	switch outcome {
	case "",
		ucptelemetry.AuthOutcomeNone,
		ucptelemetry.AuthOutcomeAuthenticated,
		ucptelemetry.AuthOutcomeMissingToken,
		ucptelemetry.AuthOutcomeInvalidToken,
		ucptelemetry.AuthOutcomeExpiredToken,
		ucptelemetry.AuthOutcomeInsufficientScope:
		return outcome
	default:
		return "other"
	}
}

func validRequestID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		b := id[i]
		if (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' {
			continue
		}
		return false
	}
	return true
}

func boundedWebhookEventType(eventType string) string {
	switch eventType {
	case "", "order.created", "order.updated", "order.fulfilled", "order.canceled", "order.refunded":
		return eventType
	default:
		return "other"
	}
}

func boundedRejectReason(reason string, err error) string {
	if reason == "" && err != nil {
		reason = signing.ErrorCode(err)
	}
	switch reason {
	case "",
		"malformed_ucp_agent",
		"content_digest_mismatch",
		"missing_signature",
		"unsupported_algorithm",
		"signature_expired",
		"missing_component",
		"key_not_found",
		"invalid_signature",
		"malformed_sfv",
		"signing_error",
		"body_too_large",
		"malformed_json",
		"malformed_jsonrpc",
		"invalid_session",
		"missing_session",
		"unknown_session",
		"session_rejected",
		"session_mismatch",
		"session_hijack",
		"unauthorized",
		"method_not_allowed",
		"unsupported_media_type",
		"invalid_request":
		return reason
	default:
		return "other"
	}
}

func boundedMCPEvent(event string) string {
	switch event {
	case "",
		"created",
		"touched",
		"validated",
		"deleted",
		"expired",
		"rejected",
		"not_found",
		"unauthorized",
		"hijacked":
		return event
	default:
		return "other"
	}
}

func boundedAP2Outcome(ev ucptelemetry.AP2BridgeEvent) string {
	switch ev.Outcome {
	case "success", "failure", "error":
		return ev.Outcome
	case "":
		if ev.Err != nil || ev.ReasonCode != "" {
			return "failure"
		}
		return "success"
	default:
		return "other"
	}
}

func boundedAP2Reason(reason string, err error) string {
	if reason == "" && err != nil {
		reason = verify.ErrorCode(err)
	}
	switch reason {
	case "",
		"mandate_required",
		"agent_missing_key",
		"mandate_invalid_signature",
		"mandate_expired",
		"mandate_scope_mismatch",
		"merchant_authorization_invalid",
		"merchant_authorization_missing",
		"alg_disallowed",
		"crit_unsupported",
		"cnf_key_mismatch",
		"signature_invalid",
		"expired",
		"not_yet_valid",
		"missing_checkout_binding",
		"checkout_digest_mismatch",
		"payment_binding_mismatch",
		"budget_exceeded",
		"merchant_disallowed",
		"instrument_disallowed",
		"disclosure_tampered",
		"human_approval_required",
		"unresolved_constraint",
		"preset_claim_mismatch",
		"recurrence_exceeded",
		"verification_error",
		"replay_detected",
		"cumulative_budget_exceeded",
		"capacity_exceeded",
		"session_lock_violation",
		"session_state_unknown",
		"ap2_not_negotiated",
		"missing_mandate",
		"invalid_mandate":
		return reason
	default:
		return "other"
	}
}

func boundedPaymentActionType(typ string) string {
	switch strings.TrimSpace(typ) {
	case ucptelemetry.PaymentActionDeviceDataCollection,
		"dev.ucp.common.payment.device_data_collection":
		return ucptelemetry.PaymentActionDeviceDataCollection
	case ucptelemetry.PaymentActionThreeDSChallenge,
		"dev.ucp.common.payment.three_ds_challenge":
		return ucptelemetry.PaymentActionThreeDSChallenge
	default:
		return "other"
	}
}

func boundedActionLifecycleEvent(event string) string {
	switch strings.TrimSpace(event) {
	case ucptelemetry.ActionEventEmitted,
		ucptelemetry.ActionEventReady,
		ucptelemetry.ActionEventDone,
		ucptelemetry.ActionEventError,
		ucptelemetry.ActionEventReconciled,
		ucptelemetry.ActionEventFallbackContinueURL:
		return strings.TrimSpace(event)
	default:
		return "other"
	}
}

func boundedActionDiagnosticCode(code string) string {
	switch strings.TrimSpace(code) {
	case "",
		"action_unavailable",
		"action_expired",
		"action_failed",
		"origin_rejected",
		"version_mismatch",
		"timeout":
		return strings.TrimSpace(code)
	default:
		return "other"
	}
}

func boundedActionOutcome(ev ucptelemetry.PaymentActionEvent) string {
	switch strings.TrimSpace(ev.Outcome) {
	case "success", "failure", "fallback":
		return strings.TrimSpace(ev.Outcome)
	case "":
		if ev.Err != nil || ev.LifecycleEvent == ucptelemetry.ActionEventError {
			return "failure"
		}
		if ev.LifecycleEvent == ucptelemetry.ActionEventFallbackContinueURL {
			return "fallback"
		}
		return "success"
	default:
		return "other"
	}
}

func boundedTransport(transportName string) string {
	switch strings.TrimSpace(transportName) {
	case "", "rest", "mcp", "a2a", "embedded", "connect":
		return strings.TrimSpace(transportName)
	default:
		return "other"
	}
}

func boundedOperation(op string) string {
	switch strings.TrimSpace(op) {
	case "",
		"search_catalog",
		"lookup_catalog",
		"get_product",
		"lookup_catalog_item",
		"search_locations",
		"lookup_location",
		"lookup_locations",
		"ask",
		"create_cart",
		"get_cart",
		"update_cart",
		"cancel_cart",
		"create_checkout",
		"get_checkout",
		"update_checkout",
		"complete_checkout",
		"cancel_checkout",
		"get_order",
		"update_order",
		"cancel_order":
		return strings.TrimSpace(op)
	default:
		return "other"
	}
}

func boundedWireValidationDirection(direction string) string {
	switch strings.TrimSpace(direction) {
	case "", "request", "response":
		return strings.TrimSpace(direction)
	default:
		return "other"
	}
}

func boundedSpecVersion(version string) string {
	v := strings.TrimSpace(version)
	if v == "" {
		return ""
	}
	if len(v) == 10 && v[4] == '-' && v[7] == '-' {
		for i := range len(v) {
			if i == 4 || i == 7 {
				continue
			}
			if v[i] < '0' || v[i] > '9' {
				return "other"
			}
		}
		return v
	}
	return "other"
}

func cmpOrString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (h *hook) now() time.Time {
	if h.clock != nil {
		return h.clock()
	}
	return time.Now()
}

func (h *hook) spanBounds(ctx context.Context, dur time.Duration) (context.Context, time.Time, time.Time) {
	if ctx == nil {
		ctx = context.Background()
	}
	end := h.now()
	start := end.Add(-max(dur, 0))
	return ctx, start, end
}

func finishSpan(span trace.Span, err error, end time.Time) {
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End(trace.WithTimestamp(end))
}
