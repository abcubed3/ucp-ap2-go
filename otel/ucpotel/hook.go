// Package ucpotel adapts ucp/telemetry.Hook events into OpenTelemetry spans
// and metrics.
package ucpotel

import (
	"context"
	"time"

	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// OpenTelemetry span, metric, and instrumentation defaults for UCP subsystems.
const (
	DefaultInstrumentationName = "github.com/abcubed3/ucp-ap2-go/otel/ucpotel"

	SpanDiscoveryFetch     = "ucp.discovery.fetch"
	SpanNegotiateIntersect = "ucp.negotiate.intersect"
	SpanTransportCall      = "ucp.transport.call"
	SpanWebhookDeliver     = "ucp.webhook.deliver"

	MetricDiscoveryCacheHits = "ucp.discovery.cache_hits"
	MetricClientDuration     = "ucp.client.duration"
	MetricServerDuration     = "ucp.server.duration"
	MetricWebhookDeliveries  = "ucp.webhook.deliveries"
)

// Option configures a UCP OpenTelemetry hook created by [NewHook].
type Option func(*config)

type config struct {
	tp      trace.TracerProvider
	mp      metric.MeterProvider
	name    string
	version string
	clock   func() time.Time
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
	tracer             trace.Tracer
	discoveryCacheHits metric.Int64Counter
	clientDuration     metric.Float64Histogram
	serverDuration     metric.Float64Histogram
	webhookDeliveries  metric.Int64Counter
	clock              func() time.Time
}

// NewHook constructs a [ucptelemetry.Hook] emitting spans "ucp.discovery.fetch",
// "ucp.negotiate.intersect", "ucp.transport.call", and "ucp.webhook.deliver"
// along with metrics "ucp.discovery.cache_hits", "ucp.client.duration" (unit "s"),
// "ucp.server.duration" (unit "s"), and "ucp.webhook.deliveries".
func NewHook(opts ...Option) ucptelemetry.Hook {
	cfg := config{
		tp:    otel.GetTracerProvider(),
		mp:    otel.GetMeterProvider(),
		name:  DefaultInstrumentationName,
		clock: time.Now,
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

	discoveryCacheHits, err := meter.Int64Counter(
		MetricDiscoveryCacheHits,
		metric.WithDescription("Total UCP discovery profile cache hits"),
		metric.WithUnit("{hit}"),
	)
	if err != nil {
		otel.Handle(err)
	}

	clientDuration, err := meter.Float64Histogram(
		MetricClientDuration,
		metric.WithDescription("Duration of client-side UCP transport operation calls"),
		metric.WithUnit("s"),
	)
	if err != nil {
		otel.Handle(err)
	}

	serverDuration, err := meter.Float64Histogram(
		MetricServerDuration,
		metric.WithDescription("Duration of server-side UCP transport operation calls"),
		metric.WithUnit("s"),
	)
	if err != nil {
		otel.Handle(err)
	}

	webhookDeliveries, err := meter.Int64Counter(
		MetricWebhookDeliveries,
		metric.WithDescription("Total UCP order lifecycle webhook delivery events"),
		metric.WithUnit("{delivery}"),
	)
	if err != nil {
		otel.Handle(err)
	}

	return &hook{
		tracer:             tracer,
		discoveryCacheHits: discoveryCacheHits,
		clientDuration:     clientDuration,
		serverDuration:     serverDuration,
		webhookDeliveries:  webhookDeliveries,
		clock:              cfg.clock,
	}
}

// OnDiscovery records a "ucp.discovery.fetch" span and increments
// "ucp.discovery.cache_hits" when ev.CacheHit is true.
func (h *hook) OnDiscovery(ctx context.Context, ev ucptelemetry.DiscoveryEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	_, span := h.tracer.Start(
		ctx,
		SpanDiscoveryFetch,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.base_url", ev.BaseURL),
			attribute.Bool("ucp.cache_hit", ev.CacheHit),
			attribute.Bool("ucp.revalidated", ev.Revalidated),
			attribute.Int("ucp.status_code", ev.StatusCode),
		),
	)
	finishSpan(span, ev.Err, end)

	if ev.CacheHit && h.discoveryCacheHits != nil {
		h.discoveryCacheHits.Add(
			ctx,
			1,
			metric.WithAttributes(attribute.Bool("ucp.revalidated", ev.Revalidated)),
		)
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
			attribute.String("ucp.merchant_url", ev.MerchantURL),
			attribute.String("ucp.agent_profile", ev.AgentProfile),
			attribute.Bool("ucp.ap2_locked", ev.AP2Locked),
			attribute.StringSlice("ucp.active_capabilities", ev.ActiveCapabilities),
			attribute.StringSlice("ucp.active_extensions", ev.ActiveExtensions),
		),
	)
	finishSpan(span, ev.Err, end)
}

// OnTransportCall records a "ucp.transport.call" span and records
// "ucp.server.duration" (when ev.Role == "server") or "ucp.client.duration"
// (when ev.Role != "server") in seconds.
func (h *hook) OnTransportCall(ctx context.Context, ev ucptelemetry.TransportEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	_, span := h.tracer.Start(
		ctx,
		SpanTransportCall,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.role", ev.Role),
			attribute.String("ucp.transport", ev.Transport),
			attribute.String("ucp.operation", ev.Operation),
			attribute.Int("ucp.status_code", ev.StatusCode),
			attribute.Bool("ucp.recoverable_decline", ev.RecoverableDecline),
			attribute.String("ucp.decline_code", ev.DeclineCode),
		),
	)
	finishSpan(span, ev.Err, end)

	durOpt := metric.WithAttributes(
		attribute.String("ucp.transport", ev.Transport),
		attribute.String("ucp.operation", ev.Operation),
		attribute.Bool("ucp.recoverable_decline", ev.RecoverableDecline),
	)
	durSec := max(ev.Duration.Seconds(), 0)
	if ev.Role == "server" {
		if h.serverDuration != nil {
			h.serverDuration.Record(ctx, durSec, durOpt)
		}
	} else if h.clientDuration != nil {
		h.clientDuration.Record(ctx, durSec, durOpt)
	}
}

// OnWebhook records a "ucp.webhook.deliver" span and increments
// "ucp.webhook.deliveries".
func (h *hook) OnWebhook(ctx context.Context, ev ucptelemetry.WebhookEvent) {
	ctx, start, end := h.spanBounds(ctx, ev.Duration)
	_, span := h.tracer.Start(
		ctx,
		SpanWebhookDeliver,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ucp.webhook.direction", ev.Direction),
			attribute.String("ucp.webhook.event_id", ev.EventID),
			attribute.String("ucp.webhook.event_type", ev.EventType),
			attribute.Int("ucp.webhook.attempt", ev.Attempt),
			attribute.Int("ucp.status_code", ev.StatusCode),
		),
	)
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

func boundedWebhookEventType(eventType string) string {
	switch eventType {
	case "", "order.created", "order.updated", "order.fulfilled", "order.canceled", "order.refunded":
		return eventType
	default:
		return "other"
	}
}

func (h *hook) spanBounds(ctx context.Context, dur time.Duration) (context.Context, time.Time, time.Time) {
	if ctx == nil {
		ctx = context.Background()
	}
	var end time.Time
	if h.clock != nil {
		end = h.clock()
	} else {
		end = time.Now()
	}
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
