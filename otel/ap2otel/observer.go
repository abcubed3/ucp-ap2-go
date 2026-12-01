// Package ap2otel adapts ap2/telemetry.Observer events into OpenTelemetry
// traces and metrics.
package ap2otel

import (
	"cmp"
	"context"
	"sync"
	"time"

	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// OpenTelemetry span, metric, and instrumentation defaults for AP2 verification.
const (
	DefaultInstrumentationName = "github.com/abcubed3/ucp-ap2-go/otel/ap2otel"

	SpanVerifyChain      = "ap2.verify.chain"
	MetricVerifyTotal    = "ap2.verify.total"
	MetricVerifyDuration = "ap2.verify.duration"
)

// Option configures an AP2 OpenTelemetry observer created by [NewObserver].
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

type observer struct {
	tracer         trace.Tracer
	verifyTotal    metric.Int64Counter
	verifyDuration metric.Float64Histogram
	clock          func() time.Time
}

var _ ap2telemetry.SpanObserver = (*observer)(nil)

// NewObserver constructs an [ap2telemetry.Observer] (also implementing
// [ap2telemetry.SpanObserver]) emitting span "ap2.verify.chain" and metrics
// "ap2.verify.total" and "ap2.verify.duration" (unit "s").
func NewObserver(opts ...Option) ap2telemetry.Observer {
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

	verifyTotal, err := meter.Int64Counter(
		MetricVerifyTotal,
		metric.WithDescription("Total AP2 mandate chain verifications"),
		metric.WithUnit("{verification}"),
	)
	if err != nil {
		otel.Handle(err)
	}

	verifyDuration, err := meter.Float64Histogram(
		MetricVerifyDuration,
		metric.WithDescription("Duration of AP2 mandate chain verifications"),
		metric.WithUnit("s"),
	)
	if err != nil {
		otel.Handle(err)
	}

	return &observer{
		tracer:         tracer,
		verifyTotal:    verifyTotal,
		verifyDuration: verifyDuration,
		clock:          cfg.clock,
	}
}

// StartVerify starts an active "ap2.verify.chain" span in ctx before mandate
// verification runs and returns a callback that ends the span and records
// "ap2.verify.total" and "ap2.verify.duration".
func (o *observer) StartVerify(ctx context.Context, mode string) (context.Context, func(ap2telemetry.VerifyEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := o.now()
	spanCtx, span := o.tracer.Start(
		ctx,
		SpanVerifyChain,
		trace.WithTimestamp(start),
		trace.WithAttributes(attribute.String("ap2.mode", mode)),
	)

	var once sync.Once
	return spanCtx, func(ev ap2telemetry.VerifyEvent) {
		once.Do(func() {
			end := o.now()
			o.finishSpanAndRecord(spanCtx, span, ev, mode, start, end)
		})
	}
}

// OnVerify emits an "ap2.verify.chain" span and increments "ap2.verify.total"
// and "ap2.verify.duration" measurements.
func (o *observer) OnVerify(ctx context.Context, ev ap2telemetry.VerifyEvent) {
	if ctx == nil {
		ctx = context.Background()
	}

	dur := max(ev.Duration, 0)
	end := o.now()
	start := end.Add(-dur)

	spanCtx, span := o.tracer.Start(
		ctx,
		SpanVerifyChain,
		trace.WithTimestamp(start),
		trace.WithAttributes(attribute.String("ap2.mode", ev.Mode)),
	)
	o.finishSpanAndRecord(spanCtx, span, ev, ev.Mode, start, end)
}

func (o *observer) finishSpanAndRecord(
	ctx context.Context,
	span trace.Span,
	ev ap2telemetry.VerifyEvent,
	fallbackMode string,
	start time.Time,
	end time.Time,
) {
	mode := cmp.Or(ev.Mode, fallbackMode)
	dur := ev.Duration
	if dur <= 0 {
		dur = max(end.Sub(start), 0)
	}

	rawCode := ev.ErrCode
	if rawCode == "" && ev.Err != nil {
		rawCode = verify.ErrorCode(ev.Err)
	}
	errCode := boundedErrorCode(rawCode)

	outcome := ev.Outcome
	if outcome == "" {
		if ev.Err != nil || errCode != "" {
			outcome = ap2telemetry.OutcomeFailure
		} else {
			outcome = ap2telemetry.OutcomeSuccess
		}
	}

	attrs := []attribute.KeyValue{
		attribute.String("ap2.mode", mode),
		attribute.String("ap2.outcome", outcome),
		attribute.String("ap2.error_code", errCode),
	}
	span.SetAttributes(attrs...)

	if ev.Err != nil {
		span.RecordError(ev.Err)
	}
	if outcome == ap2telemetry.OutcomeFailure || ev.Err != nil || errCode != "" {
		desc := errCode
		if desc == "" && ev.Err != nil {
			desc = ev.Err.Error()
		}
		span.SetStatus(codes.Error, cmp.Or(desc, "verification failed"))
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End(trace.WithTimestamp(end))

	attrOpt := metric.WithAttributes(attrs...)
	if o.verifyTotal != nil {
		o.verifyTotal.Add(ctx, 1, attrOpt)
	}
	if o.verifyDuration != nil {
		o.verifyDuration.Record(ctx, dur.Seconds(), attrOpt)
	}
}

func (o *observer) now() time.Time {
	if o.clock != nil {
		return o.clock()
	}
	return time.Now()
}

func boundedErrorCode(code string) string {
	switch code {
	case "",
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
		"verification_error":
		return code
	default:
		return "other"
	}
}
