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

// OpenTelemetry span, metric, and instrumentation defaults for AP2 verification
// and v0.2 role operations.
const (
	DefaultInstrumentationName = "github.com/abcubed3/ucp-ap2-go/otel/ap2otel"

	SpanVerifyChain      = "ap2.verify.chain"
	SpanRoleOperation    = "ap2.role.operation"
	MetricVerifyTotal    = "ap2.verify.total"
	MetricVerifyDuration = "ap2.verify.duration"
	MetricRoleOperations = "ap2.role.operations"
	MetricRoleDuration   = "ap2.role.duration"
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
	roleTotal      metric.Int64Counter
	roleDuration   metric.Float64Histogram
	clock          func() time.Time
}

var (
	_ ap2telemetry.SpanObserver = (*observer)(nil)
	_ ap2telemetry.RoleObserver = (*observer)(nil)
)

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

	roleTotal, err := meter.Int64Counter(
		MetricRoleOperations,
		metric.WithDescription("Total AP2 v0.2 role operations"),
		metric.WithUnit("{operation}"),
	)
	if err != nil {
		otel.Handle(err)
	}

	roleDuration, err := meter.Float64Histogram(
		MetricRoleDuration,
		metric.WithDescription("Duration of AP2 v0.2 role operations"),
		metric.WithUnit("s"),
	)
	if err != nil {
		otel.Handle(err)
	}

	return &observer{
		tracer:         tracer,
		verifyTotal:    verifyTotal,
		verifyDuration: verifyDuration,
		roleTotal:      roleTotal,
		roleDuration:   roleDuration,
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

// StartRoleOp starts an active "ap2.role.operation" span in ctx before a role
// operation runs and returns a callback that finishes the span and records
// "ap2.role.operations" and "ap2.role.duration" with strictly bounded attributes.
func (o *observer) StartRoleOp(ctx context.Context, role, op string) (context.Context, func(ap2telemetry.RoleEvent)) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := o.now()
	bRole := boundedRole(role)
	bOp := boundedRoleOp(op)
	spanCtx, span := o.tracer.Start(
		ctx,
		SpanRoleOperation,
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("ap2.role", bRole),
			attribute.String("ap2.operation", bOp),
		),
	)

	var once sync.Once
	return spanCtx, func(ev ap2telemetry.RoleEvent) {
		once.Do(func() {
			end := o.now()
			o.finishRoleSpanAndRecord(spanCtx, span, ev, role, op, start, end)
		})
	}
}

func (o *observer) finishSpanAndRecord(
	ctx context.Context,
	span trace.Span,
	ev ap2telemetry.VerifyEvent,
	fallbackMode string,
	start time.Time,
	end time.Time,
) {
	mode := boundedMode(cmp.Or(ev.Mode, fallbackMode))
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
	outcome = boundedOutcome(outcome)

	attrs := []attribute.KeyValue{
		attribute.String("ap2.mode", mode),
		attribute.String("ap2.outcome", outcome),
		attribute.String("ap2.error_code", errCode),
		attribute.String("ap2.vct", boundedVCT(ev.VCT)),
		attribute.Int("ap2.chain_depth", boundedChainDepth(ev.ChainDepth)),
		attribute.String("ap2.hash_mode", boundedHashMode(ev.HashMode)),
		attribute.String("ap2.sd_alg", boundedSDAlg(ev.SDAlg)),
		attribute.String("ap2.receipt.status", boundedReceiptStatus(ev.ReceiptStatus)),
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

func (o *observer) finishRoleSpanAndRecord(
	ctx context.Context,
	span trace.Span,
	ev ap2telemetry.RoleEvent,
	fallbackRole, fallbackOp string,
	start, end time.Time,
) {
	role := boundedRole(cmp.Or(ev.Role, fallbackRole))
	op := boundedRoleOp(cmp.Or(ev.Operation, fallbackOp))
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
	outcome = boundedOutcome(outcome)

	attrs := []attribute.KeyValue{
		attribute.String("ap2.role", role),
		attribute.String("ap2.operation", op),
		attribute.String("ap2.vct", boundedVCT(ev.VCT)),
		attribute.Int("ap2.chain_depth", boundedChainDepth(ev.ChainDepth)),
		attribute.String("ap2.hash_mode", boundedHashMode(ev.HashMode)),
		attribute.String("ap2.sd_alg", boundedSDAlg(ev.SDAlg)),
		attribute.String("ap2.receipt.status", boundedReceiptStatus(ev.ReceiptStatus)),
		attribute.String("ap2.outcome", outcome),
		attribute.String("ap2.error_code", errCode),
	}
	span.SetAttributes(attrs...)

	if ev.Err != nil {
		span.RecordError(ev.Err)
	}
	if outcome == ap2telemetry.OutcomeFailure || ev.Err != nil || errCode != "" {
		span.SetStatus(codes.Error, cmp.Or(errCode, "role operation failed"))
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End(trace.WithTimestamp(end))

	attrOpt := metric.WithAttributes(attrs...)
	if o.roleTotal != nil {
		o.roleTotal.Add(ctx, 1, attrOpt)
	}
	if o.roleDuration != nil {
		o.roleDuration.Record(ctx, dur.Seconds(), attrOpt)
	}
}

func (o *observer) now() time.Time {
	if o.clock != nil {
		return o.clock()
	}
	return time.Now()
}

func boundedMode(mode string) string {
	switch mode {
	case "", ap2telemetry.ModeDirect, ap2telemetry.ModeAutonomous:
		return mode
	default:
		return "other"
	}
}

func boundedOutcome(outcome string) string {
	switch outcome {
	case ap2telemetry.OutcomeSuccess, ap2telemetry.OutcomeFailure:
		return outcome
	default:
		return "other"
	}
}

func boundedVCT(vct string) string {
	switch vct {
	case "",
		"mandate.checkout.1",
		"mandate.checkout.open.1",
		"mandate.payment.1",
		"mandate.payment.open.1",
		"com.emvco.dpc":
		return vct
	default:
		return "other"
	}
}

func boundedChainDepth(depth int) int {
	if depth < 0 {
		return 0
	}
	if depth > 10 {
		return 10
	}
	return depth
}

func boundedHashMode(mode string) string {
	switch mode {
	case "", ap2telemetry.HashModeNone:
		return ap2telemetry.HashModeNone
	case ap2telemetry.HashModeSDHash, ap2telemetry.HashModeIssuerJWTHash:
		return mode
	default:
		return "other"
	}
}

func boundedSDAlg(alg string) string {
	switch alg {
	case "", "sha-256", "sha-384", "sha-512":
		return alg
	default:
		return "other"
	}
}

func boundedReceiptStatus(status string) string {
	switch status {
	case "", "Success", "Error":
		return status
	default:
		return "other"
	}
}

func boundedRole(role string) string {
	switch role {
	case ap2telemetry.RoleAgent,
		ap2telemetry.RoleProvider,
		ap2telemetry.RoleProcessor,
		ap2telemetry.RoleDelegation,
		ap2telemetry.RoleDispute:
		return role
	default:
		return "other"
	}
}

func boundedRoleOp(op string) string {
	switch op {
	case "sign_closed_checkout",
		"sign_closed_payment",
		"record_checkout_receipt",
		"record_payment_receipt",
		"issue_payment_credential",
		"verify_and_settle_payment",
		"verify_dpc_delegation",
		"verify_dispute":
		return op
	default:
		return "other"
	}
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
		"unresolved_constraint",
		"invalid_credential",
		"invalid_mandate",
		"mandates_not_supported",
		"preset_claim_mismatch",
		"recurrence_exceeded",
		"double_spend_blocked",
		"transaction_data_mismatch",
		"dispute_step_failed",
		"verification_error":
		return code
	default:
		return "other"
	}
}
