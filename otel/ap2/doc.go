// Package ap2otel adapts ap2/telemetry events into OpenTelemetry traces and
// metrics for standalone AP2 v0.2 applications.
//
// # Zero-SDK and Zero-UCP Guarantees
//
// The ap2.abcubed3.dev/otel module depends only on ap2.abcubed3.dev and the
// OpenTelemetry API packages (go.opentelemetry.io/otel, trace, and metric). It
// never imports ucp.abcubed3.dev, github.com/modelcontextprotocol/go-sdk, or
// go.opentelemetry.io/otel/sdk into consumer builds. Applications wire their
// preferred SDK TracerProvider and MeterProvider via [WithTracerProvider] and
// [WithMeterProvider] (or via the global OpenTelemetry providers).
//
// # Active Span Parenting
//
// [NewObserver] implements ap2/telemetry.SpanObserver,
// ap2/telemetry.RoleObserver, and ap2/telemetry.Observer. It starts active
// spans in context.Context before an operation executes and closes them when
// the returned callback runs, using any configured [WithClock] on both
// tracer.Start and span.End. It also retains post-hoc OnVerify reporting for
// callers that emit completed verification events.
//
// # Spans and Metrics
//
// All span and metric attributes are constrained to bounded enums:
//   - ap2.verify.chain ([SpanVerifyChain]): ap2.mode, ap2.outcome,
//     ap2.error_code, ap2.vct, ap2.chain_depth, ap2.hash_mode, ap2.sd_alg, and
//     ap2.receipt.status.
//   - ap2.role.operation ([SpanRoleOperation]): ap2.role, ap2.operation,
//     ap2.vct, ap2.chain_depth, ap2.hash_mode, ap2.sd_alg, ap2.receipt.status,
//     ap2.outcome, and ap2.error_code.
//   - ap2.verify.total ([MetricVerifyTotal], unit "{verification}") and
//     ap2.verify.duration ([MetricVerifyDuration], unit "s").
//   - ap2.role.operations ([MetricRoleOperations], unit "{operation}") and
//     ap2.role.duration ([MetricRoleDuration], unit "s").
package ap2otel
