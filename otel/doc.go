// Package otel provides OpenTelemetry adapters for ap2/telemetry
// ([github.com/abcubed3/ucp-ap2-go/otel/ap2otel]) and ucp/telemetry
// ([github.com/abcubed3/ucp-ap2-go/otel/ucpotel]), isolating third-party
// OpenTelemetry API dependencies from the core ap2 (stdlib-only) and ucp
// modules.
//
// # Zero-SDK Dependency Guarantee
//
// The github.com/abcubed3/ucp-ap2-go/otel module imports only the OpenTelemetry
// API packages (go.opentelemetry.io/otel, trace, metric, and propagation) and
// never pulls go.opentelemetry.io/otel/sdk into consumer builds. Applications
// wire their preferred SDK TracerProvider and MeterProvider via
// WithTracerProvider and WithMeterProvider (or via the global OpenTelemetry
// providers).
//
// # Active Span Parenting
//
// Both [github.com/abcubed3/ucp-ap2-go/otel/ap2otel.NewObserver] (implementing
// ap2/telemetry.SpanObserver) and
// [github.com/abcubed3/ucp-ap2-go/otel/ucpotel.NewHook] (implementing
// ucp/telemetry.SpanHook) start active spans in
// context.Context before an operation executes and close them when the returned
// callback runs, using any configured WithClock on both tracer.Start and
// span.End. Child operations (such as UCP discovery fetches, capability
// negotiation, AP2 mandate verification, KMS signing, and reverse-proxy
// upstreams) automatically inherit the active parent span from ctx. Both
// adapters also retain post-hoc On* methods for callers that emit completed
// events.
//
// # W3C Trace Propagation
//
// [github.com/abcubed3/ucp-ap2-go/otel/ucpotel.NewHook] implements
// ucp/telemetry.PropagationHook for W3C Trace Context propagation across HTTP
// headers (ExtractHTTP / InjectHTTP) and MCP JSON-RPC params._meta maps
// (ExtractMeta / InjectMeta). Use
// [github.com/abcubed3/ucp-ap2-go/otel/ucpotel.WithPropagator] to supply a
// custom propagation.TextMapPropagator;
// when omitted, NewHook defaults deterministically to
// propagation.TraceContext{} rather than reading global propagator state.
//
// # Metrics and Bounded Attributes
//
// [github.com/abcubed3/ucp-ap2-go/otel/ap2otel] emits:
//   - ap2.verify.total (unit "{verification}"): attributes ap2.mode,
//     ap2.outcome, and bounded ap2.error_code.
//   - ap2.verify.duration (unit "s"): attributes ap2.mode, ap2.outcome, and
//     bounded ap2.error_code.
//
// [github.com/abcubed3/ucp-ap2-go/otel/ucpotel] emits:
//   - ucp.discovery.requests (unit "{request}"): attribute ucp.cache.outcome.
//   - ucp.discovery.cache_hits (unit "{hit}"): attribute ucp.revalidated.
//   - ucp.client.duration (unit "s") and ucp.server.duration (unit "s"):
//     attributes ucp.transport, ucp.operation, ucp.recoverable_decline,
//     ucp.status_code, and ucp.version.
//   - ucp.webhook.deliveries (unit "{delivery}"): attributes
//     ucp.webhook.direction, bounded ucp.webhook.event_type, ucp.outcome, and
//     ucp.status_code.
//   - ucp.signature.rejections (unit "{rejection}"): bounded attribute
//     ucp.reject.reason.
//   - ucp.mcp.sessions (unit "{event}"): bounded attribute ucp.mcp.event.
//   - ucp.ap2bridge.completions (unit "{completion}"): attributes ucp.outcome
//     and bounded ucp.reason.
//
// URL span attributes (ucp.base_url, ucp.merchant_url, ucp.agent_profile) are
// scrubbed of userinfo credentials and truncated to 512 bytes via
// ucp/discovery.ScrubURLForTelemetry before being attached to spans.
package otel
