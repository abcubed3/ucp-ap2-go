// Package ucpotel adapts ucp/telemetry hooks and events into OpenTelemetry
// spans, metrics, and W3C Trace Context propagation.
//
// # Zero-SDK Dependency Guarantee
//
// The ucp.abcubed3.dev/otel module imports only OpenTelemetry API packages
// (go.opentelemetry.io/otel, trace, metric, and propagation) and never pulls
// go.opentelemetry.io/otel/sdk into consumer builds. Applications wire their
// preferred SDK TracerProvider and MeterProvider via [WithTracerProvider] and
// [WithMeterProvider] (or via the global OpenTelemetry providers).
//
// # Active Span Parenting
//
// [NewHook] implements ucp/telemetry.SpanHook, ucp/telemetry.PropagationHook,
// ucp/telemetry.EventHook, ucp/telemetry.PaymentActionHook, and
// ucp/telemetry.Hook. It starts active spans in context.Context before an
// operation executes and closes them when the returned callback runs, using
// any configured [WithClock] on both tracer.Start and span.End. Child
// operations (such as UCP discovery fetches, capability negotiation, reverse
// proxy upstreams, and webhook deliveries) automatically inherit the active
// parent span from ctx. Post-hoc On* methods are retained for callers that emit
// completed events.
//
// # W3C Trace Propagation
//
// [NewHook] propagates W3C Trace Context across HTTP headers (ExtractHTTP /
// InjectHTTP) and MCP JSON-RPC params._meta maps (ExtractMeta / InjectMeta).
// Use [WithPropagator] to supply a custom propagation.TextMapPropagator; when
// omitted, NewHook defaults deterministically to propagation.TraceContext{}
// rather than reading global propagator state.
//
// # Metrics and URL Hygiene
//
// Emitted metrics use bounded attributes:
//   - ucp.discovery.requests ([MetricDiscoveryRequests], unit "{request}")
//   - ucp.discovery.cache_hits ([MetricDiscoveryCacheHits], unit "{hit}")
//   - ucp.client.duration ([MetricClientDuration], unit "s")
//   - ucp.server.duration ([MetricServerDuration], unit "s")
//   - ucp.webhook.deliveries ([MetricWebhookDeliveries], unit "{delivery}")
//   - ucp.signature.rejections ([MetricSignatureRejections], unit "{rejection}")
//   - ucp.mcp.sessions ([MetricMCPSessions], unit "{event}")
//   - ucp.ap2bridge.completions ([MetricAP2BridgeCompletions], unit "{completion}")
//   - ucp.payment.actions ([MetricPaymentActions], unit "{action}")
//
// URL span attributes (ucp.base_url, ucp.merchant_url, ucp.agent_profile, and
// url.full) are scrubbed of userinfo credentials and truncated to 512 bytes
// via ucp/discovery.ScrubURLForTelemetry before being attached to spans.
package ucpotel
