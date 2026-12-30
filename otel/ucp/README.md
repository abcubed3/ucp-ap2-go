# ucp.abcubed3.dev/otel — OpenTelemetry Adapter for UCP

[![Go Reference](https://pkg.go.dev/badge/ucp.abcubed3.dev/otel.svg)](https://pkg.go.dev/ucp.abcubed3.dev/otel)

OpenTelemetry tracing, metrics, and W3C Trace Context propagation adapter (`package ucpotel`) for `ucp.abcubed3.dev/telemetry`.

## Install

`ucp.abcubed3.dev/otel` is released in **lockstep semver** with `ucp` (tag prefix `otel/ucp/v0.x.y`):

```sh
go get ucp.abcubed3.dev/otel@v0.6.0
```

## Zero-`otel/sdk` Dependency Guarantee

* `ucp.abcubed3.dev/otel` imports **only OpenTelemetry API packages** (`go.opentelemetry.io/otel`, `go.opentelemetry.io/otel/trace`, `go.opentelemetry.io/otel/metric`, `go.opentelemetry.io/otel/propagation`, `attribute`, `codes`).
* It **never** imports or requires `go.opentelemetry.io/otel/sdk` or `go.opentelemetry.io/otel/sdk/metric` in consumer builds, letting your application supply any SDK or collector pipeline via `WithTracerProvider` and `WithMeterProvider` (or global OpenTelemetry providers).

---

## Active Span Parenting & W3C Propagation

`ucpotel.NewHook` implements `ucp/telemetry.SpanHook`, `PropagationHook`, `EventHook`, `PaymentActionHook`, and `Hook`, starting real active spans in `context.Context` *before* operations run and closing them in the returned callback:

* **Active Parenting:** Child operations—such as `UCP-Agent` discovery fetches, capability negotiation, reverse-proxy upstream `http.RoundTripper` calls, and webhook deliveries—automatically nest under the active parent transport span.
* **W3C Context Propagation:** `ucpotel.NewHook` implements `PropagationHook` (`ExtractHTTP`, `InjectHTTP`, `ExtractMeta`, `InjectMeta`), extracting and injecting W3C `traceparent` and `tracestate` across both HTTP headers (`rest`, `mcp`, `proxy`, `discovery`, `webhooks`) and MCP JSON-RPC `params._meta` maps. When `WithPropagator` is omitted, `NewHook` defaults deterministically to `propagation.TraceContext{}` rather than reading global propagator state.
* **URL Hygiene:** `ucpotel` scrubs URL `userinfo` credentials and truncates untrusted URLs at `512` bytes via `discovery.ScrubURLForTelemetry` before recording `ucp.base_url`, `ucp.merchant_url`, `ucp.agent_profile`, or `url.full`.

### Quick Wiring Example

```go
package main

import (
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	ucpotel "ucp.abcubed3.dev/otel"
	"ucp.abcubed3.dev/transport"
)

func wireUCPObservability(tp *sdktrace.TracerProvider, mp *sdkmetric.MeterProvider) {
	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
		ucpotel.WithPropagator(propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		)),
		ucpotel.WithInstrumentationVersion("0.6.0"),
	)

	fetcher := discovery.NewFetcher(discovery.WithTelemetryHook(ucpHook))
	_ = transport.WithProfileFetcher(fetcher)
	_ = transport.WithTelemetryHook(ucpHook)
	_ = ap2bridge.CheckoutMiddlewareConfig{
		Telemetry: ucpHook,
	}
}
```

### Configuration Options

* `WithTracerProvider(trace.TracerProvider)`
* `WithMeterProvider(metric.MeterProvider)`
* `WithPropagator(propagation.TextMapPropagator)` (defaults to `propagation.TraceContext{}`)
* `WithInstrumentationName(string)` (defaults to `"ucp.abcubed3.dev/otel"`)
* `WithInstrumentationVersion(string)`
* `WithClock(func() time.Time)` (used for both `tracer.Start` and `span.End` timestamps, compatible with `testing/synctest`)

---

## Emitted Spans & Metrics Reference

**Spans**:

| Span Name (`Const`) | Lifecycle Method | Attributes |
| --- | --- | --- |
| `ucp.discovery.fetch` (`SpanDiscoveryFetch`) | `StartDiscovery` / `OnDiscovery` | `ucp.base_url` (scrubbed), `ucp.cache_hit`, `ucp.revalidated`, `ucp.cache.outcome`, `ucp.status_code`, `ucp.version` (if non-empty) |
| `ucp.negotiate.intersect` (`SpanNegotiateIntersect`) | `StartNegotiate` / `OnNegotiate` | `ucp.merchant_url` (scrubbed), `ucp.agent_profile` (scrubbed), `ucp.ap2_locked`, `ucp.active_capabilities`, `ucp.active_extensions`, `ucp.version` (if non-empty), `ucp.cache.outcome` (if non-empty) |
| `ucp.transport.call` (`SpanTransportCall`) | `StartTransportCall` / `OnTransportCall` | `ucp.role` (`client` \| `server` \| `bridge` \| `host`), `ucp.transport` (`rest` \| `mcp` \| `a2a` \| `connect` \| `grpc` \| `embedded`), `ucp.operation`, `ucp.status_code`, `ucp.recoverable_decline`, `ucp.decline_code`, `ucp.identity_linked`, `ucp.version` (if non-empty), `ucp.cache.outcome` (if non-empty), `ucp.auth_outcome` (if non-empty, bounded: `none` \| `authenticated` \| `missing_token` \| `invalid_token` \| `expired_token` \| `insufficient_scope` \| `other`), `ucp.request_id` (span-only, omitted from metrics, validated `^[A-Za-z0-9._-]{1,128}$`) |
| `ucp.webhook.deliver` (`SpanWebhookDeliver`) | `StartWebhook` / `OnWebhook` | `ucp.webhook.direction`, `ucp.webhook.event_id`, `ucp.webhook.event_type`, `ucp.webhook.attempt`, `ucp.status_code`, `ucp.request_id` (span-only, omitted from metrics, validated `^[A-Za-z0-9._-]{1,128}$`) |
| `ucp.ap2bridge.complete` (`SpanAP2Bridge`) | `StartAP2Bridge` / `OnAP2Bridge` | `ucp.operation`, `ucp.mode`, `ucp.outcome`, `ucp.reason` (bounded) |
| `ucp.payment.action` (`SpanPaymentAction`) | `StartPaymentAction` / `OnPaymentAction` | `ucp.payment.action_type` (`device_data_collection` \| `three_ds_challenge` \| `other`), `ucp.payment.lifecycle_event` (`action.emitted` \| `action.ready` \| `action.done` \| `action.error` \| `action.reconciled` \| `action.fallback_continue_url` \| `other`), `ucp.payment.diagnostic_code` (`""` \| `action_unavailable` \| `action_expired` \| `action_failed` \| `origin_rejected` \| `version_mismatch` \| `timeout` \| `other`), `ucp.outcome` (`success` \| `failure` \| `fallback` \| `other`), `url.full` (span-only, scrubbed via `discovery.ScrubURLForTelemetry`) |

**Metrics**:

| Metric Name (`Const`) | Instrument | Unit | Attributes |
| --- | --- | --- | --- |
| `ucp.discovery.requests` (`MetricDiscoveryRequests`) | `Int64Counter` | `{request}` | `ucp.cache.outcome` (`hit`, `revalidated`, `miss`, `negative_hit`, `error`, `other`) |
| `ucp.discovery.cache_hits` (`MetricDiscoveryCacheHits`) | `Int64Counter` | `{hit}` | `ucp.revalidated` |
| `ucp.client.duration` (`MetricClientDuration`) | `Float64Histogram` | `s` | `ucp.transport` (`rest`, `mcp`, `a2a`, `connect`, `grpc`, `embedded`), `ucp.operation`, `ucp.recoverable_decline`, `ucp.status_code`, `ucp.version`, `ucp.identity_linked`, `ucp.auth_outcome` (if non-empty: `none`, `authenticated`, `missing_token`, `invalid_token`, `expired_token`, `insufficient_scope`, `other`) |
| `ucp.server.duration` (`MetricServerDuration`) | `Float64Histogram` | `s` | `ucp.transport` (`rest`, `mcp`, `a2a`, `connect`, `grpc`, `embedded`), `ucp.operation`, `ucp.recoverable_decline`, `ucp.status_code`, `ucp.version`, `ucp.identity_linked`, `ucp.auth_outcome` (if non-empty: `none`, `authenticated`, `missing_token`, `invalid_token`, `expired_token`, `insufficient_scope`, `other`) |
| `ucp.webhook.deliveries` (`MetricWebhookDeliveries`) | `Int64Counter` | `{delivery}` | `ucp.webhook.direction`, `ucp.webhook.event_type` (`order.created`, `order.updated`, `order.fulfilled`, `order.canceled`, `order.refunded`, `other`), `ucp.outcome` (`success` \| `failure`), `ucp.status_code` |
| `ucp.signature.rejections` (`MetricSignatureRejections`) | `Int64Counter` | `{rejection}` | `ucp.reject.reason` (bounded RFC 9421 / HTTP / MCP rejection code) |
| `ucp.mcp.sessions` (`MetricMCPSessions`) | `Int64Counter` | `{event}` | `ucp.mcp.event` (`created`, `touched`, `validated`, `deleted`, `expired`, `rejected`, `not_found`, `unauthorized`, `hijacked`, `other`) |
| `ucp.ap2bridge.completions` (`MetricAP2BridgeCompletions`) | `Int64Counter` | `{completion}` | `ucp.outcome` (`success`, `failure`, `error`, `other`), `ucp.reason` (bounded AP2 error code including `mandate_required`, `agent_missing_key`, `mandate_invalid_signature`, `mandate_expired`, `mandate_scope_mismatch`, `merchant_authorization_invalid`, `merchant_authorization_missing`) |
| `ucp.payment.actions` (`MetricPaymentActions`) | `Int64Counter` | `{action}` | `ucp.payment.action_type`, `ucp.payment.lifecycle_event`, `ucp.payment.diagnostic_code`, `ucp.outcome` |

For full end-to-end OpenTelemetry SDK verification tests (using `tracetest.InMemoryExporter` and `sdkmetric.ManualReader`), see [examples/otel_sdk_test.go](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/otel_sdk_test.go).

---

## Links

- [Repository](https://github.com/abcubed3/ucp-ap2-go)
- [OpenTelemetry SDK Integration Tests](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/otel_sdk_test.go)
- [Changelog](https://github.com/abcubed3/ucp-ap2-go/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md)
- [Issue Tracker](https://github.com/abcubed3/ucp-ap2-go/issues)
