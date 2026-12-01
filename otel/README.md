# otel — OpenTelemetry Adapters for `ucp-ap2-go`

[![Go Reference](https://pkg.go.dev/badge/github.com/abcubed3/ucp-ap2-go/otel.svg)](https://pkg.go.dev/github.com/abcubed3/ucp-ap2-go/otel)

OpenTelemetry tracing, metrics, and W3C Trace Context propagation adapters for `ap2/telemetry` (`otel/ap2otel`) and `ucp/telemetry` (`otel/ucpotel`).

## Install

`otel` is released in **lockstep semver** with `ucp`:

```sh
go get github.com/abcubed3/ucp-ap2-go/otel@v0.1.0
```

## Zero-`otel/sdk` Dependency Guarantee

* `github.com/abcubed3/ucp-ap2-go/otel` imports **only OpenTelemetry API packages** (`go.opentelemetry.io/otel`, `go.opentelemetry.io/otel/trace`, `go.opentelemetry.io/otel/metric`, `go.opentelemetry.io/otel/propagation`, `attribute`, `codes`).
* It **never** imports or requires `go.opentelemetry.io/otel/sdk` or `go.opentelemetry.io/otel/sdk/metric` in consumer builds, letting your application supply any SDK or collector pipeline via `WithTracerProvider` and `WithMeterProvider` (or global OpenTelemetry providers).

---

## Active Span Parenting & W3C Propagation

Both `ap2otel.NewObserver` (implementing `ap2/telemetry.SpanObserver` and `Observer`) and `ucpotel.NewHook` (implementing `ucp/telemetry.SpanHook`, `PropagationHook`, `EventHook`, and `Hook`) start real active spans in `context.Context` *before* operations run and close them in the returned callback:

* **Active Parenting:** Child operations—such as `UCP-Agent` discovery fetches, capability negotiation, `ap2.verify.chain`, KMS `crypto.Signer.Sign`, reverse-proxy upstream `http.RoundTripper` calls, and webhook deliveries—automatically nest under the active parent transport span.
* **W3C Context Propagation:** `ucpotel.NewHook` implements `PropagationHook` (`ExtractHTTP`, `InjectHTTP`, `ExtractMeta`, `InjectMeta`), extracting and injecting W3C `traceparent` and `tracestate` across both HTTP headers (`rest`, `mcp`, `proxy`, `discovery`, `webhooks`) and MCP JSON-RPC `params._meta` maps. When `WithPropagator` is omitted, `NewHook` defaults deterministically to `propagation.TraceContext{}` rather than reading global propagator state.
* **URL Hygiene:** `ucpotel` scrubs URL `userinfo` credentials and truncates untrusted URLs at `512` bytes via `discovery.ScrubURLForTelemetry` before recording `ucp.base_url`, `ucp.merchant_url`, or `ucp.agent_profile`.

### Quick Wiring Example

```go
package main

import (
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

func wireObservability(tp *sdktrace.TracerProvider, mp *sdkmetric.MeterProvider) {
	ap2Obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithInstrumentationVersion("0.1.0"),
	)

	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
		ucpotel.WithPropagator(propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		)),
		ucpotel.WithInstrumentationVersion("0.1.0"),
	)

	fetcher := discovery.NewFetcher(discovery.WithTelemetryHook(ucpHook))
	_ = transport.WithProfileFetcher(fetcher)
	_ = transport.WithTelemetryHook(ucpHook)
	_ = ap2bridge.CheckoutMiddlewareConfig{
		Telemetry:     ucpHook,
		VerifyOptions: verify.VerifyOptions{Observer: ap2Obs},
	}
}
```

### Configuration Options

Both `ap2otel` and `ucpotel` provide:
* `WithTracerProvider(trace.TracerProvider)`
* `WithMeterProvider(metric.MeterProvider)`
* `WithInstrumentationName(string)` (defaults to `"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"` or `"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"`)
* `WithInstrumentationVersion(string)`
* `WithClock(func() time.Time)` (used for both `tracer.Start` and `span.End` timestamps, compatible with `testing/synctest`)

Additionally, `ucpotel` provides:
* `WithPropagator(propagation.TextMapPropagator)` (defaults to `propagation.TraceContext{}`)

---

## Emitted Spans & Metrics Reference

### `otel/ap2otel`

**Spans** (`ap2otel.SpanVerifyChain`):

| Span Name | Lifecycle Method | Attributes |
| --- | --- | --- |
| `ap2.verify.chain` | `StartVerify` / `OnVerify` | `ap2.mode` (`direct` \| `autonomous`), `ap2.outcome` (`success` \| `failure`), `ap2.error_code` (bounded) |

**Metrics**:

| Metric Name (`Const`) | Instrument | Unit | Attributes |
| --- | --- | --- | --- |
| `ap2.verify.total` (`MetricVerifyTotal`) | `Int64Counter` | `{verification}` | `ap2.mode`, `ap2.outcome`, `ap2.error_code` |
| `ap2.verify.duration` (`MetricVerifyDuration`) | `Float64Histogram` | `s` | `ap2.mode`, `ap2.outcome`, `ap2.error_code` |

Bounded `ap2.error_code` values: `""`, `alg_disallowed`, `crit_unsupported`, `cnf_key_mismatch`, `signature_invalid`, `expired`, `not_yet_valid`, `missing_checkout_binding`, `checkout_digest_mismatch`, `payment_binding_mismatch`, `budget_exceeded`, `merchant_disallowed`, `instrument_disallowed`, `disclosure_tampered`, `human_approval_required`, `verification_error`, `other`.

---

### `otel/ucpotel`

**Spans**:

| Span Name (`Const`) | Lifecycle Method | Attributes |
| --- | --- | --- |
| `ucp.discovery.fetch` (`SpanDiscoveryFetch`) | `StartDiscovery` / `OnDiscovery` | `ucp.base_url` (scrubbed), `ucp.cache_hit`, `ucp.revalidated`, `ucp.cache.outcome`, `ucp.status_code`, `ucp.version` (if non-empty) |
| `ucp.negotiate.intersect` (`SpanNegotiateIntersect`) | `StartNegotiate` / `OnNegotiate` | `ucp.merchant_url` (scrubbed), `ucp.agent_profile` (scrubbed), `ucp.ap2_locked`, `ucp.active_capabilities`, `ucp.active_extensions`, `ucp.version` (if non-empty), `ucp.cache.outcome` (if non-empty) |
| `ucp.transport.call` (`SpanTransportCall`) | `StartTransportCall` / `OnTransportCall` | `ucp.role` (`client` \| `server`), `ucp.transport`, `ucp.operation`, `ucp.status_code`, `ucp.recoverable_decline`, `ucp.decline_code`, `ucp.version` (if non-empty), `ucp.cache.outcome` (if non-empty) |
| `ucp.webhook.deliver` (`SpanWebhookDeliver`) | `StartWebhook` / `OnWebhook` | `ucp.webhook.direction`, `ucp.webhook.event_id`, `ucp.webhook.event_type`, `ucp.webhook.attempt`, `ucp.status_code` |
| `ucp.ap2bridge.complete` (`SpanAP2Bridge`) | `StartAP2Bridge` / `OnAP2Bridge` | `ucp.operation`, `ucp.mode`, `ucp.outcome`, `ucp.reason` (bounded) |

**Metrics**:

| Metric Name (`Const`) | Instrument | Unit | Attributes |
| --- | --- | --- | --- |
| `ucp.discovery.requests` (`MetricDiscoveryRequests`) | `Int64Counter` | `{request}` | `ucp.cache.outcome` (`hit`, `revalidated`, `miss`, `negative_hit`, `error`, `other`) |
| `ucp.discovery.cache_hits` (`MetricDiscoveryCacheHits`) | `Int64Counter` | `{hit}` | `ucp.revalidated` |
| `ucp.client.duration` (`MetricClientDuration`) | `Float64Histogram` | `s` | `ucp.transport`, `ucp.operation`, `ucp.recoverable_decline`, `ucp.status_code`, `ucp.version` |
| `ucp.server.duration` (`MetricServerDuration`) | `Float64Histogram` | `s` | `ucp.transport`, `ucp.operation`, `ucp.recoverable_decline`, `ucp.status_code`, `ucp.version` |
| `ucp.webhook.deliveries` (`MetricWebhookDeliveries`) | `Int64Counter` | `{delivery}` | `ucp.webhook.direction`, `ucp.webhook.event_type` (`order.created`, `order.updated`, `order.fulfilled`, `order.canceled`, `order.refunded`, `other`), `ucp.outcome` (`success` \| `failure`), `ucp.status_code` |
| `ucp.signature.rejections` (`MetricSignatureRejections`) | `Int64Counter` | `{rejection}` | `ucp.reject.reason` (bounded RFC 9421 / HTTP / MCP rejection code) |
| `ucp.mcp.sessions` (`MetricMCPSessions`) | `Int64Counter` | `{event}` | `ucp.mcp.event` (`created`, `touched`, `validated`, `deleted`, `expired`, `rejected`, `not_found`, `unauthorized`, `hijacked`, `other`) |
| `ucp.ap2bridge.completions` (`MetricAP2BridgeCompletions`) | `Int64Counter` | `{completion}` | `ucp.outcome` (`success`, `failure`, `error`, `other`), `ucp.reason` (bounded AP2 verify/bridge error code) |

For full end-to-end OpenTelemetry SDK verification tests (using `tracetest.InMemoryExporter` and `sdkmetric.ManualReader`), see [../examples/otel_sdk_test.go](../examples/otel_sdk_test.go).
