# otel — OpenTelemetry Adapters for `ucp-ap2-go`

[![Go Reference](https://pkg.go.dev/badge/github.com/abcubed3/ucp-ap2-go/otel.svg)](https://pkg.go.dev/github.com/abcubed3/ucp-ap2-go/otel)

OpenTelemetry tracing, metrics, and W3C Trace Context propagation adapters for `ap2/telemetry` (`otel/ap2otel`) and `ucp/telemetry` (`otel/ucpotel`).

## Install

`otel` is released in **lockstep semver** with `ucp`:

```sh
go get github.com/abcubed3/ucp-ap2-go/otel@v0.2.0
```

## Zero-`otel/sdk` Dependency Guarantee

* `github.com/abcubed3/ucp-ap2-go/otel` imports **only OpenTelemetry API packages** (`go.opentelemetry.io/otel`, `go.opentelemetry.io/otel/trace`, `go.opentelemetry.io/otel/metric`, `go.opentelemetry.io/otel/propagation`, `attribute`, `codes`).
* It **never** imports or requires `go.opentelemetry.io/otel/sdk` or `go.opentelemetry.io/otel/sdk/metric` in consumer builds, letting your application supply any SDK or collector pipeline via `WithTracerProvider` and `WithMeterProvider` (or global OpenTelemetry providers).

---

## Active Span Parenting & W3C Propagation

Both `ap2otel.NewObserver` (implementing `ap2/telemetry.SpanObserver`, `RoleObserver`, and `Observer`) and `ucpotel.NewHook` (implementing `ucp/telemetry.SpanHook`, `PropagationHook`, `EventHook`, `PaymentActionHook`, and `Hook`) start real active spans in `context.Context` *before* operations run and close them in the returned callback:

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
		ap2otel.WithInstrumentationVersion("0.2.0"),
	)

	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
		ucpotel.WithPropagator(propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		)),
		ucpotel.WithInstrumentationVersion("0.2.0"),
	)

	fetcher := discovery.NewFetcher(discovery.WithTelemetryHook(ucpHook))
	_ = transport.WithProfileFetcher(fetcher)
	_ = transport.WithTelemetryHook(ucpHook)
	_ = ap2bridge.CheckoutMiddlewareConfig{
		Telemetry:     ucpHook,
		VerifyOptions: verify.ChainVerifyOptions{Observer: ap2Obs},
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

**Spans**:

| Span Name (`Const`) | Lifecycle Method | Attributes |
| --- | --- | --- |
| `ap2.verify.chain` (`SpanVerifyChain`) | `StartVerify` / `OnVerify` | `ap2.mode` (`direct` \| `autonomous` \| `other`), `ap2.outcome` (`success` \| `failure` \| `other`), `ap2.error_code`, `ap2.vct`, `ap2.chain_depth` (`0..10`), `ap2.hash_mode` (`sd_hash` \| `issuer_jwt_hash` \| `none` \| `other`), `ap2.sd_alg` (`sha-256` \| `sha-384` \| `sha-512` \| `other`), `ap2.receipt.status` (`Success` \| `Error` \| `other`) |
| `ap2.role.operation` (`SpanRoleOperation`) | `StartRoleOp` | `ap2.role` (`shopping_agent` \| `credential_provider` \| `merchant_payment_processor` \| `openid4vp_dpc` \| `dispute_auditor` \| `other`), `ap2.operation`, `ap2.vct`, `ap2.chain_depth`, `ap2.hash_mode`, `ap2.sd_alg`, `ap2.receipt.status`, `ap2.outcome`, `ap2.error_code` |

**Metrics**:

| Metric Name (`Const`) | Instrument | Unit | Attributes |
| --- | --- | --- | --- |
| `ap2.verify.total` (`MetricVerifyTotal`) | `Int64Counter` | `{verification}` | `ap2.mode`, `ap2.outcome`, `ap2.error_code`, `ap2.vct`, `ap2.chain_depth`, `ap2.hash_mode`, `ap2.sd_alg`, `ap2.receipt.status` |
| `ap2.verify.duration` (`MetricVerifyDuration`) | `Float64Histogram` | `s` | `ap2.mode`, `ap2.outcome`, `ap2.error_code`, `ap2.vct`, `ap2.chain_depth`, `ap2.hash_mode`, `ap2.sd_alg`, `ap2.receipt.status` |
| `ap2.role.operations` (`MetricRoleOperations`) | `Int64Counter` | `{operation}` | `ap2.role`, `ap2.operation`, `ap2.vct`, `ap2.chain_depth`, `ap2.hash_mode`, `ap2.sd_alg`, `ap2.receipt.status`, `ap2.outcome`, `ap2.error_code` |
| `ap2.role.duration` (`MetricRoleDuration`) | `Float64Histogram` | `s` | `ap2.role`, `ap2.operation`, `ap2.vct`, `ap2.chain_depth`, `ap2.hash_mode`, `ap2.sd_alg`, `ap2.receipt.status`, `ap2.outcome`, `ap2.error_code` |

Bounded `ap2.error_code` values: `""`, `alg_disallowed`, `crit_unsupported`, `cnf_key_mismatch`, `signature_invalid`, `expired`, `not_yet_valid`, `missing_checkout_binding`, `checkout_digest_mismatch`, `payment_binding_mismatch`, `budget_exceeded`, `merchant_disallowed`, `instrument_disallowed`, `disclosure_tampered`, `human_approval_required`, `unresolved_constraint`, `invalid_credential`, `invalid_mandate`, `mandates_not_supported`, `preset_claim_mismatch`, `recurrence_exceeded`, `double_spend_blocked`, `transaction_data_mismatch`, `dispute_step_failed`, `verification_error`, `other`.
Bounded `ap2.vct` values: `""`, `mandate.checkout.1`, `mandate.checkout.open.1`, `mandate.payment.1`, `mandate.payment.open.1`, `com.emvco.dpc`, `other`.
Bounded `ap2.operation` values: `sign_closed_checkout`, `sign_closed_payment`, `record_checkout_receipt`, `record_payment_receipt`, `issue_payment_credential`, `verify_and_settle_payment`, `verify_dpc_delegation`, `verify_dispute`, `other`.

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
| `ucp.payment.action` (`SpanPaymentAction`) | `StartPaymentAction` / `OnPaymentAction` | `ucp.payment.action_type` (`device_data_collection` \| `three_ds_challenge` \| `other`), `ucp.payment.lifecycle_event` (`action.emitted` \| `action.ready` \| `action.done` \| `action.error` \| `action.reconciled` \| `action.fallback_continue_url` \| `other`), `ucp.payment.diagnostic_code` (`""` \| `action_unavailable` \| `action_expired` \| `action_failed` \| `origin_rejected` \| `version_mismatch` \| `timeout` \| `other`), `ucp.outcome` (`success` \| `failure` \| `fallback` \| `other`), `url.full` (span-only, scrubbed via `discovery.ScrubURLForTelemetry`) |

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
