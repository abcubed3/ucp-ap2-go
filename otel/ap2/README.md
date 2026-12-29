# ap2.abcubed3.dev/otel — OpenTelemetry Adapter for AP2

[![Go Reference](https://pkg.go.dev/badge/ap2.abcubed3.dev/otel.svg)](https://pkg.go.dev/ap2.abcubed3.dev/otel)

OpenTelemetry tracing and metrics adapter (`package ap2otel`) for `ap2.abcubed3.dev/telemetry`.

## Install

`ap2.abcubed3.dev/otel` is released in **lockstep semver** with `ap2` (tag prefix `otel/ap2/v0.x.y`):

```sh
go get ap2.abcubed3.dev/otel@v0.3.0
```

## Zero-`otel/sdk` and Zero-`ucp` Guarantees

* `ap2.abcubed3.dev/otel` imports **only** `ap2.abcubed3.dev` and OpenTelemetry API packages (`go.opentelemetry.io/otel`, `go.opentelemetry.io/otel/trace`, `go.opentelemetry.io/otel/metric`, `attribute`, `codes`).
* It **never** imports or requires `ucp.abcubed3.dev`, `github.com/modelcontextprotocol/go-sdk`, or `go.opentelemetry.io/otel/sdk`. Standalone AP2 consumers can instrument mandates, verification, and role operations without pulling UCP or an OpenTelemetry SDK into their build.

---

## Active Span Parenting

`ap2otel.NewObserver` implements `ap2/telemetry.SpanObserver`, `RoleObserver`, and `Observer`, starting active spans in `context.Context` *before* operations run and closing them in the returned callback.

### Quick Wiring Example

```go
package main

import (
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	ap2otel "ap2.abcubed3.dev/otel"
	"ap2.abcubed3.dev/verify"
)

func wireAP2Observability(tp *sdktrace.TracerProvider, mp *sdkmetric.MeterProvider) verify.ChainVerifyOptions {
	ap2Obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithInstrumentationVersion("0.3.0"),
	)
	return verify.ChainVerifyOptions{Observer: ap2Obs}
}
```

### Configuration Options

* `WithTracerProvider(trace.TracerProvider)`
* `WithMeterProvider(metric.MeterProvider)`
* `WithInstrumentationName(string)` (defaults to `"ap2.abcubed3.dev/otel"`)
* `WithInstrumentationVersion(string)`
* `WithClock(func() time.Time)` (used for both `tracer.Start` and `span.End` timestamps, compatible with `testing/synctest`)

---

## Emitted Spans & Metrics Reference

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

For full end-to-end OpenTelemetry SDK verification tests (using `tracetest.InMemoryExporter` and `sdkmetric.ManualReader`), see [examples/otel_sdk_test.go](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/otel_sdk_test.go).

---

## Links

- [Repository](https://github.com/abcubed3/ucp-ap2-go)
- [OpenTelemetry SDK Integration Tests](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/otel_sdk_test.go)
- [Changelog](https://github.com/abcubed3/ucp-ap2-go/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md)
- [Issue Tracker](https://github.com/abcubed3/ucp-ap2-go/issues)
