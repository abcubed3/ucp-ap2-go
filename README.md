# ucp-ap2-go

Pure Go implementation of the **Universal Commerce Protocol (UCP `2026-08-25`)** and **Agent Payments Protocol (AP2 `v0.2`)**.

## Overview

`ucp-ap2-go` separates core protocol SDKs, the UCP/AP2 bridge, OpenTelemetry instrumentation, and runnable examples into five isolated Go modules inside a single `go.work` workspace:

| Module | Import Path | Purpose | Dependencies |
| --- | --- | --- | --- |
| `./ap2` | `github.com/abcubed3/ucp-ap2-go/ap2` | AP2 `v0.2` Open/Closed Mandates, RFC 9901 SD-JWT/KB-JWT (`ES256`, `EdDSA`), RFC 8785 JCS, stateless chain verification, signed Checkout/Payment Receipts, A2A `DataPart` envelopes, and `telemetry.Observer` | Zero external `require` directives (stdlib only) |
| `./ucp` | `github.com/abcubed3/ucp-ap2-go/ucp` | UCP `2026-08-25` generated schema models (`ucpgen`), SSRF-hardened `/.well-known/ucp` discovery with ETag/TTL LRU cache, multi-parent capability negotiation, RFC 9421/9530/8941 signing, REST & MCP Streamable HTTP transports, `a2a`/`embedded` extension contracts, Order Lifecycle webhooks, `telemetry.Hook`, and `ucpcheck` | Zero external `require` directives (stdlib only) |
| `./ap2bridge` | `github.com/abcubed3/ucp-ap2-go/ap2bridge` | Bridges UCP `dev.ucp.common.payment.ap2_mandate` checkouts (`ap2.merchant_authorization` detached JWS, session security lock, completion verification, anti-replay `RedemptionGuard` / redemption hook, signed AP2 receipts) | `ap2` and `ucp` only (zero external `require` directives) |
| `./otel` | `github.com/abcubed3/ucp-ap2-go/otel` | OpenTelemetry adapters (`ap2otel`, `ucpotel`) implementing `ap2/telemetry.Observer` and `ucp/telemetry.Hook` | `ap2`, `ucp`, and `go.opentelemetry.io/otel` (`trace` & `metric` APIs; `sdk` in `otel` tests) |
| `./examples` | `github.com/abcubed3/ucp-ap2-go/examples` | End-to-end runnable examples for standalone AP2 delegation, UCP merchant server, and autonomous shopping agent | Workspace modules (`ap2`, `ucp`, `ap2bridge`, `otel`), plus `otel/sdk` only for runnable demo providers and E2E verification |

## Architecture & Guarantees

* **Strict Dependency Isolation:** Core library modules (`ap2`, `ucp`, and `ap2bridge`) have zero external runtime dependencies (`ap2/go.mod` and `ucp/go.mod` contain zero `require` directives, `ap2bridge/go.mod` requires only `ap2` and `ucp`, and `./ap2/...` imports zero `ucp` packages so AP2 callers can verify mandates independently across A2A, MCP, or x402 flows). `otel` isolates OpenTelemetry instrumentation (`trace` and `metric` APIs, plus `sdk` in `otel` tests), and `examples` imports `otel/sdk` only for runnable demo providers and E2E verification.
* **SSRF-Hardened Discovery & Authority Binding (`ucp/discovery`):** Enforces HTTPS-only URLs without `userinfo`, rejects trailing slashes/queries/fragments on `endpoint` URLs, disables HTTP `3xx` redirects (`http.ErrUseLastResponse`), blocks non-global-unicast and special-purpose IP targets (loopback/RFC 1918/link-local/ULA/CGNAT/NAT64/Teredo/6to4) in `net.Dialer.Control`, caps bodies at `1 MiB`, verifies reverse-domain identifiers against declared `spec`/`schema` authority URLs, coalesces concurrent profile fetches via singleflight, and bounds profile caching via a 256-entry LRU with ETag/TTL revalidation.
* **Protocol Safety & Lossless Extensions (`ucp/schema`, `ucp/transport`, `ucp/negotiate`):** Preserves unknown and reverse-domain extension keys (`Extensions map[string]json.RawMessage`), retains raw wire `json.RawMessage` payloads for digest verification, enforces multi-parent extension DAGs and non-evictable `dev.ucp.common.payment.ap2_mandate` session security locks, and maps recoverable declines into PII-free `RecoverableError` values.
* **Cryptographic & Canonicalization Discipline (`ap2`, `ucp/signing`, `ap2bridge`):** Uses a single exported RFC 8785 JCS package (`ap2/jcs` with UTF-16 code-unit sorting, duplicate-key rejection, ECMAScript number formatting, and copy-safe `sync.Pool` buffers), integer minor-unit `int64` monetary values, fail-closed mandate verification and RFC 9421 required-component checks, constant-time digest comparisons, TTL-bounded fail-closed `RedemptionGuard` (`Reserve`/`Commit`/`Release`), explicit `ES256` ASN.1 DER <-> P1363 transcoding and `EdDSA` raw message signing, and deterministic injectable clocks compatible with `testing/synctest`.
* **Pure-Go Schema Codegen (`ucp/internal/cmd/ucpgen`):** Generates `ucp/schema/*_gen.go` (`SpecVersion = "2026-08-25"`) from committed JSON Schema Draft 2020-12 snapshots in `ucp/spec/schemas/` without Rust/Cargo or CGO toolchains.

## Development & Verification

Requires **Go 1.27+** 

```sh
# Regenerate UCP schema types
(cd ucp && GOWORK=off go generate ./schema/...)

# Run tests, linter, and standalone module checks across all modules
for mod in ./ap2 ./ucp ./ap2bridge ./otel ./examples; do
  (
    cd "$mod"
    go test -race ./...
    CGO_ENABLED=0 GOWORK=off go test ./...
    golangci-lint run ./...
    govulncheck ./...
  )
done
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
