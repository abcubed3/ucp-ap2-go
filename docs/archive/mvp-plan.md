> **Archived Document:** This file preserves the initial MVP design and implementation plan for historical context. Some module paths and details (such as the former standalone `ap2bridge` module, now consolidated into `ucp/ap2bridge`) have since evolved. For the current `v0.1.0` architecture and getting-started guide, see [README.md](../../README.md) and [docs/architecture.md](../architecture.md).

---

# Design & Implementation Plan: `ucp-ap2-go` — Pure-Go SDKs for UCP & AP2

## 1. Problem Statement, Goals & Non-Goals

### 1.1 Problem Statement

Go backend services, AI agent runtimes, merchant storefronts, and payment gateways integrating agentic commerce face two protocol gaps:

1. **Merchant Discovery & Multi-Transport Commerce:** The [Universal Commerce Protocol (UCP `2026-08-25`)](https://ucp.dev/2026-08-25/specification/overview/) defines capability discovery (`/.well-known/ucp`), reverse-domain authority verification, server-selected capability intersection, HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)), and dual REST and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/specification/2025-06-18) bindings (plus extension points for A2A and Embedded Checkout handoffs). Today, Go developers lack generated domain models and conformant client/server transports for UCP `2026-08-25`.
2. **Cryptographic User Intent, Delegated Authorization & Receipts:** The [Agent Payments Protocol (AP2 `v0.2`)](https://ap2-protocol.org/ap2/specification/) requires Selective Disclosure JWT Verifiable Digital Credentials ([RFC 9901 SD-JWT](https://www.rfc-editor.org/rfc/rfc9901)), [RFC 8785 JSON Canonicalization Scheme (JCS)](https://www.rfc-editor.org/rfc/rfc8785) digests, and non-repudiable Checkout/Payment Receipts to bind Open and Closed Mandates across human-present and delegated autonomous flows. Existing Go services must assemble JCS canonicalization, SD-JWT selective disclosure, `cnf` key-binding checks, A2A message envelopes, and UCP session security locks manually, creating interoperability defects and signature-verification bugs.

### 1.2 Goals

Build a pure-Go multi-module workspace (`go.work`) under `github.com/abcubed3/ucp-ap2-go` with clean module boundaries:

1. **`ap2` (`github.com/abcubed3/ucp-ap2-go/ap2`):** Standalone stdlib-only Go SDK for [AP2 `v0.2`](https://ap2-protocol.org/ap2/specification/), providing Open and Closed Checkout/Payment Mandate builders, RFC 9901 SD-JWT creation and selective disclosure, RFC 8785 JCS canonicalization with pooled scratch buffers, pure stateless cryptographic chain verification (`ap2/verify`), signed Checkout and Payment Receipts (`ap2/receipt`), [A2A](https://a2a-protocol.org/) `DataPart` embedding helpers (`ap2/a2a`), and a lightweight telemetry observer interface (`ap2/telemetry`).
2. **`ucp` (`github.com/abcubed3/ucp-ap2-go/ucp`):** Standalone Go SDK for [UCP `2026-08-25`](https://ucp.dev/2026-08-25/specification/overview/), providing Go-generated domain structs (`Catalog`, `Location`, `Cart`, `Checkout`, `Fulfillment`, `Discounts`, `Loyalty`, `Order`, `RiskSignals`) from committed `2026-08-25` JSON Schema snapshots, SSRF-hardened `/.well-known/ucp` discovery with bounded ETag/TTL caching, server-selects capability and multi-parent extension negotiation, RFC 9421/9530/8941 message signing, capability-scoped REST and official-SDK MCP (`github.com/modelcontextprotocol/go-sdk`) clients and server handlers, extension interfaces for `a2a` and `embedded` transports, Order Lifecycle webhooks, lightweight telemetry hooks (`ucp/telemetry`), and an in-process conformant mock merchant (`ucpcheck`).
3. **`ap2bridge` (`github.com/abcubed3/ucp-ap2-go/ap2bridge`):** Optional workspace module connecting UCP `dev.ucp.common.payment.ap2_mandate` checkouts (`ap2.merchant_authorization` detached JWS signatures, session security locks, mandate completion verification, and AP2 receipt attachment) to `ap2` without coupling `ucp/go.mod` to `ap2/go.mod`.
4. **`otel` (`github.com/abcubed3/ucp-ap2-go/otel`):** Optional OpenTelemetry companion module (`otel/ap2otel` and `otel/ucpotel`) implementing `ap2/telemetry.Observer` and `ucp/telemetry.Hook` (using OpenTelemetry `trace` and `metric` APIs, plus `sdk` in `otel` tests) so core library modules do not pull OpenTelemetry dependencies.
5. **`examples` (`github.com/abcubed3/ucp-ap2-go/examples`):** Runnable end-to-end programs demonstrating standalone AP2 autonomous delegation with A2A envelopes and receipts, a conformant UCP REST/MCP merchant server with OpenTelemetry instrumentation, and an autonomous UCP + AP2 shopping agent (importing `otel/sdk` only for runnable demo providers and E2E verification).

### 1.3 Non-Goals (MVP)

* Do **not** build a payment processor, card vault, PCI-DSS cardholder data store, or persistent multi-node transaction ledger.
* Do **not** rely on external Rust/Cargo CLIs during `go generate` or `go test`.
* Do **not** pull OpenTelemetry SDK/API packages into core library modules (`ap2`, `ucp`, `ap2bridge`); `otel` isolates OpenTelemetry instrumentation (`trace` and `metric` APIs, plus `sdk` in `otel` tests), and `examples` imports `otel/sdk` only for runnable demo providers and E2E verification.
* Do **not** couple `ap2` to `ucp`; `ap2` compiles and verifies mandates and receipts independently for non-UCP integrations (such as [A2A](https://a2a-protocol.org/), MCP, or [x402](https://www.x402.org/) flows).

---

## 2. Target Specifications & Technical Stack

| Area | Standard / Target |
| --- | --- |
| **Go Toolchain** | Go `1.27` across `go.work` and all `go.mod` files (`httptest.NewTestServer` with `testing/synctest`, `omitzero`, `iter.Seq2`, `b.Loop()`, `crypto/ecdsa`, `crypto/ed25519`, `log/slog`, `net/netip`, `sync.Pool`) |
| **UCP Specification** | `2026-08-25` release ([ucp.dev/2026-08-25/specification/overview/](https://ucp.dev/2026-08-25/specification/overview/)) |
| **AP2 Specification** | `v0.2` ([ap2-protocol.org/ap2/specification/](https://ap2-protocol.org/ap2/specification/)) |
| **Cryptographic & Wire RFCs** | [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS), [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)/[7517](https://www.rfc-editor.org/rfc/rfc7517)/[7518](https://www.rfc-editor.org/rfc/rfc7518) (JWS/JWK/JWA `ES256` & `EdDSA`), [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800) (`cnf`), [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901) (SD-JWT + `kb+jwt`), [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) (HTTP Message Signatures), [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) (`Content-Digest`), [RFC 8941](https://www.rfc-editor.org/rfc/rfc8941) (Structured Fields) |
| **Runtime Dependencies** | `ap2` is stdlib-only; `ucp` uses the official `github.com/modelcontextprotocol/go-sdk` for MCP Streamable HTTP; `ap2bridge` directly requires only `ap2` and `ucp`; optional `otel` module isolates OpenTelemetry (`go.opentelemetry.io/otel` `trace` & `metric` APIs, plus `sdk` in `otel` tests); `examples` imports `otel/sdk` only for runnable demo providers and E2E verification |
| **UCP Schema Pipeline** | Committed resolved `2026-08-25` JSON Schema Draft 2020-12 snapshots under `ucp/spec/schemas/` pinned via `ucp/spec/ucp-lock.json`, compiled into `ucp/schema/*_gen.go` by pure-Go generator `ucp/internal/cmd/ucpgen` (`go generate ./ucp/...`), with schema compliance verified in `ucp/schema/*_test.go` |
| **Supported Transports** | UCP `rest` (HTTP/JSON) and `mcp` ([MCP `2025-06-18` Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http) JSON-RPC 2.0), plus typed transport extension contracts for `a2a` ([A2A Protocol](https://a2a-protocol.org/)) and `embedded` (merchant WebView/iframe `continue_url` + JSON-RPC handoff) |

---

## 3. Proposed Architecture

### 3.1 Repository & Multi-Module Layout

The repository uses a Go workspace (`go.work`) containing five isolated Go modules so callers importing `ap2` never fetch `ucp`, callers importing `ucp` never fetch `ap2`, `ucp` adopts `github.com/modelcontextprotocol/go-sdk` for MCP transport while keeping `ap2` stdlib-only, OpenTelemetry instrumentation is isolated to `otel`, and `examples` (which imports `otel/sdk` only for runnable demo providers and E2E verification) compiles cleanly without polluting library module graphs:

```text
ucp-ap2-go/
├── go.work                           # Uses ./ap2, ./ucp, ./ap2bridge, ./otel, ./examples (go 1.27)
├── README.md
├── LICENSE
├── PLAN.md
├── .golangci.yml
├── .github/
│   └── workflows/
│       └── ci.yml
├── ap2/                              # Module: github.com/abcubed3/ucp-ap2-go/ap2 (stdlib-only)
│   ├── go.mod
│   ├── jcs/                          # Exported pure-Go RFC 8785 JCS canonicalizer with copy-safe sync.Pool buffers & key exclusion
│   ├── spec/                         # Pinned AP2 v0.2 JSON Schemas + golden test vectors
│   ├── mandate/                      # Open/Closed Checkout & Payment Mandate types + builders
│   ├── vdc/                          # RFC 9901 SD-JWT, KB-JWT, ES256/EdDSA JWS, JWK/cnf parsing
│   ├── verify/                       # Pure, stateless chain verifier (Direct & Autonomous flows)
│   ├── receipt/                      # Signed Checkout Receipt & Payment Receipt builders + verifiers
│   ├── a2a/                          # Standalone A2A DataPart mandate & receipt envelope helpers
│   └── telemetry/                    # Lightweight Observer interface for verification events
├── ucp/                              # Module: github.com/abcubed3/ucp-ap2-go/ucp (uses modelcontextprotocol/go-sdk)
│   ├── go.mod
│   ├── internal/
│   │   ├── cmd/
│   │   │   └── ucpgen/               # Pure-Go AST struct & validator generator from ucp/spec/schemas
│   │   └── schematest/               # Test-only pure-Go Draft 2020-12 validator for *_test.go
│   ├── spec/
│   │   ├── ucp-lock.json             # Upstream 2026-08-25 repo URL, commit SHA, file SHA-256 digests
│   │   └── schemas/                  # Committed resolved 2026-08-25 Draft 2020-12 JSON Schema snapshots
│   ├── schema/                       # go:generate entrypoint + *_gen.go (Catalog, Location, Cart, Checkout, Fulfillment, Discounts, Loyalty, Order, RiskSignals)
│   ├── discovery/                    # /.well-known/ucp fetcher, SSRF/URL validator, authority binder, ETag/TTL LRU cache
│   ├── negotiate/                    # Server-selects capability & multi-parent extension intersection engine
│   ├── signing/                      # RFC 8941 UCP-Agent, RFC 9421 Signatures, RFC 9530 Content-Digest, mTLS helper
│   ├── telemetry/                    # Lightweight Hook interface for discovery, negotiation, transport & webhooks
│   ├── transport/
│   │   ├── transport.go              # CatalogClient, LocationClient, CartClient, CheckoutClient, MerchantService
│   │   ├── extension.go              # TransportBinding registry + A2A and Embedded Checkout extension interfaces
│   │   ├── interceptor.go            # Shared server negotiation, AP2 session lock, PII-free error & telemetry wrapper
│   │   ├── rest/                     # REST client + net/http merchant handler
│   │   └── mcp/                      # MCP Streamable HTTP client & server backed by modelcontextprotocol/go-sdk
│   ├── webhooks/                     # Order lifecycle webhook sender/receiver, RFC 9421 verification, retry policy
│   └── ucpcheck/                     # In-process conformant mock merchant (REST + MCP + synctest support)
├── ap2bridge/                        # Module: github.com/abcubed3/ucp-ap2-go/ap2bridge (directly requires ap2 + ucp)
│   ├── go.mod
│   ├── doc.go                        # Package documentation and UCP/AP2 bridge overview
│   ├── checkout_auth.go              # Detached JWS merchant_authorization signing/verification using ap2/jcs top-level "ap2" stripping
│   ├── bridge.go                     # Session lock, CompleteCheckout verification, fail-closed TTL RedemptionGuard & receipt attachment/verification
│   └── ap2bridge_test.go             # Unit and concurrency tests for detached auth, session lock, redemption guard & receipts
├── otel/                             # Module: github.com/abcubed3/ucp-ap2-go/otel (requires ap2 + ucp + OpenTelemetry trace/metric APIs; SDK in tests)
│   ├── go.mod
│   ├── doc.go
│   ├── ap2otel/                      # Implements ap2/telemetry.Observer (traces + metrics)
│   ├── ucpotel/                      # Implements ucp/telemetry.Hook (traces + metrics)
│   └── otel_test.go                  # Span and metric verification tests using OTel SDK test exporters
└── examples/                         # Module: github.com/abcubed3/ucp-ap2-go/examples (workspace modules + otel/sdk for demo providers & E2E tests)
    ├── go.mod
    ├── ap2-autonomous-flow/          # Standalone Open -> Closed mandate delegation, A2A envelope, verification & receipts
    ├── ucp-merchant-server/          # Conformant Go merchant exposing /.well-known/ucp + REST/MCP + OTel + webhooks
    └── ucp-agent-checkout/           # Agent performing discovery, negotiation, discounts/loyalty cart, AP2 checkout & receipt verification
```

### 3.2 End-to-End Component Data Flow

```mermaid
sequenceDiagram
    participant User
    participant Agent as Go Agent (ucp + ap2)
    participant Merchant as Go Merchant (ucp + ap2bridge)
    participant MPP as Payment ProcessorStub (ap2/receipt)

    User->>Agent: Sign Open Checkout & Open Payment Mandates (delegating agent cnf JWK)
    Agent->>Merchant: GET /.well-known/ucp (ucp/discovery + ETag/TTL cache)
    Merchant-->>Agent: Merchant Profile (capabilities, discounts/loyalty, signing_keys, REST/MCP/A2A/Embedded bindings)
    Agent->>Merchant: CreateCart / CreateCheckout (Discounts/Loyalty) + UCP-Agent + RFC 9421 Signature
    Merchant->>Merchant: ucp/negotiate intersects capabilities; locks dev.ucp.common.payment.ap2_mandate
    Merchant->>Merchant: ap2bridge.SignCheckout computes detached JWS over JCS(checkout without "ap2")
    Merchant-->>Agent: Checkout response (raw wire JSON + ap2.merchant_authorization)
    Agent->>Agent: ap2bridge.VerifyMerchantAuthorization + ap2/vdc sign Closed Checkout & Closed Payment Mandates
    Agent->>Merchant: CompleteCheckout (Closed Mandates + Open Mandate chain + KB-JWT)
    Merchant->>Merchant: Enforce AP2 session lock -> ap2/verify.VerifyAutonomous -> RecordRedemption hook
    Merchant->>MPP: Submit verified Payment Mandate -> issue signed PaymentReceipt (ap2/receipt)
    Merchant->>Merchant: Issue signed CheckoutReceipt (ap2/receipt) bound to CheckoutMandateHash
    Merchant-->>Agent: Completed Checkout + Order + signed CheckoutReceipt & PaymentReceipt
    Merchant->>Agent: POST Order Lifecycle Webhook (RFC 9421 Signature + Content-Digest)
    Agent-->>Merchant: HTTP 200 OK structured webhook acknowledgment
```

### 3.3 Ecosystem & Transport Integration Boundaries

* **Capability-Aligned Client Interfaces (`ucp/transport`):** Because UCP capabilities are independently optional per merchant, `ucp/transport` exposes narrow `CatalogClient`, `LocationClient`, `CartClient`, and `CheckoutClient` interfaces (plus a composite `CommerceClient` embedding core shopping capabilities) rather than forcing callers to implement unsupported capabilities.
* **Symmetric Server Validation (`ucp/transport`):** Merchant protocol invariants—`UCP-Agent` profile parsing, capability and multi-parent extension negotiation, AP2 session lock enforcement, telemetry hook emission, and PII-free recoverable payment decline formatting—live in `ServiceWrapper` (`ucp/transport/interceptor.go`), shared identically by `ucp/transport/rest` (`http.Handler`) and `ucp/transport/mcp` (Streamable HTTP JSON-RPC 2.0 handler).
* **`a2a` & `embedded` Transport Extension Contracts (`ucp/transport/extension.go`, `ap2/a2a`):** UCP profiles can declare `rest`, `mcp`, `a2a`, and `embedded` (browser/WebView checkout handoff driven by `continue_url` and JSON-RPC `postMessage` frames) transport bindings. `ucp/transport` parses all four binding descriptors and exposes `TransportAdapter` / `EmbeddedHandoffDescriptor` extension contracts, while `ap2/a2a` provides standalone A2A `DataPart` mandate and receipt serialization helpers.
* **Headless `continue_url` Boundary:** `ucp/transport` validates any returned `continue_url` (`https` scheme, no `userinfo`) and surfaces it via a typed `ContinueURL` / `EmbeddedHandoffDescriptor` field without launching browsers.
* **Decoupled Symmetric Telemetry (`ap2/telemetry`, `ucp/telemetry`, `otel`):** `ap2` and `ucp` each define narrow, zero-dependency observer interfaces (`ap2/telemetry.Observer` and `ucp/telemetry.Hook`) with separate adapters in `otel/ap2otel` and `otel/ucpotel` so standalone `ap2` users and `ucp` users both get OpenTelemetry spans and metrics without cross-coupling `ap2` to `ucp`.

---

## 4. Architecture & Implementation Rules

All modules and packages across the workspace must enforce the following rules:

1. **Strict Discovery, SSRF Protection, Authority Binding & Bounded Caching (`ucp/discovery`):**
   * Enforce `https` on all profile, schema, `continue_url`, and `endpoint` URLs; strictly **reject** any `endpoint` URL with a trailing slash, `userinfo` (`user:pass@`), query string, or fragment, and disable HTTP `3xx` redirects (`http.ErrUseLastResponse`).
   * Enforce a default `net.Dialer.Control` hook rejecting all non-global-unicast and special-purpose `netip.Addr` targets—including loopback, private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`), unique-local (`fc00::/7`), CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, documentation/benchmarking, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), and 6to4 (`2002::/16`)—and preserve `SSRFDialControl` on custom `*http.Client` instances that omit an explicit `DialContext` (with `WithAllowPrivateNetworks(true)` restricted to local `ucpcheck` testing). Configure `MaxIdleConnsPerHost: 32`, `ResponseHeaderTimeout: 10s`, cap response bodies via `io.LimitReader` (default `1 MiB`), and require per-request context deadlines.
   * Normalize hostnames (including Unicode label separators `\u3002`, `\uFF0E`, `\uFF61` and rejecting control characters) to lowercase ASCII Punycode (IDNA A-labels) before reversing hostname labels (`ucp.dev` -> `dev.ucp`), and verify exact or dot-boundary prefix matches between each capability/extension identifier and the hostname of its declared **`spec` / `schema` authority URL**—not the merchant's storefront domain.
   * Bound the built-in discovery profile cache with an explicit max-entry LRU cap (default `256` entries), per-URL singleflight request coalescing, deep-cloning outside the cache mutex, injectable `Clock` (`func() time.Time`), `ETag` / `If-None-Match` conditional revalidation (`304 Not Modified`), `Cache-Control: max-age` / `no-store` compliance (default fallback TTL `5m`), and a `WithDisableCache()` option.

2. **Protocol Error Handling & Lossless Wire Extensions (`ucp/schema`, `ucp/transport`):**
   * Decode UCP recoverable payment and fraud declines returned with HTTP `200 OK` (REST) or structured tool results (MCP) into typed `RecoverableError` values that are PII-free by construction (`Error()` omits raw merchant prose while preserving structured `Code`, `Severity`, and `Retryable` fields).
   * Generate typed structs for `Discounts` (`dev.ucp.shopping.discount`) and `Loyalty` (`dev.ucp.common.loyalty`) alongside preserving unknown and third-party reverse-domain fields losslessly via `Extensions map[string]json.RawMessage` (using single-pass JSON serialization), and retain raw wire `json.RawMessage` envelopes on checkout responses so digest verification always hashes exact wire payloads (excluding top-level `"ap2"` per spec) rather than re-marshaled Go structs.

3. **Cryptographic & Canonicalization Strictness (`ap2/jcs`, `ap2/vdc`, `ap2/verify`, `ap2/receipt`, `ucp/signing`):**
   * Keep `ap2/verify` pure and side-effect-free with an injectable `Clock` (`func() time.Time`) to evaluate timestamp validity windows (`iat`, `nbf`, `exp` with configurable non-negative clock skew) deterministically under `testing/synctest` (invoking an optional read-only `ap2/telemetry.Observer` notification on completion when non-nil without altering verification logic or holding state). Fail closed by default when `CheckoutPayload` is omitted (opt-out via `AllowMissingCheckoutPayload`) or mandate `exp` is omitted (opt-out via `AllowMissingExpiration`), enforce `kb+jwt` `iat` max-age (`DefaultMaxKeyBindingAge = 5m`), reject non-numeric `NumericDate` claims, and compare all mandate/checkout/receipt digests in constant time (`crypto/subtle.ConstantTimeCompare`).
   * Canonicalize JSON payloads strictly according to **RFC 8785 (JCS)** via the single exported `ap2/jcs` package (UTF-16 code-unit key sorting, duplicate-key rejection including excluded keys, bounded nesting depth, and ECMAScript number serialization), representing all monetary amounts in integer minor units (`int64`, zero floating-point currency math).
   * Handle `crypto.Signer` algorithm differences explicitly: for `ES256` (ECDSA P-256), hash signing inputs with SHA-256 and transcode stdlib ASN.1 DER signatures to/from fixed-width 64-byte IEEE P1363 (`R || S`) per RFC 7518 §3.4; for `EdDSA` (Ed25519), invoke `Signer.Sign(rand, rawSigningInput, crypto.Hash(0))` over unhashed ASCII signing inputs.
   * Reject `alg: "none"`, unrecognized `crit` headers, mismatched key/algorithm pairs, duplicate or stripped required SD-JWT disclosures, missing `kb+jwt` `sd_hash` bindings, tampered Checkout/Payment Receipt mandate hashes, and Autonomous Closed Mandates whose signing key fails to match the `cnf` JWK delegated directly in the user-signed Open Mandate (never trusting embedded JWKs on autonomous closed mandates).
   * In `ucp/signing`, enforce fail-closed default `RequiredComponents` (`@method`, `@authority`, `@path`, `@query` when present, and `content-digest` whenever a body or `Content-Digest` header is present), validate SFV parameters and reject duplicates, join repeated HTTP headers per RFC 9421, filter JWK resolution to `use: "sig"` (rejecting ambiguous empty `kid` across multiple keys), and reuse verified body bytes across REST, MCP, and webhook handlers without double-reading `req.Body`.

4. **Generated Schema Models (`ucp/schema`):**
   * Never hand-author or hand-edit domain types in `ucp/schema`. Emit all schema types into `ucp/schema/*_gen.go` via `ucp/internal/cmd/ucpgen` with a `// Code generated by ucpgen; DO NOT EDIT.` header, and export `const SpecVersion = "2026-08-25"`.

5. **Idiomatic Go 1.27 Ergonomics & Safe Buffer Pooling:**
   * Accept `context.Context` as the first parameter on all I/O functions, expose `iter.Seq2[T, error]` iterators with cursor-cycle detection and page caps for paginated catalog and location searches, return typed errors compatible with `errors.Is` / `errors.As`, and use `httptest.NewTestServer` inside `testing/synctest` tests.
   * Keep core packages free of third-party logging and tracing dependencies (`log/slog` plus `ap2/telemetry.Observer` and `ucp/telemetry.Hook` only).
   * Where `sync.Pool` scratch `*bytes.Buffer` instances are used in `ap2/jcs` hot paths, always reset buffers before pooling and copy the final output bytes into a newly allocated slice before returning the buffer to `sync.Pool` (zero slice aliasing across callers); verify allocations and throughput with `b.Loop()`.

---

## 5. Alternatives Considered

1. **Single Root `go.mod` vs. 5-Module `go.work` Workspace**
   * *Alternative:* Place `ap2/`, `ucp/`, `ap2bridge/`, `otel/`, and `examples/` under a single root `go.mod` to avoid multi-module tagging.
   * *Rejection Rationale:* Rejected because downstream `ap2`-only verifiers require an isolated stdlib-only module (`github.com/abcubed3/ucp-ap2-go/ap2`) decoupled from UCP `2026-08-25` churn and MCP SDK dependencies, and core library callers should not pull `go.opentelemetry.io/otel` into `go.sum`. Separating `ap2`, `ucp`, `ap2bridge`, `otel`, and `examples` enforces clean module dependency graphs while avoiding JCS canonicalizer duplication by exporting `ap2/jcs` (with top-level key exclusion) for direct reuse by `ap2bridge`, and omitting unused JCS copies from `ucp`.
2. **Official MCP Go SDK (`modelcontextprotocol/go-sdk`) + Stdlib-Only `ap2/vdc` vs. Importing `go-jose/v4`**
   * *Decision:* Adopt `github.com/modelcontextprotocol/go-sdk` directly in `ucp/transport/mcp` for full MCP `2025-06-18` Streamable HTTP compliance and interoperability (SSE streaming, session lifecycle, JSON-RPC 2.0 framing), layered with UCP-specific RFC 9421 signing/verification, SSRF controls, bounded LRU session ownership, and `_meta.ucp` propagation. Retain the hardened stdlib-only `ap2/vdc` implementation rather than adding `github.com/go-jose/go-jose/v4`, because `ap2/vdc` only requires `ES256` and `EdDSA`, is already crypto-bound (~3.1 µs JCS, ~438 µs full 4-mandate autonomous verification) and fuzz-tested, and `go-jose/v4` would still require maintaining custom RFC 9901 SD-JWT, RFC 8785 JCS, strict `crit`/duplicate-key checks, and a `jose.OpaqueSigner` DER→P1363 wrapper for KMS/HSM `crypto.Signer`s.
3. **Invoking Upstream Rust `ucp-schema` in `go generate` or Hand-Authoring Structs vs. Committed Resolved Snapshots + `ucpgen`**
   * *Alternative A:* Shell out to the upstream Rust `ucp-schema` CLI inside `//go:generate`. Rejected because `ucp-schema` outputs composed JSON Schema / OpenAPI bundles rather than Go structs and would require Cargo/Rust in contributor and CI environments.
   * *Alternative B:* Hand-author `ucp/schema` Go structs. Rejected because manual struct maintenance drifts across UCP directional visibility rules (`create` vs. `update` vs. `response`) across `Catalog`, `Location`, `Cart`, `Checkout`, `Discounts`, and `Loyalty`. Committing resolved `2026-08-25` JSON Schema snapshots under `ucp/spec/schemas/` and generating `*_gen.go` via `ucp/internal/cmd/ucpgen` avoids Cargo dependencies while preventing hand-drift.
4. **Built-In Stateful Mandate Ledger in `ap2` vs. Stateless `ap2/verify` + Optional `ap2bridge` Redemption Hook**
   * *Alternative:* Embed a stateful multi-backend `MandateLedger` inside `ap2/verify` to track `jti` nonces and cumulative Open Mandate spend reservations.
   * *Rejection Rationale:* Rejected because production merchants enforce idempotency and budget reservations inside existing transactional databases tied to order capture/rollback lifecycles. Keeping `ap2/verify` pure and exposing an optional `RecordRedemption` callback in `ap2bridge` preserves deterministic `synctest` verification without turning `ap2` into a storage framework.

---

## 6. Risks, Constraints & Mitigations

| Risk / Constraint | Impact | Mitigation |
| --- | --- | --- |
| **Custom JOSE / SD-JWT / JCS / RFC 9421 Parser Differentials** | Subtle canonicalization or ECDSA DER-vs-P1363 bugs could accept invalid signatures or reject conformant peers. | Restrict `alg` allowlists to `ES256` and `EdDSA`, validate against RFC 8785, RFC 9901, RFC 9421, and AP2 `v0.2` golden vectors, and run bounded fuzz targets (`FuzzParseVDC`, `FuzzVerifyChain`, `FuzzVerifyHTTPSignature`) in CI. |
| **Stateless `ap2/verify` Replay & Cumulative Budget Exposure** | Within a valid `iat`/`exp` window, a pure verifier alone cannot detect replayed `jti` nonces or concurrent Autonomous Closed Mandates exceeding an Open Mandate's total cap in aggregate. | Document stateful `jti` deduplication and atomic cumulative spend accounting as mandatory caller storage obligations; provide `RecordRedemption` hook and a TTL-bounded, fail-closed `RedemptionGuard` (`ErrCapacityExceeded` when full of unexpired entries, keyed by `OpenPaymentMandateHash`, with two-phase `Reserve`/`Commit`/`Release` rollback) in `ap2bridge`. |
| **SSRF, DNS Rebinding, Unbounded Cache Growth & Payload Exhaustion** | Untrusted `/.well-known/ucp` URLs could target internal/special-purpose networks, cause cache stampedes, exhaust heap via unbounded caching, or send oversized responses. | Block all non-global-unicast and special-purpose IPs (loopback/RFC 1918/link-local/ULA/CGNAT/NAT64/Teredo/6to4) in `net.Dialer.Control`, preserve SSRF controls on custom clients without `DialContext`, disable HTTP redirects, coalesce concurrent discovery fetches via singleflight, enforce `1 MiB` `io.LimitReader` caps, cap discovery cache to `256` LRU entries, and require context deadlines. |
| **AP2 Session Lock Eviction, Concurrent Idempotency & Metric Cardinality** | Evicting AP2-locked sessions enables downgrade attacks; race-prone idempotency/webhook dedup allows duplicate execution; untrusted webhook event types can explode OTel metric cardinality. | Never evict AP2-locked sessions in `ServiceWrapper` (fail closed with `ErrCapacityExceeded` / HTTP `503`), scope idempotency by agent with in-flight singleflight leasing, enforce MCP `DELETE` signatures and session ownership, serialize concurrent duplicate webhooks, and cap `ucp.webhook.event_type` metric attributes to known UCP event types (`"other"` fallback). |
| **`sync.Pool` Slice Aliasing on Digest Hot Paths** | Returning a slice backed by a pooled `bytes.Buffer` corrupts digests concurrently under load. | Copy canonicalized bytes into a freshly allocated `[]byte` before returning `*bytes.Buffer` to `sync.Pool`, and run all tests and concurrent benchmarks under `go test -race`. |
| **Digest Mismatch from Unknown / Extension JSON Fields** | Dropping unknown or `Discounts`/`Loyalty` extension keys during struct unmarshaling and re-marshaling breaks `ap2.merchant_authorization` and Closed Mandate checkout hashes. | Compute RFC 8785 JCS digests over raw wire `json.RawMessage` bytes via `ap2/jcs` (stripping only top-level `"ap2"`) and preserve unknown keys in `Extensions map[string]json.RawMessage`. |
| **Workspace Masking & Pre-Release `replace` Directives** | `go.work` can mask missing or stale `require` directives in `ap2bridge`, `otel`, and `examples`, and local `replace => ../...` directives in library `go.mod` files are ignored by downstream consumers once published. | Run CI test, lint, and `govulncheck` passes per module directory with `GOWORK=off`; before tagging a release, remove local `replace` directives from `ap2bridge/go.mod` and `otel/go.mod` and pin published semver tags for `ap2` and `ucp`. |

---

## 7. Detailed Implementation Plan

### Phase 1: Workspace Bootstrap & `ap2` Standalone SDK (Mandates, VDC, Verify, Receipts, A2A & Telemetry)

**Goal:** Initialize the 5-module `go.work` workspace, CI pipeline, and complete zero-dependency `ap2` `v0.2` mandate builders, SD-JWT selective disclosure, pooled JCS canonicalization, stateless chain verification, signed Checkout/Payment Receipts, A2A envelope helpers, and telemetry observer hooks.

#### Files (Create / Modify)

* `Create` `go.work`
* `Create` `README.md`
* `Create` `LICENSE`
* `Create` `.golangci.yml`
* `Create` `.github/workflows/ci.yml`
* `Create` `ap2/go.mod`
* `Create` `ap2/jcs/jcs.go`
* `Create` `ap2/jcs/jcs_test.go`
* `Create` `ap2/spec/lock.json`
* `Create` `ap2/spec/schemas/checkout_mandate.schema.json`
* `Create` `ap2/spec/schemas/payment_mandate.schema.json`
* `Create` `ap2/spec/schemas/receipt.schema.json`
* `Create` `ap2/spec/vectors/direct_flow.json`
* `Create` `ap2/spec/vectors/autonomous_flow.json`
* `Create` `ap2/telemetry/telemetry.go`
* `Create` `ap2/mandate/mandate.go`
* `Create` `ap2/mandate/builder.go`
* `Create` `ap2/mandate/mandate_test.go`
* `Create` `ap2/vdc/jwk.go`
* `Create` `ap2/vdc/jws.go`
* `Create` `ap2/vdc/sdjwt.go`
* `Create` `ap2/vdc/vdc_test.go`
* `Create` `ap2/vdc/fuzz_test.go`
* `Create` `ap2/verify/errors.go`
* `Create` `ap2/verify/verify.go`
* `Create` `ap2/verify/verify_test.go`
* `Create` `ap2/verify/fuzz_test.go`
* `Create` `ap2/receipt/receipt.go`
* `Create` `ap2/receipt/receipt_test.go`
* `Create` `ap2/a2a/a2a.go`
* `Create` `ap2/a2a/a2a_test.go`
* `Create` `ucp/go.mod`
* `Create` `ucp/doc.go`
* `Create` `ap2bridge/go.mod`
* `Create` `ap2bridge/doc.go`
* `Create` `otel/go.mod`
* `Create` `otel/doc.go`
* `Create` `examples/go.mod`
* `Create` `examples/ap2-autonomous-flow/main.go`
* `Create` `examples/ap2-autonomous-flow/main_test.go`

#### Actionable Implementation Specifications

1. **Workspace & CI Bootstrap (`go.work`, `*/go.mod`, `.golangci.yml`, `.github/workflows/ci.yml`):**
   * Initialize `go.work` with `go 1.27` and `use ( ./ap2 ./ucp ./ap2bridge ./otel ./examples )`.
   * Initialize `ap2/go.mod` (`module github.com/abcubed3/ucp-ap2-go/ap2`, `go 1.27`, stdlib-only), `ucp/go.mod` (`module github.com/abcubed3/ucp-ap2-go/ucp`, `go 1.27`, requiring `github.com/modelcontextprotocol/go-sdk`), `ap2bridge/go.mod` (`require` + local `replace` for `../ap2` and `../ucp`), `otel/go.mod` (`module github.com/abcubed3/ucp-ap2-go/otel`, `go 1.27`), and `examples/go.mod` (`require` + local `replace` for `../ap2`, `../ucp`, `../ap2bridge`, `../otel`).
   * Configure `.golangci.yml` (`version: "2"`, enabling `govet`, `staticcheck`, `errcheck`, `errorlint`, `gocritic`, `revive`, `gosec`) and `.github/workflows/ci.yml` iterating over `./ap2`, `./ucp`, `./ap2bridge`, `./otel`, and `./examples` to execute `go test -race ./...`, `CGO_ENABLED=0 GOWORK=off go test ./...`, `golangci-lint run ./...`, `govulncheck ./...`, `ucp` schema codegen drift verification (`GOWORK=off go generate ./schema/... && git diff --exit-code` plus `TestGenerateIdempotent`), bounded fuzz runs (`-fuzztime=10s` for `FuzzParseVDC`, `FuzzVerifyChain`, and `FuzzVerifyHTTPSignature`), and shell assertions verifying `ap2/go.mod` stays stdlib-only, `ap2bridge/go.mod` directly requires only `ap2` and `ucp`, and `./ap2/...` remains decoupled from `ucp`.
2. **RFC 8785 JCS Canonicalizer with Copy-Safe `sync.Pool` (`ap2/jcs`):**
   * Implement `Canonicalize(raw []byte) ([]byte, error)`, `CanonicalizeExcluding(raw []byte, excludeTopLevelKey string) ([]byte, error)`, `DigestSHA256Base64URL(raw []byte) (string, error)`, and `DigestSHA256Base64URLExcluding(raw []byte, excludeTopLevelKey string) (string, error)` using a `sync.Pool` of `*bytes.Buffer` for intermediate serialization (copying output bytes into a dedicated slice before returning buffers to the pool), enforcing UTF-16 code-unit key sorting, duplicate-key rejection (including excluded keys), max nesting depth (`512`), and RFC 8785 §3.2.2.3 ECMAScript number formatting.
3. **Mandate Models, VDC/SD-JWT & Telemetry Hook (`ap2/mandate`, `ap2/vdc`, `ap2/telemetry`):**
   * Define `ap2/telemetry.Observer` (`OnVerify(ctx context.Context, ev VerifyEvent)` where `VerifyEvent` carries `Mode string`, `Outcome string`, `ErrCode string`, `Duration time.Duration`).
   * Define `Money` (`AmountMinor int64`, `Currency string` ISO 4217), `Constraints`, `OpenCheckoutMandate`, `ClosedCheckoutMandate`, `OpenPaymentMandate`, and `ClosedPaymentMandate` with `omitzero` tags and fluent `Build() (*T, error)` builders.
   * Implement `ap2/vdc` JWK (`P-256`, `Ed25519`, RFC 7638 SHA-256 thumbprints), JWS (`ES256` ASN.1 DER <-> 64-byte `R || S` transcoding; `EdDSA` `crypto.Hash(0)` raw message signing), and RFC 9901 SD-JWT (`IssueSDJWT`, `AttachKeyBinding` with `typ: "kb+jwt"` and `sd_hash`, `ParseAndVerifySDJWT`).
4. **Stateless Chain Verifier (`ap2/verify`), Receipts (`ap2/receipt`) & A2A Envelopes (`ap2/a2a`):**
   * Implement pure, side-effect-free `VerifyDirect(input DirectInput, opts VerifyOptions) (*VerifiedSummary, error)` and `VerifyAutonomous(input AutonomousInput, opts VerifyOptions) (*VerifiedSummary, error)` (accepting optional `VerifyOptions.Observer` and `VerifyOptions.Context` for read-only telemetry reporting), exporting typed sentinel errors (`ErrAlgDisallowed`, `ErrCritUnsupported`, `ErrSignatureInvalid`, `ErrExpired`, `ErrNotYetValid`, `ErrCNFKeyMismatch`, `ErrCheckoutDigestMismatch`, `ErrPaymentBindingMismatch`, `ErrBudgetExceeded`, `ErrMerchantDisallowed`, `ErrInstrumentDisallowed`, `ErrDisclosureTampered`).
   * Implement `ap2/receipt`: `CheckoutReceipt` (`ReceiptID`, `OrderID`, `MerchantID`, `CheckoutMandateHash`, `Total mandate.Money`, `IssuedAt int64`), `PaymentReceipt` (`ReceiptID`, `TransactionID`, `ProcessorID`, `PaymentMandateHash`, `CheckoutReceiptHash`, `Amount mandate.Money`, `Status string`, `IssuedAt int64`), `SignCheckoutReceipt`, `VerifyCheckoutReceipt`, `SignPaymentReceipt`, and `VerifyPaymentReceipt`.
   * Implement `ap2/a2a`: zero-dependency A2A `DataPart` struct (`Type: "data"`, `Data map[string]any`, `Metadata map[string]any` with extension URI `"https://ap2-protocol.org/a2a/v0.2"`), `MandateBundle`, `ReceiptBundle`, `EmbedMandateBundle`, `ExtractMandateBundle`, `EmbedReceiptBundle`, and `ExtractReceiptBundle`, exercised end-to-end in `examples/ap2-autonomous-flow/main.go`.

#### Test, Fuzz & Benchmark Plan

* **Unit & Synctest Cases:**
  * `ap2/jcs`: `TestCanonicalizeRFC8785Vectors`, `TestCanonicalizeConcurrentRaceSafe` (concurrent goroutines under `-race` verifying zero `sync.Pool` slice aliasing).
  * `ap2/vdc`: `TestES256DERToP1363RoundTrip`, `TestEdDSASignVerify`, `TestSDJWTSelectiveDisclosureAndKBHash`, `TestRejectAlgNoneAndUnknownCrit`.
  * `ap2/verify`: `TestVerifyDirectValid`, `TestVerifyAutonomousValid`, `TestVerifyDeterministicWindowsSynctest`, and negative table cases (`TamperedCheckoutDigest`, `PaymentHashMismatch`, `ExceededOpenBudgetCap`, `DisallowedMerchant`, `DisallowedInstrument`, `ExpiredOpenMandate`, `MismatchedCNFKey`, `StrippedRequiredDisclosure`, `MissingKBJWT`).
  * `ap2/receipt` & `ap2/a2a`: `TestSignAndVerifyCheckoutAndPaymentReceipts`, `TestRejectTamperedReceiptMandateHash`, `TestA2ADataPartMandateAndReceiptRoundTrip`.
* **Fuzz & Benchmark Targets:**
  * `FuzzParseVDC` (`ap2/vdc/fuzz_test.go`) and `FuzzVerifyChain` (`ap2/verify/fuzz_test.go`) executed with `-fuzztime=30s`.
  * `BenchmarkCanonicalize` (`ap2/jcs/jcs_test.go`) and `BenchmarkVerifyAutonomous` (`ap2/verify/verify_test.go`) using `b.Loop()` and `b.ReportAllocs()`.

---

### Phase 2: UCP `2026-08-25` Schema Codegen (Including Discounts, Loyalty & Location), Cached Discovery, Negotiation & Signing

**Goal:** Commit resolved UCP `2026-08-25` JSON Schemas across all shopping and common extensions, generate `ucp/schema/*_gen.go` via pure-Go `ucpgen`, verify schema conformance in `*_test.go`, and implement SSRF-hardened ETag/TTL cached discovery, multi-parent capability negotiation, and RFC 9421/9530/8941 request signing.

#### Files (Create / Modify)

* `Create` `ucp/internal/cmd/ucpgen/main.go`
* `Create` `ucp/internal/cmd/ucpgen/generator.go`
* `Create` `ucp/internal/cmd/ucpgen/generator_test.go`
* `Create` `ucp/internal/schematest/validator.go`
* `Create` `ucp/internal/schematest/validator_test.go`
* `Create` `ucp/spec/ucp-lock.json`
* `Create` `ucp/spec/schemas/profile.schema.json`
* `Create` `ucp/spec/schemas/catalog.schema.json`
* `Create` `ucp/spec/schemas/location.schema.json`
* `Create` `ucp/spec/schemas/cart.schema.json`
* `Create` `ucp/spec/schemas/checkout.schema.json`
* `Create` `ucp/spec/schemas/fulfillment.schema.json`
* `Create` `ucp/spec/schemas/discount.schema.json`
* `Create` `ucp/spec/schemas/loyalty.schema.json`
* `Create` `ucp/spec/schemas/order.schema.json`
* `Create` `ucp/spec/schemas/error.schema.json`
* `Create` `ucp/schema/generate.go`
* `Create` `ucp/schema/extensions.go`
* `Create` `ucp/schema/*_gen.go` *(generated output from `ucpgen`)*
* `Create` `ucp/schema/schema_conformance_test.go`
* `Create` `ucp/telemetry/telemetry.go`
* `Create` `ucp/discovery/url.go`
* `Create` `ucp/discovery/authority.go`
* `Create` `ucp/discovery/cache.go`
* `Create` `ucp/discovery/fetcher.go`
* `Create` `ucp/discovery/discovery_test.go`
* `Create` `ucp/negotiate/negotiate.go`
* `Create` `ucp/negotiate/negotiate_test.go`
* `Create` `ucp/signing/sfv.go`
* `Create` `ucp/signing/httpsig.go`
* `Create` `ucp/signing/mtls.go`
* `Create` `ucp/signing/signing_test.go`
* `Create` `ucp/signing/fuzz_test.go`

#### Actionable Implementation Specifications

1. **Committed `2026-08-25` Schemas, Pure-Go Generator (`ucpgen`) & Test Validator (`schematest`):**
   * Commit resolved UCP `2026-08-25` Draft 2020-12 JSON Schema snapshots under `ucp/spec/schemas/` (covering `Profile`, `Catalog`, `Location` `dev.ucp.common.location`, `Cart`, `Checkout`, `Fulfillment`, `Discounts` `dev.ucp.shopping.discount`, `Loyalty` `dev.ucp.common.loyalty`, `Order`, `RiskSignals`, and `RecoverableError`) pinned with SHA-256 checksums in `ucp/spec/ucp-lock.json` (zero Rust/Cargo dependency).
   * Implement `ucp/internal/cmd/ucpgen` (`//go:generate go run ../internal/cmd/ucpgen -spec ../spec -out .` in `ucp/schema/generate.go`) emitting deterministic `ucp/schema/*_gen.go` files with `const SpecVersion = "2026-08-25"`, operation-scoped structs (`CatalogSearchRequest`, `CatalogItem`, `LocationSearchRequest`, `Location`, `CreateCartRequest`, `UpdateCartRequest`, `Cart`, `CreateCheckoutRequest`, `UpdateCheckoutRequest`, `CompleteCheckoutRequest`, `Checkout`, `Fulfillment`, `DiscountAllocation`, `AppliedDiscount`, `LoyaltyAccount`, `LoyaltyRedemption`, `Order`, `UCPMeta`, `RecoverableError`, `RiskSignals`), generated `Validate() error` methods, typed `Discounts`/`Loyalty` extension accessors, `Extensions map[string]json.RawMessage`, and `RawJSON json.RawMessage` on `Checkout`.
   * Implement `ucp/internal/schematest` (imported only in `*_test.go`) to verify Draft 2020-12 schema conformance across all generated types in `ucp/schema/schema_conformance_test.go`.
2. **Zero-Dependency UCP Telemetry Hook (`ucp/telemetry`):**
   * Define `Hook` interface (`OnDiscovery(ctx context.Context, ev DiscoveryEvent)`, `OnNegotiate(ctx context.Context, ev NegotiateEvent)`, `OnTransportCall(ctx context.Context, ev TransportEvent)`, `OnWebhook(ctx context.Context, ev WebhookEvent)`) with a zero-allocation no-op default when unset.
3. **SSRF-Hardened Discovery, Authority Binding & Bounded ETag/TTL Cache (`ucp/discovery`):**
   * Implement `ValidateEndpointURL` and `ValidateHTTPSURL` (`https`, no `userinfo`, reject trailing slash on `endpoint`, lowercase ASCII Punycode normalization) and `VerifyAuthority(identifier, authoritySpecURL string) error` matching reversed hostname labels of `authoritySpecURL`.
   * Implement `ucp/discovery/cache.go` + `Fetcher` (`FetchProfile(ctx context.Context, baseURL string) (*Profile, error)`): `http.ErrUseLastResponse` redirect block, `1 MiB` `io.LimitReader`, `net.Dialer.Control` private/loopback/link-local/ULA IP block (`WithAllowPrivateNetworks(true)` test override), and a mutex-guarded LRU cache (`WithCacheMaxEntries(256)`, `WithCacheDefaultTTL(5*time.Minute)`, injectable `WithClock(func() time.Time)`, `WithDisableCache()`, `If-None-Match` / `304 Not Modified` revalidation, and `Cache-Control: max-age` / `no-store` parsing).
4. **Multi-Parent Extension Negotiation (`ucp/negotiate`) & RFC 9421 Signing (`ucp/signing`):**
   * Implement `Intersect(merchant, agent *discovery.Profile) (*NegotiatedSession, error)` resolving capability intersections and multi-parent extension DAGs (activating an extension such as `dev.ucp.shopping.discount` or `dev.ucp.common.loyalty` only when all transitively declared `extends` parents are active and cycle-free) plus `EnforceSessionLock(prev, next *NegotiatedSession) error` locking `dev.ucp.common.payment.ap2_mandate`.
   * Implement RFC 8941 `UCP-Agent` (`profile="https://..."`), RFC 9530 `Content-Digest`, RFC 9421 `Signature-Input` / `Signature` (`ecdsa-p256-sha256`), and `NewMTLSTransport`.

#### Test, Fuzz & Benchmark Plan

* **Unit, Conformance & Synctest Cases:**
  * `ucp/schema`: `TestGenerateIdempotent`, `TestSchemaDraft202012Conformance` (covering Catalog, Location, Cart, Checkout, Fulfillment, Discounts, Loyalty, Order, RecoverableError), `TestExtensionsUnknownKeysPreserved`.
  * `ucp/discovery`: `TestRejectHTTPAndRedirects`, `TestRejectTrailingSlashAndUserinfo`, `TestBlockLoopbackAndLinkLocalSSRF`, `TestVerifyAuthorityMerchantHostAllowedWithUCPSpecURL`, `TestProfileCacheETag304AndTTLExpirySynctest` (inside `synctest.Test` with `httptest.NewTestServer` verifying ETag `304`, TTL expiry, `no-store`, and `256`-entry LRU eviction).
  * `ucp/negotiate`: `TestServerSelectsIntersection`, `TestMultiParentExtensionDAGAndCycleRejection`, `TestAP2SessionSecurityLock`.
  * `ucp/signing`: `TestRFC9421SignAndVerifyRoundTrip`, `TestTamperedBodyFailsContentDigest`, `TestMalformedUCPAgentDictionaryRejected`.
* **Fuzz & Benchmark Targets:**
  * `FuzzVerifyHTTPSignature` (`ucp/signing/fuzz_test.go`, `-fuzztime=30s`) and `BenchmarkSignVerifyHTTPRequest` (`ucp/signing/signing_test.go`, `b.Loop()`).

---

### Phase 3: UCP Capability-Scoped Clients, `a2a`/`embedded` Extensions, Shared Server Handlers (`rest` + `mcp`) & `ucpcheck`

**Goal:** Deliver symmetric client and merchant server bindings across REST and MCP Streamable HTTP (covering Catalog, Location, Cart, Checkout, Discounts, and Loyalty), typed `a2a` and `embedded` transport extension contracts, and the in-process `ucpcheck` mock merchant.

#### Files (Create / Modify)

* `Create` `ucp/transport/transport.go`
* `Create` `ucp/transport/extension.go`
* `Create` `ucp/transport/interceptor.go`
* `Create` `ucp/transport/errors.go`
* `Create` `ucp/transport/extension_test.go`
* `Create` `ucp/transport/rest/client.go`
* `Create` `ucp/transport/rest/server.go`
* `Create` `ucp/transport/rest/rest_test.go`
* `Create` `ucp/transport/mcp/protocol.go`
* `Create` `ucp/transport/mcp/client.go`
* `Create` `ucp/transport/mcp/server.go`
* `Create` `ucp/transport/mcp/mcp_test.go`
* `Create` `ucp/ucpcheck/merchant.go`
* `Create` `ucp/ucpcheck/conformance.go`
* `Create` `ucp/ucpcheck/conformance_test.go`
* `Create` `ucp/ucpcheck/live_integration_test.go`

#### Actionable Implementation Specifications

1. **Capability-Scoped Interfaces, `a2a`/`embedded` Extensions & Shared Interceptor (`ucp/transport`):**
   * Define capability-aligned client interfaces:
     * `CatalogClient`: `SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error]` and `LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error)`.
     * `LocationClient`: `SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error]` and `LookupLocation(ctx context.Context, id string) (*schema.Location, error)`.
     * `CartClient`: `CreateCart`, `GetCart`, `UpdateCart`, `CancelCart`.
     * `CheckoutClient`: `CreateCheckout`, `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`, `CancelCheckout`.
     * `CommerceClient`: embeds `CatalogClient`, `LocationClient`, `CartClient`, and `CheckoutClient`.
   * Define `TransportKind` (`TransportREST = "rest"`, `TransportMCP = "mcp"`, `TransportA2A = "a2a"`, `TransportEmbedded = "embedded"`), `TransportRegistry` (allowing callers to register custom `A2ATransportAdapter` and `EmbeddedCheckoutAdapter` implementations against discovered `/.well-known/ucp` service bindings), and `EmbeddedHandoffDescriptor` (`ContinueURL string`, `AllowedOrigins []string`, `SessionID string`) in `ucp/transport/extension.go`.
   * Define `CallResult[T any]` (`Value *T`, `Negotiated *schema.UCPMeta`, `ContinueURL string`, `Embedded *EmbeddedHandoffDescriptor`, `Recoverable *schema.RecoverableError`, `RawBody json.RawMessage`) and `ServiceWrapper` in `ucp/transport/interceptor.go` enforcing `UCP-Agent` resolution, `negotiate.Intersect`, `negotiate.EnforceSessionLock`, `ucp/telemetry.Hook` invocation, and PII-free `RecoverableError` formatting.
2. **REST Client & Merchant `http.Handler` (`ucp/transport/rest`):**
   * Map exact REST endpoints relative to `endpoint` base URL:
     * `POST /catalog/search`, `GET /catalog/items/{id}`
     * `POST /locations/search`, `GET /locations/{id}`
     * `POST /carts`, `GET /carts/{id}`, `PUT /carts/{id}`, `POST /carts/{id}/cancel`
     * `POST /checkout-sessions`, `GET /checkout-sessions/{id}`, `PUT /checkout-sessions/{id}`, `POST /checkout-sessions/{id}/complete`, `POST /checkout-sessions/{id}/cancel`
   * Support `Idempotency-Key`, `UCP-Agent`, RFC 9421 signatures, `429`/`502`/`503`/`504` exponential-backoff retries (`100ms`, `200ms`, `400ms`), and HTTP `200 OK` `RecoverableError` responses.
3. **MCP Streamable HTTP Client & Server (`ucp/transport/mcp`):**
   * Implement MCP `2025-06-18` Streamable HTTP JSON-RPC 2.0 backed by `github.com/modelcontextprotocol/go-sdk/mcp` (`NewServer`, `NewStreamableHTTPHandler`, `StreamableClientTransport`, raw `Server.AddTool` preserving lossless UCP extensions) mapping all 13 operations (`search_catalog`, `lookup_catalog_item`, `search_locations`, `lookup_location`, `create_cart`, `get_cart`, `update_cart`, `cancel_cart`, `create_checkout`, `get_checkout`, `update_checkout`, `complete_checkout`, `cancel_checkout`) with `params._meta.ucp` (`profile`, `idempotency_key`), UCP application error codes (`-31000..-31005`), RFC 9421 signing/verification middleware, SSRF-hardened retry `http.RoundTripper`, and bounded agent-owned session management.
4. **In-Process Mock Merchant (`ucp/ucpcheck`):**
   * Implement `ucpcheck.NewServer(opts ...Option)` serving both `rest.NewHandler` and `mcp.NewHandler` with seeded catalog items, store locations, promo-code `Discounts`, `Loyalty` point balances/redemptions, `RecoverableError` triggers, and `continue_url` / `EmbeddedHandoffDescriptor` triggers.

#### Test, Fuzz & Benchmark Plan

* **Unit, Conformance & Synctest Cases:**
  * `ucp/transport`: `TestTransportRegistryA2AAndEmbeddedBindings`.
  * `ucp/transport/rest`: `TestRetryBackoffSynctest` (inside `synctest.Test` using Go 1.27 `httptest.NewTestServer`).
  * `ucp/ucpcheck`: `TestTransportConformanceREST` and `TestTransportConformanceMCP` verifying identical outcomes across catalog/location `iter.Seq2` pagination, cart-to-checkout conversion, `Discounts` promo application, `Loyalty` redemption, HTTP `200 OK` recoverable declines (zero PII), and `continue_url` / `embedded` handoffs.
  * `ucp/ucpcheck/live_integration_test.go`: `//go:build integration` test reading `UCP_SMOKE_URL` (skipping cleanly when unset).

---

### Phase 4: Order Lifecycle Webhooks, `ap2bridge`, Standalone `otel` Module & End-to-End Examples

**Goal:** Deliver RFC 9421 signed Order Lifecycle webhooks, the `ap2bridge` checkout authorization/verification/receipt bridge, the symmetric `otel` companion module (`ap2otel` + `ucpotel`), and full end-to-end runnable examples.

#### Files (Create / Modify)

* `Create` `ucp/webhooks/webhooks.go`
* `Create` `ucp/webhooks/sender.go`
* `Create` `ucp/webhooks/receiver.go`
* `Create` `ucp/webhooks/webhooks_test.go`
* `Modify` `ap2bridge/doc.go`
* `Create` `ap2bridge/checkout_auth.go`
* `Create` `ap2bridge/bridge.go`
* `Create` `ap2bridge/ap2bridge_test.go`
* `Modify` `otel/go.mod`
* `Modify` `otel/doc.go`
* `Create` `otel/ap2otel/observer.go`
* `Create` `otel/ucpotel/hook.go`
* `Create` `otel/otel_test.go`
* `Create` `examples/ucp-merchant-server/main.go`
* `Create` `examples/ucp-agent-checkout/main.go`
* `Create` `examples/e2e_test.go`

#### Actionable Implementation Specifications

1. **Order Lifecycle Webhooks (`ucp/webhooks`):**
   * Implement `Sender.Deliver` and `NewReceiverHandler` signing and verifying webhook `POST` payloads with RFC 9421 (`Signature`, `Signature-Input`) + RFC 9530 (`Content-Digest`) + `Idempotency-Key: <EventID>`, enforcing a `5m` `created` window, returning HTTP `200 OK` `Ack`, emitting `ucp/telemetry.Hook.OnWebhook` events, and retrying on `429` and `5xx` (up to 4 attempts; no retry on `400`, `401`, `403`, `404`, `422`).
2. **UCP <-> AP2 Bridge with Receipts (`ap2bridge`):**
   * Define `ExtensionID = "dev.ucp.common.payment.ap2_mandate"` and `AP2CheckoutBlock` (`MerchantAuthorization string`, `CheckoutMandate string`, `PaymentMandate string`, `OpenCheckoutMandate string`, `OpenPaymentMandate string`, `CheckoutReceipt string`, `PaymentReceipt string`).
   * Implement `SignCheckout` / `VerifyMerchantAuthorization` (RFC 8785 JCS over raw checkout JSON bytes with top-level `"ap2"` excluded via `ap2/jcs.CanonicalizeExcluding`, signed as detached JWS), `VerifyCompletion` (failing closed on missing `CurrentSession` or checkout payload, enforcing AP2 session lock, calling `ap2/verify`, and invoking optional `RecordRedemption` anti-replay/cumulative-budget hook with a TTL-bounded, fail-closed `RedemptionGuard` supporting two-phase `Reserve`/`Commit`/`Release`), and `AttachReceipts` / `VerifyReceipts` binding signed `ap2/receipt` Checkout and Payment Receipts onto completed checkout/order payloads.
3. **Symmetric OpenTelemetry Companion Module (`otel/ap2otel`, `otel/ucpotel`):**
   * Keep OpenTelemetry dependencies isolated to `otel` (`go.opentelemetry.io/otel` `trace` and `metric` APIs, plus `sdk` and `sdk/metric` in `otel` tests), while `examples` imports `go.opentelemetry.io/otel/sdk` only for runnable demo providers and E2E verification.
   * Implement `ap2otel.NewObserver(opts ...Option) ap2telemetry.Observer` (supporting injectable `WithClock(func() time.Time)` for deterministic timestamps) emitting span `ap2.verify.chain` and metrics `ap2.verify.total` (counter, attributes `ap2.mode`, `ap2.outcome`, `ap2.error_code`) and `ap2.verify.duration` (histogram, unit `s`).
   * Implement `ucpotel.NewHook(opts ...Option) ucptelemetry.Hook` (supporting injectable `WithClock(func() time.Time)`) emitting spans `ucp.discovery.fetch`, `ucp.negotiate.intersect`, `ucp.transport.call`, and `ucp.webhook.deliver` plus metrics `ucp.discovery.cache_hits`, `ucp.client.duration` (histogram, unit `s`, client role, attributes `ucp.transport`, `ucp.operation`, `ucp.recoverable_decline`), `ucp.server.duration` (histogram, unit `s`, server role, attributes `ucp.transport`, `ucp.operation`, `ucp.recoverable_decline`), and `ucp.webhook.deliveries`.
   * Document the post-completion telemetry boundary: because `ap2/telemetry.Observer` and `ucp/telemetry.Hook` fire as post-completion callbacks carrying the elapsed `Duration` and caller `context.Context`, `ap2otel` and `ucpotel` emit retroactive spans (`start = now - duration`, `end = now`) rather than injecting or propagating in-flight W3C `traceparent` headers across outbound requests.
4. **Runnable Examples & End-to-End Integration (`examples/`):**
   * Implement `examples/ucp-merchant-server/main.go` and `examples/ucp-agent-checkout/main.go` demonstrating cached `/.well-known/ucp` discovery, capability + `Discounts`/`Loyalty` negotiation, cart-to-checkout conversion, `ap2bridge` autonomous Open -> Closed Mandate verification, signed `CheckoutReceipt` & `PaymentReceipt` verification, `ap2otel` + `ucpotel` tracing/metrics, and signed Order Lifecycle webhook delivery.

#### Test, Fuzz & Benchmark Plan

* **Unit, Synctest & End-to-End Cases:**
  * `ucp/webhooks`: `TestWebhookDeliveryAndRetryPolicySynctest` (inside `synctest.Test` with `httptest.NewTestServer`).
  * `ap2bridge`: `TestDetachedMerchantAuthExcludesAP2KeyAndPreservesDiscountsLoyalty`, `TestSessionLockBlocksAP2Downgrade`, `TestReplayAndCumulativeBudgetRejectedByRedemptionHook`, `TestCheckoutAndPaymentReceiptsRoundTrip`.
  * `otel`: `TestAP2ObserverSpansAndMetrics` and `TestUCPHookSpansAndMetrics` (verifying `WithClock` deterministic span bounds and `ucp.client.duration` vs `ucp.server.duration` role separation) using OpenTelemetry `tracetest.InMemoryExporter` and `metric.ManualReader`.
  * `examples/e2e_test.go`: `TestEndToEndAutonomousCheckoutRESTAndMCP` verifying full discovery -> cached ETag revalidation -> `Discounts`/`Loyalty` negotiation -> cart -> `SignCheckout` -> AP2 Autonomous Open/Closed Mandates -> `CompleteCheckout` -> `CheckoutReceipt`/`PaymentReceipt` verification -> signed `order.created` webhook + recorded OTel spans/metrics across both `rest` and `mcp`.
* **Workspace Final Verification Gates:**
  * Per-module `go test -race ./...`, `golangci-lint run ./...`, and `govulncheck ./...` pass across `./ap2`, `./ucp`, `./ap2bridge`, `./otel`, and `./examples`.
  * `GOWORK=off go test ./...` passes in every module directory, `ap2/go.mod` remains stdlib-only and decoupled from `ucp`, and `ap2bridge/go.mod` directly requires only `ap2` and `ucp`.
