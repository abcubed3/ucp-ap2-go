# Open-Source Readiness and Adoption Architecture for ucp-ap2-go

*   **Author:** Abdul Salam
*   **Status:** Draft
*   **Date:** 2026-11-28

--------------------------------------------------------------------------------

## Overview

`ucp-ap2-go` is a Go software development kit (SDK) for two open commerce specifications:
1. **Universal Commerce Protocol (UCP `2026-08-25`)**: A standard way for software shopping agents to discover a merchant's capabilities, negotiate extensions, browse catalogs, manage carts, and complete checkouts over standard web requests (REST) or Model Context Protocol (MCP, a JSON-RPC protocol used by AI assistants and tool servers).
2. **Agent Payments Protocol (AP2 `v0.2`)**: A cryptographic standard that lets a human buyer sign spending limits and item rules up front (open mandates) so an AI agent can authorize specific purchases (closed mandates) and receive signed merchant and payment receipts without sharing raw card credentials.

This design prepares `ucp-ap2-go` for its initial public `v0.1.0` open-source release on Go `1.27+`. It targets two primary user groups:
1. **UCP gateway and sidecar builders**: Engineers building reverse proxies that sit in front of existing Python, Java, Node.js, or Ruby merchant backends to handle UCP discovery, request signing, capability negotiation, and AP2 mandate verification without rewriting those backends in Go.
2. **Go merchant server developers**: Engineers building native commerce backends in Go who want to expose only the specific commerce capabilities their store offers (for example, checkout without a catalog or cart API) with built-in request verification and distributed tracing.

If successful, external Go `1.27+` teams can install the published modules with `go get`, run a working local integration in under five minutes, verify wire compatibility against upstream non-Go reference implementations in continuous integration (CI), and run either single-instance Go merchant servers or horizontally scaled reverse-proxy gateways without forking this repository.

## The Problem

### Current State and Adoption Blockers

Although `ucp-ap2-go` already implements core UCP `2026-08-25` and AP2 `v0.2` logic across five local Go workspace directories (`ap2`, `ucp`, `ap2bridge`, `otel`, and `examples`), six concrete barriers block external open-source adoption today:

1. **Broken external package installation and dependency leaks:** `ap2bridge/go.mod` and `otel/go.mod` depend on unpublished `v0.0.0` sibling versions masked by local `replace` directives, and the repository has zero Git tags. Go ignores `replace` directives when external projects run `go get`, causing installation to fail immediately. In addition, `otel/go.mod` pulls the full OpenTelemetry SDK (`go.opentelemetry.io/otel/sdk`) into downstream consumer builds because test files inside the `otel` module import SDK test exporters, and maintaining `ap2bridge` as a fourth separate module adds release tag overhead despite adding zero third-party dependencies beyond `ap2` and `ucp`.
2. **No reverse-proxy path and all-or-nothing server interfaces:** Both the REST and MCP server handlers currently decode every request into generated Go structs before enforcing protocol rules, and require merchants to implement a single 13-method `MerchantService` interface covering catalog, store locations, cart, and checkout—unconditionally mounting all 13 HTTP routes and advertising all 13 MCP tools. A reverse-proxy sidecar forwarding JSON or Server-Sent Events (SSE) to a non-Go backend cannot pass merchant-specific JSON fields through untouched or verify `CompleteCheckout` turns without full Go struct conversion, and a checkout-only Go merchant is forced to stub out eight unused methods while advertising unimplemented MCP tools to AI agents.
3. **Single-version lock-in:** UCP identifies specification releases by date (`2026-08-25`). Today, `ucp` hard-codes a single `SpecVersion` constant, drops the `version` parameter when parsing `UCP-Agent` headers, and requires exact single-string version equality during capability negotiation. When UCP publishes a new date version, a gateway binary cannot negotiate and serve both the older date version and the newer date version simultaneously while agents and merchants upgrade on different schedules.
4. **In-memory state bugs and multi-replica dead ends:** Server-side AP2 session locks in `ServiceWrapper` never expire and are never removed when a checkout completes or cancels; after 4,096 AP2 checkouts (~7 minutes at 10 checkouts per second), every subsequent `CreateCheckout` permanently fails with HTTP `503` until process restart, whereas a restart or cache miss fails open and allows an AP2 downgrade. Furthermore, session locks, idempotency records, webhook deduplication, AP2 spend reservations, and MCP session ownership live in private in-memory maps (and the underlying `modelcontextprotocol/go-sdk` keeps its own private in-process session map unless run in stateless mode), blocking a multi-replica gateway project from plugging in shared storage.
5. **Broken trace hierarchies and missing operational visibility:** The OpenTelemetry adapters (`otel/ucpotel` and `otel/ap2otel`) create and close spans after operations finish using `defer` callbacks rather than storing active spans in `context.Context` or propagating W3C `traceparent` headers. As a result, downstream discovery fetches, KMS signing calls, and proxied upstream requests appear as disconnected root traces, while AP2 replay/capacity rejections and signature failures emit zero metrics.
6. **High onboarding friction and unverified cross-language compatibility:** Localhost HTTP quickstarts fail immediately against production-only HTTPS and Server-Side Request Forgery (SSRF) guards without actionable guidance; mutating a `Checkout` struct without clearing `Checkout.RawJSON` silently signs stale bytes; issuing AP2 mandates requires manual untyped `map[string]any` JWT claim edits; and the repository only tests against its own Go mock server rather than upstream UCP and AP2 reference implementations, lacks `SECURITY.md` and `CONTRIBUTING.md`, lacks testable GoDoc examples, and exposes an internal `PLAN.md` at the repository root.

### Why This Approach Succeeds

Instead of maintaining separate protocol stacks for proxies and Go servers—or duplicating Go handler interfaces for every UCP date release—this design inverts `ucp/transport` around a single raw-JSON envelope engine backed by a versioned specification registry and narrow, `context.Context`-first atomic storage interfaces. Single-instance Go merchants get zero-external-database defaults, capability-scoped interfaces, active trace propagation, and safe local development defaults, while the separate multi-replica UCP gateway project consumes built-in HTTP/SSE reverse-proxy handlers, multi-version negotiation, and pluggable storage hooks from three cleanly versioned Go `1.27+` modules (`ap2`, `ucp`, and standalone lockstep `otel`).

### Cost, Scope, and Verification Exams

* **Engineering & Infrastructure Cost:** Zero paid cloud infrastructure is required. All changes execute in pure Go `1.27+` within the existing GitHub repository, adding one containerized GitHub Actions workflow pinned to immutable upstream UCP and AP2 commits. Runtime memory per cached pre-completion checkout session drops from full raw JSON blobs to fixed ~96-byte digest records with bounded expiration.
* **Mid-Term Exam (Architecture & Local Verification):** `ap2bridge` is folded into `ucp/ap2bridge`; `otel/go.mod` contains zero `otel/sdk` requirements; `ServiceWrapper` sustains >10,000 sequential AP2 checkouts without HTTP `503` exhaustion; a single server negotiates two distinct UCP date versions concurrently in tests; and both a partial-capability Go merchant and an HTTP/SSE reverse-proxy handler pass race-enabled unit and `synctest` suites with connected parent-child OpenTelemetry spans.
* **Final Exam (Release & External Interoperability):** Topological `v0.1.0` tags (`ap2/v0.1.0`, `ucp/v0.1.0`, `otel/v0.1.0`) install cleanly in an isolated outside-workspace Go `1.27+` project via `go get` with `GOWORK=off`, `go doc` / `pkg.go.dev` renders runnable `Example*` tests across all published modules, and CI passes bidirectional conformance checks against SHA-pinned upstream UCP and AP2 reference implementations.

## Goals

*   **Three Cleanly Installable Go `1.27+` Modules:** Maintain Go `1.27+` across the workspace, fold `./ap2bridge` into `./ucp/ap2bridge` (keeping `ap2` stdlib-only), remove `go.opentelemetry.io/otel/sdk` from `otel/go.mod`, keep `examples` untagged, remove local `replace` directives from published modules, and automate topological semver releases (`ap2/v0.x.0` followed by lockstep `ucp/v0.x.0` and `otel/v0.x.0`).
*   **Unified Raw-Envelope Engine, Capability-Split Handlers, and HTTP/SSE Proxy:** Refactor `ucp/transport` around a single raw-JSON `OperationEnvelope` core (`1a`), split `MerchantService` into `CatalogService`, `LocationService`, `CartService`, and `CheckoutService` with dynamic REST route and MCP `tools/list` filtering (`1b`), add `ExpectedCheckoutDigest` + `ExpectedTotal` and raw-byte receipt helpers in `ap2/verify` and `ucp/ap2bridge`, and ship HTTP and SSE reverse-proxy handlers in `ucp/transport` (`1c`).
*   **Concurrent Multi-Version UCP Negotiation Without Handler Duplication:** Store specification snapshots under `ucp/spec/<YYYY-MM-DD>/`, preserve `Version` in `signing.ParseUCPAgent`, support ordered multi-version server negotiation indexed by `(Name, Version)` (`2a`), and keep one canonical `ucp/schema` Go struct package backed by a per-version wire validator/codec registry (`2b`).
*   **Bounded Session-Lock Lifecycle and Atomic Pluggable Store SPIs:** Fix `ServiceWrapper` session-lock expiration, terminal-state cleanup, and fail-closed cache-miss checks (`3a`), and export narrow `context.Context`-first, error-returning atomic store interfaces (`CheckoutSessionStore`, `IdempotencyStore`, `RedemptionStore`, `DeduplicationStore`, and `mcp.SessionStore` running over `Stateless: true` in `modelcontextprotocol/go-sdk`) with single-instance in-memory defaults (`3b`).
*   **End-to-End Distributed Tracing and Rejection Telemetry:** Add `Start*` span-lifecycle hooks and W3C `traceparent`/`tracestate` + MCP `params._meta` propagation (`5a`), add structured metrics for AP2 redemption/capacity and RFC 9421 / MCP rejections, scrub URL `userinfo` before span recording, deduplicate per-request `UCP-Agent` profile resolution, and cap concurrent outbound discovery fetches (`5b`).
*   **Five-Minute Developer Onboarding and Upstream Conformance Proof:** Eliminate `Checkout.RawJSON` stale-byte bugs, add one-call typed AP2 mandate issuance and `ucp/ap2bridge` `Money`/`JWK` converters, map AP2 errors to proper HTTP statuses, add an explicit localhost loopback option, add Luhn checks to PAN redaction, validate `crypto.Signer` curves eagerly and cache KMS `Public()` keys (`5c`), and ship SHA-pinned upstream UCP/AP2 conformance CI, testable `Example*` functions, root/per-module `README.md` and `doc.go` guides, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md` while archiving root `PLAN.md` (`5d`).

## Non-Goals

*   **Supporting Go `< 1.27`:** Backporting away from Go `1.27` standard library features (such as `httptest.NewTestServer` inside `testing/synctest`) is out of scope.
*   **Publishing `examples` or Standalone `ap2bridge` Tags:** `examples` remains an untagged workspace module for runnable demos and integration tests, and `ap2bridge` ceases to be a separate module root.
*   **Shipping External Database Drivers or Multi-Tenant Gateway Deployments:** Redis, PostgreSQL, or Cloud Spanner store implementations, Kubernetes manifests, and multi-tenant gateway control planes belong in the separate downstream gateway repository.
*   **Duplicating Go Domain Struct Packages per UCP Date:** Generating parallel `ucp/schema/v20260825` and `ucp/schema/v20270115` struct hierarchies across handler signatures is excluded in favor of one canonical `ucp/schema` model plus versioned wire validators/codecs.
*   **Expanding Cryptographic Algorithms or Freezing `v1.0.0`:** Only `ES256` (ECDSA P-256) and `EdDSA` (Ed25519) remain supported; payment processing/PCI card storage and premature `v1.0.0` API stability promises while UCP and AP2 remain pre-1.0 are out of scope.

## Open Questions

*   None. All scope, module-boundary, proxy-placement, toolchain, and multi-version questions raised during ideation have been resolved.

## Critical User Journeys (CUJs)

### CUJ 1: External Developer Installs the SDK and Runs a Localhost Checkout in Five Minutes

*   **Given**: A Go `1.27+` developer starts a fresh module outside this repository (`GOWORK=off`) and runs `go get github.com/abcubed3/ucp-ap2-go/ucp@v0.1.0` and `github.com/abcubed3/ucp-ap2-go/otel@v0.1.0`.
*   **When**: The developer follows the root `README.md` quickstart using the explicit local-loopback development option to start a checkout-only merchant server on `http://127.0.0.1:8080` and executes an autonomous AP2 agent checkout using the one-call typed mandate issuer.
*   **Then**: `go get` succeeds without `v0.0.0` or `replace` errors and without pulling `go.opentelemetry.io/otel/sdk` into `go.sum`; the merchant serves `/.well-known/ucp` advertising only checkout capabilities; the agent verifies `ap2.merchant_authorization`, completes the checkout, and verifies signed Checkout and Payment Receipts; and parent-child OpenTelemetry spans connect the client and server operations.

### CUJ 2: Reverse-Proxy UCP Gateway Forwards Multi-Version HTTP, MCP, and SSE Traffic to a Non-Go Backend

*   **Given**: A downstream gateway service configures `ucp/transport`'s HTTP/SSE reverse-proxy handler in front of a Python merchant backend, registers two supported UCP specification dates and external `CheckoutSessionStore`, `IdempotencyStore`, `RedemptionStore`, and `mcp.SessionStore` implementations across two gateway replicas.
*   **When**: An agent speaking one supported UCP date calls `CreateCheckout` on Replica A and `CompleteCheckout` (or streams an MCP SSE response) on Replica B, while the Python backend includes custom merchant JSON fields in its checkout payload.
*   **Then**: Replica A negotiates the matching UCP version, preserves the custom JSON fields byte-for-byte, injects top-level `"ucp"` and `"ap2.merchant_authorization"`, strips invalidated upstream `Content-Length`/`Content-Digest`/`ETag` headers, and persists the session lock plus 96-byte checkout digest; Replica B loads that state, enforces the AP2 session lock and two-phase mandate spend reservation via the fast-path digest check without an extra upstream `GET`, streams SSE frames via `http.Flusher`, and propagates W3C `traceparent` headers to the Python backend.

### CUJ 3: Go Merchant Implements Partial Capabilities Without Boilerplate or Session-Lock Exhaustion

*   **Given**: A Go merchant implements only `CatalogService` and `CheckoutService` (omitting `LocationService` and `CartService`) using a Cloud KMS `crypto.Signer` and default single-instance in-memory stores.
*   **When**: An MCP agent calls `tools/list`, and automated load tests execute 10,000 sequential AP2 checkouts to completion.
*   **Then**: Startup eagerly validates the KMS signer's curve and caches its public key; REST mounts only catalog and checkout routes and MCP `tools/list` advertises only catalog and checkout tools (avoiding wasted LLM prompt tokens and unimplemented tool errors); mutating `schema.Checkout` fields in `CompleteCheckout` never hashes stale `RawJSON` bytes; and completed session locks are cleaned up on terminal state transitions so checkout #10,000 succeeds without HTTP `503` capacity exhaustion.

## Technical Plan (Architecture)

### 1. Module Topology and Release Dependency Graph

The repository retains a single Go `1.27` `go.work` workspace reduced from five modules to four workspace modules, three of which are published as versioned packages:

```text
ucp-ap2-go/ (go 1.27 workspace)
├── ap2/             [Published: ap2/v0.x.0]
│                    Zero external dependencies (stdlib-only).
│                    Packages: ap2 (doc/version), jcs, mandate, vdc, verify, receipt, a2a, telemetry
│
├── ucp/             [Published: ucp/v0.x.0]
│                    Requires: ap2 v0.x.0 + github.com/modelcontextprotocol/go-sdk
│                    Packages: ucp (doc/versions), spec, schema, discovery, negotiate,
│                              signing, telemetry, transport (+ rest, mcp, proxy),
│                              webhooks, ap2bridge, ucpcheck
│
├── otel/            [Published: otel/v0.x.0 — lockstep version with ucp/v0.x.0]
│                    Requires: ap2 v0.x.0 + ucp v0.x.0 + go.opentelemetry.io/otel (API/trace/metric/propagation ONLY)
│                    Packages: otel (doc), ap2otel, ucpotel
│
└── examples/        [Unpublished / Untagged]
                     Requires: workspace modules + go.opentelemetry.io/otel/sdk (for runnable demos & SDK exporter tests)
                     Packages: ucp-merchant-server, ucp-agent-checkout, ap2-autonomous-flow,
                               merchant, agent, e2e & otel SDK integration tests
```

* **Folding `ap2bridge` into `ucp/ap2bridge`:** Because `ap2` has zero external `require` directives, importing `github.com/abcubed3/ucp-ap2-go/ap2` from `ucp/go.mod` adds zero third-party packages to `ucp` while eliminating standalone `ap2bridge` tag coordination and letting `ucp/transport/proxy` and `ucpcheck` share AP2 helpers when needed. Meanwhile, `ap2` remains strictly decoupled from `ucp` and MCP.
* **Removing `otel/sdk` from `otel/go.mod`:** `otel/ap2otel` and `otel/ucpotel` keep unit tests backed by lightweight OpenTelemetry API spy implementations (`trace.TracerProvider` and `metric.MeterProvider` test spies using `otel/trace/noop` and `otel/metric/noop`), while full `otel/sdk` exporter assertions (`tracetest.InMemoryExporter` and `sdkmetric.ManualReader`) move into `examples/`. CI fails if `otel/go.mod` contains `go.opentelemetry.io/otel/sdk`.
* **Topological Release Automation & Zero `replace` Directives:** Published `go.mod` files (`ap2/go.mod`, `ucp/go.mod`, `otel/go.mod`) contain zero `replace` directives. Normal pull requests run multi-module unit, race, lint, and fuzz checks under `go.work`, plus a simulated standalone build gate using a temporary local Go module proxy directory (`GOPROXY=file://...` with `GOWORK=off`). Automated releases run in two waves:
  1. Tag and push `ap2/v0.x.0` and wait until `proxy.golang.org` indexes it.
  2. Update `ucp/go.mod` (`ap2 v0.x.0`), tag `ucp/v0.x.0`, wait for indexing, update `otel/go.mod` (`ap2 v0.x.0`, `ucp v0.x.0`), verify `GOWORK=off go test ./...`, and tag `otel/v0.x.0` at the identical `v0.x.0` version.

### 2. Unified Raw-Envelope Engine, Capability-Split Handlers, and HTTP/SSE Reverse Proxy

#### Inverted Server & Proxy Pipeline

Rather than decoding JSON into Go domain structs inside `rest` and `mcp` before running protocol checks, `ucp/transport` is inverted around a single raw-JSON `EnvelopeEngine`:

```mermaid
flowchart LR
    subgraph Inbound["Inbound Transports"]
        REST["REST HTTP Handler\n(ucp/transport/rest)"]
        MCP["MCP Streamable HTTP\n(ucp/transport/mcp)"]
        PROXY["HTTP & SSE Reverse Proxy\n(ucp/transport/proxy)"]
    end

    ENG["EnvelopeEngine (ucp/transport)\n1. Active Span Start + W3C Extract\n2. Single UCP-Agent Fetch + RFC 9421 Verify\n3. Multi-Version Negotiate + Session Lock\n4. Atomic Idempotency Lease\n5. Shallow JSON Envelope Splice & PII Scrub"]

    subgraph Backends["Execution Targets"]
        TYPED["Typed Codec Adapter\nCatalogService | LocationService |\nCartService | CheckoutService"]
        UPSTREAM["Non-Go Upstream Backend\n(REST JSON or MCP/SSE Stream)"]
    end

    REST --> ENG
    MCP --> ENG
    PROXY --> ENG
    ENG --> TYPED
    ENG --> UPSTREAM
```

* **Core `OperationEnvelope` Contract (`ucp/transport`):**
  * `OperationEnvelope` carries `Operation`, `ResourceID`, `SpecVersion`, `Meta` (`RequestMeta` including the already-resolved `*discovery.Profile` and verified signature key ID), and `RawRequest json.RawMessage`.
  * `EnvelopeHandler` (`HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)`) returns `RawBody json.RawMessage`, `StatusCode`, optional `Recoverable *schema.RecoverableError`, and response headers.
  * For JSON responses on checkout operations, `EnvelopeEngine` performs a single shallow `map[string]json.RawMessage` parse of top-level keys (`"id"`, `"status"`, `"expires_at"`, `"ucp"`, `"continue_url"`, `"messages"`, `"totals"`, `"ap2"`), validating `continue_url`, injecting negotiated `"ucp"` session metadata, scrubbing recoverable decline messages, and leaving all merchant-custom or nested fields untouched byte-for-byte.
* **Capability-Split Go Server Interfaces (`1b`):**
  * `MerchantService` is decomposed into four capability-aligned server interfaces mirroring the client side:
    * `CatalogService` (`SearchCatalog`, `LookupCatalogItem`)
    * `LocationService` (`SearchLocations`, `LookupLocation`)
    * `CartService` (`CreateCart`, `GetCart`, `UpdateCart`, `CancelCart`)
    * `CheckoutService` (`CreateCheckout`, `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`, `CancelCheckout`)
  * `MerchantService` remains defined as the embedded union of all four interfaces so existing full implementations (`ucpcheck.Merchant`, `examples/merchant`) compile unchanged.
  * Callers with partial capabilities construct a server via `transport.Handlers{Catalog: ..., Checkout: ...}` (plus a `transport.BuildMerchantProfile` helper that derives the matching `/.well-known/ucp` capability declarations from registered handlers). Both `rest.NewHandlerFromHandlers` and `mcp.NewHandlerFromHandlers` inspect `wrapper.SupportedOperations()` at startup so unimplemented REST routes are never registered (`404`/`405`) and unimplemented MCP tools are omitted from `tools/list` (eliminating wasted LLM context tokens and broken tool invocations). `mcp.NewServer` also adds an option to emit `StructuredContent` without duplicating large raw JSON strings in `TextContent`.
* **Verification Fast-Path, Raw Receipt Helpers & HTTP/SSE Reverse Proxy (`1c`):**
  * **`ap2/verify` Digest Fast-Path:** `DirectInput` and `AutonomousInput` gain `ExpectedCheckoutDigest string` and `ExpectedTotal *mandate.Money`. When `CheckoutPayload` is omitted on a proxy `CompleteCheckout` turn, `ap2/verify` compares `ClosedCheckoutMandate.checkout_hash` against `ExpectedCheckoutDigest` in constant time and validates `ClosedCheckoutMandate.total` and `ClosedPaymentMandate.amount` against `ExpectedTotal` (failing closed if neither `CheckoutPayload` nor `ExpectedCheckoutDigest` + `ExpectedTotal` is supplied, unless `AllowMissingCheckoutPayload` is explicitly set).
  * **`ucp/ap2bridge` Raw Helpers & Middleware:** Retains `CheckoutDigest` and `ExtractAP2BlockFromJSON(raw []byte)` and exports `CompleteRequestPayload []byte` on `CompletionInput`, `SignCheckoutRaw`, `AttachReceiptsRaw`, `VerifyReceiptsRaw`, `MapVerificationError`, and reusable `WrapCheckoutService` / `WrapEnvelopeHandler` wrappers that automate `SignCheckout`, pre-completion digest capture, two-phase `RedemptionStore` reservation (`Reserve` -> upstream call -> `Commit` or `Release`), and `AttachReceipts`.
  * **`ucp/transport/proxy` HTTP & SSE Reverse-Proxy Handler:** Wraps an upstream base URL or `http.RoundTripper` for both REST and MCP Streamable HTTP traffic:
    * Verifies inbound RFC 9421 signatures, negotiates capabilities/versions, enforces AP2 session locks and `CompleteCheckout` mandate verification *before* forwarding to the upstream backend, strips verified inbound `Signature`/`Signature-Input` headers before upstream forwarding, and injects W3C `traceparent`/`tracestate` plus negotiated UCP headers (`UCP-Negotiated-Version`, `UCP-Session-Id`).
    * On JSON checkout responses (`CreateCheckout`, `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`), splices `"ucp"` and `"ap2"` metadata onto the raw upstream JSON object (or MCP `result.structuredContent`), records the 96-byte `{CheckoutHash, TotalAmount, Currency, ExpiresAt}` snapshot into `CheckoutSessionStore`, and **strips invalidated upstream `Content-Length`, `Content-Digest`, and `ETag` headers** before writing the response.
    * On `text/event-stream` SSE responses (`GET /mcp` or streaming `POST /mcp`), validates headers and session ownership up front and streams frames directly through an `http.Flusher`-preserving writer (transforming checkout `data:` frames when needed) without buffering the full stream in memory.

### 3. Versioned Specification Registry and Multi-Version Negotiation

* **Versioned Spec Snapshot Layout (`2a`):**
  * Committed UCP specification snapshots move from `ucp/spec/ucp-lock.json` + `ucp/spec/schemas/` to `ucp/spec/2026-08-25/lock.json` + `ucp/spec/2026-08-25/schemas/` (sharing `spec`, `version`, and `files` `{sha256}` keys with `ap2/spec/lock.json` while retaining UCP `repository` and `ref` fields).
  * `ucp/spec` exports a `Registry` pre-loaded with embedded spec snapshots (`spec.DefaultRegistry()`, `spec.SupportedVersions() []string`), allowing servers or tests to register additional spec versions and validate raw JSON payloads against a specific negotiated version's Draft 2020-12 schema rules.
* **`UCP-Agent` Version Preservation & Ordered Multi-Version Negotiation (`2a`):**
  * `signing.UCPAgent` adds `Version string` and `Members map[string]SFVMember`; `ParseUCPAgent` extracts optional `version="YYYY-MM-DD"` members or parameters instead of discarding them, and `FormatUCPAgentWithVersion(profileURL, version)` formats outbound headers when a specific version hint is needed.
  * `negotiate` adds `IntersectMultiContext(ctx, serverProfiles []*discovery.Profile, agent *discovery.Profile, opts ...Option)`:
    * Servers declare an ordered slice of supported UCP version profiles (most preferred version first).
    * Capabilities within a profile or version set are indexed by `CapabilityKey{Name, Version}` rather than `Name` alone so multi-version capability lists never overwrite each other in maps.
    * Selection picks the first server version matching the agent's requested `UCP-Agent` version hint (if present) or `agent.UCP.Version`, computes the multi-parent extension DAG intersection, and records `Version` on both `NegotiatedSession` and `telemetry.NegotiateEvent` / `telemetry.TransportEvent`.
* **Single Canonical `ucp/schema` Go Model (`2b`):**
  * `ucpgen` continues generating a single canonical `ucp/schema` package (`SpecVersion = "2026-08-25"`, plus `SupportedSpecVersions`) representing the canonical Go structs consumed by `CatalogService`, `LocationService`, `CartService`, and `CheckoutService`.
  * A `VersionCodec` interface in `ucp/schema` translates wire payloads between a negotiated spec version and canonical `ucp/schema` structs when typed Go handlers serve multiple versions (identity codec for `2026-08-25`), while raw-JSON proxy handlers validate against `spec.Registry` directly with zero struct conversion.

### 4. Bounded Session-Lock Lifecycle and Atomic Pluggable Store SPIs

```mermaid
sequenceDiagram
    participant Agent
    participant PodA as Gateway Pod A
    participant Store as Pluggable Atomic Stores
    participant PodB as Gateway Pod B
    participant Backend as Upstream Backend

    Agent->>PodA: POST /checkout-sessions (UCP-Agent + AP2)
    PodA->>Backend: Forward CreateCheckout
    Backend-->>PodA: Raw Checkout JSON (id="chk_1", total=2500 USD)
    PodA->>PodA: Splice "ucp" + Sign ap2.merchant_authorization -> compute CheckoutHash
    PodA->>Store: CheckoutSessionStore.UpsertAndLock(ctx, key, record)
    PodA-->>Agent: Signed Checkout JSON

    Agent->>PodB: POST /checkout-sessions/chk_1/complete (Mandates + Idempotency-Key)
    PodB->>Store: IdempotencyStore.Acquire(ctx, idempKey, reqJCSHash, leaseTTL)
    PodB->>Store: CheckoutSessionStore.Get(ctx, key)
    Store-->>PodB: Found(AP2Locked=true, CheckoutHash, Total=2500 USD)
    PodB->>PodB: ap2/verify Fast-Path (ExpectedCheckoutDigest + ExpectedTotal)
    PodB->>Store: RedemptionStore.Reserve(ctx, tenant, VerifiedSummary, leaseTTL)
    PodB->>Backend: Forward CompleteCheckout
    Backend-->>PodB: Completed Checkout + Order JSON
    PodB->>Store: lease.Commit(ctx)
    PodB->>Store: CheckoutSessionStore.Delete(ctx, key)
    PodB->>PodB: AttachReceiptsRaw + IdempotencyStore.Complete(ctx, idempLease, resp, recordTTL)
    PodB-->>Agent: Completed Checkout + Signed Receipts
```

* **Fixing `ServiceWrapper` Session-Lock Exhaustion & Cache-Miss Fail-Open (`3a`):**
  * Every checkout session record carries an explicit `ExpiresAt time.Time` derived from `Checkout.ExpiresAt` (plus configured clock skew, falling back to `DefaultSessionTTL = 30m` when absent). Expired records are evicted on lookup and write before capacity checks, and terminal transitions (`CompleteCheckout`, `CancelCheckout`, or upstream status `"completed"` / `"canceled"`) delete the active session-lock entry immediately.
  * `CheckoutSessionStore.Get` returns `(CheckoutSessionRecord, bool, error)` distinguishing `Found && !AP2Locked` from `!Found`. On `UpdateCheckout` or `CompleteCheckout`, if `!Found` (e.g., sidecar restart or evicted cache), `EnvelopeEngine` inspects the inbound request's `"ap2"` extension and/or calls an optional `CheckoutStateResolver` against the persisted checkout's `"ucp"` capabilities—failing closed (`ErrAP2SessionStateUnknown` / HTTP `409` or `503`) if AP2 mandates or locked capabilities are present without verifiable session state, rather than passing `nil` to `EnforceSessionLock`.
* **Five Context-First, Error-Returning Atomic Store Interfaces (`3b`):**
  All five interfaces accept `context.Context` first, return typed errors, namespace keys by `MerchantID` / `AgentScope` for multi-tenant gateway safety, and default to bounded, zero-dependency in-memory implementations:
  1. `transport.CheckoutSessionStore`: `UpsertAndLock(ctx, key, record)` (atomic compare-and-set refusing to clear `AP2Locked` once set), `Get(ctx, key)`, and `Delete(ctx, key)`—storing `NegotiatedSession`, `AP2Locked`, `CheckoutHash`, `TotalAmount`, `Currency`, and `ExpiresAt` (~96 bytes of fixed state).
  2. `transport.IdempotencyStore`: `Acquire(ctx, key, requestJCSHash, leaseTTL)` returning `(IdempotencyLease, *CachedResponse, error)` (returning `nil, cachedResp, nil` on hit, `ErrConflict` on concurrent in-flight execution, or `ErrIdempotencyMismatch` on JCS hash mismatch), `Complete(ctx, lease, cachedResponse, recordTTL)`, and `Abort(ctx, lease)`—hashing requests via `ap2/jcs` (using `sha256("")` on empty bodies) so JSON whitespace differences do not trigger false mismatches.
  3. `ap2bridge.RedemptionStore`: `Reserve(ctx, tenantID, summary, leaseTTL) (RedemptionLease, error)` where `RedemptionLease` defines `Commit(ctx) error` and `Release(ctx) error`. The default in-memory `RedemptionGuard` replaces O(N) full-map capacity scans with an expiry min-heap (`O(1)` next-expiry peek, `O(log N)` push/evict).
  4. `webhooks.DeduplicationStore`: `TryAcquire(ctx, scope, eventID, leaseTTL) (EventLease, bool, error)` with `MarkProcessed(ctx, ttl)` and `Release(ctx)` so duplicate concurrent webhooks across gateway pods serialize cleanly. Also updates `examples/merchant` to dispatch `order.created` webhooks asynchronously via `context.WithoutCancel(ctx)` after `RedemptionLease.Commit` (exposing `FlushWebhooks(ctx)` for deterministic test draining) so webhook target `5xx` responses do not fail an already-committed `CompleteCheckout`.
  5. `mcp.SessionStore`: `Create(ctx, record, ttl)`, `ValidateAndTouch(ctx, sessionID, ownerScope, ttl)`, and `Delete(ctx, sessionID, ownerScope)`. Whenever an external `mcp.SessionStore` is configured (or in proxy mode), `ucp/transport/mcp` sets `sdkmcp.StreamableHTTPOptions{Stateless: true}` on `modelcontextprotocol/go-sdk`, minting `Mcp-Session-Id` on `initialize` and terminating `DELETE /mcp` directly in `mcpServer` so `go-sdk` does not reject cross-pod `Mcp-Session-Id` headers with HTTP `404` or `405` and does not run O(N) `sdkServer.Sessions()` scans.

### 5. Distributed Trace Parenting, Rejection Telemetry, and Discovery Hardening

* **Active Span Lifecycle & W3C Propagation (`5a`):**
  * `ucp/telemetry` adds optional `SpanHook` (`StartDiscovery`, `StartNegotiate`, `StartTransportCall`, `StartWebhook`, `StartAP2Bridge`, each returning `(context.Context, func(Event))`) and `PropagationHook` (`ExtractHTTP`, `InjectHTTP`, `ExtractMeta`, `InjectMeta`) extension interfaces while retaining `Hook` for simple post-hoc observers via an automatic adapter. `ap2/telemetry` adds `SpanObserver` (`StartVerify(ctx, mode) (context.Context, func(VerifyEvent))`) alongside `Nop()`, `Safe()`, and context-first `verify.VerifyDirectContext(ctx, ...)` / `verify.VerifyAutonomousContext(ctx, ...)`.
  * `otel/ucpotel` and `otel/ap2otel` implement `SpanHook`, `PropagationHook`, and `SpanObserver`, starting real active spans in `ctx` *before* operation execution so child spans (`UCP-Agent` fetch, negotiation, `ap2.verify`, KMS `Signer.Sign`, upstream proxy `RoundTrip`) nest under the server or client transport span.
  * `otel/ucpotel` extracts and injects W3C `traceparent` and `tracestate` headers on inbound/outbound HTTP requests (`discovery`, `rest`, `mcp`, `proxy`, `webhooks`) and propagates top-level `"traceparent"` / `"tracestate"` string entries inside MCP JSON-RPC `params._meta` envelopes.
* **Rejection Metrics, Span Hygiene & Outbound `UCP-Agent` Hardening (`5b`):**
  * Pre-wrapper REST and MCP rejections (RFC 9421 signature failures, body size limits, malformed JSON-RPC, unknown/hijacked `Mcp-Session-Id`) and `ucp/ap2bridge` rejections (`ErrReplayDetected`, `ErrCumulativeBudgetExceeded`, `ErrCapacityExceeded`, `ErrAP2SessionLockViolation`) emit structured telemetry events and counters bucketed by bounded error reason codes, plus `ucp.status_code` and `ucp.version` attributes on transport duration histograms and miss/revalidated/error outcomes on `ucp.discovery.requests`.
  * URL `userinfo` credentials and oversized untrusted strings (>512 bytes) are scrubbed/truncated before attaching `ucp.base_url`, `ucp.merchant_url`, or `ucp.agent_profile` to spans.
  * Inbound `verifyRequest` stores the resolved `(agentURL, *discovery.Profile)` in `r.Context()` so `EnvelopeEngine` reuses it with zero duplicate `ResolveAgentProfile` calls or deep clones. `discovery.Fetcher` adds a global outbound concurrency semaphore (default `64` max concurrent network fetches) and a separate small negative-cache ring (default `15s` TTL, `256` entries) so unauthenticated `UCP-Agent` tarpit/miss floods cannot exhaust goroutines or evict cached valid profiles.

### 6. Developer Ergonomics, KMS Signing Boundaries, and Upstream Conformance

* **Removing Developer Footguns (`5c`):**
  * **`Checkout.RawJSON` Safe Invalidation:** Replace manual `chk.RawJSON = nil` conventions and 4-pass `isCheckoutRawJSONStale` reflection checks with unexported wire-bytes tracking (`SetWireJSON` / `ClearWireJSON` + explicit dirty-free marshaling on typed handler return values) so mutating `Checkout` fields in a Go `CheckoutService` always serializes fresh bytes, while raw client/proxy responses preserve exact wire bytes for digest checks.
  * **One-Call Typed AP2 Mandate Issuance & Bridge Converters:** Add `vdc.IssueOpenCheckoutMandate`, `vdc.IssueOpenPaymentMandate`, `vdc.IssueClosedCheckoutMandate`, and `vdc.IssueClosedPaymentMandate` (populating JWT `jti`, `iat`, `nbf`, `exp` directly from typed mandate structs and attaching `kb+jwt` when requested without untyped `map[string]any` mutation), plus `ap2bridge.ToAP2Money` / `FromAP2Money` and `ap2bridge.SigningKeyToJWK` / `JWKToSigningKey` converters, single-page `SearchCatalogPage` / `SearchLocationsPage` methods alongside `iter.Seq2`, and full `ap2/verify` + `ap2bridge` sentinel mapping in `transport.HTTPStatusForError` (`400`/`401`/`409`/`422`/`503`).
  * **Localhost Loopback Dev Option & Actionable Errors:** Add `WithAllowInsecureLoopback(true)` (strictly scoped to `http://localhost`, `http://127.0.0.1`, and `http://[::1]` for local development and loopback sidecar upstreams, keeping public/RFC 1918 HTTP blocked), update all scheme and SSRF errors to name `WithAllowInsecureLoopback` / `WithAllowPrivateNetworks` explicitly, add Luhn checksum validation to PAN redaction in `transport.SanitizeMessage` so timestamps and numeric IDs are preserved, and normalize MCP `POST /mcp` signature errors to JSON-RPC 2.0 envelopes.
  * **KMS `crypto.Signer` Validation & Caching:** Accept `crypto.Signer` uniformly across all client, server, `ucpcheck`, and example signing options; eagerly validate `signer.Public()` curve compatibility at construction (`P-256` required for UCP RFC 9421 vs. `P-256` or `Ed25519` for AP2 JWS); and wrap signers in a `CachedPublicKeySigner` helper so `SignRequest` / `SignJWS` never trigger per-request KMS `GetPublicKey` RPCs.
* **Cross-Language Conformance & Open-Source Documentation (`5d`):**
  * **Two-Tier Upstream Conformance:** Reconcile `ucp/spec/2026-08-25/` and `ap2/spec/` schemas and MCP tool input schemas against SHA-pinned upstream `Universal-Commerce-Protocol/ucp` and `google-agentic-commerce/AP2` reference repositories (`conformance/upstream-lock.json`). Commit cross-language golden wire vectors inside `ap2/testdata/vectors/` and `ucp/testdata/vectors/` (JCS edge cases, RFC 9421 signatures, RFC 9901 SD-JWT/KB-JWT chains, detached `merchant_authorization`, MCP `tools/call` payloads) executed offline in both workspace and standalone `go test ./...`, and add `.github/workflows/conformance.yml` running containerized upstream reference implementations behind a local TLS termination proxy against both Go handlers and `ucp/transport/proxy`.
  * **Documentation & Governance Layout:** Relocate root `PLAN.md` to `docs/archive/mvp-plan.md`; add `docs/architecture.md`, `docs/gateway-proxy-guide.md`, `docs/merchant-server-guide.md`, `docs/state-stores.md`, `docs/kms-signing.md`, and `docs/releasing.md`; add `ap2/doc.go` (`const SpecVersion = "v0.2"`) and per-module `README.md` files (`ap2/README.md`, `ucp/README.md`, `otel/README.md`) for `pkg.go.dev`; add deterministic `Example*` tests across all published modules and runnable localhost `main.go` demos under `examples/`; and add `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.github/dependabot.yml`, and issue/PR templates.

## Alternatives Considered

### Alternative A: Lowering the Minimum Go Toolchain Floor from `go 1.27` to `go 1.25+`

*   **Pros**: Allows merchant and gateway engineering teams running older Go `1.25` or `1.26` container images with `GOTOOLCHAIN=local` to import the SDK without upgrading their Go compiler.
*   **Cons**: Breaks 22+ test call sites across six packages that rely on Go `1.27`'s `httptest.NewTestServer` inside `testing/synctest` bubbles, requiring a custom in-memory `http.RoundTripper` test harness and pinning older versions of `golang.org/x/*`, `modelcontextprotocol/go-sdk`, and `go.opentelemetry.io/otel`.
*   **Reason for Rejection**: Rejected by author: retained full Go `1.27+` support across the workspace to use standard Go `1.27` `httptest.NewTestServer` and current transitive dependencies without maintaining backport shims.

### Alternative B: Keeping `ap2bridge` as a Fourth Published Go Module

*   **Pros**: Keeps `github.com/abcubed3/ucp-ap2-go/ap2` out of `ucp/go.mod` for callers who use `ucp` without AP2 mandates.
*   **Cons**: Adds an extra published module tag (`ap2bridge/v0.x.0`) to every release wave even though `ap2` has zero external dependencies (`ap2/go.mod` is stdlib-only), and prevents `ucp/transport/proxy` and `ucpcheck` from directly sharing `ap2bridge` helpers without circular module dependencies.
*   **Reason for Rejection**: Rejected by author: folded `ap2bridge` into `ucp/ap2bridge` (keeping `ap2` stdlib-only and `otel` standalone at the matching `ucp` version) so `ucp/go.mod` gains zero third-party dependencies while reducing published module choreography.

### Alternative C: Keeping HTTP and SSE Reverse-Proxy Handlers Outside `ucp/transport`

*   **Pros**: Reduces the surface area of `ucp/transport` by leaving `net/http` reverse-proxy routing, header stripping, and SSE pass-through entirely inside the separate downstream gateway project.
*   **Cons**: Forces every sidecar or gateway adopter to re-implement subtle protocol-mandated HTTP mutations—such as stripping invalidated `Content-Length`, `Content-Digest`, and `ETag` headers after `"ucp"`/`"ap2"` JSON splicing, preserving `http.Flusher` on MCP SSE streams, and wiring `ExpectedCheckoutDigest` verification before forwarding `CompleteCheckout`.
*   **Reason for Rejection**: Rejected by author: chose to ship ready-to-use HTTP and SSE reverse-proxy handlers directly inside `ucp/transport` built atop the shared `EnvelopeEngine`.

### Alternative D: Splitting `ap2` and `ucp` into Separate Git Repositories

*   **Pros**: Gives each protocol its own standalone Git tag namespace (`v0.1.0` instead of `ap2/v0.1.0` and `ucp/v0.1.0`) and independent issue tracker if one specification gains adoption faster than the other.
*   **Cons**: Turns cross-cutting changes spanning `ap2`, `ucp/ap2bridge`, `otel`, and end-to-end checkout integration tests into multi-repository pull requests with version skew during active protocol iteration.
*   **Reason for Rejection**: Rejected by author: prefers maintaining UCP, AP2, their bridge, and OpenTelemetry adapters together inside a single `go.work` repository (`ucp-ap2-go`).

### Alternative E: Bundling Multi-Replica Gateway Deployments and External Database Drivers into `ucp-ap2-go`

*   **Pros**: Provides turnkey Redis, PostgreSQL, or Cloud Spanner session/idempotency/redemption stores and container deployment manifests in one repository.
*   **Cons**: Pulls heavy database client dependencies and infrastructure opinions into a protocol SDK, inflating supply-chain vulnerability scanning and maintenance scope for single-instance Go merchants.
*   **Reason for Rejection**: Rejected by author: the multi-replica managed gateway deployment is a separate downstream project; `ucp-ap2-go` defaults to zero-dependency single-instance in-memory stores behind narrow `context.Context`-first atomic interfaces.

### Alternative F: Supporting Only One UCP Specification Version per SDK Release

*   **Pros**: Keeps `ucp/spec`, `ucp/signing`, and `ucp/negotiate` simpler by assuming a single compiled-in `SpecVersion` string across the entire binary.
*   **Cons**: Makes it impossible for a reverse-proxy UCP gateway or rolling-upgrade merchant server to serve agents still speaking an older UCP date version alongside agents speaking a newly released UCP date version.
*   **Reason for Rejection**: Rejected by author: gateway binaries must negotiate and validate multiple UCP specification versions concurrently in one process.

### Alternative G: Generating Separate Go Struct Packages per UCP Date Version (`ucp/schema/v20260825`, etc.)

*   **Pros**: Gives each UCP specification date an isolated, immutable set of generated Go structs with zero version-codec translation.
*   **Cons**: Fractures every function signature across `ucp/discovery`, `ucp/negotiate`, `ucp/transport`, `ucp/webhooks`, and `ucp/ap2bridge`, forcing Go merchant developers to duplicate `CheckoutService` and `CartService` handlers on every UCP date update—even before a second UCP specification release exists.
*   **Reason for Rejection**: Rejected by author (following multi-lens architectural review): keeping one canonical `ucp/schema` Go struct package backed by a per-version `ucp/spec` wire validator and `VersionCodec` registry enables concurrent multi-version wire support without duplicating Go handler interfaces.

### Alternative H: Tagging the Initial Open-Source Release as `v1.0.0`

*   **Pros**: Signals mature stability to enterprise procurement scanners that filter out `v0.x` libraries.
*   **Cons**: Under Go Semantic Import Versioning, tagging `v1.0.0` locks every exported interface (`EnvelopeHandler`, store SPIs, version codecs) while upstream UCP (`2026-08-25`) and AP2 (`v0.2`) remain pre-1.0, forcing `/v2` module import path churn across `ap2`, `ucp`, and `otel` on the next breaking protocol revision.
*   **Reason for Rejection**: Rejected during architectural analysis: releasing synchronized `v0.1.0` tags allows controlled interface evolution under `v0.x` until upstream UCP and AP2 specifications stabilize at `1.0`.

### Alternative I: Cloning Unpinned Upstream Python/TypeScript `main` Branches on Every Pull Request

*   **Pros**: Detects upstream specification or reference-implementation changes immediately on every pull request.
*   **Cons**: Slows pull request feedback with multi-language package installation, introduces external network flakiness, and blocks unrelated Go bug fixes whenever upstream work-in-progress commits break.
*   **Reason for Rejection**: Rejected during architectural analysis: replaced by committed SHA-pinned cross-language golden wire vectors running offline in `go test ./...` plus a dedicated containerized conformance workflow pinned to immutable upstream commit hashes (`conformance/upstream-lock.json`).

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy**:
    *   **SSRF & Loopback Scoping**: Production defaults continue blocking non-global-unicast and special-purpose IP ranges (`127.0.0.0/8`, RFC 1918, link-local, CGNAT, NAT64/Teredo/6to4) and HTTP redirects; `WithAllowInsecureLoopback(true)` permits plain HTTP strictly on `localhost`, `127.0.0.1`, and `::1` and must be explicitly opted into.
    *   **Outbound Discovery DoS Protection**: Unauthenticated `UCP-Agent` profile resolution is bounded by a global semaphore (default `64` concurrent fetches), deduplicated per request via `context.Context`, and protected by a separate `256`-entry negative-result ring (`15s` TTL) that never evicts valid cached profiles.
    *   **Fail-Closed Session Locks & PII Scrubbing**: Cache or restart misses on `UpdateCheckout` / `CompleteCheckout` fail closed when AP2 mandates or locked capabilities are present without verifiable session state; Luhn-validated PAN, email, and phone scrubbing runs on all recoverable error prose; and URL `userinfo` credentials are stripped before span attribute recording.
*   **Performance, Memory & Quota Economics**:
    *   **Session & Replay Memory Bounds**: Pre-completion checkout state in `CheckoutSessionStore` stores fixed ~96-byte digest/amount records (`<= 512 KiB` at 4,096 active checkouts) with mandatory TTL expiration and terminal deletion, and in-memory `RedemptionGuard` uses an expiry min-heap (`O(1)` next-expiry peek, `O(log N)` push/evict) instead of `O(N)` map scans under mutex.
    *   **LLM Token & KMS QPS Efficiency**: Capability-filtered MCP `tools/list` and optional `StructuredContent`-only tool responses eliminate ~1,000–1,500 wasted prompt tokens per turn and 2x response duplication; `CachedPublicKeySigner` eliminates per-signature KMS `GetPublicKey` RPCs, and `docs/kms-signing.md` documents regional KMS QPS sizing (4–8 signatures per full checkout lifecycle) and bounded signer RPC timeouts.
*   **Rollout, Versioning & Rollback**:
    *   `MerchantService`, `Hook`, `Observer`, `VerifyDirect`, and `VerifyAutonomous` remain source-compatible for existing workspace callers.
    *   Topological release automation validates `GOWORK=off` builds and `gorelease` API diffs before pushing tags; if Wave 2 (`ucp/v0.x.0` or `otel/v0.x.0`) fails verification prior to push, no downstream module tags are published, and post-push regressions are remediated via forward patch tags (`v0.x.1`) plus `retract` directives in `go.mod` (never force-deleting indexed tags).

--------------------------------------------------------------------------------

### Additional Resources

*   Universal Commerce Protocol (`2026-08-25`) specification: https://ucp.dev/2026-08-25/specification/overview/
*   Agent Payments Protocol (`v0.2`) specification: https://ap2-protocol.org/ap2/specification/
*   Model Context Protocol (`2025-06-18`) Streamable HTTP specification: https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http
*   Cryptographic & HTTP wire RFCs: RFC 8785 (JCS), RFC 8941 (Structured Fields), RFC 9421 (HTTP Message Signatures), RFC 9530 (`Content-Digest`), RFC 9901 (SD-JWT & `kb+jwt`)
*   Predecessor ideation brief: `../../concepts_brief.md`

### Future Improvements

*   **Envelope-Encrypted Local Signing Keys for High-QPS Gateways**: Add an optional helper pattern for short-lived local ECDSA P-256 keys wrapped by Cloud KMS so gateways exceeding 500 checkouts/second avoid regional asymmetric KMS `Sign` quota ceilings.
*   **Additional Transport Bindings**: Promote `a2a` and `embedded` checkout extension descriptors into full turnkey client/server adapters once upstream UCP publishes normative wire test suites for those bindings.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Execution Phases and Build Checkpoints

Implementers must execute the file changes below in six sequential, self-contained phases so `go test ./ap2/... ./ucp/... ./otel/... ./examples/...` under `go.work` compiles and passes at the end of every phase:

1. **Phase 1 — `ap2` Core Readiness: `doc.go`, `SpanObserver`, `CachedPublicKeySigner`, Typed Mandate Issuance, Fast-Path Verification & Fuzz/Vector Suites (Items 1–15):** Verify `ap2/go.mod` stays stdlib-only, add `ap2/doc.go`, extend `ap2/telemetry`, `ap2/vdc`, and `ap2/verify` with active span hooks, `CachedPublicKeySigner`, one-call typed mandate issuance (`HolderSigner`-backed `kb+jwt`), and `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path verification, and add `FuzzCanonicalize`, `ap2` `Example_*` tests, and offline golden vectors under `ap2/testdata/vectors/`.
2. **Phase 2 — `ucp` Leaf Protocol Layer: `ucp/telemetry` `SpanHook` & `PropagationHook`, `ucp/discovery` Loopback & DoS Bounds, `ucp/signing`, and Multi-Version `ucp/negotiate` (Items 16–26):** Add `SpanHook` and stdlib-only `PropagationHook` (with unit tests) in `ucp/telemetry`, add `WithAllowInsecureLoopback` across `ucp/discovery/{url.go,authority.go,fetcher.go}` plus outbound fetch concurrency and negative-cache bounds, preserve RFC 8941 `version` in `signing.ParseUCPAgent` and add `ValidateP256Signer`, and add `(Name, Version)`-indexed `IntersectMultiContext` and `EnforceSessionLockStrict` in `ucp/negotiate`.
3. **Phase 3 — Active OpenTelemetry Span Parenting, W3C Propagation & SDK-Free Spy Unit Tests (Items 27–31):** Upgrade `otel/ap2otel` and `otel/ucpotel` to implement `SpanObserver`, `SpanHook`, and `PropagationHook` (passing `trace.WithTimestamp` from configured clocks and continuing to emit `MetricDiscoveryCacheHits`), add deterministic W3C `TraceContext` propagation, scrub URL `userinfo` credentials, and add API-only spy unit tests (`observer_test.go`, `hook_test.go`).
4. **Phase 4 — Versioned `ucp/spec` Registry, `WireJSON` Schema Model, Atomic Store SPIs, `EnvelopeEngine`, Capability-Split Transports, `ucp/ap2bridge` Consolidation, `examples` Migration & Standalone Manifests (Items 32–134):** Relocate `ucp/spec` under `ucp/spec/2026-08-25/` and add `ucp/spec/registry.go` over the UCP Draft 2020-12 schema subset validator; regenerate `ucp/schema` with unexported `wireJSON` helpers and `VersionCodec`; add the five atomic store SPIs, `EnvelopeEngine`, capability-split `rest`/`mcp` handlers, `ucp/ap2bridge`, and `ucp/transport/proxy`; migrate `go.work`, `examples/*`, and `otel/otel_test.go` -> `examples/otel_sdk_test.go`; and add `./scripts/verify-standalone.sh` while removing `replace` and `otel/sdk` directives from `ucp/go.mod` and `otel/go.mod`.
5. **Phase 5 — Release Automation, CI Workflows & Containerized Upstream Conformance (Items 135–140):** Add `./scripts/release.sh`, update `.github/workflows/ci.yml` and `.github/workflows/release.yml`, pin upstream UCP and AP2 reference commits in `./conformance/upstream-lock.json`, and add `./scripts/run-upstream-conformance.sh` and `.github/workflows/conformance.yml`.
6. **Phase 6 — Repository Hygiene, Templates & Open-Source Governance Documentation (Items 141–159):** Add Dependabot and GitHub issue/PR templates, archive root `PLAN.md` to `docs/archive/mvp-plan.md`, and write root/per-module `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `docs/*.md` guides.

### Target Files to Create/Modify

#### 1. `./ap2/go.mod` (Modify)

*   **Type / Scope**: Go Module Manifest (`github.com/abcubed3/ucp-ap2-go/ap2`)
*   **Proposed Changes**: Verify `go 1.27` with zero `require` and zero `replace` directives so `ap2` remains stdlib-only.

#### 2. `./ap2/doc.go` (Create)

*   **Type / Scope**: Go Package Documentation (`package ap2`)
*   **Proposed Changes**: Export `const SpecVersion = "v0.2"` and document package navigation across `jcs`, `mandate`, `vdc`, `verify`, `receipt`, `a2a`, and `telemetry` so importing the module root compiles and renders on `pkg.go.dev`.

#### 3. `./ap2/telemetry/telemetry.go` (Modify)

*   **Type / Scope**: `ap2` Telemetry SPI
*   **Proposed Changes**:
    *   Add `Err error` onto `VerifyEvent` alongside `ErrCode string`, plus `Nop() Observer` and `Safe(Observer) Observer` helpers matching `ucp/telemetry`.
    *   Define `type SpanObserver interface { Observer; StartVerify(ctx context.Context, mode string) (context.Context, func(VerifyEvent)) }` and `StartVerify(ctx context.Context, obs Observer, mode string) (context.Context, func(VerifyEvent))` falling back to `Observer.OnVerify` when `obs` does not implement `SpanObserver`.

#### 4. `./ap2/telemetry/telemetry_test.go` (Create)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Test `Nop()`, `Safe(nil)`, post-hoc `Observer` fallback, and `SpanObserver` context propagation and panic-freedom.

#### 5. `./ap2/vdc/jws.go` (Modify)

*   **Type / Scope**: `ap2` JWS & Signer Utilities
*   **Proposed Changes**: Add `type CachedPublicKeySigner struct` and `NewCachedPublicKeySigner(signer crypto.Signer) (*CachedPublicKeySigner, error)` validating `signer.Public()` once (`*ecdsa.PublicKey` P-256 or `ed25519.PublicKey`) and caching the public key for all subsequent `Public()` and `Sign()` calls so KMS signers avoid per-signature network lookups.

#### 6. `./ap2/vdc/sdjwt.go` (Modify)

*   **Type / Scope**: `ap2` Typed Mandate Issuance API
*   **Proposed Changes**:
    *   Add `HolderSigner crypto.Signer` onto `KeyBindingOptions` so `IssueOpenCheckoutMandate` and `IssueOpenPaymentMandate` sign the issuer SD-JWT with the human user's `signer` and sign the attached `kb+jwt` with `opts.KeyBinding.HolderSigner` (returning an error wrapping `ErrMissingKeyBinding` if `opts.KeyBinding != nil && opts.KeyBinding.HolderSigner == nil`).
    *   Export `MandateIssueOptions` and one-call typed mandate constructors:
        ```go
        type MandateIssueOptions struct {
            Type                string
            KeyID               string
            IncludeJWK          bool
            JTI                 string
            Issuer              string
            Subject             string
            Audience            string
            SelectivelyDisclose []string
            CNF                 *JWK
            KeyBinding          *KeyBindingOptions
        }
        ```
        alongside `IssueOpenCheckoutMandate(signer crypto.Signer, m *mandate.OpenCheckoutMandate, opts MandateIssueOptions) (string, error)`, `IssueOpenPaymentMandate(...)`, `IssueClosedCheckoutMandate(...)`, and `IssueClosedPaymentMandate(...)`.
    *   Validate `m.Validate()` and populate standard JWT claims with the following rules:
        *   `jti`: `opts.JTI` when non-empty, otherwise `m.MandateID`.
        *   `iat`, `nbf`, `exp`: copied from `IssuedAt`, `NotBefore`, and `ExpiresAt` when `> 0` and omitted when `0`.
        *   `iss`, `sub`: `opts.Issuer` / `opts.Subject` when non-empty, falling back to `Open*Mandate.Issuer` / `Subject` on Open mandates and omitted on Closed mandates when `opts.Issuer` / `opts.Subject` are empty.
        *   `aud`: `opts.Audience` when non-empty.
    *   Issue the SD-JWT via `IssueSDJWT` and attach `kb+jwt` via `AttachKeyBinding` when `opts.KeyBinding != nil`.

#### 7. `./ap2/vdc/vdc_test.go` (Modify)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Add tests for `NewCachedPublicKeySigner` (verifying `Public()` is invoked once across 10 signatures and unsupported curves such as P-384 fail eagerly) and all four `Issue*Mandate` helpers (verifying separate user `signer` + agent `HolderSigner` key binding, `IncludeJWK`, `jti`/`iat`/`nbf`/`exp`/`iss`/`sub`/`aud`/`cnf` claims, nil `HolderSigner` rejection, and round-trip verification through `verify.VerifyAutonomous`).

#### 8. `./ap2/jcs/fuzz_test.go` (Create)

*   **Type / Scope**: Fuzz Test
*   **Proposed Changes**: Add `FuzzCanonicalize(f *testing.F)` testing UTF-16 key ordering, duplicate-key rejection (including excluded top-level keys), surrogate pairs, deep nesting bounds, and pooled buffer non-aliasing under concurrent calls.

#### 9. `./ap2/verify/errors.go` (Modify)

*   **Type / Scope**: `ap2` Verification Sentinel Errors
*   **Proposed Changes**: Export `ErrMissingCheckoutBinding = fmt.Errorf("%w: missing checkout payload or expected checkout digest/total", ErrCheckoutDigestMismatch)` (preserving backward compatibility with `errors.Is(err, ErrCheckoutDigestMismatch)` in existing callers while allowing specific `errors.Is(err, ErrMissingCheckoutBinding)` checks) and map `ErrMissingCheckoutBinding` to `"missing_checkout_binding"` before `ErrCheckoutDigestMismatch` in `ErrorCode(err error) string`.

#### 10. `./ap2/verify/verify.go` (Modify)

*   **Type / Scope**: `ap2` Stateless Mandate Chain Verifier
*   **Proposed Changes**:
    *   Add `ExpectedCheckoutDigest string` and `ExpectedTotal *mandate.Money` to `DirectInput` and `AutonomousInput`.
    *   Export `VerifyDirectContext(ctx context.Context, input DirectInput, opts VerifyOptions) (*VerifiedSummary, error)` and `VerifyAutonomousContext(ctx context.Context, input AutonomousInput, opts VerifyOptions) (*VerifiedSummary, error)` (having `VerifyDirect` and `VerifyAutonomous` delegate to them) wrapped in `telemetry.StartVerify`.
    *   Implement the digest fast-path when `len(input.CheckoutPayload) == 0`: if `!opts.AllowMissingCheckoutPayload` and either `input.ExpectedCheckoutDigest == ""` or `input.ExpectedTotal == nil`, fail closed with `ErrMissingCheckoutBinding`; otherwise compare `ClosedCheckoutMandate.CheckoutHash` against `input.ExpectedCheckoutDigest` using `crypto/subtle.ConstantTimeCompare` (returning `ErrCheckoutDigestMismatch` on mismatch), verify `ClosedCheckoutMandate.Total == *input.ExpectedTotal` (returning `ErrCheckoutDigestMismatch` on mismatch), and verify `ClosedPaymentMandate.Amount == *input.ExpectedTotal` (returning `ErrPaymentBindingMismatch` on mismatch).

#### 11. `./ap2/verify/verify_test.go` (Modify)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Add unit tests for `VerifyDirectContext` and `VerifyAutonomousContext` exercising the `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path (happy path, tampered digest -> `ErrCheckoutDigestMismatch`, checkout total mismatch -> `ErrCheckoutDigestMismatch`, payment amount mismatch -> `ErrPaymentBindingMismatch`, missing `ExpectedTotal` -> `ErrMissingCheckoutBinding` & `ErrCheckoutDigestMismatch`, and `SpanObserver` parent-context propagation).

#### 12. `./ap2/example_test.go` (Create)

*   **Type / Scope**: Testable GoDoc Examples (`package ap2_test`)
*   **Proposed Changes**: Add deterministic package-level GoDoc examples `Example_issueClosedCheckoutMandate`, `Example_verifyAutonomousContext`, `Example_cachedPublicKeySigner`, and `Example_signPaymentReceipt` (calling `receipt.SignPaymentReceipt`) using `Example_<suffix>` naming so `go vet`'s `tests` analyzer passes on `package ap2_test`.

#### 13. `./ap2/testdata/vectors/jcs_vectors.json` (Create)

*   **Type / Scope**: Cross-Language RFC 8785 JCS Golden Vectors (`ap2` Module-Local)
*   **Proposed Changes**: Commit UTF-16 sorting, ECMAScript float/integer boundary, and top-level `"ap2"` stripping test vectors inside `./ap2/testdata/vectors/` so standalone `ap2` module copies and module zips include them.

#### 14. `./ap2/testdata/vectors/sdjwt_mandate_vectors.json` (Create)

*   **Type / Scope**: Cross-Language AP2 `v0.2` SD-JWT & `kb+jwt` Vectors (`ap2` Module-Local)
*   **Proposed Changes**: Commit Direct and Autonomous Open/Closed mandate chains, `cnf` bindings, and signed Checkout/Payment Receipt vectors (`ES256` and `EdDSA`) inside `./ap2/testdata/vectors/`.

#### 15. `./ap2/conformance_vectors_test.go` (Create)

*   **Type / Scope**: Offline Cross-Language Vector Test (`package ap2_test`)
*   **Proposed Changes**: Verify `./testdata/vectors/jcs_vectors.json` and `./testdata/vectors/sdjwt_mandate_vectors.json` during both workspace and standalone `go test ./...` runs.

#### 16. `./ucp/telemetry/telemetry.go` (Modify)

*   **Type / Scope**: `ucp` Zero-Dependency Telemetry, Span Lifecycle & Propagation SPI
*   **Proposed Changes**:
    *   Add `SpecVersion string` and `CacheOutcome string` (`"hit"`, `"revalidated"`, `"miss"`, `"negative_hit"`, `"error"`) onto `DiscoveryEvent`, `NegotiateEvent`, and `TransportEvent`.
    *   Export `SignatureRejectEvent`, `MCPSessionEvent`, and `AP2BridgeEvent` (`Operation`, `Mode`, `Outcome`, `ReasonCode`, `Duration`, `Err`).
    *   Export `SpanHook` and `PropagationHook` plus top-level fallback helpers (`StartDiscovery`, `StartNegotiate`, `StartTransportCall`, `StartWebhook`, `StartAP2Bridge`, `ExtractHTTP`, `InjectHTTP`, `ExtractMeta`, `InjectMeta`) that fall back to `Hook.On*` or no-ops when unimplemented:
        ```go
        type SpanHook interface {
            Hook
            StartDiscovery(ctx context.Context, baseURL string) (context.Context, func(DiscoveryEvent))
            StartNegotiate(ctx context.Context, merchantURL, agentProfile string) (context.Context, func(NegotiateEvent))
            StartTransportCall(ctx context.Context, role, transportName, op string) (context.Context, func(TransportEvent))
            StartWebhook(ctx context.Context, direction, eventType string) (context.Context, func(WebhookEvent))
            StartAP2Bridge(ctx context.Context, op, mode string) (context.Context, func(AP2BridgeEvent))
        }

        type PropagationHook interface {
            ExtractHTTP(ctx context.Context, h http.Header) context.Context
            InjectHTTP(ctx context.Context, h http.Header)
            ExtractMeta(ctx context.Context, meta map[string]any) context.Context
            InjectMeta(ctx context.Context, meta map[string]any)
        }
        ```

#### 17. `./ucp/telemetry/telemetry_test.go` (Create)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Test `Nop()`, `Safe(nil)`, `SpanHook` delegation and `Hook.On*` fallback across all five `Start*` helpers, and `PropagationHook` carrier round-trips and no-op fallbacks.

#### 18. `./ucp/discovery/url.go` (Modify)

*   **Type / Scope**: Endpoint & Loopback URL Validator
*   **Proposed Changes**:
    *   Export `type URLValidationOptions struct { AllowInsecureLoopback bool }`, `ValidateURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error)` (with `ValidateHTTPSURL` delegating with `URLValidationOptions{}`), `ValidateEndpointURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error)`, `ValidateContinueURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error)`, and `EndpointURLWithOptions(baseURL string, opts URLValidationOptions) (*url.URL, error)` permitting `http://localhost`, `http://127.0.0.1`, and `http://[::1]` (with optional port) only when `opts.AllowInsecureLoopback` is true while rejecting `http://` on RFC 1918 or public hosts, `userinfo`, query strings, fragments, and trailing slashes on endpoints.
    *   Update scheme and SSRF error messages to name `WithAllowInsecureLoopback(true)` and `WithAllowPrivateNetworks(true)` explicitly.
    *   Export `ScrubURLForTelemetry(raw string) string` stripping `userinfo` credentials and truncating at 512 bytes.

#### 19. `./ucp/discovery/authority.go` (Modify)

*   **Type / Scope**: Profile Binding & Authority Validator
*   **Proposed Changes**: Export `VerifyProfileAuthoritiesWithOptions(p *Profile, opts URLValidationOptions) error` validating `b.Endpoint` via `ValidateEndpointURLWithOptions(b.Endpoint, opts)` and `b.ContinueURL` via `ValidateContinueURLWithOptions(b.ContinueURL, opts)` (keeping capability/service `spec` and `schema` authority URLs HTTPS-only in `VerifyAuthority`), and keep `VerifyProfileAuthorities(p *Profile) error` delegating with zero `URLValidationOptions{}`.

#### 20. `./ucp/discovery/fetcher.go` (Modify)

*   **Type / Scope**: SSRF-Hardened `/.well-known/ucp` Fetcher
*   **Proposed Changes**:
    *   Add `WithAllowInsecureLoopback(allow bool)` (passing `URLValidationOptions{AllowInsecureLoopback: allow}` into `EndpointURLWithOptions` and `VerifyProfileAuthoritiesWithOptions`, and permitting loopback dial targets `127.0.0.1`/`::1` while keeping RFC 1918 blocked unless `WithAllowPrivateNetworks(true)` is also set).
    *   Add `WithMaxConcurrentFetches(n int)` (default `64` buffered channel semaphore) and `WithNegativeCache(maxEntries int, ttl time.Duration)` (default `256`-entry negative-cache ring with `15s` TTL that does not evict cached valid profiles from the internal ETag/TTL LRU cache).
    *   Wrap fetches in `telemetry.StartDiscovery`, inject outbound headers via `telemetry.InjectHTTP`, and sanitize `DiscoveryEvent.BaseURL` via `ScrubURLForTelemetry`.

#### 21. `./ucp/discovery/discovery_test.go` (Modify)

*   **Type / Scope**: Unit & `synctest` Test
*   **Proposed Changes**: Add tests for `WithAllowInsecureLoopback(true)` + `EndpointURLWithOptions` + `VerifyProfileAuthoritiesWithOptions` allowing `http://127.0.0.1:8080` while rejecting `http://10.0.0.1:8080`, actionable SSRF/scheme error text, semaphore bounding under 200 concurrent tarpit URLs, negative-cache ring isolation preserving valid LRU entries, and `userinfo` scrubbing on telemetry events.

#### 22. `./ucp/signing/sfv.go` (Modify)

*   **Type / Scope**: RFC 8941 `UCP-Agent` & Structured Fields
*   **Proposed Changes**:
    *   Add `Version string` and `Members map[string]SFVMember` onto `UCPAgent`.
    *   Export `ParseUCPAgentWithOptions(header string, allowInsecureLoopback bool) (UCPAgent, error)` returning `UCPAgent` by value (matching `ParseUCPAgent(header string) (UCPAgent, error)`, which delegates with `false`), validating `profile` via `discovery.ValidateURLWithOptions`, accepting optional `YYYY-MM-DD` `version` either as an RFC 8941 dictionary member (`profile="https://...", version="2026-08-25"`) or as an item parameter on `profile` (`profile="https://...";version="2026-08-25"`), validating `YYYY-MM-DD` syntax when present, and preserving extra dictionary members in `Members`.
    *   Export `FormatUCPAgentWithOptions(profileURL, version string, allowInsecureLoopback bool) (string, error)` (validating `profileURL` via `discovery.ValidateURLWithOptions`) and `FormatUCPAgentWithVersion(profileURL, version string) (string, error)` emitting `profile="<url>", version="<YYYY-MM-DD>"` when `version != ""` (or `profile="<url>"` when `version == ""`).

#### 23. `./ucp/signing/httpsig.go` (Modify)

*   **Type / Scope**: RFC 9421 HTTP Message Signatures & Key Validation
*   **Proposed Changes**: Export `type CachedP256Signer struct` and `ValidateP256Signer(signer crypto.Signer) (*CachedP256Signer, error)` eagerly verifying `signer.Public()` is an `*ecdsa.PublicKey` on `elliptic.P256()` (contrasting UCP RFC 9421's P-256 requirement with AP2's P-256/Ed25519 support in the error message) and caching `PublicKey() *ecdsa.PublicKey`; export `ErrorCode(err error) string` for signature rejection telemetry; and include `@path` / `WithBasePath` diagnostic hints on signature mismatch errors.

#### 24. `./ucp/signing/signing_test.go` (Modify)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Test `ParseUCPAgent` / `FormatUCPAgentWithVersion` round-tripping dictionary member and item-parameter `version="2026-08-25"`, `ParseUCPAgentWithOptions` / `FormatUCPAgentWithOptions` loopback handling, eager Ed25519 rejection and public-key caching count in `ValidateP256Signer`, and `@path` mismatch diagnostics.

#### 25. `./ucp/negotiate/negotiate.go` (Modify)

*   **Type / Scope**: Multi-Version Capability & Extension Negotiation Engine
*   **Proposed Changes**:
    *   Export `type CapabilityKey struct { Name, Version string }`, `WithRequestedVersion(version string) Option`, and `IntersectMultiContext(ctx context.Context, serverProfiles []*discovery.Profile, agent *discovery.Profile, opts ...Option) (*NegotiatedSession, error)` selecting the first server-ordered profile matching the requested `UCP-Agent` version hint (when non-empty) or `agent.UCP.Version`.
    *   Index capabilities by `CapabilityKey{Name, Version}` so multi-version capability entries never overwrite map slots; resolve `Capability.Extends` parent names by matching `(parentName, c.Version)` first and falling back to any active negotiated version of `parentName`; and preserve `NegotiatedSession.CapabilityMap map[string]discovery.Capability` alongside `Version string`.
    *   Export `EnforceSessionLockStrict(prev *NegotiatedSession, prevKnown bool, curr *NegotiatedSession) error` failing closed with `ErrAP2SessionStateUnknown` (defined in `negotiate` and aliased in `transport`) when `!prevKnown` and `curr` requests or carries AP2 capabilities, and wrap negotiation in `telemetry.StartNegotiate`.

#### 26. `./ucp/negotiate/negotiate_test.go` (Modify)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Add tests for `IntersectMultiContext` across `["2026-11-15", "2026-08-25"]` server profiles, `(Name, Version)` capability coexistence and `Extends` parent resolution, `WithRequestedVersion` selection, and `EnforceSessionLockStrict` fail-closed behavior on unknown prior state.

#### 27. `./otel/doc.go` (Modify)

*   **Type / Scope**: Package Documentation (`package otel`)
*   **Proposed Changes**: Document active span parenting, W3C propagation configuration, metric names/attributes, and zero-`otel/sdk` dependency guarantee.

#### 28. `./otel/ap2otel/observer.go` (Modify)

*   **Type / Scope**: OpenTelemetry `ap2` Adapter
*   **Proposed Changes**: Implement `ap2telemetry.SpanObserver` (`StartVerify`) starting active spans in `ctx` before verification begins (passing `trace.WithTimestamp(o.clock())` on both `tracer.Start` and `span.End` so deterministic test clocks remain accurate) and recording `ap2.verify.duration` + `ap2.verify.total` with bounded `ap2.error_code`.

#### 29. `./otel/ap2otel/observer_test.go` (Create)

*   **Type / Scope**: SDK-Free Unit Test & GoDoc Example
*   **Proposed Changes**: Verify active span creation, `WithClock` timestamp propagation, parent context propagation, and metric attributes using an in-package `trace.TracerProvider` / `metric.MeterProvider` spy (importing zero `otel/sdk` packages) plus `ExampleNewObserver`.

#### 30. `./otel/ucpotel/hook.go` (Modify)

*   **Type / Scope**: OpenTelemetry `ucp` Adapter & W3C Propagator
*   **Proposed Changes**:
    *   Implement `ucptelemetry.SpanHook` (`StartDiscovery`, `StartNegotiate`, `StartTransportCall`, `StartWebhook`, `StartAP2Bridge`) and `ucptelemetry.PropagationHook` (`ExtractHTTP`, `InjectHTTP`, `ExtractMeta`, `InjectMeta`) on the concrete `*hook` returned by `NewHook`, passing `trace.WithTimestamp(h.clock())` on both `tracer.Start` and `span.End` so `WithClock` assertions in existing tests remain deterministic.
    *   Add `WithPropagator(p propagation.TextMapPropagator) Option` defaulting deterministically to `propagation.TraceContext{}` when `WithPropagator` is not supplied.
    *   Continue incrementing `MetricDiscoveryCacheHits` (`"ucp.discovery.cache_hits"` with `attribute.Bool("ucp.revalidated", ev.Revalidated)`) when `ev.CacheHit` is true in both `OnDiscovery` and `StartDiscovery` alongside `MetricDiscoveryRequests = "ucp.discovery.requests"` (unit `"{request}"`, attribute `ucp.cache.outcome`), and export `SpanAP2Bridge = "ucp.ap2bridge.complete"`, `MetricSignatureRejections = "ucp.signature.rejections"` (unit `"{rejection}"`, attribute `ucp.reject.reason`), `MetricMCPSessions = "ucp.mcp.sessions"` (unit `"{event}"`, attribute `ucp.mcp.event`), and `MetricAP2BridgeCompletions = "ucp.ap2bridge.completions"` (unit `"{completion}"`, attributes `ucp.outcome`, `ucp.reason`), plus `ucp.status_code` and `ucp.version` attributes on `MetricServerDuration` / `MetricClientDuration`.
    *   Scrub and truncate URL attributes via `discovery.ScrubURLForTelemetry`.

#### 31. `./otel/ucpotel/hook_test.go` (Create)

*   **Type / Scope**: SDK-Free Unit Test & GoDoc Example
*   **Proposed Changes**: Verify active span parenting, `WithClock` span timestamps, `PropagationHook` W3C HTTP header and MCP `_meta` round-trips, `MetricDiscoveryCacheHits` emission alongside `MetricDiscoveryRequests`, `userinfo` URL scrubbing, and rejection counter recording using API-only spies plus `ExampleNewHook`.

#### 32. `./ucp/spec/ucp-lock.json` (Delete)

*   **Type / Scope**: Relocated Spec Lockfile
*   **Proposed Changes**: Delete after relocating to `./ucp/spec/2026-08-25/lock.json`.

#### 33. `./ucp/spec/schemas/cart.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/cart.schema.json`.

#### 34. `./ucp/spec/schemas/catalog.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/catalog.schema.json`.

#### 35. `./ucp/spec/schemas/checkout.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/checkout.schema.json`.

#### 36. `./ucp/spec/schemas/discount.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/discount.schema.json`.

#### 37. `./ucp/spec/schemas/error.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/error.schema.json`.

#### 38. `./ucp/spec/schemas/fulfillment.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/fulfillment.schema.json`.

#### 39. `./ucp/spec/schemas/location.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/location.schema.json`.

#### 40. `./ucp/spec/schemas/loyalty.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/loyalty.schema.json`.

#### 41. `./ucp/spec/schemas/order.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/order.schema.json`.

#### 42. `./ucp/spec/schemas/profile.schema.json` (Delete)

*   **Type / Scope**: Relocated Schema Snapshot
*   **Proposed Changes**: Delete after moving to `./ucp/spec/2026-08-25/schemas/profile.schema.json`.

#### 43. `./ucp/spec/2026-08-25/lock.json` (Create)

*   **Type / Scope**: Versioned UCP Spec Lockfile
*   **Proposed Changes**: Create SHA-256 lockfile for UCP `2026-08-25` sharing common `spec` (`"UCP"`), `version` (`"2026-08-25"`), and `files` (`map[string]{sha256}`) keys with `./ap2/spec/lock.json` while retaining UCP-specific `repository` and `ref` provenance fields.

#### 44. `./ucp/spec/2026-08-25/schemas/cart.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `cart.schema.json` under `2026-08-25/schemas/`.

#### 45. `./ucp/spec/2026-08-25/schemas/catalog.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `catalog.schema.json` under `2026-08-25/schemas/`.

#### 46. `./ucp/spec/2026-08-25/schemas/checkout.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `checkout.schema.json` under `2026-08-25/schemas/`.

#### 47. `./ucp/spec/2026-08-25/schemas/discount.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `discount.schema.json` under `2026-08-25/schemas/`.

#### 48. `./ucp/spec/2026-08-25/schemas/error.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `error.schema.json` under `2026-08-25/schemas/`.

#### 49. `./ucp/spec/2026-08-25/schemas/fulfillment.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `fulfillment.schema.json` under `2026-08-25/schemas/`.

#### 50. `./ucp/spec/2026-08-25/schemas/location.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `location.schema.json` under `2026-08-25/schemas/`.

#### 51. `./ucp/spec/2026-08-25/schemas/loyalty.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `loyalty.schema.json` under `2026-08-25/schemas/`.

#### 52. `./ucp/spec/2026-08-25/schemas/order.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `order.schema.json` under `2026-08-25/schemas/`.

#### 53. `./ucp/spec/2026-08-25/schemas/profile.schema.json` (Create)

*   **Type / Scope**: Versioned UCP `2026-08-25` JSON Schema
*   **Proposed Changes**: Relocate `profile.schema.json` under `2026-08-25/schemas/`.

#### 54. `./ucp/internal/schematest/validator.go` (Modify)

*   **Type / Scope**: Pure-Go UCP Draft 2020-12 Schema Subset Validator
*   **Proposed Changes**: Update package documentation to reflect shared runtime (`ucp/spec`) and test (`ucp/schema`) validation of the UCP Draft 2020-12 schema subset, pre-compile and cache all `"pattern"` regular expressions during `Compile` so runtime `ValidateJSON` / `ValidateDefJSON` calls allocate zero `regexp.Compile` instances, and replace `"schematest:"` error prefixes with `"schema:"`.

#### 55. `./ucp/spec/registry.go` (Create)

*   **Type / Scope**: Multi-Version UCP Spec & Wire Validator Registry (`package spec`)
*   **Proposed Changes**:
    *   Embed `2026-08-25/lock.json` and all 10 `2026-08-25/schemas/*.schema.json` files via `//go:embed` and validate payloads using the pure-Go validator for the UCP Draft 2020-12 schema subset in `ucp/internal/schematest` (`schematest.Compile`).
    *   Export `Bundle`, `Registry`, and registration/lookup methods:
        ```go
        type Bundle struct {
            Version  string
            LockJSON []byte
            Schemas  map[string][]byte // keyed by stem, e.g. "checkout", "cart", "catalog"
        }
        ```
        alongside `DefaultRegistry() *Registry`, `NewRegistry() *Registry`, `(*Registry).Register(bundle Bundle) error`, `(*Registry).SupportedVersions() []string`, and `(*Registry).ValidateWirePayload(version, schemaRef string, raw []byte) error` accepting any of the 10 root stems (`"cart"`, `"catalog"`, `"checkout"`, `"discount"`, `"error"`, `"fulfillment"`, `"location"`, `"loyalty"`, `"order"`, `"profile"`) or `<stem>#/$defs/<Def>` pointers.
    *   Export `ValidateOperationRequest(version, op string, raw []byte) error` and `ValidateOperationResponse(version, op string, raw []byte) error` mapped across all 13 `transport.Op*` names:
        *   `search_catalog`: request `"catalog#/$defs/CatalogSearchRequest"` (empty/`{}` allowed) -> response `"catalog#/$defs/CatalogSearchResponse"`.
        *   `lookup_catalog_item`: request empty/ID-only allowed -> response `"catalog"`.
        *   `search_locations`: request `"location#/$defs/LocationSearchRequest"` (empty/`{}` allowed) -> response `"location#/$defs/LocationSearchResponse"`.
        *   `lookup_location`: request empty/ID-only allowed -> response `"location"`.
        *   `create_cart`: request `"cart#/$defs/CreateCartRequest"` -> response `"cart"`.
        *   `get_cart`: request empty/ID-only allowed -> response `"cart"`.
        *   `update_cart`: request `"cart#/$defs/UpdateCartRequest"` -> response `"cart"`.
        *   `cancel_cart`: request empty/ID-only allowed -> response empty (`len(raw) == 0`) or `"cart"`.
        *   `create_checkout`: request `"checkout#/$defs/CreateCheckoutRequest"` -> response `"checkout"` (or `"error"` when recoverable decline).
        *   `get_checkout`: request empty/ID-only allowed -> response `"checkout"`.
        *   `update_checkout`: request `"checkout#/$defs/UpdateCheckoutRequest"` -> response `"checkout"` (or `"error"`).
        *   `complete_checkout`: request `"checkout#/$defs/CompleteCheckoutRequest"` (empty/`{}` allowed) -> response `"checkout"` (or `"error"`).
        *   `cancel_checkout`: request empty/ID-only allowed -> response `"checkout"`.

#### 56. `./ucp/spec/registry_test.go` (Create)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Verify embedded SHA-256 integrity of `2026-08-25`, all 10 root stems and 13 operation request/response mappings (including `CatalogSearchResponse`, `LocationSearchResponse`, and empty `cancel_cart` response), concurrent registration of a synthetic second UCP version (`2026-11-15`), and rejection of unknown versions or schema-invalid wire JSON.

#### 57. `./ucp/doc.go` (Modify)

*   **Type / Scope**: Go Package Documentation (`package ucp`)
*   **Proposed Changes**: Export `SupportedSpecVersions() []string` delegating to `spec.DefaultRegistry().SupportedVersions()` alongside `SpecVersion` and document `ucp/ap2bridge` and `ucp/transport/proxy` in the package overview.

#### 58. `./ucp/internal/cmd/ucpgen/main.go` (Modify)

*   **Type / Scope**: Schema Code Generator CLI
*   **Proposed Changes**: Default `-spec` flag to `../spec/2026-08-25` and add `-spec-root ../spec` version discovery for `SupportedSpecVersions` generation.

#### 59. `./ucp/internal/cmd/ucpgen/generator.go` (Modify)

*   **Type / Scope**: Pure-Go AST Schema Generator
*   **Proposed Changes**:
    *   Parse the updated `lock.json` format (`spec`, `version`, `files: map[string]{sha256}`), filtering `files` strictly to `schemas/*.schema.json` entries, and emit `SupportedSpecVersions = []string{"2026-08-25"}` in `version_gen.go`.
    *   On `x-ucp-raw-json` types (`Checkout`), replace the exported `RawJSON json.RawMessage` field with unexported `wireJSON []byte` and generated methods `WireJSON() []byte` (returning a defensive clone), `SetWireJSON(raw []byte)`, and `ClearWireJSON()`: `UnmarshalJSON` populates `wireJSON` on wire decode, while `MarshalJSON` always serializes current struct fields + `Extensions` so mutating struct fields in Go handlers does not emit stale cached bytes.

#### 60. `./ucp/internal/cmd/ucpgen/generator_test.go` (Modify)

*   **Type / Scope**: Unit Test
*   **Proposed Changes**: Update generator idempotency and checksum tests for `spec/2026-08-25/lock.json` and assert `Checkout` mutations serialize fresh JSON while `WireJSON()` / `SetWireJSON()` / `ClearWireJSON()` preserve defensive copies.

#### 61. `./ucp/schema/generate.go` (Modify)

*   **Type / Scope**: `go:generate` Directive
*   **Proposed Changes**: Update `//go:generate` command to pass `-spec ../spec/2026-08-25 -spec-root ../spec`.

#### 62. `./ucp/schema/cart_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/cart.schema.json`.

#### 63. `./ucp/schema/catalog_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/catalog.schema.json`.

#### 64. `./ucp/schema/checkout_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/checkout.schema.json` replacing exported `RawJSON` with unexported `wireJSON []byte` and `WireJSON()` / `SetWireJSON()` / `ClearWireJSON()` methods.

#### 65. `./ucp/schema/common_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate shared UCP definitions.

#### 66. `./ucp/schema/discount_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/discount.schema.json`.

#### 67. `./ucp/schema/error_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/error.schema.json`.

#### 68. `./ucp/schema/fulfillment_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/fulfillment.schema.json`.

#### 69. `./ucp/schema/location_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/location.schema.json`.

#### 70. `./ucp/schema/loyalty_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/loyalty.schema.json`.

#### 71. `./ucp/schema/order_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/order.schema.json`.

#### 72. `./ucp/schema/profile_gen.go` (Modify)

*   **Type / Scope**: Generated Canonical UCP Model
*   **Proposed Changes**: Regenerate from `2026-08-25/schemas/profile.schema.json`.

#### 73. `./ucp/schema/version_gen.go` (Modify)

*   **Type / Scope**: Generated UCP Version Metadata
*   **Proposed Changes**: Regenerate exporting `SpecVersion = "2026-08-25"` and `SupportedSpecVersions = []string{"2026-08-25"}`.

#### 74. `./ucp/schema/codec.go` (Create)

*   **Type / Scope**: Multi-Version Wire-to-Canonical Codec Registry (`package schema`)
*   **Proposed Changes**: Export `type VersionCodec interface { Version() string; DecodeRequest(op string, raw []byte, dst any) error; EncodeResponse(op string, src any) ([]byte, error) }`, `type CodecRegistry struct`, `NewCodecRegistry() *CodecRegistry`, `DefaultCodecRegistry() *CodecRegistry` (pre-registered with the `2026-08-25` identity JSON codec), `(*CodecRegistry).Register(c VersionCodec)`, and `(*CodecRegistry).Codec(version string) (VersionCodec, bool)`.

#### 75. `./ucp/schema/extensions.go` (Modify)

*   **Type / Scope**: Extension Serialization Helpers
*   **Proposed Changes**: Export shallow JSON envelope helpers `ParseTopLevelEnvelope(raw []byte) (map[string]json.RawMessage, error)` and `SpliceTopLevelFields(raw []byte, updates map[string]json.RawMessage, removals ...string) ([]byte, error)` to read or inject top-level `"ucp"`, `"ap2"`, and `"order"` keys without modifying unknown merchant fields.

#### 76. `./ucp/schema/schema_conformance_test.go` (Modify)

*   **Type / Scope**: Unit & Schema Conformance Test
*   **Proposed Changes**: Update `loadSchema` path from `filepath.Join("..", "spec", "schemas", name)` to `filepath.Join("..", "spec", "2026-08-25", "schemas", name)`, migrate existing `chk.RawJSON` assertions to `chk.WireJSON()`, and add tests for `VersionCodec`, `SpliceTopLevelFields`, and `Checkout` mutation freshness.

#### 77. `./ucp/transport/stores.go` (Create)

*   **Type / Scope**: Pluggable `context.Context`-First Atomic Store SPIs & In-Memory Defaults (`package transport`)
*   **Proposed Changes**:
    *   Export `CheckoutSessionStore`, `IdempotencyStore`, and their record/key types:
        ```go
        type SessionKey struct {
            MerchantID string
            CheckoutID string
        }

        type CheckoutSessionRecord struct {
            Session      *negotiate.NegotiatedSession
            AP2Locked    bool
            CheckoutHash string
            TotalAmount  int64
            Currency     string
            ExpiresAt    time.Time
        }

        type CheckoutSessionStore interface {
            Get(ctx context.Context, key SessionKey) (CheckoutSessionRecord, bool, error)
            UpsertAndLock(ctx context.Context, key SessionKey, rec CheckoutSessionRecord) error
            Delete(ctx context.Context, key SessionKey) error
        }

        type IdempotencyKey struct {
            MerchantID string
            AgentScope string
            Operation  string
            ResourceID string
            Key        string
        }

        type IdempotencyLease struct {
            Key       IdempotencyKey
            Token     string
            ExpiresAt time.Time
        }

        type CachedResponse struct {
            StatusCode  int
            Body        json.RawMessage
            Headers     map[string]string
            Recoverable *schema.RecoverableError
        }

        type IdempotencyStore interface {
            Acquire(ctx context.Context, key IdempotencyKey, requestJCSHash [32]byte, leaseTTL time.Duration) (*IdempotencyLease, *CachedResponse, error)
            Complete(ctx context.Context, lease *IdempotencyLease, resp CachedResponse, ttl time.Duration) error
            Abort(ctx context.Context, lease *IdempotencyLease) error
        }
        ```
    *   Export `var ErrIdempotencyMismatch = fmt.Errorf("%w: idempotency payload hash mismatch", ErrConflict)`.
    *   Enforce atomic store invariants:
        *   `UpsertAndLock` returns `negotiate.ErrAP2SessionLockViolation` if an existing unexpired record has `AP2Locked == true` and `rec.AP2Locked == false`, and returns `ErrCapacityExceeded` when full of unexpired entries.
        *   `Acquire` computes `sha256.Sum256(nil)` on empty bodies (`len(raw) == 0`), returning `(nil, cachedResp, nil)` on a completed hit, `(lease, nil, nil)` on a newly acquired or expired lease, `ErrConflict` when another caller holds an unexpired in-flight lease, and `ErrIdempotencyMismatch` when `requestJCSHash` differs.
    *   Export `NewMemoryCheckoutSessionStore(maxEntries int, defaultTTL time.Duration, clock func() time.Time) CheckoutSessionStore` and `NewMemoryIdempotencyStore(maxEntries int, clock func() time.Time) IdempotencyStore`.

#### 78. `./ucp/transport/envelope.go` (Create)

*   **Type / Scope**: Unified Raw-JSON `EnvelopeEngine` (`package transport`)
*   **Proposed Changes**:
    *   Export `OperationEnvelope`, `RawCallResult`, `EnvelopeHandler`, `MerchantProfileResolver`, `CheckoutStateResolver`, and `EnvelopeEngine`:
        ```go
        type OperationEnvelope struct {
            Operation   string
            ResourceID  string
            SpecVersion string
            Meta        RequestMeta
            Session     *negotiate.NegotiatedSession
            RawRequest  json.RawMessage
        }

        type RawCallResult struct {
            StatusCode  int
            Headers     http.Header
            RawBody     json.RawMessage
            Recoverable *schema.RecoverableError
        }

        type EnvelopeHandler interface {
            HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)
        }

        type MerchantProfileResolver func(ctx context.Context, headers http.Header, meta RequestMeta) (profiles []*discovery.Profile, merchantID string, err error)
        type CheckoutStateResolver func(ctx context.Context, key SessionKey) (CheckoutSessionRecord, bool, error)
        ```
        alongside `type EnvelopeEngine struct`, `NewEnvelopeEngine(h EnvelopeHandler, opts ...WrapperOption) *EnvelopeEngine`, and `(*EnvelopeEngine).HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)` (passing `headers http.Header` to `MerchantProfileResolver` so both HTTP and in-process MCP calls work without a nullable `*http.Request`).
    *   Derive `SessionKey.MerchantID` from `MerchantProfileResolver` or normalized `merchantURL`, validate `_meta.ucp.profile` via `discovery.ValidateURLWithOptions` when loopback is enabled, run `IntersectMultiContext` negotiation (populating `env.Session` and `CallContext.Session`), acquire JCS-hashed idempotency leases, and enforce `EnforceSessionLockStrict`—detecting AP2 presence on `!Found` cache misses via top-level `"ap2"` in `RawRequest` or `dev.ucp.common.payment.ap2_mandate` in negotiated capabilities (invoking optional `CheckoutStateResolver` before failing closed with `ErrAP2SessionStateUnknown`, without importing `ucp/ap2bridge`).
    *   Preserve `ap2.merchant_authorization` detached signatures on checkout responses: if top-level `"ucp"` is already present on `RawCallResult.RawBody` (populated prior to `SignCheckout` / `SignCheckoutRaw`), verify `ucp.version == env.Session.Version` and leave the signed JSON bytes untouched; only splice `"ucp"` via `schema.SpliceTopLevelFields` when absent. Then extract `TotalAmount` from `"totals"` (`"type": "total"`) + `"currency"`, compute `CheckoutHash` via `jcs.DigestSHA256Base64URLExcluding(rawBody, "ap2")`, persist `CheckoutSessionRecord` with TTL on non-terminal statuses, and call `CheckoutSessionStore.Delete` immediately on `CompleteCheckout`, `CancelCheckout`, or status `"completed"` / `"canceled"`.

#### 79. `./ucp/transport/transport.go` (Modify)

*   **Type / Scope**: Capability-Scoped Client & Server Interfaces
*   **Proposed Changes**:
    *   Add single-page `SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error)` on `CatalogClient` and `SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error)` on `LocationClient` alongside `iter.Seq2`.
    *   Export `CatalogService`, `LocationService`, `CartService`, and `CheckoutService`, keeping `type MerchantService interface { CatalogService; LocationService; CartService; CheckoutService }`.
    *   Export `type Handlers struct { Catalog CatalogService; Location LocationService; Cart CartService; Checkout CheckoutService }`, `type ProfileOption func(*profileBuildConfig)` (`WithProfileSigningKeys`, `WithProfilePaymentHandlers`, `WithProfileExtensions`, `WithProfileRESTEndpoint`, `WithProfileMCPEndpoint`, `WithProfileAllowInsecureLoopback`), and `BuildMerchantProfile(baseURL, specVersion string, h Handlers, opts ...ProfileOption) (*discovery.Profile, error)`.

#### 80. `./ucp/transport/extension.go` (Modify)

*   **Type / Scope**: Service Binding & Continue-URL Validation Options
*   **Proposed Changes**: Export `type ServiceBindings = map[TransportKind]*schema.TransportBinding`, `DiscoverServiceBindingsWithOptions(profile *discovery.Profile, serviceName string, opts discovery.URLValidationOptions) (ServiceBindings, error)`, `ValidateContinueURLWithOptions(raw string, opts discovery.URLValidationOptions) (*url.URL, error)` (matching `ValidateContinueURL`'s `(*url.URL, error)` return), and add `(*EmbeddedHandoffDescriptor).ValidateWithOptions(opts discovery.URLValidationOptions) error` validating both `ContinueURL` and `AllowedOrigins` with `opts` (keeping `DiscoverServiceBindings`, `ValidateContinueURL`, and `(*EmbeddedHandoffDescriptor).Validate` delegating with default HTTPS-only options).

#### 81. `./ucp/transport/interceptor.go` (Modify)

*   **Type / Scope**: Typed Codec Adapter over `EnvelopeEngine`
*   **Proposed Changes**:
    *   Refactor `ServiceWrapper` to adapt `Handlers` / `MerchantService` or a raw `EnvelopeHandler` onto `EnvelopeEngine` via `schema.CodecRegistry`: populate `chk.UCP = session.ToUCPMeta(chk.ID)` when nil before marshaling typed `*schema.Checkout` return values freshly, update `chk.SetWireJSON`, and delete the 4-pass `isCheckoutRawJSONStale` reflection helper.
    *   Export `NewServiceWrapperFromHandlers(h Handlers, opts ...WrapperOption) *ServiceWrapper`, `NewEnvelopeWrapper(h EnvelopeHandler, opts ...WrapperOption) *ServiceWrapper`, `(*ServiceWrapper).HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)`, `(*ServiceWrapper).SupportedOperations() map[string]bool`, and options `WithCheckoutSessionStore`, `WithIdempotencyStore`, `WithSpecRegistry`, `WithCodecRegistry`, `WithServerProfiles`, `WithMerchantProfileResolver`, `WithCheckoutStateResolver`, and `WithAllowInsecureLoopback`.

#### 82. `./ucp/transport/errors.go` (Modify)

*   **Type / Scope**: Error Sanitization & Cycle-Free Protocol Error Mapping
*   **Proposed Changes**:
    *   Add Luhn checksum + word-boundary validation to `panPattern` in `SanitizeMessage` so 13-to-19-digit Unix timestamps and numeric order IDs are not redacted as `[REDACTED]`.
    *   Export `ErrAP2SessionStateUnknown = negotiate.ErrAP2SessionStateUnknown` and `ErrUnprocessable = errors.New("transport: unprocessable entity")`.
    *   Update `HTTPStatusForError` (importing only `ap2/verify`, `ap2/vdc`, and `ap2/mandate`—never `ucp/ap2bridge`—to avoid circular imports):
        *   `401` (`http.StatusUnauthorized`): `verify.ErrSignatureInvalid`, `verify.ErrExpired`, `verify.ErrNotYetValid`, `verify.ErrAlgDisallowed`, `verify.ErrCritUnsupported`, `verify.ErrCNFKeyMismatch`, `verify.ErrDisclosureTampered`, `vdc.ErrSignatureInvalid`, `vdc.ErrExpired`, `vdc.ErrNotYetValid`, `vdc.ErrAlgDisallowed`, `vdc.ErrCritUnsupported`, `vdc.ErrCNFKeyMismatch`, `vdc.ErrDisclosureTampered`, `vdc.ErrMissingKeyBinding`.
        *   `400` (`http.StatusBadRequest`): `mandate.ErrInvalidMandate`, `vdc.ErrInvalidJWK`, `verify.ErrMissingCheckoutBinding`.
        *   `422` (`http.StatusUnprocessableEntity`): `ErrUnprocessable`, `verify.ErrCheckoutDigestMismatch`, `verify.ErrPaymentBindingMismatch`, `verify.ErrBudgetExceeded`, `verify.ErrMerchantDisallowed`, `verify.ErrInstrumentDisallowed`, `verify.ErrHumanApprovalRequired`.
        *   `409` (`http.StatusConflict`): `ErrSessionLocked`, `negotiate.ErrAP2SessionLockViolation`, `ErrAP2SessionStateUnknown`, `ErrConflict`, `ErrIdempotencyMismatch`.
        *   `503` (`http.StatusServiceUnavailable`): `ErrCapacityExceeded`.

#### 83. `./ucp/transport/http_helper.go` (Modify)

*   **Type / Scope**: Outbound Loopback Dialing, Response Decoding, Trace Propagation & Inbound Verified-Agent Reuse
*   **Proposed Changes**:
    *   Add `AllowInsecureLoopback bool` and `NegotiatedVersion string` onto `HTTPClientConfig`; export `BuildSafeHTTPClientWithOptions(custom *http.Client, allowPrivate, allowLoopback bool) *http.Client` permitting loopback IPs (`127.0.0.1`, `::1`) when `allowLoopback` is true while blocking RFC 1918 / link-local / CGNAT unless `allowPrivate` is true.
    *   Update `DoHTTPWithRetry` to format `UCP-Agent` via `signing.FormatUCPAgentWithOptions(cfg.AgentProfileURL, cfg.NegotiatedVersion, cfg.AllowInsecureLoopback)` and inject W3C headers via `telemetry.InjectHTTP(ctx, cfg.TelemetryHook, req.Header)`.
    *   Export `TryDecodeRecoverableErrorWithOptions(raw []byte, opts discovery.URLValidationOptions) (*RecoverableError, bool, error)`, `DecodeCheckoutResponseWithOptions(raw []byte, opts discovery.URLValidationOptions) (*schema.Checkout, error)`, and `DecodeJSONOrRecoverableWithOptions[T any](raw []byte, opts discovery.URLValidationOptions) (*T, error)` so loopback `continue_url` values pass client response validation.
    *   Export `ContextWithVerifiedAgent(ctx context.Context, agentURL string, profile *discovery.Profile, keyID string, reqVersion string) context.Context` and `VerifiedAgentFromContext(ctx context.Context) (agentURL string, profile *discovery.Profile, keyID string, reqVersion string, ok bool)` so `rest`, `mcp`, and `proxy` pass verified `UCP-Agent` metadata directly to `EnvelopeEngine` without re-fetching, and emit `SignatureRejectEvent` via `cfg.TelemetryHook` on RFC 9421 / `Content-Digest` rejection.

#### 84. `./ucp/transport/extension_test.go` (Modify)

*   **Type / Scope**: Unit & Concurrency Tests
*   **Proposed Changes**: Add `SearchCatalogPage` and `SearchLocationsPage` onto `stubA2ACommerceClient`; migrate `TestServiceWrapperBoundedSessionLRUEvictsUnlockedFirst` to `CheckoutSessionStore` and `TestServiceWrapperRefreshesStaleCheckoutRawJSON` to `Checkout.WireJSON()` (asserting RFC 8785 JCS canonical equivalence via `jcs.CanonicalizeExcludingTopLevel(..., "ap2")` and preservation of `"com.vendor.extra"` and `"ap2"` in Case 3); and add tests for 10,000 sequential AP2 checkouts without HTTP `503` exhaustion, fail-closed `ErrAP2SessionStateUnknown` on cache miss, partial `Handlers{Checkout: ...}` capability filtering, Luhn PAN redaction preserving timestamps, and `IdempotencyStore` JCS whitespace invariance.

#### 85. `./ucp/transport/rest/client.go` (Modify)

*   **Type / Scope**: UCP REST Client
*   **Proposed Changes**: Add `WithAllowInsecureLoopback(allow bool)` (wiring `discovery.URLValidationOptions` into `NewClient` base/agent URL checks, `HTTPClientConfig`, and `DecodeCheckoutResponseWithOptions` / `DecodeJSONOrRecoverableWithOptions`), eager P-256 validation + key caching via `signing.ValidateP256Signer` in `NewClient` (returning an error on Ed25519 keys at construction), `SearchCatalogPage` and `SearchLocationsPage` methods, and active `telemetry.StartTransportCall` span wrapping around outbound calls.

#### 86. `./ucp/transport/rest/server.go` (Modify)

*   **Type / Scope**: UCP REST Server Handler
*   **Proposed Changes**: Export `NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) http.Handler`; mount `mux.HandleFunc` routes strictly for operations present in `wrapper.SupportedOperations()`; extract inbound W3C trace headers via `telemetry.ExtractHTTP` before starting the server span; and store resolved `(agentURL, profile, keyID, version)` in request context during `verifyRequest` to avoid duplicate profile fetches.

#### 87. `./ucp/transport/rest/rest_test.go` (Modify)

*   **Type / Scope**: Unit & `synctest` Tests
*   **Proposed Changes**: Test partial-capability route registration (`404` on `/carts` for checkout-only server), single `ResolveAgentProfile` invocation per signed request, eager signer curve validation in `NewClient`, and `http://127.0.0.1` loopback round-trips (including loopback `continue_url` responses).

#### 88. `./ucp/transport/mcp/protocol.go` (Modify)

*   **Type / Scope**: MCP Tool Schema & Trace Metadata
*   **Proposed Changes**: Export `ToolDefinitionsForOperations(supported map[string]bool, ap2Enabled bool) []ToolDefinition` filtering tools to implemented capabilities and including `"ap2"` extension schema hints on `complete_checkout` when `ap2Enabled` is true; separate SDK implementation version from negotiated UCP `SpecVersion`; and define top-level `"traceparent"` and `"tracestate"` string carrier keys inside MCP `params._meta`.

#### 89. `./ucp/transport/mcp/client.go` (Modify)

*   **Type / Scope**: UCP MCP Streamable HTTP Client
*   **Proposed Changes**: Add `WithAllowInsecureLoopback(allow bool)` (propagating to endpoint/agent URL validation, `HTTPClientConfig`, and `DecodeCheckoutResponseWithOptions`), eager `signing.ValidateP256Signer` validation + caching in `NewClient`, `SearchCatalogPage` and `SearchLocationsPage` methods, and active `telemetry.StartTransportCall` + `telemetry.InjectHTTP` / `telemetry.InjectMeta` propagation *before* `rt.base.Do` executes so HTTP/MCP child spans nest inside `ucp.transport.call`.

#### 90. `./ucp/transport/mcp/server.go` (Modify)

*   **Type / Scope**: UCP MCP Streamable HTTP Server & Pluggable `SessionStore`
*   **Proposed Changes**:
    *   Export `NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) http.Handler`, `NewServerWithOptions(wrapper *transport.ServiceWrapper, opts ...ServerOption) *sdkmcp.Server` (keeping `NewServer(wrapper)` delegating with default options), `WithOmitDuplicateTextContent(omit bool)`, `WithSessionStore(store SessionStore)`, and `SessionStore`:
        ```go
        type SessionRecord struct {
            ID              string
            Owner           string
            ProtocolVersion string
            CreatedAt       time.Time
            ExpiresAt       time.Time
        }

        type SessionStore interface {
            Create(ctx context.Context, rec SessionRecord, ttl time.Duration) error
            ValidateAndTouch(ctx context.Context, sessionID, owner string, ttl time.Duration) error
            Delete(ctx context.Context, sessionID, owner string) error
        }
        ```
        where `ValidateAndTouch` and `Delete` return `transport.ErrNotFound` on missing/expired sessions and `transport.ErrUnauthorized` on owner mismatch, backed by a default in-memory `SessionStore` using `O(1)` LRU capacity eviction with lazy per-key TTL expiration.
    *   Set `sdkmcp.StreamableHTTPOptions{Stateless: true}` unconditionally on `s.sdkHandler` (deleting the `O(N)` `s.sdkServer.Sessions()` scan) so both the default in-memory `SessionStore` and custom `SessionStore` implementations share one unified session lifecycle when session enforcement is enabled:
        *   `POST /mcp` (`initialize`): strip any inbound `Mcp-Session-Id`, mint a 128-bit crypto-random hex `Mcp-Session-Id` on `2xx` responses, persist via `SessionStore.Create`, and write `Mcp-Session-Id` on the response header.
        *   Subsequent `POST /mcp` and `GET /mcp`: validate via `SessionStore.ValidateAndTouch` and strip `Mcp-Session-Id` on the cloned `*http.Request` forwarded to stateless `s.sdkHandler`.
        *   `DELETE /mcp`: validate and remove via `SessionStore.Delete` and write `http.StatusNoContent` (`204`) directly without delegating to `s.sdkHandler`.
    *   Register only `wrapper.SupportedOperations()` tools, extract W3C context from HTTP headers and `params._meta`, normalize `POST /mcp` signature failures to JSON-RPC 2.0 error responses, emit `MCPSessionEvent` / `SignatureRejectEvent` telemetry, and update `mapTransportErrorToRPCCode` using `transport.HTTPStatusForError` (`ErrSessionLocked`/`ErrAP2SessionStateUnknown` -> `CodeAppSessionLock`, `404` -> `CodeAppNotFound`, `503` -> `CodeAppCapacityExceeded`, `409` -> `CodeAppConflict`, `401` -> `CodeAppUnauthorized`, `400`/`422` -> `CodeInvalidParams`).

#### 91. `./ucp/transport/mcp/mcp_test.go` (Modify)

*   **Type / Scope**: Unit & `synctest` Tests
*   **Proposed Changes**: Test two-replica `mcp.NewHandlerFromHandlers` sharing one `SessionStore` (`initialize` on Handler A minting `Mcp-Session-Id`, `tools/call` and `DELETE` returning `204` on Handler B without `404`/`405`, hijacked owner returning `401 (CodeAppUnauthorized)`), partial capability `tools/list` filtering, `NewServerWithOptions` + `WithOmitDuplicateTextContent(true)`, AP2 error parity over MCP, and JSON-RPC error formatting on `POST /mcp` signature rejection.

#### 92. `./ap2bridge/go.mod` (Delete)

*   **Type / Scope**: Obsolete Go Module Manifest
*   **Proposed Changes**: Delete standalone `ap2bridge` module manifest when folding `ap2bridge` into `./ucp/ap2bridge`.

#### 93. `./ap2bridge/doc.go` (Delete)

*   **Type / Scope**: Relocated Source File
*   **Proposed Changes**: Delete after relocating package documentation to `./ucp/ap2bridge/doc.go`.

#### 94. `./ap2bridge/checkout_auth.go` (Delete)

*   **Type / Scope**: Relocated Source File
*   **Proposed Changes**: Delete after relocating detached JWS signing and verification logic to `./ucp/ap2bridge/checkout_auth.go`.

#### 95. `./ap2bridge/bridge.go` (Delete)

*   **Type / Scope**: Relocated Source File
*   **Proposed Changes**: Delete after relocating completion verification, redemption store, and receipt helpers to `./ucp/ap2bridge/bridge.go`.

#### 96. `./ap2bridge/ap2bridge_test.go` (Delete)

*   **Type / Scope**: Relocated Unit Test
*   **Proposed Changes**: Delete after relocating unit and concurrency tests to `./ucp/ap2bridge/ap2bridge_test.go`.

#### 97. `./ucp/ap2bridge/doc.go` (Create)

*   **Type / Scope**: Package Documentation (`package ap2bridge`)
*   **Proposed Changes**: Relocate and expand `./ap2bridge/doc.go` documenting `WrapCheckoutService`, `WrapEnvelopeHandler`, raw-JSON gateway helpers, `RedemptionStore`, and `ucp` <-> `ap2` type converters.

#### 98. `./ucp/ap2bridge/convert.go` (Create)

*   **Type / Scope**: `ucp` <-> `ap2` Domain Converters (`package ap2bridge`)
*   **Proposed Changes**: Export `ToAP2Money(m schema.Money) (mandate.Money, error)`, `FromAP2Money(m mandate.Money) schema.Money`, `SigningKeyToJWK(k discovery.SigningKey) (*vdc.JWK, error)`, `JWKToSigningKey(j *vdc.JWK) (discovery.SigningKey, error)`, and `ToAP2PaymentInstrument(pi schema.PaymentInstrument) (mandate.PaymentInstrument, error)` (copying `Type: pi.Type` and `Token: pi.Token`, setting `ID: cmp.Or(pi.ID, pi.HandlerID)`, and validating via `mandate.PaymentInstrument.Validate()`).

#### 99. `./ucp/ap2bridge/checkout_auth.go` (Create)

*   **Type / Scope**: Detached JWS `merchant_authorization` Signing & Verification
*   **Proposed Changes**: Relocate `./ap2bridge/checkout_auth.go` to `./ucp/ap2bridge/checkout_auth.go` (retaining `CheckoutDigest` and `ExtractAP2BlockFromJSON`), cache signer public keys via `vdc.NewCachedPublicKeySigner`, update `SignCheckout` to marshal fresh `schema.Checkout` bytes and store the signed payload via `chk.SetWireJSON`, and export `SignCheckoutRaw(signer crypto.Signer, rawCheckout []byte, opts ...SignOption) (signedCheckout []byte, merchantAuthJWS string, err error)`.

#### 100. `./ucp/ap2bridge/bridge.go` (Create)

*   **Type / Scope**: AP2 Completion Verifier, `RedemptionStore` SPI, Raw Receipt Helpers & Middleware (`package ap2bridge`)
*   **Proposed Changes**:
    *   Relocate `./ap2bridge/bridge.go` to `./ucp/ap2bridge/bridge.go`; export `RedemptionLease`, `RedemptionStore`, and `CheckoutMiddlewareConfig`:
        ```go
        type RedemptionLease interface {
            Commit(ctx context.Context) error
            Release(ctx context.Context) error
        }

        type RedemptionStore interface {
            Reserve(ctx context.Context, tenantID string, summary *verify.VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error)
        }

        type CheckoutMiddlewareConfig struct {
            MerchantSigner       crypto.Signer
            MerchantKeyID        string
            ExpectedMerchantID   string
            ExpectedAudience     string
            TenantID             string
            ResolveTrustAnchors  func(ctx context.Context, meta transport.RequestMeta) (userKey, agentKey *vdc.JWK, err error)
            IssueReceipts        func(ctx context.Context, rawCompletedCheckout []byte, summary *verify.VerifiedSummary) (checkoutReceiptJWS, paymentReceiptJWS string, err error)
            RedemptionStore      RedemptionStore
            CheckoutSessionStore transport.CheckoutSessionStore
            LeaseTTL             time.Duration
            VerifyOptions        verify.VerifyOptions
            Telemetry            ucptelemetry.Hook
        }
        ```
    *   Update `func (g *RedemptionGuard) Reserve(ctx context.Context, tenantID string, summary *verify.VerifiedSummary, leaseTTL time.Duration) (RedemptionLease, error)` and `RedemptionReservation.Commit(ctx)` / `Release(ctx)` directly to satisfy `RedemptionStore` using an expiry min-heap (`O(1)` next-expiry peek, `O(log N)` push/evict, replacing `O(N)` map scans), retaining `RecordRedemption` as a `RedemptionHook` adapter.
    *   Add `CompleteRequestPayload []byte`, `ExpectedCheckoutDigest string`, and `ExpectedTotal *mandate.Money` onto `CompletionInput` and invoke `verify.VerifyDirectContext` / `verify.VerifyAutonomousContext` inside `ucptelemetry.StartAP2Bridge`.
    *   Export `AttachReceiptsRaw(rawCheckout []byte, checkoutReceiptJWS, paymentReceiptJWS string) ([]byte, error)` (splicing receipts into top-level `"ap2"` and into nested top-level `"order"` `"ap2"` when `"order"` is a JSON object), `VerifyReceiptsRaw(ctx context.Context, rawCheckout []byte, in VerifyReceiptsInput) (*VerifiedReceipts, error)`, and `MapVerificationError(err error) error` (`ErrCapacityExceeded` -> `503`, `ErrReplayDetected` -> `409`, `ErrCumulativeBudgetExceeded` -> `422`, `ErrAP2NotNegotiated` -> `400`).
    *   Export `WrapCheckoutService(svc transport.CheckoutService, cfg CheckoutMiddlewareConfig) (transport.CheckoutService, error)` and `WrapEnvelopeHandler(h transport.EnvelopeHandler, cfg CheckoutMiddlewareConfig) (transport.EnvelopeHandler, error)`:
        *   When `!session.AP2Locked && !session.HasCapability(ExtensionID)`, skip pre-completion `SignCheckout`/`SignCheckoutRaw` and pass non-AP2 `CompleteCheckout` requests through while rejecting any unsolicited `"ap2"` block with `ErrAP2NotNegotiated` (`400`).
        *   When AP2 is active on `CreateCheckout`, `GetCheckout`, or `UpdateCheckout`, populate `chk.UCP = session.ToUCPMeta(chk.ID)` (or splice `"ucp"` onto `RawBody`) *before* calling `SignCheckout` / `SignCheckoutRaw` so `EnvelopeEngine` preserves the signed `"ucp"` block untouched without invalidating `ap2.merchant_authorization`.
        *   When AP2 is active on `CompleteCheckout`, enforce fast-path digest + `RedemptionStore.Reserve` before calling downstream `CompleteCheckout`, calling `Release` on downstream error or `Commit` + `IssueReceipts` + `AttachReceipts`/`AttachReceiptsRaw` on success.

#### 101. `./ucp/ap2bridge/ap2bridge_test.go` (Create)

*   **Type / Scope**: Unit & Concurrency Tests
*   **Proposed Changes**: Relocate `./ap2bridge/ap2bridge_test.go` (updating `chk.RawJSON` to `chk.WireJSON()` and `RedemptionGuard.Reserve` calls to the `RedemptionStore` signature) and add tests for `RedemptionStore` lease expiry and rollback on downstream error, min-heap expiry eviction at 16,384 entries without `O(N)` map scans, `SignCheckoutRaw` / `AttachReceiptsRaw` (including nested `"order"` splicing) / `VerifyReceiptsRaw`, `WrapCheckoutService` & `WrapEnvelopeHandler` (both AP2-signed `"ucp"` preservation and non-AP2 pass-through), `ExpectedCheckoutDigest` fast-path completion, `Money`/`JWK`/`PaymentInstrument` converters, and `AP2BridgeEvent` telemetry.

#### 102. `./ucp/transport/proxy/proxy.go` (Create)

*   **Type / Scope**: HTTP, MCP & SSE Reverse-Proxy Transport Package (`package proxy`)
*   **Proposed Changes**:
    *   Export `type Config struct`, `type Option func(*Config)`, `WithHTTPClient(*http.Client)`, `WithRoundTripper(http.RoundTripper)`, `WithBasePath(string)`, `WithAllowInsecureLoopback(bool)`, `WithWrapperOptions(...transport.WrapperOption)`, `WithAP2Config(ap2bridge.CheckoutMiddlewareConfig)`, `WithMCPSessionStore(mcp.SessionStore)`, `NewRESTProxyHandler(upstreamURL string, opts ...Option) (http.Handler, error)`, and `NewMCPProxyHandler(upstreamURL string, opts ...Option) (http.Handler, error)` built atop `transport.EnvelopeEngine` and `ap2bridge.WrapEnvelopeHandler`.
    *   Verify inbound RFC 9421 signatures, strip verified inbound `Signature` and `Signature-Input` headers before upstream forwarding, inject W3C trace headers (`telemetry.InjectHTTP`) plus `UCP-Negotiated-Version` and `UCP-Session-Id`, and run pre-forward `CompleteCheckout` AP2 fast-path mandate verification + `RedemptionStore.Reserve` from the cached `CheckoutSessionRecord`.
    *   On REST JSON checkout responses, splice `"ucp"` (prior to `SignCheckoutRaw`) and `"ap2"` onto the top-level JSON object and strip invalidated upstream `Content-Length`, `Content-Digest`, and `ETag` headers before writing the response.
    *   On `NewMCPProxyHandler`: for `POST /mcp` JSON responses to checkout `tools/call` requests, unwrap and splice `result.structuredContent` (updating `result.content[0].text` if present and stripping invalidated `Content-Length`/`Content-Digest`/`ETag`); for `POST /mcp` `text/event-stream` SSE responses to checkout `tools/call` requests, transform individual JSON-RPC result `data:` frames line-by-line before flushing via `http.Flusher`; and for `GET /mcp` server-notification SSE streams and non-checkout `POST /mcp` streams, pass chunks directly through an `http.Flusher`-preserving writer without buffering the stream.

#### 103. `./ucp/transport/proxy/proxy_test.go` (Create)

*   **Type / Scope**: Unit, Multi-Replica & SSE Streaming Tests
*   **Proposed Changes**: Test two proxy instances fronting a mock non-Go HTTP/MCP backend carrying unknown custom JSON keys, `Content-Length`/`Content-Digest`/`ETag` headers, recoverable PII errors, multi-version `UCP-Agent` headers, cross-pod `CreateCheckout` (verifying `ap2.merchant_authorization` remains valid after `"ucp"` splicing) -> `CompleteCheckout` AP2 verification (REST JSON, MCP `structuredContent`, and SSE `data:` frames) with `RedemptionStore` rollback on upstream `502`, and unbuffered `GET /mcp` SSE frame flushing.

#### 104. `./ucp/webhooks/receiver.go` (Modify)

*   **Type / Scope**: Webhook Receiver & Pluggable `DeduplicationStore`
*   **Proposed Changes**:
    *   Export `var ErrDeduplicationInFlight = errors.New("webhooks: event processing in flight")`, `type EventLease interface { MarkProcessed(ctx context.Context, ttl time.Duration) error; Release(ctx context.Context) error }`, and `type DeduplicationStore interface { TryAcquire(ctx context.Context, scope, eventID string, leaseTTL time.Duration) (lease EventLease, acquired bool, err error) }` with `WithDeduplicationStore(store DeduplicationStore)`.
    *   Default `scope` to `event.MerchantID`: when `acquired == false && err == nil` (already processed), return `200 OK` with `Ack{Duplicate: true}`; in the default in-memory `DeduplicationStore`, wait on the in-flight completion channel up to `ctx.Done()` so concurrent in-process duplicates return `200 OK` with `Ack{Duplicate: true}` once `MarkProcessed` completes (preserving `TestReceiverConcurrentDuplicateDeliveriesInvokeHandlerOnce`), while mapping `ErrDeduplicationInFlight` from non-blocking distributed stores to `http.StatusServiceUnavailable` (`503`) so `webhooks.Sender` retries with backoff.
    *   Extract W3C trace headers via `telemetry.ExtractHTTP` and wrap execution in `telemetry.StartWebhook`.

#### 105. `./ucp/webhooks/sender.go` (Modify)

*   **Type / Scope**: Webhook Sender
*   **Proposed Changes**: Change `NewSender(opts ...SenderOption) (*Sender, error)` to validate and cache the P-256 signer eagerly via `signing.ValidateP256Signer` at construction; add `WithAllowInsecureLoopback(allow bool)` (validating target URLs via `discovery.ValidateURLWithOptions` and passing `allowLoopback` to `BuildSafeHTTPClientWithOptions`); and wrap deliveries in `telemetry.StartWebhook` with outbound W3C header injection via `telemetry.InjectHTTP`.

#### 106. `./ucp/webhooks/webhooks_test.go` (Modify)

*   **Type / Scope**: Unit & `synctest` Tests
*   **Proposed Changes**: Update existing `webhooks.NewSender` call sites for `(*Sender, error)`, keep `TestReceiverConcurrentDuplicateDeliveriesInvokeHandlerOnce` passing on the default in-memory store, test cross-instance webhook deduplication and `ErrDeduplicationInFlight` -> `503` retry recovery using a shared mock distributed `DeduplicationStore`, test eager Ed25519 signer rejection in `NewSender`, and test W3C trace propagation from `Sender` to `Receiver`.

#### 107. `./ucp/ucpcheck/merchant.go` (Modify)

*   **Type / Scope**: In-Process Conformant Mock Merchant
*   **Proposed Changes**: Add `WithSigner(keyID string, signer crypto.Signer)` alongside `WithSigningKey` (extracting and caching `pubKey *ecdsa.PublicKey` via `signing.ValidateP256Signer` so JWK advertisement and public-key getters never dereference a nil `*ecdsa.PrivateKey`), add `WithSupportedVersions(versions ...string)`, and wire optional AP2 completion support via `ucp/ap2bridge`.

#### 108. `./ucp/ucpcheck/conformance.go` (Modify)

*   **Type / Scope**: Reusable Conformance Suite Runner
*   **Proposed Changes**: Add conformance checks asserting partial-capability servers filter MCP `tools/list` and REST routes to match their `/.well-known/ucp` capability list.

#### 109. `./ucp/ucpcheck/conformance_test.go` (Modify)

*   **Type / Scope**: Unit & `synctest` Conformance Test
*   **Proposed Changes**: Exercise multi-version negotiation, KMS `WithSigner`, and partial-capability `tools/list` conformance checks.

#### 110. `./ucp/ucpcheck/live_integration_test.go` (Modify)

*   **Type / Scope**: Live Integration Test
*   **Proposed Changes**: Add environment-gated live integration checks covering `ucp/transport/proxy` and multi-version `UCP-Agent` headers.

#### 111. `./ucp/example_test.go` (Create)

*   **Type / Scope**: Testable GoDoc Examples (`package ucp_test`)
*   **Proposed Changes**: Add deterministic package-level examples `Example_checkoutOnlyHandler`, `Example_intersectMultiContext`, `Example_wrapCheckoutService`, and `Example_restProxyHandler` using `Example_<suffix>` naming so `go vet`'s `tests` check passes on `package ucp_test`.

#### 112. `./ucp/testdata/vectors/rfc9421_vectors.json` (Create)

*   **Type / Scope**: Cross-Language RFC 9421 & RFC 9530 Golden Vectors (`ucp` Module-Local)
*   **Proposed Changes**: Commit signed HTTP request/webhook signature base, `Content-Digest`, and `UCP-Agent` Structured Field fixtures inside `./ucp/testdata/vectors/`.

#### 113. `./ucp/testdata/vectors/ucp_checkout_vectors.json` (Create)

*   **Type / Scope**: Cross-Language UCP `2026-08-25` Wire Payload Vectors (`ucp` Module-Local)
*   **Proposed Changes**: Commit discovery profile, catalog, cart, checkout (`ap2.merchant_authorization`), discount/loyalty extension, and recoverable decline JSON fixtures inside `./ucp/testdata/vectors/`.

#### 114. `./ucp/testdata/vectors/mcp_tool_vectors.json` (Create)

*   **Type / Scope**: Cross-Language UCP MCP `2025-06-18` Tool Call Vectors (`ucp` Module-Local)
*   **Proposed Changes**: Commit `initialize`, `tools/list`, and `tools/call` JSON-RPC 2.0 request/response envelopes including `params._meta` trace carriers inside `./ucp/testdata/vectors/`.

#### 115. `./ucp/conformance_vectors_test.go` (Create)

*   **Type / Scope**: Offline Cross-Language Vector Test (`package ucp_test`)
*   **Proposed Changes**: Verify `./testdata/vectors/rfc9421_vectors.json`, `./testdata/vectors/ucp_checkout_vectors.json`, and `./testdata/vectors/mcp_tool_vectors.json` across `signing`, `schema`, `transport`, `proxy`, and `ap2bridge` during both workspace and standalone `go test ./...` runs.

#### 116. `./go.work` (Modify)

*   **Type / Scope**: Go Workspace Configuration
*   **Proposed Changes**: Keep `go 1.27` and remove `./ap2bridge` from the `use` block so the workspace contains `./ap2`, `./examples`, `./otel`, and `./ucp`.

#### 117. `./otel/otel_test.go` (Delete)

*   **Type / Scope**: Relocated SDK Exporter Integration Test
*   **Proposed Changes**: Delete from `./otel` after relocating `otel/sdk` exporter assertions to `./examples/otel_sdk_test.go` so `./otel` contains only SDK-free API spy tests (`observer_test.go`, `hook_test.go`).

#### 118. `./examples/go.mod` (Modify)

*   **Type / Scope**: Unpublished Workspace Module Manifest
*   **Proposed Changes**: Remove `github.com/abcubed3/ucp-ap2-go/ap2bridge` require and replace entries (now imported from `github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge`), retain `ap2`, `ucp`, `otel`, and `go.opentelemetry.io/otel/sdk` + `sdk/metric`, and keep local `replace` directives strictly inside this untagged demo module.

#### 119. `./examples/go.sum` (Modify)

*   **Type / Scope**: Go Module Checksums
*   **Proposed Changes**: Update checksums via `(cd examples && go mod tidy)`.

#### 120. `./examples/merchant/server.go` (Modify)

*   **Type / Scope**: Reference Merchant Server Implementation
*   **Proposed Changes**:
    *   Update imports to `github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge`, handle `webhooks.NewSender`'s `(*Sender, error)` return, and add `WithSigner(keyID string, signer crypto.Signer)` caching `*ecdsa.PublicKey` via `signing.ValidateP256Signer` so `MerchantPublicKey()` and JWK generation never dereference a nil `*ecdsa.PrivateKey`.
    *   Replace manual `VerifyCompletion` / `AttachReceipts` wiring, `chk.RawJSON = nil` resets, and `mapAP2VerificationError` with `ap2bridge.WrapCheckoutService` and `transport.HTTPStatusForError`.
    *   Dispatch `order.created` webhooks asynchronously after `RedemptionLease.Commit` using `context.WithoutCancel(ctx)` wrapped in a bounded delivery timeout (preserving active OpenTelemetry span parenting without aborting when `net/http` cancels the completed request context), track in-flight deliveries with a `sync.WaitGroup`, and export both `(*Server).FlushWebhooks(ctx context.Context) error` and `(*Server).Close() error` (which calls `FlushWebhooks` with a 5-second timeout).
    *   Support `http://127.0.0.1` loopback mode via `WithAllowInsecureLoopback(true)`.

#### 121. `./examples/merchant/tls.go` (Modify)

*   **Type / Scope**: Demo Local TLS & Loopback Helper
*   **Proposed Changes**: Keep ephemeral TLS helper for HTTPS demos while adding plain `http://127.0.0.1` loopback listener configuration for zero-DNS quickstarts.

#### 122. `./examples/agent/agent.go` (Modify)

*   **Type / Scope**: Reference Autonomous Shopping Agent
*   **Proposed Changes**: Update imports to `ucp/ap2bridge`, replace `chk.RawJSON` with `chk.WireJSON()`, replace manual `map[string]any` mandate claim construction with `vdc.Issue*Mandate` (`HolderSigner` + `IncludeJWK: true`) and `ap2bridge.ToAP2Money`, and add `WithAllowInsecureLoopback(true)` option support.

#### 123. `./examples/ap2-autonomous-flow/main.go` (Modify)

*   **Type / Scope**: Standalone AP2 CLI Demo
*   **Proposed Changes**: Update mandate issuance to use one-call `vdc.Issue*Mandate` helpers (`HolderSigner` + `IncludeJWK: true`) and `VerifyAutonomousContext`.

#### 124. `./examples/ap2-autonomous-flow/main_test.go` (Modify)

*   **Type / Scope**: CLI Demo Test
*   **Proposed Changes**: Verify standalone AP2 CLI demo output and exit status.

#### 125. `./examples/ucp-merchant-server/main.go` (Modify)

*   **Type / Scope**: Runnable Localhost UCP + AP2 Merchant CLI
*   **Proposed Changes**: Default to runnable `http://127.0.0.1:8080` loopback mode (`-addr`, `-tls` flags) with OpenTelemetry trace/metric stdout export and graceful `FlushWebhooks` / `Close()` shutdown on `SIGINT`/`SIGTERM`.

#### 126. `./examples/ucp-agent-checkout/main.go` (Modify)

*   **Type / Scope**: Runnable Localhost Shopping Agent CLI
*   **Proposed Changes**: Default to `http://127.0.0.1:8080` (`-merchant` flag) with `WithAllowInsecureLoopback(true)` and bounded webhook-arrival wait before printing the received-webhook summary.

#### 127. `./examples/e2e_test.go` (Modify)

*   **Type / Scope**: End-to-End Workspace Integration Suite
*   **Proposed Changes**: Update imports to `ucp/ap2bridge`, call `mSrv.FlushWebhooks(ctx)` before inspecting `WebhookAcks()` and `ReceivedWebhooks()`, update the expected `MetricDiscoveryCacheHits` threshold (`sumInt64(cacheSum.DataPoints) >= 1`) to account for single-fetch `ContextWithVerifiedAgent` deduplication alongside `MetricDiscoveryRequests`, and add end-to-end tests covering `ucp/transport/proxy` (REST + MCP + SSE) fronting the merchant server and localhost loopback execution.

#### 128. `./examples/otel_sdk_test.go` (Create)

*   **Type / Scope**: OpenTelemetry SDK Exporter & Trace-Hierarchy Integration Test
*   **Proposed Changes**: Relocate SDK exporter assertions from deleted `./otel/otel_test.go` (`tracetest.NewInMemoryExporter`, `sdkmetric.NewManualReader`), call `mSrv.FlushWebhooks(ctx)` before reading exported spans, and assert unbroken `TraceID` and `Parent.SpanID` chains across `Agent -> Proxy -> Merchant -> AP2 Verify -> Webhook`.

#### 129. `./scripts/verify-standalone.sh` (Create)

*   **Type / Scope**: CI & Pre-Release Standalone Module Verification Script
*   **Proposed Changes**:
    *   Generate an ephemeral **stdlib-only** (`archive/zip`, `encoding/json`, `io/fs`, `os`, `path/filepath`, `strings`) helper inside `"$TMPDIR/mkproxy/{go.mod,main.go}"` (`module mkproxy`, zero external `require`s) that walks `./ap2`, `./ucp`, and `./otel` (skipping `.git` and nested child `go.mod` directories) and writes `<PROXY_DIR>/<module>/@v/{list,<version>.info,<version>.mod,<version>.zip}` with `<module>@<version>/<relpath>` zip entries—supporting `--write-proxy-dir <dir>` so pre-tag `GOWORK=off go mod tidy` commands resolve unpublished sibling `v0.1.0` modules locally with `GOSUMDB=off` and zero network/dependency additions.
    *   Copy `./ap2`, `./ucp`, and `./otel` into isolated scratch directories outside `go.work` and run `GOWORK=off GOSUMDB=off GOPROXY=file://"$PROXY_DIR",https://proxy.golang.org,direct CGO_ENABLED=0 go test ./...` and `go list -m all`.
    *   Assert zero `require` directives in `ap2/go.mod`, zero `go.opentelemetry.io/otel/sdk` entries in `otel/go.mod`, and zero `replace` directives across `ap2/go.mod`, `ucp/go.mod`, and `otel/go.mod`.

#### 130. `./ucp/go.mod` (Modify)

*   **Type / Scope**: Go Module Manifest (`github.com/abcubed3/ucp-ap2-go/ucp`)
*   **Proposed Changes**: Keep `go 1.27`, add `require github.com/abcubed3/ucp-ap2-go/ap2 v0.1.0` alongside `github.com/modelcontextprotocol/go-sdk v1.8.0`, and ensure zero `replace` directives exist.

#### 131. `./ucp/go.sum` (Modify)

*   **Type / Scope**: Go Module Checksums
*   **Proposed Changes**: Refresh checksums via `GOWORK=off GOSUMDB=off GOPROXY=file://...` `(cd ucp && go mod tidy)` using `./scripts/verify-standalone.sh --write-proxy-dir`.

#### 132. `./otel/go.mod` (Modify)

*   **Type / Scope**: Go Module Manifest (`github.com/abcubed3/ucp-ap2-go/otel`)
*   **Proposed Changes**: Keep `go 1.27`; require `github.com/abcubed3/ucp-ap2-go/ap2 v0.1.0`, `github.com/abcubed3/ucp-ap2-go/ucp v0.1.0`, `go.opentelemetry.io/otel`, `go.opentelemetry.io/otel/metric`, and `go.opentelemetry.io/otel/trace`; remove `go.opentelemetry.io/otel/sdk`, `go.opentelemetry.io/otel/sdk/metric`, and all `replace` directives.

#### 133. `./otel/go.sum` (Modify)

*   **Type / Scope**: Go Module Checksums
*   **Proposed Changes**: Prune `go.opentelemetry.io/otel/sdk` and `go.opentelemetry.io/otel/sdk/metric` checksums via `GOWORK=off GOSUMDB=off GOPROXY=file://...` `(cd otel && go mod tidy)`.

#### 134. `./go.work.sum` (Modify)

*   **Type / Scope**: Go Workspace Checksums
*   **Proposed Changes**: Sync workspace module checksums via `go work sync`.

#### 135. `./scripts/release.sh` (Create)

*   **Type / Scope**: Topological Multi-Module Release Automation Script
*   **Proposed Changes**: Accept target semver `v0.x.y`; verify clean git tree, `gorelease` diffs, and `./scripts/verify-standalone.sh`; execute Wave 1 (`git tag ap2/v0.x.y`, push, poll `https://proxy.golang.org` until `ap2@v0.x.y` resolves); execute Wave 2: set `ap2@v0.x.y` in `ucp/go.mod`, run `(cd ucp && GOWORK=off go mod tidy)` against `https://proxy.golang.org` (with `GOSUMDB` enabled), commit `ucp/go.{mod,sum}` if modified, tag/push `ucp/v0.x.y`, poll proxy, set `ap2@v0.x.y` and `ucp@v0.x.y` in `otel/go.mod` + `(cd otel && GOWORK=off go mod tidy)`, commit `otel/go.{mod,sum}` if modified, verify `(cd otel && GOWORK=off go test ./...)`, and tag/push `otel/v0.x.y`.

#### 136. `./.github/workflows/ci.yml` (Modify)

*   **Type / Scope**: GitHub Actions CI Workflow
*   **Proposed Changes**:
    *   Update module-isolation assertions for the 3-published-module layout (`ap2` zero `require`, `ucp` direct requires only `ap2` + `modelcontextprotocol/go-sdk`, `otel` forbids `otel/sdk`, zero `replace` directives in `ap2`/`ucp`/`otel`).
    *   Run workspace commands using explicit module paths (since repository root has `go.work` and no root `go.mod`): `(cd ucp && go generate ./schema/... && git diff --exit-code)`, `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...`, per-module `golangci-lint` and `govulncheck` loops across `./ap2`, `./ucp`, `./otel`, and `./examples`, and single-package fuzz runs (`(cd ap2 && go test -run=^$ -fuzz=^FuzzCanonicalize$ -fuzztime=15s ./jcs)`, `(cd ap2 && go test -run=^$ -fuzz=^FuzzParseVDC$ -fuzztime=15s ./vdc)`, `(cd ap2 && go test -run=^$ -fuzz=^FuzzVerifyChain$ -fuzztime=15s ./verify)`, `(cd ucp && go test -run=^$ -fuzz=^FuzzVerifyHTTPSignature$ -fuzztime=15s ./signing)`).
    *   Invoke `./scripts/verify-standalone.sh` to enforce `GOWORK=off` standalone builds and tests.

#### 137. `./.github/workflows/release.yml` (Create)

*   **Type / Scope**: GitHub Actions Topological Release Workflow
*   **Proposed Changes**: Provide a `workflow_dispatch` job accepting `version` (`v0.x.y`) that runs `./scripts/verify-standalone.sh`, runs `./scripts/release.sh` (`ap2/v0.x.y` -> `ucp/v0.x.y` -> `otel/v0.x.y`), smoke-tests external `go get` from `proxy.golang.org` in an outside-workspace temp directory, and creates GitHub Releases from `CHANGELOG.md`.

#### 138. `./conformance/upstream-lock.json` (Create)

*   **Type / Scope**: Upstream Conformance Provenance Lockfile
*   **Proposed Changes**: Pin upstream reference repositories using an explicit lock schema resolved at authoring time from the immutable upstream tags (`v2026-08-25` and `v0.2`):
    ```json
    {
      "targets": {
        "ucp": {
          "repository": "https://github.com/Universal-Commerce-Protocol/ucp",
          "spec_version": "2026-08-25",
          "git_ref": "v2026-08-25",
          "commit_sha": "<40-hex-sha-of-v2026-08-25>",
          "tarball_sha256": "<64-hex-sha256-of-codeload-tar-gz>",
          "runtime_image": "python:3.12-slim",
          "server_cmd": ["python", "-m", "ucp_reference.server", "--port", "8443"],
          "client_cmd": ["python", "-m", "ucp_reference.conformance"]
        },
        "ap2": {
          "repository": "https://github.com/google-agentic-commerce/AP2",
          "spec_version": "v0.2",
          "git_ref": "v0.2",
          "commit_sha": "<40-hex-sha-of-v0.2>",
          "tarball_sha256": "<64-hex-sha256-of-codeload-tar-gz>",
          "runtime_image": "python:3.12-slim",
          "verify_cmd": ["python", "-m", "ap2.conformance"]
        }
      }
    }
    ```

#### 139. `./scripts/run-upstream-conformance.sh` (Create)

*   **Type / Scope**: Containerized Bidirectional Conformance Runner
*   **Proposed Changes**: Validate that `commit_sha` and `tarball_sha256` in `./conformance/upstream-lock.json` are 40-hex and 64-hex digests, download `https://codeload.github.com/<org>/<repo>/tar.gz/<commit_sha>` verifying `sha256sum`, build local `runtime_image` Docker containers behind an ephemeral Go `httptest`/`tls` reverse proxy, and execute bidirectional conformance checks (upstream client -> Go `rest`/`mcp` server & `ucp/transport/proxy`; Go client -> upstream reference server), exiting `0` only when all checks pass (and failing fast with a clear diagnostic when `docker` is unavailable unless `SKIP_DOCKER_CONFORMANCE=1` is set locally).

#### 140. `./.github/workflows/conformance.yml` (Create)

*   **Type / Scope**: GitHub Actions Cross-Language Conformance Workflow
*   **Proposed Changes**: Execute `./scripts/run-upstream-conformance.sh` on pull requests touching wire/crypto packages, release tags, and nightly cron runs.

#### 141. `./.github/dependabot.yml` (Create)

*   **Type / Scope**: Dependency Update Configuration
*   **Proposed Changes**: Configure weekly Dependabot checks for `gomod` (`/ucp`, `/otel`, `/examples`) and `github-actions`.

#### 142. `./.github/PULL_REQUEST_TEMPLATE.md` (Create)

*   **Type / Scope**: Pull Request Checklist Template
*   **Proposed Changes**: Require verification checkboxes for `(cd ucp && go generate ./schema/...)`, `./scripts/verify-standalone.sh`, race tests, and spec-version compatibility.

#### 143. `./.github/ISSUE_TEMPLATE/bug_report.yml` (Create)

*   **Type / Scope**: GitHub Issue Template
*   **Proposed Changes**: Capture Go version, module version (`ap2`, `ucp`, `otel`), transport (`rest`, `mcp`, `proxy`), and UCP/AP2 spec versions.

#### 144. `./.github/ISSUE_TEMPLATE/feature_request.yml` (Create)

*   **Type / Scope**: GitHub Issue Template
*   **Proposed Changes**: Capture target UCP/AP2 specification section and adopter persona (gateway proxy vs. Go merchant/agent).

#### 145. `./PLAN.md` (Delete)

*   **Type / Scope**: Relocated Root Internal Spec
*   **Proposed Changes**: Delete from repository root after archiving to `./docs/archive/mvp-plan.md` so root documentation reflects current `v0.1.0` architecture.

#### 146. `./docs/archive/mvp-plan.md` (Create)

*   **Type / Scope**: Archived Historical Design Document
*   **Proposed Changes**: Preserve the original MVP plan with a top banner linking to `./README.md` and `./docs/architecture.md`.

#### 147. `./README.md` (Modify)

*   **Type / Scope**: Root Repository Onboarding Guide
*   **Proposed Changes**: Rewrite the existing 5-module reference overview for the 3-published-module layout, adding a plain-English UCP/AP2 glossary, end-to-end flow diagram, `go get` commands for `ap2`, `ucp`, and `otel`, a 5-minute runnable localhost merchant + AP2 agent quickstart, and links to `./docs/*`.

#### 148. `./ap2/README.md` (Create)

*   **Type / Scope**: `ap2` Module `pkg.go.dev` Landing Guide
*   **Proposed Changes**: Provide standalone `ap2` installation (`go get github.com/abcubed3/ucp-ap2-go/ap2@v0.1.0`), zero-dependency guarantees, one-call mandate issuance, stateless chain verification, receipt signing, and A2A envelope examples.

#### 149. `./ucp/README.md` (Create)

*   **Type / Scope**: `ucp` Module `pkg.go.dev` Landing Guide
*   **Proposed Changes**: Provide `ucp` installation (`go get github.com/abcubed3/ucp-ap2-go/ucp@v0.1.0`), partial-capability Go server setup, `ucp/transport/proxy` HTTP/MCP/SSE reverse-proxy configuration, `ucp/ap2bridge` usage, and multi-version UCP negotiation examples.

#### 150. `./otel/README.md` (Create)

*   **Type / Scope**: `otel` Module `pkg.go.dev` Landing Guide
*   **Proposed Changes**: Provide lockstep `otel` installation (`go get github.com/abcubed3/ucp-ap2-go/otel@v0.1.0`), active `SpanHook` / `PropagationHook` / `SpanObserver` setup, W3C propagator wiring, and emitted span/metric reference tables.

#### 151. `./SECURITY.md` (Create)

*   **Type / Scope**: Vulnerability Disclosure & Cryptographic Security Policy
*   **Proposed Changes**: Define private security reporting instructions, supported module versions, SSRF/loopback production guidance, KMS key-handling practices, and stateful replay-store obligations.

#### 152. `./CONTRIBUTING.md` (Create)

*   **Type / Scope**: Contributor Guide
*   **Proposed Changes**: Document `go.work` workflow, running `(cd ucp && go generate ./schema/...)`, `./scripts/verify-standalone.sh`, single-package fuzz testing, and updating upstream conformance vectors.

#### 153. `./CHANGELOG.md` (Create)

*   **Type / Scope**: Release Changelog
*   **Proposed Changes**: Record initial `v0.1.0` capabilities and module layout across `ap2/v0.1.0`, `ucp/v0.1.0`, and `otel/v0.1.0`.

#### 154. `./docs/architecture.md` (Create)

*   **Type / Scope**: Technical Architecture Guide
*   **Proposed Changes**: Document the 3-published-module dependency boundaries, inverted `EnvelopeEngine`, and multi-version `ucp/spec` + `VersionCodec` design.

#### 155. `./docs/gateway-proxy-guide.md` (Create)

*   **Type / Scope**: Reverse-Proxy & Sidecar Gateway Guide
*   **Proposed Changes**: Document deploying `ucp/transport/proxy` for HTTP, MCP, and SSE streams in front of non-Go backends, header stripping rules, and multi-replica store wiring.

#### 156. `./docs/merchant-server-guide.md` (Create)

*   **Type / Scope**: Go Merchant Server Guide
*   **Proposed Changes**: Document implementing partial `CatalogService` / `LocationService` / `CartService` / `CheckoutService` handlers and `ucp/ap2bridge` checkout wrapping.

#### 157. `./docs/state-stores.md` (Create)

*   **Type / Scope**: Pluggable Atomic Store Specification
*   **Proposed Changes**: Publish the state-and-persistence matrix covering all five store SPIs (`CheckoutSessionStore`, `IdempotencyStore`, `RedemptionStore`, `DeduplicationStore`, `mcp.SessionStore`), key scoping, TTLs, and Redis/PostgreSQL/Spanner implementation invariants.

#### 158. `./docs/kms-signing.md` (Create)

*   **Type / Scope**: Cloud KMS & HSM Signing Guide
*   **Proposed Changes**: Document P-256 (UCP RFC 9421) vs. P-256/Ed25519 (AP2 JWS) curve rules, `CachedPublicKeySigner`, timeouts, and per-checkout KMS QPS math.

#### 159. `./docs/releasing.md` (Create)

*   **Type / Scope**: Multi-Module Release & Retraction Runbook
*   **Proposed Changes**: Document topological two-wave release tagging (`ap2` -> `ucp` -> `otel`), `gorelease` checks, and `go.mod` `retract` rollback steps.

### Verification Plan

*   **Code Generation Idempotency**: `(cd ucp && go generate ./schema/... && git diff --exit-code)` under `go.work` produces zero modified or untracked files.
*   **Standalone Compilation & Dependency Hygiene**: `./scripts/verify-standalone.sh` packages local module trees into a stdlib-generated `GOPROXY=file://` archive and passes `CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test ./...` across isolated scratch copies of `ap2`, `ucp`, and `otel`, confirming zero `require` directives in `ap2/go.mod`, zero `go.opentelemetry.io/otel/sdk` lines in `otel/go.mod`, and zero `replace` directives in published modules.
*   **Unit, Concurrency, `synctest` & GoDoc Example Suites**: `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...` passes, including deterministic `Example_*` / `ExampleNew*` output checks, the 10,000-checkout AP2 session-lock non-exhaustion test, dual-version (`2026-08-25` + `2026-11-15`) negotiation tests, two-pod `ucp/transport/proxy` HTTP/MCP/SSE streaming tests (with preserved `ap2.merchant_authorization` signatures), and unbroken parent-child OpenTelemetry trace tree assertions (following `FlushWebhooks`) in `./examples/otel_sdk_test.go`.
*   **Static Analysis, Vulnerability Scanning & Fuzzing**: Per-module `golangci-lint run ./...` and `govulncheck ./...` across `./ap2`, `./ucp`, `./otel`, and `./examples` report zero issues; single-package bounded fuzz targets (`./ap2/jcs` `FuzzCanonicalize`, `./ap2/vdc` `FuzzParseVDC`, `./ap2/verify` `FuzzVerifyChain`, `./ucp/signing` `FuzzVerifyHTTPSignature`) pass with `-run=^$ -fuzztime=15s`.
*   **Test Coverage Requirement**: At least `85%` statement coverage across `./ap2/...`, `./ucp/...`, and `./otel/...` (`for mod in ./ap2 ./ucp ./otel; do (cd "$mod" && go test -coverprofile=coverage.out ./...); done`).
*   **Cross-Language Upstream Conformance & Localhost Quickstart**: Module-local golden wire vector tests (`ap2/testdata/vectors/*.json` and `ucp/testdata/vectors/*.json`) pass in both workspace and standalone `go test ./...`, `./scripts/run-upstream-conformance.sh` passes bidirectional client/server/proxy checks against SHA-pinned upstream UCP and AP2 reference implementations, and `(cd examples && go run ./ucp-merchant-server)` + `(cd examples && go run ./ucp-agent-checkout)` completes an end-to-end localhost AP2 checkout with zero TLS/DNS configuration.

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
