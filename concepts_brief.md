# Open-Source Readiness and Adoption Architecture for ucp-ap2-go

* **Author:** Abdul Salam
* **Date:** 2026-11-28

## Overview

`ucp-ap2-go` implements the Universal Commerce Protocol (UCP `2026-08-25`) and the Agent Payments Protocol (AP2 `v0.2`) in Go `1.27+`. Today, external developers cannot install `ap2bridge` or `otel` with `go get` because their `go.mod` files depend on `v0.0.0` behind local `replace` directives, `otel/go.mod` pulls `go.opentelemetry.io/otel/sdk` into library consumer builds, server state is locked inside process-local maps with an unbounded session-lock exhaustion bug, distributed trace spans are created post-hoc without parent propagation, and user onboarding documentation and external wire conformance proof are missing.

This initiative prepares `ucp-ap2-go` for an initial `v0.1.0` open-source release on Go `1.27+` across three published modules—standalone stdlib-only `ap2` (`ap2/v0.x.0`), unified `ucp` including `ucp/ap2bridge` (`ucp/v0.x.0`), and standalone `otel` tagged in lockstep at the same version as `ucp` (`otel/v0.x.0`), with `examples` kept untagged—targeting two adopter groups:
1. **Reverse-proxy UCP gateway and sidecar builders** (specifically a downstream gateway project forwarding HTTP and Model Context Protocol [MCP] traffic, including Server-Sent Events [SSE], to non-Go merchant backends).
2. **Go merchant server developers** building native UCP and AP2 commerce endpoints in Go `1.27+`.

The core value proposition is a Go `1.27+` SDK that installs cleanly via `go get`, ships both first-class HTTP/SSE reverse-proxy handlers and capability-split Go merchant interfaces in `ucp/transport`, proves byte-level wire compatibility against upstream UCP and AP2 reference implementations, propagates active OpenTelemetry trace contexts across hops, and exposes atomic storage hooks so a multi-replica gateway can scale without forking this repository.

## Analysis

### Goldfish Reviewer Status

| Reviewer Lens | Status |
| --- | --- |
| `egm-design` (Architecture, Scale & Quota Economics) | completed |
| `egm-codebase-details` (Codebase Audit & SRE Debuggability) | completed |
| `egm-zoom-out` (Contrarian / YAGNI & Minimalism) | completed |
| `egm-comprehension` (Developer Onboarding & API Ergonomics) | completed |
| `egm-implementation-readiness` (Sequencing & Migration Hazards) | completed |
| `egm-structural` (Module Symmetry & Repository Layout) | completed |
| `egm-inventive-catalyst` (Contradiction Elimination & IFR) | completed |

### Contradictions, Codebase Hazards, and Resolved Patterns

#### 1. Raw-JSON HTTP/SSE Reverse-Proxy Handlers vs. Typed Go Merchant Handlers and MCP Framing
* **Contradiction & Codebase Trap:** Both `ucp/transport/rest/server.go` and `ucp/transport/mcp/server.go` currently unmarshal every request into generated `*schema.Checkout` or `*schema.Cart` structs before calling `ServiceWrapper` and a monolithic 13-method `MerchantService`, unconditionally mounting all 13 REST routes and advertising all 13 MCP tools in `tools/list`. Building HTTP/SSE reverse-proxy handlers alongside `ServiceWrapper` as a separate stack would duplicate signature verification, capability negotiation, AP2 session locks, idempotency, and error scrubbing across two code paths. Furthermore, `POST /checkout-sessions/{id}/complete` carries no checkout body, yet AP2 completion verification needs the prior turn's canonicalized checkout digest and total amount, and UCP requires mutating top-level `"ucp"` and `"ap2"` fields and scrubbing buyer Personal Identifiable Information (PII) from recoverable decline messages (which invalidates upstream `Content-Length`, `Content-Digest`, and `ETag` headers).
* **Resolved Architecture (Inversion + Shallow Envelope Extraction):**
  * **1a (`ucp/transport` Inversion):** Invert `ucp/transport` so one core protocol engine operates on raw JSON byte envelopes (`OperationEnvelope`), inspecting and splicing only top-level `map[string]json.RawMessage` keys (`"id"`, `"status"`, `"ucp"`, `"continue_url"`, `"messages"`, `"totals"`, `"ap2"`) while leaving nested merchant fields untouched.
  * **1b (Capability-Split `MerchantService` & Filtered Discovery):** Split `MerchantService` into `CatalogService`, `LocationService`, `CartService`, and `CheckoutService` (retaining `MerchantService` as their embedded union for source compatibility) implemented as a thin typed codec adapter over the raw-envelope engine, and dynamically filter both REST routes and MCP `tools/list` definitions to match only registered capabilities.
  * **1c (Verification Fast-Path, Raw Receipt Helpers & `ucp/transport` HTTP/SSE Reverse Proxy):** Add an `ExpectedCheckoutDigest` + `ExpectedTotal` verification fast-path and raw-byte receipt helpers (`AttachReceiptsRaw`, `VerifyReceiptsRaw`, `CompleteRequestPayload []byte`) in `ap2/verify` and `ucp/ap2bridge`, and ship first-class HTTP and SSE reverse-proxy transport handlers inside `ucp/transport` (stripping invalidated upstream `Content-Length`, `Content-Digest`, and `ETag` headers on mutated JSON responses while preserving `http.Flusher` streaming for SSE frames).
* **Secondary Trade-offs:** Top-level JSON map splicing parses outer object keys once to validate JSON structure before injecting `"ucp"` or `"ap2"` metadata, and typed Go handlers traverse one thin adapter layer over `OperationEnvelope`.

#### 2. Concurrent Multi-Date UCP Spec Support vs. Single-Surface Go Ergonomics
* **Contradiction & Codebase Trap:** `ucp/schema/version_gen.go` pins a single `SpecVersion = "2026-08-25"`, `signing.ParseUCPAgent` (`ucp/signing/sfv.go`) currently discards the `version="..."` parameter on `UCP-Agent` headers, and `negotiate.IntersectContext` (`ucp/negotiate/negotiate.go`) enforces exact single-string equality (`merchant.UCP.Version == agent.UCP.Version`) while indexing capabilities by `Name` alone. Generating separate Go struct packages per date (`ucp/schema/v20260825`, `ucp/schema/v20270115`) would fracture every function signature across `discovery`, `negotiate`, `transport`, `webhooks`, and `ucp/ap2bridge`.
* **Resolved Architecture (Segmentation + Version Registry Intermediary):**
  * **2a (Versioned Spec Directories & Multi-Version Negotiation):** Organize committed spec snapshots under `ucp/spec/<YYYY-MM-DD>/` (`ucp/spec/2026-08-25/ucp-lock.json`), preserve `Version` in `signing.ParseUCPAgent`, and update `ucp/negotiate` so servers declare an ordered set of supported UCP versions and index capabilities by `(Name, Version)`, recording `ucp.version` on `NegotiatedSession` and telemetry events.
  * **2b (Single Canonical `ucp/schema` Package):** Keep one canonical `ucp/schema` Go struct package for native Go merchant handlers, backed by a per-version wire validator/codec registry (`ucp/spec`) so gateways negotiate and validate multiple UCP spec dates concurrently in one binary without duplicating Go handler interfaces per spec date.
* **Secondary Trade-offs:** Retaining per-version JSON schema validators increases binary size modestly per added spec date, and future non-additive UCP field changes will require explicit version-codec translation rules.

#### 3. Single-Instance In-Memory Defaults vs. Multi-Replica Gateway Durability and Availability Bugs
* **Contradiction & Codebase Trap:**
  1. **Permanent HTTP 503 Denial-of-Service in `ServiceWrapper`:** `lockedSessions` in `ucp/transport/interceptor.go` (capped at 4,096 entries) has no expiration timestamp and never deletes entries when `CompleteCheckout` or `CancelCheckout` finishes, permanently causing every subsequent `CreateCheckout` to fail with HTTP `503 ErrCapacityExceeded` after 4,096 AP2 checkouts. Conversely, on a restart or cache miss (`prev == nil`), `negotiate.EnforceSessionLock(nil, session)` fails open.
  2. **Third-Party MCP SDK State Conflict:** `github.com/modelcontextprotocol/go-sdk/mcp` stores active sessions in its own unexported in-memory map unless `Stateless: true` is set on `StreamableHTTPOptions`.
  3. **Non-Network-Safe Store Signatures:** `RedemptionReservation.Commit()` and `Release()` take no `context.Context`, return no `error`, and lack crash lease timeouts; `idempotencyEntry` lacks a Time-To-Live (TTL), `MerchantID` scoping, and canonical JSON request hashing; and `ucp/webhooks/receiver.go` `EventID` deduplication (`seenLRU`) lacks a store interface.
* **Resolved Architecture (Session-Lock Cleanup + Context-First Atomic Store SPIs):**
  * **3a (`ServiceWrapper` Session-Lock Expiration & Cleanup):** Bind `ServiceWrapper` session-lock entries to checkout expiration (`ExpiresAt` + clock skew), clean up entries on terminal states (`completed`, `canceled`), and distinguish "known unlocked" from "unknown/missing" so cache misses fail closed unless verified against the persisted checkout's `ucp` block.
  * **3b (Narrow `context.Context`-First Atomic Store Interfaces):** Export narrow, `context.Context`-first, error-returning atomic interfaces with built-in single-instance in-memory defaults: `CheckoutSessionStore` (storing lock state plus the 96-byte pre-completion checkout digest/total keyed by `(MerchantID, CheckoutID)` with TTL), `IdempotencyStore` (atomic in-flight lease + TTL + JCS request hash), `RedemptionStore` (two-phase `Reserve` / `Commit` / `Release` with lease TTL), `DeduplicationStore`, and `MCPSessionStore` (running `go-sdk` `StreamableHTTPOptions{Stateless: true}` underneath when configured).
* **Secondary Trade-offs:** External store implementations introduce network I/O error paths on `Commit(ctx)` and `Release(ctx)`, mitigated via lease TTL expiration and idempotent commit retries.

#### 4. Go `1.27+` Toolchain & Three-Module Topological Release Model (`ap2`, `ucp`, Standalone Lockstep `otel`)
* **Contradiction & Codebase Trap:**
  * Retaining `go 1.27+` preserves `httptest.NewTestServer` inside `testing/synctest` suites without compatibility shims, requiring downstream adopters to build with Go `1.27+`.
  * Folding `./ap2bridge` into `./ucp/ap2bridge` eliminates standalone `ap2bridge` release choreography while adding zero third-party dependencies to `ucp/go.mod` (because `ap2` is stdlib-only), and keeping `./otel` as a standalone module (`otel/go.mod`) tagged at the exact same version as `ucp` (`otel/v0.x.0` matching `ucp/v0.x.0`) keeps OpenTelemetry dependencies out of both `ap2/go.mod` and `ucp/go.mod`.
  * However, `otel/otel_test.go` currently forces `go.opentelemetry.io/otel/sdk` into `otel/go.mod`, and removing local `replace` directives means cross-module PRs must run under `go.work` while topological releases publish `ap2/v0.x.0` before updating and tagging `ucp/v0.x.0` and `otel/v0.x.0`.
* **Resolved Architecture:**
  * Move `./ap2bridge` to `./ucp/ap2bridge` (`github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge`).
  * Keep `./otel` standalone (`github.com/abcubed3/ucp-ap2-go/otel`), move `otel/sdk` integration tests out of `otel/go.mod` (into `examples/` or an internal test-only workspace module, keeping API-only spy unit tests in `otel`), and enforce in CI that `otel/go.mod` never requires `go.opentelemetry.io/otel/sdk`.
  * Keep `./examples` untagged; automate topological release tagging (`ap2/v0.x.0` -> `ucp/v0.x.0` -> `otel/v0.x.0` pinned to matching `ucp` version, with zero `replace` directives in published `go.mod` files).

#### 5. Distributed Trace Parenting, Security Telemetry, Ergonomics, and Conformance
* **5a (Distributed Trace Parenting & W3C Propagation):** Replace post-hoc-only `defer` span backdating in `otel/ucpotel` and `otel/ap2otel` by adding `Start*` span-lifecycle hooks in `ucp/telemetry` and `ap2/telemetry` (retaining backward compatibility with existing post-hoc `Hook`/`Observer` implementations) plus W3C `traceparent`/`tracestate` HTTP header and MCP `params._meta` propagation so spans remain active in `ctx` across handler, KMS, discovery, and reverse-proxy hops.
* **5b (Rejection Metrics & Outbound `UCP-Agent` Hardening):** Emit structured telemetry for `ucp/ap2bridge` completion/redemption/capacity rejections (`ErrReplayDetected`, `ErrCumulativeBudgetExceeded`, `ErrCapacityExceeded`) and pre-wrapper RFC 9421 / MCP rejections; scrub URL `userinfo` before span recording; eliminate duplicate per-request `ResolveAgentProfile` calls; and cap concurrent outbound `UCP-Agent` discovery fetches with negative-result quarantine caching.
* **5c (Developer Ergonomics Fixes):** Remove the `Checkout.RawJSON` stale-bytes mutation footgun (and redundant `isCheckoutRawJSONStale` re-marshaling); add one-call typed AP2 mandate issuance helpers (populating `jti`, `iat`, `nbf`, `exp` automatically); add `Money` and `JWK` conversion helpers in `ucp/ap2bridge`; map AP2 buyer verification errors to HTTP `400`/`401`/`409`/`422`/`503` in `HTTPStatusForError`; provide an explicit localhost loopback option for local quickstarts and sidecar upstreams; add Luhn validation to PAN error redaction; validate `crypto.Signer.Public()` curves eagerly at construction; and cache `Public()` keys for Cloud Key Management Service (KMS) signers.
* **5d (Cross-Language Conformance & Open-Source Governance):** Reconcile wire schemas against SHA-pinned upstream UCP and AP2 reference implementations before `v0.1.0`; run committed cross-language golden vectors in offline `go test` plus a containerized upstream interop CI workflow; add root and per-module `README.md` and `doc.go` files, runnable `examples/` entrypoints, testable `Example*` functions, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`; and archive/relocate root `PLAN.md` into `docs/`.

### Ideal Final Result (IFR)

An external Go `1.27+` developer installs `ap2@v0.1.0`, `ucp@v0.1.0` (including `ucp/ap2bridge` and `ucp/transport` HTTP/SSE reverse-proxy handlers), and optional standalone `otel@v0.1.0` via `go get` with zero `replace` errors and zero `otel/sdk` dependency bloat, runs a working localhost integration in minutes, gets unbroken W3C distributed traces and rejection metrics across gateway and merchant hops, and relies on automated conformance verification against upstream UCP and AP2 reference implementations.

## Goals vs. Non-Goals

* **In-Scope Goals:**
  * Maintain full **Go `1.27+`** support across the workspace; fold `ap2bridge` into `ucp/ap2bridge`; keep `otel` as a standalone module free of `otel/sdk`; keep `examples` untagged; and automate topological semver releases (`ap2/v0.x.0`, `ucp/v0.x.0`, and standalone `otel/v0.x.0` tagged at the same version as `ucp`).
  * Invert `ucp/transport` into a single raw-JSON `OperationEnvelope` engine (`1a`), split `MerchantService` into `CatalogService`, `LocationService`, `CartService`, and `CheckoutService` with capability-filtered REST routes and MCP `tools/list` (`1b`), add `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path and raw-byte receipt helpers, and ship HTTP and SSE reverse-proxy handlers in `ucp/transport` (`1c`).
  * Organize spec snapshots under `ucp/spec/<YYYY-MM-DD>/`, preserve `Version` in `signing.ParseUCPAgent`, support ordered multi-version server negotiation indexed by `(Name, Version)` (`2a`), and maintain one canonical `ucp/schema` Go struct package backed by a per-version wire validator/codec registry (`2b`).
  * Fix `ServiceWrapper` session-lock expiration, terminal-state cleanup, and cache-miss fail-closed behavior (`3a`), and export narrow `context.Context`-first, error-returning atomic store interfaces with built-in single-instance in-memory defaults (`3b`).
  * Fix distributed trace parenting and W3C propagation (`5a`), add rejection/capacity metrics and outbound `UCP-Agent` fetch deduplication/caps (`5b`), eliminate developer ergonomics footguns (`5c`), and ship SHA-pinned upstream CI conformance tests, testable GoDoc `Example*` functions, per-module `README.md`/`doc.go` guides, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md` while relocating root `PLAN.md` (`5d`).

* **Out-of-Scope Non-Goals:**
  * Supporting Go `< 1.27` toolchains.
  * Publishing semver tags for `examples` or maintaining `ap2bridge` as a separate `go.mod` module.
  * Building or operating external Redis/Postgres/Spanner storage drivers, multi-tenant control-plane deployment manifests, or payment card vaults in this repository.
  * Generating duplicate Go domain struct packages (`schema/v20260825`, `schema/v20270115`) across `transport` handler signatures.
  * Expanding cryptographic algorithms beyond `ES256` and `EdDSA`, or cutting a `v1.0.0` tag while upstream UCP and AP2 specifications remain pre-1.0.

## Alternatives Weighed

* **Lowering the Go version floor from `go 1.27` to `go 1.25+`:** Rejected by author: retained Go `1.27+` across all modules to use `httptest.NewTestServer` natively inside `testing/synctest` suites without custom test transport shims.
* **Keeping `ap2bridge` as a fourth published module:** Rejected by author: folded `ap2bridge` into `ucp/ap2bridge` (since stdlib-only `ap2` adds zero external dependencies to `ucp/go.mod`), while keeping `otel` standalone and tagged at the same version as `ucp`.
* **Keeping HTTP/SSE reverse-proxy handlers outside `ucp/transport`:** Rejected by author: chose to ship HTTP and SSE reverse-proxy handlers directly inside `ucp/transport` on top of the raw-JSON `OperationEnvelope` engine so downstream sidecar/gateway projects consume ready-made protocol proxy handlers.
* **Splitting `ap2` and `ucp` into separate Git repositories:** Rejected by author: prefers maintaining UCP, AP2, and their bridge in one repository (`ucp-ap2-go`).
* **Bundling multi-replica gateway deployment manifests and database drivers into `ucp-ap2-go`:** Rejected by author: the managed gateway deployment is a separate downstream project; this SDK defaults to single-instance in-memory state behind pluggable atomic interfaces.
* **Supporting only one UCP spec version per SDK binary:** Rejected by author: gateways must negotiate and validate concurrent UCP spec versions in one binary.
* **Generating separate Go struct packages per UCP date version:** Rejected during multi-lens analysis and accepted by author (`2b`): fractures `transport` and bridge interfaces; replaced by one canonical `ucp/schema` Go struct package backed by a per-version wire validator/codec registry.
* **Tagging initial open-source release as `v1.0.0`:** Rejected during multi-lens analysis: `v0.1.0` tags avoid premature `/v2` import path churn while UCP and AP2 specs evolve.

## Key Decisions & Staging for Next Steps

1. **Module Layout & Release Tags (`4`, `4b`):** Go `1.27+` floor; fold `ap2bridge` into `ucp/ap2bridge`; keep `otel` standalone (`otel/go.mod` free of `otel/sdk`, tagged in lockstep at the same `v0.x.0` version as `ucp`); keep `examples` untagged; topological release automation (`ap2/v0.x.0` -> `ucp/v0.x.0` + `otel/v0.x.0`) with zero `replace` directives in published modules.
2. **Unified Raw-Envelope Core, Capability-Split Handlers & HTTP/SSE Proxy (`1a`, `1b`, `1c`):** Invert `ucp/transport` around `OperationEnvelope`, split `MerchantService` into `CatalogService`/`LocationService`/`CartService`/`CheckoutService` with filtered REST routes and MCP `tools/list`, add `ExpectedCheckoutDigest` + `ExpectedTotal` and raw-byte receipt helpers in `ap2/verify` and `ucp/ap2bridge`, and ship HTTP/SSE reverse-proxy handlers inside `ucp/transport`.
3. **Concurrent Multi-Version UCP (`2a`, `2b`):** Store specs under `ucp/spec/<YYYY-MM-DD>/`, preserve `Version` in `signing.ParseUCPAgent`, support ordered multi-version server negotiation indexed by `(Name, Version)`, and keep one canonical `ucp/schema` Go struct package backed by a per-version wire validator/codec registry.
4. **Session-Lock Fix & Atomic Pluggable Stores (`3a`, `3b`):** Fix `ServiceWrapper` session-lock expiration, terminal cleanup, and cache-miss fail-closed checks; export narrow `context.Context`-first, error-returning atomic store interfaces (`CheckoutSessionStore`, `IdempotencyStore`, `RedemptionStore`, `DeduplicationStore`, `MCPSessionStore` over `Stateless: true` `go-sdk`) with single-instance in-memory defaults.
5. **Trace Parenting, Hardening, Ergonomics & Conformance (`5a–5d`):** Add `Start*` span-lifecycle hooks and W3C propagation across HTTP/MCP, rejection/capacity metrics, `UCP-Agent` fetch deduplication/concurrency caps, developer ergonomics fixes (`Checkout.RawJSON`, typed mandate issuance, localhost dev mode, KMS `crypto.Signer` validation/caching), SHA-pinned upstream UCP/AP2 conformance CI, GoDoc `Example*` tests, and OSS governance docs (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, archived `PLAN.md`).
