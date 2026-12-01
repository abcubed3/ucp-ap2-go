# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) across its published Go submodules (`ap2/v0.x.y`, `ucp/v0.x.y`, `otel/v0.x.y`).

## [0.1.0] - 2026-11-30

Initial open-source release of `ucp-ap2-go` targeting Go `1.27+`, **UCP `2026-08-25`**, and **AP2 `v0.2`**.

### Module Layout

- `github.com/abcubed3/ucp-ap2-go/ap2` (`ap2/v0.1.0`): Standalone, stdlib-only AP2 `v0.2` SDK.
- `github.com/abcubed3/ucp-ap2-go/ucp` (`ucp/v0.1.0`): UCP `2026-08-25` SDK (including consolidated `ucp/ap2bridge` and `ucp/transport/proxy`), requiring `ap2 v0.1.0` and `github.com/modelcontextprotocol/go-sdk`.
- `github.com/abcubed3/ucp-ap2-go/otel` (`otel/v0.1.0`): Lockstep OpenTelemetry companion module (`ap2otel`, `ucpotel`) depending only on OpenTelemetry APIs (`trace`, `metric`, `propagation`) with zero `go.opentelemetry.io/otel/sdk` runtime dependency.
- `examples` (untagged workspace module): Runnable localhost merchant, agent, standalone AP2 CLI demos, and `otel/sdk` end-to-end integration tests.

### Added — `ap2/v0.1.0`

- **Package Root (`ap2`)**: Added `SpecVersion = "v0.2"`, navigation GoDoc, offline golden vectors (`ap2/testdata/vectors/`), and deterministic `Example_*` tests.
- **RFC 8785 JCS (`ap2/jcs`)**: Pure-Go JCS canonicalizer with UTF-16 code-unit sorting, ECMAScript number formatting, duplicate-key rejection, `CanonicalizeExcluding` / `DigestSHA256Base64URLExcluding`, copy-safe `sync.Pool` buffers, and `FuzzCanonicalize`.
- **Mandates (`ap2/mandate`)**: Open and Closed Checkout/Payment Mandate structs, integer minor-unit `Money` (`int64`), `Constraints`, and fluent validated `Build()` builders.
- **VDC / SD-JWT / JWS (`ap2/vdc`)**: RFC 7517/7638 JWK (`P-256`, `Ed25519`), `ES256` (ASN.1 DER <-> 64-byte P1363 transcoding) and `EdDSA` (`crypto.Hash(0)`) JWS signing/verification, RFC 9901 SD-JWT + `kb+jwt` with `HolderSigner`, one-call `IssueOpenCheckoutMandate` / `IssueOpenPaymentMandate` / `IssueClosedCheckoutMandate` / `IssueClosedPaymentMandate` constructors, and `CachedPublicKeySigner`.
- **Stateless Verifier (`ap2/verify`)**: `VerifyDirect` / `VerifyDirectContext` and `VerifyAutonomous` / `VerifyAutonomousContext` with constant-time digest comparison, `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path verification, `ErrMissingCheckoutBinding` and typed sentinel errors, and deterministic injectable `Clock`.
- **Receipts, A2A & Telemetry (`ap2/receipt`, `ap2/a2a`, `ap2/telemetry`)**: Signed `CheckoutReceipt` & `PaymentReceipt` helpers, A2A `DataPart` mandate/receipt envelope helpers, and zero-dependency `Observer` / `SpanObserver` (`StartVerify`, `Nop`, `Safe`).

### Added — `ucp/v0.1.0`

- **Versioned Spec & Canonical Schemas (`ucp`, `ucp/spec`, `ucp/schema`)**:
  - Committed UCP `2026-08-25` Draft 2020-12 schema snapshots under `ucp/spec/2026-08-25/`, embedded `spec.Registry` (`DefaultRegistry()`, `ValidateOperationRequest`, `ValidateOperationResponse`), and `SupportedSpecVersions()`.
  - Pure-Go AST generator (`ucp/internal/cmd/ucpgen`) producing `ucp/schema/*_gen.go` (`Catalog`, `Location`, `Cart`, `Checkout`, `Fulfillment`, `Discounts`, `Loyalty`, `Order`, `RiskSignals`, `RecoverableError`), unexported `wireJSON` tracking (`WireJSON`, `SetWireJSON`, `ClearWireJSON`), shallow envelope splicing (`SpliceTopLevelFields`), and `VersionCodec` / `CodecRegistry`.
- **Discovery, Negotiation & Signing (`ucp/discovery`, `ucp/negotiate`, `ucp/signing`)**:
  - SSRF-hardened `/.well-known/ucp` `Fetcher` (non-global IP blocking, HTTP `3xx` blocking, `1 MiB` body cap, 256-entry ETag/TTL LRU cache, singleflight coalescing, `64`-slot outbound fetch semaphore, `256`-entry `15s` negative-cache ring, `WithAllowInsecureLoopback` dev option, and `ScrubURLForTelemetry`).
  - Reverse-domain IDNA Punycode authority verification (`VerifyAuthority`, `VerifyProfileAuthoritiesWithOptions`).
  - Server-selects capability and multi-parent extension DAG negotiation with `(Name, Version)`-indexed `IntersectMultiContext` and fail-closed `EnforceSessionLockStrict` (`ErrAP2SessionStateUnknown`).
  - RFC 8941 `UCP-Agent` (`ParseUCPAgentWithOptions`, `FormatUCPAgentWithVersion`), RFC 9421 `ecdsa-p256-sha256` signing/verification, RFC 9530 `Content-Digest`, mTLS helper, and `ValidateP256Signer` / `CachedP256Signer`.
- **Unified Raw-Envelope Transports, Proxy & Atomic Stores (`ucp/transport`, `rest`, `mcp`, `proxy`)**:
  - Inverted raw-JSON `EnvelopeEngine` (`OperationEnvelope`, `EnvelopeHandler`), capability-split `CatalogService` / `LocationService` / `CartService` / `CheckoutService` interfaces, `BuildMerchantProfile`, and single-page `SearchCatalogPage` / `SearchLocationsPage` alongside `iter.Seq2`.
  - Dynamic REST route registration and filtered MCP `tools/list` backed by `github.com/modelcontextprotocol/go-sdk` in stateless mode with `mcp.SessionStore`.
  - HTTP, MCP, and `http.Flusher`-preserving SSE reverse-proxy (`ucp/transport/proxy`) stripping invalidated upstream `Content-Length` / `Content-Digest` / `ETag` headers and preserving custom JSON fields.
  - Pluggable `CheckoutSessionStore` and `IdempotencyStore` SPIs with bounded in-memory defaults and Luhn-validated PAN scrubbing in `SanitizeMessage`.
- **Consolidated UCP/AP2 Bridge (`ucp/ap2bridge`)**:
  - Consolidated former standalone `ap2bridge` into `ucp/ap2bridge` with `SignCheckout` / `SignCheckoutRaw`, `VerifyCompletion`, `WrapCheckoutService` / `WrapEnvelopeHandler`, two-phase `RedemptionStore` and min-heap `RedemptionGuard`, `AttachReceiptsRaw` / `VerifyReceiptsRaw`, and `ucp` <-> `ap2` converters.
- **Webhooks, Telemetry & Conformance (`ucp/webhooks`, `ucp/telemetry`, `ucp/ucpcheck`)**:
  - RFC 9421 signed Order Lifecycle webhooks with pluggable `DeduplicationStore`, `SpanHook` / `PropagationHook`, `ucpcheck` mock merchant/conformance runner, and golden wire vectors (`ucp/testdata/vectors/`).

### Added — `otel/v0.1.0`

- **OpenTelemetry Adapters (`otel/ap2otel`, `otel/ucpotel`)**:
  - Active span parenting via `ap2/telemetry.SpanObserver` and `ucp/telemetry.SpanHook`, plus deterministic W3C `traceparent` / `tracestate` HTTP and MCP `params._meta` propagation via `PropagationHook`.
  - Structured spans and metrics covering verification, discovery cache/outcome, negotiation, client/server transport calls, AP2 bridge completions, signature rejections, MCP sessions, and webhooks, with URL `userinfo` scrubbing and API-only spy unit tests.

### Added — Repository, CI & Documentation

- Multi-module CI, standalone `GOWORK=off` proxy verification (`./scripts/verify-standalone.sh`), topological two-wave release automation (`./scripts/release.sh`, `.github/workflows/release.yml`), and SHA-pinned upstream UCP/AP2 conformance workflow (`.github/workflows/conformance.yml`).
- Operational and contributor documentation: `SECURITY.md`, `CONTRIBUTING.md`, `docs/architecture.md`, `docs/gateway-proxy-guide.md`, `docs/merchant-server-guide.md`, `docs/state-stores.md`, `docs/kms-signing.md`, `docs/releasing.md`, and archived `docs/archive/mvp-plan.md`.
