# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) across its published Go submodules (`ap2/v0.x.y`, `ucp/v0.x.y`, `otel/ap2/v0.x.y`, `otel/ucp/v0.x.y`, `connect/v0.x.y`).

## [0.8.0] - 2026-12-31

### Added

- feat(ap2): add ReclaimableTokenStore/ReclaimableMandateStore SPI and opt-in background sweepers (#112) (25e1224)
- feat(ucp): add read-only profile fetch and bounded JWK parse cache (#110) (98bad02)
- feat(a2a): add typed AgentCardCache and adapter-scoped fetchers (#106) (0131b8a)
- feat(a2a): add fallible constructors and task-store persistence policy (#113) (1d07a41)
- feat(ucp): add structured MCP JSON-RPC error data and fail-closed proxy session minting (#103) (5397903)
- feat(sites,samples): surface WASM status in host frame with boot guards (#101) (76609b9)

### Changed

- perf(ap2bridge): deduplicate session lookups and parallelize independent completion RPCs (#108) (52901ee)
- perf(ucp): make EnvelopeEngine the single session writer with digest handoff (#116) (485df8d)
- perf(ap2bridge): use single-pass typed SKU decoding for raw line items (#111) (d6aaae8)
- perf(ap2): introduce staged PaymentVerificationSession pipeline (#109) (8edf6a8)
- ci: parallelize verification, cache tools, and eliminate redundant workflow jobs (a75c156)
- ci(release): use GitHub App token and event-driven PR waves (#99) (75b96f4)
- perf(ap2bridge): thread a single TopLevelEnvelope across AP2 proxy response handling and signing (#98) (8109728)
- ci: pin remaining actions and add workflow SHA pinning check (#97) (66e4942)
- perf(ap2bridge): share zero-copy parsed envelope across completion verification (#95) (9abc429)
- perf(ap2): split cryptographic verification into parallel stages (#96) (a3b3640)
- perf(embedded): skip unused HostRouter lock check and parallelize completion verification (#93) (0df9be2)
- ci: cancel superseded in-flight CI runs per ref (9ba886a)

### Fixed

- fix(ucp): propagate normalized merchant ID through CallContext (#118) (86316fd)
- fix(ap2,ucp): enforce AllowLegacyAP2PaymentMandate and mark declines as failure (#117) (016ceac)
- fix(mcp): stream all 2xx SSE responses and disarm header timeouts (#107) (9cddfe6)
- fix(mcp): detach leader context in Client.doInitialize (#105) (65ba840)
- fix(ap2,ucp): classify token, chain, and mandate verification errors accurately (#115) (1fc512f)
- fix(tools,ucp): sync MCP SDKImplementationVersion and AP2 site script (#114) (f40dd56)
- fix(webhooks): classify signing/discovery errors and fail closed on dedup writes (#102) (ff9d69e)
- fix(ucp/agent): harden autonomous checkout error paths and key resolution (#100) (63412b3)

## [0.7.0] - 2026-12-30

### Added

- feat(transport): share server option config and verification helpers across transports (#104) (1e4bac9)
- feat(ucp): gate draft vertical APIs behind ucpdraft build tag (#92) (bfd51f9)
- feat(ucp/agent): add high-level autonomous agent client package, GoDoc examples, and guide (#90) (5eb2e60)
- feat: add Connect CLI quickstart, tabbed site parity, and parallel PR sample CI (#87) (af4e968)
- feat(check): add wall-clock and capacity options to store suites (#89) (e3cac13)
- feat(transport): emit WireValidationWarnOnly telemetry, callbacks, and rollout docs (#86) (d1d6a00)
- feat(demos): add full WAI-ARIA semantics to AP2 and UCP demos (#77) (952a125)
- feat: extract shared demo accessibility stylesheet and sync script (#79) (5da57c2)

### Changed

- ci: gate static Firebase deploys on CI with change detection (#94) (c5a2ef8)
- ci: run CI and conformance workflows on push to main instead of pull requests (78d5f32)
- ci: unify verification, dynamic fuzzing, draft schema linting, and release sync (#91) (532711e)
- docs,test,ci: sync v0.6.0 store/security docs and add CI drift checks (#84) (6c8ee29)
- docs: fix KMS, merchant, and AP2 integration guide traps (#85) (f7b4dc2)
- docs(otel/ucp): align README telemetry tables and rename plan15 tests (#83) (8b20391)
- ci: discover and run all Go fuzz targets dynamically (#68) (d87d842)
- docs: document UCP and Connect operational APIs and add GoDoc examples (#80) (2f4bab8)

### Fixed

- fix(connect): rewrite if-else chain to switch in effectiveA2AServerOptions (f891536)
- fix(conformance): pass root go.work to module go test subprocesses (f73ab4a)
- fix(tools): infer next version in gorelease check when active version is tagged (e73a7a4)
- fix(discovery): mark unused ctx parameter in security_test.go (ccc1b62)
- fix(docs,tools): fix proxy snippets, align AGENTS.md SSRF rule, and check third-party README deps (#82) (96b3eed)
- fix(discovery): enforce pre-dial SSRF blocking across custom transports and dialers (#88) (40bf572)
- fix(a11y): add semantic ARIA live roles and alert regions across demos (#74) (75c96b1)
- fix(samples): restrict api query origin and escape DOM outputs (#69) (89fcbab)
- fix(ap2-demo): use native buttons for AP2 timeline rows (#70) (a2a0fd8)
- fix(demos): add WCAG AA interactive border tokens and focus-visible rings (#71) (01dd4c1)
- fix(sites): prefix demo brand link accessible names with visible text (#73) (29c2d9d)
- fix(tools): sync conformance, samples, sites, and SECURITY.md on release (#81) (3f0c107)
- fix(ap2,ucp): fail closed when checkout JWT omits required financial fields (#78) (7433b27)
- fix(ucp/payment): replace split combination backtracking with bounded max-flow (#76) (2e6827d)
- fix(embedded): enforce HTTPS URL validation on ec.window.open_request (#75) (d9d5ffe)
- fix(sites): enforce 24px minimum target size on capability footer links (#72) (983f8f2)

## [0.6.0] - 2026-12-30

### Added

- feat(sites): port AP2 and UCP interactive demos to in-browser Go WASM (48dfdb6)
- feat(samples): add interactive Go ADK AP2 Mission Control and UCP Deal Hunter samples (6bb5fd9)
- feat(ap2): add ap2check store contract suites and configurable memory store options (70d9239)
- feat(sites): add WebMCP tool support to ap2 and ucp sites (7e19276)
- feat(ucp): close buyer consent, fulfillment, and 2026-08-25 spec gaps (62d1666)
- feat(ap2): add opt-in post-lock and recurrence-aware store extensions (09f33e1)

### Changed

- docs: add UCP conformance badge and AP2 mandate architecture diagrams (e7c01fd)
- ci(sites): remove GitHub Pages deploy job from static workflow (ec81a67)
- ci: set setup-go cache-dependency-path for go.work workspace (3d0b8e1)
- test(ucp/cli): drain responses and close idle connections before shutdown (26a18d4)
- chore(stitch): add SDK data-stream sync workflow for UCP-AP2-Go (d8a0d24)
- test(ucp/cli): drain responses and close idle connections before shutdown (d66b640)
- test(proxy): rename unused handler parameter to satisfy revive lint (d362520)
- perf(ap2/agent): track active handles in an intrusive doubly linked list (e10d68a)
- perf(ap2): single-pass JCS decoding, direct map hydration, and lazy SD-JWT normalization (3860bfd)
- refactor(transport): centralize lazy profile resolution in shared HTTP verifier (b5b939a)
- perf(ap2): cache X.509 chain trust and share parsed verification state (82ce256)
- perf(ucp/spec): use lock-free sync.Map reads with Clock eviction in compositionCache (a6d3413)
- test(conformance): migrate upstream conformance suite to Go + testcontainers-go (fba5bb2)
- perf(ucp): reuse canonical payloads in transport and splice legacy envelopes in one pass (0afa497)
- perf(ucp): reuse parsed top-level envelopes and canonical bytes (aa4849a)
- perf(ucp/schematest): validate raw JSON directly with streaming jsontext (4b1b5b1)
- perf(ap2/verify): use incremental solver propagation and flat graph buffers (2814f59)
- perf(ucp): partition store LRUs and index expirations with min-heaps (6726392)

### Fixed

- fix(ucp): decode extensible schema structs in-place to meet alloc budget (55fb1d9)
- fix(ucp,sites): harden A2A/webhook/SSRF security and fix WCAG 2.2 site accessibility (dce0c50)
- fix(conformance): canonicalize Python ES256 signatures (83fcf26)
- fix(ap2): enforce canonical low-S ECDSA signatures and normalize mandate digests (649169a)
- fix(signing): bound SFV string allocations and enforce parser limits (d6f43a8)
- fix(ap2/provider): enforce recurrence frequency atomically during credential reservation (d0a84de)
- fix(embedded): validate continue URL fallback on all reconciliation exits (c41c3c4)
- fix(ap2): enforce actual execution time for payment execution_date constraints (9043928)
- fix(connect): fail closed on unsupported response signature verification (f239ea7)
- fix(ucp): resolve golangci-lint gocritic and staticcheck issues (95c7e24)
- fix(tools): isolate GOMODCACHE in release smoke test (a2735fe)
- fix(sites): introduce WCAG AA semantic color tokens (d407e3e)

## [0.5.0] - 2026-12-29

### Added

- feat(ci): add Stitch Loop sites accessibility audit sync workflow (9e6e5be)

### Changed

- refactor(tools): remove VERSION file and derive/prompt semver from commits and tags (1d705f9)
- refactor(tools): consolidate release and verification scripts into Go tools CLI (43d4c48)
- refactor(release): simplify 5-module release into 3-wave grouped pipeline (8f0f381)

## [Unreleased]

### Changed

- **Draft verticals stability policy (`-tags ucpdraft`)**: Gated unfinalized Food and Lodging draft vertical APIs (`draft-verticals-2026-11`) in `ucp/schema`, `ucp/transport`, `ucp/negotiate`, and `ucp/ap2bridge` behind the opt-in `//go:build ucpdraft` build tag so default UCP `2026-08-25` builds exclude draft symbols. All exported draft symbols carry `EXPERIMENTAL` GoDoc warnings and may change or be removed without a major version bump; adopters opting in should build and test with `-tags ucpdraft`.

## [0.4.0] - 2026-12-29

Vanity module path migration for `connect`, split of `otel` into protocol-scoped standalone vanity modules (`ap2.abcubed3.dev/otel` and `ucp.abcubed3.dev/otel`), Firebase Hosting vanity endpoints, and multi-module release/verification updates.

### Breaking Changes & Migration Guide

- **`connect`**:
  - Migrated Go module import path from `github.com/abcubed3/ucp-ap2-go/connect` to `ucp.abcubed3.dev/connect` (tags remain `connect/v0.x.y`; Protobuf `go_package` updated to `ucp.abcubed3.dev/connect/gen/...`).
  - **Migration**: Replace `github.com/abcubed3/ucp-ap2-go/connect` imports and `go.mod` requirements with `ucp.abcubed3.dev/connect`.
- **`otel`**:
  - Split `github.com/abcubed3/ucp-ap2-go/otel` into two standalone vanity modules:
    - `ap2.abcubed3.dev/otel` (`./otel/ap2`, tag prefix `otel/ap2/v0.x.y`, `package ap2otel`) — depends only on `ap2.abcubed3.dev` and OpenTelemetry APIs (zero `ucp`, zero `mcp/go-sdk`, zero `otel/sdk`).
    - `ucp.abcubed3.dev/otel` (`./otel/ucp`, tag prefix `otel/ucp/v0.x.y`, `package ucpotel`) — depends on `ap2.abcubed3.dev`, `ucp.abcubed3.dev`, and OpenTelemetry APIs (zero `otel/sdk`).
  - **Migration**: Replace `github.com/abcubed3/ucp-ap2-go/otel/ap2otel` imports with `ap2.abcubed3.dev/otel` and `github.com/abcubed3/ucp-ap2-go/otel/ucpotel` imports with `ucp.abcubed3.dev/otel`.

### Added

- Firebase Hosting vanity HTML pages (`sites/ucp/_go/connect.html`, `sites/ucp/_go/otel.html`, `sites/ap2/_go/otel.html`) with explicit Go 1.25+ 4-field `go-import` subdir meta tags and rewrite rules in `sites/firebase.json`.
- Separate `doc.go`, `README.md`, and `LICENSE` manifests for `otel/ap2` and `otel/ucp`.

### Changed

- Enforced zero-`ucp.abcubed3.dev` and zero-`github.com/modelcontextprotocol/go-sdk` isolation for `otel/ap2` in `scripts/verify-standalone.sh` and `scripts/release.sh`, and switched `doccheck` package grouping to module-scoped matching.
- Updated `scripts/check-gorelease.sh` and `Taskfile.yml` for multi-segment tag sorting (`otel/ap2/v*`, `otel/ucp/v*`) and module-path migration handling.
- Updated `scripts/sync-version.sh`, `.github/workflows/verify.yml`, `.github/workflows/release.yml`, `.github/workflows/conformance.yml`, `go.work`, `examples/`, and project docs for all five published vanity modules.

## [0.3.0] - 2026-12-28

Vanity domain migration for `ap2` and `ucp`, UCP `2026-08-25` capability and conformance alignment, redesigned AP2/UCP landing pages, and release/CI hardening.

### Breaking Changes & Migration Guide

- **`ap2`**:
  - Migrated Go module import path from `github.com/abcubed3/ucp-ap2-go/ap2` to `ap2.abcubed3.dev` (served via Go 1.25+ `go-import` subdir meta tags; tags remain `ap2/v0.x.y`).
  - **Migration**: Replace `github.com/abcubed3/ucp-ap2-go/ap2` imports and `go.mod` requirements with `ap2.abcubed3.dev`.
- **`ucp`**:
  - Migrated Go module import path from `github.com/abcubed3/ucp-ap2-go/ucp` to `ucp.abcubed3.dev` (served via Go 1.25+ `go-import` subdir meta tags; tags remain `ucp/v0.x.y`).
  - **Migration**: Replace `github.com/abcubed3/ucp-ap2-go/ucp` imports and `go.mod` requirements with `ucp.abcubed3.dev`, and update CLI installs to `go install ucp.abcubed3.dev/cmd/ucp@latest`.

### Added

- UCP `2026-08-25` capability and `ucpcheck` alignment for create currency, catalog, fulfillment methods, payment handler schemas, extensible buyer fields, checkout links, discounts, order expectations, webhooks, and checkout error handling.
- Redesigned and split AP2 (`sites/ap2`) and UCP (`sites/ucp`) landing pages with vanity `go-import` / `go-source` metadata.

### Fixed

- Stopped requiring `Content-Digest` on signed bodyless REST `GET` requests in `ucp`.
- Aligned card credential opt-in, `422` error content, order fulfillment descriptions, order update validation, handler versions, CA trust bundle, AP2 enforcement, agent profile normalization, `2026-04-08` profile handler normalization, `json/v2` decoder state preservation, and Flower Shop conformance bridging.
- Hardened release and CI scripts: workspace require rewriting in `mkproxy`, isolated `check-gorelease.sh` caches, `sync-version.sh` vanity-domain regexes, and pinned GitHub Actions versions in conformance/static workflows.

## [0.2.0] - 2026-12-28

AP2 `v0.2` protocol parity, UCP `2026-08-25` capability expansion, new `connect` ConnectRPC/gRPC transport module, security hardening & benchmarks, Jujutsu (`jj`) release tooling, and PR-gated two-wave release automation.

### Breaking Changes & Migration Guide

- **`ap2/verify`**:
  - Removed legacy v0.1 types `DirectInput`, `AutonomousInput`, `VerifyOptions`, and `VerifiedSummary`.
  - **Migration**: Update callers of `VerifyDirect`, `VerifyDirectContext`, `VerifyAutonomous`, and `VerifyAutonomousContext` to pass `verify.DirectV2Input` / `verify.AutonomousV2Input` and `verify.ChainVerifyOptions`, and consume `*verify.VerifiedChainSummary`.
- **`ap2/receipt`**:
  - Changed `VerifyCheckoutReceipt` and `VerifyPaymentReceipt` from 4 parameters to 3 parameters: `(pub crypto.PublicKey, token string, expectedReference string)`.
  - **Migration**: Remove the 4th argument for simple reference checks, or call `VerifyCheckoutReceiptWithOptions` / `VerifyPaymentReceiptWithOptions` with `receipt.VerifyOptions` when configuring `AllowedAlgs`, `ExpectedTyp`, or `HasReferenceInStore`.
- **`ucp/ap2bridge`**:
  - Changed `VerifyCompletion`, `RedemptionHook`, and `RedemptionStore.Reserve` to return/accept `*ap2bridge.VerifiedSummary` instead of `*verify.VerifiedSummary`.
  - **Migration**: Update `RedemptionHook` and `RedemptionStore` implementations to accept `*ap2bridge.VerifiedSummary`; read chain verification details from `summary.ChainSummary`, monetary amounts from `summary.Total` / `summary.Amount` (`mandate.Amount`), and key cumulative open-payment spend on `summary.OpenPaymentSDHash` (the immutable issuer-signed JWT digest).

### Added

- **ConnectRPC / gRPC Transport Module (`connect`)**:
  - New `github.com/abcubed3/ucp-ap2-go/connect` module (`connect/v0.2.0`) providing Connect, gRPC, and gRPC-Web wire bindings backed by `connectrpc.com/connect` and `google.golang.org/protobuf` with zero `replace` directives and zero `go.opentelemetry.io/otel/sdk` dependency.
  - `connect/a2agrpc`: A2A v1.0.0 protobuf-aligned transport binding (`connect/proto/a2a/v1/a2a.proto`) with additive `Part.raw_json` (`= 100`) for lossless AP2 JCS wire preservation, streaming/list/subscribe/extended Agent Card handlers, duplicate-key & dual-representation smuggling rejection, and fuzz testing (`FuzzProtoToPart`).
  - `connect/ucprpc`: 23-method `ucp.rpc.v1.UCPService` binding with server-side streaming (`SearchCatalogStream`, `SearchLocationsStream`), `NewClientFromProfile` / `NewCommonClientFromProfile`, strict `RawJson` & `ContinueURL` validation, and fuzz testing (`FuzzRecoverableAndStreamPage`).
  - `connect/backend`: Internal microservice ConnectRPC/gRPC server & client adapters with `WithForwardAuthorizationHeader` (default-off), `WithForwardIdentityHeaders` / `WithTrustForwardedIdentity`, `CheckoutWireFinalizer`, hop-by-hop header filtering, and single-pass decoding.
  - First-class `TransportConnect` (`"connect"`) and `TransportGRPC` (`"grpc"`) discovery and binding support in `ucp/discovery` and `ucp/transport` (`BuildMerchantProfile`, `TransportRegistry.BindWithOptions`), plus `FuzzErrorRoundTrip` in `connect`.
- **AP2 `v0.2` Core & Role SDKs (`ap2`)**:
  - Delegated `dSD-JWT` mandate chains (`vdc.DelegateMandate`, `vdc.SelectMinimalMandateDisclosures`), `mandate.OpenCheckoutMandateV2` / `OpenPaymentMandateV2` builders, Dinic constraint evaluation, and 5-step dispute auditing (`verify.VerifyDispute`).
  - OpenID4VP `com.emvco.dpc` delegation verification (`ap2/delegation`), Shopping Agent `MandateSigner` & `MandateStore` (`ap2/agent`), Credential Provider (`ap2/provider`), Merchant Payment Processor (`ap2/processor`), A2A v1 `DataPart` helpers (`ap2/a2a`), and v0.2 `RoleObserver` telemetry (`ap2/telemetry`).
  - Success and Rejection (`Error`) signed receipts (`IssueCheckoutSuccessReceipt`, `IssueCheckoutErrorReceipt`, `IssuePaymentSuccessReceipt`, `IssuePaymentErrorReceipt`).
  - AP2 benchmark suite, updated README, guides, and security documentation.
- **UCP `2026-08-25` Capabilities & Transports (`ucp`)**:
  - Embedded Action Protocol JSON-RPC 2.0 host (`ucp/transport/embedded`: `ActionHostSession`, `ReconcileActionOutcome`, `HostRouter`), payment instrument & split/3DS validation (`ucp/payment`), OAuth 2.0 identity linking & `CachingTokenSource` (`ucp/identity`), and `discovery.NewHandler`.
  - A2A transport binding and agent card support (including `EnableStreaming`, URL scrubbing, and `VerifyResult` owner-isolation propagation), order management & full-snapshot webhooks, `dev.ucp.common` service, catalog batch lookup/variants/media/feeds, food & lodging vertical draft capabilities, RFC 9421 response signing, TLS 1.3 hardening, `slog` telemetry hooks, and `Request-Id` propagation.
  - `ucpcheck` store contract test suites, UCP benchmark suite, and bidirectional containerized upstream conformance testing.
- **OpenTelemetry (`otel`)**:
  - Added `ap2otel` role operation spans/metrics (`SpanRoleOperation`, `MetricRoleOperations`, `MetricRoleDuration`) and `ucpotel` payment action spans/metrics (`SpanPaymentAction`, `MetricPaymentActions`), plus identity/request-id attributes.
- **Release, CI & Sites Infrastructure**:
  - Extracted reusable `.github/workflows/verify.yml` invoked by both CI and Release workflows with SHA-pinned GitHub Actions, pinned `protoc` 27.1 + `protoc-gen-go`, `golangci-lint`, `govulncheck`, `gorelease`, and `connect` fuzz targets.
  - Added PR-gated multi-stage release pipeline (`prepare-pr`, `wave1-ap2`, `wave2a-ucp`, `wave2b-otel`, `github-releases`) plus `./scripts/check-changelog.sh` and `./scripts/check-gorelease.sh` CI guards.
  - Added Jujutsu (`jj`) VCS support across `Taskfile.yml`, release scripts, and developer documentation.
  - Added UCP static site (`sites/ucp`), relocated AP2 static site (`sites/ap2`), and Firebase Hosting deployment configuration (`sites/firebase.json`).

### Changed

- Updated Go toolchain pin in `go.work` to `1.27.5`, `github.com/modelcontextprotocol/go-sdk` to `v1.9.1`, and `go.opentelemetry.io/otel` APIs to `v1.48.0`.
- Optimized `ap2/jcs` parser arena pooling, `ucp/schema` single-pass `json/v2` decoding, `ucp/transport` single-pass REST/MCP decoding, and `ucp/internal/schematest` validator fast paths.

### Fixed

- Hardened `ap2`, `ucp/ap2bridge`, `ucp`, and `connect` across security, safety, and protocol completeness audits: fail-closed wrapper/security option checks, saturating frame-overhead limits, `MaxBytesReader` on unsigned requests, `WriteServerError` header deduplication, `ValidateResourceID` & strict idempotency scoping, key-rotation `RefreshAgentProfile` retries, internal error masking & PII scrubbing, composite payment token extraction, and checkout binding verification.
- Keyed `OpenPaymentSDHash` on the immutable root issuer-signed JWT digest to prevent disclosure-reordering budget bypasses.
- Hardened `ap2` SD-JWT time, audience, and nonce checks, bound autonomous `allowed_skus` checks to actual checkout SKUs, required signed `UCP-Agent` headers, bound MCP sessions to `KeyID`, and hardened `ucp/transport/embedded` `HostRouter` LRU state and fail-closed completion.
- Fixed `scripts/release.sh` to run `GOWORK=off go test ./...` before committing `otel/go.mod` / `connect/go.mod` and eliminated direct pushes to protected `main`.
- Fixed `Taskfile.yml` `version:sync` YAML quoting and `.github/workflows/verify.yml` `protoc` extraction to install into `$HOME/.local` instead of `/usr/local`.

## [0.1.5] - 2026-12-28

### Fixed

- Restored verbatim canonical Apache License 2.0 text across root `LICENSE`, `ap2/LICENSE`, `ucp/LICENSE`, and `otel/LICENSE` (fixing 4 wording deviations in Sections 4(d) and 9) so `pkg.go.dev` (`github.com/google/licensecheck`) detects `Apache-2.0` (`100.00%` coverage, redistributable) and displays module READMEs, GoDoc documentation, and subpackage synopses.
- Updated `scripts/verify-standalone.sh` canonical Apache-2.0 terms SHA-256 check to match the official Apache License 2.0 text.
- Restored two-wave inter-module version pinning (`ucp/go.mod` → `ap2@v0.1.5`, `otel/go.mod` → `ap2@v0.1.5` and `ucp@v0.1.5`) so standalone consumers build cleanly against `v0.1.5`.
- Added missing `ucp/google` and `ucp/cmd/ucp` package references in `ucp/doc.go` and `AGENTS.md`.
- Synchronized module version references across READMEs and `examples/go.mod`, updated `ucp/README.md` `github.com/modelcontextprotocol/go-sdk` version to `v1.9.1`, converted parent-relative README links to absolute GitHub URLs, and added `## Links` sections for `pkg.go.dev`.

## [0.1.3] - 2026-12-01

Initial open-source release of `ucp-ap2-go` targeting Go `1.27+`, **UCP `2026-08-25`**, and **AP2 `v0.2`**.

### Module Layout

- `github.com/abcubed3/ucp-ap2-go/ap2` (`ap2/v0.1.3`): Standalone, stdlib-only AP2 `v0.2` SDK.
- `github.com/abcubed3/ucp-ap2-go/ucp` (`ucp/v0.1.3`): UCP `2026-08-25` SDK (including consolidated `ucp/ap2bridge` and `ucp/transport/proxy`), requiring `ap2 v0.1.3` and `github.com/modelcontextprotocol/go-sdk`.
- `github.com/abcubed3/ucp-ap2-go/otel` (`otel/v0.1.3`): Lockstep OpenTelemetry companion module (`ap2otel`, `ucpotel`) depending only on OpenTelemetry APIs (`trace`, `metric`, `propagation`) with zero `go.opentelemetry.io/otel/sdk` runtime dependency.
- `examples` (untagged workspace module): Runnable localhost merchant, agent, standalone AP2 CLI demos, and `otel/sdk` end-to-end integration tests.

### Added — `ap2/v0.1.3`

- **Package Root (`ap2`)**: Added `SpecVersion = "v0.2"`, navigation GoDoc, offline golden vectors (`ap2/testdata/vectors/`), and deterministic `Example_*` tests.
- **RFC 8785 JCS (`ap2/jcs`)**: Pure-Go JCS canonicalizer with UTF-16 code-unit sorting, ECMAScript number formatting, duplicate-key rejection, `CanonicalizeExcluding` / `DigestSHA256Base64URLExcluding`, copy-safe `sync.Pool` buffers, and `FuzzCanonicalize`.
- **Mandates (`ap2/mandate`)**: Open and Closed Checkout/Payment Mandate structs, integer minor-unit `Money` (`int64`), `Constraints`, and fluent validated `Build()` builders.
- **VDC / SD-JWT / JWS (`ap2/vdc`)**: RFC 7517/7638 JWK (`P-256`, `Ed25519`), `ES256` (ASN.1 DER <-> 64-byte P1363 transcoding) and `EdDSA` (`crypto.Hash(0)`) JWS signing/verification, RFC 9901 SD-JWT + `kb+jwt` with `HolderSigner`, one-call `IssueOpenCheckoutMandate` / `IssueOpenPaymentMandate` / `IssueClosedCheckoutMandate` / `IssueClosedPaymentMandate` constructors, and `CachedPublicKeySigner`.
- **Stateless Verifier (`ap2/verify`)**: `VerifyDirect` / `VerifyDirectContext` and `VerifyAutonomous` / `VerifyAutonomousContext` with constant-time digest comparison, `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path verification, `ErrMissingCheckoutBinding` and typed sentinel errors, and deterministic injectable `Clock`.
- **Receipts, A2A & Telemetry (`ap2/receipt`, `ap2/a2a`, `ap2/telemetry`)**: Signed `CheckoutReceipt` & `PaymentReceipt` helpers, A2A `DataPart` mandate/receipt envelope helpers, and zero-dependency `Observer` / `SpanObserver` (`StartVerify`, `Nop`, `Safe`).

### Added — `ucp/v0.1.3`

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

### Added — `otel/v0.1.3`

- **OpenTelemetry Adapters (`otel/ap2otel`, `otel/ucpotel`)**:
  - Active span parenting via `ap2/telemetry.SpanObserver` and `ucp/telemetry.SpanHook`, plus deterministic W3C `traceparent` / `tracestate` HTTP and MCP `params._meta` propagation via `PropagationHook`.
  - Structured spans and metrics covering verification, discovery cache/outcome, negotiation, client/server transport calls, AP2 bridge completions, signature rejections, MCP sessions, and webhooks, with URL `userinfo` scrubbing and API-only spy unit tests.

### Added — Repository, CI & Documentation

- Multi-module CI, standalone `GOWORK=off` proxy verification (`./scripts/verify-standalone.sh`), topological two-wave release automation (`./scripts/release.sh`, `.github/workflows/release.yml`), and SHA-pinned upstream UCP/AP2 conformance workflow (`.github/workflows/conformance.yml`).
- Operational and contributor documentation: `SECURITY.md`, `CONTRIBUTING.md`, `docs/gateway-proxy-guide.md`, `docs/merchant-server-guide.md`, `docs/state-stores.md`, and `docs/kms-signing.md`.

## [0.1.1] - 2026-12-01

Initial published module tags (`ap2/v0.1.1`, `ucp/v0.1.1`, `otel/v0.1.1`).

### Added

- Published initial multi-module workspace tags for `ap2`, `ucp` (with `github.com/modelcontextprotocol/go-sdk` integration and consolidated `ucp/ap2bridge`), and `otel`.
- Added `Taskfile.yml` version management, tagging, and release automation targets.
