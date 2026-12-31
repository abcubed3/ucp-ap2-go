# `ucp-ap2-go` Development Guide

Pure-Go multi-module SDK for the **Universal Commerce Protocol (UCP `2026-08-25`)** and **Agent Payments Protocol (AP2 `v0.2`)**.

---

## 1. Multi-Module Workspace & Hard Dependency Invariants

The repository uses a single **Go `1.27+`** `go.work` workspace at the repo root with **no root `go.mod`**. Because there is no root `go.mod`, run workspace commands with explicit module package paths from the repo root (e.g., `./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/...`) or `cd` into a module directory.

| Module | Published Tag | Allowed Direct Dependencies | Hard Invariants |
| --- | --- | --- | --- |
| `./ap2` | `ap2/v0.x.y` | **None (stdlib-only)** | Zero `require`, zero `replace`; must **never** import `ucp`, `otel`, or `connect` (including tests). |
| `./ucp` | `ucp/v0.x.y` | `ap2.abcubed3.dev` and `github.com/modelcontextprotocol/go-sdk` **only** | Zero `replace` directives; no additional direct `require` entries. |
| `./otel/ap2` | `otel/ap2/v0.x.y` (`ap2.abcubed3.dev/otel`, lockstep with `ap2`) | `ap2.abcubed3.dev` and `go.opentelemetry.io/otel` **API packages only** | Zero `replace`; must **never** depend on or import `ucp.abcubed3.dev`, `github.com/modelcontextprotocol/go-sdk`, or `go.opentelemetry.io/otel/sdk`. |
| `./otel/ucp` | `otel/ucp/v0.x.y` (`ucp.abcubed3.dev/otel`, lockstep with `ucp`) | `ap2.abcubed3.dev`, `ucp.abcubed3.dev`, and `go.opentelemetry.io/otel` **API packages only** | Zero `replace`; must **never** depend on or import `go.opentelemetry.io/otel/sdk` (put real SDK exporter tests in `examples/otel_sdk_test.go`). |
| `./connect` | `connect/v0.x.y` (`ucp.abcubed3.dev/connect`, lockstep with `ucp`) | `ap2.abcubed3.dev`, `ucp.abcubed3.dev`, `connectrpc.com/connect`, and `google.golang.org/protobuf` | Zero `replace`; must **never** depend on or import `go.opentelemetry.io/otel/sdk`. |
| `./examples` | Unpublished / untagged | Workspace modules + `go.opentelemetry.io/otel/sdk` | Only module allowed to contain local `replace` directives or `otel/sdk`. |
| `./tools` | Unpublished / untagged | **None (stdlib-only)** | Zero `require`, zero `replace`; consolidates repo checks, versioning, changelog, tagging, and 3-wave release CLI (`go run ./tools/cmd/repo`). |

### Sources of Truth
- **Go version**: `go.work` (`1.27`), read dynamically by `tools/internal/repoctx` and GitHub workflows (`go-version-file: go.work`).
- **Release semver**: derived from `CHANGELOG.md` and VCS tags (inspect via `task version:show` or `task version:next`; no `./VERSION` file).
- **Pinned specs**: AP2 `v0.2` (`ap2/spec/lock.json`), UCP `2026-08-25` (`ucp/spec/2026-08-25/lock.json`), upstream conformance repos (`conformance/upstream-lock.json`).
- **Gitignored local docs**: `docs/internal/` is gitignored; do not commit files under it.

---

## 2. Package Map

- **`ap2/`**: Root (`SpecVersion = "v0.2"`), `spec` (embedded official AP2 v0.2 JSON Schemas + SHA-256 `lock.json` verification), `jcs` (RFC 8785 canonicalization, UTF-16 sorting, duplicate-key rejection, `CanonicalizeExcluding`, `DigestSHA256Base64URLExcluding`), `mandate` (`Open*V2`/`CheckoutMandate`/`PaymentMandate` + v0.1 compatibility structs, `int64` minor-unit `Amount`/`Money`, fluent `New*Builder()`), `vdc` (JWK, JWS & detached JWS, RFC 9901 SD-JWT / `dSD-JWT` chains + `kb+jwt`, `Issue*Mandate`, `DelegateMandate`, `SignCheckoutJWT`, `NewCachedPublicKeySigner`), `verify` (stateless `VerifyDirectContext` / `VerifyAutonomousContext`, `VerifyDispute` 5-step auditor), `receipt` (signed Success & Rejection `CheckoutReceipt` / `PaymentReceipt`), `delegation` (OpenID4VP `com.emvco.dpc` transaction-data verifier & Agent↔Provider delegations), `agent` (`MandateSigner`, escalation & anti-double-spend `MandateStore` leases + `NewMemoryMandateStoreWithOptions` + Rejection Receipt unlock), `provider` (`CredentialProvider`, `PaymentTokenStore` with `NewMemoryPaymentTokenStoreWithOptions` + optional `RecurrencePaymentTokenStore`/`CommitAtPaymentTokenStore`/`ContextReferenceStore`, payment credentials + receipt binding), `processor` (MPP `Processor` verify & settle + pluggable `SettlementStore` replay guard + `NewMemorySettlementStoreWithOptions` + `OnSettlementStoreError`/`SettleResult.SettlementStoreErr`), `ap2check` (reusable contract test suites for `MandateStore`, `PaymentTokenStore`, and `SettlementStore`), `a2a` (A2A v1 `DataPart` mandate/receipt/action envelopes), `telemetry` (`Observer`, `SpanObserver`, `RoleObserver`, `StartRoleOp`, `SlogObserver`, `MultiObserver`).
- **`ucp/`**: Root (`SpecVersion = "2026-08-25"`), `agent` (high-level autonomous shopping agent `Client` and `MerchantSession` encapsulating discovery, negotiation, REST/MCP clients, `ap2.merchant_authorization`, Open-to-Closed mandate binding, and receipt verification), `spec` (embedded `//go:embed` Draft 2020-12 snapshots, SHA-256 lockfile verification, `Registry`), `schema` (generated canonical structs `*_gen.go`, lossless `Extensions`, `ParseTopLevelEnvelope`, `SpliceTopLevelFields`, `VersionCodec`/`CodecRegistry`), `schema/legacy` (`2026-04-08` and `2026-01-11` down-level `VersionCodec` / `RawVersionCodec` adapters), `discovery` (SSRF-hardened `/.well-known/ucp` `Fetcher`, ETag/TTL LRU cache, singleflight, semaphore, negative-cache ring, `VerifyAuthority`, `ScrubURLForTelemetry`), `negotiate` (`IntersectMultiContext` keyed by `CapabilityKey{Name, Version}`, cycle-checked `extends` DAG, AP2 session lock errors), `payment` (completion instrument extraction, payment terms & split validation, auth action discovery, Luhn raw-PAN guard), `signing` (RFC 8941 `UCP-Agent`, RFC 9421 `ecdsa-p256-sha256` request & response signing `SignResponse`/`NewResponseSigningMiddleware`, RFC 9530 `Content-Digest`, mTLS, `ValidateP256Signer`), `transport` (raw-JSON `EnvelopeEngine`, `ServiceWrapper`, capability-split `Handlers`, `AskService`, `OrderService`, `CheckoutWireFinalizer`, `BuildMerchantProfile`, `CheckoutSessionStore`, `IdempotencyStore`, `SanitizeMessage`), `transport/rest`, `transport/mcp` (official `go-sdk` Streamable HTTP + `SessionStore` stateless mode), `transport/a2a` (A2A v1.0 JSON-RPC 2.0 server/client, Agent Cards, `a2a.ucp.*` / AP2 `DataPart` marshaling), `transport/embedded` (Embedded Action Protocol JSON-RPC 2.0 `ActionHostSession` + `ReconcileActionOutcome`), `transport/proxy` (HTTP/MCP/SSE reverse proxy), `identity` (OAuth 2.0 identity linking: RFC 8414 metadata, PKCE S256, `private_key_jwt`, revocation, DCR, Accelerated IdP Chaining), `permalink` (deterministic browser intent permalink URL builder, parser, and GET redirect handler), `catalogfeed` (bulk catalog feed discovery, SSRF-hardened streaming fetcher, SHA-256 verification, gzipped JSONL codecs), `ap2bridge` (`WrapCheckoutService`, `WrapEnvelopeHandler`, `SignCheckout[Raw]`, `VerifyCompletion`, `AttachReceipts[Raw]`, `RedemptionStore`), `webhooks` (RFC 9421 `Sender` & `NewReceiverHandler` + `DeduplicationStore`), `google` (Google UCP merchant integration SDK), `cmd/ucp` (Google UCP merchant CLI), `telemetry` (`Hook`, `SpanHook`, `PropagationHook`, `EventHook`, `PaymentActionHook`), `ucpcheck` (in-memory reference merchant & conformance suite), `internal/cmd/ucpgen`, `internal/schematest`.
- **`otel/ap2/`**: `ap2.abcubed3.dev/otel` (`package ap2otel`: `NewObserver` implementing `SpanObserver` + `RoleObserver`; standalone AP2 + OpenTelemetry APIs only).
- **`otel/ucp/`**: `ucp.abcubed3.dev/otel` (`package ucpotel`: `NewHook` implementing `Hook` + `PaymentActionHook`; W3C Trace Context propagation + URL hygiene).
- **`connect/`**: Root (protocol modes, HTTP/2 & h2c helpers, error mapping, RFC 9421 middleware), `a2agrpc` (A2A v1.0 gRPC/ConnectRPC binding with lossless `DataPart.RawJson` + Struct interop), `ucprpc` (custom 23-method `ucp.rpc.v1.UCPService` binding over `EnvelopeEngine`), `backend` (internal microservice server, raw `EnvelopeHandler`, capability-split `NewHandlers`), `gen/a2av1`, `gen/ucprpcv1`.
- **`examples/`**: Runnable demos (`ucp-merchant-server`, `ucp-agent-checkout`, `ucp-reverse-proxy`, `ap2-autonomous-flow`), `e2e_test.go`, `e2e_a2a_test.go`, `e2e_connect_test.go`, `otel_sdk_test.go`.

---

## 3. Core Architecture & Design Invariants

1. **Inverted `EnvelopeEngine` (`ucp/transport/envelope.go`)**:
   - All inbound transports (`rest`, `mcp`, `proxy`) execute through raw-JSON `EnvelopeEngine`, targeting either `typedEnvelopeAdapter` (capability-split `transport.Handlers`: `Catalog`, `Location`, `Cart`, `Checkout`) or a raw `EnvelopeHandler` (e.g., `proxy` + `ap2bridge.WrapEnvelopeHandler`).
   - `rest` and `mcp` servers inspect `SupportedOperations()` to omit unimplemented REST routes (`404`/`405`) and unimplemented MCP tools from `tools/list`.
   - Signature middleware caches the resolved caller profile in `ctx` via `transport.ContextWithVerifiedAgent`; `EnvelopeEngine` reads it via `VerifiedAgentFromContext` without duplicate fetches.
2. **Shallow Top-Level JSON Splicing & Wire-Byte Integrity**:
   - Use `schema.ParseTopLevelEnvelope` and `schema.SpliceTopLevelFields` to inject `"ucp"`/`"ap2"` or scrub recoverable error messages while preserving custom merchant JSON byte-for-byte.
   - `schema.Checkout` stores unexported `wireJSON` (`WireJSON`/`SetWireJSON`/`ClearWireJSON`). When signing a Go `schema.Checkout`, `ap2bridge.SignCheckout` always marshals fresh struct fields before signing and updates `SetWireJSON` (never sign stale cached bytes).
   - `ap2.merchant_authorization` is a detached JWS over RFC 8785 JCS of the checkout JSON **excluding** the top-level `"ap2"` key.
   - Reverse proxies (`ucp/transport/proxy`) strip verified inbound `Signature`/`Signature-Input`, inject `UCP-Negotiated-Version`, `UCP-Session-Id`, and W3C `traceparent`/`tracestate` upstream, and strip invalidated upstream `Content-Length`, `Content-Digest`, and `ETag` when modifying response bodies. Mount REST proxies with `proxy.WithBasePath` (not `http.StripPrefix`) so RFC 9421 signatures verify against the original path.
3. **Multi-Version UCP Separation**:
   - Raw wire validation lives in `ucp/spec.Registry` (embedded versioned schemas verified against `lock.json` SHA-256 digests at load time).
   - Typed Go handlers share a single canonical `ucp/schema` package; register `schema.VersionCodec` adapters in `schema.CodecRegistry` for alternate wire versions.
4. **Five Pluggable Storage SPIs**:
   - `ap2/verify` is intentionally **pure and stateless**. Production multi-replica deployments wire atomic stores for:
     - `transport.CheckoutSessionStore` — keyed by `(MerchantID, CheckoutID)`; once `AP2Locked` is `true`, forbid downgrades (`negotiate.ErrAP2SessionLockViolation`); fail closed with `negotiate.ErrAP2SessionStateUnknown` (`409`) on cache miss when AP2 cannot be ruled out; store `{CheckoutHash, TotalAmount, Currency}` for proxy fast-path verification (`ExpectedCheckoutDigest` + `ExpectedTotal`).
     - `transport.IdempotencyStore` — JCS-hashed request body comparison (`ErrIdempotencyMismatch`), concurrent duplicate guard (`ErrConflict`), and lease-token fencing on `Complete`/`Abort`.
     - `ap2bridge.RedemptionStore` — atomic two-phase `Reserve` -> `Commit`/`Release` enforcing replay protection (`ErrReplayDetected` -> `409`) and autonomous cumulative budget (`ErrCumulativeBudgetExceeded` -> `422`; `ErrCapacityExceeded` -> `503`).
     - `webhooks.DeduplicationStore` — scoped `(scope, eventID)` leases returning `ErrDeduplicationInFlight` (`503`) while in flight so senders retry safely.
     - `mcp.SessionStore` — runs `modelcontextprotocol/go-sdk` with `Stateless: true` so pods share sessions without private in-memory maps.
5. **Observability & Telemetry**:
   - `ap2otel` and `ucpotel` use active span parenting (`Start*` before work, close in returned callback) and W3C `traceparent`/`tracestate` across HTTP headers and MCP `params._meta` (`ucpotel` defaults deterministically to `propagation.TraceContext{}`).
   - Keep metric/span error and reason attributes strictly within bounded enums; always scrub URLs with `discovery.ScrubURLForTelemetry` (strips `userinfo`, truncates at 512 bytes).

---

## 4. Security & Cryptography Rules

- **Curve separation (strict)**:
  - **UCP HTTP Message Signatures (RFC 9421) & Webhooks**: **ECDSA P-256 only** (`ecdsa-p256-sha256`). Validate/cache `crypto.Signer` at startup with `signing.ValidateP256Signer`. Reject Ed25519.
  - **AP2 Mandates, `merchant_authorization`, & Receipts (JWS / SD-JWT)**: **ECDSA P-256 (`ES256`)** or **Ed25519 (`EdDSA`)**. Wrap signers with `vdc.NewCachedPublicKeySigner` to avoid per-signature KMS `GetPublicKey` RPCs.
- **Fail-closed JOSE & Verification**: Reject `alg: "none"`, unsupported `crit`, duplicate JSON keys, missing `kb+jwt`, non-`sig` JWK `use`, ambiguous empty `kid`, and missing checkout binding (`verify.ErrMissingCheckoutBinding` unless `AllowMissingCheckoutPayload` is explicitly set).
- **SSRF & URL Hygiene**: Outbound URLs require `https://`, reject `userinfo` and redirects (`http.ErrUseLastResponse`), and enforce `SSRFDialControl` (blocking loopback, RFC 1918, link-local, ULA, CGNAT, NAT64, Teredo, 6to4) even when callers pass a custom `*http.Client`.
  - `WithAllowPrivateNetworks(true)` is **test-harness only** (`ucpcheck`) for caller-influenced URLs (`UCP-Agent` discovery, webhooks, and general `ucp/discovery` fetchers); `proxy.WithAllowPrivateNetworks(true)` is allowed in production for operator-configured static private upstreams while `UCP-Agent` discovery stays fail-closed under `SSRFDialControl` (see `SECURITY.md`).
  - `WithAllowInsecureLoopback(true)` is **local dev / trusted loopback sidecar only**.
- **PII & Money**:
  - `schema.RecoverableError.Error()` must never include buyer PII; sanitize messages via `transport.SanitizeMessage` / `SanitizeRecoverableError` (strips emails, phones, URL `userinfo`, Luhn-validated PANs).
  - Represent monetary amounts exclusively as integer minor units (`int64`), never floats.

---

## 5. Schema Code Generation (`ucp/schema`)

- **Never hand-edit `ucp/schema/*_gen.go`** (`// Code generated by ucpgen; DO NOT EDIT.`).
- Edit `ucp/internal/cmd/ucpgen` or `ucp/spec/<version>/schemas/*.schema.json`, update SHA-256 hashes in `ucp/spec/<version>/lock.json` (or `ap2/spec/lock.json`), regenerate, and assert zero drift:

```sh
(cd ucp && GOWORK=off go generate ./schema/... && test -z "$(jj --no-pager diff --summary -- schema)")
(cd ucp && GOWORK=off go test -run TestGenerateIdempotent ./schema)
```

---

## 6. Verification, Testing, Linting & Conformance

Use Go `1.27` standard library idioms (`t.Context()`, `testing/synctest` for deterministic time/concurrency tests, `strings.SplitSeq`, `slices.Sorted`, `maps.Keys`).

### Standard Verification Gates (run before commits / PRs)
```sh
# 1. Full local pre-release gate (ucp/schema + connect/gen codegen, standalone isolation,
#    workspace race tests, conformance & samples GOWORK=off checks, dynamic fuzz discovery)
task release:verify

# Or individually:
(cd ucp && GOWORK=off go generate ./schema/... && test -z "$(jj --no-pager diff --summary -- schema)")
(cd connect && GOWORK=off go generate ./gen/... && test -z "$(jj --no-pager diff --summary -- gen)")
go test -race ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/... ./tools/...
go run ./tools/cmd/repo check standalone
go run ./tools/cmd/repo check standalone --check-docs
go run ./tools/cmd/repo check changelog
go run ./tools/cmd/repo check workflows
go run ./tools/cmd/repo check gorelease

# 2. Per-module lint (.golangci.yml v2: standard + errorlint, gocritic, revive, gosec) & vuln scan
ROOT="$PWD"
for mod in ./ap2 ./ucp ./otel/ap2 ./otel/ucp ./connect ./examples ./tools; do
  (cd "$ROOT/$mod" && golangci-lint run -c "$ROOT/.golangci.yml" ./... && govulncheck ./...)
done
(cd "$ROOT/conformance" && GOWORK=off golangci-lint run -c "$ROOT/.golangci.yml" ./... && GOWORK=off govulncheck ./...)
task check:samples
```

Active `Taskfile.yml` verification gates: `task check:standalone`, `task check:docs`, `task check:changelog`, `task check:workflows`, `task check:gorelease`, `task check:ucp-schema`, `task check:drift`, `task check:conformance`, `task check:samples`, and `task check:fuzz`.

### Fuzz Testing (must target ONE package per invocation)
Run all 8 workspace fuzz targets (`FuzzCanonicalize`, `FuzzParseVDC`, `FuzzVerifyChain`, `FuzzVerifyHTTPSignature`, `FuzzVerifyHTTPResponseSignature`, `FuzzErrorRoundTrip`, `FuzzProtoToPart`, `FuzzRecoverableAndStreamPage`) dynamically via `tools/cmd/repo`:

```sh
task check:fuzz
# or directly (defaults to --fuzztime 15s; pass --list to inspect discovered targets):
go run ./tools/cmd/repo check fuzz --fuzztime 15s
```

### Benchmarks (`ap2`)
```sh
(cd ap2 && GOWORK=off go test -run=^$ -bench=. -benchmem ./...)
```

### Conformance, Schema Linting & Live Integration Tests
- **Offline golden vectors** run automatically during `go test` (`ap2/conformance_vectors_test.go`, `ucp/conformance_vectors_test.go`).
- **UCP schema linting & golden vector validation**: `task check:ucp-schema` (or `go run ./tools/cmd/repo check ucp-schema`) lints both `ucp/spec/2026-08-25/schemas` and `ucp/spec/draft/schemas` with pinned `ucp-schema` (set `INSTALL_UCP_SCHEMA=1` to install via `cargo`, or `SKIP_UCP_SCHEMA=1` locally for pure-Go checks only).
- **Upstream 6-target bidirectional Docker conformance**: `task check:conformance` (or `cd conformance && GOWORK=off go test -v -count=1 -timeout=20m ./...`, powered by `testcontainers-go`; set `SKIP_DOCKER_CONFORMANCE=1` locally only when Docker is intentionally unavailable; CI leaves it unset).
- **Upstream drift check**: `task check:drift` (or `go run ./tools/cmd/repo check drift`) inspects all six targets in `conformance/upstream-lock.json` against upstream GitHub releases and branches (supports `--format json`, `--json-out`, `--markdown-out`, `--fail-on-drift`, and `GITHUB_TOKEN` to avoid unauthenticated API rate limits).
- **Live integration tests** (`ucp/ucpcheck/live_integration_test.go`) are gated by `//go:build integration` and env vars (`UCP_SMOKE_URL`, `UCP_LIVE_PROXY_UPSTREAM`, `UCP_LIVE_ALLOW_LOOPBACK`).
- **Static site & WASM demo deploys** (`.github/workflows/static.yml`): automatic deploys to Firebase Hosting (`abcubed3dev`) trigger via `workflow_run` only after `CI` succeeds on `main` pushes and `scripts/detect-static-deploy-changes.sh` detects site/WASM-relevant changes since the last deployed commit. For urgent site deploys while an unrelated `CI` check is failing (or to force a redeploy), run `.github/workflows/static.yml` manually via `workflow_dispatch`, which bypasses change detection and deploys `main`.

---

## 7. Version Control (Jujutsu / `jj`), Commits & Releases

- **Always use Jujutsu (`jj`) instead of raw `git`** for all version control operations (`status`, `diff`, `log`, `commit`/`describe`/`new`, `bookmark`, `rebase`, `tag`, `git fetch`, `git push`), always passing `--no-pager` (e.g., `jj --no-pager status`, `jj --no-pager diff`, `jj --no-pager git push --bookmark main`). Default to the `main` bookmark (never `master`). In a clone without `.jj/`, do not silently fall back to `git` — ask whether to colocate with `jj git init --colocate`.
- **Colocated `.jj/` + `.git/` tooling**: `Taskfile.yml` delegates to `go run ./tools/cmd/repo`, which automatically uses `jj --no-pager` in `.jj/` workspaces (falling back to `git` only in non-`jj` CI runners such as GitHub Actions; override with `VCS_BACKEND=jj|git`).
- Use **Conventional Commits** (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `ci:`, `chore:`) so `task changelog:add` sorts entries into `Added` / `Fixed` / `Changed` accurately.
- **Never** delete, overwrite, or force-push published `ap2/v*`, `ucp/v*`, `otel/v*`, `otel/ap2/v*`, `otel/ucp/v*`, or `connect/v*` tags (`sum.golang.org` caches immutable checksums). Fix regressions with a forward patch release and `retract` directives in `go.mod`.
- For full versioning, changelog generation, three-wave grouped tagging (`ap2` -> `ucp` + `otel/ap2` -> `otel/ucp` + `connect` -> umbrella `v0.x.y` GitHub Release), optional targeted (`--target ap2|ucp`) or PR-gated (`--pr-mode`) releases, and proxy smoke testing, follow the workspace skill `.agents/skills/ucp-ap2-go-release/SKILL.md`.
