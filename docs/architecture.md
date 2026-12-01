# Architecture Overview

`ucp-ap2-go` is structured to serve two distinct deployment shapes from a single codebase without sacrificing dependency hygiene or multi-version compatibility:

1. **Go merchant servers and shopping agents** implementing capability-scoped typed Go interfaces (`CatalogService`, `LocationService`, `CartService`, `CheckoutService`).
2. **Horizontally scaled reverse-proxy gateways** (`ucp/transport/proxy`) terminating UCP discovery, RFC 9421 signing, capability negotiation, and AP2 mandate verification in front of non-Go backends (Python, Node.js, Java, Ruby) over HTTP, MCP, and SSE.

---

## 1. Three-Published-Module Dependency Boundaries

The repository uses one Go `1.27` `go.work` workspace with four module directories—three published versioned modules (`ap2`, `ucp`, `otel`) and one untagged `examples` module:

```text
ucp-ap2-go/ (go 1.27 go.work)
├── ap2/       [Published: ap2/v0.x.y]
│              Stdlib-only (zero require directives, zero replace directives).
│              Packages: ap2, jcs, mandate, vdc, verify, receipt, a2a, telemetry
│
├── ucp/       [Published: ucp/v0.x.y]
│              Requires: ap2 v0.x.y + github.com/modelcontextprotocol/go-sdk
│              Packages: ucp, spec, schema, discovery, negotiate, signing,
│                        telemetry, transport (+ rest, mcp, proxy),
│                        webhooks, ap2bridge, ucpcheck
│
├── otel/      [Published: otel/v0.x.y — lockstep with ucp/v0.x.y]
│              Requires: ap2 v0.x.y + ucp v0.x.y + go.opentelemetry.io/otel APIs ONLY
│              (trace, metric, propagation; zero go.opentelemetry.io/otel/sdk).
│              Packages: otel, ap2otel, ucpotel
│
└── examples/  [Unpublished / Untagged]
               Requires: workspace modules + go.opentelemetry.io/otel/sdk
               (runnable demos + SDK exporter/span-tree integration tests).
```

### Why These Boundaries Matter

* **`ap2` is stdlib-only and decoupled from `ucp`:** Payment processors, A2A agents, and standalone AP2 verifiers can import `github.com/abcubed3/ucp-ap2-go/ap2` without inheriting MCP or HTTP transport dependencies.
* **`ucp/ap2bridge` lives inside `ucp`:** Because `ap2` has zero third-party dependencies, folding `ap2bridge` into `ucp/ap2bridge` eliminates cross-module version drift while letting `ucp/transport/proxy` and `ucp/ucpcheck` share AP2 helpers directly.
* **`otel` has zero `otel/sdk` dependency:** Unit tests in `otel/ap2otel` and `otel/ucpotel` use lightweight OpenTelemetry API spy providers, while real `otel/sdk` exporter tests live in [examples/otel_sdk_test.go](../examples/otel_sdk_test.go). Downstream applications never pull `go.opentelemetry.io/otel/sdk` transitively unless they explicitly import it themselves.
* **Zero `replace` directives in published modules:** `ap2/go.mod`, `ucp/go.mod`, and `otel/go.mod` contain zero `replace` directives and are verified standalone via `./scripts/verify-standalone.sh` (`GOWORK=off`). See [releasing.md](releasing.md).

---

## 2. Inverted `EnvelopeEngine` Architecture

Historically, protocol servers decoded HTTP/MCP payloads into Go domain structs before enforcing UCP rules, which blocked reverse proxies from preserving custom merchant JSON fields and duplicated protocol enforcement across REST and MCP.

`ucp/transport` inverts the stack around a single raw-JSON `EnvelopeEngine`:

```mermaid
flowchart LR
    subgraph Inbound["Inbound Transports"]
        REST["REST Handler\n(ucp/transport/rest)"]
        MCP["MCP Streamable HTTP\n(ucp/transport/mcp)"]
        PROXY["HTTP & SSE Reverse Proxy\n(ucp/transport/proxy)"]
    end

    ENG["transport.EnvelopeEngine\n1. Active Span Start + W3C Extract\n2. Single UCP-Agent Resolve + Multi-Version Negotiate\n3. Optional spec.Registry Raw Schema Validation\n4. Fail-Closed AP2 Session Lock Check\n5. JCS-Hashed IdempotencyStore Lease\n6. Shallow JSON Envelope Splice + PII Scrub"]

    subgraph Backends["Execution Targets"]
        TYPED["typedEnvelopeAdapter\n(CatalogService | LocationService |\nCartService | CheckoutService)"]
        RAW["EnvelopeHandler\n(e.g. proxy + ap2bridge.WrapEnvelopeHandler)"]
    end

    REST --> ENG
    MCP --> ENG
    PROXY --> ENG
    ENG --> TYPED
    ENG --> RAW
```

### Core Contracts (`ucp/transport/envelope.go`)

* **`OperationEnvelope`:** Carries `Operation`, `ResourceID`, `SpecVersion`, `Meta` (`RequestMeta`), `Session` (`*negotiate.NegotiatedSession`), and `RawRequest` (`json.RawMessage`).
* **`EnvelopeHandler`:** Single method `HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)` returning `StatusCode`, `Headers`, `RawBody` (`json.RawMessage`), and optional `Recoverable` (`*schema.RecoverableError`).
* **Single `UCP-Agent` Fetch & Context Reuse:** When inbound REST, MCP, or proxy signature middleware verifies a request, it stores the resolved `(agentURL, *discovery.Profile, keyID, reqVersion)` in `ctx` via `transport.ContextWithVerifiedAgent`. `EnvelopeEngine` reads it via `transport.VerifiedAgentFromContext` without duplicate profile fetches or deep clones.
* **Shallow Top-Level JSON Splicing:** For checkout responses, `EnvelopeEngine` (and `ap2bridge` raw helpers) uses `schema.ParseTopLevelEnvelope` and `schema.SpliceTopLevelFields` to validate `continue_url`, scrub recoverable decline `messages` (email, phone, URL `userinfo`, Luhn-validated PANs via `transport.SanitizeMessage`), and inject `"ucp"` and `"ap2"` while preserving all nested and custom merchant JSON fields byte-for-byte.
* **Safe Wire-Bytes Tracking (`WireJSON`):** `schema.Checkout` stores unexported `wireJSON []byte` populated on `UnmarshalJSON` or `SetWireJSON` (and cleared with `ClearWireJSON`). When `ap2bridge.SignCheckout` signs a Go `schema.Checkout`, it always marshals fresh struct fields before signing and records the signed bytes via `SetWireJSON`, eliminating stale `RawJSON` signing bugs.
* **Fail-Closed AP2 Session Locks:** `EnvelopeEngine` checks `CheckoutSessionStore.Get` (and optional `CheckoutStateResolver`) on `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`, and `CancelCheckout`. If `!found` on `UpdateCheckout` or `CompleteCheckout` when `"ap2"` is present or cannot be ruled out, it fails closed with `negotiate.ErrAP2SessionStateUnknown` (HTTP `409 Conflict`) rather than permitting an AP2 downgrade.
* **Capability-Split Typed Adapter:** `ServiceWrapper` wraps `transport.Handlers` (`Catalog`, `Location`, `Cart`, `Checkout`) or a full `MerchantService` in `typedEnvelopeAdapter`, exposing `SupportedOperations()` so `rest` and `mcp` servers only mount implemented routes and advertise implemented MCP tools.

---

## 3. Multi-Version `ucp/spec` and `VersionCodec` Design

UCP identifies specification releases by date (`YYYY-MM-DD`, currently `2026-08-25`). Rather than duplicating generated `ucp/schema` struct trees for every future release date, `ucp-ap2-go` separates **wire validation/negotiation** from the **canonical Go model**:

### Versioned Embedded Spec Registry (`ucp/spec`)

* Specification lockfiles and JSON Schema Draft 2020-12 files live under versioned directories such as `ucp/spec/2026-08-25/lock.json` and `ucp/spec/2026-08-25/schemas/*.schema.json`.
* `spec.DefaultRegistry()` embeds `2026-08-25` via `//go:embed`, verifies schema SHA-256 checksums against `lock.json`, and compiles each schema with `internal/schematest`.
* Callers can register additional `spec.Bundle` versions at runtime via `Registry.Register(bundle)` and validate raw JSON wire payloads directly without Go struct conversion using:
  * `ValidateWirePayload(version, schemaRef, raw)`
  * `ValidateOperationRequest(version, op, raw)`
  * `ValidateOperationResponse(version, op, raw)`
* Pass `transport.WithSpecRegistry(reg)` to `EnvelopeEngine` / `ServiceWrapper` to enforce raw schema validation against the negotiated version per request.

### Ordered Multi-Version Negotiation (`ucp/negotiate` & `ucp/signing`)

* `signing.ParseUCPAgentWithOptions` preserves optional `version="YYYY-MM-DD"` dictionary members or parameters in `UCPAgent.Version` (and `FormatUCPAgentWithVersion` emits them on outbound requests).
* Servers supply ordered profiles via `transport.WithServerProfiles(profNewest, profOlder)` (or dynamically per request via `transport.WithMerchantProfileResolver`).
* `negotiate.IntersectMultiContext(ctx, serverProfiles, agentProfile, opts...)` selects the first server profile matching `WithRequestedVersion` (from `UCP-Agent`) or `agentProfile.UCP.Version`, indexes capabilities by `negotiate.CapabilityKey{Name, Version}`, resolves the multi-parent `extends` DAG with cycle detection, and records `Version` on `NegotiatedSession` and telemetry events.

### Single Canonical `ucp/schema` + `VersionCodec`

* `ucpgen` generates one canonical `ucp/schema` struct package (`schema.SpecVersion = "2026-08-25"`, `schema.SupportedSpecVersions`) consumed by `CatalogService`, `LocationService`, `CartService`, and `CheckoutService`.
* When a typed Go server supports multiple UCP wire versions, `schema.VersionCodec` translates between a negotiated wire version and canonical `ucp/schema` structs:
  ```go
  type VersionCodec interface {
      Version() string
      DecodeRequest(op string, raw []byte, dst any) error
      EncodeResponse(op string, src any) ([]byte, error)
  }
  ```
* Register codecs in `schema.CodecRegistry` (`schema.DefaultCodecRegistry()` pre-registers the identity JSON codec for `2026-08-25`) and attach via `transport.WithCodecRegistry(reg)`.
* Raw-JSON reverse proxies (`ucp/transport/proxy`) skip `VersionCodec` struct conversion altogether, validating against `spec.Registry` and splicing `"ucp"` / `"ap2"` directly onto upstream wire bytes.

---

## Further Reading

* [Merchant Server Guide](merchant-server-guide.md) — Building partial-capability Go servers and wrapping `CheckoutService` with `ap2bridge`.
* [Gateway & Reverse-Proxy Guide](gateway-proxy-guide.md) — Deploying `ucp/transport/proxy` for HTTP, MCP, and SSE in front of non-Go backends.
* [State & Pluggable Store Specification](state-stores.md) — Atomicity, key-scoping, and TTL contracts for all five store SPIs.
* [Cloud KMS & HSM Signing Guide](kms-signing.md) — Curve separation (`P-256` vs `Ed25519`), caching signers, and KMS QPS sizing.
* [Releasing & Retraction Runbook](releasing.md) — Two-wave topological release automation and `go.mod` `retract` procedures.
