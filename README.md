# ucp-ap2-go

Pure Go (`1.27+`) SDK for the **Universal Commerce Protocol (UCP `2026-08-25`)** and **Agent Payments Protocol (AP2 `v0.2`)**.

`ucp-ap2-go` lets AI shopping agents discover merchant capabilities, negotiate extensions across UCP spec versions, and authorize purchases with cryptographically bound mandates and signed settlement receipts—whether you are building a **Go merchant server**, a **multi-replica reverse-proxy gateway** in front of non-Go backends, or a **standalone AP2 verifier**.

---

## Plain-English Glossary

| Term | Meaning in `ucp-ap2-go` |
| --- | --- |
| **UCP (`2026-08-25`)** | **Universal Commerce Protocol**: open HTTP/REST and MCP JSON-RPC protocol for merchant discovery (`/.well-known/ucp`), capability/extension negotiation, catalog, locations, carts, checkouts, and order webhooks. |
| **AP2 (`v0.2`)** | **Agent Payments Protocol**: cryptographic delegation standard using RFC 9901 SD-JWT + Key Binding JWT (`kb+jwt`) mandates and signed JWS receipts so buyers can delegate spending limits without sharing raw card numbers. |
| **Open Mandate** | A user-signed spending & constraint budget (`OpenCheckoutMandate`, `OpenPaymentMandate`) delegating authority to an agent's `cnf` public key (`max_amount`, `allowed_merchants`, `allowed_skus`, `allowed_instruments`). |
| **Closed Mandate** | A checkout-specific authorization (`ClosedCheckoutMandate`, `ClosedPaymentMandate`) bound via RFC 8785 JCS SHA-256 `checkout_hash` to exact line items, totals, and merchant. |
| **Direct vs. Autonomous Mode** | **Direct** mode has the human buyer sign Closed Mandates for a single checkout; **Autonomous** mode delegates Open Mandates up front so an agent signs Closed Mandates within budget without interrupting the buyer. |
| **`ap2.merchant_authorization`** | A detached JWS signature computed by the merchant or gateway over RFC 8785 JCS of the checkout JSON excluding the top-level `"ap2"` key, proving price and line-item integrity before payment. |
| **MCP Streamable HTTP** | Model Context Protocol (`2025-06-18`) over `POST`/`GET`/`DELETE /mcp` (JSON-RPC 2.0 + optional SSE streams) used by AI assistants and tool clients. |
| **Capability-Split Handlers** | Implementing only the UCP services your store supports (`CatalogService`, `LocationService`, `CartService`, `CheckoutService`) via `transport.Handlers` so unused REST routes and MCP tools are omitted automatically. |

---

## Module Layout

The repository uses a single Go `1.27` `go.work` workspace containing four modules—**three** published versioned modules and one untagged `examples` module:

| Module | Import Path | Release Tag | Dependencies | Purpose |
| --- | --- | --- | --- | --- |
| `./ap2` | `github.com/abcubed3/ucp-ap2-go/ap2` | `ap2/v0.1.0` | **Stdlib only** (zero `require` directives) | AP2 `v0.2` RFC 8785 JCS (`ap2/jcs`), mandates (`ap2/mandate`), SD-JWT/JWS (`ap2/vdc`), stateless Direct/Autonomous verification (`ap2/verify`), receipts (`ap2/receipt`), A2A envelopes (`ap2/a2a`), and telemetry (`ap2/telemetry`). See [ap2/README.md](ap2/README.md). |
| `./ucp` | `github.com/abcubed3/ucp-ap2-go/ucp` | `ucp/v0.1.0` | `ap2 v0.1.0`, `github.com/modelcontextprotocol/go-sdk` | UCP `2026-08-25` spec registry (`ucp/spec`), generated schema models & codecs (`ucp/schema`), SSRF-hardened discovery (`ucp/discovery`), multi-version negotiation (`ucp/negotiate`), RFC 9421/9530/8941 signing (`ucp/signing`), inverted `EnvelopeEngine`, REST/MCP/SSE proxy (`ucp/transport`, `rest`, `mcp`, `proxy`), consolidated AP2 bridge (`ucp/ap2bridge`), webhooks (`ucp/webhooks`), telemetry (`ucp/telemetry`), and conformance harness (`ucp/ucpcheck`). See [ucp/README.md](ucp/README.md). |
| `./otel` | `github.com/abcubed3/ucp-ap2-go/otel` | `otel/v0.1.0` | `ap2`, `ucp`, `go.opentelemetry.io/otel` APIs (`trace`, `metric`, `propagation` only; **zero `otel/sdk`**) | OpenTelemetry `SpanObserver` (`otel/ap2otel`) and `SpanHook` + `PropagationHook` + `EventHook` (`otel/ucpotel`) with W3C `traceparent`/`tracestate` HTTP and MCP `_meta` propagation. See [otel/README.md](otel/README.md). |
| `./examples` | `github.com/abcubed3/ucp-ap2-go/examples` | Untagged | Workspace modules + `go.opentelemetry.io/otel/sdk` | Runnable localhost merchant (`ucp-merchant-server`), shopping agent (`ucp-agent-checkout`), standalone AP2 CLI (`ap2-autonomous-flow`), and `otel/sdk` E2E tests. |

---

## Install Published Modules

Requires **Go 1.27+**. Install only the module(s) you need:

```sh
# Standalone AP2 v0.2 mandates, verification, receipts, and A2A envelopes (stdlib-only)
go get github.com/abcubed3/ucp-ap2-go/ap2@v0.1.0

# Full UCP 2026-08-25 client, merchant server, REST/MCP/SSE reverse proxy, and AP2 bridge
go get github.com/abcubed3/ucp-ap2-go/ucp@v0.1.0

# Optional OpenTelemetry API adapters (lockstep version with ucp; zero otel/sdk dependency)
go get github.com/abcubed3/ucp-ap2-go/otel@v0.1.0
```

---

## End-to-End Checkout Flow

```mermaid
sequenceDiagram
    participant Buyer as Human Buyer
    participant Agent as Shopping Agent (UCP + AP2)
    participant Edge as Go Merchant / Reverse Proxy
    participant Store as Atomic Stores (Optional External)

    Buyer->>Agent: Sign OpenCheckout + OpenPayment Mandates (cnf = Agent key)
    Agent->>Edge: GET /.well-known/ucp
    Edge-->>Agent: Profile (capabilities, endpoints, signing_keys)

    Agent->>Edge: CreateCheckout (UCP-Agent + RFC 9421 Signature + traceparent)
    Edge->>Edge: Verify RFC 9421, negotiate version & AP2 capability
    Edge->>Edge: Sign ap2.merchant_authorization (detached JWS over JCS(checkout without "ap2"))
    Edge->>Store: CheckoutSessionStore.UpsertAndLock(AP2Locked=true, CheckoutHash, Total)
    Edge-->>Agent: Checkout JSON + ap2.merchant_authorization

    Agent->>Agent: VerifyMerchantAuthorization + Issue ClosedCheckout & ClosedPayment Mandates
    Agent->>Edge: CompleteCheckout (Idempotency-Key + Closed Mandates + Open Mandates)
    Edge->>Store: IdempotencyStore.Acquire + CheckoutSessionStore.Get
    Edge->>Edge: ap2bridge.VerifyCompletion (ExpectedCheckoutDigest + ExpectedTotal fast-path)
    Edge->>Store: RedemptionStore.Reserve (anti-replay + cumulative budget)
    Edge->>Store: RedemptionLease.Commit + CheckoutSessionStore.Delete
    Edge-->>Agent: Completed Checkout + Order + Signed CheckoutReceipt & PaymentReceipt
    Agent->>Agent: ap2bridge.VerifyReceipts (merchant & processor receipt JWS)
    Edge--)Agent: Async RFC 9421 signed order.created webhook
```

---

## 5-Minute Localhost Quickstart

Clone the repository and run a conformant UCP merchant server and autonomous AP2 shopping agent over plain loopback HTTP (`127.0.0.1`)—no TLS certificates or external databases required:

### Terminal 1 — Start the Localhost Merchant Server

```sh
(cd examples && go run ./ucp-merchant-server)
```

By default `ucp-merchant-server` listens on `http://127.0.0.1:8080` with `WithAllowInsecureLoopback(true)`, exposing:
- Discovery profile: `http://127.0.0.1:8080/.well-known/ucp`
- REST API: `http://127.0.0.1:8080/ucp`
- MCP Streamable HTTP: `http://127.0.0.1:8080/mcp`

Useful flags:
- `-addr 127.0.0.1:8080`: Listen address.
- `-tls`: Serve over HTTPS with an ephemeral localhost TLS certificate.
- `-require-sigs=true`: Enforce RFC 9421 request signatures on REST and MCP.
- `-user-jwk '<json>'`: Trust a custom buyer root public JWK (defaults to the built-in demo key).

### Terminal 2 — Run the Autonomous AP2 Agent Checkout

```sh
(cd examples && go run ./ucp-agent-checkout)
```

`ucp-agent-checkout` discovers the merchant, executes both REST and MCP checkouts (`-transport both`, or `rest` / `mcp`), verifies `ap2.merchant_authorization`, delegates Open-to-Closed AP2 mandates, completes the checkout, verifies both signed AP2 receipts, receives the signed `order.created` webhook (`-webhook-wait 5s`), and prints OpenTelemetry stdout spans and metric scopes.

### Standalone AP2 Flow (No UCP Required)

To run a self-contained AP2 `v0.2` Open-to-Closed mandate delegation, A2A `DataPart` exchange, and receipt verification with zero UCP imports:

```sh
(cd examples && go run ./ap2-autonomous-flow)
```

---

## Architecture & Production Guarantees

* **Clean 3-Module Boundaries:** `ap2` has zero external dependencies; `ucp` adds only `ap2` and `github.com/modelcontextprotocol/go-sdk` (with `ucp/ap2bridge` consolidated inside `ucp`); `otel` imports only OpenTelemetry APIs (`trace`, `metric`, `propagation`) so `go.opentelemetry.io/otel/sdk` never enters downstream consumer builds. See [docs/architecture.md](docs/architecture.md).
* **Inverted Raw-JSON `EnvelopeEngine` & Proxy:** REST (`ucp/transport/rest`), MCP (`ucp/transport/mcp`), and HTTP/MCP/SSE reverse proxies (`ucp/transport/proxy`) share one `transport.EnvelopeEngine` that validates `UCP-Agent`, negotiates capabilities, enforces AP2 session locks, leases idempotency keys, and splices `"ucp"`/`"ap2"` JSON keys without decoding merchant-custom fields. See [docs/gateway-proxy-guide.md](docs/gateway-proxy-guide.md).
* **Capability-Split Go Servers & Multi-Version Negotiation:** Implement only the interfaces your store needs (`CatalogService`, `LocationService`, `CartService`, `CheckoutService`) via `transport.Handlers` and `transport.BuildMerchantProfile`, and negotiate multiple UCP versions concurrently via `negotiate.IntersectMultiContext` and `ucp/spec.Registry`. See [docs/merchant-server-guide.md](docs/merchant-server-guide.md).
* **SSRF Hardening & Loopback Safety:** Outbound discovery, webhook, and proxy clients enforce HTTPS-only URLs without `userinfo`, block HTTP `3xx` redirects, block loopback/RFC 1918/link-local/ULA/CGNAT/NAT64/Teredo/6to4 IPs via `net.Dialer.Control`, cap bodies (`1 MiB`), bound concurrent fetches (`64`), and isolate negative cache entries. Local development uses explicit `WithAllowInsecureLoopback(true)` scoped strictly to `localhost`, `127.0.0.1`, and `[::1]`.
* **Cloud KMS / HSM Signing:** All signing hooks accept `crypto.Signer` (`ES256` / `EdDSA` for AP2 via `vdc.NewCachedPublicKeySigner`; strictly ECDSA `P-256` for UCP RFC 9421 via `signing.ValidateP256Signer`), caching `Public()` once at startup. See [docs/kms-signing.md](docs/kms-signing.md).
* **Five Atomic Pluggable Store SPIs:** Bounded in-memory defaults ship out of the box, while multi-replica gateways plug in `transport.CheckoutSessionStore`, `transport.IdempotencyStore`, `ap2bridge.RedemptionStore`, `webhooks.DeduplicationStore`, and `mcp.SessionStore`. See [docs/state-stores.md](docs/state-stores.md).

---

## Documentation Index

* **Module Guides (`pkg.go.dev`):** [ap2/README.md](ap2/README.md) · [ucp/README.md](ucp/README.md) · [otel/README.md](otel/README.md)
* **Architecture & Operations:**
  * [docs/architecture.md](docs/architecture.md) — Module topology, inverted `EnvelopeEngine`, and multi-version `ucp/spec` + `VersionCodec`
  * [docs/merchant-server-guide.md](docs/merchant-server-guide.md) — Partial-capability Go servers, `BuildMerchantProfile`, and `ap2bridge.WrapCheckoutService`
  * [docs/gateway-proxy-guide.md](docs/gateway-proxy-guide.md) — `ucp/transport/proxy` HTTP/MCP/SSE gateway deployment, header rules, and multi-replica stores
  * [docs/state-stores.md](docs/state-stores.md) — Five atomic store SPIs and Redis/PostgreSQL/Spanner invariants
  * [docs/kms-signing.md](docs/kms-signing.md) — Cloud KMS/HSM curve rules, caching wrappers, and per-checkout QPS math
  * [docs/releasing.md](docs/releasing.md) — Topological two-wave semver releases and `go.mod` `retract` runbook
* **Governance & Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)
