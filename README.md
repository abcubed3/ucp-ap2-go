# ucp-ap2-go

Go SDK for the **Universal Commerce Protocol (UCP)** and **Agent Payments Protocol (AP2)**.

`ucp-ap2-go` lets AI shopping agents discover merchant capabilities, negotiate extensions across UCP spec versions, and authorize purchases with cryptographically bound mandates and signed settlement receipts—whether you are building a **Go merchant server**, a **multi-replica reverse-proxy gateway** in front of non-Go backends, or a **standalone AP2 verifier**.

---

## Install Published Modules

Requires **Go 1.27+**. Install only the module(s) you need:

```sh
# Standalone AP2 v0.2 mandates, verification, receipts, and A2A envelopes (stdlib-only)
go get github.com/abcubed3/ucp-ap2-go/ap2@v0.1.1

# Full UCP 2026-08-25 client, merchant server, REST/MCP/SSE reverse proxy, and AP2 bridge
go get github.com/abcubed3/ucp-ap2-go/ucp@v0.1.1

# Optional OpenTelemetry API adapters (lockstep version with ucp; zero otel/sdk dependency)
go get github.com/abcubed3/ucp-ap2-go/otel@v0.1.1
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

## Versioning, Tagging & Releasing

The root [VERSION](VERSION) file and [go.work](go.work) act as the single source of truth for module/Go versions across [Taskfile.yml](Taskfile.yml), [scripts/](scripts/), and [.github/workflows/](.github/workflows/). All `task` commands automatically default `VERSION` from `./VERSION` (override with `VERSION=v0.x.y`):

```sh
# 1. Inspect or bump ./VERSION, scaffold CHANGELOG.md from git commits, and run verification gates
task version:show
task release:prepare COMMIT=true    # bumps patch if current VERSION is tagged, updates CHANGELOG.md, runs release:verify

# Or run individual steps manually:
task version:bump                   # patch bump (or BUMP=minor|major, DRY_RUN=true)
task version:set VERSION=v0.1.2
task changelog:add                  # generates ## [0.1.2] section from commits since last tag
task release:verify                 # schema codegen, standalone GOWORK=off isolation, race tests

# 2. Add a standalone git tag or publish a full two-wave Go module release (ap2 -> ucp -> otel)
task tag:add MOD=root PUSH=true
task release:publish                # local via gh CLI
task release:workflow               # or trigger .github/workflows/release.yml
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/releasing.md](docs/releasing.md) for the two-wave dependency rules and `go.mod` `retract` runbook.

---

## Documentation Index

- **Module Guides (`pkg.go.dev`):** [ap2/README.md](ap2/README.md) · [ucp/README.md](ucp/README.md) · [otel/README.md](otel/README.md)
- **Architecture & Operations:**
  - [docs/architecture.md](docs/architecture.md) — Module topology, inverted `EnvelopeEngine`, and multi-version `ucp/spec` + `VersionCodec`
  - [docs/merchant-server-guide.md](docs/merchant-server-guide.md) — Partial-capability Go servers, `BuildMerchantProfile`, and `ap2bridge.WrapCheckoutService`
  - [docs/gateway-proxy-guide.md](docs/gateway-proxy-guide.md) — `ucp/transport/proxy` HTTP/MCP/SSE gateway deployment, header rules, and multi-replica stores
  - [docs/state-stores.md](docs/state-stores.md) — Five atomic store SPIs and Redis/PostgreSQL/Spanner invariants
  - [docs/kms-signing.md](docs/kms-signing.md) — Cloud KMS/HSM curve rules, caching wrappers, and per-checkout QPS math
  - [docs/releasing.md](docs/releasing.md) — Topological two-wave semver releases and `go.mod` `retract` runbook
- **Governance & Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · [Taskfile.yml](Taskfile.yml) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)

---

## Glossary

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
