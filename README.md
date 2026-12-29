# ucp-ap2-go

Go SDK for the **Universal Commerce Protocol (UCP)** and **Agent Payments Protocol (AP2)**.

`ucp-ap2-go` lets AI shopping agents discover merchant capabilities, negotiate extensions across UCP spec versions, and authorize purchases with cryptographically bound mandates and signed settlement receipts—whether you are building a **Go merchant server**, a **multi-replica reverse-proxy gateway** in front of non-Go backends, or a **standalone AP2 verifier**.

---

## Install Published Modules

Requires **Go 1.27+**. Install only the module(s) you need:

```sh
# Standalone AP2 v0.2 mandates, verification, receipts, and A2A envelopes (stdlib-only)
go get ap2.abcubed3.dev@v0.3.0

# Optional AP2 OpenTelemetry API adapter (zero ucp / mcp / otel/sdk dependency)
go get ap2.abcubed3.dev/otel@v0.3.0

# Full UCP 2026-08-25 client, merchant server, REST/MCP/SSE reverse proxy, and AP2 bridge
go get ucp.abcubed3.dev@v0.3.0

# Optional UCP OpenTelemetry API adapter (lockstep version with ucp; zero otel/sdk dependency)
go get ucp.abcubed3.dev/otel@v0.3.0

# Optional ConnectRPC, gRPC, and gRPC-Web bindings (A2A v1.0 gRPC, UCP RPC, split microservice backends)
go get ucp.abcubed3.dev/connect@v0.3.0

# Optional Google UCP merchant integration CLI (keygen, init, serve, validate, webhook, feed, mtls)
go install ucp.abcubed3.dev/cmd/ucp@latest
```

---

## End-to-End Checkout Flow

```mermaid
sequenceDiagram
    participant Buyer as Human Buyer
    participant Agent as Shopping Agent (UCP + AP2)
    participant Edge as Go Merchant / Reverse Proxy
    participant Store as Atomic Stores (Optional External)

    Buyer->>Agent: Delegate Open Checkout & Payment Mandates (OpenID4VP com.emvco.dpc + dSD-JWT)
    Agent->>Edge: GET /.well-known/ucp
    Edge-->>Agent: Profile (capabilities, endpoints, vp_formats_supported, keys)

    Agent->>Edge: CreateCheckout (UCP-Agent + RFC 9421 Signature + traceparent)
    Edge->>Edge: Verify RFC 9421, negotiate version, AP2, & payment.authentication
    Edge->>Edge: Sign ap2.merchant_authorization (detached JWS over JCS(checkout without "ap2"))
    Edge->>Store: CheckoutSessionStore.UpsertAndLock(AP2Locked=true, CheckoutHash, Total)
    Edge-->>Agent: Checkout JSON + ap2.merchant_authorization

    opt Optional 3DS Embedded Action Challenge (payment.authentication)
        Agent->>Edge: CompleteCheckout (triggers requires_escalation + 3DS actions)
        Edge->>Store: Set CompleteInProgress=true (409 freeze on mutating turns)
        Edge-->>Agent: complete_in_progress + actions (continue_url + Embedded postMessage)
        Agent->>Agent: ActionHostSession JSON-RPC 2.0 (action.ready / action.done)
    end

    Agent->>Agent: VerifyMerchantAuthorization + Delegate dSD-JWT Checkout & Payment Chains
    Agent->>Edge: CompleteCheckout (Idempotency-Key + Nested ap2.checkout_mandate + Payment Token)
    Edge->>Store: IdempotencyStore.Acquire + CheckoutSessionStore.Get
    Edge->>Edge: ap2bridge.VerifyCompletion (ExpectedCheckoutDigest + ExpectedTotal fast-path)
    Edge->>Store: RedemptionStore.Reserve (anti-replay + cumulative budget)
    Edge->>Store: RedemptionLease.Commit + CheckoutSessionStore.Delete
    Edge-->>Agent: Completed Checkout + Order + Signed CheckoutReceipt & PaymentReceipt
    Agent->>Agent: ap2bridge.VerifyReceipts (merchant & processor receipt JWS + 5-step VerifyDispute)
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
- `-tls-cert-out /tmp/ucp-cert.pem`: Path to write the ephemeral TLS certificate PEM when `-tls` is enabled (defaults to a temp file printed in the startup `tls_cert` log field).
- `-require-sigs=true`: Enforce RFC 9421 request signatures on REST and MCP.
- `-user-jwk '<json>'`: Trust a custom buyer root public JWK (defaults to the built-in demo key).

### Terminal 2 — Run the Autonomous AP2 Agent Checkout

```sh
(cd examples && go run ./ucp-agent-checkout)
```

To run the quickstart over local HTTPS with full TLS 1.2+ certificate verification:

```sh
# Terminal 1 — write the ephemeral certificate PEM to disk
(cd examples && go run ./ucp-merchant-server -tls -tls-cert-out /tmp/ucp-cert.pem)

# Terminal 2 — trust that certificate PEM during discovery, REST, and MCP checkout
(cd examples && go run ./ucp-agent-checkout -merchant https://127.0.0.1:8080 -ca-cert /tmp/ucp-cert.pem)
```

`ucp-agent-checkout` discovers the merchant (including `vp_formats_supported`), executes both REST and MCP checkouts (`-transport both`, or `rest` / `mcp`), optionally exercises a `payment.authentication` 3DS Embedded Action challenge + `complete_in_progress` freeze (`-three-ds`), verifies `ap2.merchant_authorization`, delegates `dSD-JWT` Open-to-Closed AP2 mandates, completes the checkout, verifies both signed AP2 receipts, receives the signed `order.created` webhook (`-webhook-wait 5s`), and prints OpenTelemetry stdout spans and metric scopes.

Useful flags:

- `-three-ds`: Run an interactive `dev.ucp.common.payment.authentication` 3DS Embedded Action challenge + JSON-RPC 2.0 `action.ready`/`action.done` reconciliation before completion.

### Local Reverse-Proxy Gateway Quickstart

To evaluate `ucp/transport/proxy` in front of an upstream REST and MCP backend:

```sh
# Terminal 1 — upstream merchant without edge signature enforcement
(cd examples && go run ./ucp-merchant-server -addr 127.0.0.1:8080 -base-url http://127.0.0.1:8081 -require-sigs=false)

# Terminal 2 — UCP + AP2 reverse-proxy gateway
(cd examples && go run ./ucp-reverse-proxy -addr 127.0.0.1:8081 -upstream http://127.0.0.1:8080)

# Terminal 3 — autonomous agent targeting the gateway
(cd examples && go run ./ucp-agent-checkout -merchant http://127.0.0.1:8081)
```

### Standalone AP2 Flow (No UCP Required)

To run a self-contained AP2 `v0.2` offline multi-role demo — OpenID4VP `com.emvco.dpc` delegation verification, Shopping Agent `MandateSigner` escalation & `unresolved_constraint` Rejection Receipt handle unlock, redacted `dSD-JWT` chains, Credential Provider token issuance, Merchant Checkout & Merchant Payment Processor receipts, 5-step `VerifyDispute`, and A2A v1 `DataPart` exchange — with zero UCP imports:

```sh
(cd examples && go run ./ap2-autonomous-flow)
```

---

## Documentation

- **Module Guides (`pkg.go.dev`):** [ap2/README.md](ap2/README.md) · [ucp/README.md](ucp/README.md) · [otel/README.md](otel/README.md) · [connect/README.md](connect/README.md)
- **Guides:**
  - [docs/merchant-server-guide.md](docs/merchant-server-guide.md) — Building a Go merchant server step by step
  - [docs/google-ucp-integration.md](docs/google-ucp-integration.md) — Integrating a merchant with Google UCP using the `ucp` CLI (`ucp/cmd/ucp`) and `ucp/google` SDK
  - [docs/gateway-proxy-guide.md](docs/gateway-proxy-guide.md) — Deploying a UCP + AP2 reverse-proxy gateway in front of non-Go backends
  - [docs/ap2-roles-guide.md](docs/ap2-roles-guide.md) — Coordinating AP2 v0.2 Shopping Agent, Credential Provider, Processor, and OpenID4VP delegation
  - [docs/state-stores.md](docs/state-stores.md) — Scaling across replicas with Redis, PostgreSQL, or Cloud Spanner
  - [docs/kms-signing.md](docs/kms-signing.md) — Choosing signing keys, caching Cloud KMS signers, and sizing quota
- **Governance & Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · [Taskfile.yml](Taskfile.yml) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)

---

## Concepts

| Term | Meaning in `ucp-ap2-go` |
| --- | --- |
| **UCP (`2026-08-25`)** | **Universal Commerce Protocol**: open HTTP/REST and MCP JSON-RPC protocol for merchant discovery (`/.well-known/ucp`), capability/extension negotiation, catalog, locations, carts, checkouts, and order webhooks. |
| **AP2 (`v0.2`)** | **Agent Payments Protocol**: cryptographic delegation standard using delegated RFC 9901 SD-JWTs (`dSD-JWT` chains + `kb+jwt`), OpenID4VP `com.emvco.dpc` delegation proofs, and signed Checkout & Payment Receipts so buyers can delegate spending limits without sharing raw card numbers. |
| **Open Mandate** | A user-signed spending & constraint budget (`OpenCheckoutMandateV2`, `OpenPaymentMandateV2`) delegating authority to an agent's `cnf` public key (`allowed_merchants`, `line_items`, `payment_amount_range`, `payment_methods`). |
| **Closed Mandate** | A checkout-specific authorization (`CheckoutMandate`, `PaymentMandate`) bound via RFC 8785 JCS SHA-256 `checkout_hash` (plus `checkout_jwt`) to exact line items, totals, and merchant. |
| **`payment.authentication` (`3DS`)** | UCP `dev.ucp.common.payment.authentication` extension allowing merchants/PSPs to emit `complete_in_progress` + `actions` (`continue_url` or Embedded `postMessage` JSON-RPC 2.0 `action.ready`/`action.done` via `ucp/transport/embedded`). |
| **Direct vs. Autonomous Mode** | **Direct** mode has the human buyer sign Closed Mandates for a single checkout; **Autonomous** mode delegates Open Mandates up front so an agent signs Closed Mandates within budget without interrupting the buyer. |
| **`ap2.merchant_authorization`** | A detached JWS signature computed by the merchant or gateway over RFC 8785 JCS of the checkout JSON excluding the top-level `"ap2"` key, proving price and line-item integrity before payment. |
| **MCP Streamable HTTP** | Model Context Protocol (`2025-06-18`) over `POST`/`GET`/`DELETE /mcp` (JSON-RPC 2.0 + optional SSE streams) used by AI assistants and tool clients. |
| **Capability-Split Handlers** | Implementing only the UCP services your store supports (`CatalogService`, `LocationService`, `CartService`, `CheckoutService`) via `transport.Handlers` so unused REST routes and MCP tools are omitted automatically. |
