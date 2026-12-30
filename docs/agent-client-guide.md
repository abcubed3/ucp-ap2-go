# Autonomous Shopping Agent Client Guide

Build an autonomous shopping agent for **UCP `2026-08-25`** and **AP2 `v0.2`** in Go using either the high-level `ucp.abcubed3.dev/agent` client facade (recommended for most agents) or by composing the low-level `discovery`, `negotiate`, `transport/rest`, `transport/mcp`, and `ap2bridge` packages directly.

---

## Install

Requires **Go 1.27+**:

```sh
go get ucp.abcubed3.dev@v0.6.0
```

`ucp/agent` lives inside the `ucp.abcubed3.dev` module with zero additional third-party dependencies.

---

## Quick Path: High-Level `ucp/agent` Client

`ucp.abcubed3.dev/agent` encapsulates the six-step autonomous shopping lifecycle behind a single concurrency-safe `*agent.Client` and per-merchant `*agent.MerchantSession`:

1. **Discovery**: SSRF-hardened `/.well-known/ucp` fetching with ETag/TTL caching (`discovery.Fetcher`).
2. **Negotiation**: Capability and extension intersection (`negotiate.IntersectContext`), including fail-closed AP2 session locking.
3. **Transport**: Signed REST (`rest.NewClient`) or MCP Streamable HTTP (`mcp.NewClient`) client construction with automatic endpoint resolution.
4. **Merchant Authorization**: Detached JWS verification of `ap2.merchant_authorization` against the merchant's discovered signing keys (`ap2bridge.VerifyMerchantAuthorization`).
5. **Mandate Binding**: Open-to-Closed AP2 `dSD-JWT` delegation for both `CheckoutMandate` and `PaymentMandate`.
6. **Receipt Verification**: Cryptographic verification of signed `CheckoutReceipt` and `PaymentReceipt` tokens (`ap2bridge.VerifyReceipts`).

### End-to-End Autonomous Checkout (< 40 Lines)

```go
package main

import (
	"context"
	"crypto"
	"fmt"
	"log"

	"ap2.abcubed3.dev/mandate"
	"ucp.abcubed3.dev/agent"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func runCheckout(
	ctx context.Context,
	merchantURL string,
	httpSigner crypto.Signer, // ECDSA P-256 (in-memory, KMS, or HSM)
	ap2Signer crypto.Signer,  // ES256 or Ed25519 (delegated cnf key)
	openCheckoutVDC string,
	openPaymentVDC string,
) error {
	client, err := agent.NewClient(
		agent.WithProfileURL("https://agent.example/.well-known/ucp"),
		agent.WithHTTPSigner("agent-http-k1", httpSigner),
		agent.WithAP2Signer("agent-ap2-k1", ap2Signer),
		// Local http://127.0.0.1 / http://localhost dev only:
		// agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		return err
	}

	sess, err := client.Connect(
		ctx,
		merchantURL,
		agent.WithConnectTransport(transport.TransportREST), // or transport.TransportMCP
		agent.WithRequireAP2(true),
	)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	chk, err := sess.Commerce().CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		return err
	}

	res, err := sess.CompleteAutonomousCheckout(ctx, chk, agent.AutonomousCompletionInput{
		MandateBindingInput: agent.MandateBindingInput{
			OpenCheckoutVDC: openCheckoutVDC,
			OpenPaymentVDC:  openPaymentVDC,
			Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
		},
	})
	if err != nil {
		return err
	}

	fmt.Printf("order=%s checkout_receipt=%s payment_receipt=%s\n",
		res.CompletedCheckout.Order.ID,
		res.VerifiedReceipts.Checkout.Status,
		res.VerifiedReceipts.Payment.Status,
	)
	return nil
}

func main() {
	log.Println("Wire your P-256 HTTP signer, AP2 signer, and buyer-delegated Open Mandates into runCheckout.")
}
```

### Signing Key Rules

`ucp/agent` enforces the strict UCP/AP2 curve separation at construction time:

| Option | Purpose | Allowed Algorithms | Notes |
| --- | --- | --- | --- |
| `WithHTTPSigner` / `WithHTTPKey` | RFC 9421 HTTP Message Signatures (`ecdsa-p256-sha256`) | **ECDSA P-256 only** | Validated eagerly via `signing.ValidateP256Signer` (rejects Ed25519/RSA/P-384). |
| `WithAP2Signer` | AP2 `dSD-JWT` Closed Checkout & Payment Mandates | **ES256 (P-256)** or **EdDSA (Ed25519)** | Wrapped with `vdc.NewCachedPublicKeySigner` to avoid per-signature KMS `GetPublicKey` RPCs. |

See [docs/kms-signing.md](kms-signing.md) for Cloud KMS / HSM signer setup and caching recommendations.

### Client Options & Guardrails

- **HTTPS & SSRF Guardrails**: Outbound merchant and profile URLs require `https://`, reject redirects, and block private/loopback IPs by default. For local development against `http://127.0.0.1` or `http://localhost`, opt in with `agent.WithAllowInsecureLoopback(true)` (private RFC 1918 networks remain blocked).
- **Custom HTTP Client**: Inject mTLS or custom transport tuning with `agent.WithHTTPClient(hc)` (SSRF dial controls and redirect blocking remain active).
- **Observability**: Pass `agent.WithTelemetryHook(ucpotel.NewHook(...))` for OpenTelemetry spans/metrics, `agent.WithLogger(slog.Default())` for structured diagnostics, or `agent.WithDebugLogging(true)` for verbose wire logs.
- **Deterministic Clocks**: Use `agent.WithClock(fn)` for reproducible tests and `agent.WithDiscoveryClock(fn)` to test ETag 304 cache revalidation independently of request signature timestamps.
- **3DS / Embedded Action Challenges**: Supply `OnCompleteInProgress` on `agent.AutonomousCompletionInput` to handle `complete_in_progress` responses (such as `dev.ucp.common.payment.three_ds_challenge` via `ucp/transport/embedded`) before automatic receipt verification.

---

## Low-Level Composition Path

Use the individual packages directly when you need custom retry backoffs, non-AP2 checkouts, custom caching/singleflight policies, or direct control over each protocol step. Each constructor below also publishes a runnable `Example*` on `pkg.go.dev`.

### 1. Discover the Merchant Profile (`ucp/discovery`)

```go
fetcher := discovery.NewFetcher(
	discovery.WithHTTPClient(httpClient),
	// discovery.WithAllowInsecureLoopback(true), // local dev only
)
merchantProf, err := fetcher.FetchProfile(ctx, "https://merchant.example")
if err != nil {
	return err
}
```

### 2. Negotiate Capabilities (`ucp/negotiate`)

```go
session, err := negotiate.IntersectContext(
	ctx,
	merchantProf,
	agentProfile,
	negotiate.WithMerchantURL("https://merchant.example"),
	negotiate.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
)
if err != nil {
	return err
}
```

### 3. Construct a REST or MCP Client (`ucp/transport/rest`, `ucp/transport/mcp`)

Both clients implement `transport.CommerceClient` (and `transport.FullCommerceClient`):

```go
// REST client (explicit endpoint or rest.NewClientFromProfile)
restClient, err := rest.NewClient(
	"https://merchant.example/ucp",
	rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	rest.WithSigner("agent-http-k1", p256Signer),
	rest.WithNegotiatedVersion(session.Version),
)

// MCP Streamable HTTP client (explicit endpoint or mcp.NewClientFromProfile)
mcpClient, err := mcp.NewClient(
	"https://merchant.example/mcp",
	mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	mcp.WithSigner("agent-http-k1", p256Signer),
	mcp.WithNegotiatedVersion(session.Version),
)
defer func() { _ = mcpClient.Close() }()
```

### 4. Verify `ap2.merchant_authorization`, Bind Mandates, and Verify Receipts (`ucp/ap2bridge`)

```go
// 1. Verify merchant's detached JWS over JCS(checkout without "ap2")
merchantAuth, err := ap2bridge.VerifyMerchantAuthorization(
	nil,
	chk,
	ap2bridge.WithProfile(merchantProf),
)
if err != nil {
	return err
}
merchantPubKey, err := merchantAuth.Key.PublicKey()
if err != nil {
	return err
}

// 2. Delegate Closed CheckoutMandate via ap2bridge.MintUCPCheckoutMandate
//    and Closed PaymentMandate via vdc.DelegateMandate, then call
//    client.CompleteCheckout(ctx, chk.ID, completeReq).

// 3. Verify signed CheckoutReceipt and PaymentReceipt on the completed checkout
verifiedReceipts, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
	Checkout:                    completed,
	MerchantPublicKey:           merchantPubKey,
	ProcessorPublicKey:          processorPubKey,
	ExpectedCheckoutMandateHash: closedCheckoutMandateRef,
	ExpectedPaymentMandateHash:  closedPaymentMandateRef,
})
```

---

## Runnable Reference Demo

See `examples/ucp-agent-checkout` and `examples/agent/agent.go` for a complete runnable CLI that pairs `ucp/agent` with demo buyer mandate delegation, local agent profile hosting, signed `order.created` webhook reception, and optional `-three-ds` Embedded Action reconciliation:

```sh
# Terminal 1 — localhost merchant server
(cd examples && go run ./ucp-merchant-server)

# Terminal 2 — autonomous shopping agent over REST and MCP
(cd examples && go run ./ucp-agent-checkout)
```
