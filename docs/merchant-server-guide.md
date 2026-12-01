# Go Merchant Server Guide

This guide explains how to build a native Go UCP `2026-08-25` merchant server that implements only the capabilities your store offers, advertises an accurate `/.well-known/ucp` profile, integrates `ucp/ap2bridge` for AP2 mandates and signed receipts, and exposes REST and/or MCP Streamable HTTP endpoints.

---

## 1. Capability-Split Handler Interfaces

Instead of forcing every merchant to implement all 13 methods of `transport.MerchantService`, `ucp/transport` splits server responsibilities into four capability-aligned interfaces:

| Interface (`ucp/transport`) | Methods | UCP Capability ID |
| --- | --- | --- |
| `CatalogService` | `SearchCatalog`, `LookupCatalogItem` | `dev.ucp.shopping.catalog` |
| `LocationService` | `SearchLocations`, `LookupLocation` | `dev.ucp.common.location` |
| `CartService` | `CreateCart`, `GetCart`, `UpdateCart`, `CancelCart` | `dev.ucp.shopping.cart` |
| `CheckoutService` | `CreateCheckout`, `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`, `CancelCheckout` | `dev.ucp.shopping.checkout` |

(`transport.MerchantService` remains the embedded union of all four interfaces for full-capability servers.)

Populate only the fields you implement in `transport.Handlers`:

```go
handlers := transport.Handlers{
	Catalog:  myCatalogSvc,  // optional
	Checkout: myCheckoutSvc, // e.g., checkout + catalog only; Cart & Location omitted
}
```

When you pass `handlers` to `transport.NewServiceWrapperFromHandlers`, `rest.NewHandlerFromHandlers`, or `mcp.NewHandlerFromHandlers`:
* **REST (`ucp/transport/rest`):** Only routes for non-nil handlers are registered on the internal `http.ServeMux` (unimplemented paths return `404`/`405`).
* **MCP (`ucp/transport/mcp`):** Only tools for `wrapper.SupportedOperations()` are registered on the `go-sdk` `*sdkmcp.Server`, so `tools/list` never wastes LLM prompt tokens on unimplemented tools.

---

## 2. Building `/.well-known/ucp` Profiles (`BuildMerchantProfile`)

Use `transport.BuildMerchantProfile` to construct and validate a `discovery.Profile` advertising **only** the capabilities present in `handlers`. Publish your ECDSA P-256 public key as a `discovery.SigningKey` (`kty: "EC"`, `crv: "P-256"`, `alg: "ES256"`, `use: "sig"`, `kid: "merch-k1"` — or convert an existing `*vdc.JWK` via `ap2bridge.JWKToSigningKey`):

```go
jwk, err := vdc.JWKFromPublicKey(kmsSigner.Public())
if err != nil {
	return err
}
jwk.Kid = "merch-k1"
merchantSigningKey, err := ap2bridge.JWKToSigningKey(jwk)
if err != nil {
	return err
}

prof, err := transport.BuildMerchantProfile(
	"https://merchant.example",
	ucp.SpecVersion,
	handlers,
	transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	transport.WithProfileMCPEndpoint("https://merchant.example/mcp"),
	transport.WithProfileSigningKeys(merchantSigningKey),
	transport.WithProfilePaymentHandlers(discovery.PaymentHandlerRef{
		ID:      "ap2_mandate",
		Name:    schema.AP2MandateExtensionID,
		Version: ucp.SpecVersion,
	}),
	transport.WithProfileExtensions(discovery.Capability{
		Name:    schema.AP2MandateExtensionID,
		Version: ucp.SpecVersion,
		Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
		Schema:  "https://ucp.dev/2026-08-25/schemas/ap2-mandate.json",
		Extends: []string{schema.CapabilityCheckoutID},
	}),
	// For local http://127.0.0.1 / http://localhost development ONLY:
	// transport.WithProfileAllowInsecureLoopback(true),
)
```

`BuildMerchantProfile` automatically validates URLs and reverse-domain authority bindings via `discovery.VerifyProfileAuthoritiesWithOptions`.

Serve `prof` as `application/json` on `GET /.well-known/ucp` (see [examples/merchant/server.go](../examples/merchant/server.go) for a complete `Cache-Control` + `ETag` handler).

---

## 3. Wrapping `CheckoutService` with `ap2bridge.WrapCheckoutService`

To support AP2 mandates (`dev.ucp.common.payment.ap2_mandate`) without embedding signature, digest, replay, or receipt logic inside your business store, wrap your `transport.CheckoutService` with `ap2bridge.WrapCheckoutService`:

```go
wrappedCheckout, err := ap2bridge.WrapCheckoutService(rawCheckoutSvc, ap2bridge.CheckoutMiddlewareConfig{
	MerchantSigner:       kmsSigner, // P-256 or Ed25519 crypto.Signer (cached once at startup)
	MerchantKeyID:        "merch-k1",
	ExpectedMerchantID:   "https://merchant.example",
	ExpectedAudience:     "https://merchant.example",
	CheckoutSessionStore: sessionStore,    // optional; defaults to bounded in-memory store
	RedemptionStore:      redemptionStore, // optional; defaults to min-heap RedemptionGuard
	ResolveTrustAnchors: func(ctx context.Context, meta transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
		return lookupBuyerRootJWK(ctx, meta)
	},
	IssueReceipts: func(ctx context.Context, rawCompleted []byte, summary *verify.VerifiedSummary) (string, string, error) {
		var chk schema.Checkout
		if err := json.Unmarshal(rawCompleted, &chk); err != nil {
			return "", "", err
		}
		chkRcpt, err := receipt.SignCheckoutReceipt(kmsSigner, receipt.CheckoutReceipt{
			ReceiptID:           "rcpt_chk_" + chk.ID,
			OrderID:             chk.OrderID,
			MerchantID:          summary.MerchantID,
			CheckoutMandateHash: summary.CheckoutMandateHash,
			Total:               summary.Total,
			IssuedAt:            time.Now().Unix(),
		}, receipt.WithKeyID("merch-k1"))
		if err != nil {
			return "", "", err
		}
		// Processor signs PaymentReceipt referencing receipt.DigestReceipt(chkRcpt)
		payRcpt, err := signProcessorReceipt(ctx, summary, receipt.DigestReceipt(chkRcpt))
		return chkRcpt, payRcpt, err
	},
})
```

### What `WrapCheckoutService` Handles Automatically

1. **Non-AP2 pass-through:** Sessions where `dev.ucp.common.payment.ap2_mandate` was not negotiated pass through to your `CheckoutService` untouched, while unsolicited `"ap2"` blocks in requests are rejected with `ap2bridge.ErrAP2NotNegotiated`.
2. **Pre-completion signing (`CreateCheckout`, `GetCheckout`, `UpdateCheckout`):** Populates `chk.UCP` if nil, calls `ap2bridge.SignCheckout` (which marshals fresh struct fields, computes `ap2.merchant_authorization`, and stores the signed payload via `chk.SetWireJSON`), and saves `{AP2Locked: true, CheckoutHash, TotalAmount, Currency, ExpiresAt}` into `CheckoutSessionStore`.
3. **Completion verification & atomic two-phase redemption (`CompleteCheckout`):**
   * Loads the prior `CheckoutSessionRecord` and verifies the Direct or Autonomous mandate chain via `ap2bridge.VerifyCompletion` using the cached `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path.
   * Acquires `RedemptionStore.Reserve` before calling your `CheckoutService.CompleteCheckout`.
   * Calls `lease.Release` if your `CompleteCheckout` returns an error, or `lease.Commit` + deletes the active `CheckoutSessionStore` entry on success, then attaches signed receipts to both `Checkout` and `Checkout.Order`.
4. **Cleanup on cancel (`CancelCheckout`):** Deletes the active session lock from `CheckoutSessionStore` so bounded stores never exhaust capacity.
5. **Safe mutation rule:** Because `SignCheckout` marshals fresh struct bytes and updates `SetWireJSON`, mutating `schema.Checkout` inside your own `CheckoutService` before returning never signs stale cached bytes. If you manually unmarshal a `schema.Checkout` from JSON and mutate fields before calling `VerifyMerchantAuthorization` or custom marshaling, call `chk.ClearWireJSON()`.

---

## 4. Mounting REST and MCP Transports Sharing One `ServiceWrapper`

Create one shared `*transport.ServiceWrapper` so REST and MCP share the same `CheckoutSessionStore`, `IdempotencyStore`, `Negotiate` rules, and telemetry hook:

```go
handlers := transport.Handlers{
	Catalog:  myCatalogSvc,
	Checkout: wrappedCheckout,
}

wrapper := transport.NewServiceWrapperFromHandlers(
	handlers,
	transport.WithMerchantProfile(prof),
	transport.WithCheckoutSessionStore(sessionStore),
	transport.WithTelemetryHook(ucpHook),
	// Enable plain http://127.0.0.1 / http://localhost UCP-Agent & continue_url in local dev:
	// transport.WithAllowInsecureLoopback(true),
)

restHandler := rest.NewHandlerFromWrapper(
	wrapper,
	rest.WithBasePath("/ucp"),
	rest.WithRequireSignatures(true),
)

mcpHandler := mcp.NewHandlerFromWrapper(
	wrapper,
	mcp.WithRequireSignatures(true),
	mcp.WithRequireSession(true),
	mcp.WithOmitDuplicateTextContent(true),
)

mux := http.NewServeMux()
mux.Handle("GET /.well-known/ucp", wellKnownHandler(prof))
mux.Handle("/ucp/", restHandler)
mux.Handle("/mcp", mcpHandler)
```

### MCP Token-Efficiency & Session Options

* **`mcp.WithOmitDuplicateTextContent(true)`:** Returns JSON responses in `CallToolResult.StructuredContent` without duplicating the full JSON string in `TextContent`, reducing LLM prompt/response token overhead.
* **`mcp.WithSessionStore(store)`:** Injects a pluggable `mcp.SessionStore` for multi-replica `Mcp-Session-Id` validation (`Stateless: true` on `modelcontextprotocol/go-sdk`).
* **`mcp.WithLocalhostProtection(true)`:** Re-enables the MCP SDK's strict `Host` header check if exposing a single-instance server directly on localhost without a reverse proxy.

---

## 5. Additional Merchant Server Best Practices

* **Recoverable Declines vs. Fatal Errors:** Return `*transport.RecoverableError` (constructed via `transport.NewRecoverableError(&schema.RecoverableError{...})`) for buyer-recoverable issues (e.g., invalid discount code, `requires_escalation` with `continue_url`); `EnvelopeEngine` validates `continue_url` and scrubs PII from messages (`SanitizeMessage` with Luhn PAN detection) before returning HTTP `200`.
* **Asynchronous Order Webhooks (`ucp/webhooks`):** Dispatch `order.created` / `order.updated` events asynchronously using `context.WithoutCancel(ctx)` *after* `CompleteCheckout` and `RedemptionLease.Commit` succeed so transient webhook receiver `5xx` failures never roll back a committed payment. Validate your webhook `crypto.Signer` is ECDSA `P-256` (UCP RFC 9421 requirement; see [kms-signing.md](kms-signing.md)).
* **Single-Page vs. Iterator Client Reads:** On the client side (`rest.Client` and `mcp.Client`), callers can use `SearchCatalogPage` / `SearchLocationsPage` for explicit cursor pagination alongside `iter.Seq2` (`SearchCatalog`, `SearchLocations`).

For a complete runnable reference implementation combining `/.well-known/ucp`, REST, MCP, `ap2bridge`, OpenTelemetry (`ap2otel` + `ucpotel`), and async webhooks, see [examples/merchant/server.go](../examples/merchant/server.go) and [examples/ucp-merchant-server/main.go](../examples/ucp-merchant-server/main.go).
