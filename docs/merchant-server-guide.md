# Go Merchant Server Guide

Build a Go merchant server for UCP `2026-08-25` in four steps: implement only the store services you offer, publish a matching `/.well-known/ucp` discovery profile, optionally enable AP2 mandate verification and receipts, and mount REST and/or MCP endpoints.

---

## Step 1: Implement only the services your store supports

You do not need to implement unused endpoints. Fill in only the interfaces your store supports on `transport.Handlers`:

| Field (`transport.Handlers`) | Interface | Operations |
| --- | --- | --- |
| `Catalog` | `CatalogService` | `SearchCatalog`, `LookupCatalogItem` (backward-compatible combined interface; if it also implements `CatalogLookupService`, batch lookup and product detail are exposed automatically) |
| `CatalogSearch` | `CatalogSearchService` | `SearchCatalog` (`dev.ucp.shopping.catalog.search`) |
| `CatalogLookup` | `CatalogLookupService` | `LookupCatalog`, `GetProduct` (`dev.ucp.shopping.catalog.lookup`) |
| `Location` | `LocationService` | `SearchLocations`, `LookupLocation`, `LookupLocations` |
| `Ask` | `AskService` | `Ask` (`dev.ucp.common.ask`, read-only Q&A) |
| `Cart` | `CartService` | `CreateCart`, `GetCart`, `UpdateCart`, `CancelCart` |
| `Checkout` | `CheckoutService` | `CreateCheckout`, `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`, `CancelCheckout` |
| `Order` | `OrderService` | `GetOrder`, `UpdateOrder`, `CancelOrder` (`dev.ucp.shopping.order`) |

```go
handlers := transport.Handlers{
	CatalogSearch: myCatalogSearchSvc, // optional; or use Catalog for combined search + lookup
	CatalogLookup: myCatalogLookupSvc, // optional
	Ask:           myAskSvc,           // optional
	Checkout:      myCheckoutSvc,      // omit Cart, Location, or Order if your store doesn't need them
	Order:         myOrderSvc,         // optional
}
```

Both the REST and MCP servers read `handlers` and expose **only** the routes and MCP tools you implemented—unimplemented REST paths return `404`/`405` and unimplemented MCP tools are omitted from `tools/list`.

---

## Step 2: Build your `/.well-known/ucp` profile

Use `transport.BuildMerchantProfile` to generate and validate a discovery profile that matches `handlers`:

```go
cachedMerchantSigner, err := vdc.NewCachedPublicKeySigner(kmsSigner)
if err != nil {
	return err
}

jwk, err := vdc.JWKFromPublicKey(cachedMerchantSigner.Public())
if err != nil {
	return err
}
jwk.Kid = "merch-k1"

signingKey, err := ap2bridge.JWKToSigningKey(jwk)
if err != nil {
	return err
}

prof, err := transport.BuildMerchantProfile(
	"https://merchant.example",
	ucp.SpecVersion,
	handlers,
	transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	transport.WithProfileMCPEndpoint("https://merchant.example/mcp"),
	transport.WithProfileSigningKeys(signingKey),
	// Optional: include if you accept AP2 mandates
	transport.WithProfilePaymentHandlers(map[string][]discovery.PaymentHandlerEntry{
		schema.AP2MandateExtensionID: {{
			ID:      "ap2_mandate",
			Version: ucp.SpecVersion,
		}},
	}),
	transport.WithProfileAP2Mandate(),
	// Local http://127.0.0.1 / http://localhost development only:
	// transport.WithProfileAllowInsecureLoopback(true),
)
```

Mount `wrapper.DiscoveryHandler()` (or `discovery.NewHandler`) on `discovery.WellKnownPath` (`"/.well-known/ucp"`) in Step 4 to serve `prof` with validated JSON, `Cache-Control`, strong SHA-256 `ETag`, `If-None-Match` 304 revalidation, and `Request-Id` headers automatically.

---

## Step 3: Add AP2 mandate verification and receipts (optional)

If your checkout supports AP2 mandates, wrap your `CheckoutService` with `ap2bridge.WrapCheckoutService` instead of handling signatures, replay protection, or receipts inside your store code:

```go
wrappedCheckout, err := ap2bridge.WrapCheckoutService(myCheckoutSvc, ap2bridge.CheckoutMiddlewareConfig{
	MerchantSigner:       cachedMerchantSigner, // cached P-256 or Ed25519 crypto.Signer
	MerchantKeyID:        "merch-k1",
	ExpectedMerchantID:   "https://merchant.example",
	ExpectedAudience:     "https://merchant.example",
	CheckoutSessionStore: sessionStore,    // optional; defaults to bounded in-memory store
	RedemptionStore:      redemptionStore, // optional; defaults to bounded in-memory store
	ResolveTrustAnchors: func(ctx context.Context, meta transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
		return lookupBuyerRootJWK(ctx, meta)
	},
	IssueReceipts: func(ctx context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
		var chk schema.Checkout
		if err := json.Unmarshal(rawCompleted, &chk); err != nil {
			return "", "", err
		}
		chkRcpt, err := receipt.SignCheckoutReceipt(cachedMerchantSigner, receipt.CheckoutReceipt{
			Status:    receipt.StatusSuccess,
			ISS:       "https://merchant.example",
			IAT:       time.Now().Unix(),
			Reference: summary.ClosedCheckoutReference,
			OrderID:   chk.ID,
		}, receipt.WithKeyID("merch-k1"))
		if err != nil {
			return "", "", err
		}
		payRcpt, err := signProcessorReceipt(ctx, summary, receipt.DigestReceipt(chkRcpt))
		return chkRcpt, payRcpt, err
	},
})
```

`WrapCheckoutService` automatically:
* **Leaves non-AP2 checkouts alone** (and rejects unsolicited `"ap2"` fields with `ap2bridge.ErrAP2NotNegotiated`).
* **Signs `ap2.merchant_authorization`** on `CreateCheckout`, `GetCheckout`, and `UpdateCheckout`, and locks the session against AP2 downgrades.
* **Verifies Direct or Autonomous mandates** on `CompleteCheckout` and prevents double-redemption or budget overruns before calling your store.
* **Attaches signed receipts** on completion and cleans up session state on cancel.
* **Implements `transport.CheckoutWireFinalizer`**: When serving down-level UCP wire versions (such as `"2026-01-11"` via `ucp/schema/legacy` and `transport.WithLegacyCodecs`), the typed adapter invokes `FinalizeCheckoutWire(ctx, op, specVersion, chk, raw, session)` after down-converting the checkout so `ap2bridge` re-signs `ap2.merchant_authorization` over—and records the session digest of—the exact legacy wire JSON served to the caller. Custom `CheckoutService` wrappers can also implement `transport.CheckoutWireFinalizer` to post-process versioned wire bytes before they leave the server.

---

## Step 4: Mount REST and MCP handlers

Create one shared `ServiceWrapper` so REST and MCP share the same profile, stores, and telemetry:

```go
handlers := transport.Handlers{
	Catalog:  myCatalogSvc,
	Checkout: wrappedCheckout,
}

wrapper := transport.NewServiceWrapperFromHandlers(
	handlers,
	transport.WithMerchantProfile(prof),
	transport.WithMerchantURL("https://merchant.example"), // must match ExpectedMerchantID above
	transport.WithCheckoutSessionStore(sessionStore),
	transport.WithTelemetryHook(ucpHook),
	transport.WithLogger(slog.Default()), // composes with WithTelemetryHook via telemetry.NewMultiHook
	// transport.WithDebugLogging(true),  // optional verbose slog lifecycle metadata
	// Local http://127.0.0.1 / http://localhost development only:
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

discoveryHandler, err := wrapper.DiscoveryHandler()
if err != nil {
	return err
}

mux := http.NewServeMux()
mux.Handle(discovery.WellKnownPath, discoveryHandler)
mux.Handle("/ucp/", restHandler)
mux.Handle("/mcp", mcpHandler)
```

> [!NOTE]
> For single-merchant servers, pass `transport.WithMerchantURL("https://merchant.example")` with the same value as `ap2bridge.CheckoutMiddlewareConfig.ExpectedMerchantID` so `EnvelopeEngine` and `ap2bridge` share `CheckoutSessionStore` keys (omitting `WithMerchantURL` keys `EnvelopeEngine` with an empty `MerchantID`). Multi-tenant servers using `transport.WithMerchantProfileResolver` instead of a static `WithMerchantURL` return each tenant's `merchantID` dynamically from the resolver.

---

## Step 5: Sign HTTP responses with RFC 9421 (optional)

To cryptographically sign outbound HTTP responses with ECDSA P-256 (`ecdsa-p256-sha256`), wrap your handlers with `signing.NewResponseSigningMiddleware` (or sign individual `*http.Response` values with `signing.SignResponse` / `signing.SignResponseHeaders`):

```go
signRespMW, err := signing.NewResponseSigningMiddleware(signing.SignOptions{
	Signer: kmsP256Signer, // must be ECDSA P-256; validated and cached at startup
	KeyID:  "merch-k1",
	// Defaults to ["@status", "content-digest"] when CoveredComponents is omitted.
	// Request-bound components such as `"@method";req` or `"@authority";req` are also supported.
})
if err != nil {
	return err
}

mux.Handle("/ucp/", signRespMW(restHandler))
```

`NewResponseSigningMiddleware` buffers non-streaming responses, computes a fresh RFC 9530 `Content-Digest`, and attaches RFC 9421 `Signature-Input` and `Signature` headers after downstream handlers finish modifying the response body. For custom HTTP transports or proxies constructing `*http.Response` directly, call `signing.SignResponse(resp, req, opts)`.

---

## Wire validation & staged rollout

By default, `transport.NewServiceWrapperFromHandlers` and `transport.NewEnvelopeEngine` enforce `transport.WireValidationStrict` against `spec.DefaultRegistry()`:

* Invalid inbound requests fail with `transport.ErrInvalidRequest` (**HTTP 400** on REST, `CodeInvalidParams` on MCP).
* Invalid outbound responses fail with `transport.ErrInvalidResponse` (**HTTP 500** on REST, `CodeInternalError` on MCP).

When migrating an existing store onto UCP schemas, roll out enforcement incrementally with `transport.WithWireValidationMode`:

1. **`transport.WireValidationWarnOnly`** — validates both directions without rejecting traffic, emitting `telemetry.WireValidationWarningEvent` (logged at `WARN` via `transport.WithLogger`, counted under `ucp.wire_validation.warnings` with a span event via `ucpotel.NewHook`) and calling any callback registered with `transport.WithWireValidationWarningHandler`.
2. **`transport.WireValidationRequestOnly`** — enforces inbound request validation (`400`) while allowing outbound responses through.
3. **`transport.WireValidationStrict`** *(default)* — enforces both inbound request and outbound response validation.

Pass `transport.WithWireValidationMode(transport.WireValidationDisabled)` or `transport.WithSpecRegistry(nil)` to disable wire schema validation entirely.

```go
wrapper := transport.NewServiceWrapperFromHandlers(
	handlers,
	transport.WithMerchantProfile(prof),
	transport.WithTelemetryHook(ucpHook),
	transport.WithWireValidationMode(transport.WireValidationWarnOnly),
	transport.WithWireValidationWarningHandler(func(ctx context.Context, ev telemetry.WireValidationWarningEvent) {
		slog.WarnContext(ctx, "ucp wire validation warning",
			"transport", ev.Transport,
			"operation", ev.Operation,
			"direction", ev.Direction,
			"spec_version", ev.SpecVersion,
			"err", ev.Err,
		)
	}),
)
```

---

## Helpful tips

* **Buyer-recoverable errors & 3DS Embedded Actions:** Return `transport.NewRecoverableError(&schema.RecoverableError{...})` for issues a buyer can fix (such as an invalid discount code, `continue_url` step, or `dev.ucp.common.payment.authentication` 3DS Embedded Action challenge). Error messages are scrubbed automatically to avoid leaking PII, and checkouts in `complete_in_progress` freeze mutating `UpdateCheckout`/`CompleteCheckout` turns (`409`) until reconciled via `ucp/transport/embedded`. On the host platform side, use `embedded.HostRouter` (`embedded.NewHostRouter`, see `ExampleNewHostRouter`) to validate origins and route inbound `postMessage` frames from embedded checkout iframes.
* **AP2 error codes & receipts:** `ap2bridge` emits the 7 normative UCP AP2 error codes (`mandate_required`, `agent_missing_key`, `mandate_invalid_signature`, `mandate_expired`, `mandate_scope_mismatch`, `merchant_authorization_invalid`, `merchant_authorization_missing`) and accepts both nested `ap2.checkout_mandate` + `payment_data.credential.token` and top-level AP2 mandate fields.
* **Order webhooks:** Send `order.created` / `order.updated` webhooks via `ucp/webhooks` asynchronously *after* `CompleteCheckout` succeeds so a slow webhook receiver never fails a completed checkout. Webhook signing requires an ECDSA P-256 key.
* **Leaner MCP responses:** `mcp.WithOmitDuplicateTextContent(true)` returns structured JSON without repeating the full JSON string in text content, cutting LLM token overhead.
* **ConnectRPC & gRPC transports (`ucp.abcubed3.dev/connect`):** Mount `connect/ucprpc` (`ucp.rpc.v1.UCPService`) or `connect/a2agrpc` (`a2a.v1.A2AService`) alongside REST and MCP using the same `transport.Handlers` or `ServiceWrapper`, or split internal merchant services with `connect/backend` — see [connect/README.md](../connect/README.md) and [examples/ucp-connect-quickstart](../examples/ucp-connect-quickstart/main.go).
* **Multi-replica deployments:** Plug in shared stores for sessions, idempotency, redemptions, and MCP sessions—see [Scaling & State Stores](state-stores.md).

For a complete working server, see [examples/merchant/server.go](../examples/merchant/server.go) and [examples/ucp-merchant-server/main.go](../examples/ucp-merchant-server/main.go). See [Signing Keys & Cloud KMS](kms-signing.md) for key setup.
