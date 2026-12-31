# ucp — Universal Commerce Protocol (`2026-08-25`) Go SDK

[![Go Reference](https://pkg.go.dev/badge/ucp.abcubed3.dev.svg)](https://pkg.go.dev/ucp.abcubed3.dev)

Pure-Go SDK for the **Universal Commerce Protocol (UCP `2026-08-25`)**, including capability-split REST and MCP Streamable HTTP transports, an HTTP/MCP/SSE reverse-proxy gateway, multi-version specification negotiation, and the consolidated `ucp/ap2bridge` middleware.

## Install

Requires **Go 1.27+**:

```sh
go get ucp.abcubed3.dev@v0.7.0
```

Direct dependencies of `ucp.abcubed3.dev`:
* `ap2.abcubed3.dev v0.7.0` (stdlib-only)
* `github.com/modelcontextprotocol/go-sdk v1.9.1`

## Draft Verticals (`-tags ucpdraft`) & Stability Policy

Default builds of `ucp.abcubed3.dev` expose only published **UCP `2026-08-25`** APIs, matching `spec.DefaultRegistry()` (`WithIncludeDraft(false)`).

Unfinalized **Food** and **Lodging** draft vertical types, helpers, profile options, discovery helpers, and validation hooks (pinned to `draft-verticals-2026-11`) in `ucp/schema`, `ucp/transport`, `ucp/negotiate`, and `ucp/ap2bridge` are gated behind the opt-in `ucpdraft` Go build tag:

```sh
go build -tags ucpdraft ./...
go test -tags ucpdraft ./...
```

* **Breaking-change policy:** Every exported draft vertical symbol carries an `EXPERIMENTAL` GoDoc warning referencing `draft-verticals-2026-11`. Signatures and behavior may change or be removed without a major version bump while the upstream vertical specifications remain in draft.
* **Tooling & `pkg.go.dev`:** Because `pkg.go.dev` does not render symbols behind non-default build tags, use `go doc -tags ucpdraft ucp.abcubed3.dev/<pkg>` to browse draft APIs locally and pass `-tags ucpdraft` consistently across your builds, tests, and CI.

## Package Map

| Package | Purpose |
| --- | --- |
| `ucp.abcubed3.dev` | Exports `SpecVersion = "2026-08-25"` and `SupportedSpecVersions()` |
| `ucp.abcubed3.dev/agent` | High-level autonomous shopping agent `Client` and `MerchantSession` encapsulating discovery, negotiation, REST/MCP clients, `ap2.merchant_authorization` verification, Open-to-Closed mandate binding, and receipt verification |
| `ucp.abcubed3.dev/spec` | Versioned embedded JSON Schema Draft 2020-12 snapshots (`2026-08-25/`) and `Registry` (`DefaultRegistry()`, `ValidateOperationRequest`, `ValidateOperationResponse`) |
| `ucp.abcubed3.dev/schema` | Generated canonical UCP structs (`Catalog`, `Location`, `Cart`, `Checkout`, `Order`, `Discounts`, `Loyalty`, `RecoverableError`), `WireJSON`/`SetWireJSON`/`ClearWireJSON`, `SpliceTopLevelFields`, and `VersionCodec` / `CodecRegistry` |
| `ucp.abcubed3.dev/schema/legacy` | Deterministic `VersionCodec` and `RawVersionCodec` adapters (`Codec20260408`, `Codec20260111`) translating down-level `"2026-04-08"` and `"2026-01-11"` UCP wire formats to/from canonical `"2026-08-25"` structs while preserving extensions |
| `ucp.abcubed3.dev/discovery` | SSRF-hardened `/.well-known/ucp` `Fetcher` (256-entry ETag/TTL LRU cache, singleflight, `64`-slot semaphore, `256`-entry `15s` negative cache), `discovery.NewHandler`, IDNA Punycode `VerifyAuthority`, and `ScrubURLForTelemetry` |
| `ucp.abcubed3.dev/negotiate` | Ordered multi-version `IntersectMultiContext` indexed by `CapabilityKey{Name, Version}`, cycle-checked DAG extension resolution, and fail-closed AP2 session locking |
| `ucp.abcubed3.dev/payment` | Completion instrument extraction (`ExtractCompletionInstruments`), terms & split validation (`ResolvePaymentTerms`, `ValidateSplitInstruments`), `payment.authentication` action lookup (`FindAuthenticationActions`), and raw-PAN Luhn rejection (`ContainsRawPAN`, `ValidateRawJSONNoPAN`) |
| `ucp.abcubed3.dev/signing` | RFC 8941 `UCP-Agent` (`ParseUCPAgentWithOptions`, `FormatUCPAgentWithVersion`), RFC 9421 `ecdsa-p256-sha256` request & response signing (`SignResponse`, `NewResponseSigningMiddleware`), RFC 9530 `Content-Digest`, mTLS, and `ValidateP256Signer` (`CachedP256Signer`) |
| `ucp.abcubed3.dev/transport` | Inverted raw-JSON `EnvelopeEngine`, `ServiceWrapper`, capability-split `Handlers` (`CatalogSearch`, `CatalogLookup`, `Location`, `Ask`, `Cart`, `Checkout`, `Order`), `CheckoutWireFinalizer`, `BuildMerchantProfile`, `CheckoutSessionStore` & `IdempotencyStore` SPIs, `HTTPStatusForError`, and `SanitizeMessage` |
| `ucp.abcubed3.dev/transport/rest` | UCP REST `Client` and dynamic route-filtering `http.Handler` (`NewHandlerFromHandlers`, `NewHandlerFromWrapper`) |
| `ucp.abcubed3.dev/transport/mcp` | Official `go-sdk` MCP Streamable HTTP `Client`, `NewHandlerFromHandlers`, `NewServerWithOptions` (`WithOmitDuplicateTextContent`), and `mcp.SessionStore` (`Stateless: true` mode) |
| `ucp.abcubed3.dev/transport/a2a` | UCP Agent2Agent (`A2A` v1.0) transport binding: SSRF-hardened `AgentCard` discovery & publishing (`BuildAgentCard`, `AgentCardHandler`), bidirectional `a2a.ucp.*` / AP2 `DataPart` marshaling, inbound JSON-RPC 2.0 server (`NewHandlerFromWrapper`), and outbound `Client` |
| `ucp.abcubed3.dev/transport/embedded` | UCP Embedded Action Protocol (`ActionHostSession`, `NewActionHostSession`, `HostRouter`, `NewHostRouter`, `HandleFrameContext`, `ReconcileActionOutcome`, `BuildActionCSPFrameSrc`) over JSON-RPC 2.0 `postMessage` frames (`action.ready`, `action.done`, `action.error`) |
| `ucp.abcubed3.dev/transport/proxy` | HTTP, MCP, and `http.Flusher`-preserving SSE reverse-proxy handlers (`NewRESTProxyHandler`, `NewMCPProxyHandler`) |
| `ucp.abcubed3.dev/identity` | UCP `dev.ucp.common.identity_linking` OAuth 2.0 client & server helpers (`CachingTokenSource`, `NewRefreshingTokenSource`, RFC 8414 metadata, RFC 7636 PKCE S256, RFC 7523 `private_key_jwt`, RFC 7009 revocation, RFC 7591 dynamic registration, and Accelerated IdP Chaining) |
| `ucp.abcubed3.dev/permalink` | UCP `dev.ucp.shopping.permalink` deterministic browser intent URL construction (`BuildURL`, `BuildEndpointURL`), parsing (`ParseRequest`), and GET-only storefront redirect handler (`NewRedirectHandler`) |
| `ucp.abcubed3.dev/catalogfeed` | UCP `dev.ucp.shopping.catalog.feed` discovery (`ExtractFeedConfigs`), SSRF-hardened streaming retrieval (`FeedFetcher`), SHA-256 verification, and gzipped JSONL streaming (`StreamJSONL`, `WriteJSONL`) |
| `ucp.abcubed3.dev/ap2bridge` | `WrapCheckoutService`, `WrapEnvelopeHandler`, `SignCheckout` / `SignCheckoutRaw`, `VerifyCompletion`, `AttachReceipts` / `AttachReceiptsRaw`, `VerifyReceipts` / `VerifyReceiptsRaw`, `RedemptionStore` / `RedemptionGuard`, all 7 normative UCP AP2 error codes, and `ucp` ↔ `ap2` converters |
| `ucp.abcubed3.dev/webhooks` | RFC 9421 signed Order Lifecycle `Sender` (`4` attempts) and `NewReceiverHandler` with `DeduplicationStore` |
| `ucp.abcubed3.dev/google` | Google UCP merchant integration SDK (`NewMerchantMux`, `NewGatewayGooglePayHandler` / `NewDirectGooglePayHandler`, `APIKeyMiddleware`, `OrderWebhookClient` & `ValidateOrderWebhook`, canonical error/warning helpers, `ExtractCheckoutRiskSignals`, `VerifyRootCACert` / `NewMTLSConfig`, `ValidateEndpoint`, and `WriteNativeCommerceFeedTSV`) |
| `ucp.abcubed3.dev/cmd/ucp` | Standalone Google UCP merchant CLI (`keygen`, `init`, `serve`, `validate`, `webhook`, `feed`, `mtls`, `version`) |
| `ucp.abcubed3.dev/telemetry` | Zero-dependency `Hook`, `SpanHook`, `PropagationHook`, `EventHook`, `PaymentActionHook` (`StartPaymentAction` / `RecordPaymentAction`), plus built-in `NewSlogHook` (`SlogHook`, `WithSlogDebug`) and `NewMultiHook` (`MultiHook`) |
| `ucp.abcubed3.dev/ucpcheck` | In-memory reference merchant and protocol conformance test suite |

> **Companion ConnectRPC & gRPC module (`ucp.abcubed3.dev/connect`):** For ConnectRPC, gRPC (HTTP/2 TLS and h2c), and gRPC-Web bindings (`connect/ucprpc`, `connect/a2agrpc`), or internal microservice fan-out via `connect/backend` alongside `ucp/transport/proxy`, see [connect/README.md](https://github.com/abcubed3/ucp-ap2-go/blob/main/connect/README.md).

---

## Autonomous Shopping Agent Client (`ucp/agent`)

Build an autonomous UCP + AP2 shopping agent with a single `agent.Client` coordinating discovery, negotiation, signed REST or MCP transport, `ap2.merchant_authorization` verification, Open-to-Closed mandate delegation, and signed receipt verification:

```go
client, err := agent.NewClient(
	agent.WithProfileURL("https://agent.example/.well-known/ucp"),
	agent.WithHTTPSigner("agent-http-k1", p256Signer),
	agent.WithAP2Signer("agent-ap2-k1", ap2Signer),
)
if err != nil {
	return err
}

sess, err := client.Connect(ctx, "https://merchant.example", agent.WithRequireAP2(true))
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
```

For custom retry policies, caching, or non-AP2 flows, compose `discovery.NewFetcher`, `negotiate.IntersectContext`, `rest.NewClient`, and `mcp.NewClient` directly. See [Agent Client Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/agent-client-guide.md) for both the high-level and low-level paths.

---

## Partial-Capability Go Server Setup

Implement only the capability interfaces your merchant offers (`CatalogService`, `LocationService`, `CartService`, `CheckoutService`) inside `transport.Handlers`, derive a matching `/.well-known/ucp` profile with `transport.BuildMerchantProfile`, and mount REST and/or MCP handlers:

```go
handlers := transport.Handlers{
	Checkout: myCheckoutSvc, // omit Catalog, Location, and Cart
}

prof, err := transport.BuildMerchantProfile(
	"https://merchant.example",
	ucp.SpecVersion,
	handlers,
	transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	transport.WithProfileMCPEndpoint("https://merchant.example/mcp"),
	transport.WithProfileSigningKeys(merchantSigningJWK),
)
if err != nil {
	return err
}

wrapper := transport.NewServiceWrapperFromHandlers(
	handlers,
	transport.WithMerchantProfile(prof),
	// For local http://127.0.0.1 / http://localhost dev only:
	// transport.WithAllowInsecureLoopback(true),
)

restHandler := rest.NewHandlerFromWrapper(wrapper, rest.WithBasePath("/ucp"), rest.WithRequireSignatures(true))
mcpHandler := mcp.NewHandlerFromWrapper(wrapper, mcp.WithRequireSignatures(true), mcp.WithOmitDuplicateTextContent(true))
```

Both `rest.NewHandlerFromHandlers` / `rest.NewHandlerFromWrapper` and `mcp.NewHandlerFromHandlers` / `mcp.NewHandlerFromWrapper` inspect `wrapper.SupportedOperations()`:
* Unimplemented REST routes (e.g. `POST /carts`) are never registered (`404`/`405`).
* Unimplemented MCP tools are omitted from `tools/list`.
* `mcp.WithOmitDuplicateTextContent(true)` avoids duplicating large JSON strings in `TextContent` when `StructuredContent` is returned.

See [Merchant Server Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/merchant-server-guide.md) for the full server guide.

---

## Reverse-Proxy Gateway (`ucp/transport/proxy`)

Place `proxy.NewRESTProxyHandler` and `proxy.NewMCPProxyHandler` in front of existing Python, Node.js, Java, or Ruby merchant backends without rewriting them in Go:

```go
wrapperOpts := []transport.WrapperOption{
	transport.WithServerProfiles(prof20261115, prof20260825),
	transport.WithCheckoutSessionStore(redisCheckoutStore),
	transport.WithIdempotencyStore(redisIdempotencyStore),
}

ap2Cfg := ap2bridge.CheckoutMiddlewareConfig{
	MerchantSigner:       kmsSigner,
	MerchantKeyID:        "merch-k1",
	ExpectedMerchantID:   "https://merchant.example",
	ExpectedAudience:     "https://merchant.example",
	CheckoutSessionStore: redisCheckoutStore,
	RedemptionStore:      pgRedemptionStore,
	ResolveTrustAnchors:  resolveBuyerJWK,
	IssueReceipts:        issueReceipts,
}

restProxy, err := proxy.NewRESTProxyHandler(
	"https://backend.internal.example",
	proxy.WithBasePath("/ucp"),
	proxy.WithAllowPrivateNetworks(true), // required when backend.internal.example resolves to a private RFC 1918/VPC IP
	proxy.WithRequireSignatures(true),
	proxy.WithWrapperOptions(wrapperOpts...),
	proxy.WithAP2Config(ap2Cfg),
)

mcpProxy, err := proxy.NewMCPProxyHandler(
	"https://backend.internal.example/mcp",
	proxy.WithAllowPrivateNetworks(true), // required when backend.internal.example resolves to a private RFC 1918/VPC IP
	proxy.WithMCPSessionStore(redisMCPSessionStore),
	proxy.WithRequireSignatures(true),
	proxy.WithWrapperOptions(wrapperOpts...),
	proxy.WithAP2Config(ap2Cfg),
)
```

Key proxy behaviors:
* Verifies inbound RFC 9421 + `Content-Digest` signatures, then strips verified `Signature` and `Signature-Input` headers before forwarding upstream.
* Injects `UCP-Negotiated-Version`, `UCP-Session-Id`, and W3C `traceparent`/`tracestate` headers upstream.
* Splices `"ucp"` and `"ap2"` onto checkout JSON (and MCP `structuredContent` or SSE `data:` frames) while preserving custom upstream JSON fields byte-for-byte, and strips invalidated upstream `Content-Length`, `Content-Digest`, and `ETag` headers.

See [Gateway Proxy Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/gateway-proxy-guide.md) for full proxy deployment details.

---

## UCP / AP2 Bridge (`ucp/ap2bridge`)

Wrap typed Go `CheckoutService` implementations (`ap2bridge.WrapCheckoutService`) or raw `EnvelopeHandler` backends (`ap2bridge.WrapEnvelopeHandler`) with `ap2bridge.CheckoutMiddlewareConfig`:

* Passes non-AP2 checkouts through untouched while rejecting unsolicited `"ap2"` blocks with `ap2bridge.ErrAP2NotNegotiated`.
* Populates `"ucp"` metadata (`vp_formats_supported` / capabilities) and signs `ap2.merchant_authorization` (`SignCheckout` / `SignCheckoutRaw`) on pre-completion turns, persisting a bounded `CheckoutSessionRecord` (`CheckoutHash`, `TotalAmount`, `Currency`, `CompleteInProgress`, `ExpiresAt`) and freezing mutating turns with `409` while `complete_in_progress` is active during `payment.authentication` 3DS Embedded Action challenges.
* On `CompleteCheckout`, verifies nested `ap2.checkout_mandate` + `payment_data.credential.token` or Direct/Autonomous mandates (`VerifyCompletion` using `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path), emits all 7 normative UCP AP2 error codes (`mandate_required`, `agent_missing_key`, `mandate_invalid_signature`, `mandate_expired`, `mandate_scope_mismatch`, `merchant_authorization_invalid`, `merchant_authorization_missing`), acquires an atomic two-phase `RedemptionStore.Reserve` lease (`Commit` on success, `Release` on error), and attaches signed `CheckoutReceipt` & `PaymentReceipt` tokens (`AttachReceipts` / `AttachReceiptsRaw`).
* Exports `ToAP2Money`, `FromAP2Money`, `SigningKeyToJWK`, `JWKToSigningKey`, and `ToAP2PaymentInstrument` converters.

---

## Multi-Version Negotiation (`ucp/negotiate` & `ucp/spec`)

Servers can declare an ordered slice of supported UCP version profiles (most preferred first). `signing.ParseUCPAgentWithOptions` preserves optional `version="YYYY-MM-DD"` members/parameters, and `negotiate.IntersectMultiContext` selects the matching server version while indexing capabilities by `CapabilityKey{Name, Version}`:

```go
session, err := negotiate.IntersectMultiContext(
	ctx,
	[]*discovery.Profile{profile20261115, profile20260825},
	agentProfile,
	negotiate.WithRequestedVersion(agentHeader.Version),
)
```

Raw-JSON requests and responses can be validated against any registered version via `spec.DefaultRegistry().ValidateOperationRequest(version, op, raw)` / `ValidateOperationResponse`, and typed Go handlers can register `schema.VersionCodec` translators in `schema.CodecRegistry`.

By default, `transport.EnvelopeEngine` and `transport.ServiceWrapper` enable `transport.WireValidationStrict` with `spec.DefaultRegistry()`, rejecting invalid inbound requests with `transport.ErrInvalidRequest` (HTTP `400` / MCP `CodeInvalidParams`) and invalid outbound responses with `transport.ErrInvalidResponse` (HTTP `500` / MCP `CodeInternalError`). Use `transport.WithWireValidationMode` for a staged rollout:
* `transport.WireValidationWarnOnly` — allows non-conforming payloads through while emitting `telemetry.WireValidationWarningEvent` (surfaced via `telemetry.RecordWireValidationWarning`, `transport.WithLogger`, `ucpotel`'s `ucp.wire_validation.warnings` metric and span event) and invoking any callback configured with `transport.WithWireValidationWarningHandler`.
* `transport.WireValidationRequestOnly` — rejects invalid inbound requests while skipping outbound response validation.
* `transport.WireValidationStrict` *(default)* — enforces schema validation in both directions.
* `transport.WireValidationDisabled` (or `transport.WithSpecRegistry(nil)`) — disables wire schema validation.

See [ucp/example_test.go](example_test.go) for runnable GoDoc examples across all of these APIs.

---

## Structured Logging (`log/slog`)

All server wrappers, outbound clients, and reverse-proxy handlers accept `WithLogger(*slog.Logger)` and `WithDebugLogging(bool)` across `ucp.abcubed3.dev/transport`, `ucp.abcubed3.dev/transport/rest`, `ucp.abcubed3.dev/transport/mcp`, `ucp.abcubed3.dev/transport/a2a`, and `ucp.abcubed3.dev/transport/proxy`. Each option attaches a `telemetry.NewSlogHook` and automatically composes with `WithTelemetryHook` via `telemetry.NewMultiHook`, so structured logs and OpenTelemetry hooks both receive every event without custom wrapper code.

---

## Google UCP Merchant Integration (`ucp/google` & `ucp` CLI)

For merchants integrating with Google UCP (Native Checkout in AI Mode / Gemini and Universal Cart handoff), `ucp/google` provides single-constructor server wiring (`google.NewMerchantMux`), `com.google.pay` payment handler builders, canonical HTTP `200 OK` error/warning helpers, risk signal extraction, Google UCP Root CA mTLS helpers, signed Order Lifecycle webhook delivery, and Merchant Center `native_commerce` supplemental feed TSV tools.

Install the companion `ucp` CLI to scaffold profiles, run a local sandbox server, validate endpoints, test webhooks, generate feeds, and verify Google's Root CA:

```sh
go install ucp.abcubed3.dev/cmd/ucp@latest
```

See [Google UCP Integration Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/google-ucp-integration.md) for the complete CLI and SDK guide.

---

## Security & Benchmarks

Key security hardening guarantees across `ucp` (see [SECURITY.md](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md)):
* **Strict JSON decoding (`encoding/json/v2`):** Rejects duplicate keys and case-insensitive collisions across `schema`, `spec`, `payment`, `webhooks`, `transport/mcp`, `transport/a2a`, and `transport/proxy` (including case-folding duplicate JSON-RPC protocol keys).
* **SSRF & decompression bounds:** Preserves `SSRFDialControl` even for `http.DefaultTransport.Clone()` custom clients and enforces bounded gzip decompression in `catalogfeed`.
* **AP2 fail-closed verification:** Enforces unconditional payment amount binding, `ExpectedSKUs` verification, and rejects unverified raw JSON / `~` mandate chains when `CredentialProviderPublicKey` is configured.
* **Transport & session isolation:** Validates resource and idempotency IDs, binds MCP/A2A sessions to authenticated owners (including `sub:<iss>|<sub>`), pins descriptor-configured `embedded.HostRouter` lifecycle state to `defaultSessionID`, strips spoofable forwarding/identity headers in `transport/proxy`, and sets `X-Content-Type-Options: nosniff` on error responses.

Run all UCP benchmarks:

```sh
(cd ucp && GOWORK=off go test -run=^$ -bench=. -benchmem ./...)
```

---

## Links

- [Repository](https://github.com/abcubed3/ucp-ap2-go)
- [Interactive Go ADK Samples (UCP Deal Hunter)](https://github.com/abcubed3/ucp-ap2-go/blob/main/samples/README.md)
- [ConnectRPC & gRPC Module (`ucp.abcubed3.dev/connect`)](https://github.com/abcubed3/ucp-ap2-go/blob/main/connect/README.md)
- [Agent Client Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/agent-client-guide.md)
- [Merchant Server Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/merchant-server-guide.md)
- [Google UCP Integration Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/google-ucp-integration.md)
- [Gateway Proxy Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/gateway-proxy-guide.md)
- [Changelog](https://github.com/abcubed3/ucp-ap2-go/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md)
- [Issue Tracker](https://github.com/abcubed3/ucp-ap2-go/issues)
