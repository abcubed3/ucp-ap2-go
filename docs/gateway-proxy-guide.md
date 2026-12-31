# Reverse-Proxy Gateway Guide

Use `ucp/transport/proxy` when your merchant backend is written in **Python, Node.js, Java, Ruby, or another non-Go language** and you want a Go edge gateway or sidecar to handle UCP and AP2 without rewriting your backend.

> **Internal ConnectRPC / gRPC microservice fan-out (`ucp.abcubed3.dev/connect`):** When your edge gateway routes to split internal Go or gRPC/ConnectRPC microservices (such as separate Catalog and Checkout services) rather than legacy HTTP/MCP upstreams, pair `ucp/transport/proxy` with or use `connect/backend` from [`ucp.abcubed3.dev/connect`](../connect/README.md) (`backend.NewServer` + `backend.NewHandlers` / `backend.NewEnvelopeHandler`). Try it locally with `(cd examples && GOWORK=off go run ./ucp-connect-quickstart)`.

---

## What the gateway handles for you

* **Request verification & discovery:** Verifies inbound RFC 9421 signatures and `Content-Digest` headers, fetches and caches caller `UCP-Agent` profiles, and enforces request size limits.
* **Protocol rules:** Negotiates UCP versions and capabilities, enforces idempotency keys, and prevents AP2 downgrade attacks across turns.
* **AP2 signing & mandate checks:** Signs `ap2.merchant_authorization` on checkout responses, verifies Direct or Autonomous `dSD-JWT` mandates (including nested `ap2.checkout_mandate` + `payment_data.credential.token` and `vp_formats_supported`) before forwarding `CompleteCheckout`, enforces all 7 normative UCP AP2 error codes, tracks `complete_in_progress` 409 freezes during `payment.authentication` 3DS Embedded Action challenges, and attaches signed `CheckoutReceipt` & `PaymentReceipt` tokens.
* **Custom JSON & live SSE:** Preserves your backend's custom checkout JSON fields byte-for-byte and streams MCP `text/event-stream` responses live without buffering the full stream in memory.

---

## Try the runnable gateway example

To test a full UCP + AP2 reverse-proxy gateway locally with zero boilerplate, run `examples/ucp-reverse-proxy` in front of `examples/ucp-merchant-server -require-sigs=false` (add `-three-ds` to `ucp-agent-checkout` to exercise a `payment.authentication` 3DS Embedded Action challenge through the proxy):

```sh
# Terminal 1 — upstream REST + MCP backend (signatures handled by the proxy)
(cd examples && go run ./ucp-merchant-server -addr 127.0.0.1:8080 -base-url http://127.0.0.1:8081 -require-sigs=false)

# Terminal 2 — UCP + AP2 reverse-proxy gateway (serves /.well-known/ucp, /ucp/*, /mcp)
(cd examples && go run ./ucp-reverse-proxy -addr 127.0.0.1:8081 -upstream http://127.0.0.1:8080)

# Terminal 3 — autonomous AP2 shopping agent targeting the gateway
(cd examples && go run ./ucp-agent-checkout -merchant http://127.0.0.1:8081)
```

To terminate ephemeral localhost TLS on the gateway, pass `-tls -tls-cert-out /tmp/ucp-proxy.pem` to `ucp-reverse-proxy` (and `-base-url https://127.0.0.1:8081` to the upstream merchant), then target it with `ucp-agent-checkout -merchant https://127.0.0.1:8081 -ca-cert /tmp/ucp-proxy.pem`.

---

## Step 1: Proxy a REST backend

Point `proxy.NewRESTProxyHandler` at your upstream backend URL:

```go
wrapperOpts := []transport.WrapperOption{
	transport.WithServerProfiles(prof),
	transport.WithMerchantURL("https://merchant.example"),
	transport.WithCheckoutSessionStore(sessionStore),
	transport.WithIdempotencyStore(idemStore),
}

ap2Cfg := ap2bridge.CheckoutMiddlewareConfig{
	MerchantSigner:      ap2Signer,
	MerchantKeyID:       "merch-k1",
	ExpectedMerchantID:  "https://merchant.example",
	ExpectedAudience:    "https://merchant.example",
	RedemptionStore:     redemptionStore,
	ResolveTrustAnchors: resolveBuyerJWK,
	IssueReceipts:       issueReceipts,
}

restProxy, err := proxy.NewRESTProxyHandler(
	"https://backend.internal.example",
	proxy.WithBasePath("/ucp"),
	proxy.WithAllowPrivateNetworks(true), // required when backend.internal.example resolves to a private RFC 1918/VPC IP
	proxy.WithRequireSignatures(true),
	proxy.WithLogger(slog.Default()),
	// proxy.WithDebugLogging(true), // optional verbose slog lifecycle metadata
	proxy.WithWrapperOptions(wrapperOpts...),
	proxy.WithAP2Config(ap2Cfg), // omit if not using AP2 mandates
)
```

Pass `proxy.WithLogger` and `proxy.WithDebugLogging` on `proxy.NewRESTProxyHandler` or `proxy.NewMCPProxyHandler` to emit structured `log/slog` diagnostics (automatically composed with any `transport.WithTelemetryHook` via `telemetry.NewMultiHook`).

---

## Step 2: Proxy an MCP backend (including SSE)

Point `proxy.NewMCPProxyHandler` at your upstream MCP endpoint:

```go
mcpProxy, err := proxy.NewMCPProxyHandler(
	"https://backend.internal.example/mcp",
	proxy.WithAllowPrivateNetworks(true), // required when backend.internal.example resolves to a private RFC 1918/VPC IP
	proxy.WithRequireSignatures(true),
	proxy.WithMCPSessionStore(mcpSessionStore),
	proxy.WithSessionTimeout(30*time.Minute),
	proxy.WithWrapperOptions(wrapperOpts...),
	proxy.WithAP2Config(ap2Cfg),
)

discoveryHandler, err := transport.NewDiscoveryHandler(discovery.HandlerConfig{
	Profile: prof,
})
if err != nil {
	return err
}

mux := http.NewServeMux()
mux.Handle(discovery.WellKnownPath, discoveryHandler)
mux.Handle("/ucp/", restProxy)
mux.Handle("/mcp", mcpProxy)
```

When your upstream MCP server responds with `Content-Type: text/event-stream`, the proxy flushes progress frames immediately, splices `"ucp"` and `"ap2"` fields onto checkout tool results, and handles `DELETE /mcp` session termination directly using `mcp.SessionStore`.

---

## Headers your backend should expect

Because the gateway terminates UCP signatures at the edge and adds `"ucp"` / `"ap2"` fields to checkout payloads, it updates headers in both directions:

| Direction | Header | Behavior | Why |
| --- | --- | --- | --- |
| **Both** | `Request-Id` | **Resolved / generated, echoed & forwarded** | Resolves an inbound `Request-Id` or generates one at the edge, echoes it to callers, and forwards it upstream for end-to-end request correlation. |
| **To backend** | `UCP-Negotiated-Version` | **Added** | Tells your backend which UCP date version applies to this request. |
| **To backend** | `UCP-Session-Id` | **Added** | Identifies the negotiated UCP session/checkout. |
| **To backend** | `traceparent`, `tracestate` | **Added** | Propagates OpenTelemetry trace context when configured. |
| **To backend** | `Signature`, `Signature-Input` | **Removed** (when verified) | Prevents your backend from failing signature checks after edge header/path handling. |
| **To caller** | `Content-Length`, `Content-Digest`, `ETag` | **Removed** (when body modified) | Splicing `"ucp"`/`"ap2"` or scrubbing error messages changes the response bytes. |

---

## Deployment checklist

* **Mount under a path prefix with `proxy.WithBasePath`:** Use `proxy.WithBasePath("/ucp")` instead of `http.StripPrefix` so inbound signatures are verified against the original URL path.
* **Private RFC 1918 upstreams & local pod sidecars:** By default, the gateway requires `https://` and blocks private/loopback IPs (`SSRFDialControl`). For a trusted static HTTPS backend on a private RFC 1918 / VPC network (such as `https://backend.internal.example`), pass `proxy.WithAllowPrivateNetworks(true)`—this applies only to the proxy's upstream client, while caller `UCP-Agent` profile discovery remains protected by `SSRFDialControl`. For a plain HTTP sidecar on the same host (such as `http://127.0.0.1:9000`), pass `proxy.WithAllowInsecureLoopback(true)` only when `UCP-Agent` URLs are trusted or controlled (see [SECURITY.md](../SECURITY.md)).
* **Multi-tenant gateways:** Pass `transport.WithMerchantProfileResolver(...)` inside `proxy.WithWrapperOptions(...)` to select profiles and merchant IDs dynamically per request. `EnvelopeEngine` normalizes the resolved `merchantID` and propagates it via `transport.CallContext.MerchantID`, so AP2 middleware (`ap2bridge`) automatically inherits the per-request merchant key for isolated `CheckoutSessionStore` reads, writes, and deletes without duplicating `ExpectedMerchantID` or `TenantID` per tenant.
* **Running multiple replicas:** Configure `transport.WithCheckoutSessionStore(...)` once in `proxy.WithWrapperOptions(...)` (the proxy automatically shares it with `ap2bridge`), and plug in shared atomic backends for all five stores—see [Scaling & State Stores](state-stores.md).

---

## Wire validation & staged rollout

By default, the gateway's `EnvelopeEngine` runs in `transport.WireValidationStrict` mode against `spec.DefaultRegistry()`, validating both inbound requests and outbound upstream responses:

* Invalid inbound requests are rejected with `transport.ErrInvalidRequest` (**HTTP 400** on REST / proxy, `CodeInvalidParams` on MCP).
* Invalid outbound responses are rejected with `transport.ErrInvalidResponse` (**HTTP 500** on REST / proxy, `CodeInternalError` on MCP).

When onboarding an existing non-Go backend, roll out strict validation in stages via `transport.WithWireValidationMode` inside `proxy.WithWrapperOptions(...)`:

1. **`transport.WireValidationWarnOnly`** — validates requests and responses without rejecting traffic, emitting `telemetry.WireValidationWarningEvent` (logged at `WARN` by `transport.WithLogger`, recorded as the `ucp.wire_validation.warnings` counter and span event by `ucpotel.NewHook`) and invoking any `transport.WithWireValidationWarningHandler` callback.
2. **`transport.WireValidationRequestOnly`** — rejects invalid inbound requests (`400`) while skipping outbound response validation as you fix backend payloads.
3. **`transport.WireValidationStrict`** *(default)* — enforces schema validation in both directions.

To explicitly opt out of wire schema validation, pass `transport.WithWireValidationMode(transport.WireValidationDisabled)` or `transport.WithSpecRegistry(nil)`.

```go
wrapperOpts := []transport.WrapperOption{
	transport.WithServerProfiles(prof),
	transport.WithMerchantURL("https://merchant.example"),
	transport.WithWireValidationMode(transport.WireValidationWarnOnly),
	transport.WithWireValidationWarningHandler(func(ctx context.Context, ev telemetry.WireValidationWarningEvent) {
		slog.WarnContext(ctx, "ucp wire validation drift",
			"transport", ev.Transport,
			"operation", ev.Operation,
			"direction", ev.Direction,
			"spec_version", ev.SpecVersion,
			"err", ev.Err,
		)
	}),
}
```
