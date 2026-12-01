# Gateway & Reverse-Proxy Guide (`ucp/transport/proxy`)

`ucp/transport/proxy` lets you deploy a Go UCP + AP2 edge gateway or sidecar in front of existing **Python, Node.js, Java, Ruby, or other non-Go merchant backends** over **REST HTTP**, **MCP Streamable HTTP**, and **Server-Sent Events (SSE)**—without rewriting business logic in Go or losing custom merchant JSON fields.

---

## 1. How the Proxy Works

Both `proxy.NewRESTProxyHandler(upstreamURL, opts...)` and `proxy.NewMCPProxyHandler(upstreamURL, opts...)` sit atop `transport.EnvelopeEngine` and `ap2bridge.WrapEnvelopeHandler`:

1. **Inbound Extraction & Verification:**
   * Extracts W3C `traceparent`/`tracestate` via `telemetry.ExtractHTTP` (and MCP `params._meta` via `telemetry.ExtractMeta`).
   * Resolves the caller's `UCP-Agent` profile once (cached in `discovery.Fetcher` and reused via `ctx`), verifies RFC 9421 `ecdsa-p256-sha256` signatures and RFC 9530 `Content-Digest` headers (when `WithRequireSignatures(true)` or `WithVerifySignatures(...)` is enabled), and validates body size (`WithMaxBodyBytes`, default `1 MiB`).
   * On MCP `POST /mcp`, enforces `Mcp-Session-Id` ownership via `mcp.SessionStore` (unless disabled) and normalizes signature/body rejections into JSON-RPC 2.0 envelopes.
2. **Pre-Forward Protocol & AP2 Enforcement:**
   * Negotiates the UCP spec version (`WithServerProfiles` / `WithMerchantProfileResolver`) and capabilities (`negotiate.IntersectMultiContext`).
   * Enforces fail-closed AP2 session locks (`CheckoutSessionStore.Get` + `CheckoutStateResolver`) and idempotency leases (`IdempotencyStore.Acquire` hashed via `ap2/jcs`).
   * On `CompleteCheckout` for AP2-locked sessions, `ap2bridge.WrapEnvelopeHandler` verifies the Direct or Autonomous mandate chain *before* calling the upstream backend using the fast-path `ExpectedCheckoutDigest` + `ExpectedTotal` stored in `CheckoutSessionStore` (requiring zero extra upstream `GET`), then acquires an atomic `RedemptionStore.Reserve` lease (`Commit` on upstream `2xx`, `Release` on error/decline/`>=400`).
3. **Upstream Forwarding:**
   * Rejects HTTP `3xx` redirects (`discovery.ErrRedirectBlocked`) and enforces `discovery.SSRFDialControl` on upstream sockets (unless `WithAllowInsecureLoopback(true)` for trusted loopback sidecars or `WithAllowPrivateNetworks(true)` for test harnesses).
   * Supports `WithRoundTripper` or custom `WithHTTPClient` (preserving SSRF/redirect controls).
4. **Raw JSON Splicing & SSE Streaming:**
   * For checkout JSON responses (`CreateCheckout`, `GetCheckout`, `UpdateCheckout`, `CompleteCheckout`) and MCP `tools/call` `structuredContent` / JSON `text` payloads, splices top-level `"ucp"` and `"ap2"` (`ap2.merchant_authorization` via `ap2bridge.SignCheckoutRaw`, or receipts via `ap2bridge.AttachReceiptsRaw`), scrubs recoverable decline `messages`, and preserves all custom merchant keys byte-for-byte.
   * For `text/event-stream` SSE responses (`GET /mcp` or streaming `POST /mcp`), flushes headers immediately and transforms/streams frames line-by-line via `http.Flusher` without buffering the whole stream in memory.

---

## 2. Header Stripping & Injection Contract

Because the proxy validates inbound signatures and mutates checkout response payloads (adding `"ucp"` and `"ap2"`), it strictly transforms HTTP headers in both directions:

### Inbound → Upstream Request Headers

| Header | Behavior | Reason |
| --- | --- | --- |
| `Signature`, `Signature-Input` | **Stripped** when verified by the proxy | Prevents an upstream backend from failing if it re-checks signatures after path/body/header transformations, and indicates edge termination. |
| `Host`, `Content-Length`, hop-by-hop headers (`Connection`, `Proxy-Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Te`, `Trailer`, `Trailers`, `Transfer-Encoding`, `Upgrade`) | **Stripped** / recomputed from forwarded request | RFC 9110 hop-by-hop hygiene and accurate upstream framing. |
| `UCP-Negotiated-Version` | **Injected** (`env.SpecVersion`) | Tells the non-Go backend which UCP date version was negotiated for this turn. |
| `UCP-Session-Id` | **Injected** (resolved session/checkout ID) | Provides the negotiated UCP session identifier to upstream handlers. |
| `traceparent`, `tracestate` | **Injected** via `telemetry.InjectHTTP` | Propagates active OpenTelemetry span context to the upstream service. |

### Upstream Response → Client Response Headers

| Header | Behavior | Reason |
| --- | --- | --- |
| `Content-Length`, `Content-Digest`, `ETag` | **Stripped** whenever checkout JSON, MCP checkout tool results, recoverable declines, or SSE streams are modified/re-framed | Splicing `"ucp"` / `"ap2"` or sanitizing `messages` changes the response byte representation, invalidating upstream digests, lengths, and strong ETags. |
| Hop-by-hop headers | **Stripped** | Standard HTTP proxy semantics. |

---

## 3. Deploying REST, MCP, and SSE Proxy Handlers

### Subpath Mounting (`WithBasePath`)

If your gateway mounts UCP REST routes under a prefix such as `/ucp` (or `/tenants/{id}/ucp`), configure `proxy.WithBasePath("/ucp")` instead of wrapping with `http.StripPrefix` outside the proxy. The proxy verifies inbound RFC 9421 signatures against the **original** request URL path *before* stripping `BasePath` for route matching or upstream forwarding.

### Loopback Sidecar vs. Production TLS

* **Sidecar on the same pod (`http://127.0.0.1:9000`):** Pass `proxy.WithAllowInsecureLoopback(true)` so the proxy can reach `http://localhost`, `http://127.0.0.1`, or `http://[::1]` without TLS while still blocking RFC 1918 and cloud metadata IPs (`169.254.169.254`). Never combine `WithAllowInsecureLoopback(true)` with untrusted `UCP-Agent` URLs pointing to unrelated local host ports; see [../SECURITY.md](../SECURITY.md).
* **Remote upstream (`https://...`):** Omit both `WithAllowInsecureLoopback` and `WithAllowPrivateNetworks` (default fail-closed HTTPS + global-unicast IP enforcement).

### SSE Streaming Notes (`NewMCPProxyHandler`)

* `POST /mcp` checkout tool calls returning `Content-Type: text/event-stream` parse SSE events incrementally: non-JSON-RPC progress frames and `[DONE]` markers flush immediately via `http.Flusher`, checkout tool result frames undergo `"ucp"`/`"ap2"` splicing and AP2 validation/receipt attachment, and subsequent SSE frames continue draining and splicing `"ucp"` metadata.
* `GET /mcp` SSE streams validate inbound signatures and `Mcp-Session-Id` ownership up front, then stream frames unbuffered (`streamBodyWithFlusher`).
* `DELETE /mcp` terminates locally in `mcpProxy` via `mcp.SessionStore.Delete`, returning `204 No Content` (or `404`/`401` on unknown/mismatched owner) without relying on in-process session state.

---

## 4. Multi-Replica Gateway Wiring Example

For horizontally scaled gateway replicas behind a load balancer, replace all five in-memory default stores with shared atomic backends (Redis/PostgreSQL/Spanner—see [state-stores.md](state-stores.md) for exact invariants):

```go
package main

import (
	"context"
	"crypto"
	"net/http"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
)

func NewGatewayMux(
	upstreamREST string,
	upstreamMCP string,
	profiles []*discovery.Profile,
	merchantID string,
	ap2Signer crypto.Signer,
	sessionStore transport.CheckoutSessionStore,
	idemStore transport.IdempotencyStore,
	redemptionStore ap2bridge.RedemptionStore,
	mcpSessionStore mcp.SessionStore,
	stateResolver transport.CheckoutStateResolver,
	resolveTrustAnchors func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error),
	issueReceipts func(context.Context, []byte, *verify.VerifiedSummary) (string, string, error),
	ucpHook telemetry.Hook,
	verifyOpts verify.VerifyOptions,
) (http.Handler, error) {
	wrapperOpts := []transport.WrapperOption{
		transport.WithServerProfiles(profiles...),
		transport.WithMerchantURL(merchantID),
		transport.WithSpecRegistry(spec.DefaultRegistry()),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithIdempotencyStore(idemStore),
		transport.WithCheckoutStateResolver(stateResolver),
		transport.WithTelemetryHook(ucpHook),
	}

	ap2Cfg := ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       ap2Signer,
		MerchantKeyID:        "merch-k1",
		ExpectedMerchantID:   merchantID,
		ExpectedAudience:     merchantID,
		CheckoutSessionStore: sessionStore,
		RedemptionStore:      redemptionStore,
		ResolveTrustAnchors:  resolveTrustAnchors,
		IssueReceipts:        issueReceipts,
		LeaseTTL:             30 * time.Second,
		VerifyOptions:        verifyOpts,
		Telemetry:            ucpHook,
	}

	restHandler, err := proxy.NewRESTProxyHandler(
		upstreamREST,
		proxy.WithBasePath("/ucp"),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(wrapperOpts...),
		proxy.WithAP2Config(ap2Cfg),
	)
	if err != nil {
		return nil, err
	}

	mcpHandler, err := proxy.NewMCPProxyHandler(
		upstreamMCP,
		proxy.WithRequireSignatures(true),
		proxy.WithMCPSessionStore(mcpSessionStore),
		proxy.WithSessionTimeout(30*time.Minute),
		proxy.WithWrapperOptions(wrapperOpts...),
		proxy.WithAP2Config(ap2Cfg),
	)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/ucp/", restHandler)
	mux.Handle("/mcp", mcpHandler)
	// Also serve /.well-known/ucp (advertising profiles) and webhooks receiver as needed.
	_ = ap2otel.SpanVerifyChain
	_ = ucpotel.SpanTransportCall
	return mux, nil
}
```

### Multi-Replica Invariants Checklist

* **Share `CheckoutSessionStore` between `WrapperOptions` and `AP2Config`:** `buildResolvedProxy` ensures the `EnvelopeEngine` and `ap2bridge.WrapEnvelopeHandler` use the same `CheckoutSessionStore` instance so `Pod A` writes `{AP2Locked: true, CheckoutHash, TotalAmount, Currency, ExpiresAt}` on `CreateCheckout` and `Pod B` reads it on `CompleteCheckout`.
* **Wire `CheckoutStateResolver` if sessions can outlive cache TTL:** If `CheckoutSessionStore.Get` misses on `UpdateCheckout` or `CompleteCheckout`, `EnvelopeEngine` consults `CheckoutStateResolver` before failing closed with `negotiate.ErrAP2SessionStateUnknown`.
* **Use `WithMerchantProfileResolver` for multi-tenant gateways:** Dynamically select per-tenant `[]*discovery.Profile` and canonical `merchantID` from inbound headers or hostnames on every request.
* **Preserve `WithOmitDuplicateTextContent` / `WithMaxResponseBytes`:** JSON proxy responses are bounded by `WithMaxResponseBytes` (default `4 MiB`); SSE responses stream without full-stream buffering.
