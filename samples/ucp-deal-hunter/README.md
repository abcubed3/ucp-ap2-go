# UCP Multi-Merchant Deal Hunter (Option 2)

Interactive **UCP `2026-08-25` + AP2 `v0.2`** demo powered by **Google ADK for Go** (`google.golang.org/adk/v2`). A single shopping agent discovers, negotiates, compares, and executes split checkouts across **3 live loopback HTTP merchants** using 3 distinct transports:

1. **Roast & Ritual** — **MCP Streamable HTTP** (`ucp/transport/mcp`, Discounts `BREW15` -15% + Loyalty `GOLD` -5%)
2. **Apex Coffee Gear** — **A2A v1.0 JSON-RPC 2.0** (`ucp/transport/a2a`, Agent Card discovery)
3. **Heritage Roasters** — **Legacy REST behind `ucp/transport/proxy`** (`proxy.NewRESTProxyHandler` with `proxy.WithBasePath("/ucp")`)

All outbound calls are signed with ECDSA P-256 RFC 9421 HTTP Message Signatures, and each merchant emits signed `order.created` webhooks back to the agent's `ucp/webhooks.NewReceiverHandler`.

## Run Locally

```sh
cd samples
GOWORK=off go run ./ucp-deal-hunter
# Open http://127.0.0.1:8092
```

Pass `-mock-llm` to stay in offline deterministic mode when `GEMINI_API_KEY` is set, or run via `task sample:ucp`.

## What to Try

1. **Discover 3 Merchants**: Fetches `/.well-known/ucp` (plus A2A Agent Card) and runs `negotiate.IntersectMultiContext`.
2. **Compare Deals**: Queries MCP, A2A, and Reverse-Proxy REST concurrently and shows split-cart savings (`$140.70` vs `$147.20` single-store, saving `$6.50` across all 3 transports).
3. **Execute Split Checkout**: Completes real checkouts on each winning merchant, mints signed Checkout/Payment receipts, and verifies 3 inbound RFC 9421 order webhooks.
4. **Test Tight Budget ($100)**: Caps the shared Credential Provider cumulative budget so excess merchant legs are blocked before overspending.

## Embedding in `sites/ucp`

Once deployed (e.g. to Cloud Run honoring `PORT`):

```html
<iframe
  id="ucp-deal-hunter-frame"
  src="https://<your-cloud-run-url>/?embed=1"
  title="UCP Deal Hunter Interactive Demo"
  style="width:100%;min-height:780px;border:0;border-radius:6px;"
  loading="lazy"
></iframe>
<script>
  window.addEventListener("message", (ev) => {
    if (ev.data?.type === "ucp-ap2-demo-resize" && ev.data.sample === "ucp-deal-hunter") {
      document.getElementById("ucp-deal-hunter-frame").style.height = ev.data.height + "px";
    }
  });
</script>
```
