# Interactive Go ADK Samples for `ucp-ap2-go`

Standalone, unpublished Go module (`samples/go.mod`) showcasing **AP2 `v0.2`** and **UCP `2026-08-25`** driven by **Google ADK for Go (`google.golang.org/adk/v2`)**.

> This module is intentionally excluded from `go.work` and release tagging so the published SDK modules (`ap2`, `ucp`, `otel/ap2`, `otel/ucp`, `connect`) remain lightweight and unaffected by ADK/Gemini dependencies.

## Included Samples

| Sample | Folder | Default URL | Marketing Site Target | Highlights |
| --- | --- | --- | --- | --- |
| **AP2 Mission Control** | [`ap2-mission-control/`](./ap2-mission-control/) | `http://127.0.0.1:8091` | `sites/ap2` | 4-role AP2 v0.2 + UCP studio, OpenID4VP (`com.emvco.dpc`) delegation, selective-disclosure Privacy Diff, live Chaos switches (Over-Budget, Price Tamper, OTP Step-Up, Replay Attack), and one-click 5-step `verify.VerifyDispute` audit. |
| **UCP Deal Hunter** | [`ucp-deal-hunter/`](./ucp-deal-hunter/) | `http://127.0.0.1:8092` | `sites/ucp` | Multi-merchant ADK agent discovering and negotiating across 3 live HTTP UCP `2026-08-25` merchants over **MCP**, **A2A v1.0**, and **Reverse-Proxy REST**, comparing `BREW15` / `GOLD` deals, and running split checkouts with shared Credential Provider budget + RFC 9421 order webhooks. |

## Quick Start

Both samples work **out of the box with zero API keys** using a deterministic mock `model.LLM` that drives the real ADK-Go `runner.Run` + `functiontool` loops. Set `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) to switch seamlessly to live Gemini.

```sh
# Option 1 — AP2 Mission Control
task sample:ap2
# or: (cd samples && GOWORK=off go run ./ap2-mission-control)

# Option 2 — UCP Multi-Merchant Deal Hunter
task sample:ucp
# or: (cd samples && GOWORK=off go run ./ucp-deal-hunter)

# Force deterministic mock mode even when GEMINI_API_KEY is set
(cd samples && GOWORK=off go run ./ap2-mission-control -mock-llm)

# Run all sample tests (-race) and linting
task check:samples
```

## In-Browser WebAssembly Builds (`sites/ap2` & `sites/ucp`)

Both samples compile to lean, server-free `js/wasm` bundles (excluding `google.golang.org/adk/v2` and `net.Listen` via `//go:build !js` / `//go:build js && wasm`) and are embedded directly into the marketing sites under `/demo/`:

```sh
task site:wasm
# or: ./scripts/build-sites-wasm.sh
```

- `sites/ap2/demo/ap2-mission-control.wasm` runs all 4 AP2 v0.2 roles in-browser.
- `sites/ucp/demo/ucp-deal-hunter.wasm` runs all 3 UCP `2026-08-25` merchants (MCP, A2A v1.0, Reverse-Proxy REST) and RFC 9421 webhooks in-browser over `demo.InMemRouter`.

## Shared Flags & Environment Variables

| Flag / Env | Default | Purpose |
| --- | --- | --- |
| `-addr` / `PORT` | `127.0.0.1:8091` / `8092` | Listen address (`PORT` overrides default for Cloud Run). |
| `-mock-llm` | `false` | Force offline deterministic mock ADK model. |
| `-model` | `gemini-3.8-flash` | Gemini model name when `GEMINI_API_KEY` or `GOOGLE_API_KEY` is set. |
| `-allow-origin` | `""` | Extra comma-separated CORS origins (allows `https://ap2.abcubed3.dev`, `https://ucp.abcubed3.dev`, and `localhost`/`127.0.0.1` by default). |

## Embedding in Marketing Sites (`sites/ap2` & `sites/ucp`)

Both web UIs are styled with their target marketing site's design tokens and support:
- **`?embed=1`** — hides the standalone header bar and posts `{ type: "ucp-ap2-demo-resize", sample, height }` to `window.parent` via `postMessage` for auto-sizing iframes.
- **`?api=<backend-origin>`** — points all `fetch()` and `EventSource` SSE calls to a deployed Cloud Run backend when the static UI is hosted separately.
