# UCP for Go marketing site

A dependency-free static landing page. Serve it from the repository root with:

```sh
python3 -m http.server 8000
```

From the `sites` directory, open <http://localhost:8000/ucp/>.

Production host: <https://ucp-abcubed3dev.web.app/>

This page describes the UCP Go SDK and its separate OpenTelemetry adapters. The install panel switches between the two modules; the mobile navigation and command copy control use plain JavaScript.

## In-Browser WASM Demo

Run `task site:wasm` (or `./scripts/build-sites-wasm.sh`) to build the lean `ucp-deal-hunter.wasm` bundle into `sites/ucp/demo/` and open <http://localhost:8000/ucp/demo/> (or click **Launch UCP Deal Hunter** on the landing page). Built `.wasm` and `wasm_exec.js` artifacts are gitignored and rebuilt automatically in `.github/workflows/static.yml`.

## WebMCP

`webmcp.js` registers 6 UCP tools via `document.modelContext` (falling back to `navigator.modelContext` for early preview builds) when supported by the browser, and no-ops otherwise: `ucp_get_sdk_overview`, `ucp_list_packages`, `ucp_get_protocol_flow`, `ucp_select_install_module`, `ucp_copy_install_command`, and `ucp_navigate_section`.
