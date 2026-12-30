# UCP for Go marketing site

A dependency-free static landing page. Serve it from the repository root with:

```sh
python3 -m http.server 8000
```

From the `sites` directory, open <http://localhost:8000/ucp/>.

Production host: <https://ucp-abcubed3dev.web.app/>

This page describes the UCP Go SDK and its separate OpenTelemetry adapters. The install panel switches between the two modules; the mobile navigation and command copy control use plain JavaScript.

## WebMCP

`webmcp.js` registers 6 UCP tools via `document.modelContext` (falling back to `navigator.modelContext` for early preview builds) when supported by the browser, and no-ops otherwise: `ucp_get_sdk_overview`, `ucp_list_packages`, `ucp_get_protocol_flow`, `ucp_select_install_module`, `ucp_copy_install_command`, and `ucp_navigate_section`.
