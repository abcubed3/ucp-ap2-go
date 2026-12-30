# AP2 marketing site

A dependency-free static landing page. Serve it from the repository root with:

```sh
python3 -m http.server 8000
```

From the `sites` directory, open <http://localhost:8000/ap2/>.

Firebase host: <https://ucp-abcubed3dev.web.app/>

This site is strictly for AP2 v0.2.

## WebMCP

`webmcp.js` registers 6 AP2 tools via `document.modelContext` (falling back to `navigator.modelContext` for early preview builds) when supported by the browser, and no-ops otherwise: `ap2_get_sdk_overview`, `ap2_list_packages`, `ap2_get_protocol_flow`, `ap2_get_install_command`, `ap2_copy_install_command`, and `ap2_navigate_section`.
