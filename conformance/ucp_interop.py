#!/usr/bin/env python3
"""RFC 9421 + MCP signed-request interop tool for UCP 2026-08-25.

Upstream Universal-Commerce-Protocol/conformance (pytest/ucp-conformance) and
Universal-Commerce-Protocol/samples (Flower Shop FastAPI server) exercise the
protocol lifecycle and schema conformance, while upstream conformance does not
yet sign requests with RFC 9421 ecdsa-p256-sha256 + UCP-Agent. This tool
complements them with signed-request cryptographic interop checks:

Subcommands:
  server --port <port> --spec-dir <dir>
      Validates pinned upstream UCP 2026-08-25 schemas/services in --spec-dir,
      then serves a minimal RFC 9421 + MCP signed-request verifier for Go
      clients and proxies.

  client
      Exercises RFC 9421 ecdsa-p256-sha256 + RFC 9530 Content-Digest + UCP-Agent
      signed requests against Go ucpcheck.Server and ucp/transport/proxy across:
        - Discovery (/.well-known/ucp)
        - Direct & Proxied REST (catalog search, cart, checkout create/update/complete, get order)
        - Direct & Proxied MCP (initialize, tools/list, tools/call search_catalog)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

UCP_VERSION = "2026-08-25"
MCP_PROTOCOL_VERSION = "2025-06-18"
ALG_ECDSA_P256_SHA256 = "ecdsa-p256-sha256"

REQUIRED_SPEC_FILES = (
    "source/schemas/profile.json",
    "source/schemas/ucp.json",
    "source/schemas/shopping/checkout.json",
    "source/schemas/shopping/cart.json",
    "source/schemas/shopping/catalog_search.json",
    "source/schemas/shopping/order.json",
    "source/services/shopping/rest.openapi.json",
    "source/services/shopping/mcp.openrpc.json",
)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(val: str) -> bytes:
    return base64.urlsafe_b64decode(val + "=" * (-len(val) % 4))


def compute_content_digest(body: bytes) -> str:
    digest = hashlib.sha256(body).digest()
    return f"sha-256=:{base64.b64encode(digest).decode('ascii')}:"


def verify_content_digest(header_value: str, body: bytes) -> None:
    expected = compute_content_digest(body)
    members = [m.strip() for m in header_value.split(",") if m.strip()]
    for member in members:
        if member.startswith("sha-256="):
            val = member[len("sha-256=") :].strip()
            if not (val.startswith(":") and val.endswith(":")):
                raise ValueError("malformed sha-256 Content-Digest byte sequence")
            got_bytes = base64.b64decode(val[1:-1], validate=True)
            if got_bytes != hashlib.sha256(body).digest():
                raise ValueError("Content-Digest sha-256 mismatch")
            return
    raise ValueError(f"missing sha-256 Content-Digest (expected {expected})")


def public_key_to_jwk(pub: ec.EllipticCurvePublicKey, kid: str) -> dict[str, Any]:
    nums = pub.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(nums.x.to_bytes(32, "big")),
        "y": b64url_encode(nums.y.to_bytes(32, "big")),
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
    }


def jwk_to_public_key(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError(f"unsupported JWK kty/crv: {jwk.get('kty')}/{jwk.get('crv')}")
    x = int.from_bytes(b64url_decode(jwk["x"]), "big")
    y = int.from_bytes(b64url_decode(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def sign_request(
    method: str,
    url_str: str,
    headers: dict[str, str],
    body: bytes,
    priv_key: ec.EllipticCurvePrivateKey,
    kid: str,
) -> dict[str, str]:
    parsed = urllib.parse.urlsplit(url_str)
    out_headers = dict(headers)
    lowered = {k.lower(): v.strip() for k, v in out_headers.items()}

    if body or method.upper() in ("POST", "PUT", "PATCH"):
        cd = compute_content_digest(body)
        out_headers["Content-Digest"] = cd
        lowered["content-digest"] = cd

    components = ["@method", "@authority", "@path"]
    if parsed.query:
        components.append("@query")
    if "content-digest" in lowered:
        components.append("content-digest")
    if "ucp-agent" in lowered:
        components.append("ucp-agent")
    if "idempotency-key" in lowered:
        components.append("idempotency-key")

    created = int(time.time())
    sig_params = (
        "("
        + " ".join(f'"{c}"' for c in components)
        + f');created={created};keyid="{kid}";alg="{ALG_ECDSA_P256_SHA256}"'
    )

    lines: list[str] = []
    for comp in components:
        if comp == "@method":
            val = method.upper()
        elif comp == "@authority":
            val = parsed.netloc.lower()
        elif comp == "@path":
            val = parsed.path or "/"
        elif comp == "@query":
            val = "?" + parsed.query
        else:
            val = lowered[comp]
        lines.append(f'"{comp}": {val}')
    lines.append(f'"@signature-params": {sig_params}')
    base = "\n".join(lines).encode("utf-8")

    der_sig = priv_key.sign(base, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    out_headers["Signature-Input"] = f"sig1={sig_params}"
    out_headers["Signature"] = f"sig1=:{base64.b64encode(raw_sig).decode('ascii')}:"
    return out_headers


def _extract_sfv_member(header_value: str, target_label: str = "sig1") -> str:
    prefix = f"{target_label}="
    pos = 0
    in_quotes = False
    depth = 0
    start = 0
    members: list[str] = []
    while pos < len(header_value):
        ch = header_value[pos]
        if in_quotes:
            if ch == "\\" and pos + 1 < len(header_value):
                pos += 1
            elif ch == '"':
                in_quotes = False
        elif ch == '"':
            in_quotes = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            members.append(header_value[start:pos].strip())
            start = pos + 1
        pos += 1
    members.append(header_value[start:].strip())
    for mem in members:
        if mem.startswith(prefix):
            return mem[len(prefix) :].strip()
    raise ValueError(f"missing {target_label} member in header")


def verify_request(
    method: str,
    authority: str,
    raw_path: str,
    headers: dict[str, str],
    body: bytes,
    pub_key: ec.EllipticCurvePublicKey,
    expected_kid: str | None = None,
) -> None:
    lowered = {k.lower(): v.strip() for k, v in headers.items()}
    sig_input_hdr = lowered.get("signature-input")
    sig_hdr = lowered.get("signature")
    if not sig_input_hdr or not sig_hdr:
        raise ValueError("missing Signature-Input or Signature header")

    raw_params = _extract_sfv_member(sig_input_hdr, "sig1")
    if not raw_params.startswith("("):
        raise ValueError("Signature-Input sig1 must be an inner list")
    close_idx = raw_params.find(")")
    if close_idx < 0:
        raise ValueError("malformed Signature-Input inner list")

    inner = raw_params[1:close_idx]
    components = re.findall(r'"([^"]+)"', inner)
    if not components:
        raise ValueError("empty covered components in Signature-Input")

    params_str = raw_params[close_idx + 1 :]
    params: dict[str, str] = {}
    for part in params_str.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        params[k] = v

    alg = params.get("alg")
    if alg != ALG_ECDSA_P256_SHA256:
        raise ValueError(f"unsupported alg {alg!r}, want {ALG_ECDSA_P256_SHA256!r}")
    kid = params.get("keyid", "")
    if expected_kid and kid != expected_kid:
        raise ValueError(f"keyid mismatch: got {kid!r}, want {expected_kid!r}")

    if body or "content-digest" in lowered or "content-digest" in components:
        cd_hdr = lowered.get("content-digest", "")
        if not cd_hdr:
            raise ValueError("missing Content-Digest header")
        verify_content_digest(cd_hdr, body)

    split = urllib.parse.urlsplit(raw_path)
    lines: list[str] = []
    for comp in components:
        c = comp.lower()
        if c == "@method":
            val = method.upper()
        elif c == "@authority":
            val = authority.lower()
        elif c == "@path":
            val = split.path or "/"
        elif c == "@query":
            val = "?" + split.query
        else:
            if c not in lowered:
                raise ValueError(f"missing covered header {c!r}")
            val = lowered[c]
        lines.append(f'"{c}": {val}')
    lines.append(f'"@signature-params": {raw_params}')
    base = "\n".join(lines).encode("utf-8")

    sig_val = _extract_sfv_member(sig_hdr, "sig1")
    if not (sig_val.startswith(":") and sig_val.endswith(":")):
        raise ValueError("Signature sig1 must be an SFV byte sequence")
    raw_sig = base64.b64decode(sig_val[1:-1], validate=True)
    if len(raw_sig) != 64:
        raise ValueError(f"expected 64-byte raw r||s signature, got {len(raw_sig)}")
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    der_sig = encode_dss_signature(r, s)
    try:
        pub_key.verify(der_sig, base, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ValueError("ECDSA P-256 signature verification failed") from exc


def validate_spec_dir(spec_dir: Path) -> int:
    validated = 0
    for rel in REQUIRED_SPEC_FILES:
        p = spec_dir / rel
        if not p.is_file():
            raise SystemExit(f"ERROR: pinned UCP spec artifact missing: {p}")
        with p.open("r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict):
            raise SystemExit(f"ERROR: pinned UCP spec artifact is not a JSON object: {p}")
        validated += 1
    return validated


def run_server(port: int, spec_dir: Path) -> None:
    count = validate_spec_dir(spec_dir)
    print(f"Validated {count} pinned upstream UCP {UCP_VERSION} spec artifacts in {spec_dir}", flush=True)

    server_priv = ec.generate_private_key(ec.SECP256R1())
    server_jwk = public_key_to_jwk(server_priv.public_key(), "py-upstream-k1")
    agent_pub_path = os.environ.get("UCP_AGENT_PUB_JWK_FILE", "").strip()

    def load_agent_pub() -> tuple[ec.EllipticCurvePublicKey | None, str | None]:
        if not agent_pub_path or not os.path.isfile(agent_pub_path):
            return None, None
        with open(agent_pub_path, "r", encoding="utf-8") as fh:
            jwk = json.load(fh)
        return jwk_to_public_key(jwk), jwk.get("kid")

    class Handler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path != "/.well-known/ucp":
                self._send_json(404, {"error": "not_found"})
                return
            proto = self.headers.get("X-Forwarded-Proto", "http").strip() or "http"
            host = (
                self.headers.get("X-Forwarded-Host")
                or self.headers.get("Host")
                or f"127.0.0.1:{port}"
            ).strip()
            base = f"{proto}://{host}"
            profile = {
                "ucp": {
                    "version": UCP_VERSION,
                    "services": {
                        "dev.ucp.shopping": [
                            {
                                "version": UCP_VERSION,
                                "spec": f"https://ucp.dev/{UCP_VERSION}/specification/overview",
                                "transport": "rest",
                                "schema": f"https://ucp.dev/{UCP_VERSION}/services/shopping/rest.openapi.json",
                                "endpoint": f"{base}/ucp",
                            },
                            {
                                "version": UCP_VERSION,
                                "spec": f"https://ucp.dev/{UCP_VERSION}/specification/overview",
                                "transport": "mcp",
                                "schema": f"https://ucp.dev/{UCP_VERSION}/services/shopping/mcp.openrpc.json",
                                "endpoint": f"{base}/mcp",
                            },
                        ]
                    },
                    "capabilities": {
                        "dev.ucp.shopping.catalog": [
                            {
                                "version": UCP_VERSION,
                                "spec": f"https://ucp.dev/{UCP_VERSION}/specification/catalog",
                                "schema": f"https://ucp.dev/{UCP_VERSION}/schemas/catalog.schema.json",
                            }
                        ],
                    },
                    "payment_handlers": {},
                },
                "keys": [server_jwk],
            }
            self._send_json(200, profile, {"Cache-Control": "public, max-age=60"})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/mcp":
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            body = self._read_body()
            hdrs = {k: v for k, v in self.headers.items()}
            lowered = {k.lower(): v for k, v in hdrs.items()}

            if parsed.path == "/ucp/catalog/search":
                if "signature" in lowered and "signature-input" in lowered:
                    pub_key, expected_kid = load_agent_pub()
                    if pub_key is None:
                        self._send_json(401, {"error": "agent_key_unavailable"})
                        return
                    authority = (
                        lowered.get("x-forwarded-host")
                        or lowered.get("host")
                        or f"127.0.0.1:{port}"
                    )
                    try:
                        verify_request("POST", authority, self.path, hdrs, body, pub_key, expected_kid)
                    except Exception as exc:
                        self._send_json(401, {"error": "signature_invalid", "detail": str(exc)})
                        return
                elif not lowered.get("ucp-negotiated-version"):
                    self._send_json(400, {"error": "missing_ucp_negotiated_version"})
                    return

                self._send_json(
                    200,
                    {
                        "ucp": {"version": UCP_VERSION},
                        "items": [
                            {
                                "id": "sku_py_1",
                                "title": "Signed RFC 9421 Interop Espresso",
                                "price": {"amount": 1850, "currency": "USD"},
                                "in_stock": True,
                            }
                        ],
                        "total": 1,
                    },
                )
                return

            if parsed.path == "/mcp":
                try:
                    rpc = json.loads(body.decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                    return
                method = rpc.get("method", "")
                req_id = rpc.get("id")
                if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
                    self.send_response(202)
                    self.end_headers()
                    return
                if method == "initialize":
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "protocolVersion": MCP_PROTOCOL_VERSION,
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "ucp-sig-verifier-py", "version": UCP_VERSION},
                            },
                        },
                        {"Mcp-Session-Id": "py-mcp-session-1"},
                    )
                    return
                if method == "tools/list":
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "search_catalog",
                                        "description": "Search catalog items",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {"limit": {"type": "integer"}},
                                        },
                                    }
                                ]
                            },
                        },
                    )
                    return
                self._send_json(
                    200,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"method not found: {method}"}},
                )
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[ucp_interop server] {fmt % args}\n")

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"UCP RFC 9421 + MCP interop verifier listening on 0.0.0.0:{port}", flush=True)
    srv.serve_forever()


def http_call(
    method: str,
    url_str: str,
    headers: dict[str, str],
    body: bytes | None,
    ssl_ctx: ssl.SSLContext,
    priv_key: ec.EllipticCurvePrivateKey | None = None,
    kid: str = "",
) -> tuple[int, dict[str, str], bytes]:
    raw_body = body or b""
    req_headers = dict(headers)
    if priv_key is not None:
        req_headers = sign_request(method, url_str, req_headers, raw_body, priv_key, kid)
    req = urllib.request.Request(url_str, data=raw_body if method != "GET" else None, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=15) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp.read()
    except urllib.error.HTTPError as err:
        err_body = err.read()
        raise RuntimeError(f"{method} {url_str} returned HTTP {err.code}: {err_body.decode('utf-8', 'replace')}") from err


def check_signed_rest_lifecycle(
    label: str,
    rest_base: str,
    ucp_agent_hdr: str,
    ssl_ctx: ssl.SSLContext,
    priv_key: ec.EllipticCurvePrivateKey,
    kid: str,
) -> None:
    base_headers = {"Content-Type": "application/json", "UCP-Agent": ucp_agent_hdr}

    # 1. Signed catalog search
    s_status, _, s_raw = http_call(
        "POST", f"{rest_base}/catalog/search", base_headers, json.dumps({"limit": 2}).encode("utf-8"), ssl_ctx, priv_key, kid
    )
    if s_status != 200 or not json.loads(s_raw.decode("utf-8")).get("items"):
        raise AssertionError(f"{label} catalog/search failed: status={s_status} body={s_raw!r}")

    # 2. Signed checkout create -> update -> complete -> get order
    create_hdrs = {**base_headers, "Idempotency-Key": f"idem-create-{uuid.uuid4()}"}
    create_body = json.dumps(
        {
            "currency": "USD",
            "line_items": [{"item": {"id": "sku_espresso"}, "quantity": 1}],
        }
    ).encode("utf-8")
    c_status, _, c_raw = http_call(
        "POST", f"{rest_base}/checkout-sessions", create_hdrs, create_body, ssl_ctx, priv_key, kid
    )
    if c_status not in (200, 201):
        raise AssertionError(f"{label} create checkout status={c_status}")
    chk = json.loads(c_raw.decode("utf-8"))
    chk_id = chk.get("id")
    if not chk_id:
        raise AssertionError(f"{label} create checkout missing id: {chk}")

    update_hdrs = {**base_headers, "Idempotency-Key": f"idem-update-{uuid.uuid4()}"}
    update_body = json.dumps(
        {
            "line_items": [{"item": {"id": "sku_espresso"}, "quantity": 2}],
            "discounts": {"codes": ["SAVE10"]},
        }
    ).encode("utf-8")
    u_status, _, u_raw = http_call(
        "PUT", f"{rest_base}/checkout-sessions/{chk_id}", update_hdrs, update_body, ssl_ctx, priv_key, kid
    )
    if u_status != 200:
        raise AssertionError(f"{label} update checkout status={u_status}")

    complete_hdrs = {**base_headers, "Idempotency-Key": f"idem-complete-{uuid.uuid4()}"}
    complete_body = json.dumps({}).encode("utf-8")
    comp_status, _, comp_raw = http_call(
        "POST", f"{rest_base}/checkout-sessions/{chk_id}/complete", complete_hdrs, complete_body, ssl_ctx, priv_key, kid
    )
    if comp_status != 200:
        raise AssertionError(f"{label} complete checkout status={comp_status}")
    comp_json = json.loads(comp_raw.decode("utf-8"))
    order_id = (comp_json.get("order") or {}).get("id") or comp_json.get("order_id")
    if not order_id:
        raise AssertionError(f"{label} complete checkout missing order id: {comp_json}")

    o_status, _, o_raw = http_call(
        "GET", f"{rest_base}/orders/{order_id}", {"UCP-Agent": ucp_agent_hdr}, None, ssl_ctx, priv_key, kid
    )
    if o_status != 200 or json.loads(o_raw.decode("utf-8")).get("id") != order_id:
        raise AssertionError(f"{label} get order failed: status={o_status} body={o_raw!r}")

    print(
        f"PASS [{label}]: signed RFC 9421 catalog + checkout ({chk_id}) + order ({order_id})",
        flush=True,
    )


def check_mcp_sequence(
    label: str,
    mcp_url: str,
    ucp_agent_hdr: str,
    agent_profile_url: str,
    ssl_ctx: ssl.SSLContext,
    priv_key: ec.EllipticCurvePrivateKey,
    kid: str,
) -> None:
    base_headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "UCP-Agent": ucp_agent_hdr,
    }
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "ucp-py-client", "version": "1.0"},
            },
        }
    ).encode("utf-8")
    status, resp_hdrs, raw = http_call("POST", mcp_url, base_headers, init_body, ssl_ctx, priv_key, kid)
    if status != 200:
        raise AssertionError(f"{label} initialize status {status}")
    init_json = json.loads(raw.decode("utf-8"))
    if "result" not in init_json:
        raise AssertionError(f"{label} initialize missing result: {init_json}")
    session_id = resp_hdrs.get("mcp-session-id", "").strip()
    if not session_id:
        raise AssertionError(f"{label} initialize missing Mcp-Session-Id header")

    session_headers = dict(base_headers)
    session_headers["Mcp-Session-Id"] = session_id
    notif_body = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
    n_status, _, _ = http_call("POST", mcp_url, session_headers, notif_body, ssl_ctx, priv_key, kid)
    if n_status not in (200, 202, 204):
        raise AssertionError(f"{label} notifications/initialized status {n_status}")

    list_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8")
    l_status, _, l_raw = http_call("POST", mcp_url, session_headers, list_body, ssl_ctx, priv_key, kid)
    if l_status != 200:
        raise AssertionError(f"{label} tools/list status {l_status}")
    tools_resp = json.loads(l_raw.decode("utf-8"))
    tool_names = {t["name"] for t in tools_resp.get("result", {}).get("tools", [])}
    for required_tool in ("search_catalog", "create_checkout", "get_order"):
        if required_tool not in tool_names:
            raise AssertionError(f"{label} tools/list missing {required_tool!r}, got {sorted(tool_names)}")

    call_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "search_catalog",
                "arguments": {
                    "limit": 2,
                    "meta": {"ucp-agent": {"profile": agent_profile_url}},
                },
            },
        }
    ).encode("utf-8")
    c_status, _, c_raw = http_call("POST", mcp_url, session_headers, call_body, ssl_ctx, priv_key, kid)
    if c_status != 200:
        raise AssertionError(f"{label} tools/call status {c_status}")
    call_resp = json.loads(c_raw.decode("utf-8"))
    if call_resp.get("error") or call_resp.get("result", {}).get("isError"):
        raise AssertionError(f"{label} tools/call returned error: {call_resp}")

    print(
        f"PASS [{label}]: signed RFC 9421 MCP initialize + tools/list ({len(tool_names)} tools) + tools/call (session={session_id})",
        flush=True,
    )


def run_client() -> None:
    ca_file = os.environ["SSL_CERT_FILE"]
    server_url = os.environ["UCP_SERVER_URL"].rstrip("/")
    rest_url = os.environ["UCP_REST_URL"].rstrip("/")
    mcp_url = os.environ["UCP_MCP_URL"].rstrip("/")
    proxy_url = os.environ["UCP_PROXY_URL"].rstrip("/")
    key_pem_path = os.environ["UCP_CLIENT_KEY_PEM"]
    kid = os.environ["UCP_CLIENT_KEY_ID"]
    agent_profile_url = os.environ["UCP_AGENT_PROFILE_URL"]

    ssl_ctx = ssl.create_default_context(cafile=ca_file)
    with open(key_pem_path, "rb") as fh:
        priv_key = serialization.load_pem_private_key(fh.read(), password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise SystemExit("ERROR: UCP_CLIENT_KEY_PEM is not an EC private key")

    ucp_agent_hdr = f'profile="{agent_profile_url}"'

    # 1. Discovery
    status, _, raw = http_call("GET", f"{server_url}/.well-known/ucp", {}, None, ssl_ctx)
    if status != 200:
        raise AssertionError(f"discovery status {status}")
    profile = json.loads(raw.decode("utf-8"))
    ucp_meta = profile.get("ucp", {})
    if ucp_meta.get("version") != UCP_VERSION:
        raise AssertionError(f"discovery version {ucp_meta.get('version')!r} != {UCP_VERSION!r}")
    bindings = ucp_meta.get("services", {}).get("dev.ucp.shopping", [])
    has_rest = any(b.get("transport") == "rest" and b.get("endpoint") for b in bindings)
    has_mcp = any(b.get("transport") == "mcp" and b.get("endpoint") for b in bindings)
    if not has_rest or not has_mcp:
        raise AssertionError(f"discovery missing rest/mcp endpoints: {bindings}")
    if not profile.get("keys"):
        raise AssertionError("discovery missing keys")
    print("PASS [Discovery]: /.well-known/ucp valid 2026-08-25 profile", flush=True)

    # 2. Direct signed REST full checkout + order lifecycle
    check_signed_rest_lifecycle("Direct REST", rest_url, ucp_agent_hdr, ssl_ctx, priv_key, kid)

    # 3. Proxied signed REST (signed over /proxy/ucp/... -> WithBasePath("/proxy/ucp"))
    check_signed_rest_lifecycle("Proxied REST", f"{proxy_url}/ucp", ucp_agent_hdr, ssl_ctx, priv_key, kid)

    # 4. Direct signed MCP
    check_mcp_sequence("Direct MCP", mcp_url, ucp_agent_hdr, agent_profile_url, ssl_ctx, priv_key, kid)

    # 5. Proxied signed MCP
    check_mcp_sequence("Proxied MCP", f"{proxy_url}/mcp", ucp_agent_hdr, agent_profile_url, ssl_ctx, priv_key, kid)

    print("All RFC 9421 + MCP signed Python -> Go UCP checks passed.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="UCP 2026-08-25 RFC 9421 + MCP signed interop tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    srv_p = sub.add_parser("server", help="Run UCP RFC 9421 + MCP signed-request verifier")
    srv_p.add_argument("--port", type=int, default=8443)
    srv_p.add_argument("--spec-dir", type=Path, default=Path("/workspace"))

    sub.add_parser("client", help="Run signed RFC 9421 + MCP client against Go server/proxy")

    args = parser.parse_args()
    if args.cmd == "server":
        run_server(args.port, args.spec_dir)
    elif args.cmd == "client":
        run_client()


if __name__ == "__main__":
    main()
