#!/usr/bin/env python3
"""Bidirectional AP2 v0.2 conformance verifier and fixture generator.

Uses the pinned upstream google-agentic-commerce/AP2 Python SDK (ap2.sdk.*) to:
  1. Verify Go-generated RFC 9901 SD-JWT mandates (with kb+jwt and selective
     disclosure) and ES256 JWS receipts from AP2_FIXTURES_FILE.
  2. Verify Go-generated UCP+AP2 combined checkout `ap2.merchant_authorization`
     detached JWS over RFC 8785 JCS(checkout excluding top-level "ap2") with
     ES256 verification and tamper detection.
  3. Issue a fresh RFC 9901 SD-JWT (with kb+jwt) and ES256 JWS receipt using
     the upstream Python SDK and write them to AP2_PY_OUT_FILE for Go to verify.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import sys
import time
from typing import Any

from ap2.sdk.jwt_helper import create_jwt, verify_jwt
from ap2.sdk.sdjwt import sd_jwt as ap2_sd_jwt
from ap2.sdk.utils import compute_sha256_b64url
from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS
from sd_jwt.common import SDObj
from sd_jwt.holder import SDJWTHolder
from sd_jwt.issuer import SDJWTIssuer


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canonical_json_excluding(obj: dict[str, Any], exclude_key: str) -> bytes:
    filtered = {k: v for k, v in obj.items() if k != exclude_key}
    return json.dumps(
        filtered, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode("utf-8")


def _verify_detached_jws(detached_jws: str, payload: bytes, key: JWK) -> dict[str, Any]:
    parts = detached_jws.split(".")
    if len(parts) != 3 or parts[1] != "":
        raise AssertionError(
            f"expected detached compact JWS (header..signature), got {detached_jws!r}"
        )
    header_json = json.loads(
        base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)).decode("utf-8")
    )
    if header_json.get("alg") != "ES256":
        raise AssertionError(f"unexpected detached JWS alg: {header_json.get('alg')!r}")

    reconstructed = f"{parts[0]}.{_b64url_encode(payload)}.{parts[2]}"
    verifier = JWS()
    verifier.deserialize(reconstructed)
    verifier.verify(key, alg="ES256")
    return header_json


def verify_ucp_ap2_merchant_authorization(bundle: dict[str, Any], merchant_jwk: JWK) -> None:
    raw_checkout = bundle.get("ucp_ap2_checkout")
    if not raw_checkout:
        raise AssertionError("bundle missing ucp_ap2_checkout for UCP+AP2 detached JWS check")

    checkout_obj = json.loads(raw_checkout) if isinstance(raw_checkout, str) else copy.deepcopy(raw_checkout)
    ap2_block = checkout_obj.get("ap2")
    if not isinstance(ap2_block, dict) or not ap2_block.get("merchant_authorization"):
        raise AssertionError("ucp_ap2_checkout missing ap2.merchant_authorization")

    detached = ap2_block["merchant_authorization"]
    expected_detached = bundle.get("ucp_ap2_merchant_authorization")
    if expected_detached and detached != expected_detached:
        raise AssertionError("ap2.merchant_authorization mismatch between bundle and checkout JSON")

    canon = _canonical_json_excluding(checkout_obj, "ap2")
    header = _verify_detached_jws(detached, canon, merchant_jwk)
    expected_kid = merchant_jwk.get("kid")
    if expected_kid and header.get("kid") != expected_kid:
        raise AssertionError(
            f"merchant_authorization kid mismatch: {header.get('kid')!r} != {expected_kid!r}"
        )
    print("PASS [UCP+AP2 Go->Py]: ap2.merchant_authorization detached JWS verified over JCS(checkout\\ap2)", flush=True)

    # Negative check: mutating a signed checkout field must invalidate the detached JWS.
    tampered = copy.deepcopy(checkout_obj)
    if isinstance(tampered.get("totals"), list) and tampered["totals"]:
        tampered["totals"][0]["amount"] = int(tampered["totals"][0].get("amount", 0)) + 1
    else:
        tampered["currency"] = "EUR"
    tampered_canon = _canonical_json_excluding(tampered, "ap2")
    try:
        _verify_detached_jws(detached, tampered_canon, merchant_jwk)
    except Exception:
        print("PASS [UCP+AP2 Go->Py]: tampered checkout rejected by detached JWS verifier", flush=True)
    else:
        raise AssertionError("expected tampered checkout to fail ap2.merchant_authorization verification")


def verify_go_bundle(bundle: dict[str, Any]) -> None:
    user_jwk = JWK(**bundle["user_jwk"])
    agent_jwk = JWK(**bundle["agent_jwk"])
    merchant_jwk = JWK(**bundle["merchant_jwk"])

    expected_aud = bundle["expected_audience"]
    expected_nonce = bundle["expected_nonce"]
    expected_checkout_hash = bundle["expected_checkout_hash"]

    checkout_payload_obj = json.loads(bundle["checkout_payload"])
    canon_checkout = json.dumps(
        checkout_payload_obj, separators=(",", ":"), sort_keys=True
    )
    actual_checkout_hash = compute_sha256_b64url(canon_checkout)
    if actual_checkout_hash != expected_checkout_hash:
        raise AssertionError(
            f"checkout_hash mismatch: {actual_checkout_hash!r} != {expected_checkout_hash!r}"
        )

    oc = ap2_sd_jwt.verify(
        bundle["open_checkout_vdc"],
        user_jwk,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    if oc.get("mandate_type") != "open_checkout":
        raise AssertionError(f"unexpected open_checkout mandate_type: {oc.get('mandate_type')!r}")
    if oc.get("constraints", {}).get("max_amount", {}).get("amount_minor") != 5000:
        raise AssertionError(f"unexpected open_checkout constraints: {oc.get('constraints')!r}")
    print("PASS [AP2 Go->Py]: open_checkout SD-JWT + kb+jwt + disclosure verified", flush=True)

    op = ap2_sd_jwt.verify(
        bundle["open_payment_vdc"],
        user_jwk,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    if op.get("mandate_type") != "open_payment":
        raise AssertionError(f"unexpected open_payment mandate_type: {op.get('mandate_type')!r}")
    if op.get("constraints", {}).get("allowed_instruments") != ["card_visa_4242"]:
        raise AssertionError(f"unexpected open_payment constraints: {op.get('constraints')!r}")
    print("PASS [AP2 Go->Py]: open_payment SD-JWT + kb+jwt + disclosure verified", flush=True)

    cc = ap2_sd_jwt.verify(bundle["closed_checkout_vdc"], agent_jwk)
    if cc.get("mandate_type") != "closed_checkout":
        raise AssertionError(f"unexpected closed_checkout mandate_type: {cc.get('mandate_type')!r}")
    if cc.get("open_checkout_mandate_hash") != compute_sha256_b64url(bundle["open_checkout_vdc"]):
        raise AssertionError("closed_checkout open_checkout_mandate_hash mismatch")
    if cc.get("checkout_hash") != expected_checkout_hash:
        raise AssertionError("closed_checkout checkout_hash mismatch")
    print("PASS [AP2 Go->Py]: closed_checkout SD-JWT verified", flush=True)

    cp = ap2_sd_jwt.verify(bundle["closed_payment_vdc"], agent_jwk)
    if cp.get("mandate_type") != "closed_payment":
        raise AssertionError(f"unexpected closed_payment mandate_type: {cp.get('mandate_type')!r}")
    if cp.get("checkout_mandate_hash") != compute_sha256_b64url(bundle["closed_checkout_vdc"]):
        raise AssertionError("closed_payment checkout_mandate_hash mismatch")
    if cp.get("open_payment_mandate_hash") != compute_sha256_b64url(bundle["open_payment_vdc"]):
        raise AssertionError("closed_payment open_payment_mandate_hash mismatch")
    print("PASS [AP2 Go->Py]: closed_payment SD-JWT verified", flush=True)

    chk_rcpt = verify_jwt(bundle["checkout_receipt"], merchant_jwk)
    if chk_rcpt.get("order_id") != "ord_conf_1":
        raise AssertionError(f"unexpected checkout_receipt order_id: {chk_rcpt.get('order_id')!r}")
    if chk_rcpt.get("checkout_mandate_hash") != compute_sha256_b64url(bundle["closed_checkout_vdc"]):
        raise AssertionError("checkout_receipt checkout_mandate_hash mismatch")
    print("PASS [AP2 Go->Py]: checkout_receipt JWS verified", flush=True)

    pay_rcpt = verify_jwt(bundle["payment_receipt"], merchant_jwk)
    if pay_rcpt.get("status") != "captured":
        raise AssertionError(f"unexpected payment_receipt status: {pay_rcpt.get('status')!r}")
    if pay_rcpt.get("payment_mandate_hash") != compute_sha256_b64url(bundle["closed_payment_vdc"]):
        raise AssertionError("payment_receipt payment_mandate_hash mismatch")
    if pay_rcpt.get("checkout_receipt_hash") != compute_sha256_b64url(bundle["checkout_receipt"]):
        raise AssertionError("payment_receipt checkout_receipt_hash mismatch")
    print("PASS [AP2 Go->Py]: payment_receipt JWS verified", flush=True)

    # UCP+AP2 combined vector check: ap2.merchant_authorization detached JWS.
    verify_ucp_ap2_merchant_authorization(bundle, merchant_jwk)

    # Negative check: wrong issuer key must fail verification.
    try:
        ap2_sd_jwt.verify(
            bundle["open_checkout_vdc"],
            agent_jwk,
            expected_aud=expected_aud,
            expected_nonce=expected_nonce,
        )
    except Exception:
        print("PASS [AP2 Go->Py]: wrong issuer key rejected", flush=True)
    else:
        raise AssertionError("expected open_checkout_vdc verification with wrong issuer key to fail")


def generate_python_bundle(out_path: str) -> None:
    issuer_priv = JWK.generate(kty="EC", crv="P-256", kid="py-ap2-issuer-1")
    holder_priv = JWK.generate(kty="EC", crv="P-256", kid="py-ap2-holder-1")
    holder_pub = JWK.from_json(holder_priv.export_public())

    now = int(time.time())
    exp = now + 900
    aud = "merchant.example.com"
    nonce = "py-to-go-nonce-1"

    issuer = SDJWTIssuer(
        user_claims={
            "mandate_type": "open_checkout",
            "mandate_id": "mnd_py_oc_1",
            "iss": "https://py-user.example",
            "sub": "agent:py-conf",
            "jti": "mnd_py_oc_1",
            "iat": now,
            "exp": exp,
            SDObj("constraints"): {
                "max_amount": {"amount_minor": 5000, "currency": "USD"},
                "allowed_merchants": ["merchant.example.com"],
            },
        },
        issuer_key=issuer_priv,
        holder_key=holder_pub,
        sign_alg="ES256",
        add_decoy_claims=False,
        serialization_format="compact",
        extra_header_parameters={"typ": "vc+sd-jwt", "kid": "py-ap2-issuer-1"},
    )
    holder = SDJWTHolder(issuer.sd_jwt_issuance, serialization_format="compact")
    holder.create_presentation(
        claims_to_disclose={"constraints": True},
        nonce=nonce,
        aud=aud,
        holder_key=holder_priv,
        sign_alg="ES256",
    )

    py_receipt = create_jwt(
        header={"alg": "ES256", "typ": "JWT", "kid": "py-ap2-issuer-1"},
        payload={
            "receipt_id": "rcpt_py_1",
            "order_id": "ord_py_1",
            "merchant_id": "merchant.example.com",
            "status": "captured",
            "iat": now,
        },
        private_key=issuer_priv,
    )

    out_bundle = {
        "sd_jwt": holder.sd_jwt_presentation,
        "jws_receipt": py_receipt,
        "issuer_jwk": json.loads(issuer_priv.export_public()),
        "holder_jwk": json.loads(holder_priv.export_public()),
        "expected_audience": aud,
        "expected_nonce": nonce,
        "issued_at": now,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(out_bundle, fh, indent=2)
    print(f"Generated Python->Go AP2 bundle at {out_path}", flush=True)


def main() -> None:
    fixtures_file = os.environ.get("AP2_FIXTURES_FILE", "/fixtures/bundle.json")
    with open(fixtures_file, "r", encoding="utf-8") as fh:
        bundle = json.load(fh)

    verify_go_bundle(bundle)

    py_out_file = os.environ.get("AP2_PY_OUT_FILE", "").strip()
    if py_out_file:
        generate_python_bundle(py_out_file)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"AP2 conformance verification failed: {exc}\n")
        raise
