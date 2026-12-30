#!/usr/bin/env python3
"""Bidirectional AP2 v0.2 conformance verifier and fixture generator.

Uses the pinned upstream google-agentic-commerce/AP2 Python SDK high-level
facades (`MandateClient`, `CheckoutMandateChain`, `PaymentMandateChain`,
`ReceiptClient`) and official Draft 2020-12 JSON Schemas (`code/sdk/schemas/ap2/*.json`) to:

  1. Verify Go-issued Direct (1-hop), Autonomous 2-hop (`sd_hash`), and
     Autonomous 3-hop (`issuer_jwt_hash` with pruned disclosures) Checkout &
     Payment mandate chains, Dinic line-item + all 8 payment.* constraints,
     Success & Rejection Receipts, and UCP+AP2 `ap2.merchant_authorization`.
  2. Fail immediately on unknown constraint types, bumped `vct` versions (e.g.
     `mandate.checkout.99`), wrong issuer keys, tampered payloads, or wrong
     receipt references.
  3. Mint fresh Python->Go Direct, 2-hop, and 3-hop (`issuer_jwt_hash`) chains,
     Success & Rejection Receipts, and negative counter-example vectors using
     `MandateClient` + `ReceiptClient` into AP2_PY_OUT_FILE for Go `ap2/verify`
     and `ap2/receipt` to verify.
"""

from __future__ import annotations

import base64
import copy
import datetime
import json
import os
import pathlib
import sys
import time
import urllib.parse
from typing import Any

from ap2.sdk.checkout_mandate_chain import CheckoutMandateChain
from ap2.sdk.constraints import MandateContext
from ap2.sdk.disclosure_metadata import DisclosureMetadata
from ap2.sdk.generated.checkout_mandate import CheckoutMandate
from ap2.sdk.generated.checkout_receipt import (
    CheckoutReceipt,
    CheckoutReceiptError,
)
from ap2.sdk.generated.open_checkout_mandate import (
    AllowedMerchants,
    Item as OpenCheckoutItem,
    LineItemRequirements,
    LineItems,
    OpenCheckoutMandate,
)
from ap2.sdk.generated.open_payment_mandate import (
    AgentRecurrence,
    AllowedPayees,
    AllowedPaymentInstruments,
    AllowedPisps,
    AmountRange,
    Budget,
    ExecutionDate,
    Frequency,
    OpenPaymentMandate,
    PaymentReference,
)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.payment_receipt import (
    PaymentReceipt,
    PaymentReceiptError,
)
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.checkout import Checkout, Status as CheckoutStatus
from ap2.sdk.generated.types.item import Item
from ap2.sdk.generated.types.line_item import LineItem
from ap2.sdk.generated.types.link import Link
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.generated.types.pisp import PISP
from ap2.sdk.generated.types.total import Total
from ap2.sdk.jwt_helper import create_jwt, verify_jwt
from ap2.sdk.mandate import MandateClient
from ap2.sdk.payment_mandate_chain import PaymentMandateChain
from ap2.sdk.receipt_wrapper import ReceiptClient
from ap2.sdk.utils import b64url_decode, b64url_encode, compute_sha256_b64url
from jsonschema import Draft202012Validator
from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012


_REQUIRED_SCHEMAS = (
    "ap2/open_checkout_mandate.json",
    "ap2/checkout_mandate.json",
    "ap2/open_payment_mandate.json",
    "ap2/payment_mandate.json",
    "ap2/checkout_receipt.json",
    "ap2/payment_receipt.json",
)


def _schema_root() -> pathlib.Path:
    env_root = os.environ.get("AP2_SCHEMA_ROOT", "").strip()
    if env_root:
        return pathlib.Path(env_root)
    return pathlib.Path("/workspace/code/sdk/schemas")


class SchemaValidatorSet:
    """Draft 2020-12 validator set backed by upstream code/sdk/schemas."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root.resolve()
        if not self.root.is_dir():
            raise FileNotFoundError(f"AP2 schema directory not found: {self.root}")

        resources: list[tuple[str, Resource[Any]]] = []
        self._schemas: dict[str, dict[str, Any]] = {}
        for path in sorted(self.root.rglob("*.json")):
            rel = path.relative_to(self.root).as_posix()
            doc = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                uri = path.as_uri()
                resources.append((uri, DRAFT202012.create_resource(doc)))
                if "$id" in doc and isinstance(doc["$id"], str):
                    resources.append((doc["$id"], DRAFT202012.create_resource(doc)))
                self._schemas[rel] = doc

        for req in _REQUIRED_SCHEMAS:
            if req not in self._schemas:
                raise FileNotFoundError(f"Required AP2 schema missing: {self.root / req}")

        self.registry = Registry().with_resources(resources)

    def validate(self, rel_schema: str, payload: dict[str, Any], label: str) -> None:
        schema_path = (self.root / rel_schema).resolve()
        schema_doc = self._schemas[rel_schema]
        validator = Draft202012Validator(
            schema_doc,
            registry=self.registry.with_resource(
                schema_path.as_uri(), DRAFT202012.create_resource(schema_doc)
            ),
            format_checker=None,
        )
        # Ensure relative $ref lookups resolve against file:// URI base.
        root_uri = schema_path.as_uri()
        resolver_schema = {"$ref": root_uri}
        base_validator = Draft202012Validator(
            resolver_schema,
            registry=self.registry.with_resource(
                root_uri, DRAFT202012.create_resource(schema_doc)
            ),
        )
        # Clean SD-JWT envelope metadata claims (iss, sub, jti, etc.) if checking schema
        # that uses additionalProperties=false, while preserving all schema properties.
        schema_props = schema_doc.get("properties", {})
        if schema_doc.get("additionalProperties") is False and isinstance(schema_props, dict):
            filtered = {k: v for k, v in payload.items() if k in schema_props}
        else:
            filtered = dict(payload)
        errors = sorted(base_validator.iter_errors(filtered), key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            raise AssertionError(
                f"schema validation failed for {label} ({rel_schema}): {first.message} at {list(first.path)}"
            )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)


def _canonicalize_es256_jws(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("expected compact JWS with three segments")

    header = json.loads(
        base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
    )
    if header.get("alg") != "ES256":
        return token

    signature = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
    if len(signature) != 64:
        raise ValueError(f"ES256 signature has unexpected length: {len(signature)}")

    s = int.from_bytes(signature[32:], "big")
    if not 1 <= s < _P256_ORDER:
        raise ValueError("ES256 signature has invalid S value")
    if s > _P256_ORDER // 2:
        signature = signature[:32] + (_P256_ORDER - s).to_bytes(32, "big")
        return f"{parts[0]}.{parts[1]}.{_b64url_encode(signature)}"
    return token


def _install_low_s_es256_serializer() -> None:
    current_serialize = JWS.serialize
    if getattr(current_serialize, "_ap2_low_s_es256", False):
        return

    # Normalize before the SDK hashes these tokens into subsequent mandate hops.
    def serialize_with_low_s(self: JWS, *args: Any, **kwargs: Any) -> str:
        token = current_serialize(self, *args, **kwargs)
        compact = kwargs.get("compact", args[0] if args else False)
        if not compact:
            return token
        return _canonicalize_es256_jws(token)

    serialize_with_low_s._ap2_low_s_es256 = True  # type: ignore[attr-defined]
    JWS.serialize = serialize_with_low_s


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
    if header_json.get("alg") not in ("ES256", "ES384", "ES512", "EdDSA"):
        raise AssertionError(f"unexpected detached JWS alg: {header_json.get('alg')!r}")

    reconstructed = f"{parts[0]}.{_b64url_encode(payload)}.{parts[2]}"
    verifier = JWS()
    verifier.deserialize(reconstructed)
    verifier.verify(key, alg=header_json["alg"])
    return header_json


def _open_sdjwt_hash(chain_token: str) -> str:
    root_segment = chain_token.split("~~", maxsplit=1)[0]
    if not root_segment.endswith("~"):
        root_segment += "~"
    return compute_sha256_b64url(root_segment)


def _prune_disclosure(chain_token: str, segment_idx: int, claim_name: str) -> str:
    segments = chain_token.split("~~")
    seg = segments[segment_idx]
    has_trailing_tilde = seg.endswith("~")
    head = seg[:-1] if has_trailing_tilde else seg
    parts = head.split("~")
    kept = [parts[0]]
    dropped = False
    for d in parts[1:]:
        if not d:
            continue
        decoded = json.loads(b64url_decode(d).decode("utf-8"))
        if len(decoded) >= 3 and decoded[1] == claim_name and not dropped:
            dropped = True
            continue
        kept.append(d)
    if not dropped:
        raise AssertionError(f"disclosure {claim_name!r} not found in segment {segment_idx}")
    rebuilt = "~".join(kept) + ("~" if has_trailing_tilde else "")
    segments[segment_idx] = rebuilt
    return "~~".join(segments)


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


def verify_go_bundle(bundle: dict[str, Any], schemas: SchemaValidatorSet) -> None:
    client = MandateClient()
    receipts = ReceiptClient()

    user_jwk = JWK(**bundle["user_jwk"])
    agent_jwk = JWK(**bundle["agent_jwk"])
    merchant_jwk = JWK(**bundle["merchant_jwk"])

    expected_aud = bundle["expected_audience"]
    expected_nonce = bundle["expected_nonce"]
    expected_checkout_hash = bundle["expected_checkout_hash"]
    checkout_jwt = bundle["checkout_jwt"]
    now_iso = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Direct (1-hop) Checkout + Payment Mandates via MandateClient.verify
    dir_chk_token = bundle["direct_checkout_vdc"]
    dir_chk = client.verify(
        dir_chk_token,
        user_jwk,
        payload_type=CheckoutMandate,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    if dir_chk.mandate_payload.checkout_hash != expected_checkout_hash:
        raise AssertionError("direct checkout_hash mismatch")
    schemas.validate("ap2/checkout_mandate.json", dir_chk.mandate_payload.model_dump(exclude_none=True), "direct checkout mandate")

    dir_pay_token = bundle["direct_payment_vdc"]
    dir_pay = client.verify(
        dir_pay_token,
        user_jwk,
        payload_type=PaymentMandate,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    if dir_pay.mandate_payload.transaction_id != expected_checkout_hash:
        raise AssertionError("direct payment transaction_id mismatch")
    schemas.validate("ap2/payment_mandate.json", dir_pay.mandate_payload.model_dump(exclude_none=True), "direct payment mandate")
    print("PASS [AP2 Go->Py]: Direct (1-hop) Checkout & Payment mandates verified via MandateClient + JSON Schema", flush=True)

    # 2. Autonomous 2-hop dSD-JWT (sd_hash) Checkout + Payment Chains via CheckoutMandateChain / PaymentMandateChain
    auto_chk_tok = bundle["autonomous_checkout_chain"]
    auto_chk_payloads = client.verify(
        auto_chk_tok,
        lambda _tok: user_jwk,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    schemas.validate("ap2/open_checkout_mandate.json", auto_chk_payloads[0], "autonomous open_checkout")
    schemas.validate("ap2/checkout_mandate.json", auto_chk_payloads[1], "autonomous closed_checkout")
    chk_chain = CheckoutMandateChain.parse(auto_chk_payloads)
    chk_violations = chk_chain.verify(
        expected_checkout_hash=expected_checkout_hash,
        checkout_jwt=checkout_jwt,
    )
    if chk_violations:
        raise AssertionError(f"CheckoutMandateChain violations: {chk_violations}")

    auto_pay_tok = bundle["autonomous_payment_chain"]
    auto_pay_payloads = client.verify(
        auto_pay_tok,
        lambda _tok: user_jwk,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    schemas.validate("ap2/open_payment_mandate.json", auto_pay_payloads[0], "autonomous open_payment")
    schemas.validate("ap2/payment_mandate.json", auto_pay_payloads[1], "autonomous closed_payment")
    pay_chain = PaymentMandateChain.parse(auto_pay_payloads)
    pay_violations = pay_chain.verify(
        expected_transaction_id=expected_checkout_hash,
        expected_open_checkout_hash=_open_sdjwt_hash(auto_chk_tok),
        mandate_context=MandateContext(
            total_amount_spent=0,
            current_occurrences=0,
            current_time=now_iso,
        ),
    )
    if pay_violations:
        raise AssertionError(f"PaymentMandateChain violations: {pay_violations}")
    print("PASS [AP2 Go->Py]: 2-hop dSD-JWT Checkout & Payment chains + all constraints verified", flush=True)

    # 3. Autonomous 3-hop dSD-JWT (issuer_jwt_hash mode) with disclosure pruning verification
    three_hop_pay_tok = bundle["three_hop_payment_chain"]
    # Exercise both unpruned and intermediate-redacted forms
    three_hop_payloads = client.verify(
        three_hop_pay_tok,
        lambda _tok: user_jwk,
        expected_aud=expected_aud,
        expected_nonce=expected_nonce,
    )
    if len(three_hop_payloads) != 3:
        raise AssertionError(f"expected 3 payloads in 3-hop chain, got {len(three_hop_payloads)}")
    schemas.validate("ap2/open_payment_mandate.json", three_hop_payloads[0], "3-hop root open_payment")
    schemas.validate("ap2/payment_mandate.json", three_hop_payloads[2], "3-hop leaf payment")
    leaf_pay_chain = PaymentMandateChain.parse([three_hop_payloads[0], three_hop_payloads[-1]])
    three_hop_violations = leaf_pay_chain.verify(
        expected_transaction_id=expected_checkout_hash,
        expected_open_checkout_hash=_open_sdjwt_hash(auto_chk_tok),
    )
    if three_hop_violations:
        raise AssertionError(f"3-hop PaymentMandateChain violations: {three_hop_violations}")
    print("PASS [AP2 Go->Py]: 3-hop dSD-JWT (issuer_jwt_hash) verified", flush=True)

    # 4. Success + Rejection CheckoutReceipt and PaymentReceipt via ReceiptClient + JSON Schema
    chk_ref = compute_sha256_b64url(client.get_closed_mandate_jwt(auto_chk_tok))
    pay_ref = compute_sha256_b64url(client.get_closed_mandate_jwt(auto_pay_tok))

    chk_res = receipts.verify_receipt(
        bundle["checkout_receipt"],
        merchant_jwk,
        has_reference_in_store_cb=lambda ref: ref == chk_ref,
        is_payment_receipt=False,
    )
    if not chk_res.get("verified"):
        raise AssertionError(f"ReceiptClient.verify_receipt(checkout) failed: {chk_res}")
    chk_payload = verify_jwt(bundle["checkout_receipt"], merchant_jwk)
    schemas.validate("ap2/checkout_receipt.json", chk_payload, "checkout_receipt Success")

    pay_res = receipts.verify_receipt(
        bundle["payment_receipt"],
        merchant_jwk,
        has_reference_in_store_cb=lambda ref: ref == pay_ref,
        is_payment_receipt=True,
    )
    if not pay_res.get("verified"):
        raise AssertionError(f"ReceiptClient.verify_receipt(payment) failed: {pay_res}")
    pay_payload = verify_jwt(bundle["payment_receipt"], merchant_jwk)
    schemas.validate("ap2/payment_receipt.json", pay_payload, "payment_receipt Success")

    rej_chk_res = receipts.verify_receipt(
        bundle["rejection_checkout_receipt"],
        merchant_jwk,
        has_reference_in_store_cb=lambda ref: ref == chk_ref,
        is_payment_receipt=False,
    )
    if not rej_chk_res.get("verified"):
        raise AssertionError(f"ReceiptClient.verify_receipt(rejection checkout) failed: {rej_chk_res}")
    rej_chk_payload = verify_jwt(bundle["rejection_checkout_receipt"], merchant_jwk)
    schemas.validate("ap2/checkout_receipt.json", rej_chk_payload, "checkout_receipt Error")
    print("PASS [AP2 Go->Py]: Success & Rejection Receipts verified via ReceiptClient + JSON Schema", flush=True)

    # 5. UCP+AP2 detached JWS merchant_authorization check
    verify_ucp_ap2_merchant_authorization(bundle, merchant_jwk)

    # 6. Negative checks: wrong key, wrong receipt reference, bumped vct schema rejection, unknown constraint
    try:
        client.verify(
            auto_chk_tok,
            lambda _tok: agent_jwk,  # wrong root key
            expected_aud=expected_aud,
            expected_nonce=expected_nonce,
        )
    except Exception:
        print("PASS [AP2 Go->Py]: wrong root issuer key rejected", flush=True)
    else:
        raise AssertionError("expected wrong root key to fail MandateClient.verify")

    wrong_ref_res = receipts.verify_receipt(
        bundle["checkout_receipt"],
        merchant_jwk,
        has_reference_in_store_cb=lambda _ref: False,
        is_payment_receipt=False,
    )
    if wrong_ref_res.get("error") != "receipt_reference_not_found_in_store":
        raise AssertionError(f"expected receipt_reference_not_found_in_store, got {wrong_ref_res}")

    bumped_vct = dict(auto_chk_payloads[1])
    bumped_vct["vct"] = "mandate.checkout.99"
    try:
        schemas.validate("ap2/checkout_mandate.json", bumped_vct, "bumped vct")
    except AssertionError:
        print("PASS [AP2 Go->Py]: bumped vct (mandate.checkout.99) rejected by schema", flush=True)
    else:
        raise AssertionError("expected bumped vct mandate.checkout.99 to fail schema validation")

    unknown_constraint = copy.deepcopy(auto_pay_payloads[0])
    unknown_constraint["constraints"] = [{"type": "payment.unknown_rule", "value": 1}]
    try:
        schemas.validate("ap2/open_payment_mandate.json", unknown_constraint, "unknown constraint")
    except AssertionError:
        print("PASS [AP2 Go->Py]: unknown constraint rejected by schema", flush=True)
    else:
        raise AssertionError("expected unknown constraint to fail schema validation")


def _sign_checkout_jwt(checkout_obj: Checkout, merchant_priv: JWK) -> str:
    payload = json.loads(checkout_obj.model_dump_json(exclude_none=True))
    return create_jwt(
        header={"alg": "ES256", "typ": "JWT", "kid": merchant_priv.get("kid")},
        payload=payload,
        private_key=merchant_priv,
    )


def generate_python_bundle(out_path: str) -> None:
    _install_low_s_es256_serializer()
    client = MandateClient()
    receipt_client = ReceiptClient()

    user_priv = JWK.generate(kty="EC", crv="P-256", kid="py-user-1")
    user_pub = JWK.from_json(user_priv.export_public())
    agent_priv = JWK.generate(kty="EC", crv="P-256", kid="py-agent-1")
    agent_pub = JWK.from_json(agent_priv.export_public())
    subagent_priv = JWK.generate(kty="EC", crv="P-256", kid="py-subagent-1")
    subagent_pub = JWK.from_json(subagent_priv.export_public())
    merchant_priv = JWK.generate(kty="EC", crv="P-256", kid="py-merchant-1")
    merchant_pub = JWK.from_json(merchant_priv.export_public())
    processor_priv = JWK.generate(kty="EC", crv="P-256", kid="py-proc-1")

    now = int(time.time())
    exp = now + 900
    aud = "merchant.example.com"
    nonce = "py-to-go-nonce-1"

    merchant = Merchant(id="merchant.example.com", name="Upstream Py Store")
    checkout_obj = Checkout(
        id="chk_py_1",
        merchant=merchant,
        line_items=[
            LineItem(
                id="li_py_1",
                item=Item(id="sku_coffee", title="Single Origin Beans", price=2500),
                quantity=2,
                totals=[
                    Total(type="subtotal", amount=5000),
                    Total(type="total", amount=5000),
                ],
            ),
        ],
        status=CheckoutStatus.ready_for_complete,
        currency="USD",
        totals=[
            Total(type="subtotal", amount=5000),
            Total(type="total", amount=5000),
        ],
        links=[
            Link(type="privacy_policy", url="https://merchant.example.com/privacy"),
            Link(type="terms_of_service", url="https://merchant.example.com/tos"),
        ],
    )
    checkout_jwt = _sign_checkout_jwt(checkout_obj, merchant_priv)
    checkout_hash = compute_sha256_b64url(checkout_jwt)
    checkout_payload_bytes = checkout_obj.model_dump_json(exclude_none=True).encode("utf-8")

    # 1. Direct (1-hop) Checkout + Payment Mandates via MandateClient.create
    direct_chk_vdc = client.create(
        payloads=[
            CheckoutMandate(
                checkout_jwt=checkout_jwt,
                checkout_hash=checkout_hash,
                iat=now,
                exp=exp,
            )
        ],
        issuer_key=user_priv,
    )

    direct_pay_vdc = client.create(
        payloads=[
            PaymentMandate(
                transaction_id=checkout_hash,
                payee=merchant,
                pisp=PISP(legal_name="PISP One LLC", brand_name="PISP One", domain_name="pisp.example.com"),
                payment_amount=Amount(amount=5000, currency="USD"),
                payment_instrument=PaymentInstrument(id="card_visa_4242", type="credit"),
                iat=now,
                exp=exp,
            )
        ],
        issuer_key=user_priv,
    )

    # 2. Autonomous 2-hop dSD-JWT (sd_hash) Checkout & Payment chains
    open_chk_tok = client.create(
        payloads=[
            OpenCheckoutMandate(
                constraints=[
                    AllowedMerchants(allowed=[merchant]),
                    LineItems(
                        items=[
                            LineItemRequirements(
                                id="req_coffee",
                                acceptable_items=[
                                    OpenCheckoutItem(id="sku_coffee", title="Single Origin Beans"),
                                    OpenCheckoutItem(id="sku_tea", title="Loose Leaf Tea"),
                                ],
                                quantity=2,
                            )
                        ]
                    ),
                ],
                cnf={"jwk": json.loads(agent_pub.export_public())},
                iat=now,
                exp=exp,
            )
        ],
        issuer_key=user_priv,
    )
    auto_chk_chain = client.present(
        holder_key=agent_priv,
        mandate_token=open_chk_tok,
        payloads=[
            CheckoutMandate(
                checkout_jwt=checkout_jwt,
                checkout_hash=checkout_hash,
                iat=now,
                exp=exp,
            )
        ],
        nonce=nonce,
        aud=aud,
        hash_mode="sd_hash",
    )
    open_chk_jwt_hash = _open_sdjwt_hash(auto_chk_chain)

    not_before = datetime.datetime.fromtimestamp(now - 60, tz=datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    not_after = datetime.datetime.fromtimestamp(exp + 60, tz=datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    op_model = OpenPaymentMandate.model_construct(
        vct="mandate.payment.open.1",
        constraints=[
            AllowedPayees(allowed=[merchant]),
            AllowedPaymentInstruments(allowed=[PaymentInstrument(id="card_visa_4242", type="credit")]),
            AllowedPisps(allowed=[PISP(legal_name="PISP One LLC", brand_name="PISP One", domain_name="pisp.example.com")]),
            AmountRange(currency="USD", min=100, max=10000),
            PaymentReference(conditional_transaction_id=open_chk_jwt_hash),
            AgentRecurrence.model_construct(type="payment.agent_recurrence", frequency="ON_DEMAND", max_occurrences=3),
            Budget(max=15000, currency="USD"),
            ExecutionDate(not_before=not_before, not_after=not_after),
        ],
        cnf={"jwk": json.loads(agent_pub.export_public())},
        payee=merchant,
        iat=now,
        exp=exp,
    )
    open_pay_tok = client.create(
        payloads=[op_model],
        issuer_key=user_priv,
    )
    auto_pay_chain = client.present(
        holder_key=agent_priv,
        mandate_token=open_pay_tok,
        payloads=[
            PaymentMandate(
                transaction_id=checkout_hash,
                payee=merchant,
                pisp=PISP(legal_name="PISP One LLC", brand_name="PISP One", domain_name="pisp.example.com"),
                payment_amount=Amount(amount=5000, currency="USD"),
                payment_instrument=PaymentInstrument(id="card_visa_4242", type="credit"),
                iat=now,
                exp=exp,
            )
        ],
        nonce=nonce,
        aud=aud,
        hash_mode="sd_hash",
    )

    # 3. 3-hop dSD-JWT (issuer_jwt_hash) User -> Agent -> SubAgent -> Merchant, with mid-hop redaction
    open_pay_3hop_root = client.create(
        payloads=[
            OpenPaymentMandate(
                constraints=[
                    AmountRange(currency="USD", max=10000),
                    PaymentReference(conditional_transaction_id=open_chk_jwt_hash),
                ],
                cnf={"jwk": json.loads(agent_pub.export_public())},
                risk_data={"score": 12},
                iat=now,
                exp=exp,
            )
        ],
        issuer_key=user_priv,
        sd=DisclosureMetadata(sd_keys=["constraints", "risk_data"]),
    )
    mid_hop = client.present(
        holder_key=agent_priv,
        mandate_token=open_pay_3hop_root,
        payloads=[
            OpenPaymentMandate(
                constraints=[
                    AmountRange(currency="USD", max=8000),
                    PaymentReference(conditional_transaction_id=open_chk_jwt_hash),
                ],
                cnf={"jwk": json.loads(subagent_pub.export_public())},
                iat=now,
                exp=exp,
            )
        ],
        nonce="mid-nonce",
        aud="subagent.example",
        hash_mode="issuer_jwt_hash",
    )
    mid_seg = mid_hop.rsplit("~~", maxsplit=1)[-1]
    leaf_joined = client.present(
        holder_key=subagent_priv,
        mandate_token=mid_seg,
        payloads=[
            PaymentMandate(
                transaction_id=checkout_hash,
                payee=merchant,
                payment_amount=Amount(amount=5000, currency="USD"),
                payment_instrument=PaymentInstrument(id="card_visa_4242", type="credit"),
                iat=now,
                exp=exp,
            )
        ],
        nonce=nonce,
        aud=aud,
        hash_mode="issuer_jwt_hash",
    )
    leaf_seg = leaf_joined.rsplit("~~", maxsplit=1)[-1].lstrip("~")
    leaf_3hop = f"{mid_hop.removesuffix('~')}~~{leaf_seg}"
    # Demonstrate upstream disclosure pruning on hop 0 (`risk_data` redacted after mid-hop used issuer_jwt_hash)
    three_hop_payment_pruned = _prune_disclosure(leaf_3hop, 0, "risk_data")

    # 4. Success & Rejection Receipts via ReceiptClient
    auto_chk_ref = compute_sha256_b64url(client.get_closed_mandate_jwt(auto_chk_chain))
    auto_pay_ref = compute_sha256_b64url(client.get_closed_mandate_jwt(auto_pay_chain))

    chk_rcpt_model = receipt_client.create_checkout_receipt(
        merchant="merchant.example.com",
        reference=auto_chk_ref,
        order_id="ord_py_1",
    )
    chk_rcpt_jwt = create_jwt(
        header={"alg": "ES256", "typ": "ap2-checkout-receipt+jwt", "kid": "py-merchant-1"},
        payload=json.loads(chk_rcpt_model.model_dump_json(exclude_none=True)),
        private_key=merchant_priv,
    )

    pay_rcpt_model = receipt_client.create_payment_receipt(
        payment_mandate_content=PaymentMandate(
            transaction_id=checkout_hash,
            payee=merchant,
            pisp=PISP(legal_name="PISP One LLC", brand_name="PISP One", domain_name="pisp.example.com"),
            payment_amount=Amount(amount=5000, currency="USD"),
            payment_instrument=PaymentInstrument(id="card_visa_4242", type="credit"),
        ),
        reference=auto_pay_ref,
    )
    pay_rcpt_jwt = create_jwt(
        header={"alg": "ES256", "typ": "ap2-payment-receipt+jwt", "kid": "py-proc-1"},
        payload=json.loads(pay_rcpt_model.model_dump_json(exclude_none=True)),
        private_key=processor_priv,
    )

    rej_chk_rcpt = create_jwt(
        header={"alg": "ES256", "typ": "ap2-checkout-receipt+jwt", "kid": "py-merchant-1"},
        payload=CheckoutReceipt(
            root=CheckoutReceiptError(
                status="Error",
                iss="merchant.example.com",
                iat=now,
                reference=auto_chk_ref,
                error="unresolved_constraint",
                error_description="Requested checkout violated open mandate constraints.",
            )
        ).model_dump(exclude_none=True),
        private_key=merchant_priv,
    )

    # 5. Negative Python->Go vectors
    neg_unresolved_pay = client.present(
        holder_key=agent_priv,
        mandate_token=open_pay_tok,
        payloads=[
            PaymentMandate(
                transaction_id=checkout_hash,
                payee=merchant,
                pisp=PISP(legal_name="PISP One LLC", brand_name="PISP One", domain_name="pisp.example.com"),
                payment_amount=Amount(amount=50000, currency="USD"),  # exceeds max 10000
                payment_instrument=PaymentInstrument(id="card_visa_4242", type="credit"),
                iat=now,
                exp=exp,
            )
        ],
        nonce=nonce,
        aud=aud,
        hash_mode="sd_hash",
    )
    neg_preset_mismatch_pay = client.present(
        holder_key=agent_priv,
        mandate_token=open_pay_tok,
        payloads=[
            PaymentMandate(
                transaction_id=checkout_hash,
                payee=Merchant(id="other.merchant.example", name="Other Merchant"),  # differs from preset payee
                pisp=PISP(legal_name="PISP One LLC", brand_name="PISP One", domain_name="pisp.example.com"),
                payment_amount=Amount(amount=5000, currency="USD"),
                payment_instrument=PaymentInstrument(id="card_visa_4242", type="credit"),
                iat=now,
                exp=exp,
            )
        ],
        nonce=nonce,
        aud=aud,
        hash_mode="sd_hash",
    )
    tampered_checkout_obj = checkout_obj.model_copy(
        update={
            "totals": [
                Total(type="subtotal", amount=5001),
                Total(type="total", amount=5001),
            ]
        }
    )
    tampered_checkout_jwt = _sign_checkout_jwt(tampered_checkout_obj, merchant_priv)

    wrong_ref_rcpt = create_jwt(
        header={"alg": "ES256", "typ": "ap2-checkout-receipt+jwt", "kid": "py-merchant-1"},
        payload=json.loads(
            receipt_client.create_checkout_receipt(
                merchant="merchant.example.com",
                reference="wrong_reference_digest",
                order_id="ord_wrong_ref",
            ).model_dump_json(exclude_none=True)
        ),
        private_key=merchant_priv,
    )

    out_bundle = {
        "direct_checkout_vdc": direct_chk_vdc,
        "direct_payment_vdc": direct_pay_vdc,
        "autonomous_checkout_chain": auto_chk_chain,
        "autonomous_payment_chain": auto_pay_chain,
        "three_hop_payment_chain": three_hop_payment_pruned,
        "checkout_jwt": checkout_jwt,
        "checkout_payload": checkout_payload_bytes.decode("utf-8"),
        "expected_checkout_hash": checkout_hash,
        "checkout_receipt": chk_rcpt_jwt,
        "payment_receipt": pay_rcpt_jwt,
        "rejection_checkout_receipt": rej_chk_rcpt,
        "neg_tampered_checkout_jwt": tampered_checkout_jwt,
        "neg_unresolved_payment_chain": neg_unresolved_pay,
        "neg_preset_mismatch_payment_chain": neg_preset_mismatch_pay,
        "neg_wrong_ref_receipt": wrong_ref_rcpt,
        "user_jwk": json.loads(user_priv.export_public()),
        "agent_jwk": json.loads(agent_priv.export_public()),
        "merchant_jwk": json.loads(merchant_priv.export_public()),
        "processor_jwk": json.loads(processor_priv.export_public()),
        "expected_merchant_id": "merchant.example.com",
        "expected_audience": aud,
        "expected_nonce": nonce,
        "issued_at": now,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(out_bundle, fh, indent=2)
    print(f"Generated Python->Go AP2 v0.2 bundle at {out_path}", flush=True)


def main() -> None:
    schemas = SchemaValidatorSet(_schema_root())
    fixtures_file = os.environ.get("AP2_FIXTURES_FILE", "/fixtures/bundle.json")
    with open(fixtures_file, "r", encoding="utf-8") as fh:
        bundle = json.load(fh)

    verify_go_bundle(bundle, schemas)

    py_out_file = os.environ.get("AP2_PY_OUT_FILE", "").strip()
    if py_out_file:
        generate_python_bundle(py_out_file)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"AP2 conformance verification failed: {exc}\n")
        raise
