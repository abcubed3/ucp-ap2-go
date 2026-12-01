# Signing Keys & Cloud KMS Guide

`ucp-ap2-go` accepts Go's standard `crypto.Signer` interface everywhere it signs requests, webhooks, mandates, or receipts. That lets you keep private keys inside **Google Cloud KMS, AWS KMS, Azure Key Vault, or an HSM** without loading raw key material into memory.

---

## 1. Choose the right key type

UCP HTTP signing and AP2 JWS signing allow different curves:

| What you are signing | Allowed key types | Recommended |
| --- | --- | --- |
| **UCP HTTP Requests & Webhooks** (`ucp/signing`, `rest`, `mcp`, `webhooks`) | **ECDSA P-256 only** (`ecdsa-p256-sha256`) | ECDSA P-256 |
| **AP2 Mandates, `merchant_authorization` & Receipts** (`ap2/vdc`, `ap2/receipt`, `ucp/ap2bridge`) | **ECDSA P-256** (`ES256`) or **Ed25519** (`EdDSA`) | ECDSA P-256 or Ed25519 |

> [!IMPORTANT]
> **Do not use Ed25519 for UCP HTTP or webhook signing.** `rest.NewClient`, `mcp.NewClient`, `webhooks.NewSender`, and `signing.ValidateP256Signer` reject Ed25519 keys at startup because UCP RFC 9421 requires `ecdsa-p256-sha256`. If you want one key type that works across both UCP and AP2, use **ECDSA P-256**.

---

## 2. Cache the public key once at startup

A naive `crypto.Signer` wrapper around Cloud KMS makes a network `GetPublicKey` RPC every time `signer.Public()` is called. Wrap your KMS signer once at startup so the public key is validated and cached in memory:

```go
// For UCP HTTP requests and webhooks (enforces ECDSA P-256):
cachedUCP, err := signing.ValidateP256Signer(kmsSigner)
if err != nil {
	return err
}

// For AP2 mandates, merchant_authorization, and receipts (P-256 or Ed25519):
cachedAP2, err := vdc.NewCachedPublicKeySigner(kmsSigner)
if err != nil {
	return err
}
```

Pass the cached wrapper into your clients, webhook senders, and `ap2bridge.CheckoutMiddlewareConfig` so `GetPublicKey` runs **once per process** instead of on every signature.

---

## 3. Production checklist

* **Set a bounded timeout inside `Sign`:** Go's `crypto.Signer.Sign` does not take a `context.Context`. Wrap your KMS `AsymmetricSign` RPC with a `2–3s` timeout so a stalled KMS call fails cleanly before the `10s` HTTP/webhook request timeout.
* **Return standard signature bytes:** For ECDSA P-256 (`ES256` / `ecdsa-p256-sha256`), return standard ASN.1 DER `(r, s)` bytes (the SDK converts to 64-byte IEEE P1363 automatically). For Ed25519 (`EdDSA`), return the raw 64-byte signature.
* **Rotate keys without downtime:** Publish both your current and upcoming public keys (with distinct `kid` values) under `signing_keys` in `/.well-known/ucp` before switching your active signing `KeyID`. Keep clocks synchronized with NTP (`30s` default skew tolerance; `5m` signature freshness window).

---

## 4. Estimating KMS quota (QPS)

Use this breakdown to size your Cloud KMS signing quota:

* **Merchant or Gateway:** **3 KMS `Sign` calls** per 1-turn checkout (`ap2.merchant_authorization`, `CheckoutReceipt`, and `order.created` webhook; **+1** if also signing `PaymentReceipt`).
* **Shopping Agent:** **4 KMS `Sign` calls** per 1-turn checkout (`CreateCheckout` HTTP request, 2 Closed Mandates, and `CompleteCheckout` HTTP request; **+1–2** if cart or update calls are used).

```text
Peak KMS Sign QPS = Peak Checkouts/s × Signatures per Checkout × 1.25 (retry headroom)
```

For example, a merchant gateway handling **100 checkouts/s** needs about `100 × 3 × 1.25 = 375 KMS Sign QPS` (and **0** `GetPublicKey` QPS when using cached signers). Above ~500 checkouts/s, consider wrapping short-lived local ECDSA P-256 keys with Cloud KMS.
