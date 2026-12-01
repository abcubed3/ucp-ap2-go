# Cloud KMS & HSM Signing Guide

`ucp-ap2-go` accepts Go's standard `crypto.Signer` interface uniformly across UCP HTTP/webhook signing, AP2 mandate issuance, detached `merchant_authorization`, and AP2 receipt signing. This lets production services keep private keys inside Google Cloud KMS, AWS KMS, Azure Key Vault, or PKCS#11 HSMs without exporting key material into process memory.

---

## Curve & Algorithm Rules

UCP and AP2 enforce distinct cryptographic algorithm allowlists. Verify your KMS key types before provisioning:

| Surface | Package(s) | Wire Standard | Permitted Key / Curve | JWA / RFC 9421 `alg` | Eager Validator / Wrapper |
| --- | --- | --- | --- | --- | --- |
| **UCP HTTP Requests & Webhooks** | `ucp/signing`, `ucp/transport/rest`, `ucp/transport/mcp`, `ucp/webhooks` | RFC 9421 HTTP Message Signatures + RFC 9530 `Content-Digest` | **ECDSA P-256 ONLY** (`*ecdsa.PublicKey` with `elliptic.P256()`) | `ecdsa-p256-sha256` | `signing.ValidateP256Signer` (`*signing.CachedP256Signer`) |
| **AP2 Mandates, `merchant_authorization` & Receipts** | `ap2/vdc`, `ap2/receipt`, `ucp/ap2bridge` | RFC 7515/7518 JWS & RFC 9901 SD-JWT (`kb+jwt`) | **ECDSA P-256** or **Ed25519** (`ed25519.PublicKey`) | `ES256` (P-256) or `EdDSA` (Ed25519) | `vdc.NewCachedPublicKeySigner` (`*vdc.CachedPublicKeySigner`) |

> [!IMPORTANT]
> **Do not reuse an Ed25519 key for UCP RFC 9421 HTTP signing.** `signing.ValidateP256Signer`, `rest.NewClient`, `mcp.NewClient`, `webhooks.NewSender`, `ucpcheck`, and `examples/merchant` eagerly reject Ed25519 (and P-384/RSA) keys at construction time because UCP RFC 9421 requires `ecdsa-p256-sha256`. Conversely, AP2 JWS flows (`ES256` and `EdDSA`) accept either P-256 or Ed25519.

### Signature Encoding & `crypto.Signer.Sign` Contract

1. **`ES256` / `ecdsa-p256-sha256` (ECDSA P-256):**
   * The SDK hashes the signing input with **SHA-256** and calls `signer.Sign(rand.Reader, digest[:], crypto.SHA256)`.
   * Your `crypto.Signer` (including Cloud KMS asymmetric signing keys such as `EC_SIGN_P256_SHA256`) **must return standard ASN.1 DER** `(SEQUENCE { r INTEGER, s INTEGER })`.
   * Both `ap2/vdc` (`ES256DERToP1363`) and `ucp/signing` automatically validate scalar ranges and transcode ASN.1 DER into fixed-width 64-byte IEEE P1363 (`R || S`) signatures per RFC 7518 §3.4 and RFC 9421.
2. **`EdDSA` (Ed25519 — AP2 JWS / SD-JWT only):**
   * `ap2/vdc` calls `signer.Sign(rand.Reader, rawASCIIInput, crypto.Hash(0))` over the unhashed ASCII `<header>.<payload>` signing input and expects a raw 64-byte Ed25519 signature.

---

## Eager Validation & Public-Key Caching

In naive `crypto.Signer` wrappers backed by Cloud KMS, calling `signer.Public()` performs a network `GetPublicKey` RPC. Both UCP and AP2 signers inspect `signer.Public()` to verify curve compatibility, derive JWK coordinates, or check `kid` bindings.

Use the SDK's caching wrappers at startup to fail fast on misconfigured keys and eliminate all per-request `GetPublicKey` RPCs:

* **For UCP RFC 9421 (`ucp/signing`):**
  ```go
  cachedUCP, err := signing.ValidateP256Signer(kmsSigner)
  if err != nil {
      // Fails eagerly on nil, Ed25519, P-384, or RSA keys with explicit
      // P-256 vs. AP2 P-256/Ed25519 diagnostic context.
      return err
  }
  pubKey := cachedUCP.PublicKey() // *ecdsa.PublicKey (cached; zero RPCs)
  ```
* **For AP2 JWS / `ap2bridge` (`ap2/vdc`):**
  ```go
  cachedAP2, err := vdc.NewCachedPublicKeySigner(kmsSigner)
  if err != nil {
      // Validates signer.Public() once (*ecdsa.PublicKey P-256 or ed25519.PublicKey).
      return err
  }
  ```

`rest.NewClient`, `mcp.NewClient`, `webhooks.NewSender`, `ap2bridge.SignCheckout`, and `ap2bridge.SignCheckoutRaw` automatically apply these wrappers internally, and wrapping your KMS signer once at startup guarantees `Public()` is invoked **once per process** across millions of signatures.

---

## Contexts, Timeouts, and Validity Windows

Because Go's `crypto.Signer.Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts)` does not accept a `context.Context`:

* **Bound KMS RPC Timeouts Inside Your `crypto.Signer` Adapter:** Wrap the underlying KMS SDK `AsymmetricSign` call in `context.WithTimeout(context.Background(), 2*time.Second)` (or `3–5s` depending on regional SLOs) rather than blocking indefinitely.
* **Align With Transport & Protocol Windows:**
  * `discovery.DefaultRequestTimeout` and `webhooks.DefaultRequestTimeout` default to `10s`. Keeping individual KMS `Sign` calls under `2s` leaves headroom for HTTP round-trips and webhook retries.
  * `signing.DefaultMaxSignatureAge` (`5m`, skew `30s`) and `vdc.DefaultMaxKeyBindingAge` (`5m`) govern signature freshness; ensure NTP / clock synchronization on all signing hosts.
* **Key Rotation:** Publish both the active and upcoming keys in `/.well-known/ucp` `signing_keys` (with distinct `kid` values and `use: "sig"`) before switching the active signing `KeyID`. `ProfileKeyResolver` rejects empty `kid` headers whenever multiple signing keys are published, so always set an explicit `KeyID`.

---

## Per-Checkout KMS QPS Sizing Math

A complete UCP + AP2 autonomous checkout executes **4 to 8 asymmetric KMS `Sign` operations** across the participating actors (and **0** `GetPublicKey` calls when using `CachedP256Signer` / `CachedPublicKeySigner`):

| Lifecycle Turn | Actor | Operation | Key / Alg | Signatures |
| --- | --- | --- | --- | --- |
| *Up-front delegation (amortized)* | *Human User* | *Open Checkout + Open Payment Mandates* | *AP2 P-256/Ed25519* | *0 per checkout (reused within budget/TTL)* |
| `CreateCart` / `UpdateCart` *(optional)* | Agent | RFC 9421 HTTP Request | UCP P-256 | 0–2 |
| `CreateCheckout` | Agent | RFC 9421 HTTP Request | UCP P-256 | 1 |
| `CreateCheckout` | Merchant / Gateway | `ap2.merchant_authorization` detached JWS | AP2 P-256/Ed25519 | 1 |
| `UpdateCheckout` *(optional)* | Agent + Merchant | RFC 9421 + re-signed `merchant_authorization` | UCP P-256 + AP2 | 0–2 |
| `CompleteCheckout` | Agent | Closed Checkout Mandate + Closed Payment Mandate (+ `kb+jwt` if distinct) | AP2 P-256/Ed25519 | 2 |
| `CompleteCheckout` | Agent | RFC 9421 HTTP Request | UCP P-256 | 1 |
| `CompleteCheckout` | Merchant / Gateway | `CheckoutReceipt` JWS (`SignCheckoutReceipt`) | AP2 P-256/Ed25519 | 1 |
| `CompleteCheckout` *(if merchant acts as processor)* | Payment Processor | `PaymentReceipt` JWS (`SignPaymentReceipt`) | AP2 P-256/Ed25519 | *(0–1)* |
| `order.created` Webhook | Merchant / Gateway | RFC 9421 HTTP Request (`webhooks.Sender.Deliver`) | UCP P-256 | 1 |

### Sizing Formula

$$\text{Peak KMS Sign QPS} = \text{Peak Checkouts/s} \times \text{Signatures per Checkout} \times \text{Retry Headroom}$$

* **Baseline 1-turn checkout (no cart/update turns):**
  * **Merchant / Gateway:** `merchant_authorization` (1) + `CheckoutReceipt` (1) + `order.created` webhook (1) = **3 KMS `Sign` calls per checkout** (+1 if also issuing `PaymentReceipt`).
  * **Shopping Agent:** `CreateCheckout` HTTP (1) + Closed Checkout/Payment Mandates (2) + `CompleteCheckout` HTTP (1) = **4 KMS `Sign` calls per checkout** (with `kb+jwt` signed by the same `HolderSigner` or reuse; +1–2 if cart/update turns are used).
  * **Combined ecosystem / self-hosted test:** **4–8 signatures per checkout** depending on whether cart/update turns and processor receipts are included.
* **Retry Headroom:** `ucp/webhooks.Sender` retries `429` and `5xx` responses up to `4` attempts (`DefaultMaxAttempts = 4`), re-signing each attempt with a fresh `created` timestamp. Apply at least a **1.25x–1.5x** multiplier for transient retry bursts and webhook fan-out (`order.updated`, `order.fulfilled`).
* **Example (100 checkouts/s merchant gateway):** `100 × 3 × 1.25 = 375 KMS Sign QPS` (well within standard regional Cloud KMS EC P-256 quotas, whereas uncached `Public()` lookups would have doubled RPC volume to 750 QPS). For gateways exceeding ~500 checkouts/s, consider envelope-encrypted short-lived local ECDSA P-256 keys wrapped by Cloud KMS so per-request signing remains in memory while root trust stays KMS-backed.
