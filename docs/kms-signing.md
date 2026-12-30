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

## 2. Implement a `crypto.Signer` KMS adapter

Go's `crypto.Signer.Public()` method does not return an `error`. Do **not** fetch the public key lazily inside `Public()`—if an RPC fails and `Public()` returns `nil`, the SDK surfaces a misleading `signing.ErrUnsupportedAlgorithm` (in `ucp/signing`) or `vdc.ErrAlgDisallowed` (in `ap2/vdc`) instead of the underlying KMS error.

Instead, fetch and parse the public key eagerly in your adapter constructor, and honor the SDK's `Sign` hashing contract:

| Key type | `opts.HashFunc()` passed by SDK | `digest` passed to `Sign()` | Signature bytes `Sign()` must return |
| --- | --- | --- | --- |
| **ECDSA P-256** (`ecdsa-p256-sha256` / `ES256`) | `crypto.SHA256` | Pre-hashed 32-byte SHA-256 digest (do **not** hash again) | Standard **ASN.1 DER** `(r, s)` bytes (SDK transcodes to 64-byte IEEE P1363 and normalizes low-S automatically) |
| **Ed25519** (`EdDSA`) | `crypto.Hash(0)` | Raw unhashed signing input bytes | Raw **64-byte** Ed25519 signature |

```go
type KMSSigner struct {
	client     KMSClient // your Cloud KMS / AWS KMS / Vault client
	keyVersion string
	pub        crypto.PublicKey
}

// NewKMSSigner fetches and parses the public key once at startup so RPC or
// parsing errors fail fast instead of returning nil from Public().
func NewKMSSigner(ctx context.Context, client KMSClient, keyVersion string) (*KMSSigner, error) {
	pemBytes, err := client.GetPublicKeyPEM(ctx, keyVersion)
	if err != nil {
		return nil, fmt.Errorf("kms get public key: %w", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("kms public key is not valid PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("kms parse public key: %w", err)
	}
	return &KMSSigner{
		client:     client,
		keyVersion: keyVersion,
		pub:        pub,
	}, nil
}

func (s *KMSSigner) Public() crypto.PublicKey {
	return s.pub
}

func (s *KMSSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	switch opts.HashFunc() {
	case crypto.SHA256:
		// ECDSA P-256: digest is already a 32-byte SHA-256 hash; return ASN.1 DER bytes.
		return s.client.AsymmetricSignDigestSHA256(ctx, s.keyVersion, digest)
	case crypto.Hash(0):
		// Ed25519: digest is the raw unhashed signing input; return raw 64-byte signature.
		return s.client.AsymmetricSignRaw(ctx, s.keyVersion, digest)
	default:
		return nil, fmt.Errorf("unsupported hash function: %v", opts.HashFunc())
	}
}
```

---

## 3. Validate and cache the public key once at startup

Even if your `crypto.Signer` caches the public key internally, wrap it once at startup with the SDK's caching wrappers. This validates the curve/algorithm up front, caches parsed key metadata (`*ecdsa.PublicKey`, JWA `alg`, and `*vdc.JWK`), and guarantees a third-party `crypto.Signer` wrapper never triggers per-signature `GetPublicKey` RPCs:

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

Pass the cached wrapper into your clients, webhook senders, `ap2bridge.CheckoutMiddlewareConfig`, and `receipt.SignCheckoutReceipt` / `receipt.SignPaymentReceipt` calls so `Public()` runs **once per process** instead of on every signature.

---

## 4. Production checklist

* **Set a bounded timeout inside `Sign`:** Go's `crypto.Signer.Sign` does not take a `context.Context`. Wrap your KMS `AsymmetricSign` RPC with a `2–3s` timeout so a stalled KMS call fails cleanly before the `10s` HTTP/webhook request timeout.
* **Return standard signature bytes:** For ECDSA P-256 (`ES256` / `ecdsa-p256-sha256`), pass the pre-hashed 32-byte SHA-256 digest to KMS and return standard ASN.1 DER `(r, s)` bytes (the SDK converts to 64-byte IEEE P1363 automatically). For Ed25519 (`EdDSA`), sign the raw unhashed bytes (`crypto.Hash(0)`) and return the raw 64-byte signature.
* **Rotate keys without downtime:** Publish both your current and upcoming public keys (with distinct `kid` values) under `keys` in `/.well-known/ucp` before switching your active signing `KeyID`. Keep clocks synchronized with NTP (`30s` default skew tolerance; `5m` signature freshness window).

---

## 5. Estimating KMS quota (QPS)

Use this breakdown to size your Cloud KMS signing quota:

* **Merchant or Gateway:** **3 KMS `Sign` calls** per 1-turn checkout (`ap2.merchant_authorization`, `CheckoutReceipt`, and `order.created` webhook; **+1** if also signing `PaymentReceipt`).
* **Shopping Agent:** **4 KMS `Sign` calls** per 1-turn checkout (`CreateCheckout` HTTP request, 2 Closed Mandates, and `CompleteCheckout` HTTP request; **+1–2** if cart or update calls are used).

```text
Peak KMS Sign QPS = Peak Checkouts/s × Signatures per Checkout × 1.25 (retry headroom)
```

For example, a merchant gateway handling **100 checkouts/s** needs about `100 × 3 × 1.25 = 375 KMS Sign QPS` (and **0** `GetPublicKey` QPS when using cached signers). Above ~500 checkouts/s, consider wrapping short-lived local ECDSA P-256 keys with Cloud KMS.
