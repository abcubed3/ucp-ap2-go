# ap2 — Agent Payments Protocol (`v0.2`) Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/abcubed3/ucp-ap2-go/ap2.svg)](https://pkg.go.dev/github.com/abcubed3/ucp-ap2-go/ap2)

Pure-Go implementation of the **Agent Payments Protocol (AP2 `v0.2`)** using **only the Go standard library**.

## Install

Requires **Go 1.27+**:

```sh
go get github.com/abcubed3/ucp-ap2-go/ap2@v0.1.3
```

## Zero-Dependency Guarantee

* `ap2/go.mod` contains **zero `require` directives** and **zero `replace` directives**.
* `ap2` has **zero** dependency on `ucp`, `modelcontextprotocol/go-sdk`, or OpenTelemetry SDKs, so you can embed AP2 mandates, verification, receipts, and A2A envelopes in any payment processor, A2A agent, or x402 service without pulling external dependencies.

## Package Map

| Package | Purpose |
| --- | --- |
| `github.com/abcubed3/ucp-ap2-go/ap2` | Module root exporting `SpecVersion = "v0.2"` |
| `github.com/abcubed3/ucp-ap2-go/ap2/jcs` | RFC 8785 JSON Canonicalization Scheme (`Canonicalize`, `CanonicalizeExcluding`, `DigestSHA256Base64URL`, `DigestSHA256Base64URLExcluding`) with UTF-16 sorting, duplicate-key rejection, and copy-safe `sync.Pool` buffers |
| `github.com/abcubed3/ucp-ap2-go/ap2/mandate` | `OpenCheckoutMandate`, `ClosedCheckoutMandate`, `OpenPaymentMandate`, `ClosedPaymentMandate`, integer minor-unit `Money` (`int64`), `Constraints`, and fluent `New*Builder()` constructors |
| `github.com/abcubed3/ucp-ap2-go/ap2/vdc` | RFC 7517/7638 `JWK` (`ES256` P-256 and `EdDSA` Ed25519), JWS & detached JWS (`SignJWS`, `SignDetachedJWS`, `VerifyJWS`, `VerifyDetachedJWS`), `NewCachedPublicKeySigner`, RFC 9901 SD-JWT + `kb+jwt`, and one-call `Issue*Mandate` helpers |
| `github.com/abcubed3/ucp-ap2-go/ap2/verify` | Stateless `VerifyDirect` / `VerifyDirectContext` and `VerifyAutonomous` / `VerifyAutonomousContext` verifiers with checkout payload hashing or `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path verification |
| `github.com/abcubed3/ucp-ap2-go/ap2/receipt` | Signed `CheckoutReceipt` (`ap2-checkout-receipt+jwt`) and `PaymentReceipt` (`ap2-payment-receipt+jwt`) JWS issuance and verification |
| `github.com/abcubed3/ucp-ap2-go/ap2/a2a` | Agent2Agent (`A2A`) `DataPart` helpers (`EmbedMandateBundle`, `ExtractMandateBundle`, `EmbedReceiptBundle`, `ExtractReceiptBundle`) |
| `github.com/abcubed3/ucp-ap2-go/ap2/telemetry` | Zero-dependency `Observer` and active `SpanObserver` (`StartVerify`, `Nop`, `Safe`) |

---

## One-Call Mandate Issuance (`ap2/vdc`)

Use `mandate.New*Builder()` paired with the typed one-call `vdc.IssueOpenCheckoutMandate`, `vdc.IssueOpenPaymentMandate`, `vdc.IssueClosedCheckoutMandate`, and `vdc.IssueClosedPaymentMandate` helpers—no untyped `map[string]any` claim assembly required.

These helpers validate the mandate struct, populate registered JWT claims (`jti`, `iat`, `nbf`, `exp`, `iss`, `sub`, `aud`), selectively disclose requested fields, derive `cnf` from `KeyBinding.HolderSigner` if omitted, and attach the `kb+jwt` binding:

```go
userJWK, _ := vdc.JWKFromPublicKey(userSigner.Public())
agentJWK, _ := vdc.JWKFromPublicKey(agentSigner.Public())

// 1. Human buyer issues an Open Payment Mandate delegated to the agent's key.
op, err := mandate.NewOpenPaymentMandateBuilder().
	MandateID("mnd_op_1").
	Issuer("did:web:buyer.example").
	Subject("agent:shopper").
	MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
	AllowedMerchants("merchant.example.com").
	AllowedInstruments("card_visa_4242").
	IssuedAt(now.Unix()).
	ExpiresAt(exp).
	Build()
if err != nil {
	return err
}

openPayVDC, err := vdc.IssueOpenPaymentMandate(userSigner, op, vdc.MandateIssueOptions{
	CNF:                 agentJWK,
	SelectivelyDisclose: []string{"constraints"},
	KeyBinding: &vdc.KeyBindingOptions{
		Audience:     "merchant.example.com",
		Nonce:        "nonce-123",
		IssuedAt:     now.Unix(),
		HolderSigner: agentSigner,
	},
})

// 2. Agent issues a Closed Checkout Mandate bound to the canonical checkout digest.
checkoutHash, _ := jcs.DigestSHA256Base64URLExcluding(checkoutJSON, "ap2")
cc, err := mandate.NewClosedCheckoutMandateBuilder().
	MandateID("mnd_cc_1").
	CheckoutID("chk_1").
	MerchantID("merchant.example.com").
	CheckoutHash(checkoutHash).
	OpenCheckoutMandateHash(vdc.DigestToken(openChkVDC)).
	Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
	IssuedAt(now.Unix()).
	ExpiresAt(exp).
	Build()

closedChkVDC, err := vdc.IssueClosedCheckoutMandate(agentSigner, cc, vdc.MandateIssueOptions{
	KeyID: "agent-k1",
})
```

For Cloud KMS / HSM `crypto.Signer` implementations, wrap your signer once at startup with `vdc.NewCachedPublicKeySigner(kmsSigner)` so `Public()` is validated once (`ES256` P-256 or `EdDSA` Ed25519) and cached across signatures.

---

## Stateless Chain Verification (`ap2/verify`)

Use `verify.VerifyDirectContext` for human-present Direct flows or `verify.VerifyAutonomousContext` for delegated Open-to-Closed Autonomous flows:

```go
summary, err := verify.VerifyAutonomousContext(ctx, verify.AutonomousInput{
	OpenCheckoutVDC:    openChkVDC,
	OpenPaymentVDC:     openPayVDC,
	ClosedCheckoutVDC:  closedChkVDC,
	ClosedPaymentVDC:   closedPayVDC,
	CheckoutPayload:    checkoutJSON, // or omit and pass ExpectedCheckoutDigest + ExpectedTotal
	UserPublicKey:      userJWK,
	ExpectedMerchantID: "merchant.example.com",
	ExpectedAudience:   "merchant.example.com",
	ExpectedNonce:      "nonce-123",
}, verify.VerifyOptions{
	Observer: ap2Observer, // optional ap2/telemetry.Observer or SpanObserver
})
```

### Proxy Fast-Path Digest Verification

When a reverse proxy has already persisted `{CheckoutHash, TotalAmount, Currency}` from `CreateCheckout` and forwards `CompleteCheckout` without re-fetching raw checkout JSON, set `ExpectedCheckoutDigest` and `ExpectedTotal` instead of `CheckoutPayload`:

```go
summary, err := verify.VerifyDirectContext(ctx, verify.DirectInput{
	ClosedCheckoutVDC:      closedChkVDC,
	ClosedPaymentVDC:       closedPayVDC,
	ExpectedCheckoutDigest: savedHash,
	ExpectedTotal:          &mandate.Money{AmountMinor: 19900, Currency: "USD"},
	UserPublicKey:          userJWK,
	ExpectedMerchantID:     "merchant.example.com",
}, verify.VerifyOptions{})
```

If neither `CheckoutPayload` nor both `ExpectedCheckoutDigest` and `ExpectedTotal` are supplied, `verify` fails closed with `verify.ErrMissingCheckoutBinding` unless `VerifyOptions.AllowMissingCheckoutPayload` is explicitly set (for decoupled payment processors).

> [!IMPORTANT]
> `ap2/verify` is intentionally **pure and stateless**. Production merchants and processors must pair it with a durable anti-replay and cumulative-budget store (keyed by closed-mandate digests/`jti` for replay protection and the immutable issuer-signed `OpenPaymentIssuerHash`—not the presentation-dependent `OpenPaymentMandateHash`—for cumulative open-payment budget tracking)—see [../docs/state-stores.md](../docs/state-stores.md) and [../SECURITY.md](../SECURITY.md).

---

## Signed Checkout & Payment Receipts (`ap2/receipt`)

Bind merchant order confirmation (`CheckoutReceipt`) and processor settlement (`PaymentReceipt`) cryptographically to verified mandate hashes:

```go
chkReceiptJWS, err := receipt.SignCheckoutReceipt(merchantSigner, receipt.CheckoutReceipt{
	ReceiptID:           "rcpt_chk_1",
	OrderID:             "ord_1",
	MerchantID:          "merchant.example.com",
	CheckoutMandateHash: summary.CheckoutMandateHash,
	Total:               summary.Total,
	IssuedAt:            now.Unix(),
}, receipt.WithKeyID("merchant-k1"))

payReceiptJWS, err := receipt.SignPaymentReceipt(processorSigner, receipt.PaymentReceipt{
	ReceiptID:           "rcpt_pay_1",
	TransactionID:       "txn_1",
	ProcessorID:         "psp.example.com",
	PaymentMandateHash:  summary.PaymentMandateHash,
	CheckoutReceiptHash: receipt.DigestReceipt(chkReceiptJWS),
	Amount:              summary.Amount,
	Status:              receipt.StatusCaptured, // authorized | captured | settled | failed
	IssuedAt:            now.Unix(),
}, receipt.WithKeyID("psp-k1"))

verifiedChk, err := receipt.VerifyCheckoutReceipt(merchantPub, chkReceiptJWS, summary.CheckoutMandateHash)
verifiedPay, err := receipt.VerifyPaymentReceipt(processorPub, payReceiptJWS, summary.PaymentMandateHash, receipt.DigestReceipt(chkReceiptJWS))
```

---

## A2A `DataPart` Envelopes (`ap2/a2a`)

Serialize and extract AP2 mandate and receipt bundles inside Agent2Agent (`A2A`) `DataPart` structures (`extension_uri: "https://ap2-protocol.org/a2a/v0.2"`) with zero A2A SDK dependency:

```go
mandatePart, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
	Mode:                  "autonomous",
	OpenCheckoutMandate:   openChkVDC,
	OpenPaymentMandate:    openPayVDC,
	ClosedCheckoutMandate: closedChkVDC,
	ClosedPaymentMandate:  closedPayVDC,
	CheckoutPayload:       checkoutJSON,
})
extractedMandates, err := a2a.ExtractMandateBundle(mandatePart)

receiptPart, err := a2a.EmbedReceiptBundle(a2a.ReceiptBundle{
	CheckoutReceipt: chkReceiptJWS,
	PaymentReceipt:  payReceiptJWS,
})
extractedReceipts, err := a2a.ExtractReceiptBundle(receiptPart)
```

For a complete runnable CLI demonstration, see [../examples/ap2-autonomous-flow/main.go](../examples/ap2-autonomous-flow/main.go) and [ap2/example_test.go](example_test.go).
