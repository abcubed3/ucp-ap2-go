# ap2 — Agent Payments Protocol (`v0.2`) Go SDK

[![Go Reference](https://pkg.go.dev/badge/ap2.abcubed3.dev.svg)](https://pkg.go.dev/ap2.abcubed3.dev)

Pure-Go implementation of the **Agent Payments Protocol (AP2 `v0.2`)** using **only the Go standard library**.

## Install

Requires **Go 1.27+**:

```sh
go get ap2.abcubed3.dev@v0.7.0
```

## Zero-Dependency Guarantee

* `ap2/go.mod` contains **zero `require` directives** and **zero `replace` directives**.
* `ap2` has **zero** dependency on `ucp`, `modelcontextprotocol/go-sdk`, or OpenTelemetry SDKs, so you can embed AP2 mandates, verification, receipts, and A2A envelopes in any payment processor, A2A agent, or x402 service without pulling external dependencies.

## Package Map

| Package | Purpose |
| --- | --- |
| `ap2.abcubed3.dev` | Module root exporting `SpecVersion = "v0.2"` |
| `ap2.abcubed3.dev/spec` | Embedded official AP2 v0.2 Draft 2020-12 JSON Schemas (mandates, receipts, shared types) and SHA-256 `lock.json` integrity verification (`DefaultRegistry`, `Load`, `LoadFromFS`) |
| `ap2.abcubed3.dev/jcs` | RFC 8785 JSON Canonicalization Scheme (`Canonicalize`, `CanonicalizeExcluding`, `DigestSHA256Base64URL`, `DigestSHA256Base64URLExcluding`) with UTF-16 sorting, duplicate-key rejection, and copy-safe `sync.Pool` buffers |
| `ap2.abcubed3.dev/mandate` | `OpenCheckoutMandateV2`, `OpenPaymentMandateV2`, `CheckoutMandate`, `PaymentMandate` (+ v0.1 compatibility types), integer minor-unit `Amount`/`Money` (`int64`), `Constraint` types, and fluent `New*Builder()` constructors |
| `ap2.abcubed3.dev/vdc` | RFC 7517/7638 `JWK` (`ES256`/`ES384`/`ES512` and `EdDSA`), JWS & detached JWS, `NewCachedPublicKeySigner`, RFC 9901 SD-JWT & delegated `dSD-JWT` chains (`DelegateMandate`, `SelectMinimalMandateDisclosures`) + `kb+jwt`, `SignCheckoutJWT`, and `Issue*Mandate` helpers |
| `ap2.abcubed3.dev/verify` | Stateless `VerifyDirectContext`, `VerifyAutonomousContext`, and 5-step `VerifyDispute` verifiers supporting `CheckoutPayload`, `checkout_jwt`, or `ExpectedCheckoutDigest` + `ExpectedTotal` fast-path verification |
| `ap2.abcubed3.dev/receipt` | Signed Success and Rejection (`Error`) `CheckoutReceipt` (`ap2-checkout-receipt+jwt`) and `PaymentReceipt` (`ap2-payment-receipt+jwt`) JWS issuance (`IssueCheckoutSuccessReceipt`, `IssueCheckoutRejectionReceipt`, `IssuePaymentSuccessReceipt`, `IssuePaymentRejectionReceipt`) and verification |
| `ap2.abcubed3.dev/delegation` | OpenID4VP `com.emvco.dpc` delegation verification (`VerifyDPCDelegationResponse`), RFC 8785 transaction-data digests, high-entropy nonces, and Agent ↔ Credential Provider delegation proofs |
| `ap2.abcubed3.dev/agent` | Shopping Agent `MandateSigner` with constraint-matching (`EscalationRequiredError`), atomic anti-double-spend `MandateStore` leases (`NewMemoryMandateStoreWithOptions`), optional `SignLeaseUsageStore`, and `unresolved_constraint` Rejection Receipt handle unlock |
| `ap2.abcubed3.dev/provider` | Credential Provider `CredentialProvider` (`IssuePaymentCredential`, `RecordPaymentReceipt`), `PaymentTokenStore` (`NewMemoryPaymentTokenStoreWithOptions`, `NewMemoryPaymentTokenStoreWithClock`), optional `RecurrencePaymentTokenStore`, `CommitAtPaymentTokenStore`, and `ContextReferenceStore`, atomic budget/use reservation, and `composite_jws` / `opaque` payment credentials |
| `ap2.abcubed3.dev/processor` | Merchant Payment Processor (`Processor`) mandate verification, `SettlementStore` SPI (`NewMemorySettlementStoreWithOptions`, `NewMemorySettlementStore`) for atomic replay and concurrent double-settlement protection, `OnSettlementStoreError` / `SettleResult.SettlementStoreErr` error surfacing, authorization dispatch, and signed `PaymentReceipt` issuance |
| `ap2.abcubed3.dev/ap2check` | Reusable contract test suites (`RunMandateStoreSuite`, `RunPaymentTokenStoreSuite`, `RunSettlementStoreSuite`) for verifying custom durable `MandateStore`, `PaymentTokenStore`, and `SettlementStore` implementations under `go test -race` |
| `ap2.abcubed3.dev/a2a` | Agent2Agent (`A2A` v1) `DataPart` helpers (`EncodeV1MandateDataParts`, `ExtractMandatesFromDataParts`, `EncodeV1ReceiptDataParts`, `ExtractReceiptsFromDataParts`) |
| `ap2.abcubed3.dev/telemetry` | Zero-dependency `Observer`, active `SpanObserver`, v0.2 `RoleObserver` (`StartVerify`, `StartRoleOp`, `Nop`, `Safe`), `MultiObserver`, and `SlogObserver` (redacting JWTs, PANs, emails, auth headers, URL userinfo, and CRLF before 512-byte truncation) |

---

## One-Call Mandate Issuance (`ap2/vdc`)

Use `mandate.New*Builder()` paired with the typed `vdc.IssueOpenCheckoutMandateV2`, `vdc.IssueOpenPaymentMandateV2`, `vdc.IssueDirectCheckoutMandate`, `vdc.IssueDirectPaymentMandate`, and `vdc.DelegateMandate` helpers—no untyped `map[string]any` claim assembly required.

These helpers validate the mandate struct, populate registered JWT/SD-JWT claims (`vct`, `jti`, `iat`, `exp`, `cnf`, `_sd_alg`), selectively disclose requested claims, and append delegated `dSD-JWT` hops + `kb+jwt` key binding:

```go
agentJWK, _ := vdc.JWKFromPublicKey(agentSigner.Public())
checkoutJWT, checkoutHash, _ := vdc.SignCheckoutJWT(merchantSigner, checkoutJSON, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})

// 1. Human buyer issues Open Checkout & Payment Mandates delegated to the agent's key.
oc, err := mandate.NewOpenCheckoutMandateV2Builder().
	CNF(map[string]any{"jwk": agentJWK}).
	AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
		Allowed: []mandate.Merchant{{ID: "merchant.example.com", Name: "Example Store"}},
	}).
	IssuedAt(now.Unix()).
	ExpiresAt(exp).
	Build()
openChkVDC, err := vdc.IssueOpenCheckoutMandateV2(userSigner, oc, vdc.MandateIssueOptions{})
openChkSDHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkVDC)

op, err := mandate.NewOpenPaymentMandateV2Builder().
	CNF(map[string]any{"jwk": agentJWK}).
	AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
	AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 25000}).
	IssuedAt(now.Unix()).
	ExpiresAt(exp).
	Build()
openPayVDC, err := vdc.IssueOpenPaymentMandateV2(userSigner, op, vdc.MandateIssueOptions{})

// 2. Agent delegates Open -> Closed Checkout & Payment chains bound to the checkout digest.
cc, _ := mandate.NewCheckoutMandateBuilder().
	CheckoutJWT(checkoutJWT).
	CheckoutHash(checkoutHash).
	IssuedAt(now.Unix()).
	ExpiresAt(exp).
	Build()
chkChain, err := vdc.DelegateMandate(openChkVDC, agentSigner, vdc.DelegateHopOptions{
	Audience: "merchant.example.com",
	Nonce:    "nonce-123",
	IssuedAt: now.Unix(),
}, cc)

cp, _ := mandate.NewPaymentMandateBuilder().
	TransactionID(checkoutHash).
	Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Example Store"}).
	PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
	PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
	IssuedAt(now.Unix()).
	ExpiresAt(exp).
	Build()
payChain, err := vdc.DelegateMandate(openPayVDC, agentSigner, vdc.DelegateHopOptions{
	Audience: "merchant.example.com",
	Nonce:    "nonce-123",
	IssuedAt: now.Unix(),
}, cp)
```

For Cloud KMS / HSM `crypto.Signer` implementations, wrap your signer once at startup with `vdc.NewCachedPublicKeySigner(kmsSigner)` so `Public()` is validated once (`ES256`/`ES384`/`ES512` or `EdDSA`) and cached across signatures.

---

## Stateless Chain Verification & Dispute Auditing (`ap2/verify`)

Use `verify.VerifyDirectContext` for human-present Direct flows, `verify.VerifyAutonomousContext` for delegated `dSD-JWT` Open-to-Closed Autonomous flows, and `verify.VerifyDispute` for 5-step third-party arbitration:

```go
summary, err := verify.VerifyAutonomousContext(ctx, verify.AutonomousV2Input{
	CheckoutMandateChain: chkChain,
	PaymentMandateChain:  payChain,
}, verify.ChainVerifyOptions{
	RootKey:           userSigner.Public(),
	MerchantPublicKey: merchantSigner.Public(),
	CheckoutPayload:   checkoutJSON, // or omit and pass ExpectedCheckoutDigest + ExpectedTotal
	ExpectedTotal:     &mandate.Amount{Amount: 19900, Currency: "USD"},
	ExpectedAudience:  "merchant.example.com",
	ExpectedNonce:     "nonce-123",
	Observer:          ap2Observer, // optional ap2/telemetry.Observer, SpanObserver, or RoleObserver
})
```

### Proxy Fast-Path Digest Verification

When a reverse proxy has already persisted `{CheckoutHash, TotalAmount, Currency}` from `CreateCheckout` and forwards `CompleteCheckout` without re-fetching raw checkout JSON, set `ExpectedCheckoutDigest` and `ExpectedTotal` instead of `CheckoutPayload`:

```go
summary, err := verify.VerifyDirectContext(ctx, verify.DirectV2Input{
	CheckoutMandateToken: directChkVDC,
	PaymentMandateToken:  directPayVDC,
}, verify.ChainVerifyOptions{
	RootKey:                userSigner.Public(),
	MerchantPublicKey:      merchantSigner.Public(),
	ExpectedCheckoutDigest: savedHash,
	ExpectedTotal:          &mandate.Amount{Amount: 19900, Currency: "USD"},
})
```

If neither `CheckoutPayload` nor both `ExpectedCheckoutDigest` and `ExpectedTotal` are supplied, `verify` fails closed with `verify.ErrMissingCheckoutBinding` unless `ChainVerifyOptions.AllowMissingCheckoutPayload` is explicitly set (for decoupled payment processors).

> [!IMPORTANT]
> `ap2/verify` is intentionally **pure and stateless**. Production merchants and processors must pair it with a durable anti-replay and cumulative-budget store (keyed by closed-mandate digests/`jti` for replay protection and the immutable issuer-signed `OpenPaymentSDHash`—the digest of the root `OpenPaymentMandate`'s issuer-signed JWT—for cumulative open-payment budget tracking)—see [State Stores Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/state-stores.md) and [Security Policy](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md).

---

## Signed Checkout & Payment Receipts (`ap2/receipt`)

Bind merchant order confirmation (`CheckoutReceipt`) and processor settlement (`PaymentReceipt`) cryptographically to leaf mandate digests (`hash_by_sd_alg(ClosedMandateJWT)`), with both `Success` and Rejection (`Error`) variants:

```go
chkReceiptJWS, err := receipt.IssueCheckoutSuccessReceipt(
	merchantSigner,
	"merchant.example.com",
	"ord_1",
	chkChain,
	receipt.WithKeyID("merchant-k1"),
)
payReceiptJWS, err := receipt.IssuePaymentSuccessReceipt(
	processorSigner,
	"psp.example.com",
	"pay_1",
	"psp_conf_1",
	"net_conf_1",
	payChain,
	receipt.WithKeyID("psp-k1"),
)

verifiedChk, err := receipt.VerifyCheckoutReceipt(merchantSigner.Public(), chkReceiptJWS, expectedChkRef)
verifiedPay, err := receipt.VerifyPaymentReceipt(processorSigner.Public(), payReceiptJWS, expectedPayRef)
```

---

## Multi-Role AP2 v0.2 Services

For an end-to-end walkthrough of how the four AP2 v0.2 role packages coordinate across User Wallet, Shopping Agent, Credential Provider, Merchant, and Merchant Payment Processor, see [AP2 Roles Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/ap2-roles-guide.md).

### OpenID4VP Delegation Verification (`ap2/delegation`)

Build `transaction_data` parity payloads, generate high-entropy nonces, and verify `com.emvco.dpc` wallet delegation responses:

```go
nonce, err := delegation.GenerateHighEntropyNonce()
td, err := delegation.BuildTransactionData(
	&delegation.PaymentCardTransactionData{
		CredentialIDs: []string{"dpc"},
		MerchantName:  "Merchant Example",
		Amount:        "USD 199.00",
	},
	&delegation.DelegateTransactionData{
		CredentialIDs:   []string{"dpc"},
		DelegatePayload: []json.RawMessage{openMandateJSON},
	},
)
verified, err := delegation.VerifyDPCDelegationResponse(ctx, vpToken, delegation.DPCVerifyOptions{
	DPCKeyProvider:          dpcKeyProvider,
	ExpectedNonce:           nonce,
	ExpectedAudience:        "https://agent.example.com",
	ExpectedTransactionData: td,
	ExpectedAgentJWK:        agentJWK,
})
```

### Key-Isolated Shopping Agent (`ap2/agent`)

Register delegated Open Mandates behind opaque handles, sign closed chains with pre-sign constraint checks (`EscalationRequiredError`), and unlock leases on signed `unresolved_constraint` Rejection Receipts:

```go
signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
	Signer: agentPriv,
	KeyID:  "agent-ed-k1",
})
chkHandle, err := signer.RegisterOpenCheckout(ctx, openCheckoutToken)
payHandle, err := signer.RegisterOpenPayment(ctx, openPaymentToken)

signedChk, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
	CheckoutJWT:     checkoutJWT,
	CheckoutHash:    checkoutHash,
	CheckoutPayload: checkoutPayload,
	Audience:        "merchant.example.com",
	Nonce:           nonce,
})
signedPay, err := signer.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
	TransactionID:      checkoutHash,
	OpenCheckoutSDHash: openCheckoutSDHash,
	Payee:              mandate.Merchant{ID: "merchant.example.com", Name: "Merchant Example"},
	PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 19900},
	PaymentInstrument:  mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
	Audience:           "merchant.example.com",
	Nonce:              nonce,
})
// Record signed Success or Rejection receipts (unresolved_constraint unlocks the handle for retry):
rec, escalation, err := signer.RecordCheckoutReceipt(ctx, chkHandle, merchantPub, checkoutReceiptJWT, nil)
```

### Credential Provider (`ap2/provider`)

Verify `PaymentMandate` chains, atomically reserve cumulative budgets, issue scoped `composite_jws` payment credentials, and settle leases on signed `PaymentReceipt` delivery:

```go
cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
	Issuer:          "https://cp.example.com",
	Signer:          cpPriv,
	KeyID:           "cp-p256-k1",
	Store:           cpTokenStore, // optional durable provider.PaymentTokenStore; defaults to MemoryPaymentTokenStore (NewMemoryPaymentTokenStoreWithClock for deterministic CommitAt)
	ChainVerifyBase: chainVerifyBase,
})
issued, rejectionReceipt, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
	PaymentMandateChain:      signedPay.ChainToken,
	ExpectedAudience:         "merchant.example.com",
	ExpectedNonce:            nonce,
	ExpectedTransactionID:    checkoutHash,
	ExpectedOpenCheckoutHash: openCheckoutSDHash,
})
// After MPP settlement, commit (via optional CommitAt using provider Clock) or release the reservation from the signed PaymentReceipt:
settledReceipt, err := cp.RecordPaymentReceipt(ctx, processorPub, paymentReceiptJWT, nil)
```

### Merchant Payment Processor (`ap2/processor`)

Verify the Credential Provider's payment token and `PaymentMandate` chain against `checkout_jwt`, invoke your payment authorizer, and issue a signed `PaymentReceipt`:

```go
mpp, err := processor.New(processor.Config{
	Issuer:          "proc.example.com",
	Signer:          processorPriv,
	KeyID:           "proc-ed-k1",
	CPPublicKey:     cpPub,
	SettlementStore: settlementStore, // optional durable processor.SettlementStore; defaults to bounded processor.NewMemorySettlementStoreWithOptions()
	OnSettlementStoreError: func(ctx context.Context, ref string, approved bool, err error) {
		// alert and reconcile against PSP ledger if FinishSettlement fails
	},
	ChainVerifyBase: chainVerifyBase,
})
res, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
	PaymentToken:       issued.Token,
	CheckoutJWT:        checkoutJWT,
	OpenCheckoutSDHash: openCheckoutSDHash,
	ExpectedAudience:   "merchant.example.com",
	ExpectedNonce:      nonce,
	Authorizer: func(ctx context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
		return processor.AuthorizeDecision{
			Approved:              true,
			PaymentID:             "pay_001",
			PSPConfirmationID:     "psp_conf_001",
			NetworkConfirmationID: "net_conf_001",
		}, nil
	},
})
```

---

## A2A `DataPart` Envelopes (`ap2/a2a`)

Serialize and extract AP2 v0.2 mandate and receipt payloads inside Agent2Agent (`A2A` v1) `DataPart` structures (`ExtensionURI = "https://github.com/google-agentic-commerce/ap2/tree/v0.2"`) with zero A2A SDK dependency:

```go
mandateParts, err := a2a.EncodeV1MandateDataParts(a2a.V1Mandates{
	CheckoutMandateSDJWT: chkChain,
	PaymentMandateSDJWT:  payChain,
})
extractedMandates, err := a2a.ExtractMandatesFromDataParts(mandateParts)

receiptParts, err := a2a.EncodeV1ReceiptDataParts(a2a.V1Receipts{
	CheckoutReceipt: chkReceiptJWS,
	PaymentReceipt:  payReceiptJWS,
})
extractedReceipts, err := a2a.ExtractReceiptsFromDataParts(receiptParts)
```

For a complete end-to-end roles walkthrough and runnable CLI demonstration, see [AP2 Roles Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/ap2-roles-guide.md), [ap2-autonomous-flow](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/ap2-autonomous-flow/main.go), and [ap2/example_test.go](example_test.go).

---

## Benchmarks

Every active `ap2` package ships a `bench_test.go` suite reporting allocations (`b.ReportAllocs()`). Run the full suite standalone:

```sh
(cd ap2 && GOWORK=off go test -run=^$ -bench=. -benchmem ./...)
```

Reference timings (Apple M2 Max, `-benchtime=200ms`):

| Package | Benchmark | Time | Allocs |
| --- | --- | --- | --- |
| `jcs` | `CanonicalizeSmall` / `CanonicalizeLarge` | 801 ns / 219 µs | 1 / 33 |
| `vdc` | `ECDSAP1363ToDER_P256` / `JWKThumbprint_EdDSA` | 29.2 ns / 261 ns | 1 / 4 |
| `vdc` | `VerifyChain_1Hop_ES256` / `VerifyChain_2Hop_ES256` / `VerifyChain_3Hop_Mixed` | 187 µs / 195 µs / 310 µs | 419 / 531 / 823 |
| `verify` | `EvaluatePaymentConstraints` / `MaxFlowSmall` / `MaxFlowLarge` | 358 ns / 1.50 µs / 302 µs | 0 / 34 / 1,033 |
| `verify` | `VerifyDirectContext` / `VerifyAutonomousContext` | 508 µs / 523 µs | 655 / 1,034 |
| `delegation` | `VerifyDPCDelegationResponse` / `VerifyAgentProviderDelegation` | 533 µs / 292 µs | 1,202 / 511 |
| `receipt` | `IssueAndVerifyRejectionReceipt` | 96.3 µs | 72 |
| `agent` | `SignAndRecordCheckout` / `MemoryMandateStoreGetParallel` | 266 µs / 176 ns | 821 / 1 |
| `provider` | `CredentialProviderIssueAndCommit` / `MemoryPaymentTokenStoreLookupParallel` | 394 µs / 161 ns | 675 / 0 |
| `processor` | `VerifyAndSettlePayment` / `VerifyAndSettlePaymentPreVerifiedRejection` | 475 µs / 250 µs | 698 / 213 |
| `telemetry` | `SlogObserverOnVerifyClean` / `SlogObserverRoleOp` | 366 ns / 701 ns | 0 / 2 |

---

## Links

- [Repository](https://github.com/abcubed3/ucp-ap2-go)
- [Interactive Go ADK Samples (AP2 Mission Control)](https://github.com/abcubed3/ucp-ap2-go/blob/main/samples/README.md)
- [AP2 Roles Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/ap2-roles-guide.md)
- [State Stores Guide](https://github.com/abcubed3/ucp-ap2-go/blob/main/docs/state-stores.md)
- [Changelog](https://github.com/abcubed3/ucp-ap2-go/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md)
- [Issue Tracker](https://github.com/abcubed3/ucp-ap2-go/issues)
