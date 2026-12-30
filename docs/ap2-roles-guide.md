# AP2 v0.2 Multi-Role Coordination Guide

This guide walks through an end-to-end **Agent Payments Protocol (AP2 `v0.2`)** autonomous transaction across all four role packages in the stdlib-only `ap2.abcubed3.dev` module:

- **OpenID4VP Delegation (`ap2/delegation`)**: Wallet `com.emvco.dpc` delegation, `transaction_data` UI parity digests, and high-entropy nonces.
- **Shopping Agent (`ap2/agent`)**: Key-isolated `MandateSigner` with opaque handles, pre-sign constraint evaluation (`EscalationRequiredError`), anti-double-spend `MandateStore` leases, selective-disclosure redaction, and `unresolved_constraint` Rejection Receipt handle unlock.
- **Credential Provider (`ap2/provider`)**: `CredentialProvider` verification of `PaymentMandate` chains, atomic budget reservation, scoped `composite_jws` / `opaque` token issuance, and settlement receipt binding.
- **Merchant Payment Processor (`ap2/processor`)**: `Processor` verification of the payment token and mandate chain against `checkout_jwt`, payment authorization dispatch, and signed `PaymentReceipt` issuance.

All four packages have **zero external dependencies** and can be embedded in any Go service independently of UCP.

---

## Architecture & Role Sequence

```mermaid
sequenceDiagram
    participant Wallet as User Wallet (ap2/delegation)
    participant Agent as Shopping Agent (ap2/agent)
    participant CP as Credential Provider (ap2/provider)
    participant Merchant as Merchant (ap2/vdc, ap2/verify, ap2/receipt)
    participant MPP as Payment Processor (ap2/processor)

    Wallet->>Agent: OpenID4VP com.emvco.dpc VP (OpenCheckout + OpenPayment dSD-JWT)
    Agent->>Agent: delegation.VerifyDPCDelegationResponse
    Agent->>Agent: agent.MandateSigner.RegisterOpenCheckout / RegisterOpenPayment

    Merchant-->>Agent: checkout_jwt (vdc.SignCheckoutJWT)
    Agent->>Agent: SignClosedCheckout + SignClosedPayment (prunes unused SD disclosures)

    opt Constraint Mismatch or Merchant Rejection
        Agent-->>Wallet: EscalationRequiredError -> Human-Present Direct Mandate
        Merchant-->>Agent: Signed unresolved_constraint Rejection Receipt
        Agent->>Agent: RecordCheckoutReceipt (unlocks handle for retry)
    end

    Agent->>CP: IssuePaymentCredential (PaymentMandateChain + expected bindings)
    CP->>CP: Verify chain + reserve budget + mint scoped composite_jws token
    CP-->>Agent: IssuedCredential (PaymentToken)

    Agent->>Merchant: Submit CheckoutMandate + PaymentMandate + PaymentToken
    Merchant->>Merchant: verify.VerifyAutonomousV2Context + IssueCheckoutSuccessReceipt
    Merchant->>MPP: VerifyAndSettlePayment (PaymentToken + CheckoutJWT)
    MPP->>MPP: Verify CP token & PaymentMandateChain + invoke Authorizer
    MPP-->>Merchant: Signed PaymentReceipt (ap2-payment-receipt+jwt)

    Merchant-->>CP: Deliver PaymentReceipt -> cp.RecordPaymentReceipt (commit/release)
    Merchant-->>Agent: Deliver CheckoutReceipt + PaymentReceipt -> agent.Record*Receipt
```

---

## Step 1: Verify OpenID4VP Wallet Delegation (`ap2/delegation`)

Before storing Open Mandates, the Shopping Agent verifies the User Wallet's OpenID4VP presentation (`com.emvco.dpc`), enforcing nonce freshness, audience binding, key confirmation (`cnf`), and `transaction_data` UI parity:

```go
nonce, err := delegation.GenerateHighEntropyNonce()
if err != nil {
	return err
}

td, err := delegation.BuildTransactionData(
	&delegation.PaymentCardTransactionData{
		CredentialIDs: []string{"dpc"},
		MerchantName:  "Merchant Example",
		Amount:        "USD 199.00",
	},
	&delegation.DelegateTransactionData{
		CredentialIDs:   []string{"dpc"},
		DelegatePayload: []json.RawMessage{openCheckoutRawJSON},
	},
)
if err != nil {
	return err
}

res, err := delegation.VerifyDPCDelegationResponse(ctx, walletVPToken, delegation.DPCVerifyOptions{
	DPCKeyProvider:          dpcX5CKeyProvider, // e.g. vdc.NewX5COrKidKeyProvider(rootPool, nil, vdc.WithDNSName("dpc-issuer.example"))
	ExpectedNonce:           nonce,
	ExpectedAudience:        "https://agent.example.com",
	ExpectedTransactionData: td,
	ExpectedAgentJWK:        agentPublicJWK,
	Observer:                ap2Observer, // optional ap2/telemetry.RoleObserver
})
if err != nil {
	return fmt.Errorf("dpc delegation verification failed: %w", err)
}
```

Use `delegation.ComputeTransactionDataHashes(td, vdc.HashAlgSHA256)` on the wallet side to bind the exact `transaction_data` array into the delegated `kb+jwt` claims (`transaction_data_hashes` and `transaction_data_hashes_alg`).

---

## Step 2: Key-Isolated Mandate Signing & Lease Control (`ap2/agent`)

The Shopping Agent isolates its signing private key and Open Mandate tokens inside `agent.MandateSigner`. Callers receive opaque handles (`chkHandle`, `payHandle`) instead of raw credentials, preventing accidental token leakage or double-spending across concurrent tool calls:

```go
signer, err := agent.NewMandateSigner(agent.MandateSignerConfig{
	Signer:   agentPriv,    // ES256/ES384/ES512 or EdDSA crypto.Signer (wrap KMS signers with vdc.NewCachedPublicKeySigner)
	KeyID:    "agent-ed-k1",
	Store:    mandateStore, // optional durable agent.MandateStore; defaults to in-memory store
	Observer: ap2Observer,
})
if err != nil {
	return err
}

chkHandle, err := signer.RegisterOpenCheckout(ctx, openCheckoutToken)
if err != nil {
	return err
}
payHandle, err := signer.RegisterOpenPayment(ctx, openPaymentToken)
if err != nil {
	return err
}
```

When a merchant presents a signed `checkout_jwt`, the agent delegates Closed Mandates. `MandateSigner` validates constraints **before signing** and automatically prunes unchosen merchants and unused payment instruments to digest-only placeholders (`{"...": "<digest>"}`):

```go
signedChk, err := signer.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
	CheckoutJWT:     checkoutJWT,
	CheckoutHash:    checkoutHash,
	CheckoutPayload: checkoutPayload,
	Audience:        "merchant.example.com",
	Nonce:           sessionNonce,
	PeriodKey:       "2026-08-01T12",
})
if err != nil {
	var escErr *agent.EscalationRequiredError
	if errors.As(err, &escErr) {
		// Constraint cannot be satisfied autonomously (e.g. amount exceeds max budget).
		// Escalate to the human buyer for a Direct Mandate without burning the Open Mandate lease.
		return handleHumanEscalation(ctx, escErr)
	}
	return err
}

signedPay, err := signer.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
	TransactionID:      checkoutHash,
	OpenCheckoutSDHash: openCheckoutSDHash,
	Payee:              mandate.Merchant{ID: "merchant.example.com", Name: "Merchant Example"},
	PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 19900},
	PaymentInstrument:  mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
	Audience:           "merchant.example.com",
	Nonce:              sessionNonce,
	PeriodKey:          "2026-08-01T12",
})
```

### Handling Rejection Receipts and Retries

Once `SignClosedCheckout` or `SignClosedPayment` succeeds, the handle is leased to prevent double-spend. If a merchant or processor rejects the attempt with a signed `unresolved_constraint` Rejection Receipt (`receipt.ErrCodeUnresolvedConstraint`), recording that receipt verifies the issuer's signature and unlocks the handle for a bounded retry:

```go
rejRec, escalationAction, err := signer.RecordCheckoutReceipt(
	ctx,
	chkHandle,
	merchantPubKey,
	rejectionReceiptJWT,
	nil,
)
// If rejRec.Error == receipt.ErrCodeUnresolvedConstraint, chkHandle is unlocked cleanly.
```

---

## Step 3: Scoped Payment Token Issuance (`ap2/provider`)

Before submitting the checkout completion to the merchant, the agent (or wallet orchestrator) presents the signed `PaymentMandate` chain to the **Credential Provider** (`ap2/provider.CredentialProvider`). The Credential Provider verifies the chain, atomically reserves cumulative budget in its `PaymentTokenStore`, and mints a checkout-bound payment credential (`composite_jws` by default):

```go
cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
	Issuer:          "https://cp.example.com",
	Signer:          cpPriv,
	KeyID:           "cp-p256-k1",
	Store:           cpTokenStore, // optional durable provider.PaymentTokenStore for multi-replica deployments; defaults to MemoryPaymentTokenStore (NewMemoryPaymentTokenStoreWithClock)
	ChainVerifyBase: chainVerifyBase,
	Observer:        ap2Observer,
})
if err != nil {
	return err
}

issued, cpRejectionReceipt, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
	PaymentMandateChain:      signedPay.ChainToken,
	ExpectedAudience:         "merchant.example.com",
	ExpectedNonce:            sessionNonce,
	ExpectedTransactionID:    checkoutHash,
	ExpectedOpenCheckoutHash: openCheckoutSDHash,
})
if err != nil {
	// cpRejectionReceipt (when non-empty) is a signed PaymentReceipt error token
	// the agent can pass to RecordPaymentReceipt.
	return fmt.Errorf("credential issuance rejected: %w", err)
}
```

---

## Step 4: Merchant Verification & Processor Settlement (`ap2/processor`)

1. **Merchant** verifies both `CheckoutMandate` and `PaymentMandate` chains with `verify.VerifyAutonomousV2Context` and signs a `CheckoutReceipt` (`receipt.IssueCheckoutSuccessReceipt`).
2. **Merchant Payment Processor (MPP)** (`ap2/processor.Processor`) verifies the Credential Provider's `PaymentToken` signature and embedded `PaymentMandate` chain against `checkout_jwt`, guards against replay and concurrent double-settlement via `processor.SettlementStore`, invokes the PSP/network `Authorizer` callback, and signs a `PaymentReceipt` (`ap2-payment-receipt+jwt`):

```go
mpp, err := processor.New(processor.Config{
	Issuer:          "proc.example.com",
	Signer:          processorPriv,
	KeyID:           "proc-ed-k1",
	CPPublicKey:     cpPubKey,
	SettlementStore: settlementStore, // optional durable processor.SettlementStore; defaults to bounded MemorySettlementStore
	OnSettlementStoreError: func(ctx context.Context, ref string, approved bool, err error) {
		// alert and reconcile against PSP ledger if FinishSettlement fails
	},
	ChainVerifyBase: chainVerifyBase,
	Observer:        ap2Observer,
})
if err != nil {
	return err
}

settleRes, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
	PaymentToken:       issued.Token,
	CheckoutJWT:        checkoutJWT,
	OpenCheckoutSDHash: openCheckoutSDHash,
	ExpectedAudience:   "merchant.example.com",
	ExpectedNonce:      sessionNonce,
	Authorizer: func(ctx context.Context, in processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
		return processor.AuthorizeDecision{
			Approved:              true,
			PaymentID:             "pay_auto_001",
			PSPConfirmationID:     "psp_auto_001",
			NetworkConfirmationID: "net_auto_001",
		}, nil
	},
})
if err != nil {
	return fmt.Errorf("settlement failed: %w", err)
}
```

---

## Step 5: Receipt Propagation & 5-Step Dispute Auditing

Deliver the signed `PaymentReceipt` and `CheckoutReceipt` back to the Credential Provider and Shopping Agent so both settle their leases and commit (or release) reserved budgets:

```go
// 1. Credential Provider commits (Success; via optional CommitAt using provider Clock) or releases (Error) its budget reservation.
if _, err := cp.RecordPaymentReceipt(ctx, processorPubKey, settleRes.PaymentReceipt, nil); err != nil {
	return err
}

// 2. Shopping Agent closes its Checkout and Payment handles.
if _, _, err := signer.RecordCheckoutReceipt(ctx, chkHandle, merchantPubKey, signedCheckoutReceipt, nil); err != nil {
	return err
}
if _, _, err := signer.RecordPaymentReceipt(ctx, payHandle, processorPubKey, settleRes.PaymentReceipt, nil); err != nil {
	return err
}
```

If a chargeback or arbitration occurs later, any neutral auditor can verify all four cryptographic artifacts (`CheckoutMandate`, `CheckoutReceipt`, `PaymentMandate`, `PaymentReceipt`) in a single call using `verify.VerifyDispute`:

```go
evidence, err := verify.VerifyDispute(ctx, verify.DisputeBundle{
	CheckoutMandateToken: signedChk.ChainToken,
	CheckoutReceiptJWT:   signedCheckoutReceipt,
	PaymentMandateToken:  signedPay.ChainToken,
	PaymentReceiptJWT:    settleRes.PaymentReceipt,
}, verify.DisputeVerifyOptions{
	ChainOptions:       chainVerifyBase,
	MerchantReceiptKey: merchantPubKey,
	ProcessorKey:       processorPubKey,
})
```

---

## Further Reading

- Runnable end-to-end CLI demo exercising all steps above (including A2A v1 `DataPart` serialization): [examples/ap2-autonomous-flow/main.go](../examples/ap2-autonomous-flow/main.go)
- AP2 module overview and package map: [ap2/README.md](../ap2/README.md)
- Production multi-replica state stores & `ap2/ap2check` contract suites: [Scaling & State Stores](state-stores.md)
- KMS signing keys and signer caching: [Signing Keys & Cloud KMS](kms-signing.md)
