// Command ap2-autonomous-flow demonstrates a standalone, offline AP2 v0.2
// 5-role autonomous flow:
//  1. User OpenID4VP (`com.emvco.dpc`) wallet delegation into Open Checkout &
//     Open Payment `dSD-JWT` chains with Dinic line-item constraints and
//     selective-disclosure privacy redaction (`{"...": "<digest>"}`).
//  2. Shopping Agent (`ap2/agent.MandateSigner`) attempting an out-of-budget
//     purchase, receiving a signed `unresolved_constraint` Rejection Receipt to
//     unlock its anti-double-spend handle, and demonstrating both autonomous
//     retry within constraints and Human-Present Direct escalation.
//  3. Credential Provider (`ap2/provider.CredentialProvider`) scoped payment token
//     issuance and budget ledger reservation/commit.
//  4. Merchant `checkout_jwt` + `CheckoutReceipt` and MPP (`ap2/processor.Processor`)
//     settlement + `PaymentReceipt` delivery across Merchant, CP, and Agent.
//  5. Five-step `verify.VerifyDispute` audit and A2A v1 DataPart transport.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
	"github.com/abcubed3/ucp-ap2-go/ap2/agent"
	"github.com/abcubed3/ucp-ap2-go/ap2/delegation"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/processor"
	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

// Result captures the verified outputs of the standalone 5-role AP2 v0.2 flow run.
type Result struct {
	MandateParts            []*a2a.DataPart
	ReceiptParts            []*a2a.DataPart
	ExtractedMandates       *a2a.V1Mandates
	ExtractedReceipts       *a2a.V1Receipts
	RejectionReceipt        *receipt.CheckoutReceipt
	RejectionEscalation     *agent.EscalationAction
	DirectEscalationSummary *verify.VerifiedChainSummary
	Summary                 *verify.VerifiedChainSummary
	CheckoutReceipt         *receipt.CheckoutReceipt
	PaymentReceipt          *receipt.PaymentReceipt
	DisputeEvidence         *verify.DisputeEvidence
	IssuedTokenID           string
	RedactedMerchantHidden  bool
	UnusedInstrumentHidden  bool
	VerifyEvents            []ap2telemetry.VerifyEvent
	RoleEvents              []ap2telemetry.RoleEvent
}

type eventRecorder struct {
	verifyEvents []ap2telemetry.VerifyEvent
	roleEvents   []ap2telemetry.RoleEvent
}

func (r *eventRecorder) OnVerify(_ context.Context, ev ap2telemetry.VerifyEvent) {
	r.verifyEvents = append(r.verifyEvents, ev)
}

func (r *eventRecorder) StartRoleOp(_ context.Context, _, _ string) (context.Context, func(ap2telemetry.RoleEvent)) {
	return context.Background(), func(ev ap2telemetry.RoleEvent) {
		r.roleEvents = append(r.roleEvents, ev)
	}
}

// Run executes the standalone AP2 v0.2 5-role flow using current UTC time.
func Run(ctx context.Context) (*Result, error) {
	return RunAt(ctx, time.Now().UTC())
}

// RunAt executes the standalone AP2 v0.2 5-role flow deterministically at now.
func RunAt(ctx context.Context, now time.Time) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// Provision distinct cryptographic identities for DPC issuer, User Wallet,
	// Shopping Agent, Credential Provider (CP), Merchant, and MPP.
	dpcLeafPriv, dpcX5C, dpcPool, err := createDemoDPCIssuerPKI(now)
	if err != nil {
		return nil, fmt.Errorf("creating DPC PKI: %w", err)
	}
	userWalletPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	userWalletJWK, err := vdc.JWKFromPublicKey(&userWalletPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		return nil, err
	}
	cpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	const (
		merchantID   = "merchant.example.com"
		cpIssuer     = "https://cp.example.com"
		processorID  = "proc.example.com"
		agentOrigin  = "https://agent.example.com"
		checkoutID   = "chk_auto_001"
		orderID      = "ord_auto_001"
		paymentID    = "pay_auto_001"
		nonce        = "a2a-nonce-001"
		hiddenMerch  = "Hidden Secret Boutique"
		unusedInstr  = "card_hidden_9999"
		chosenInstr  = "card_visa_4242"
	)

	obs := &eventRecorder{}
	verifyNow := now.Add(1 * time.Minute)
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	// 1. User Wallet issues OpenID4VP (com.emvco.dpc) delegated Open Checkout and
	// Open Payment dSD-JWT chains with selective-disclosure privacy redaction.
	dpcProv := vdc.NewX5COrKidKeyProvider(dpcPool, nil, vdc.WithDNSName("dpc-issuer.example"))
	dpcRootSD, err := vdc.IssueSDJWT(dpcLeafPriv, map[string]any{
		"vct":               delegation.VCTEMVCoDPC,
		"iss":               "https://dpc-issuer.example",
		"iat":               nbf,
		"exp":               now.Add(24 * time.Hour).Unix(),
		"card_last_four":    "4242",
		"card_network_code": "VISA",
		"credential_id":     chosenInstr,
	}, vdc.IssueOptions{
		CNF:                 userWalletJWK,
		X5C:                 dpcX5C,
		SelectivelyDisclose: []string{"card_last_four"},
	})
	if err != nil {
		return nil, fmt.Errorf("issuing com.emvco.dpc root SD-JWT: %w", err)
	}

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{
				{ID: merchantID, Name: "Merchant Example", Website: "https://" + merchantID},
			},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID: "li_open_1",
				AcceptableItems: []mandate.Item{
					{ID: "SKU-HEADPHONES-PRO", Title: "Pro Wireless Headphones", Price: 19900},
				},
				Quantity: 1,
			}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, err
	}
	ocMap, err := vdc.ClaimsMap(oc)
	if err != nil {
		return nil, err
	}
	dpcNonce, err := delegation.GenerateHighEntropyNonce()
	if err != nil {
		return nil, err
	}
	openCheckoutToken, err := vdc.DelegateHop(dpcRootSD, userWalletPriv, []map[string]any{ocMap}, vdc.DelegateHopOptions{
		Audience:   agentOrigin,
		Nonce:      dpcNonce,
		IssuedAt:   nbf,
		HashMode:   vdc.HashModeSDHash,
		DecoyCount: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("delegating OpenCheckout via DPC: %w", err)
	}

	// Verify transaction_data parity via VerifyDPCDelegationResponse.
	ocRaw, _ := json.Marshal(oc)
	td, err := delegation.BuildTransactionData(
		&delegation.PaymentCardTransactionData{CredentialIDs: []string{"dpc"}, MerchantName: "Merchant Example", Amount: "USD 199.00"},
		&delegation.DelegateTransactionData{CredentialIDs: []string{"dpc"}, DelegatePayload: []json.RawMessage{ocRaw}},
	)
	if err != nil {
		return nil, err
	}
	tdHashes, err := delegation.ComputeTransactionDataHashes(td, vdc.HashAlgSHA256)
	if err != nil {
		return nil, err
	}
	tdCheckVP, err := vdc.DelegateHop(dpcRootSD, userWalletPriv, []map[string]any{ocMap}, vdc.DelegateHopOptions{
		Audience: agentOrigin,
		Nonce:    dpcNonce,
		IssuedAt: nbf,
		ExtraClaims: map[string]any{
			"transaction_data_hashes":     tdHashes,
			"transaction_data_hashes_alg": vdc.HashAlgSHA256,
		},
	})
	if err != nil {
		return nil, err
	}
	if _, err := delegation.VerifyDPCDelegationResponse(ctx, tdCheckVP, delegation.DPCVerifyOptions{
		DPCKeyProvider:          dpcProv,
		ExpectedNonce:           dpcNonce,
		ExpectedAudience:        agentOrigin,
		ExpectedTransactionData: td,
		ExpectedAgentJWK:        agentJWK,
		Now:                     verifyNow,
		Observer:                obs,
	}); err != nil {
		return nil, fmt.Errorf("VerifyDPCDelegationResponse: %w", err)
	}

	parsedOpenChk, err := vdc.VerifyChain(ctx, openCheckoutToken, vdc.VerifyChainOptions{
		RootKeyProvider:              dpcProv,
		Now:                          verifyNow,
		AllowMissingExpectedAudNonce: true,
		AllowPendingDelegation:       true,
	})
	if err != nil {
		return nil, err
	}
	openCheckoutSDHash, err := vdc.DigestTokenWithAlg(parsedOpenChk.Hops[1].SDAlg, parsedOpenChk.Hops[1].SDJWTNoKB)
	if err != nil {
		return nil, err
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openCheckoutSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 20000}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 20000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{
			Allowed: []mandate.Merchant{
				{ID: merchantID, Name: "Merchant Example", Website: "https://" + merchantID},
				{ID: "hidden.merchant.example", Name: hiddenMerch, Website: "https://hidden.merchant.example"},
			},
		}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{
			Allowed: []mandate.PaymentInstrument{
				{ID: chosenInstr, Type: "tokenized_card"},
				{ID: unusedInstr, Type: "tokenized_card"},
			},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, err
	}
	opMap, err := vdc.ClaimsMap(op)
	if err != nil {
		return nil, err
	}
	openPaymentToken, err := vdc.DelegateHop(dpcRootSD, userWalletPriv, []map[string]any{opMap}, vdc.DelegateHopOptions{
		Audience: agentOrigin,
		Nonce:    dpcNonce,
		IssuedAt: nbf,
		HashMode: vdc.HashModeSDHash,
		DelegatePayloadSpec: &vdc.DisclosureSpec{
			Children: map[string]*vdc.DisclosureSpec{
				"constraints": {
					ArrayChildren: map[int]*vdc.DisclosureSpec{
						3: {Children: map[string]*vdc.DisclosureSpec{"allowed": {SDArrayIndices: []int{0, 1}}}},
						4: {Children: map[string]*vdc.DisclosureSpec{"allowed": {SDArrayIndices: []int{0, 1}}}},
					},
				},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("delegating OpenPayment via DPC: %w", err)
	}

	// 2. Shopping Agent MandateSigner handles both out-of-budget Rejection Receipt
	// unlock and successful redacted closed mandate presentation.
	agentSigner, err := agent.NewMandateSigner(agent.MandateSignerConfig{
		Signer:   agentPriv,
		KeyID:    "agent-ed-k1",
		Clock:    func() time.Time { return verifyNow },
		Observer: obs,
	})
	if err != nil {
		return nil, err
	}
	chkHandle, err := agentSigner.RegisterOpenCheckout(ctx, openCheckoutToken)
	if err != nil {
		return nil, err
	}
	payHandle, err := agentSigner.RegisterOpenPayment(ctx, openPaymentToken)
	if err != nil {
		return nil, err
	}

	// Attempt an over-budget checkout (25000 > max 20000): MandateSigner refuses
	// pre-sign without burning the handle lock, and also demonstrate handle unlock
	// via signed unresolved_constraint Rejection Receipt + Human-Present escalation.
	overBudgetPayload := []byte(`{"currency":"USD","id":"chk_over_budget","line_items":[{"id":"li_1","item":{"id":"SKU-HEADPHONES-PRO","price":25000,"title":"Pro Wireless Headphones"},"quantity":1}],"merchant":{"id":"merchant.example.com","name":"Merchant Example","website":"https://merchant.example.com"},"totals":[{"amount":25000,"type":"total"}]}`)
	overJWT, overHash, err := vdc.SignCheckoutJWT(merchantPriv, overBudgetPayload, vdc.CheckoutJWTConfig{KeyID: "merch-p256-k1"})
	if err != nil {
		return nil, err
	}
	var escErr *agent.EscalationRequiredError
	if _, err := agentSigner.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
		TransactionID:      overHash,
		OpenCheckoutSDHash: openCheckoutSDHash,
		Payee:              mandate.Merchant{ID: merchantID, Name: "Merchant Example", Website: "https://" + merchantID},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 25000},
		PaymentInstrument:  mandate.PaymentInstrument{ID: chosenInstr, Type: "tokenized_card"},
		Audience:           merchantID,
		Nonce:              "n-over-budget",
	}); !errors.As(err, &escErr) {
		return nil, fmt.Errorf("expected EscalationRequiredError on over-budget attempt, got %w", err)
	}

	// Also prove Human-Present Direct escalation works independently of constrained Open mandates.
	directChkM, _ := mandate.NewCheckoutMandateBuilder().CheckoutJWT(overJWT).CheckoutHash(overHash).IssuedAt(verifyNow.Unix()).ExpiresAt(exp).Build()
	directPayM, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(overHash).
		Payee(mandate.Merchant{ID: merchantID, Name: "Merchant Example", Website: "https://" + merchantID}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 25000}).
		PaymentInstrument(mandate.PaymentInstrument{ID: chosenInstr, Type: "tokenized_card"}).
		IssuedAt(verifyNow.Unix()).
		ExpiresAt(exp).
		Build()
	directChkTok, _ := vdc.IssueDirectCheckoutMandate(userWalletPriv, directChkM, vdc.MandateIssueOptions{KeyID: "wallet-1"})
	directPayTok, _ := vdc.IssueDirectPaymentMandate(userWalletPriv, directPayM, vdc.MandateIssueOptions{KeyID: "wallet-1"})
	directSummary, err := verify.VerifyDirectContext(ctx, verify.DirectV2Input{
		CheckoutMandateToken: directChkTok,
		PaymentMandateToken:  directPayTok,
	}, verify.ChainVerifyOptions{
		RootKey:                      &userWalletPriv.PublicKey,
		MerchantPublicKey:            &merchantPriv.PublicKey,
		AllowMissingExpectedAudNonce: true,
		Clock:                        func() time.Time { return verifyNow },
		Observer:                     obs,
	})
	if err != nil {
		return nil, fmt.Errorf("VerifyDirectContext human-present escalation: %w", err)
	}

	// Now sign a valid 19900 USD Checkout & simulate an unresolved_constraint
	// Rejection Receipt returned by Merchant/CP (e.g. dynamic inventory/risk check)
	// unlocking the handle cleanly so the Shopping Agent can retry once within limits!
	checkoutPayload := []byte(`{"currency":"USD","id":"chk_auto_001","line_items":[{"id":"li_1","item":{"id":"SKU-HEADPHONES-PRO","price":19900,"title":"Pro Wireless Headphones"},"quantity":1}],"merchant":{"id":"merchant.example.com","name":"Merchant Example","website":"https://merchant.example.com"},"totals":[{"amount":19900,"type":"total"}]}`)
	checkoutJWT, checkoutHash, err := vdc.SignCheckoutJWT(merchantPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-p256-k1"})
	if err != nil {
		return nil, err
	}

	firstAttemptChk, err := agentSigner.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:     checkoutJWT,
		CheckoutHash:    checkoutHash,
		CheckoutPayload: checkoutPayload,
		Audience:        merchantID,
		Nonce:           "n-attempt-1",
		PeriodKey:       "2026-08-01T12",
	})
	if err != nil {
		return nil, fmt.Errorf("first SignClosedCheckout: %w", err)
	}
	rejJWT, err := receipt.IssueCheckoutRejectionReceipt(
		merchantPriv,
		merchantID,
		receipt.ErrCodeUnresolvedConstraint,
		"merchant promotional price mismatch; retry allowed",
		firstAttemptChk.ChainToken,
		receipt.WithKeyID("merch-p256-k1"),
		receipt.WithIssuedAt(verifyNow.Unix()),
	)
	if err != nil {
		return nil, err
	}
	rejRec, rejEscalation, err := agentSigner.RecordCheckoutReceipt(ctx, chkHandle, &merchantPriv.PublicKey, rejJWT, nil)
	if err != nil {
		return nil, fmt.Errorf("RecordCheckoutReceipt(rejection): %w", err)
	}

	// Retry once handle is unlocked, pruning unused merchants & instruments to digest-only!
	signedChk, err := agentSigner.SignClosedCheckout(ctx, chkHandle, agent.SignCheckoutInput{
		CheckoutJWT:     checkoutJWT,
		CheckoutHash:    checkoutHash,
		CheckoutPayload: checkoutPayload,
		Audience:        merchantID,
		Nonce:           nonce,
		PeriodKey:       "2026-08-01T12",
	})
	if err != nil {
		return nil, fmt.Errorf("retry SignClosedCheckout: %w", err)
	}
	signedPay, err := agentSigner.SignClosedPayment(ctx, payHandle, agent.SignPaymentInput{
		TransactionID:      checkoutHash,
		OpenCheckoutSDHash: openCheckoutSDHash,
		Payee:              mandate.Merchant{ID: merchantID, Name: "Merchant Example", Website: "https://" + merchantID},
		PaymentAmount:      mandate.Amount{Currency: "USD", Amount: 19900},
		PaymentInstrument:  mandate.PaymentInstrument{ID: chosenInstr, Type: "tokenized_card"},
		Audience:           merchantID,
		Nonce:              nonce,
		PeriodKey:          "2026-08-01T12",
	})
	if err != nil {
		return nil, fmt.Errorf("SignClosedPayment: %w", err)
	}

	// Confirm unchosen merchant & unused instrument remain hidden as SD digests in presented chains.
	redactedMerchantHidden := !decodedChainContains(signedChk.ChainToken, hiddenMerch) && !decodedChainContains(signedPay.ChainToken, hiddenMerch)
	unusedInstrumentHidden := !decodedChainContains(signedPay.ChainToken, unusedInstr) && decodedHopHasDigestPlaceholder(signedPay.ChainToken)

	// 3. A2A v1 DataPart transport round-trip.
	mandateParts, err := a2a.EncodeV1MandateDataParts(a2a.V1Mandates{
		CheckoutMandateSDJWT: signedChk.ChainToken,
		PaymentMandateSDJWT:  signedPay.ChainToken,
	})
	if err != nil {
		return nil, err
	}
	mandateWire, err := json.Marshal(mandateParts)
	if err != nil {
		return nil, err
	}
	var receivedMandateParts []*a2a.DataPart
	if err := json.Unmarshal(mandateWire, &receivedMandateParts); err != nil {
		return nil, err
	}
	extractedMandates, err := a2a.ExtractMandatesFromDataParts(receivedMandateParts)
	if err != nil {
		return nil, err
	}

	chainVerifyBase := verify.ChainVerifyOptions{
		RootKeyProvider:              dpcProv,
		MerchantPublicKey:            &merchantPriv.PublicKey,
		AllowDPCRoot:                 true,
		ExpectedAudience:             merchantID,
		ExpectedNonce:                nonce,
		AllowMissingExpectedAudNonce: true,
		ExpectedTotal:                &mandate.Amount{Amount: 19900, Currency: "USD"},
		Clock:                        func() time.Time { return verifyNow },
		Observer:                     obs,
	}

	// 4. Credential Provider verifies PaymentMandateChain, reserves budget, and mints scoped token.
	cp, err := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer:          cpIssuer,
		Signer:          cpPriv,
		KeyID:           "cp-p256-k1",
		Clock:           func() time.Time { return verifyNow },
		ChainVerifyBase: chainVerifyBase,
		Observer:        obs,
	})
	if err != nil {
		return nil, err
	}
	issuedCred, cpRej, err := cp.IssuePaymentCredential(ctx, provider.IssueCredentialRequest{
		PaymentMandateChain:      extractedMandates.PaymentMandateSDJWT,
		ExpectedAudience:         merchantID,
		ExpectedNonce:            nonce,
		ExpectedTransactionID:    checkoutHash,
		ExpectedOpenCheckoutHash: openCheckoutSDHash,
	})
	if err != nil {
		return nil, fmt.Errorf("CredentialProvider IssuePaymentCredential (rej=%q): %w", cpRej, err)
	}

	// Merchant verifies combined autonomous chains and signs CheckoutReceipt.
	summary, err := verify.VerifyAutonomousV2Context(ctx, verify.AutonomousV2Input{
		CheckoutMandateChain: extractedMandates.CheckoutMandateSDJWT,
		PaymentMandateChain:  extractedMandates.PaymentMandateSDJWT,
	}, chainVerifyBase)
	if err != nil {
		return nil, fmt.Errorf("VerifyAutonomousV2Context: %w", err)
	}
	signedCheckoutReceipt, err := receipt.IssueCheckoutSuccessReceipt(
		merchantPriv,
		merchantID,
		orderID,
		extractedMandates.CheckoutMandateSDJWT,
		receipt.WithKeyID("merch-p256-k1"),
		receipt.WithIssuedAt(verifyNow.Unix()),
	)
	if err != nil {
		return nil, err
	}

	// Merchant Payment Processor (MPP) verifies composite CP token + PaymentMandateChain
	// against checkout_jwt and emits signed PaymentReceipt.
	mpp, err := processor.New(processor.Config{
		Issuer:          processorID,
		Signer:          processorPriv,
		KeyID:           "proc-ed-k1",
		CPPublicKey:     &cpPriv.PublicKey,
		Clock:           func() time.Time { return verifyNow },
		ChainVerifyBase: chainVerifyBase,
		Observer:        obs,
	})
	if err != nil {
		return nil, err
	}
	settleRes, err := mpp.VerifyAndSettlePayment(ctx, processor.SettleRequest{
		PaymentToken:        issuedCred.Token,
		CheckoutJWT:         checkoutJWT,
		OpenCheckoutSDHash:  openCheckoutSDHash,
		ExpectedAudience:    merchantID,
		ExpectedNonce:       nonce,
		Authorizer: func(context.Context, processor.AuthorizeInput) (processor.AuthorizeDecision, error) {
			return processor.AuthorizeDecision{
				Approved:              true,
				PaymentID:             paymentID,
				PSPConfirmationID:     "psp_auto_001",
				NetworkConfirmationID: "net_auto_001",
			}, nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("MPP VerifyAndSettlePayment: %w", err)
	}

	// Deliver PaymentReceipt to Credential Provider & Shopping Agent, plus A2A v1 DataParts.
	if _, err := cp.RecordPaymentReceipt(ctx, processorPub, settleRes.PaymentReceipt, nil); err != nil {
		return nil, fmt.Errorf("CP RecordPaymentReceipt: %w", err)
	}
	if _, _, err := agentSigner.RecordCheckoutReceipt(ctx, chkHandle, &merchantPriv.PublicKey, signedCheckoutReceipt, nil); err != nil {
		return nil, fmt.Errorf("agent RecordCheckoutReceipt: %w", err)
	}
	if _, _, err := agentSigner.RecordPaymentReceipt(ctx, payHandle, processorPub, settleRes.PaymentReceipt, nil); err != nil {
		return nil, fmt.Errorf("agent RecordPaymentReceipt: %w", err)
	}

	receiptParts, err := a2a.EncodeV1ReceiptDataParts(a2a.V1Receipts{
		CheckoutReceipt: signedCheckoutReceipt,
		PaymentReceipt:  settleRes.PaymentReceipt,
	})
	if err != nil {
		return nil, err
	}
	receiptWire, err := json.Marshal(receiptParts)
	if err != nil {
		return nil, err
	}
	var receivedReceiptParts []*a2a.DataPart
	if err := json.Unmarshal(receiptWire, &receivedReceiptParts); err != nil {
		return nil, err
	}
	extractedReceipts, err := a2a.ExtractReceiptsFromDataParts(receivedReceiptParts)
	if err != nil {
		return nil, err
	}

	// 5. Run normative 5-step Dispute Verification audit across all 4 artifacts.
	disputeEv, err := verify.VerifyDispute(ctx, verify.DisputeBundle{
		CheckoutMandateToken: extractedMandates.CheckoutMandateSDJWT,
		CheckoutReceiptJWT:   extractedReceipts.CheckoutReceipt,
		PaymentMandateToken:  extractedMandates.PaymentMandateSDJWT,
		PaymentReceiptJWT:    extractedReceipts.PaymentReceipt,
	}, verify.DisputeVerifyOptions{
		ChainOptions:       chainVerifyBase,
		MerchantReceiptKey: &merchantPriv.PublicKey,
		ProcessorKey:       processorPub,
	})
	if err != nil {
		return nil, fmt.Errorf("VerifyDispute: %w", err)
	}

	return &Result{
		MandateParts:            mandateParts,
		ReceiptParts:            receiptParts,
		ExtractedMandates:       extractedMandates,
		ExtractedReceipts:       extractedReceipts,
		RejectionReceipt:        rejRec,
		RejectionEscalation:     rejEscalation,
		DirectEscalationSummary: directSummary,
		Summary:                 summary,
		CheckoutReceipt:         disputeEv.CheckoutReceipt,
		PaymentReceipt:          disputeEv.PaymentReceipt,
		DisputeEvidence:         disputeEv,
		IssuedTokenID:           issuedCred.TokenID,
		RedactedMerchantHidden:  redactedMerchantHidden,
		UnusedInstrumentHidden:  unusedInstrumentHidden,
		VerifyEvents:            obs.verifyEvents,
		RoleEvents:              obs.roleEvents,
	}, nil
}

func decodedHopHasDigestPlaceholder(chain string) bool {
	for hop := range strings.SplitSeq(chain, "~~") {
		jwtPart := strings.Split(hop, "~")[0]
		segs := strings.Split(jwtPart, ".")
		if len(segs) == 3 {
			if raw, err := base64.RawURLEncoding.DecodeString(segs[1]); err == nil && bytes.Contains(raw, []byte(`"..."`)) {
				return true
			}
		}
	}
	return false
}

func decodedChainContains(chain, needle string) bool {
	for hop := range strings.SplitSeq(chain, "~~") {
		parts := strings.Split(hop, "~")
		for _, disp := range parts[1:] {
			if disp == "" {
				continue
			}
			if raw, err := base64.RawURLEncoding.DecodeString(disp); err == nil && bytes.Contains(raw, []byte(needle)) {
				return true
			}
		}
	}
	return false
}

func createDemoDPCIssuerPKI(now time.Time) (*ecdsa.PrivateKey, []string, *x509.CertPool, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AP2 Demo DPC Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, nil, nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, nil, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "dpc-issuer.example"},
		DNSNames:              []string{"dpc-issuer.example"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		return nil, nil, nil, err
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return leafKey, vdc.EncodeX5C([]*x509.Certificate{leafCert}), pool, nil
}

func main() {
	res, err := Run(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ap2-autonomous-flow failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf(
		"AP2 v0.2 Autonomous Flow Verified: mode=%s checkout=%s amount=%d %s depth=%d token=%s order=%s payment=%s status=%s hidden_merchant=%v hidden_instrument=%v rejection=%s dispute_steps=5\n",
		res.Summary.Mode,
		res.Summary.Checkout.Checkout.ID,
		res.Summary.Payment.ClosedMandate.PaymentAmount.Amount,
		res.Summary.Payment.ClosedMandate.PaymentAmount.Currency,
		res.Summary.Checkout.ChainDepth,
		res.IssuedTokenID,
		res.CheckoutReceipt.OrderID,
		res.PaymentReceipt.PaymentID,
		res.PaymentReceipt.Status,
		res.RedactedMerchantHidden,
		res.UnusedInstrumentHidden,
		res.RejectionReceipt.Error,
	)
}
