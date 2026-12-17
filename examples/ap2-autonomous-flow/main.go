// Command ap2-autonomous-flow demonstrates a standalone AP2 v0.2 Autonomous
// (human-not-present) Open-to-Closed `dSD-JWT` delegation flow, A2A v1 DataPart
// envelope embedding and extraction, stateless chain verification, and signed
// CheckoutReceipt and PaymentReceipt verification without any UCP dependency.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

// Result captures the verified outputs of a standalone AP2 v0.2 autonomous flow run.
type Result struct {
	MandateParts      []*a2a.DataPart
	ReceiptParts      []*a2a.DataPart
	ExtractedMandates *a2a.V1Mandates
	ExtractedReceipts *a2a.V1Receipts
	Summary           *verify.VerifiedChainSummary
	CheckoutReceipt   *receipt.CheckoutReceipt
	PaymentReceipt    *receipt.PaymentReceipt
	VerifyEvents      []ap2telemetry.VerifyEvent
}

type eventRecorder struct {
	events []ap2telemetry.VerifyEvent
}

func (r *eventRecorder) OnVerify(_ context.Context, ev ap2telemetry.VerifyEvent) {
	r.events = append(r.events, ev)
}

// Run executes the standalone AP2 v0.2 autonomous delegation, A2A DataPart
// transport, verification, and receipt flow using the current UTC time.
func Run(ctx context.Context) (*Result, error) {
	return RunAt(ctx, time.Now().UTC())
}

// RunAt executes the standalone AP2 v0.2 autonomous flow deterministically at now.
func RunAt(ctx context.Context, now time.Time) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating user root key: %w", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating agent key: %w", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		return nil, fmt.Errorf("encoding agent public JWK: %w", err)
	}

	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating merchant key: %w", err)
	}
	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating processor key: %w", err)
	}

	const (
		merchantID  = "merchant.example.com"
		processorID = "proc.example.com"
		checkoutID  = "chk_auto_001"
		orderID     = "ord_auto_001"
		paymentID   = "pay_auto_001"
		nonce       = "a2a-nonce-001"
	)

	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	checkoutPayload := []byte(`{"currency":"USD","id":"chk_auto_001","line_items":[{"id":"li_1","item":{"id":"SKU-HEADPHONES-PRO","price":19900,"title":"Pro Wireless Headphones"},"quantity":1}],"merchant":{"id":"merchant.example.com","name":"Merchant Example","website":"https://merchant.example.com"},"totals":[{"amount":19900,"type":"total"}]}`)
	checkoutJWT, checkoutHash, err := vdc.SignCheckoutJWT(merchantPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-p256-k1"})
	if err != nil {
		return nil, fmt.Errorf("signing checkout_jwt: %w", err)
	}

	openCheckout, openPayment, err := buildUserOpenMandates(
		userPriv, agentJWK, merchantID, nbf, exp,
	)
	if err != nil {
		return nil, err
	}

	closedCheckout, closedPayment, err := buildAgentClosedMandates(
		agentPriv, merchantID, nonce, checkoutJWT, checkoutHash, openCheckout, openPayment, nbf, exp,
	)
	if err != nil {
		return nil, err
	}

	mandateParts, err := a2a.EncodeV1MandateDataParts(a2a.V1Mandates{
		CheckoutMandateSDJWT: closedCheckout,
		PaymentMandateSDJWT:  closedPayment,
	})
	if err != nil {
		return nil, fmt.Errorf("embedding mandates into A2A DataParts: %w", err)
	}

	mandateWire, err := json.Marshal(mandateParts)
	if err != nil {
		return nil, fmt.Errorf("marshaling A2A mandate DataParts: %w", err)
	}
	var receivedMandateParts []*a2a.DataPart
	if err := json.Unmarshal(mandateWire, &receivedMandateParts); err != nil {
		return nil, fmt.Errorf("unmarshaling A2A mandate DataParts: %w", err)
	}
	extractedMandates, err := a2a.ExtractMandatesFromDataParts(receivedMandateParts)
	if err != nil {
		return nil, fmt.Errorf("extracting mandate bundle from A2A DataParts: %w", err)
	}

	obs := &eventRecorder{}
	verifyNow := now.Add(1 * time.Minute)
	summary, err := verify.VerifyAutonomousContext(ctx, verify.AutonomousV2Input{
		CheckoutMandateChain: extractedMandates.CheckoutMandateSDJWT,
		PaymentMandateChain:  extractedMandates.PaymentMandateSDJWT,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchantPriv.PublicKey,
		ExpectedAudience:  merchantID,
		ExpectedNonce:     nonce,
		ExpectedTotal:     &mandate.Amount{Amount: 19900, Currency: "USD"},
		Clock:             func() time.Time { return verifyNow },
		Observer:          obs,
	})
	if err != nil {
		return nil, fmt.Errorf("verifying autonomous mandate chain: %w", err)
	}

	issuedAt := verifyNow.Unix()
	signedCheckoutReceipt, err := receipt.IssueCheckoutSuccessReceipt(
		merchantPriv,
		merchantID,
		orderID,
		extractedMandates.CheckoutMandateSDJWT,
		receipt.WithKeyID("merch-p256-k1"),
		receipt.WithIssuedAt(issuedAt),
	)
	if err != nil {
		return nil, fmt.Errorf("issuing CheckoutReceipt: %w", err)
	}

	signedPaymentReceipt, err := receipt.IssuePaymentSuccessReceipt(
		processorPriv,
		processorID,
		paymentID,
		"psp_auto_001",
		"net_auto_001",
		extractedMandates.PaymentMandateSDJWT,
		receipt.WithKeyID("proc-ed-k1"),
		receipt.WithIssuedAt(issuedAt),
	)
	if err != nil {
		return nil, fmt.Errorf("issuing PaymentReceipt: %w", err)
	}

	receiptParts, err := a2a.EncodeV1ReceiptDataParts(a2a.V1Receipts{
		CheckoutReceipt: signedCheckoutReceipt,
		PaymentReceipt:  signedPaymentReceipt,
	})
	if err != nil {
		return nil, fmt.Errorf("embedding receipts into A2A DataParts: %w", err)
	}

	receiptWire, err := json.Marshal(receiptParts)
	if err != nil {
		return nil, fmt.Errorf("marshaling A2A receipt DataParts: %w", err)
	}
	var receivedReceiptParts []*a2a.DataPart
	if err := json.Unmarshal(receiptWire, &receivedReceiptParts); err != nil {
		return nil, fmt.Errorf("unmarshaling A2A receipt DataParts: %w", err)
	}
	extractedReceipts, err := a2a.ExtractReceiptsFromDataParts(receivedReceiptParts)
	if err != nil {
		return nil, fmt.Errorf("extracting receipts from A2A DataParts: %w", err)
	}

	verifiedChkReceipt, err := receipt.VerifyCheckoutReceipt(
		&merchantPriv.PublicKey,
		extractedReceipts.CheckoutReceipt,
		summary.ClosedCheckoutReference,
	)
	if err != nil {
		return nil, fmt.Errorf("verifying CheckoutReceipt: %w", err)
	}

	verifiedPayReceipt, err := receipt.VerifyPaymentReceipt(
		processorPub,
		extractedReceipts.PaymentReceipt,
		summary.ClosedPaymentReference,
	)
	if err != nil {
		return nil, fmt.Errorf("verifying PaymentReceipt: %w", err)
	}

	return &Result{
		MandateParts:      mandateParts,
		ReceiptParts:      receiptParts,
		ExtractedMandates: extractedMandates,
		ExtractedReceipts: extractedReceipts,
		Summary:           summary,
		CheckoutReceipt:   verifiedChkReceipt,
		PaymentReceipt:    verifiedPayReceipt,
		VerifyEvents:      obs.events,
	}, nil
}

func buildUserOpenMandates(
	userPriv *ecdsa.PrivateKey,
	agentJWK *vdc.JWK,
	merchantID string,
	nbf, exp int64,
) (string, string, error) {
	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: merchantID, Name: "Merchant Example"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID: "li_open_1",
				AcceptableItems: []mandate.Item{
					{ID: "SKU-HEADPHONES-PRO", Title: "Pro Wireless Headphones"},
					{ID: "SKU-HEADPHONES-STD", Title: "Standard Headphones"},
				},
				Quantity: 1,
			}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building OpenCheckoutMandate: %w", err)
	}
	openCheckout, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		KeyID: "user-p256-k1",
		JTI:   "jti_open_chk_001",
	})
	if err != nil {
		return "", "", fmt.Errorf("issuing OpenCheckoutMandate SD-JWT: %w", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{
			ConditionalTransactionID: vdc.DigestToken(openCheckout),
		}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{
			Currency: "USD",
			Max:      25000,
		}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{
			Allowed: []mandate.Merchant{{ID: merchantID, Name: "Merchant Example"}},
		}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{
			Allowed: []mandate.PaymentInstrument{{ID: "card_visa_4242", Type: "tokenized_card"}},
		}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building OpenPaymentMandate: %w", err)
	}
	openPayment, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		KeyID: "user-p256-k1",
		JTI:   "jti_open_pay_001",
	})
	if err != nil {
		return "", "", fmt.Errorf("issuing OpenPaymentMandate SD-JWT: %w", err)
	}
	return openCheckout, openPayment, nil
}

func buildAgentClosedMandates(
	agentPriv ed25519.PrivateKey,
	merchantID, nonce, checkoutJWT, checkoutHash, openCheckout, openPayment string,
	nbf, exp int64,
) (string, string, error) {
	cc, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building CheckoutMandate: %w", err)
	}
	closedCheckout, err := vdc.DelegateMandate(openCheckout, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-ed-k1",
		Audience: merchantID,
		Nonce:    nonce,
		IssuedAt: nbf,
	}, cc)
	if err != nil {
		return "", "", fmt.Errorf("delegating CheckoutMandate chain: %w", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(mandate.Merchant{ID: merchantID, Name: "Merchant Example"}).
		PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building PaymentMandate: %w", err)
	}
	closedPayment, err := vdc.DelegateMandate(openPayment, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-ed-k1",
		Audience: merchantID,
		Nonce:    nonce,
		IssuedAt: nbf,
	}, cp)
	if err != nil {
		return "", "", fmt.Errorf("delegating PaymentMandate chain: %w", err)
	}

	return closedCheckout, closedPayment, nil
}

func main() {
	res, err := Run(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ap2-autonomous-flow failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf(
		"AP2 v0.2 Autonomous Flow Verified: mode=%s checkout=%s amount=%d %s depth=%d order=%s payment=%s status=%s\n",
		res.Summary.Mode,
		res.Summary.Checkout.Checkout.ID,
		res.Summary.Payment.ClosedMandate.PaymentAmount.Amount,
		res.Summary.Payment.ClosedMandate.PaymentAmount.Currency,
		res.Summary.Checkout.ChainDepth,
		res.CheckoutReceipt.OrderID,
		res.PaymentReceipt.PaymentID,
		res.PaymentReceipt.Status,
	)
}
