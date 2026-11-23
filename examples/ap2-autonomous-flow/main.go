// Command ap2-autonomous-flow demonstrates a standalone AP2 v0.2 Autonomous
// (human-not-present) Open-to-Closed mandate delegation flow, A2A DataPart
// envelope embedding and extraction, stateless chain verification, and signed
// CheckoutReceipt and PaymentReceipt verification without any UCP dependency.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

// Result captures the verified outputs of a standalone AP2 autonomous flow run.
type Result struct {
	MandatePart         *a2a.DataPart
	ReceiptPart         *a2a.DataPart
	ExtractedMandates   *a2a.MandateBundle
	ExtractedReceipts   *a2a.ReceiptBundle
	Summary             *verify.VerifiedSummary
	CheckoutReceipt     *receipt.CheckoutReceipt
	PaymentReceipt      *receipt.PaymentReceipt
	CheckoutReceiptHash string
	VerifyEvents        []ap2telemetry.VerifyEvent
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
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encoding user public JWK: %w", err)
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
		nonce       = "a2a-nonce-001"
	)

	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()

	openCheckout, openPayment, err := buildUserOpenMandates(
		userPriv, agentPriv, agentJWK, merchantID, nonce, nbf, exp,
	)
	if err != nil {
		return nil, err
	}

	// RFC 8785 canonical JSON checkout payload (sorted keys, integer minor units).
	checkoutPayload := []byte(`{"currency":"USD","id":"chk_auto_001","line_items":[{"quantity":1,"sku":"SKU-HEADPHONES-PRO","unit_price":{"amount_minor":19900,"currency":"USD"}}],"total":{"amount_minor":19900,"currency":"USD"}}`)
	sum := sha256.Sum256(checkoutPayload)
	checkoutHash := base64.RawURLEncoding.EncodeToString(sum[:])

	closedCheckout, closedPayment, err := buildAgentClosedMandates(
		agentPriv, merchantID, checkoutID, checkoutHash, openCheckout, openPayment, nbf, exp,
	)
	if err != nil {
		return nil, err
	}

	mandatePart, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
		Mode:                  "autonomous",
		OpenCheckoutMandate:   openCheckout,
		OpenPaymentMandate:    openPayment,
		ClosedCheckoutMandate: closedCheckout,
		ClosedPaymentMandate:  closedPayment,
		CheckoutPayload:       checkoutPayload,
	})
	if err != nil {
		return nil, fmt.Errorf("embedding mandate bundle into A2A DataPart: %w", err)
	}

	mandateWire, err := json.Marshal(mandatePart)
	if err != nil {
		return nil, fmt.Errorf("marshaling A2A mandate DataPart: %w", err)
	}
	var receivedMandatePart a2a.DataPart
	if err := json.Unmarshal(mandateWire, &receivedMandatePart); err != nil {
		return nil, fmt.Errorf("unmarshaling A2A mandate DataPart: %w", err)
	}
	extractedMandates, err := a2a.ExtractMandateBundle(&receivedMandatePart)
	if err != nil {
		return nil, fmt.Errorf("extracting mandate bundle from A2A DataPart: %w", err)
	}

	obs := &eventRecorder{}
	verifyNow := now.Add(1 * time.Minute)
	summary, err := verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    extractedMandates.OpenCheckoutMandate,
		OpenPaymentVDC:     extractedMandates.OpenPaymentMandate,
		ClosedCheckoutVDC:  extractedMandates.ClosedCheckoutMandate,
		ClosedPaymentVDC:   extractedMandates.ClosedPaymentMandate,
		CheckoutPayload:    extractedMandates.CheckoutPayload,
		UserPublicKey:      userJWK,
		AgentPublicKey:     agentJWK,
		ExpectedMerchantID: merchantID,
		ExpectedAudience:   merchantID,
		ExpectedNonce:      nonce,
	}, verify.VerifyOptions{
		Clock:    func() time.Time { return verifyNow },
		Observer: obs,
		Context:  ctx,
	})
	if err != nil {
		return nil, fmt.Errorf("verifying autonomous mandate chain: %w", err)
	}

	issuedAt := verifyNow.Unix()
	signedCheckoutReceipt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_001",
		OrderID:             orderID,
		MerchantID:          merchantID,
		CheckoutMandateHash: summary.CheckoutMandateHash,
		Total:               summary.Total,
		IssuedAt:            issuedAt,
	}, receipt.WithKeyID("merch-p256-k1"))
	if err != nil {
		return nil, fmt.Errorf("signing CheckoutReceipt: %w", err)
	}

	chkReceiptHash := receipt.DigestReceipt(signedCheckoutReceipt)
	signedPaymentReceipt, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_001",
		TransactionID:       "txn_auto_001",
		ProcessorID:         processorID,
		PaymentMandateHash:  summary.PaymentMandateHash,
		CheckoutReceiptHash: chkReceiptHash,
		Amount:              summary.Amount,
		Status:              receipt.StatusCaptured,
		IssuedAt:            issuedAt,
	}, receipt.WithKeyID("proc-ed-k1"))
	if err != nil {
		return nil, fmt.Errorf("signing PaymentReceipt: %w", err)
	}

	receiptPart, err := a2a.EmbedReceiptBundle(a2a.ReceiptBundle{
		CheckoutReceipt: signedCheckoutReceipt,
		PaymentReceipt:  signedPaymentReceipt,
	})
	if err != nil {
		return nil, fmt.Errorf("embedding receipt bundle into A2A DataPart: %w", err)
	}

	receiptWire, err := json.Marshal(receiptPart)
	if err != nil {
		return nil, fmt.Errorf("marshaling A2A receipt DataPart: %w", err)
	}
	var receivedReceiptPart a2a.DataPart
	if err := json.Unmarshal(receiptWire, &receivedReceiptPart); err != nil {
		return nil, fmt.Errorf("unmarshaling A2A receipt DataPart: %w", err)
	}
	extractedReceipts, err := a2a.ExtractReceiptBundle(&receivedReceiptPart)
	if err != nil {
		return nil, fmt.Errorf("extracting receipt bundle from A2A DataPart: %w", err)
	}

	verifiedChkReceipt, err := receipt.VerifyCheckoutReceipt(
		&merchantPriv.PublicKey,
		extractedReceipts.CheckoutReceipt,
		summary.CheckoutMandateHash,
	)
	if err != nil {
		return nil, fmt.Errorf("verifying CheckoutReceipt: %w", err)
	}

	verifiedPayReceipt, err := receipt.VerifyPaymentReceipt(
		processorPub,
		extractedReceipts.PaymentReceipt,
		summary.PaymentMandateHash,
		receipt.DigestReceipt(extractedReceipts.CheckoutReceipt),
	)
	if err != nil {
		return nil, fmt.Errorf("verifying PaymentReceipt: %w", err)
	}

	return &Result{
		MandatePart:         mandatePart,
		ReceiptPart:         receiptPart,
		ExtractedMandates:   extractedMandates,
		ExtractedReceipts:   extractedReceipts,
		Summary:             summary,
		CheckoutReceipt:     verifiedChkReceipt,
		PaymentReceipt:      verifiedPayReceipt,
		CheckoutReceiptHash: chkReceiptHash,
		VerifyEvents:        obs.events,
	}, nil
}

func buildUserOpenMandates(
	userPriv *ecdsa.PrivateKey,
	agentPriv ed25519.PrivateKey,
	agentJWK *vdc.JWK,
	merchantID, nonce string,
	nbf, exp int64,
) (string, string, error) {
	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_open_chk_001").
		Issuer("did:web:user.example").
		Subject("agent:shopping-assistant").
		PromptSummary("Buy noise-canceling headphones up to $250 from merchant.example.com").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedSKUs("SKU-HEADPHONES-PRO", "SKU-HEADPHONES-STD").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building OpenCheckoutMandate: %w", err)
	}
	ocClaims, err := vdc.ClaimsMap(oc)
	if err != nil {
		return "", "", fmt.Errorf("mapping OpenCheckoutMandate claims: %w", err)
	}
	ocClaims["jti"] = "jti_open_chk_001"
	ocClaims["iat"] = nbf
	ocClaims["nbf"] = nbf
	ocClaims["exp"] = exp
	ocSDJWT, err := vdc.IssueSDJWT(userPriv, ocClaims, vdc.IssueOptions{
		KeyID:               "user-p256-k1",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		return "", "", fmt.Errorf("issuing OpenCheckoutMandate SD-JWT: %w", err)
	}
	openCheckout, err := vdc.AttachKeyBinding(ocSDJWT, agentPriv, vdc.KeyBindingOptions{
		Audience: merchantID,
		Nonce:    nonce,
		IssuedAt: nbf,
		KeyID:    "agent-ed-k1",
	})
	if err != nil {
		return "", "", fmt.Errorf("attaching kb+jwt to OpenCheckoutMandate: %w", err)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_open_pay_001").
		Issuer("did:web:user.example").
		Subject("agent:shopping-assistant").
		PayerID("usr_alice_01").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedInstruments("tokenized_card", "card_visa_4242").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building OpenPaymentMandate: %w", err)
	}
	opClaims, err := vdc.ClaimsMap(op)
	if err != nil {
		return "", "", fmt.Errorf("mapping OpenPaymentMandate claims: %w", err)
	}
	opClaims["jti"] = "jti_open_pay_001"
	opClaims["iat"] = nbf
	opClaims["nbf"] = nbf
	opClaims["exp"] = exp
	opSDJWT, err := vdc.IssueSDJWT(userPriv, opClaims, vdc.IssueOptions{
		KeyID:               "user-p256-k1",
		CNF:                 agentJWK,
		SelectivelyDisclose: []string{"constraints", "payer_id"},
	})
	if err != nil {
		return "", "", fmt.Errorf("issuing OpenPaymentMandate SD-JWT: %w", err)
	}
	openPayment, err := vdc.AttachKeyBinding(opSDJWT, agentPriv, vdc.KeyBindingOptions{
		Audience: merchantID,
		Nonce:    nonce,
		IssuedAt: nbf,
		KeyID:    "agent-ed-k1",
	})
	if err != nil {
		return "", "", fmt.Errorf("attaching kb+jwt to OpenPaymentMandate: %w", err)
	}
	return openCheckout, openPayment, nil
}

func buildAgentClosedMandates(
	agentPriv ed25519.PrivateKey,
	merchantID, checkoutID, checkoutHash, openCheckout, openPayment string,
	nbf, exp int64,
) (string, string, error) {
	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_closed_chk_001").
		CheckoutID(checkoutID).
		MerchantID(merchantID).
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(openCheckout)).
		Total(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		AddLineItem(mandate.LineItem{
			SKU:       "SKU-HEADPHONES-PRO",
			Name:      "Pro Wireless Headphones",
			Quantity:  1,
			UnitPrice: mandate.Money{AmountMinor: 19900, Currency: "USD"},
		}).
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building ClosedCheckoutMandate: %w", err)
	}
	ccClaims, err := vdc.ClaimsMap(cc)
	if err != nil {
		return "", "", fmt.Errorf("mapping ClosedCheckoutMandate claims: %w", err)
	}
	ccClaims["jti"] = "jti_closed_chk_001"
	ccClaims["iat"] = nbf
	ccClaims["nbf"] = nbf
	ccClaims["exp"] = exp
	closedCheckout, err := vdc.IssueSDJWT(agentPriv, ccClaims, vdc.IssueOptions{
		KeyID:      "agent-ed-k1",
		IncludeJWK: true,
	})
	if err != nil {
		return "", "", fmt.Errorf("issuing ClosedCheckoutMandate SD-JWT: %w", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_closed_pay_001").
		MerchantID(merchantID).
		CheckoutMandateHash(vdc.DigestToken(closedCheckout)).
		OpenPaymentMandateHash(vdc.DigestToken(openPayment)).
		Amount(mandate.Money{AmountMinor: 19900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{
			ID:      "card_visa_4242",
			Type:    "tokenized_card",
			Network: "visa",
			Last4:   "4242",
		}).
		PayerID("usr_alice_01").
		IssuedAt(nbf).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return "", "", fmt.Errorf("building ClosedPaymentMandate: %w", err)
	}
	cpClaims, err := vdc.ClaimsMap(cp)
	if err != nil {
		return "", "", fmt.Errorf("mapping ClosedPaymentMandate claims: %w", err)
	}
	cpClaims["jti"] = "jti_closed_pay_001"
	cpClaims["iat"] = nbf
	cpClaims["nbf"] = nbf
	cpClaims["exp"] = exp
	closedPayment, err := vdc.IssueSDJWT(agentPriv, cpClaims, vdc.IssueOptions{
		KeyID:      "agent-ed-k1",
		IncludeJWK: true,
	})
	if err != nil {
		return "", "", fmt.Errorf("issuing ClosedPaymentMandate SD-JWT: %w", err)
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
		"AP2 v0.2 Autonomous Flow Verified: mode=%s merchant=%s checkout=%s amount=%d %s cnf=%s order=%s txn=%s status=%s\n",
		res.Summary.Mode,
		res.Summary.MerchantID,
		res.Summary.CheckoutID,
		res.Summary.Amount.AmountMinor,
		res.Summary.Amount.Currency,
		res.Summary.AgentKeyThumbprint,
		res.CheckoutReceipt.OrderID,
		res.PaymentReceipt.TransactionID,
		res.PaymentReceipt.Status,
	)
}
