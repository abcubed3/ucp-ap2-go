package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func TestAP2AutonomousFlow(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	res, err := RunAt(t.Context(), fixedNow)
	if err != nil {
		t.Fatalf("RunAt() failed: %v", err)
	}

	if len(res.MandateParts) == 0 || res.MandateParts[0].Type != a2a.PartTypeData {
		t.Fatalf("unexpected MandateParts: %+v", res.MandateParts)
	}
	if res.MandateParts[0].Metadata[a2a.MetadataExtensionKey] != a2a.ExtensionURIV1 {
		t.Fatalf("MandateParts[0] missing AP2 v1 A2A extension URI: %+v", res.MandateParts[0].Metadata)
	}
	if len(res.ReceiptParts) == 0 || res.ReceiptParts[0].Metadata[a2a.MetadataExtensionKey] != a2a.ExtensionURIV1 {
		t.Fatalf("ReceiptParts[0] missing AP2 v1 A2A extension URI: %+v", res.ReceiptParts[0].Metadata)
	}
	if !res.RedactedMerchantHidden || !res.UnusedInstrumentHidden {
		t.Fatalf("expected non-matching merchant and unused instrument hidden as digests: merchant=%v inst=%v", res.RedactedMerchantHidden, res.UnusedInstrumentHidden)
	}
	if res.RejectionReceipt == nil || res.RejectionReceipt.Status != receipt.StatusError || res.RejectionReceipt.Error != receipt.ErrCodeUnresolvedConstraint {
		t.Fatalf("unexpected RejectionReceipt: %+v", res.RejectionReceipt)
	}
	if res.RejectionEscalation == nil || res.RejectionEscalation.ErrorCode != receipt.ErrCodeUnresolvedConstraint {
		t.Fatalf("unexpected RejectionEscalation: %+v", res.RejectionEscalation)
	}
	if res.DirectEscalationSummary == nil || res.DirectEscalationSummary.Mode != ap2telemetry.ModeDirect {
		t.Fatalf("expected Direct escalation summary, got %+v", res.DirectEscalationSummary)
	}
	if res.Summary.Mode != ap2telemetry.ModeAutonomous {
		t.Fatalf("Summary.Mode = %q, want %q", res.Summary.Mode, ap2telemetry.ModeAutonomous)
	}
	if res.Summary.Payment.ClosedMandate.PaymentAmount.Amount != 19900 || res.Summary.Payment.ClosedMandate.PaymentAmount.Currency != "USD" {
		t.Fatalf("PaymentAmount = %+v, want 19900 USD", res.Summary.Payment.ClosedMandate.PaymentAmount)
	}
	if res.Summary.Checkout.ChainDepth != 3 || res.Summary.Payment.ChainDepth != 3 {
		t.Fatalf("unexpected DPC 3-hop chain depths checkout=%d payment=%d", res.Summary.Checkout.ChainDepth, res.Summary.Payment.ChainDepth)
	}
	if res.IssuedTokenID == "" {
		t.Fatal("expected CredentialProvider IssuedTokenID")
	}
	if res.CheckoutReceipt.OrderID != "ord_auto_001" ||
		res.CheckoutReceipt.Reference != res.Summary.ClosedCheckoutReference {
		t.Fatalf("unexpected CheckoutReceipt: %+v", res.CheckoutReceipt)
	}
	if res.PaymentReceipt.Status != receipt.StatusSuccess ||
		res.PaymentReceipt.Reference != res.Summary.ClosedPaymentReference {
		t.Fatalf("unexpected PaymentReceipt: %+v", res.PaymentReceipt)
	}
	if res.DisputeEvidence == nil || res.DisputeEvidence.PaymentReceipt.Status != receipt.StatusSuccess {
		t.Fatalf("unexpected DisputeEvidence: %+v", res.DisputeEvidence)
	}
	if len(res.VerifyEvents) < 2 || len(res.RoleEvents) < 4 {
		t.Fatalf("expected VerifyEvents (%d) and RoleEvents (%d)", len(res.VerifyEvents), len(res.RoleEvents))
	}
}

func TestAP2AutonomousFlowRejectsTamperedPayload(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}

	now := time.Unix(1750000000, 0).UTC()
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"currency":"USD","id":"chk_auto_001","line_items":[{"id":"li_1","item":{"id":"SKU-HEADPHONES-PRO","price":19900},"quantity":1}],"merchant":{"id":"merchant.example.com","name":"Merchant Example","website":"https://merchant.example.com"},"totals":[{"amount":19900,"type":"total"}]}`)
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{Allowed: []mandate.Merchant{{ID: "merchant.example.com", Name: "Merchant Example"}}}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{
			ID:              "li_open_1",
			AcceptableItems: []mandate.Item{{ID: "SKU-HEADPHONES-PRO", Title: "Pro Wireless Headphones"}},
			Quantity:        1,
		}}}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{KeyID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	closedChkM, _ := mandate.NewCheckoutMandateBuilder().CheckoutJWT(chkJWT).CheckoutHash(chkHash).IssuedAt(nbf).ExpiresAt(exp).Build()
	chkChain, err := vdc.DelegateMandate(openChk, agentPriv, vdc.DelegateHopOptions{
		Audience: "merchant.example.com",
		Nonce:    "n1",
		IssuedAt: nbf,
	}, closedChkM)
	if err != nil {
		t.Fatal(err)
	}
	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: vdc.DigestToken(openChk)}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 25000}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	openPay, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{KeyID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	closedPayM, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Merchant Example"}).
		PaymentAmount(mandate.Amount{Amount: 19900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(nbf).
		ExpiresAt(exp).
		Build()
	payChain, err := vdc.DelegateMandate(openPay, agentPriv, vdc.DelegateHopOptions{
		Audience: "merchant.example.com",
		Nonce:    "n1",
		IssuedAt: nbf,
	}, closedPayM)
	if err != nil {
		t.Fatal(err)
	}

	_, err = verify.VerifyAutonomousContext(t.Context(), verify.AutonomousV2Input{
		CheckoutMandateChain: chkChain,
		PaymentMandateChain:  payChain,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		CheckoutPayload:   []byte(`{"currency":"USD","id":"chk_auto_001","totals":[{"amount":1,"type":"total"}]}`),
		ExpectedTotal:     &mandate.Amount{Amount: 19900, Currency: "USD"},
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "n1",
		Clock:             func() time.Time { return now.Add(time.Minute) },
	})
	if !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("VerifyAutonomousContext(tampered) = %v, want ErrCheckoutDigestMismatch", err)
	}
}

func TestAP2AutonomousFlowCLI(t *testing.T) {
	t.Parallel()

	bin := filepath.Join(t.TempDir(), "ap2-autonomous-flow")
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	runCmd := exec.CommandContext(t.Context(), bin)
	out, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI exited with error: %v\n%s", err, out)
	}
	got := string(out)
	for _, want := range []string{
		"AP2 v0.2 Autonomous Flow Verified:",
		"mode=autonomous",
		"checkout=chk_auto_001",
		"amount=19900 USD",
		"depth=3",
		"order=ord_auto_001",
		"payment=pay_auto_001",
		"status=Success",
		"hidden_merchant=true",
		"hidden_instrument=true",
		"rejection=unresolved_constraint",
		"dispute_steps=5",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("CLI output missing %q:\n%s", want, got)
		}
	}
}
