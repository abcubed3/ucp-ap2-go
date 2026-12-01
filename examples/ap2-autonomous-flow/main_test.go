package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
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

	if res.MandatePart == nil || res.MandatePart.Type != a2a.PartTypeData {
		t.Fatalf("unexpected MandatePart: %+v", res.MandatePart)
	}
	if res.MandatePart.Metadata[a2a.MetadataExtensionKey] != a2a.ExtensionURI {
		t.Fatalf("MandatePart missing AP2 A2A extension URI: %+v", res.MandatePart.Metadata)
	}
	if res.ReceiptPart == nil || res.ReceiptPart.Metadata[a2a.MetadataExtensionKey] != a2a.ExtensionURI {
		t.Fatalf("ReceiptPart missing AP2 A2A extension URI: %+v", res.ReceiptPart)
	}
	if res.Summary.Mode != ap2telemetry.ModeAutonomous {
		t.Fatalf("Summary.Mode = %q, want %q", res.Summary.Mode, ap2telemetry.ModeAutonomous)
	}
	if res.Summary.Amount.AmountMinor != 19900 || res.Summary.Amount.Currency != "USD" {
		t.Fatalf("Summary.Amount = %+v, want 19900 USD", res.Summary.Amount)
	}
	if res.Summary.OpenPaymentMaxAmount.AmountMinor != 25000 {
		t.Fatalf("Summary.OpenPaymentMaxAmount = %+v, want 25000 USD", res.Summary.OpenPaymentMaxAmount)
	}
	if res.Summary.AgentKeyThumbprint == "" {
		t.Fatal("expected non-empty AgentKeyThumbprint")
	}
	if res.CheckoutReceipt.OrderID != "ord_auto_001" ||
		res.CheckoutReceipt.CheckoutMandateHash != res.Summary.CheckoutMandateHash {
		t.Fatalf("unexpected CheckoutReceipt: %+v", res.CheckoutReceipt)
	}
	if res.PaymentReceipt.Status != receipt.StatusCaptured ||
		res.PaymentReceipt.PaymentMandateHash != res.Summary.PaymentMandateHash ||
		res.PaymentReceipt.CheckoutReceiptHash != res.CheckoutReceiptHash {
		t.Fatalf("unexpected PaymentReceipt: %+v", res.PaymentReceipt)
	}
	if len(res.VerifyEvents) != 1 || res.VerifyEvents[0].Outcome != ap2telemetry.OutcomeSuccess {
		t.Fatalf("unexpected VerifyEvents: %+v", res.VerifyEvents)
	}
}

func TestAP2AutonomousFlowRejectsTamperedA2APayload(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}

	now := time.Unix(1750000000, 0).UTC()
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()
	openChk, openPay, err := buildUserOpenMandates(userPriv, agentPriv, agentJWK, "merchant.example.com", "n1", nbf, exp)
	if err != nil {
		t.Fatalf("buildUserOpenMandates: %v", err)
	}
	closedChk, closedPay, err := buildAgentClosedMandates(
		agentPriv, "merchant.example.com", "chk_auto_001", "expected-digest", openChk, openPay, nbf, exp,
	)
	if err != nil {
		t.Fatalf("buildAgentClosedMandates: %v", err)
	}

	_, err = verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
		OpenCheckoutVDC:    openChk,
		OpenPaymentVDC:     openPay,
		ClosedCheckoutVDC:  closedChk,
		ClosedPaymentVDC:   closedPay,
		CheckoutPayload:    []byte(`{"currency":"USD","id":"chk_auto_001","total":{"amount_minor":1,"currency":"USD"}}`),
		UserPublicKey:      userJWK,
		AgentPublicKey:     agentJWK,
		ExpectedMerchantID: "merchant.example.com",
		ExpectedAudience:   "merchant.example.com",
		ExpectedNonce:      "n1",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(time.Minute) },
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
		"merchant=merchant.example.com",
		"checkout=chk_auto_001",
		"amount=19900 USD",
		"order=ord_auto_001",
		"txn=txn_auto_001",
		"status=captured",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("CLI output missing %q:\n%s", want, got)
		}
	}
}
