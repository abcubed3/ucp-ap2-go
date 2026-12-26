package receipt_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestV2SuccessAndRejectionReceiptsWithChainReference(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)

	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	// Build a 2-hop checkout chain using SHA-384 on the terminal hop.
	ocm, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{ID: "r1", AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 100}}, Quantity: 1}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	ocTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, ocm, vdc.MandateIssueOptions{})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	cm, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT("chk.jwt.sig").
		CheckoutHash("chk_hash").
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	chkChain, err := vdc.DelegateMandate(ocTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n-rcpt-1",
		IssuedAt: now.Unix(),
		SDAlg:    vdc.HashAlgSHA384,
	}, cm)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	expectedRef, err := receipt.MandateReference(chkChain)
	if err != nil {
		t.Fatalf("MandateReference: %v", err)
	}

	// 1. Success CheckoutReceipt (`typ: "JWT"` default).
	okChkTok, err := receipt.IssueCheckoutSuccessReceipt(
		merchPriv,
		"https://merchant.example",
		"ord_v2_1",
		chkChain,
		receipt.WithKeyID("merch-k1"),
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		t.Fatalf("IssueCheckoutSuccessReceipt: %v", err)
	}
	parsedHdr, err := vdc.ParseUnverifiedJWSHeader(okChkTok)
	if err != nil || parsedHdr.Typ != receipt.TypJWT {
		t.Fatalf("expected typ=JWT, got (%q, %v)", parsedHdr.Typ, err)
	}
	okChk, err := receipt.VerifyCheckoutReceiptWithOptions(&merchPriv.PublicKey, okChkTok, receipt.VerifyOptions{
		ExpectedReference:   expectedRef,
		HasReferenceInStore: func(ref string) bool { return ref == expectedRef },
	})
	if err != nil {
		t.Fatalf("VerifyCheckoutReceiptWithOptions: %v", err)
	}
	if okChk.Status != receipt.StatusSuccess || okChk.OrderID != "ord_v2_1" || okChk.Reference != expectedRef {
		t.Fatalf("unexpected v0.2 CheckoutReceipt: %+v", okChk)
	}

	// 2. Store miss fails closed with ErrUnknownReference.
	if _, err := receipt.VerifyCheckoutReceiptWithOptions(&merchPriv.PublicKey, okChkTok, receipt.VerifyOptions{
		HasReferenceInStore: func(string) bool { return false },
	}); !errors.Is(err, receipt.ErrUnknownReference) {
		t.Fatalf("expected ErrUnknownReference, got %v", err)
	}

	// 3. Rejection CheckoutReceipt (`Status: "Error"`).
	rejChkTok, err := receipt.IssueCheckoutRejectionReceipt(
		merchPriv,
		"https://merchant.example",
		receipt.ErrCodeUnresolvedConstraint,
		"total exceeds mandate cap",
		chkChain,
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		t.Fatalf("IssueCheckoutRejectionReceipt: %v", err)
	}
	rejChk, err := receipt.VerifyCheckoutReceiptWithOptions(&merchPriv.PublicKey, rejChkTok, receipt.VerifyOptions{
		ExpectedReference: expectedRef,
	})
	if err != nil {
		t.Fatalf("VerifyCheckoutReceiptWithOptions(rejection): %v", err)
	}
	if rejChk.Status != receipt.StatusError || rejChk.Error != receipt.ErrCodeUnresolvedConstraint {
		t.Fatalf("unexpected Rejection CheckoutReceipt: %+v", rejChk)
	}

	// 4. Success & Rejection PaymentReceipts (ES512).
	okPayTok, err := receipt.IssuePaymentSuccessReceipt(
		mppPriv,
		"https://mpp.example",
		"pay_1",
		"psp_1",
		"net_1",
		chkChain,
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		t.Fatalf("IssuePaymentSuccessReceipt: %v", err)
	}
	okPay, err := receipt.VerifyPaymentReceiptWithOptions(&mppPriv.PublicKey, okPayTok, receipt.VerifyOptions{
		ExpectedReference:   expectedRef,
		HasReferenceInStore: func(ref string) bool { return ref == expectedRef },
	})
	if err != nil {
		t.Fatalf("VerifyPaymentReceiptWithOptions: %v", err)
	}
	if okPay.Status != receipt.StatusSuccess || okPay.PSPConfirmationID != "psp_1" {
		t.Fatalf("unexpected PaymentReceipt: %+v", okPay)
	}

	rejPayTok, err := receipt.IssuePaymentRejectionReceipt(
		mppPriv,
		"https://mpp.example",
		"pay_2",
		receipt.ErrCodeInvalidMandate,
		"mandate expired",
		chkChain,
		receipt.WithIssuedAt(now.Unix()),
	)
	if err != nil {
		t.Fatalf("IssuePaymentRejectionReceipt: %v", err)
	}
	rejPay, err := receipt.VerifyPaymentReceiptWithOptions(&mppPriv.PublicKey, rejPayTok, receipt.VerifyOptions{
		ExpectedReference: expectedRef,
	})
	if err != nil {
		t.Fatalf("VerifyPaymentReceiptWithOptions(rejection): %v", err)
	}
	if rejPay.Status != receipt.StatusError || rejPay.PaymentID != "pay_2" || rejPay.Error != receipt.ErrCodeInvalidMandate {
		t.Fatalf("unexpected Rejection PaymentReceipt: %+v", rejPay)
	}

	// 5. Lowercase "success" normalizes to "Success" on parse per agent_authorization.md.
	lowerPayload, _ := json.Marshal(map[string]any{
		"status":    "success",
		"iss":       "https://merchant.example",
		"iat":       now.Unix(),
		"reference": expectedRef,
		"order_id":  "ord_lower",
	})
	lowerTok, _ := vdc.SignJWS(merchPriv, vdc.JWSHeader{Typ: receipt.TypJWT}, lowerPayload)
	lowerRec, err := receipt.VerifyCheckoutReceiptWithOptions(&merchPriv.PublicKey, lowerTok, receipt.VerifyOptions{
		ExpectedReference: expectedRef,
	})
	if err != nil {
		t.Fatalf("lowercase status normalize failed: %v", err)
	}
	if lowerRec.Status != receipt.StatusSuccess {
		t.Fatalf("Status = %q, want %q", lowerRec.Status, receipt.StatusSuccess)
	}

	// 6. Invalid discriminated payloads fail Validate().
	badSuccess := receipt.CheckoutReceipt{Status: receipt.StatusSuccess, ISS: "m", IAT: now.Unix(), Reference: "r"} // missing order_id
	if err := badSuccess.Validate(); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("expected ErrInvalidReceipt for Success missing order_id, got %v", err)
	}
	badError := receipt.PaymentReceipt{Status: receipt.StatusError, ISS: "p", IAT: now.Unix(), Reference: "r", PaymentID: "p1", Error: "invalid_mandate"} // missing error_description
	if err := badError.Validate(); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("expected ErrInvalidReceipt for Error missing error_description, got %v", err)
	}
}
