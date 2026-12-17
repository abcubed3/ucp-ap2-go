package receipt_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestSignAndVerifyCheckoutAndPaymentReceipts(t *testing.T) {
	t.Parallel()

	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant) failed: %v", err)
	}
	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor) failed: %v", err)
	}

	chkMandateRef := vdc.DigestToken("closed-checkout-jwt-sample")
	payMandateRef := vdc.DigestToken("closed-payment-jwt-sample")

	chkRec := receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       "merchant.example.com",
		IAT:       1750000100,
		Reference: chkMandateRef,
		OrderID:   "ord_1001",
	}
	signedChk, err := receipt.SignCheckoutReceipt(merchantPriv, chkRec, receipt.WithKeyID("merch-key-1"))
	if err != nil {
		t.Fatalf("SignCheckoutReceipt() failed: %v", err)
	}
	verifiedChk, err := receipt.VerifyCheckoutReceipt(&merchantPriv.PublicKey, signedChk, chkMandateRef)
	if err != nil {
		t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
	}
	if verifiedChk.OrderID != "ord_1001" || verifiedChk.Status != receipt.StatusSuccess {
		t.Fatalf("unexpected CheckoutReceipt: %+v", verifiedChk)
	}

	payRec := receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "proc.example",
		IAT:                   1750000105,
		Reference:             payMandateRef,
		PaymentID:             "pay_9001",
		PSPConfirmationID:     "psp_9001",
		NetworkConfirmationID: "net_9001",
	}
	signedPay, err := receipt.SignPaymentReceipt(processorPriv, payRec, receipt.WithKeyID("proc-key-1"))
	if err != nil {
		t.Fatalf("SignPaymentReceipt() failed: %v", err)
	}
	verifiedPay, err := receipt.VerifyPaymentReceipt(processorPub, signedPay, payMandateRef)
	if err != nil {
		t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
	}
	if verifiedPay.PaymentID != "pay_9001" || verifiedPay.Status != receipt.StatusSuccess {
		t.Fatalf("unexpected PaymentReceipt: %+v", verifiedPay)
	}
}

func TestRejectTamperedReceiptMandateHash(t *testing.T) {
	t.Parallel()

	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant) failed: %v", err)
	}
	processorPub, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor) failed: %v", err)
	}

	signedChk, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       "merchant.example.com",
		IAT:       1750000100,
		Reference: "expected-checkout-ref",
		OrderID:   "ord_2",
	})
	if err != nil {
		t.Fatalf("SignCheckoutReceipt() failed: %v", err)
	}

	_, err = receipt.VerifyCheckoutReceipt(&merchantPriv.PublicKey, signedChk, "tampered-checkout-ref")
	if !errors.Is(err, receipt.ErrMandateHashMismatch) {
		t.Fatalf("CheckoutReceipt mandate hash mismatch: got %v, want ErrMandateHashMismatch", err)
	}

	signedPay, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "proc.example",
		IAT:                   1750000105,
		Reference:             "expected-payment-ref",
		PaymentID:             "pay_2",
		PSPConfirmationID:     "psp_2",
		NetworkConfirmationID: "net_2",
	})
	if err != nil {
		t.Fatalf("SignPaymentReceipt() failed: %v", err)
	}

	_, err = receipt.VerifyPaymentReceipt(processorPub, signedPay, "tampered-payment-ref")
	if !errors.Is(err, receipt.ErrMandateHashMismatch) {
		t.Fatalf("PaymentReceipt mandate hash mismatch: got %v, want ErrMandateHashMismatch", err)
	}
}

func TestReceiptValidationAndDecodeErrors(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	validChk := receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       "m.example",
		IAT:       1750000000,
		Reference: "ref_1",
		OrderID:   "ord_1",
	}
	validPay := receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "psp.example",
		IAT:                   1750000000,
		Reference:             "ref_2",
		PaymentID:             "pay_1",
		PSPConfirmationID:     "psp_1",
		NetworkConfirmationID: "net_1",
	}

	invalidCheckout := []struct {
		name string
		edit func(*receipt.CheckoutReceipt)
	}{
		{"empty_iss", func(r *receipt.CheckoutReceipt) { r.ISS = "" }},
		{"non_positive_iat", func(r *receipt.CheckoutReceipt) { r.IAT = 0 }},
		{"empty_ref", func(r *receipt.CheckoutReceipt) { r.Reference = "" }},
		{"empty_order_id", func(r *receipt.CheckoutReceipt) { r.OrderID = "" }},
		{"bad_status", func(r *receipt.CheckoutReceipt) { r.Status = "unknown" }},
		{"success_with_error", func(r *receipt.CheckoutReceipt) { r.Error = "invalid_mandate" }},
	}
	for _, tc := range invalidCheckout {
		t.Run("chk_"+tc.name, func(t *testing.T) {
			t.Parallel()
			r := validChk
			tc.edit(&r)
			if _, err := receipt.SignCheckoutReceipt(priv, r); !errors.Is(err, receipt.ErrInvalidReceipt) {
				t.Fatalf("SignCheckoutReceipt(%s) = %v, want ErrInvalidReceipt", tc.name, err)
			}
		})
	}

	invalidPayment := []struct {
		name string
		edit func(*receipt.PaymentReceipt)
	}{
		{"empty_iss", func(r *receipt.PaymentReceipt) { r.ISS = "" }},
		{"non_positive_iat", func(r *receipt.PaymentReceipt) { r.IAT = -5 }},
		{"empty_ref", func(r *receipt.PaymentReceipt) { r.Reference = "" }},
		{"empty_payment_id", func(r *receipt.PaymentReceipt) { r.PaymentID = "" }},
		{"empty_psp_id", func(r *receipt.PaymentReceipt) { r.PSPConfirmationID = "" }},
		{"empty_net_id", func(r *receipt.PaymentReceipt) { r.NetworkConfirmationID = "" }},
		{"bad_status", func(r *receipt.PaymentReceipt) { r.Status = "unknown" }},
	}
	for _, tc := range invalidPayment {
		t.Run("pay_"+tc.name, func(t *testing.T) {
			t.Parallel()
			r := validPay
			tc.edit(&r)
			if _, err := receipt.SignPaymentReceipt(priv, r); !errors.Is(err, receipt.ErrInvalidReceipt) {
				t.Fatalf("SignPaymentReceipt(%s) = %v, want ErrInvalidReceipt", tc.name, err)
			}
		})
	}

	wrongTypTok, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: "wrong+jwt"}, []byte(`{}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(priv.Public(), wrongTypTok, ""); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("wrong typ chk: got %v, want vdc.ErrSignatureInvalid", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(priv.Public(), wrongTypTok, ""); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("wrong typ pay: got %v, want vdc.ErrSignatureInvalid", err)
	}

	badJSONChk, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypCheckoutReceipt}, []byte(`not-json`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(priv.Public(), badJSONChk, ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("bad json chk: got %v, want ErrInvalidReceipt", err)
	}

	emptyFieldsChk, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypCheckoutReceipt}, []byte(`{"iss":"m.example"}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(priv.Public(), emptyFieldsChk, ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("incomplete chk: got %v, want ErrInvalidReceipt", err)
	}

	badTypePay, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypPaymentReceipt}, []byte(`{"iss":123}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(priv.Public(), badTypePay, ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("type mismatch pay: got %v, want ErrInvalidReceipt", err)
	}

	incompletePay, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypPaymentReceipt}, []byte(`{"iss":"psp.example"}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(priv.Public(), incompletePay, ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("incomplete pay: got %v, want ErrInvalidReceipt", err)
	}
}
