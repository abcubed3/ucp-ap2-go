package receipt_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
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

	chkMandateHash := vdc.DigestToken("closed-checkout-vdc-sample")
	payMandateHash := vdc.DigestToken("closed-payment-vdc-sample")

	chkRec := receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_1",
		OrderID:             "ord_1001",
		MerchantID:          "merchant.example.com",
		CheckoutMandateHash: chkMandateHash,
		Total:               mandate.Money{AmountMinor: 4999, Currency: "USD"},
		IssuedAt:            1750000100,
	}
	signedChk, err := receipt.SignCheckoutReceipt(merchantPriv, chkRec, receipt.WithKeyID("merch-key-1"))
	if err != nil {
		t.Fatalf("SignCheckoutReceipt() failed: %v", err)
	}
	verifiedChk, err := receipt.VerifyCheckoutReceipt(&merchantPriv.PublicKey, signedChk, chkMandateHash)
	if err != nil {
		t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
	}
	if verifiedChk.OrderID != "ord_1001" || verifiedChk.Total.AmountMinor != 4999 {
		t.Fatalf("unexpected CheckoutReceipt: %+v", verifiedChk)
	}

	chkReceiptHash := receipt.DigestReceipt(signedChk)
	payRec := receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_1",
		TransactionID:       "txn_9001",
		ProcessorID:         "proc.example",
		PaymentMandateHash:  payMandateHash,
		CheckoutReceiptHash: chkReceiptHash,
		Amount:              mandate.Money{AmountMinor: 4999, Currency: "USD"},
		Status:              receipt.StatusCaptured,
		IssuedAt:            1750000105,
	}
	signedPay, err := receipt.SignPaymentReceipt(processorPriv, payRec, receipt.WithKeyID("proc-key-1"))
	if err != nil {
		t.Fatalf("SignPaymentReceipt() failed: %v", err)
	}
	verifiedPay, err := receipt.VerifyPaymentReceipt(processorPub, signedPay, payMandateHash, chkReceiptHash)
	if err != nil {
		t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
	}
	if verifiedPay.TransactionID != "txn_9001" || verifiedPay.Status != receipt.StatusCaptured {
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
		ReceiptID:           "rcpt_chk_2",
		OrderID:             "ord_2",
		MerchantID:          "merchant.example.com",
		CheckoutMandateHash: "expected-checkout-hash",
		Total:               mandate.Money{AmountMinor: 1000, Currency: "USD"},
		IssuedAt:            1750000100,
	})
	if err != nil {
		t.Fatalf("SignCheckoutReceipt() failed: %v", err)
	}

	_, err = receipt.VerifyCheckoutReceipt(&merchantPriv.PublicKey, signedChk, "tampered-checkout-hash")
	if !errors.Is(err, receipt.ErrMandateHashMismatch) {
		t.Fatalf("CheckoutReceipt mandate hash mismatch: got %v, want ErrMandateHashMismatch", err)
	}

	signedPay, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
		ReceiptID:           "rcpt_pay_2",
		TransactionID:       "txn_2",
		ProcessorID:         "proc.example",
		PaymentMandateHash:  "expected-payment-hash",
		CheckoutReceiptHash: receipt.DigestReceipt(signedChk),
		Amount:              mandate.Money{AmountMinor: 1000, Currency: "USD"},
		Status:              receipt.StatusAuthorized,
		IssuedAt:            1750000105,
	})
	if err != nil {
		t.Fatalf("SignPaymentReceipt() failed: %v", err)
	}

	_, err = receipt.VerifyPaymentReceipt(processorPub, signedPay, "tampered-payment-hash", receipt.DigestReceipt(signedChk))
	if !errors.Is(err, receipt.ErrMandateHashMismatch) {
		t.Fatalf("PaymentReceipt mandate hash mismatch: got %v, want ErrMandateHashMismatch", err)
	}

	_, err = receipt.VerifyPaymentReceipt(processorPub, signedPay, "expected-payment-hash", "tampered-receipt-hash")
	if !errors.Is(err, receipt.ErrReceiptHashMismatch) {
		t.Fatalf("PaymentReceipt checkout receipt hash mismatch: got %v, want ErrReceiptHashMismatch", err)
	}
}

func TestReceiptValidationAndDecodeErrors(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	validChk := receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_1",
		OrderID:             "ord_1",
		MerchantID:          "m.example",
		CheckoutMandateHash: "h_1",
		Total:               mandate.Money{AmountMinor: 100, Currency: "USD"},
		IssuedAt:            1750000000,
	}
	validPay := receipt.PaymentReceipt{
		ReceiptID:           "rcpt_2",
		TransactionID:       "txn_1",
		ProcessorID:         "psp.example",
		PaymentMandateHash:  "h_2",
		CheckoutReceiptHash: "h_3",
		Amount:              mandate.Money{AmountMinor: 100, Currency: "USD"},
		Status:              receipt.StatusSettled,
		IssuedAt:            1750000000,
	}

	invalidCheckout := []struct {
		name string
		edit func(*receipt.CheckoutReceipt)
	}{
		{"empty_receipt_id", func(r *receipt.CheckoutReceipt) { r.ReceiptID = "" }},
		{"empty_order_id", func(r *receipt.CheckoutReceipt) { r.OrderID = "" }},
		{"empty_merchant_id", func(r *receipt.CheckoutReceipt) { r.MerchantID = "" }},
		{"empty_mandate_hash", func(r *receipt.CheckoutReceipt) { r.CheckoutMandateHash = "" }},
		{"bad_total", func(r *receipt.CheckoutReceipt) { r.Total = mandate.Money{AmountMinor: -1, Currency: "USD"} }},
		{"non_positive_iat", func(r *receipt.CheckoutReceipt) { r.IssuedAt = 0 }},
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
		{"empty_receipt_id", func(r *receipt.PaymentReceipt) { r.ReceiptID = "" }},
		{"empty_tx_id", func(r *receipt.PaymentReceipt) { r.TransactionID = "" }},
		{"empty_processor_id", func(r *receipt.PaymentReceipt) { r.ProcessorID = "" }},
		{"empty_mandate_hash", func(r *receipt.PaymentReceipt) { r.PaymentMandateHash = "" }},
		{"empty_chk_hash", func(r *receipt.PaymentReceipt) { r.CheckoutReceiptHash = "" }},
		{"bad_currency", func(r *receipt.PaymentReceipt) { r.Amount = mandate.Money{AmountMinor: 100, Currency: "usd"} }},
		{"zero_amount", func(r *receipt.PaymentReceipt) { r.Amount = mandate.Money{AmountMinor: 0, Currency: "USD"} }},
		{"bad_status", func(r *receipt.PaymentReceipt) { r.Status = "unknown" }},
		{"non_positive_iat", func(r *receipt.PaymentReceipt) { r.IssuedAt = -5 }},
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

	// Wrong typ or malformed/invalid JSON payload in VerifyCheckoutReceipt & VerifyPaymentReceipt.
	wrongTypTok, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: "wrong+jwt"}, []byte(`{}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(priv.Public(), wrongTypTok, ""); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("wrong typ chk: got %v, want vdc.ErrSignatureInvalid", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(priv.Public(), wrongTypTok, "", ""); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("wrong typ pay: got %v, want vdc.ErrSignatureInvalid", err)
	}

	badJSONChk, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypCheckoutReceipt}, []byte(`not-json`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(priv.Public(), badJSONChk, ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("bad json chk: got %v, want ErrInvalidReceipt", err)
	}

	emptyFieldsChk, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypCheckoutReceipt}, []byte(`{"receipt_id":"only"}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(priv.Public(), emptyFieldsChk, ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("incomplete chk: got %v, want ErrInvalidReceipt", err)
	}

	badTypePay, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypPaymentReceipt}, []byte(`{"receipt_id":123}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(priv.Public(), badTypePay, "", ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("type mismatch pay: got %v, want ErrInvalidReceipt", err)
	}

	incompletePay, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypPaymentReceipt}, []byte(`{"receipt_id":"only"}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(priv.Public(), incompletePay, "", ""); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("incomplete pay: got %v, want ErrInvalidReceipt", err)
	}
}
