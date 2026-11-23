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
