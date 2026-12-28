package receipt_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestReceiptCrossTypeConfusionAndStrictDecoding(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	// Signed Payment Rejection Receipt (default typ: "JWT") MUST NOT verify as a CheckoutReceipt.
	payRej, err := receipt.SignPaymentReceipt(priv, receipt.PaymentReceipt{
		Status:           receipt.StatusError,
		ISS:              "https://processor.example",
		IAT:              1750000100,
		Reference:        "ref_1",
		PaymentID:        "pay_1",
		Error:            receipt.ErrCodeInvalidCredential,
		ErrorDescription: "declined",
	})
	if err != nil {
		t.Fatalf("SignPaymentReceipt: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(pub, payRej, "ref_1"); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("PaymentRejection verified as CheckoutReceipt: got %v, want ErrInvalidReceipt", err)
	}

	// CheckoutReceipt with injected unknown field or payment_id MUST fail closed.
	chkWithExtra, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypJWT}, []byte(
		`{"status":"Success","iss":"m.example","iat":1750000100,"reference":"ref_1","order_id":"ord_1","payment_id":"pay_1"}`,
	))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyCheckoutReceipt(pub, chkWithExtra, "ref_1"); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("CheckoutReceipt with payment_id: got %v, want ErrInvalidReceipt", err)
	}

	// PaymentReceipt with injected order_id MUST fail closed.
	payWithOrder, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: receipt.TypJWT}, []byte(
		`{"status":"Success","iss":"p.example","iat":1750000100,"reference":"ref_1","payment_id":"pay_1","psp_confirmation_id":"psp","network_confirmation_id":"net","order_id":"ord_1"}`,
	))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := receipt.VerifyPaymentReceipt(pub, payWithOrder, "ref_1"); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("PaymentReceipt with order_id: got %v, want ErrInvalidReceipt", err)
	}

	// Whitespace-only required fields fail Validate().
	badChk := receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       "   ",
		IAT:       1750000100,
		Reference: "ref_1",
		OrderID:   "ord_1",
	}
	if err := badChk.Validate(); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("whitespace ISS: got %v, want ErrInvalidReceipt", err)
	}
	badPay := receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "p.example",
		IAT:                   1750000100,
		Reference:             "ref_1",
		PaymentID:             "   ",
		PSPConfirmationID:     "psp",
		NetworkConfirmationID: "net",
	}
	if err := badPay.Validate(); !errors.Is(err, receipt.ErrInvalidReceipt) {
		t.Fatalf("whitespace PaymentID: got %v, want ErrInvalidReceipt", err)
	}
}

func TestMandateReferenceFailClosedOnMalformedSDAlg(t *testing.T) {
	t.Parallel()

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	sig := base64.RawURLEncoding.EncodeToString([]byte("sig"))

	cases := []struct {
		name    string
		payload string
		rawSeg  string
	}{
		{"invalid_base64", "", "%%%"},
		{"embedded_newline", "", base64.RawURLEncoding.EncodeToString([]byte(`{}`))[:1] + "\n" + base64.RawURLEncoding.EncodeToString([]byte(`{}`))[1:]},
		{"malformed_json", "{bad", ""},
		{"non_object_json", "[]", ""},
		{"duplicate_sd_alg", `{"_sd_alg":"sha-256","_sd_alg":"sha-384"}`, ""},
		{"non_string_sd_alg", `{"_sd_alg":123}`, ""},
		{"empty_sd_alg", `{"_sd_alg":""}`, ""},
		{"null_sd_alg", `{"_sd_alg":null}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			seg := tc.rawSeg
			if seg == "" {
				seg = base64.RawURLEncoding.EncodeToString([]byte(tc.payload))
			}
			if _, err := receipt.MandateReference(hdr + "." + seg + "." + sig); !errors.Is(err, vdc.ErrInvalidChain) {
				t.Fatalf("MandateReference(%s): got %v, want ErrInvalidChain", tc.name, err)
			}
		})
	}
}
