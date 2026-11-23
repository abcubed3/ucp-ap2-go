// Package receipt implements signed AP2 v0.2 CheckoutReceipt and PaymentReceipt
// credentials bound cryptographically to verified mandate and receipt digests.
package receipt

import (
	"crypto"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

// Receipt JOSE typ headers and payment settlement statuses.
const (
	TypCheckoutReceipt = "ap2-checkout-receipt+jwt"
	TypPaymentReceipt  = "ap2-payment-receipt+jwt"

	StatusAuthorized = "authorized"
	StatusCaptured   = "captured"
	StatusSettled    = "settled"
	StatusFailed     = "failed"
)

var (
	// ErrInvalidReceipt indicates missing or malformed receipt fields.
	ErrInvalidReceipt = errors.New("receipt: invalid receipt")
	// ErrMandateHashMismatch indicates the receipt's bound mandate hash does not match expected.
	ErrMandateHashMismatch = errors.New("receipt: mandate hash mismatch")
	// ErrReceiptHashMismatch indicates PaymentReceipt.CheckoutReceiptHash does not match expected.
	ErrReceiptHashMismatch = errors.New("receipt: checkout receipt hash mismatch")
)

// SignOption configures receipt JWS headers.
type SignOption func(*signConfig)

type signConfig struct {
	kid string
}

// WithKeyID sets the JOSE kid protected header on the signed receipt.
func WithKeyID(kid string) SignOption {
	return func(c *signConfig) {
		c.kid = kid
	}
}

// CheckoutReceipt records merchant confirmation of an order tied to a verified Checkout Mandate.
type CheckoutReceipt struct {
	ReceiptID           string        `json:"receipt_id"`
	OrderID             string        `json:"order_id"`
	MerchantID          string        `json:"merchant_id"`
	CheckoutMandateHash string        `json:"checkout_mandate_hash"`
	Total               mandate.Money `json:"total"`
	IssuedAt            int64         `json:"issued_at"`
}

// Validate verifies required CheckoutReceipt fields.
func (r CheckoutReceipt) Validate() error {
	if r.ReceiptID == "" {
		return fmt.Errorf("%w: receipt_id is required", ErrInvalidReceipt)
	}
	if r.OrderID == "" {
		return fmt.Errorf("%w: order_id is required", ErrInvalidReceipt)
	}
	if r.MerchantID == "" {
		return fmt.Errorf("%w: merchant_id is required", ErrInvalidReceipt)
	}
	if r.CheckoutMandateHash == "" {
		return fmt.Errorf("%w: checkout_mandate_hash is required", ErrInvalidReceipt)
	}
	if err := r.Total.Validate(); err != nil {
		return fmt.Errorf("%w: total: %w", ErrInvalidReceipt, err)
	}
	if r.IssuedAt <= 0 {
		return fmt.Errorf("%w: issued_at must be positive", ErrInvalidReceipt)
	}
	return nil
}

// PaymentReceipt records payment processor confirmation bound to a Payment Mandate
// and its associated CheckoutReceipt digest.
type PaymentReceipt struct {
	ReceiptID           string        `json:"receipt_id"`
	TransactionID       string        `json:"transaction_id"`
	ProcessorID         string        `json:"processor_id"`
	PaymentMandateHash  string        `json:"payment_mandate_hash"`
	CheckoutReceiptHash string        `json:"checkout_receipt_hash"`
	Amount              mandate.Money `json:"amount"`
	Status              string        `json:"status"`
	IssuedAt            int64         `json:"issued_at"`
}

// Validate verifies required PaymentReceipt fields.
func (r PaymentReceipt) Validate() error {
	if r.ReceiptID == "" {
		return fmt.Errorf("%w: receipt_id is required", ErrInvalidReceipt)
	}
	if r.TransactionID == "" {
		return fmt.Errorf("%w: transaction_id is required", ErrInvalidReceipt)
	}
	if r.ProcessorID == "" {
		return fmt.Errorf("%w: processor_id is required", ErrInvalidReceipt)
	}
	if r.PaymentMandateHash == "" {
		return fmt.Errorf("%w: payment_mandate_hash is required", ErrInvalidReceipt)
	}
	if r.CheckoutReceiptHash == "" {
		return fmt.Errorf("%w: checkout_receipt_hash is required", ErrInvalidReceipt)
	}
	if err := r.Amount.Validate(); err != nil {
		return fmt.Errorf("%w: amount: %w", ErrInvalidReceipt, err)
	}
	if r.Amount.AmountMinor <= 0 {
		return fmt.Errorf("%w: amount must be positive", ErrInvalidReceipt)
	}
	switch r.Status {
	case StatusAuthorized, StatusCaptured, StatusSettled, StatusFailed:
	default:
		return fmt.Errorf("%w: invalid status %q", ErrInvalidReceipt, r.Status)
	}
	if r.IssuedAt <= 0 {
		return fmt.Errorf("%w: issued_at must be positive", ErrInvalidReceipt)
	}
	return nil
}

// DigestReceipt computes the unpadded base64url SHA-256 digest of a signed receipt JWS.
func DigestReceipt(signedReceipt string) string {
	return vdc.DigestToken(signedReceipt)
}

// SignCheckoutReceipt canonicalizes and signs rec as a compact JWS.
func SignCheckoutReceipt(signer crypto.Signer, rec CheckoutReceipt, opts ...SignOption) (string, error) {
	if err := rec.Validate(); err != nil {
		return "", err
	}
	return signReceiptPayload(signer, TypCheckoutReceipt, rec, opts...)
}

// VerifyCheckoutReceipt verifies a signed CheckoutReceipt JWS against pub and, when
// expectedMandateHash is non-empty, confirms CheckoutMandateHash matches.
func VerifyCheckoutReceipt(pub crypto.PublicKey, token string, expectedMandateHash string) (*CheckoutReceipt, error) {
	parsed, err := vdc.VerifyJWS(pub, token, vdc.JWSVerifyOptions{
		ExpectedTyp: TypCheckoutReceipt,
	})
	if err != nil {
		return nil, err
	}
	var rec CheckoutReceipt
	if err := decodeReceiptPayload(parsed.Payload, &rec); err != nil {
		return nil, err
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	if expectedMandateHash != "" && subtle.ConstantTimeCompare([]byte(rec.CheckoutMandateHash), []byte(expectedMandateHash)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrMandateHashMismatch, rec.CheckoutMandateHash, expectedMandateHash)
	}
	return &rec, nil
}

// SignPaymentReceipt canonicalizes and signs rec as a compact JWS.
func SignPaymentReceipt(signer crypto.Signer, rec PaymentReceipt, opts ...SignOption) (string, error) {
	if err := rec.Validate(); err != nil {
		return "", err
	}
	return signReceiptPayload(signer, TypPaymentReceipt, rec, opts...)
}

// VerifyPaymentReceipt verifies a signed PaymentReceipt JWS against pub and, when
// non-empty, confirms PaymentMandateHash and CheckoutReceiptHash match expected values.
func VerifyPaymentReceipt(pub crypto.PublicKey, token string, expectedPaymentMandateHash, expectedCheckoutReceiptHash string) (*PaymentReceipt, error) {
	parsed, err := vdc.VerifyJWS(pub, token, vdc.JWSVerifyOptions{
		ExpectedTyp: TypPaymentReceipt,
	})
	if err != nil {
		return nil, err
	}
	var rec PaymentReceipt
	if err := decodeReceiptPayload(parsed.Payload, &rec); err != nil {
		return nil, err
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	if expectedPaymentMandateHash != "" && subtle.ConstantTimeCompare([]byte(rec.PaymentMandateHash), []byte(expectedPaymentMandateHash)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrMandateHashMismatch, rec.PaymentMandateHash, expectedPaymentMandateHash)
	}
	if expectedCheckoutReceiptHash != "" && subtle.ConstantTimeCompare([]byte(rec.CheckoutReceiptHash), []byte(expectedCheckoutReceiptHash)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrReceiptHashMismatch, rec.CheckoutReceiptHash, expectedCheckoutReceiptHash)
	}
	return &rec, nil
}

func signReceiptPayload(signer crypto.Signer, typ string, v any, opts ...SignOption) (string, error) {
	var cfg signConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshaling receipt: %w", err)
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("canonicalizing receipt: %w", err)
	}
	return vdc.SignJWS(signer, vdc.JWSHeader{
		Typ: typ,
		Kid: cfg.kid,
	}, canon)
}

func decodeReceiptPayload(payload []byte, dst any) error {
	if _, err := jcs.Canonicalize(payload); err != nil {
		return fmt.Errorf("%w: malformed JSON payload: %w", ErrInvalidReceipt, err)
	}
	if err := json.Unmarshal(payload, dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidReceipt, err)
	}
	return nil
}
