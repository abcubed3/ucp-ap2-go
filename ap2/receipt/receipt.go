// Package receipt implements signed AP2 v0.2 CheckoutReceipt and PaymentReceipt
// credentials (both Success and Rejection/"Error" variants) bound
// cryptographically to verified leaf mandate digests (`ClosedMandateJWT`).
package receipt

import (
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

// Receipt JOSE typ headers, discriminated v0.2 statuses, and Action Authorization
// error codes.
const (
	TypJWT             = "JWT"
	TypCheckoutReceipt = "ap2-checkout-receipt+jwt"
	TypPaymentReceipt  = "ap2-payment-receipt+jwt"

	StatusSuccess = "Success"
	StatusError   = "Error"

	//nolint:gosec // AP2 Action Authorization error code constant, not a secret.
	ErrCodeInvalidCredential    = "invalid_credential"
	ErrCodeUnresolvedConstraint = "unresolved_constraint"
	ErrCodeInvalidMandate       = "invalid_mandate"
	ErrCodeMandatesNotSupported = "mandates_not_supported"

	// Transitional legacy pre-v0.2 statuses retained until Phase 3.
	StatusAuthorized = "authorized"
	StatusCaptured   = "captured"
	StatusSettled    = "settled"
	StatusFailed     = "failed"
)

var (
	// ErrInvalidReceipt indicates missing or malformed receipt fields.
	ErrInvalidReceipt = errors.New("receipt: invalid receipt")
	// ErrMandateHashMismatch indicates the receipt's bound mandate reference/hash does not match expected.
	ErrMandateHashMismatch = errors.New("receipt: mandate hash mismatch")
	// ErrUnknownReference indicates VerifyOptions.HasReferenceInStore rejected the receipt reference.
	ErrUnknownReference = errors.New("receipt: reference not found in store")
	// ErrReceiptHashMismatch indicates legacy PaymentReceipt.CheckoutReceiptHash
	// does not match expected (transitional shim removed in Phase 3).
	ErrReceiptHashMismatch = errors.New("receipt: checkout receipt hash mismatch")
)

// SignOption configures receipt JWS headers.
type SignOption func(*signConfig)

type signConfig struct {
	kid string
	typ string
	now int64
}

// WithKeyID sets the JOSE kid protected header on the signed receipt.
func WithKeyID(kid string) SignOption {
	return func(c *signConfig) {
		c.kid = kid
	}
}

// WithTyp overrides the JOSE typ protected header on the signed receipt.
func WithTyp(typ string) SignOption {
	return func(c *signConfig) {
		c.typ = typ
	}
}

// WithIssuedAt sets the Unix timestamp iat used by Issue*Receipt helpers.
func WithIssuedAt(iat int64) SignOption {
	return func(c *signConfig) {
		c.now = iat
	}
}

// VerifyOptions configures AP2 v0.2 receipt verification.
type VerifyOptions struct {
	ExpectedReference   string
	ExpectedTyp         string
	AllowedAlgs         []string
	HasReferenceInStore func(reference string) bool
}

// CheckoutReceipt records merchant confirmation or rejection of a checkout
// bound to a Closed Checkout Mandate (`reference = hash_by_sd_alg(ClosedMandateJWT)`).
type CheckoutReceipt struct {
	// Canonical AP2 v0.2 fields (`checkout_receipt.json`):
	Status           string `json:"status,omitzero"`
	ISS              string `json:"iss,omitzero"`
	IAT              int64  `json:"iat,omitzero"`
	Reference        string `json:"reference,omitzero"`
	OrderID          string `json:"order_id,omitzero"`
	Error            string `json:"error,omitzero"`
	ErrorDescription string `json:"error_description,omitzero"`

	// Transitional legacy pre-v0.2 fields retained until Phase 3.
	ReceiptID           string        `json:"receipt_id,omitzero"`
	MerchantID          string        `json:"merchant_id,omitzero"`
	CheckoutMandateHash string        `json:"checkout_mandate_hash,omitzero"`
	Total               mandate.Money `json:"total,omitzero"`
	IssuedAt            int64         `json:"issued_at,omitzero"`
}

func (r CheckoutReceipt) isV2() bool {
	return r.ReceiptID == "" && (r.Status != "" || r.ISS != "" || r.Reference != "" || r.Error != "" || r.ErrorDescription != "" || r.IAT > 0)
}

func normalizeStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "success":
		return StatusSuccess
	case "error":
		return StatusError
	default:
		return s
	}
}

// Validate verifies required CheckoutReceipt fields per `checkout_receipt.json`
// (or legacy fields when constructed via legacy ReceiptID).
func (r CheckoutReceipt) Validate() error {
	if r.isV2() {
		status := normalizeStatus(r.Status)
		if r.ISS == "" {
			return fmt.Errorf("%w: iss is required", ErrInvalidReceipt)
		}
		if r.IAT <= 0 {
			return fmt.Errorf("%w: iat must be positive", ErrInvalidReceipt)
		}
		if r.Reference == "" {
			return fmt.Errorf("%w: reference is required", ErrInvalidReceipt)
		}
		switch status {
		case StatusSuccess:
			if r.OrderID == "" {
				return fmt.Errorf("%w: order_id is required when status is Success", ErrInvalidReceipt)
			}
			if r.Error != "" || r.ErrorDescription != "" {
				return fmt.Errorf("%w: error fields must be empty when status is Success", ErrInvalidReceipt)
			}
		case StatusError:
			if r.Error == "" {
				return fmt.Errorf("%w: error is required when status is Error", ErrInvalidReceipt)
			}
			if r.ErrorDescription == "" {
				return fmt.Errorf("%w: error_description is required when status is Error", ErrInvalidReceipt)
			}
			if r.OrderID != "" {
				return fmt.Errorf("%w: order_id must be empty when status is Error", ErrInvalidReceipt)
			}
		default:
			return fmt.Errorf("%w: invalid status %q (want Success or Error)", ErrInvalidReceipt, r.Status)
		}
		return nil
	}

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

// PaymentReceipt records payment processor confirmation or rejection bound to a
// Closed Payment Mandate (`reference = hash_by_sd_alg(ClosedMandateJWT)`).
type PaymentReceipt struct {
	// Canonical AP2 v0.2 fields (`payment_receipt.json`):
	Status                string `json:"status,omitzero"`
	ISS                   string `json:"iss,omitzero"`
	IAT                   int64  `json:"iat,omitzero"`
	Reference             string `json:"reference,omitzero"`
	PaymentID             string `json:"payment_id,omitzero"`
	PSPConfirmationID     string `json:"psp_confirmation_id,omitzero"`
	NetworkConfirmationID string `json:"network_confirmation_id,omitzero"`
	Error                 string `json:"error,omitzero"`
	ErrorDescription      string `json:"error_description,omitzero"`

	// Transitional legacy pre-v0.2 fields retained until Phase 3.
	ReceiptID           string        `json:"receipt_id,omitzero"`
	TransactionID       string        `json:"transaction_id,omitzero"`
	ProcessorID         string        `json:"processor_id,omitzero"`
	PaymentMandateHash  string        `json:"payment_mandate_hash,omitzero"`
	CheckoutReceiptHash string        `json:"checkout_receipt_hash,omitzero"`
	Amount              mandate.Money `json:"amount,omitzero"`
	IssuedAt            int64         `json:"issued_at,omitzero"`
}

func (r PaymentReceipt) isV2() bool {
	if r.ReceiptID != "" {
		return false
	}
	norm := normalizeStatus(r.Status)
	return norm == StatusSuccess || norm == StatusError || r.ISS != "" || r.Reference != "" || r.PaymentID != "" || r.Error != "" || r.IAT > 0
}

// Validate verifies required PaymentReceipt fields per `payment_receipt.json`
// (or legacy fields when constructed via legacy ReceiptID).
func (r PaymentReceipt) Validate() error {
	if r.isV2() {
		status := normalizeStatus(r.Status)
		if r.ISS == "" {
			return fmt.Errorf("%w: iss is required", ErrInvalidReceipt)
		}
		if r.IAT <= 0 {
			return fmt.Errorf("%w: iat must be positive", ErrInvalidReceipt)
		}
		if r.Reference == "" {
			return fmt.Errorf("%w: reference is required", ErrInvalidReceipt)
		}
		if r.PaymentID == "" {
			return fmt.Errorf("%w: payment_id is required", ErrInvalidReceipt)
		}
		switch status {
		case StatusSuccess:
			if r.PSPConfirmationID == "" {
				return fmt.Errorf("%w: psp_confirmation_id is required when status is Success", ErrInvalidReceipt)
			}
			if r.NetworkConfirmationID == "" {
				return fmt.Errorf("%w: network_confirmation_id is required when status is Success", ErrInvalidReceipt)
			}
			if r.Error != "" || r.ErrorDescription != "" {
				return fmt.Errorf("%w: error fields must be empty when status is Success", ErrInvalidReceipt)
			}
		case StatusError:
			if r.Error == "" {
				return fmt.Errorf("%w: error is required when status is Error", ErrInvalidReceipt)
			}
			if r.ErrorDescription == "" {
				return fmt.Errorf("%w: error_description is required when status is Error", ErrInvalidReceipt)
			}
			if r.PSPConfirmationID != "" || r.NetworkConfirmationID != "" {
				return fmt.Errorf("%w: confirmation ids must be empty when status is Error", ErrInvalidReceipt)
			}
		default:
			return fmt.Errorf("%w: invalid status %q (want Success or Error)", ErrInvalidReceipt, r.Status)
		}
		return nil
	}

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

// MandateReference computes the canonical AP2 v0.2 receipt `reference`:
// `hash_by_sd_alg(ClosedMandateJWT(mandateTokenOrChain))`.
func MandateReference(mandateTokenOrChain string) (string, error) {
	leafJWT := ""
	if strings.Contains(mandateTokenOrChain, "~") {
		var err error
		leafJWT, err = vdc.ClosedMandateJWT(mandateTokenOrChain)
		if err != nil {
			return "", err
		}
	} else {
		parts := strings.Split(mandateTokenOrChain, ".")
		if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
			return "", fmt.Errorf("%w: malformed mandate JWT", vdc.ErrInvalidChain)
		}
		leafJWT = mandateTokenOrChain
	}

	sdAlg := vdc.HashAlgSHA256
	parts := strings.Split(leafJWT, ".")
	if payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[1]); err == nil {
		var m map[string]any
		if json.Unmarshal(payloadBytes, &m) == nil {
			if rawAlg, ok := m["_sd_alg"].(string); ok && rawAlg != "" {
				sdAlg = rawAlg
			}
		}
	}
	return vdc.DigestTokenWithAlg(sdAlg, leafJWT)
}

// DigestReceipt computes the unpadded base64url SHA-256 digest of a signed receipt JWS
// (transitional shim; AP2 v0.2 binds receipts via [MandateReference]; retained until Phase 3).
func DigestReceipt(signedReceipt string) string {
	return vdc.DigestToken(signedReceipt)
}

// IssueCheckoutSuccessReceipt issues a signed AP2 v0.2 `Status: "Success"`
// CheckoutReceipt bound to the leaf JWT digest of mandateTokenOrChain.
func IssueCheckoutSuccessReceipt(signer crypto.Signer, iss, orderID, mandateTokenOrChain string, opts ...SignOption) (string, error) {
	ref, err := MandateReference(mandateTokenOrChain)
	if err != nil {
		return "", err
	}
	cfg := resolveSignConfig(opts...)
	return SignCheckoutReceipt(signer, CheckoutReceipt{
		Status:    StatusSuccess,
		ISS:       iss,
		IAT:       cfg.now,
		Reference: ref,
		OrderID:   orderID,
	}, opts...)
}

// IssueCheckoutRejectionReceipt issues a signed AP2 v0.2 `Status: "Error"`
// Rejection CheckoutReceipt bound to the leaf JWT digest of mandateTokenOrChain.
func IssueCheckoutRejectionReceipt(signer crypto.Signer, iss, errCode, errDesc, mandateTokenOrChain string, opts ...SignOption) (string, error) {
	ref, err := MandateReference(mandateTokenOrChain)
	if err != nil {
		return "", err
	}
	cfg := resolveSignConfig(opts...)
	return SignCheckoutReceipt(signer, CheckoutReceipt{
		Status:           StatusError,
		ISS:              iss,
		IAT:              cfg.now,
		Reference:        ref,
		Error:            errCode,
		ErrorDescription: errDesc,
	}, opts...)
}

// IssuePaymentSuccessReceipt issues a signed AP2 v0.2 `Status: "Success"`
// PaymentReceipt bound to the leaf JWT digest of mandateTokenOrChain.
func IssuePaymentSuccessReceipt(signer crypto.Signer, iss, paymentID, pspConfID, netConfID, mandateTokenOrChain string, opts ...SignOption) (string, error) {
	ref, err := MandateReference(mandateTokenOrChain)
	if err != nil {
		return "", err
	}
	cfg := resolveSignConfig(opts...)
	return SignPaymentReceipt(signer, PaymentReceipt{
		Status:                StatusSuccess,
		ISS:                   iss,
		IAT:                   cfg.now,
		Reference:             ref,
		PaymentID:             paymentID,
		PSPConfirmationID:     pspConfID,
		NetworkConfirmationID: netConfID,
	}, opts...)
}

// IssuePaymentRejectionReceipt issues a signed AP2 v0.2 `Status: "Error"`
// Rejection PaymentReceipt bound to the leaf JWT digest of mandateTokenOrChain.
func IssuePaymentRejectionReceipt(signer crypto.Signer, iss, paymentID, errCode, errDesc, mandateTokenOrChain string, opts ...SignOption) (string, error) {
	ref, err := MandateReference(mandateTokenOrChain)
	if err != nil {
		return "", err
	}
	cfg := resolveSignConfig(opts...)
	return SignPaymentReceipt(signer, PaymentReceipt{
		Status:           StatusError,
		ISS:              iss,
		IAT:              cfg.now,
		Reference:        ref,
		PaymentID:        paymentID,
		Error:            errCode,
		ErrorDescription: errDesc,
	}, opts...)
}

// SignCheckoutReceipt canonicalizes and signs rec as a compact JWS.
func SignCheckoutReceipt(signer crypto.Signer, rec CheckoutReceipt, opts ...SignOption) (string, error) {
	if rec.isV2() {
		rec.Status = normalizeStatus(rec.Status)
	}
	if err := rec.Validate(); err != nil {
		return "", err
	}
	defaultTyp := TypCheckoutReceipt
	if rec.isV2() {
		defaultTyp = TypJWT
	}
	return signReceiptPayload(signer, defaultTyp, rec, opts...)
}

// VerifyCheckoutReceipt verifies a signed CheckoutReceipt JWS against pub and,
// when expectedMandateHash is non-empty, confirms Reference (v0.2) or
// CheckoutMandateHash (legacy) matches.
func VerifyCheckoutReceipt(pub crypto.PublicKey, token string, expectedMandateHash string) (*CheckoutReceipt, error) {
	return VerifyCheckoutReceiptWithOptions(pub, token, VerifyOptions{
		ExpectedReference: expectedMandateHash,
	})
}

// VerifyCheckoutReceiptWithOptions verifies a signed CheckoutReceipt JWS against
// pub with optional reference, typ, and store-existence validation.
func VerifyCheckoutReceiptWithOptions(pub crypto.PublicKey, token string, opts VerifyOptions) (*CheckoutReceipt, error) {
	parsed, err := vdc.VerifyJWS(pub, token, vdc.JWSVerifyOptions{
		AllowedAlgs: opts.AllowedAlgs,
		ExpectedTyp: opts.ExpectedTyp,
	})
	if err != nil {
		return nil, err
	}
	if opts.ExpectedTyp == "" {
		switch parsed.Header.Typ {
		case "", TypJWT, TypCheckoutReceipt:
		default:
			return nil, fmt.Errorf("%w: unexpected checkout receipt typ %q", vdc.ErrSignatureInvalid, parsed.Header.Typ)
		}
	}
	var rec CheckoutReceipt
	if err := decodeReceiptPayload(parsed.Payload, &rec); err != nil {
		return nil, err
	}
	if rec.isV2() {
		rec.Status = normalizeStatus(rec.Status)
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	ref := rec.Reference
	if !rec.isV2() {
		ref = rec.CheckoutMandateHash
	}
	if opts.ExpectedReference != "" && subtle.ConstantTimeCompare([]byte(ref), []byte(opts.ExpectedReference)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrMandateHashMismatch, ref, opts.ExpectedReference)
	}
	if opts.HasReferenceInStore != nil && !opts.HasReferenceInStore(ref) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownReference, ref)
	}
	return &rec, nil
}

// SignPaymentReceipt canonicalizes and signs rec as a compact JWS.
func SignPaymentReceipt(signer crypto.Signer, rec PaymentReceipt, opts ...SignOption) (string, error) {
	if rec.isV2() {
		rec.Status = normalizeStatus(rec.Status)
	}
	if err := rec.Validate(); err != nil {
		return "", err
	}
	defaultTyp := TypPaymentReceipt
	if rec.isV2() {
		defaultTyp = TypJWT
	}
	return signReceiptPayload(signer, defaultTyp, rec, opts...)
}

// VerifyPaymentReceipt verifies a signed PaymentReceipt JWS against pub and,
// when non-empty, confirms Reference / PaymentMandateHash and legacy
// CheckoutReceiptHash match expected values.
func VerifyPaymentReceipt(pub crypto.PublicKey, token string, expectedPaymentMandateHash, expectedCheckoutReceiptHash string) (*PaymentReceipt, error) {
	rec, err := VerifyPaymentReceiptWithOptions(pub, token, VerifyOptions{
		ExpectedReference: expectedPaymentMandateHash,
	})
	if err != nil {
		return nil, err
	}
	if expectedCheckoutReceiptHash != "" && subtle.ConstantTimeCompare([]byte(rec.CheckoutReceiptHash), []byte(expectedCheckoutReceiptHash)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrReceiptHashMismatch, rec.CheckoutReceiptHash, expectedCheckoutReceiptHash)
	}
	return rec, nil
}

// VerifyPaymentReceiptWithOptions verifies a signed PaymentReceipt JWS against
// pub with optional reference, typ, and store-existence validation.
func VerifyPaymentReceiptWithOptions(pub crypto.PublicKey, token string, opts VerifyOptions) (*PaymentReceipt, error) {
	parsed, err := vdc.VerifyJWS(pub, token, vdc.JWSVerifyOptions{
		AllowedAlgs: opts.AllowedAlgs,
		ExpectedTyp: opts.ExpectedTyp,
	})
	if err != nil {
		return nil, err
	}
	if opts.ExpectedTyp == "" {
		switch parsed.Header.Typ {
		case "", TypJWT, TypPaymentReceipt:
		default:
			return nil, fmt.Errorf("%w: unexpected payment receipt typ %q", vdc.ErrSignatureInvalid, parsed.Header.Typ)
		}
	}
	var rec PaymentReceipt
	if err := decodeReceiptPayload(parsed.Payload, &rec); err != nil {
		return nil, err
	}
	if rec.isV2() {
		rec.Status = normalizeStatus(rec.Status)
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	ref := rec.Reference
	if !rec.isV2() {
		ref = rec.PaymentMandateHash
	}
	if opts.ExpectedReference != "" && subtle.ConstantTimeCompare([]byte(ref), []byte(opts.ExpectedReference)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrMandateHashMismatch, ref, opts.ExpectedReference)
	}
	if opts.HasReferenceInStore != nil && !opts.HasReferenceInStore(ref) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownReference, ref)
	}
	return &rec, nil
}

func resolveSignConfig(opts ...SignOption) signConfig {
	var cfg signConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.now == 0 {
		cfg.now = time.Now().Unix()
	}
	return cfg
}

func signReceiptPayload(signer crypto.Signer, defaultTyp string, v any, opts ...SignOption) (string, error) {
	cfg := resolveSignConfig(opts...)
	typ := cfg.typ
	if typ == "" {
		typ = defaultTyp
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

var _ = slices.Contains[[]string, string]
