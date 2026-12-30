// Package receipt implements signed AP2 v0.2 CheckoutReceipt and PaymentReceipt
// credentials (both Success and Rejection/"Error" variants) bound
// cryptographically to verified leaf mandate digests (`ClosedMandateJWT`).
package receipt

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/vdc"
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
)

var (
	// ErrInvalidReceipt indicates missing or malformed receipt fields.
	ErrInvalidReceipt = errors.New("receipt: invalid receipt")
	// ErrMandateHashMismatch indicates the receipt's bound mandate reference/hash does not match expected.
	ErrMandateHashMismatch = errors.New("receipt: mandate hash mismatch")
	// ErrUnknownReference indicates VerifyOptions.HasReferenceInStore rejected the receipt reference.
	ErrUnknownReference = errors.New("receipt: reference not found in store")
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
	AllowHighSECDSA     bool
}

// CheckoutReceipt records merchant confirmation or rejection of a checkout
// bound to a Closed Checkout Mandate (`reference = hash_by_sd_alg(ClosedMandateJWT)`).
type CheckoutReceipt struct {
	Status           string `json:"status"`
	ISS              string `json:"iss"`
	IAT              int64  `json:"iat"`
	Reference        string `json:"reference"`
	OrderID          string `json:"order_id,omitzero"`
	Error            string `json:"error,omitzero"`
	ErrorDescription string `json:"error_description,omitzero"`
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

// Validate verifies required CheckoutReceipt fields per `checkout_receipt.json`.
func (r CheckoutReceipt) Validate() error {
	status := normalizeStatus(r.Status)
	if strings.TrimSpace(r.ISS) == "" {
		return fmt.Errorf("%w: iss is required", ErrInvalidReceipt)
	}
	if r.IAT <= 0 {
		return fmt.Errorf("%w: iat must be positive", ErrInvalidReceipt)
	}
	if strings.TrimSpace(r.Reference) == "" {
		return fmt.Errorf("%w: reference is required", ErrInvalidReceipt)
	}
	switch status {
	case StatusSuccess:
		if strings.TrimSpace(r.OrderID) == "" {
			return fmt.Errorf("%w: order_id is required when status is Success", ErrInvalidReceipt)
		}
		if r.Error != "" || r.ErrorDescription != "" {
			return fmt.Errorf("%w: error fields must be empty when status is Success", ErrInvalidReceipt)
		}
	case StatusError:
		if strings.TrimSpace(r.Error) == "" {
			return fmt.Errorf("%w: error is required when status is Error", ErrInvalidReceipt)
		}
		if strings.TrimSpace(r.ErrorDescription) == "" {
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

// PaymentReceipt records payment processor confirmation or rejection bound to a
// Closed Payment Mandate (`reference = hash_by_sd_alg(ClosedMandateJWT)`).
type PaymentReceipt struct {
	Status                string `json:"status"`
	ISS                   string `json:"iss"`
	IAT                   int64  `json:"iat"`
	Reference             string `json:"reference"`
	PaymentID             string `json:"payment_id"`
	PSPConfirmationID     string `json:"psp_confirmation_id,omitzero"`
	NetworkConfirmationID string `json:"network_confirmation_id,omitzero"`
	Error                 string `json:"error,omitzero"`
	ErrorDescription      string `json:"error_description,omitzero"`
}

// Validate verifies required PaymentReceipt fields per `payment_receipt.json`.
func (r PaymentReceipt) Validate() error {
	status := normalizeStatus(r.Status)
	if strings.TrimSpace(r.ISS) == "" {
		return fmt.Errorf("%w: iss is required", ErrInvalidReceipt)
	}
	if r.IAT <= 0 {
		return fmt.Errorf("%w: iat must be positive", ErrInvalidReceipt)
	}
	if strings.TrimSpace(r.Reference) == "" {
		return fmt.Errorf("%w: reference is required", ErrInvalidReceipt)
	}
	if strings.TrimSpace(r.PaymentID) == "" {
		return fmt.Errorf("%w: payment_id is required", ErrInvalidReceipt)
	}
	switch status {
	case StatusSuccess:
		if strings.TrimSpace(r.PSPConfirmationID) == "" {
			return fmt.Errorf("%w: psp_confirmation_id is required when status is Success", ErrInvalidReceipt)
		}
		if strings.TrimSpace(r.NetworkConfirmationID) == "" {
			return fmt.Errorf("%w: network_confirmation_id is required when status is Success", ErrInvalidReceipt)
		}
		if r.Error != "" || r.ErrorDescription != "" {
			return fmt.Errorf("%w: error fields must be empty when status is Success", ErrInvalidReceipt)
		}
	case StatusError:
		if strings.TrimSpace(r.Error) == "" {
			return fmt.Errorf("%w: error is required when status is Error", ErrInvalidReceipt)
		}
		if strings.TrimSpace(r.ErrorDescription) == "" {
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
		dot1 := strings.IndexByte(mandateTokenOrChain, '.')
		if dot1 <= 0 {
			return "", fmt.Errorf("%w: malformed mandate JWT", vdc.ErrInvalidChain)
		}
		rest := mandateTokenOrChain[dot1+1:]
		dot2 := strings.IndexByte(rest, '.')
		if dot2 < 0 || dot2 == len(rest)-1 || strings.IndexByte(rest[dot2+1:], '.') >= 0 {
			return "", fmt.Errorf("%w: malformed mandate JWT", vdc.ErrInvalidChain)
		}
		leafJWT = mandateTokenOrChain
	}

	sdAlg := vdc.HashAlgSHA256
	_, afterFirst, ok := strings.Cut(leafJWT, ".")
	if !ok {
		return "", fmt.Errorf("%w: malformed mandate JWT", vdc.ErrInvalidChain)
	}
	payloadSeg, _, ok := strings.Cut(afterFirst, ".")
	if !ok {
		return "", fmt.Errorf("%w: malformed mandate JWT", vdc.ErrInvalidChain)
	}
	if payloadSeg != "" {
		if strings.ContainsAny(payloadSeg, "\r\n= \t+/") {
			return "", fmt.Errorf("%w: invalid mandate JWT payload base64url", vdc.ErrInvalidChain)
		}
		payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(payloadSeg)
		if err != nil {
			return "", fmt.Errorf("%w: invalid mandate JWT payload base64url: %w", vdc.ErrInvalidChain, err)
		}
		canon, err := jcs.Canonicalize(payloadBytes)
		if err != nil {
			return "", fmt.Errorf("%w: malformed mandate JWT payload JSON: %w", vdc.ErrInvalidChain, err)
		}
		if len(canon) == 0 || canon[0] != '{' {
			return "", fmt.Errorf("%w: mandate JWT payload must be a JSON object", vdc.ErrInvalidChain)
		}
		var algOnly struct {
			SDAlg json.RawMessage `json:"_sd_alg"`
		}
		if err := json.Unmarshal(canon, &algOnly); err != nil {
			return "", fmt.Errorf("%w: decoding mandate JWT payload: %w", vdc.ErrInvalidChain, err)
		}
		if len(algOnly.SDAlg) > 0 {
			if bytes.Equal(algOnly.SDAlg, []byte("null")) {
				return "", fmt.Errorf("%w: _sd_alg must be a string", vdc.ErrInvalidChain)
			}
			var parsedAlg string
			if err := json.Unmarshal(algOnly.SDAlg, &parsedAlg); err != nil {
				return "", fmt.Errorf("%w: _sd_alg must be a string", vdc.ErrInvalidChain)
			}
			if parsedAlg == "" {
				return "", fmt.Errorf("%w: _sd_alg must not be empty", vdc.ErrInvalidChain)
			}
			sdAlg = parsedAlg
		}
	}
	if canonJWT, err := vdc.CanonicalizeCompactJWS(leafJWT); err == nil {
		leafJWT = canonJWT
	}
	return vdc.DigestTokenWithAlg(sdAlg, leafJWT)
}

// DigestReceipt computes the unpadded base64url SHA-256 digest of a signed receipt JWS.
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
	rec.Status = normalizeStatus(rec.Status)
	if err := rec.Validate(); err != nil {
		return "", err
	}
	return signReceiptPayload(signer, TypJWT, rec, opts...)
}

// VerifyCheckoutReceipt verifies a signed CheckoutReceipt JWS against pub and,
// when expectedReference is non-empty, confirms Reference matches.
func VerifyCheckoutReceipt(pub crypto.PublicKey, token string, expectedReference string) (*CheckoutReceipt, error) {
	return VerifyCheckoutReceiptWithOptions(pub, token, VerifyOptions{
		ExpectedReference: expectedReference,
	})
}

// VerifyCheckoutReceiptWithOptions verifies a signed CheckoutReceipt JWS against
// pub with optional reference, typ, and store-existence validation.
func VerifyCheckoutReceiptWithOptions(pub crypto.PublicKey, token string, opts VerifyOptions) (*CheckoutReceipt, error) {
	parsed, err := vdc.VerifyJWS(pub, token, vdc.JWSVerifyOptions{
		AllowedAlgs:     opts.AllowedAlgs,
		ExpectedTyp:     opts.ExpectedTyp,
		AllowHighSECDSA: opts.AllowHighSECDSA,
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
	rec.Status = normalizeStatus(rec.Status)
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	if opts.ExpectedReference != "" && subtle.ConstantTimeCompare([]byte(rec.Reference), []byte(opts.ExpectedReference)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrMandateHashMismatch, rec.Reference, opts.ExpectedReference)
	}
	if opts.HasReferenceInStore != nil && !opts.HasReferenceInStore(rec.Reference) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownReference, rec.Reference)
	}
	return &rec, nil
}

// SignPaymentReceipt canonicalizes and signs rec as a compact JWS.
func SignPaymentReceipt(signer crypto.Signer, rec PaymentReceipt, opts ...SignOption) (string, error) {
	rec.Status = normalizeStatus(rec.Status)
	if err := rec.Validate(); err != nil {
		return "", err
	}
	return signReceiptPayload(signer, TypJWT, rec, opts...)
}

// VerifyPaymentReceipt verifies a signed PaymentReceipt JWS against pub and,
// when expectedReference is non-empty, confirms Reference matches.
func VerifyPaymentReceipt(pub crypto.PublicKey, token string, expectedReference string) (*PaymentReceipt, error) {
	return VerifyPaymentReceiptWithOptions(pub, token, VerifyOptions{
		ExpectedReference: expectedReference,
	})
}

// VerifyPaymentReceiptWithOptions verifies a signed PaymentReceipt JWS against
// pub with optional reference, typ, and store-existence validation.
func VerifyPaymentReceiptWithOptions(pub crypto.PublicKey, token string, opts VerifyOptions) (*PaymentReceipt, error) {
	parsed, err := vdc.VerifyJWS(pub, token, vdc.JWSVerifyOptions{
		AllowedAlgs:     opts.AllowedAlgs,
		ExpectedTyp:     opts.ExpectedTyp,
		AllowHighSECDSA: opts.AllowHighSECDSA,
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
	rec.Status = normalizeStatus(rec.Status)
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	if opts.ExpectedReference != "" && subtle.ConstantTimeCompare([]byte(rec.Reference), []byte(opts.ExpectedReference)) != 1 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrMandateHashMismatch, rec.Reference, opts.ExpectedReference)
	}
	if opts.HasReferenceInStore != nil && !opts.HasReferenceInStore(rec.Reference) {
		return nil, fmt.Errorf("%w: %q", ErrUnknownReference, rec.Reference)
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
	canon, err := jcs.Canonicalize(payload)
	if err != nil {
		return fmt.Errorf("%w: malformed JSON payload: %w", ErrInvalidReceipt, err)
	}
	if len(canon) == 0 || canon[0] != '{' {
		return fmt.Errorf("%w: receipt payload must be a JSON object", ErrInvalidReceipt)
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidReceipt, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing tokens in receipt payload", ErrInvalidReceipt)
	}
	return nil
}
