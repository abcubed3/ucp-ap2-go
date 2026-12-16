package payment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/pii"
)

// Canonical UCP 2026-08-25 payment credential and handler identifiers.
const (
	CredentialTypeNetworkToken = "network_token_credential"
	HandlerGooglePay           = "com.google.pay"
	HandlerShopPay             = "dev.shopify.shop_pay"
	HandlerShopifyCard         = "dev.shopify.card"
)

// NetworkTokenCredential models a UCP network_token_credential payload
// containing a tokenized credential and cryptogram (never a raw card PAN).
type NetworkTokenCredential struct {
	Type             string `json:"type,omitzero"`
	Token            string `json:"token"`
	Cryptogram       string `json:"cryptogram,omitzero"`
	ECI              string `json:"eci,omitzero"`
	ExpiryMonth      int    `json:"expiry_month"`
	ExpiryYear       int    `json:"expiry_year"`
	Last4            string `json:"last4,omitzero"`
	Brand            string `json:"brand,omitzero"`
	TokenRequestorID string `json:"token_requestor_id,omitzero"`
}

// Validate enforces required fields, expiry bounds, last4 hygiene, and PCI
// raw-PAN rejection on c.
func (c *NetworkTokenCredential) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: nil NetworkTokenCredential", ErrInvalidCredential)
	}
	if c.Type != "" && c.Type != CredentialTypeNetworkToken {
		return fmt.Errorf("%w: unexpected credential type %q", ErrInvalidCredential, c.Type)
	}
	if strings.TrimSpace(c.Token) == "" {
		return fmt.Errorf("%w: network_token_credential.token is required", ErrInvalidCredential)
	}
	if pii.ContainsRawPAN(c.Token) {
		return fmt.Errorf("%w: network_token_credential.token", ErrRawPANDetected)
	}
	if pii.ContainsRawPAN(c.Cryptogram) {
		return fmt.Errorf("%w: network_token_credential.cryptogram", ErrRawPANDetected)
	}
	if c.ExpiryMonth < 1 || c.ExpiryMonth > 12 {
		return fmt.Errorf("%w: expiry_month must be between 1 and 12", ErrInvalidCredential)
	}
	if c.ExpiryYear < 2000 || c.ExpiryYear > 9999 {
		return fmt.Errorf("%w: expiry_year must be a 4-digit year >= 2000", ErrInvalidCredential)
	}
	if c.Last4 != "" && !isFourDigits(c.Last4) {
		return fmt.Errorf("%w: last4 must be exactly 4 ASCII digits", ErrInvalidCredential)
	}
	return nil
}

// GooglePayCredential models a tokenized com.google.pay payment credential.
type GooglePayCredential struct {
	Type                   string          `json:"type,omitzero"`
	ProtocolVersion        string          `json:"protocolVersion,omitzero"`
	Signature              string          `json:"signature,omitzero"`
	SignedMessage          string          `json:"signedMessage,omitzero"`
	PaymentMethodToken     string          `json:"payment_method_token,omitzero"`
	IntermediateSigningKey json.RawMessage `json:"intermediateSigningKey,omitzero"`
	CardNetwork            string          `json:"card_network,omitzero"`
	CardLast4              string          `json:"card_last4,omitzero"`
}

// Validate verifies required Google Pay token material and enforces PCI raw-PAN
// rejection on c.
func (c *GooglePayCredential) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: nil GooglePayCredential", ErrInvalidCredential)
	}
	if c.Type != "" && c.Type != HandlerGooglePay {
		return fmt.Errorf("%w: unexpected Google Pay credential type %q", ErrInvalidCredential, c.Type)
	}
	hasEnvelope := strings.TrimSpace(c.ProtocolVersion) != "" &&
		strings.TrimSpace(c.Signature) != "" &&
		strings.TrimSpace(c.SignedMessage) != ""
	hasToken := strings.TrimSpace(c.PaymentMethodToken) != ""
	if !hasEnvelope && !hasToken {
		return fmt.Errorf("%w: com.google.pay credential requires signedMessage envelope or payment_method_token", ErrInvalidCredential)
	}
	for field, val := range map[string]string{
		"signature":            c.Signature,
		"signedMessage":        c.SignedMessage,
		"payment_method_token": c.PaymentMethodToken,
	} {
		if pii.ContainsRawPAN(val) {
			return fmt.Errorf("%w: com.google.pay.%s", ErrRawPANDetected, field)
		}
	}
	if len(bytes.TrimSpace(c.IntermediateSigningKey)) > 0 {
		if err := ValidateRawJSONNoPAN(c.IntermediateSigningKey); err != nil {
			return err
		}
	}
	if c.CardLast4 != "" && !isFourDigits(c.CardLast4) {
		return fmt.Errorf("%w: card_last4 must be exactly 4 ASCII digits", ErrInvalidCredential)
	}
	return nil
}

// ShopPayCredential models a tokenized dev.shopify.shop_pay or dev.shopify.card
// payment credential.
type ShopPayCredential struct {
	Type         string `json:"type,omitzero"`
	Token        string `json:"token,omitzero"`
	SessionToken string `json:"session_token,omitzero"`
	SourceToken  string `json:"source_token,omitzero"`
	Brand        string `json:"brand,omitzero"`
	Last4        string `json:"last4,omitzero"`
	ExpiryMonth  int    `json:"expiry_month,omitzero"`
	ExpiryYear   int    `json:"expiry_year,omitzero"`
}

// Validate verifies required Shop Pay / Shopify Card token fields and rejects
// raw card PANs on c.
func (c *ShopPayCredential) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: nil ShopPayCredential", ErrInvalidCredential)
	}
	if c.Type != "" && c.Type != HandlerShopPay && c.Type != HandlerShopifyCard {
		return fmt.Errorf("%w: unexpected Shopify credential type %q", ErrInvalidCredential, c.Type)
	}
	if strings.TrimSpace(c.Token) == "" && strings.TrimSpace(c.SourceToken) == "" {
		return fmt.Errorf("%w: shopify credential requires token or source_token", ErrInvalidCredential)
	}
	for field, val := range map[string]string{
		"token":         c.Token,
		"session_token": c.SessionToken,
		"source_token":  c.SourceToken,
	} {
		if pii.ContainsRawPAN(val) {
			return fmt.Errorf("%w: shopify.%s", ErrRawPANDetected, field)
		}
	}
	if c.ExpiryMonth != 0 && (c.ExpiryMonth < 1 || c.ExpiryMonth > 12) {
		return fmt.Errorf("%w: expiry_month must be between 1 and 12", ErrInvalidCredential)
	}
	if c.ExpiryYear != 0 && (c.ExpiryYear < 2000 || c.ExpiryYear > 9999) {
		return fmt.Errorf("%w: expiry_year must be a 4-digit year >= 2000", ErrInvalidCredential)
	}
	if c.Last4 != "" && !isFourDigits(c.Last4) {
		return fmt.Errorf("%w: last4 must be exactly 4 ASCII digits", ErrInvalidCredential)
	}
	return nil
}

type validatable interface {
	Validate() error
}

// MarshalCredential validates cred (populating default Type discriminators for
// known UCP credential structs), rejects raw card PANs, and returns canonical
// JSON bytes suitable for [schema.PaymentInstrument.Credential].
func MarshalCredential(cred any) (json.RawMessage, error) {
	if cred == nil {
		return nil, fmt.Errorf("%w: nil credential", ErrInvalidCredential)
	}
	switch v := cred.(type) {
	case NetworkTokenCredential:
		if v.Type == "" {
			v.Type = CredentialTypeNetworkToken
		}
		if err := v.Validate(); err != nil {
			return nil, err
		}
		cred = v
	case *NetworkTokenCredential:
		if v == nil {
			return nil, fmt.Errorf("%w: nil NetworkTokenCredential", ErrInvalidCredential)
		}
		cp := *v
		if cp.Type == "" {
			cp.Type = CredentialTypeNetworkToken
		}
		if err := cp.Validate(); err != nil {
			return nil, err
		}
		cred = cp
	case GooglePayCredential:
		if v.Type == "" {
			v.Type = HandlerGooglePay
		}
		if err := v.Validate(); err != nil {
			return nil, err
		}
		cred = v
	case *GooglePayCredential:
		if v == nil {
			return nil, fmt.Errorf("%w: nil GooglePayCredential", ErrInvalidCredential)
		}
		cp := *v
		if cp.Type == "" {
			cp.Type = HandlerGooglePay
		}
		if err := cp.Validate(); err != nil {
			return nil, err
		}
		cred = cp
	case ShopPayCredential:
		if v.Type == "" {
			v.Type = HandlerShopPay
		}
		if err := v.Validate(); err != nil {
			return nil, err
		}
		cred = v
	case *ShopPayCredential:
		if v == nil {
			return nil, fmt.Errorf("%w: nil ShopPayCredential", ErrInvalidCredential)
		}
		cp := *v
		if cp.Type == "" {
			cp.Type = HandlerShopPay
		}
		if err := cp.Validate(); err != nil {
			return nil, err
		}
		cred = cp
	default:
		if val, ok := cred.(validatable); ok {
			if err := val.Validate(); err != nil {
				return nil, err
			}
		}
	}

	raw, err := json.Marshal(cred)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling credential: %w", ErrInvalidCredential, err)
	}
	if err := ValidateRawJSONNoPAN(raw); err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// UnmarshalCredential rejects raw card PANs in raw, unmarshals raw into dst,
// and runs Validate() if dst implements it.
func UnmarshalCredential(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: empty credential payload", ErrInvalidCredential)
	}
	if dst == nil {
		return fmt.Errorf("%w: nil destination", ErrInvalidCredential)
	}
	if err := ValidateRawJSONNoPAN(trimmed); err != nil {
		return err
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("%w: decoding credential: %w", ErrInvalidCredential, err)
	}
	if val, ok := dst.(validatable); ok {
		if err := val.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// UnmarshalNetworkTokenCredential decodes and validates a [NetworkTokenCredential].
func UnmarshalNetworkTokenCredential(raw json.RawMessage) (*NetworkTokenCredential, error) {
	var c NetworkTokenCredential
	if err := UnmarshalCredential(raw, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// UnmarshalGooglePayCredential decodes and validates a [GooglePayCredential].
func UnmarshalGooglePayCredential(raw json.RawMessage) (*GooglePayCredential, error) {
	var c GooglePayCredential
	if err := UnmarshalCredential(raw, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// UnmarshalShopPayCredential decodes and validates a [ShopPayCredential].
func UnmarshalShopPayCredential(raw json.RawMessage) (*ShopPayCredential, error) {
	var c ShopPayCredential
	if err := UnmarshalCredential(raw, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ContainsRawPAN reports whether s contains a 13-19 digit Luhn-valid payment
// card PAN sequence using the shared UCP Luhn detector.
func ContainsRawPAN(s string) bool {
	return pii.ContainsRawPAN(s)
}

// ValidateRawJSONNoPAN parses raw JSON and inspects every string value for raw
// 13-19 digit Luhn-valid card PANs, returning [ErrRawPANDetected] without
// echoing any sensitive string content.
func ValidateRawJSONNoPAN(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var parsed any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return fmt.Errorf("%w: invalid JSON credential: %w", ErrInvalidCredential, err)
	}
	return scanJSONValueForPAN(parsed, "$")
}

func scanJSONValueForPAN(v any, path string) error {
	switch x := v.(type) {
	case string:
		if pii.ContainsRawPAN(x) {
			return fmt.Errorf("%w: detected at %s", ErrRawPANDetected, path)
		}
	case json.Number:
		if pii.ContainsRawPAN(x.String()) {
			return fmt.Errorf("%w: detected at %s", ErrRawPANDetected, path)
		}
	case map[string]any:
		for k, val := range x {
			if err := scanJSONValueForPAN(val, path+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, elem := range x {
			if err := scanJSONValueForPAN(elem, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func isFourDigits(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := range 4 {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
