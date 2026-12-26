// Package mandate defines AP2 v0.2 Open and Closed Checkout and Payment
// Mandate domain types, integer minor-unit Amount values, typed Constraints,
// extensible PaymentInstrument bindings, and fluent builders.
package mandate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

// Official AP2 v0.2 Verifiable Credential Type (`vct`) identifiers.
const (
	VCTCheckoutMandate     = "mandate.checkout.1"
	VCTOpenCheckoutMandate = "mandate.checkout.open.1"
	VCTPaymentMandate      = "mandate.payment.1"
	VCTOpenPaymentMandate  = "mandate.payment.open.1"
)

// ErrInvalidMandate indicates a mandate, amount, instrument, or constraint validation failure.
var ErrInvalidMandate = errors.New("mandate: invalid mandate")

// Amount represents an AP2 v0.2 monetary amount in integer minor units
// (for example, cents) paired with an ISO 4217 uppercase 3-letter currency code.
type Amount struct {
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
}

// IsZero reports whether Amount is the zero value.
func (a Amount) IsZero() bool {
	return a.Amount == 0 && a.Currency == ""
}

// Validate checks that Amount is non-negative and Currency is a 3-letter
// uppercase ASCII ISO 4217 code.
func (a Amount) Validate() error {
	if a.Amount < 0 {
		return fmt.Errorf("%w: negative amount %d", ErrInvalidMandate, a.Amount)
	}
	if !isValidCurrency(a.Currency) {
		return fmt.Errorf("%w: invalid currency %q (must be 3 uppercase ASCII letters)", ErrInvalidMandate, a.Currency)
	}
	return nil
}

// UnmarshalJSON decodes Amount strictly, rejecting duplicate JSON keys and
// floating-point numbers on `amount`.
func (a *Amount) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: amount JSON: %w", ErrInvalidMandate, err)
	}
	m, err := decodeStrictNumberObject(data)
	if err != nil {
		return fmt.Errorf("%w: amount: %w", ErrInvalidMandate, err)
	}
	rawAmt, ok := m["amount"]
	if !ok {
		return fmt.Errorf("%w: amount field is required", ErrInvalidMandate)
	}
	amt, err := parseStrictInt64(rawAmt)
	if err != nil {
		return fmt.Errorf("%w: amount: %w", ErrInvalidMandate, err)
	}
	cur, ok := m["currency"].(string)
	if !ok {
		return fmt.Errorf("%w: currency must be a string", ErrInvalidMandate)
	}
	*a = Amount{Amount: amt, Currency: cur}
	return nil
}

func isValidCurrency(c string) bool {
	if len(c) != 3 {
		return false
	}
	for i := range 3 {
		if c[i] < 'A' || c[i] > 'Z' {
			return false
		}
	}
	return true
}

// Merchant identifies a merchant or payee (`types/merchant.json`).
type Merchant struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Website string `json:"website,omitzero"`
}

// IsZero reports whether Merchant is empty.
func (m Merchant) IsZero() bool {
	return m.ID == "" && m.Name == "" && m.Website == ""
}

// Validate checks Merchant invariants (`id` and `name` required per schema).
func (m Merchant) Validate() error {
	if m.ID == "" {
		return fmt.Errorf("%w: merchant id is required", ErrInvalidMandate)
	}
	if m.Name == "" {
		return fmt.Errorf("%w: merchant name is required", ErrInvalidMandate)
	}
	return nil
}

// PISP identifies a Payment Initiation Service Provider (`types/pisp.json`).
type PISP struct {
	LegalName  string `json:"legal_name"`
	BrandName  string `json:"brand_name"`
	DomainName string `json:"domain_name"`
}

// IsZero reports whether PISP is empty.
func (p PISP) IsZero() bool {
	return p.LegalName == "" && p.BrandName == "" && p.DomainName == ""
}

// Validate checks that LegalName, BrandName, and DomainName are non-empty.
func (p PISP) Validate() error {
	if p.LegalName == "" {
		return fmt.Errorf("%w: pisp legal_name is required", ErrInvalidMandate)
	}
	if p.BrandName == "" {
		return fmt.Errorf("%w: pisp brand_name is required", ErrInvalidMandate)
	}
	if p.DomainName == "" {
		return fmt.Errorf("%w: pisp domain_name is required", ErrInvalidMandate)
	}
	return nil
}

// Item describes a product SKU (`types/item.json` and `open_checkout_mandate.json`).
type Item struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Price    int64  `json:"price"`
	ImageURL string `json:"image_url,omitzero"`
}

// Validate checks Item invariants.
func (it Item) Validate() error {
	if it.ID == "" {
		return fmt.Errorf("%w: item id is required", ErrInvalidMandate)
	}
	if it.Title == "" {
		return fmt.Errorf("%w: item title is required", ErrInvalidMandate)
	}
	if it.Price < 0 {
		return fmt.Errorf("%w: item %q price must be non-negative", ErrInvalidMandate, it.ID)
	}
	return nil
}

// LineItemRequirements specifies acceptable items and quantity for a single
// `checkout.line_items` requirement slot.
type LineItemRequirements struct {
	ID              string `json:"id"`
	AcceptableItems []Item `json:"acceptable_items"`
	Quantity        int64  `json:"quantity"`
}

// Validate checks LineItemRequirements structural invariants. A non-nil empty
// AcceptableItems slice is permitted during verification-time decoding of
// redacted SD-JWTs (where undisclosed array elements are omitted and fail
// closed during constraint evaluation); mandate builders and issuers enforce
// at least one acceptable item.
func (r LineItemRequirements) Validate() error {
	if r.ID == "" {
		return fmt.Errorf("%w: line item requirement id is required", ErrInvalidMandate)
	}
	if r.Quantity <= 0 {
		return fmt.Errorf("%w: line item requirement %q quantity must be positive", ErrInvalidMandate, r.ID)
	}
	if r.AcceptableItems == nil {
		return fmt.Errorf("%w: line item requirement %q acceptable_items is required", ErrInvalidMandate, r.ID)
	}
	for i := range r.AcceptableItems {
		if err := r.AcceptableItems[i].Validate(); err != nil {
			return err
		}
	}
	return nil
}

// PaymentInstrument identifies the payment method (`types/payment_instrument.json`),
// preserving arbitrary instrument-specific extension properties losslessly.
// PaymentInstrument identifies the payment instrument (`types/payment_instrument.json`).
type PaymentInstrument struct {
	ID          string                     `json:"id"`
	Type        string                     `json:"type"`
	Description string                     `json:"description,omitzero"`
	Extensions  map[string]json.RawMessage `json:"-"`
}

// IsZero reports whether PaymentInstrument is the zero value.
func (pi PaymentInstrument) IsZero() bool {
	return pi.ID == "" &&
		pi.Type == "" &&
		pi.Description == "" &&
		len(pi.Extensions) == 0
}

// Validate checks that ID and Type are non-empty.
func (pi PaymentInstrument) Validate() error {
	if pi.ID == "" {
		return fmt.Errorf("%w: payment instrument id is required", ErrInvalidMandate)
	}
	if pi.Type == "" {
		return fmt.Errorf("%w: payment instrument type is required", ErrInvalidMandate)
	}
	return nil
}

// MarshalJSON serializes PaymentInstrument along with lossless Extensions keys.
func (pi PaymentInstrument) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 4+len(pi.Extensions))
	m["id"] = pi.ID
	m["type"] = pi.Type
	if pi.Description != "" {
		m["description"] = pi.Description
	}
	for _, k := range slices.Sorted(maps.Keys(pi.Extensions)) {
		switch k {
		case "id", "type", "description":
			return nil, fmt.Errorf("%w: payment instrument extension key %q collides with reserved field", ErrInvalidMandate, k)
		}
		raw := bytes.TrimSpace(pi.Extensions[k])
		if len(raw) == 0 {
			continue
		}
		m[k] = json.RawMessage(raw)
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes PaymentInstrument while preserving unknown fields in Extensions
// and rejecting duplicate JSON keys.
func (pi *PaymentInstrument) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: payment instrument JSON: %w", ErrInvalidMandate, err)
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return fmt.Errorf("%w: decoding payment instrument: %w", ErrInvalidMandate, err)
	}
	if rawMap == nil {
		return fmt.Errorf("%w: payment instrument must be a JSON object", ErrInvalidMandate)
	}
	var out PaymentInstrument
	decodeStr := func(key string, dst *string) error {
		raw, ok := rawMap[key]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("%w: payment instrument.%s: %w", ErrInvalidMandate, key, err)
		}
		delete(rawMap, key)
		return nil
	}
	for _, pair := range []struct {
		key string
		dst *string
	}{
		{"id", &out.ID},
		{"type", &out.Type},
		{"description", &out.Description},
	} {
		if err := decodeStr(pair.key, pair.dst); err != nil {
			return err
		}
	}
	delete(rawMap, "id")
	delete(rawMap, "type")
	delete(rawMap, "description")
	if len(rawMap) > 0 {
		out.Extensions = make(map[string]json.RawMessage, len(rawMap))
		for k, v := range rawMap {
			out.Extensions[k] = slices.Clone(v)
		}
	}
	*pi = out
	return nil
}

func decodeStrictNumberObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("expected JSON object")
	}
	return m, nil
}

func parseStrictInt64(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		for i := range len(s) {
			if s[i] == '.' || s[i] == 'e' || s[i] == 'E' {
				return 0, fmt.Errorf("non-integer JSON number %q", s)
			}
		}
		return strconv.ParseInt(s, 10, 64)
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	default:
		return 0, fmt.Errorf("expected integer JSON number, got %T", v)
	}
}

// parseWholeNumberInt64 parses JSON integers as well as whole-number JSON decimals
// with all-zero fractional digits (e.g., "15000.0" emitted for AP2 payment.budget.max
// JSON Schema type "number"). Fractional values such as "15000.5" are rejected.
func parseWholeNumberInt64(v any) (int64, error) {
	if n, err := parseStrictInt64(v); err == nil {
		return n, nil
	}
	num, ok := v.(json.Number)
	if !ok {
		return parseStrictInt64(v)
	}
	s := num.String()
	dot := -1
	for i := range len(s) {
		switch s[i] {
		case 'e', 'E':
			return 0, fmt.Errorf("non-integer JSON number %q", s)
		case '.':
			if dot >= 0 {
				return 0, fmt.Errorf("non-integer JSON number %q", s)
			}
			dot = i
		}
	}
	if dot <= 0 || dot == len(s)-1 {
		return 0, fmt.Errorf("non-integer JSON number %q", s)
	}
	for i := dot + 1; i < len(s); i++ {
		if s[i] != '0' {
			return 0, fmt.Errorf("non-integer JSON number %q", s)
		}
	}
	return strconv.ParseInt(s[:dot], 10, 64)
}
