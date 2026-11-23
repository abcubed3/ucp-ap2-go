// Package mandate defines AP2 v0.2 Open and Closed Checkout and Payment
// Mandate domain types, integer minor-unit Money values, Constraints, and
// fluent builders.
package mandate

import (
	"errors"
	"fmt"
	"slices"
)

// Mandate type identifiers carried in AP2 v0.2 mandate payloads.
const (
	TypeOpenCheckout   = "open_checkout"
	TypeClosedCheckout = "closed_checkout"
	TypeOpenPayment    = "open_payment"
	TypeClosedPayment  = "closed_payment"
)

// ErrInvalidMandate indicates a mandate, money, or constraint validation failure.
var ErrInvalidMandate = errors.New("mandate: invalid mandate")

// Money represents a monetary amount in integer minor units (for example, cents)
// paired with an ISO 4217 uppercase 3-letter currency code.
type Money struct {
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
}

// IsZero reports whether Money is the zero value.
func (m Money) IsZero() bool {
	return m.AmountMinor == 0 && m.Currency == ""
}

// Validate checks that AmountMinor is non-negative and Currency is a 3-letter
// uppercase ASCII ISO 4217 code.
func (m Money) Validate() error {
	if m.AmountMinor < 0 {
		return fmt.Errorf("%w: negative amount_minor %d", ErrInvalidMandate, m.AmountMinor)
	}
	if !isValidCurrency(m.Currency) {
		return fmt.Errorf("%w: invalid currency %q (must be 3 uppercase ASCII letters)", ErrInvalidMandate, m.Currency)
	}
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

// LineItem describes a checkout or cart item priced in integer minor units.
type LineItem struct {
	SKU       string `json:"sku"`
	Name      string `json:"name,omitzero"`
	Quantity  int64  `json:"quantity"`
	UnitPrice Money  `json:"unit_price"`
}

// Validate checks line item invariants.
func (li LineItem) Validate() error {
	if li.SKU == "" {
		return fmt.Errorf("%w: line item sku is required", ErrInvalidMandate)
	}
	if li.Quantity <= 0 {
		return fmt.Errorf("%w: line item quantity must be positive", ErrInvalidMandate)
	}
	if err := li.UnitPrice.Validate(); err != nil {
		return fmt.Errorf("line item %q unit_price: %w", li.SKU, err)
	}
	return nil
}

// PaymentInstrument identifies the payment method authorized by a Closed Payment Mandate.
type PaymentInstrument struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Network string `json:"network,omitzero"`
	Last4   string `json:"last4,omitzero"`
	Token   string `json:"token,omitzero"`
}

// IsZero reports whether PaymentInstrument is the zero value.
func (pi PaymentInstrument) IsZero() bool {
	return pi.ID == "" && pi.Type == "" && pi.Network == "" && pi.Last4 == "" && pi.Token == ""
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

// Constraints specifies delegated authorization boundaries on an Open Mandate.
type Constraints struct {
	MaxAmount             Money    `json:"max_amount,omitzero"`
	AllowedMerchants      []string `json:"allowed_merchants,omitzero"`
	AllowedInstruments    []string `json:"allowed_instruments,omitzero"`
	AllowedSKUs           []string `json:"allowed_skus,omitzero"`
	ExpiresAt             int64    `json:"expires_at,omitzero"`
	RequiresHumanApproval bool     `json:"requires_human_approval,omitzero"`
}

// IsZero reports whether Constraints has no fields set.
func (c Constraints) IsZero() bool {
	return c.MaxAmount.IsZero() &&
		len(c.AllowedMerchants) == 0 &&
		len(c.AllowedInstruments) == 0 &&
		len(c.AllowedSKUs) == 0 &&
		c.ExpiresAt == 0 &&
		!c.RequiresHumanApproval
}

// Validate verifies constraint fields.
func (c Constraints) Validate() error {
	if !c.MaxAmount.IsZero() {
		if err := c.MaxAmount.Validate(); err != nil {
			return fmt.Errorf("constraints max_amount: %w", err)
		}
		if c.MaxAmount.AmountMinor <= 0 {
			return fmt.Errorf("%w: constraints max_amount must be positive", ErrInvalidMandate)
		}
	}
	if err := validateNonEmptyStrings("allowed_merchants", c.AllowedMerchants); err != nil {
		return err
	}
	if err := validateNonEmptyStrings("allowed_instruments", c.AllowedInstruments); err != nil {
		return err
	}
	if err := validateNonEmptyStrings("allowed_skus", c.AllowedSKUs); err != nil {
		return err
	}
	if c.ExpiresAt < 0 {
		return fmt.Errorf("%w: constraints expires_at must be non-negative", ErrInvalidMandate)
	}
	return nil
}

func validateNonEmptyStrings(field string, values []string) error {
	for i, v := range values {
		if v == "" {
			return fmt.Errorf("%w: %s[%d] must not be empty", ErrInvalidMandate, field, i)
		}
	}
	return nil
}

// OpenCheckoutMandate captures user-delegated intent and constraints for autonomous shopping.
type OpenCheckoutMandate struct {
	MandateType   string      `json:"mandate_type"`
	MandateID     string      `json:"mandate_id"`
	Issuer        string      `json:"issuer,omitzero"`
	Subject       string      `json:"subject,omitzero"`
	PromptSummary string      `json:"prompt_summary,omitzero"`
	Constraints   Constraints `json:"constraints"`
	CartItems     []LineItem  `json:"cart_items,omitzero"`
	IssuedAt      int64       `json:"issued_at,omitzero"`
	NotBefore     int64       `json:"not_before,omitzero"`
	ExpiresAt     int64       `json:"expires_at,omitzero"`
}

// Validate validates the OpenCheckoutMandate fields.
func (m *OpenCheckoutMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil OpenCheckoutMandate", ErrInvalidMandate)
	}
	if m.MandateType != TypeOpenCheckout {
		return fmt.Errorf("%w: mandate_type %q, want %q", ErrInvalidMandate, m.MandateType, TypeOpenCheckout)
	}
	if m.MandateID == "" {
		return fmt.Errorf("%w: mandate_id is required", ErrInvalidMandate)
	}
	if err := m.Constraints.Validate(); err != nil {
		return err
	}
	for i := range m.CartItems {
		if err := m.CartItems[i].Validate(); err != nil {
			return err
		}
	}
	return validateTimeWindow(m.IssuedAt, m.NotBefore, m.ExpiresAt)
}

// ClosedCheckoutMandate binds a specific merchant checkout payload digest and total.
type ClosedCheckoutMandate struct {
	MandateType             string     `json:"mandate_type"`
	MandateID               string     `json:"mandate_id"`
	CheckoutID              string     `json:"checkout_id"`
	MerchantID              string     `json:"merchant_id"`
	CheckoutHash            string     `json:"checkout_hash"`
	OpenCheckoutMandateHash string     `json:"open_checkout_mandate_hash,omitzero"`
	Total                   Money      `json:"total"`
	LineItems               []LineItem `json:"line_items,omitzero"`
	ShippingAddress         string     `json:"shipping_address,omitzero"`
	IssuedAt                int64      `json:"issued_at,omitzero"`
	NotBefore               int64      `json:"not_before,omitzero"`
	ExpiresAt               int64      `json:"expires_at,omitzero"`
}

// Validate validates the ClosedCheckoutMandate fields.
func (m *ClosedCheckoutMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil ClosedCheckoutMandate", ErrInvalidMandate)
	}
	if m.MandateType != TypeClosedCheckout {
		return fmt.Errorf("%w: mandate_type %q, want %q", ErrInvalidMandate, m.MandateType, TypeClosedCheckout)
	}
	if m.MandateID == "" {
		return fmt.Errorf("%w: mandate_id is required", ErrInvalidMandate)
	}
	if m.CheckoutID == "" {
		return fmt.Errorf("%w: checkout_id is required", ErrInvalidMandate)
	}
	if m.MerchantID == "" {
		return fmt.Errorf("%w: merchant_id is required", ErrInvalidMandate)
	}
	if m.CheckoutHash == "" {
		return fmt.Errorf("%w: checkout_hash is required", ErrInvalidMandate)
	}
	if err := m.Total.Validate(); err != nil {
		return fmt.Errorf("total: %w", err)
	}
	for i := range m.LineItems {
		if err := m.LineItems[i].Validate(); err != nil {
			return err
		}
	}
	return validateTimeWindow(m.IssuedAt, m.NotBefore, m.ExpiresAt)
}

// OpenPaymentMandate captures user-delegated spending and payment instrument constraints.
type OpenPaymentMandate struct {
	MandateType string      `json:"mandate_type"`
	MandateID   string      `json:"mandate_id"`
	Issuer      string      `json:"issuer,omitzero"`
	Subject     string      `json:"subject,omitzero"`
	PayerID     string      `json:"payer_id,omitzero"`
	Constraints Constraints `json:"constraints"`
	IssuedAt    int64       `json:"issued_at,omitzero"`
	NotBefore   int64       `json:"not_before,omitzero"`
	ExpiresAt   int64       `json:"expires_at,omitzero"`
}

// Validate validates the OpenPaymentMandate fields.
func (m *OpenPaymentMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil OpenPaymentMandate", ErrInvalidMandate)
	}
	if m.MandateType != TypeOpenPayment {
		return fmt.Errorf("%w: mandate_type %q, want %q", ErrInvalidMandate, m.MandateType, TypeOpenPayment)
	}
	if m.MandateID == "" {
		return fmt.Errorf("%w: mandate_id is required", ErrInvalidMandate)
	}
	if err := m.Constraints.Validate(); err != nil {
		return err
	}
	return validateTimeWindow(m.IssuedAt, m.NotBefore, m.ExpiresAt)
}

// ClosedPaymentMandate binds a payment amount and instrument to a ClosedCheckoutMandate.
type ClosedPaymentMandate struct {
	MandateType            string            `json:"mandate_type"`
	MandateID              string            `json:"mandate_id"`
	MerchantID             string            `json:"merchant_id"`
	CheckoutMandateHash    string            `json:"checkout_mandate_hash"`
	OpenPaymentMandateHash string            `json:"open_payment_mandate_hash,omitzero"`
	Amount                 Money             `json:"amount"`
	Instrument             PaymentInstrument `json:"instrument"`
	PayerID                string            `json:"payer_id,omitzero"`
	IssuedAt               int64             `json:"issued_at,omitzero"`
	NotBefore              int64             `json:"not_before,omitzero"`
	ExpiresAt              int64             `json:"expires_at,omitzero"`
}

// Validate validates the ClosedPaymentMandate fields.
func (m *ClosedPaymentMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil ClosedPaymentMandate", ErrInvalidMandate)
	}
	if m.MandateType != TypeClosedPayment {
		return fmt.Errorf("%w: mandate_type %q, want %q", ErrInvalidMandate, m.MandateType, TypeClosedPayment)
	}
	if m.MandateID == "" {
		return fmt.Errorf("%w: mandate_id is required", ErrInvalidMandate)
	}
	if m.MerchantID == "" {
		return fmt.Errorf("%w: merchant_id is required", ErrInvalidMandate)
	}
	if m.CheckoutMandateHash == "" {
		return fmt.Errorf("%w: checkout_mandate_hash is required", ErrInvalidMandate)
	}
	if err := m.Amount.Validate(); err != nil {
		return fmt.Errorf("amount: %w", err)
	}
	if m.Amount.AmountMinor <= 0 {
		return fmt.Errorf("%w: amount must be positive", ErrInvalidMandate)
	}
	if err := m.Instrument.Validate(); err != nil {
		return err
	}
	return validateTimeWindow(m.IssuedAt, m.NotBefore, m.ExpiresAt)
}

func validateTimeWindow(iat, nbf, exp int64) error {
	if iat < 0 || nbf < 0 || exp < 0 {
		return fmt.Errorf("%w: timestamps must be non-negative", ErrInvalidMandate)
	}
	if nbf > 0 && exp > 0 && nbf >= exp {
		return fmt.Errorf("%w: not_before %d must precede expires_at %d", ErrInvalidMandate, nbf, exp)
	}
	return nil
}

func cloneConstraints(c Constraints) Constraints {
	return Constraints{
		MaxAmount:             c.MaxAmount,
		AllowedMerchants:      slices.Clone(c.AllowedMerchants),
		AllowedInstruments:    slices.Clone(c.AllowedInstruments),
		AllowedSKUs:           slices.Clone(c.AllowedSKUs),
		ExpiresAt:             c.ExpiresAt,
		RequiresHumanApproval: c.RequiresHumanApproval,
	}
}
