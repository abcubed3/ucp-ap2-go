package mandate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"ap2.abcubed3.dev/jcs"
)

// Official AP2 v0.2 constraint `type` identifiers.
const (
	ConstraintCheckoutAllowedMerchants = "checkout.allowed_merchants"
	ConstraintCheckoutLineItems        = "checkout.line_items"

	ConstraintPaymentAmountRange        = "payment.amount_range"
	ConstraintPaymentAllowedPayees      = "payment.allowed_payees"
	ConstraintPaymentAllowedInstruments = "payment.allowed_payment_instruments"
	ConstraintPaymentAllowedPISPs       = "payment.allowed_pisps"
	ConstraintPaymentReference          = "payment.reference"
	ConstraintPaymentAgentRecurrence    = "payment.agent_recurrence"
	ConstraintPaymentBudget             = "payment.budget"
	ConstraintPaymentExecutionDate      = "payment.execution_date"
)

// Recurrence frequency values for `payment.agent_recurrence`.
const (
	FrequencyOnDemand  = "ON_DEMAND"
	FrequencyDaily     = "DAILY"
	FrequencyWeekly    = "WEEKLY"
	FrequencyBiweekly  = "BIWEEKLY"
	FrequencyMonthly   = "MONTHLY"
	FrequencyQuarterly = "QUARTERLY"
	FrequencyAnnually  = "ANNUALLY"
)

// Constraint is implemented by all typed AP2 v0.2 constraint structs and
// [RawConstraint] for unrecognized extension constraint types.
type Constraint interface {
	ConstraintType() string
	Validate() error
}

// CheckoutAllowedMerchantsConstraint (`checkout.allowed_merchants`).
type CheckoutAllowedMerchantsConstraint struct {
	Type    string     `json:"type"`
	Allowed []Merchant `json:"allowed"`
}

// ConstraintType returns [ConstraintCheckoutAllowedMerchants].
func (c CheckoutAllowedMerchantsConstraint) ConstraintType() string {
	return ConstraintCheckoutAllowedMerchants
}

// Validate verifies the constraint structure.
func (c CheckoutAllowedMerchantsConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintCheckoutAllowedMerchants {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if c.Allowed == nil {
		return fmt.Errorf("%w: %s.allowed is required", ErrInvalidMandate, ConstraintCheckoutAllowedMerchants)
	}
	for i := range c.Allowed {
		if err := c.Allowed[i].Validate(); err != nil {
			return fmt.Errorf("%s.allowed[%d]: %w", ConstraintCheckoutAllowedMerchants, i, err)
		}
	}
	return nil
}

// MarshalJSON ensures `type` and non-null `allowed` array are serialized.
func (c CheckoutAllowedMerchantsConstraint) MarshalJSON() ([]byte, error) {
	allowed := c.Allowed
	if allowed == nil {
		allowed = []Merchant{}
	}
	return json.Marshal(struct {
		Type    string     `json:"type"`
		Allowed []Merchant `json:"allowed"`
	}{
		Type:    ConstraintCheckoutAllowedMerchants,
		Allowed: allowed,
	})
}

// CheckoutLineItemsConstraint (`checkout.line_items`).
type CheckoutLineItemsConstraint struct {
	Type  string                 `json:"type"`
	Items []LineItemRequirements `json:"items"`
}

// ConstraintType returns [ConstraintCheckoutLineItems].
func (c CheckoutLineItemsConstraint) ConstraintType() string {
	return ConstraintCheckoutLineItems
}

// Validate checks that at least one valid LineItemRequirements entry exists.
func (c CheckoutLineItemsConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintCheckoutLineItems {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if len(c.Items) == 0 {
		return fmt.Errorf("%w: %s.items must be non-empty", ErrInvalidMandate, ConstraintCheckoutLineItems)
	}
	for i := range c.Items {
		if err := c.Items[i].Validate(); err != nil {
			return fmt.Errorf("%s.items[%d]: %w", ConstraintCheckoutLineItems, i, err)
		}
	}
	return nil
}

// MarshalJSON ensures `type` and non-null `acceptable_items` slices serialize cleanly.
func (c CheckoutLineItemsConstraint) MarshalJSON() ([]byte, error) {
	items := make([]LineItemRequirements, len(c.Items))
	for i, it := range c.Items {
		items[i] = it
		if items[i].AcceptableItems == nil {
			items[i].AcceptableItems = []Item{}
		}
	}
	return json.Marshal(struct {
		Type  string                 `json:"type"`
		Items []LineItemRequirements `json:"items"`
	}{
		Type:  ConstraintCheckoutLineItems,
		Items: items,
	})
}

// PaymentAmountRangeConstraint (`payment.amount_range`).
type PaymentAmountRangeConstraint struct {
	Type     string `json:"type"`
	Currency string `json:"currency"`
	Max      int64  `json:"max"`
	Min      *int64 `json:"min,omitzero"`
}

// ConstraintType returns [ConstraintPaymentAmountRange].
func (c PaymentAmountRangeConstraint) ConstraintType() string {
	return ConstraintPaymentAmountRange
}

// Validate verifies currency and integer minor-unit min/max bounds.
func (c PaymentAmountRangeConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentAmountRange {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if !isValidCurrency(c.Currency) {
		return fmt.Errorf("%w: %s invalid currency %q", ErrInvalidMandate, ConstraintPaymentAmountRange, c.Currency)
	}
	if c.Max < 0 {
		return fmt.Errorf("%w: %s negative max %d", ErrInvalidMandate, ConstraintPaymentAmountRange, c.Max)
	}
	if c.Min != nil {
		if *c.Min < 0 {
			return fmt.Errorf("%w: %s negative min %d", ErrInvalidMandate, ConstraintPaymentAmountRange, *c.Min)
		}
		if *c.Min > c.Max {
			return fmt.Errorf("%w: %s min %d exceeds max %d", ErrInvalidMandate, ConstraintPaymentAmountRange, *c.Min, c.Max)
		}
	}
	return nil
}

// MarshalJSON ensures canonical `type` serialization.
func (c PaymentAmountRangeConstraint) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type     string `json:"type"`
		Currency string `json:"currency"`
		Max      int64  `json:"max"`
		Min      *int64 `json:"min,omitzero"`
	}{
		Type:     ConstraintPaymentAmountRange,
		Currency: c.Currency,
		Max:      c.Max,
		Min:      c.Min,
	})
}

// PaymentAllowedPayeesConstraint (`payment.allowed_payees`).
type PaymentAllowedPayeesConstraint struct {
	Type    string     `json:"type"`
	Allowed []Merchant `json:"allowed"`
}

// ConstraintType returns [ConstraintPaymentAllowedPayees].
func (c PaymentAllowedPayeesConstraint) ConstraintType() string {
	return ConstraintPaymentAllowedPayees
}

// Validate verifies payee list entries.
func (c PaymentAllowedPayeesConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentAllowedPayees {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if c.Allowed == nil {
		return fmt.Errorf("%w: %s.allowed is required", ErrInvalidMandate, ConstraintPaymentAllowedPayees)
	}
	for i := range c.Allowed {
		if err := c.Allowed[i].Validate(); err != nil {
			return fmt.Errorf("%s.allowed[%d]: %w", ConstraintPaymentAllowedPayees, i, err)
		}
	}
	return nil
}

// MarshalJSON ensures canonical `type` and non-null `allowed`.
func (c PaymentAllowedPayeesConstraint) MarshalJSON() ([]byte, error) {
	allowed := c.Allowed
	if allowed == nil {
		allowed = []Merchant{}
	}
	return json.Marshal(struct {
		Type    string     `json:"type"`
		Allowed []Merchant `json:"allowed"`
	}{
		Type:    ConstraintPaymentAllowedPayees,
		Allowed: allowed,
	})
}

// PaymentAllowedInstrumentsConstraint (`payment.allowed_payment_instruments`).
type PaymentAllowedInstrumentsConstraint struct {
	Type    string              `json:"type"`
	Allowed []PaymentInstrument `json:"allowed"`
}

// ConstraintType returns [ConstraintPaymentAllowedInstruments].
func (c PaymentAllowedInstrumentsConstraint) ConstraintType() string {
	return ConstraintPaymentAllowedInstruments
}

// Validate verifies allowed payment instruments.
func (c PaymentAllowedInstrumentsConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentAllowedInstruments {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if c.Allowed == nil {
		return fmt.Errorf("%w: %s.allowed is required", ErrInvalidMandate, ConstraintPaymentAllowedInstruments)
	}
	for i := range c.Allowed {
		if err := c.Allowed[i].Validate(); err != nil {
			return fmt.Errorf("%s.allowed[%d]: %w", ConstraintPaymentAllowedInstruments, i, err)
		}
	}
	return nil
}

// MarshalJSON ensures canonical `type` and non-null `allowed`.
func (c PaymentAllowedInstrumentsConstraint) MarshalJSON() ([]byte, error) {
	allowed := c.Allowed
	if allowed == nil {
		allowed = []PaymentInstrument{}
	}
	return json.Marshal(struct {
		Type    string              `json:"type"`
		Allowed []PaymentInstrument `json:"allowed"`
	}{
		Type:    ConstraintPaymentAllowedInstruments,
		Allowed: allowed,
	})
}

// PaymentAllowedPISPsConstraint (`payment.allowed_pisps`).
type PaymentAllowedPISPsConstraint struct {
	Type    string `json:"type"`
	Allowed []PISP `json:"allowed"`
}

// ConstraintType returns [ConstraintPaymentAllowedPISPs].
func (c PaymentAllowedPISPsConstraint) ConstraintType() string {
	return ConstraintPaymentAllowedPISPs
}

// Validate verifies allowed PISP entries.
func (c PaymentAllowedPISPsConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentAllowedPISPs {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if c.Allowed == nil {
		return fmt.Errorf("%w: %s.allowed is required", ErrInvalidMandate, ConstraintPaymentAllowedPISPs)
	}
	for i := range c.Allowed {
		if err := c.Allowed[i].Validate(); err != nil {
			return fmt.Errorf("%s.allowed[%d]: %w", ConstraintPaymentAllowedPISPs, i, err)
		}
	}
	return nil
}

// MarshalJSON ensures canonical `type` and non-null `allowed`.
func (c PaymentAllowedPISPsConstraint) MarshalJSON() ([]byte, error) {
	allowed := c.Allowed
	if allowed == nil {
		allowed = []PISP{}
	}
	return json.Marshal(struct {
		Type    string `json:"type"`
		Allowed []PISP `json:"allowed"`
	}{
		Type:    ConstraintPaymentAllowedPISPs,
		Allowed: allowed,
	})
}

// PaymentReferenceConstraint (`payment.reference`).
type PaymentReferenceConstraint struct {
	Type                     string `json:"type"`
	ConditionalTransactionID string `json:"conditional_transaction_id"`
}

// ConstraintType returns [ConstraintPaymentReference].
func (c PaymentReferenceConstraint) ConstraintType() string {
	return ConstraintPaymentReference
}

// Validate verifies conditional_transaction_id is present.
func (c PaymentReferenceConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentReference {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if c.ConditionalTransactionID == "" {
		return fmt.Errorf("%w: %s.conditional_transaction_id is required", ErrInvalidMandate, ConstraintPaymentReference)
	}
	return nil
}

// MarshalJSON ensures canonical `type` serialization.
func (c PaymentReferenceConstraint) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type                     string `json:"type"`
		ConditionalTransactionID string `json:"conditional_transaction_id"`
	}{
		Type:                     ConstraintPaymentReference,
		ConditionalTransactionID: c.ConditionalTransactionID,
	})
}

// PaymentAgentRecurrenceConstraint (`payment.agent_recurrence`).
type PaymentAgentRecurrenceConstraint struct {
	Type           string `json:"type"`
	Frequency      string `json:"frequency"`
	MaxOccurrences *int64 `json:"max_occurrences,omitzero"`
}

// ConstraintType returns [ConstraintPaymentAgentRecurrence].
func (c PaymentAgentRecurrenceConstraint) ConstraintType() string {
	return ConstraintPaymentAgentRecurrence
}

// Validate verifies frequency enum and optional max_occurrences.
func (c PaymentAgentRecurrenceConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentAgentRecurrence {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	switch c.Frequency {
	case FrequencyOnDemand, FrequencyDaily, FrequencyWeekly, FrequencyBiweekly, FrequencyMonthly, FrequencyQuarterly, FrequencyAnnually:
	default:
		return fmt.Errorf("%w: %s invalid frequency %q", ErrInvalidMandate, ConstraintPaymentAgentRecurrence, c.Frequency)
	}
	if c.MaxOccurrences != nil && *c.MaxOccurrences <= 0 {
		return fmt.Errorf("%w: %s max_occurrences must be positive", ErrInvalidMandate, ConstraintPaymentAgentRecurrence)
	}
	return nil
}

// MarshalJSON ensures canonical `type` serialization.
func (c PaymentAgentRecurrenceConstraint) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type           string `json:"type"`
		Frequency      string `json:"frequency"`
		MaxOccurrences *int64 `json:"max_occurrences,omitzero"`
	}{
		Type:           ConstraintPaymentAgentRecurrence,
		Frequency:      c.Frequency,
		MaxOccurrences: c.MaxOccurrences,
	})
}

// PaymentBudgetConstraint (`payment.budget`).
type PaymentBudgetConstraint struct {
	Type     string `json:"type"`
	Max      int64  `json:"max"`
	Currency string `json:"currency"`
}

// ConstraintType returns [ConstraintPaymentBudget].
func (c PaymentBudgetConstraint) ConstraintType() string {
	return ConstraintPaymentBudget
}

// Validate verifies non-negative integer minor-unit Max and ISO-4217 Currency.
func (c PaymentBudgetConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentBudget {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	if c.Max < 0 {
		return fmt.Errorf("%w: %s negative max %d", ErrInvalidMandate, ConstraintPaymentBudget, c.Max)
	}
	if !isValidCurrency(c.Currency) {
		return fmt.Errorf("%w: %s invalid currency %q", ErrInvalidMandate, ConstraintPaymentBudget, c.Currency)
	}
	return nil
}

// MarshalJSON ensures canonical `type` serialization.
func (c PaymentBudgetConstraint) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type     string `json:"type"`
		Max      int64  `json:"max"`
		Currency string `json:"currency"`
	}{
		Type:     ConstraintPaymentBudget,
		Max:      c.Max,
		Currency: c.Currency,
	})
}

// PaymentExecutionDateConstraint (`payment.execution_date`).
type PaymentExecutionDateConstraint struct {
	Type      string `json:"type"`
	NotBefore string `json:"not_before,omitzero"`
	NotAfter  string `json:"not_after,omitzero"`
}

// ConstraintType returns [ConstraintPaymentExecutionDate].
func (c PaymentExecutionDateConstraint) ConstraintType() string {
	return ConstraintPaymentExecutionDate
}

// Validate verifies ISO-8601/RFC 3339 timestamps if present.
func (c PaymentExecutionDateConstraint) Validate() error {
	if c.Type != "" && c.Type != ConstraintPaymentExecutionDate {
		return fmt.Errorf("%w: unexpected constraint type %q", ErrInvalidMandate, c.Type)
	}
	var nb, na time.Time
	if c.NotBefore != "" {
		t, err := parseISO8601Time(c.NotBefore)
		if err != nil {
			return fmt.Errorf("%w: %s.not_before: %w", ErrInvalidMandate, ConstraintPaymentExecutionDate, err)
		}
		nb = t
	}
	if c.NotAfter != "" {
		t, err := parseISO8601Time(c.NotAfter)
		if err != nil {
			return fmt.Errorf("%w: %s.not_after: %w", ErrInvalidMandate, ConstraintPaymentExecutionDate, err)
		}
		na = t
	}
	if !nb.IsZero() && !na.IsZero() && nb.After(na) {
		return fmt.Errorf("%w: %s not_before exceeds not_after", ErrInvalidMandate, ConstraintPaymentExecutionDate)
	}
	return nil
}

// MarshalJSON ensures canonical `type` serialization.
func (c PaymentExecutionDateConstraint) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type      string `json:"type"`
		NotBefore string `json:"not_before,omitzero"`
		NotAfter  string `json:"not_after,omitzero"`
	}{
		Type:      ConstraintPaymentExecutionDate,
		NotBefore: c.NotBefore,
		NotAfter:  c.NotAfter,
	})
}

// RawConstraint preserves an unrecognized constraint object for extensible
// evaluators or fail-closed rejection during verification.
type RawConstraint struct {
	Type string          `json:"type"`
	Raw  json.RawMessage `json:"-"`
}

// ConstraintType returns the raw constraint `type` identifier.
func (c RawConstraint) ConstraintType() string {
	return c.Type
}

// Validate ensures Type is non-empty.
func (c RawConstraint) Validate() error {
	if c.Type == "" {
		return fmt.Errorf("%w: constraint missing type", ErrInvalidMandate)
	}
	return nil
}

// MarshalJSON serializes the preserved raw JSON object.
func (c RawConstraint) MarshalJSON() ([]byte, error) {
	trimmed := bytes.TrimSpace(c.Raw)
	if len(trimmed) > 0 {
		return trimmed, nil
	}
	return json.Marshal(struct {
		Type string `json:"type"`
	}{Type: c.Type})
}

// ConstraintList is a slice of [Constraint] values supporting polymorphic JSON
// serialization and strict numeric/duplicate-key validation.
type ConstraintList []Constraint

// UnmarshalJSON decodes each constraint element according to its `type` field.
func (cl *ConstraintList) UnmarshalJSON(data []byte) error {
	if err := jcs.Validate(data); err != nil {
		return fmt.Errorf("%w: constraints JSON: %w", ErrInvalidMandate, err)
	}
	return cl.unmarshalTrusted(data)
}

func (cl *ConstraintList) unmarshalTrusted(data []byte) error {
	var rawItems []json.RawMessage
	if err := json.Unmarshal(data, &rawItems); err != nil {
		return fmt.Errorf("%w: decoding constraints array: %w", ErrInvalidMandate, err)
	}
	if rawItems == nil {
		*cl = nil
		return nil
	}
	out := make(ConstraintList, 0, len(rawItems))
	for i, raw := range rawItems {
		c, err := decodeConstraintJSON(raw)
		if err != nil {
			return fmt.Errorf("constraints[%d]: %w", i, err)
		}
		out = append(out, c)
	}
	*cl = out
	return nil
}

func decodeConstraintJSON(raw json.RawMessage) (Constraint, error) {
	typ, err := extractTopLevelType(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
	}
	if typ == "" {
		return nil, fmt.Errorf("%w: constraint missing non-empty type", ErrInvalidMandate)
	}

	switch typ {
	case ConstraintCheckoutAllowedMerchants:
		var c CheckoutAllowedMerchantsConstraint
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return c, nil
	case ConstraintCheckoutLineItems:
		var wire struct {
			Type  string `json:"type"`
			Items []struct {
				ID              string          `json:"id"`
				Quantity        json.RawMessage `json:"quantity"`
				AcceptableItems []struct {
					ID       string          `json:"id"`
					Title    string          `json:"title"`
					Price    json.RawMessage `json:"price"`
					ImageURL string          `json:"image_url,omitzero"`
				} `json:"acceptable_items"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		c := CheckoutLineItemsConstraint{Type: wire.Type}
		if wire.Items != nil {
			c.Items = make([]LineItemRequirements, len(wire.Items))
			for idx, ri := range wire.Items {
				var qty int64
				if len(ri.Quantity) > 0 && !bytes.Equal(bytes.TrimSpace(ri.Quantity), []byte("null")) {
					q, err := parseStrictInt64Raw(ri.Quantity)
					if err != nil {
						return nil, fmt.Errorf("%w: items[%d].quantity: %w", ErrInvalidMandate, idx, err)
					}
					qty = q
				}
				var acc []Item
				if ri.AcceptableItems != nil {
					acc = make([]Item, len(ri.AcceptableItems))
					for j, ra := range ri.AcceptableItems {
						var price int64
						if len(ra.Price) > 0 && !bytes.Equal(bytes.TrimSpace(ra.Price), []byte("null")) {
							p, err := parseStrictInt64Raw(ra.Price)
							if err != nil {
								return nil, fmt.Errorf("%w: items[%d].acceptable_items[%d].price: %w", ErrInvalidMandate, idx, j, err)
							}
							price = p
						}
						acc[j] = Item{
							ID:       ra.ID,
							Title:    ra.Title,
							Price:    price,
							ImageURL: ra.ImageURL,
						}
					}
				}
				c.Items[idx] = LineItemRequirements{
					ID:              ri.ID,
					AcceptableItems: acc,
					Quantity:        qty,
				}
			}
		}
		return c, nil
	case ConstraintPaymentAmountRange:
		var wire struct {
			Type     string          `json:"type"`
			Currency json.RawMessage `json:"currency"`
			Max      json.RawMessage `json:"max"`
			Min      json.RawMessage `json:"min"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		if len(wire.Max) == 0 {
			return nil, fmt.Errorf("%w: %s.max is required", ErrInvalidMandate, typ)
		}
		maxInt, err := parseStrictInt64Raw(wire.Max)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.max: %w", ErrInvalidMandate, typ, err)
		}
		var minPtr *int64
		if len(wire.Min) > 0 && !bytes.Equal(bytes.TrimSpace(wire.Min), []byte("null")) {
			minInt, err := parseStrictInt64Raw(wire.Min)
			if err != nil {
				return nil, fmt.Errorf("%w: %s.min: %w", ErrInvalidMandate, typ, err)
			}
			minPtr = &minInt
		}
		var cur string
		if len(wire.Currency) > 0 && !bytes.Equal(bytes.TrimSpace(wire.Currency), []byte("null")) {
			if err := json.Unmarshal(wire.Currency, &cur); err != nil {
				return nil, fmt.Errorf("%w: %s.currency must be a string", ErrInvalidMandate, typ)
			}
		}
		return PaymentAmountRangeConstraint{Type: typ, Currency: cur, Max: maxInt, Min: minPtr}, nil
	case ConstraintPaymentAllowedPayees:
		var c PaymentAllowedPayeesConstraint
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return c, nil
	case ConstraintPaymentAllowedInstruments:
		var wire struct {
			Type    string            `json:"type"`
			Allowed []json.RawMessage `json:"allowed"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		c := PaymentAllowedInstrumentsConstraint{Type: wire.Type}
		if wire.Allowed != nil {
			c.Allowed = make([]PaymentInstrument, len(wire.Allowed))
			for i, itemRaw := range wire.Allowed {
				if err := c.Allowed[i].unmarshalTrusted(itemRaw); err != nil {
					return nil, fmt.Errorf("%w: allowed[%d]: %w", ErrInvalidMandate, i, err)
				}
			}
		}
		return c, nil
	case ConstraintPaymentAllowedPISPs:
		var c PaymentAllowedPISPsConstraint
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return c, nil
	case ConstraintPaymentReference:
		var c PaymentReferenceConstraint
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return c, nil
	case ConstraintPaymentAgentRecurrence:
		var wire struct {
			Type           string          `json:"type"`
			Frequency      json.RawMessage `json:"frequency"`
			MaxOccurrences json.RawMessage `json:"max_occurrences"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		var maxOcc *int64
		if len(wire.MaxOccurrences) > 0 && !bytes.Equal(bytes.TrimSpace(wire.MaxOccurrences), []byte("null")) {
			n, err := parseStrictInt64Raw(wire.MaxOccurrences)
			if err != nil {
				return nil, fmt.Errorf("%w: %s.max_occurrences: %w", ErrInvalidMandate, typ, err)
			}
			maxOcc = &n
		}
		var freq string
		if len(wire.Frequency) > 0 && !bytes.Equal(bytes.TrimSpace(wire.Frequency), []byte("null")) {
			if err := json.Unmarshal(wire.Frequency, &freq); err != nil {
				return nil, fmt.Errorf("%w: %s.frequency must be a string", ErrInvalidMandate, typ)
			}
		}
		return PaymentAgentRecurrenceConstraint{Type: typ, Frequency: freq, MaxOccurrences: maxOcc}, nil
	case ConstraintPaymentBudget:
		var wire struct {
			Type     string          `json:"type"`
			Max      json.RawMessage `json:"max"`
			Currency json.RawMessage `json:"currency"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		if len(wire.Max) == 0 {
			return nil, fmt.Errorf("%w: %s.max is required", ErrInvalidMandate, typ)
		}
		maxInt, err := parseWholeNumberInt64Raw(wire.Max)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.max: %w", ErrInvalidMandate, typ, err)
		}
		var cur string
		if len(wire.Currency) > 0 && !bytes.Equal(bytes.TrimSpace(wire.Currency), []byte("null")) {
			if err := json.Unmarshal(wire.Currency, &cur); err != nil {
				return nil, fmt.Errorf("%w: %s.currency must be a string", ErrInvalidMandate, typ)
			}
		}
		return PaymentBudgetConstraint{Type: typ, Max: maxInt, Currency: cur}, nil
	case ConstraintPaymentExecutionDate:
		var c PaymentExecutionDateConstraint
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return c, nil
	default:
		return RawConstraint{Type: typ, Raw: slices.Clone(raw)}, nil
	}
}

func parseISO8601Time(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid ISO-8601 timestamp %q", s)
}

// extractTopLevelType scans a JCS-validated JSON object to extract the string
// value of its top-level "type" field without running a full json.Unmarshal.
func extractTopLevelType(raw []byte) (string, error) {
	i := skipJSONWS(raw, 0)
	if i >= len(raw) {
		return "", fmt.Errorf("unexpected EOF")
	}
	if raw[i] == 'n' && bytes.HasPrefix(raw[i:], []byte("null")) {
		return "", nil
	}
	if raw[i] != '{' {
		return "", fmt.Errorf("expected JSON object")
	}
	i = skipJSONWS(raw, i+1)
	if i < len(raw) && raw[i] == '}' {
		return "", nil
	}
	for i < len(raw) {
		if raw[i] != '"' {
			return "", fmt.Errorf("expected object key")
		}
		keyStart := i + 1
		keyEnd, hasEsc, next := scanJSONString(raw, i)
		if next < 0 {
			return "", fmt.Errorf("unterminated key string")
		}
		var isType bool
		if !hasEsc {
			isType = keyEnd-keyStart == 4 && string(raw[keyStart:keyEnd]) == "type"
		} else {
			var k string
			if err := json.Unmarshal(raw[i:next], &k); err != nil {
				return "", err
			}
			isType = k == "type"
		}
		i = skipJSONWS(raw, next)
		if i >= len(raw) || raw[i] != ':' {
			return "", fmt.Errorf("expected ':'")
		}
		i = skipJSONWS(raw, i+1)
		if i >= len(raw) {
			return "", fmt.Errorf("unexpected EOF")
		}
		if isType {
			if raw[i] == 'n' && bytes.HasPrefix(raw[i:], []byte("null")) {
				return "", nil
			}
			if raw[i] != '"' {
				return "", fmt.Errorf("type must be a string")
			}
			valStart := i + 1
			valEnd, valEsc, valNext := scanJSONString(raw, i)
			if valNext < 0 {
				return "", fmt.Errorf("unterminated type string")
			}
			if !valEsc {
				return string(raw[valStart:valEnd]), nil
			}
			var s string
			if err := json.Unmarshal(raw[i:valNext], &s); err != nil {
				return "", err
			}
			return s, nil
		}
		nextVal := skipJSONValue(raw, i)
		if nextVal < 0 {
			return "", fmt.Errorf("malformed JSON value")
		}
		i = skipJSONWS(raw, nextVal)
		if i >= len(raw) {
			return "", fmt.Errorf("unterminated object")
		}
		if raw[i] == '}' {
			return "", nil
		}
		if raw[i] != ',' {
			return "", fmt.Errorf("expected ',' or '}'")
		}
		i = skipJSONWS(raw, i+1)
	}
	return "", fmt.Errorf("unterminated object")
}

func skipJSONWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONString(b []byte, i int) (end int, hasEscape bool, next int) {
	i++ // skip opening '"'
	for i < len(b) {
		c := b[i]
		if c == '"' {
			return i, hasEscape, i + 1
		}
		if c == '\\' {
			hasEscape = true
			i += 2
			continue
		}
		i++
	}
	return 0, false, -1
}

func skipJSONValue(b []byte, i int) int {
	if i >= len(b) {
		return -1
	}
	switch b[i] {
	case '"':
		_, _, next := scanJSONString(b, i)
		return next
	case '{', '[':
		depth := 0
		for i < len(b) {
			switch b[i] {
			case '"':
				_, _, next := scanJSONString(b, i)
				if next < 0 {
					return -1
				}
				i = next
			case '{', '[':
				depth++
				i++
			case '}', ']':
				depth--
				i++
				if depth == 0 {
					return i
				}
			default:
				i++
			}
		}
		return -1
	default:
		for i < len(b) {
			switch b[i] {
			case ',', '}', ']', ' ', '\t', '\n', '\r':
				return i
			default:
				i++
			}
		}
		return i
	}
}
