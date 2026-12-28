package mandate

import (
	"encoding/json"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

// CheckoutMandate represents the canonical AP2 v0.2 Closed Checkout Mandate
// (`vct: "mandate.checkout.1"`).
type CheckoutMandate struct {
	VCT          string `json:"vct"`
	CheckoutJWT  string `json:"checkout_jwt"`
	CheckoutHash string `json:"checkout_hash"`
	IAT          int64  `json:"iat,omitzero"`
	EXP          int64  `json:"exp,omitzero"`
}

// UnmarshalJSON decodes CheckoutMandate strictly, rejecting duplicate JSON keys.
func (m *CheckoutMandate) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: CheckoutMandate JSON: %w", ErrInvalidMandate, err)
	}
	type checkoutMandatePlain CheckoutMandate
	var plain checkoutMandatePlain
	if err := json.Unmarshal(data, &plain); err != nil {
		return fmt.Errorf("%w: CheckoutMandate: %w", ErrInvalidMandate, err)
	}
	*m = CheckoutMandate(plain)
	return nil
}

// Validate verifies required fields and timestamps of CheckoutMandate.
func (m *CheckoutMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil CheckoutMandate", ErrInvalidMandate)
	}
	if m.VCT != VCTCheckoutMandate {
		return fmt.Errorf("%w: vct %q, want %q", ErrInvalidMandate, m.VCT, VCTCheckoutMandate)
	}
	if m.CheckoutJWT == "" {
		return fmt.Errorf("%w: checkout_jwt is required", ErrInvalidMandate)
	}
	if m.CheckoutHash == "" {
		return fmt.Errorf("%w: checkout_hash is required", ErrInvalidMandate)
	}
	return validateTimeWindow(m.IAT, 0, m.EXP)
}

// PaymentMandate represents the canonical AP2 v0.2 Closed Payment Mandate
// (`vct: "mandate.payment.1"`).
type PaymentMandate struct {
	VCT               string            `json:"vct"`
	TransactionID     string            `json:"transaction_id"`
	Payee             Merchant          `json:"payee"`
	PISP              *PISP             `json:"pisp,omitzero"`
	PaymentAmount     Amount            `json:"payment_amount"`
	PaymentInstrument PaymentInstrument `json:"payment_instrument"`
	ExecutionDate     string            `json:"execution_date,omitzero"`
	RiskData          map[string]any    `json:"risk_data,omitzero"`
	IAT               int64             `json:"iat,omitzero"`
	EXP               int64             `json:"exp,omitzero"`
}

// UnmarshalJSON decodes PaymentMandate strictly, rejecting duplicate JSON keys
// and floating-point monetary amounts.
func (m *PaymentMandate) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: PaymentMandate JSON: %w", ErrInvalidMandate, err)
	}
	var wire struct {
		VCT               string          `json:"vct"`
		TransactionID     string          `json:"transaction_id"`
		Payee             Merchant        `json:"payee"`
		PISP              *PISP           `json:"pisp,omitzero"`
		PaymentAmount     json.RawMessage `json:"payment_amount"`
		PaymentInstrument json.RawMessage `json:"payment_instrument"`
		ExecutionDate     string          `json:"execution_date,omitzero"`
		RiskData          map[string]any  `json:"risk_data,omitzero"`
		IAT               int64           `json:"iat,omitzero"`
		EXP               int64           `json:"exp,omitzero"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return fmt.Errorf("%w: PaymentMandate: %w", ErrInvalidMandate, err)
	}
	out := PaymentMandate{
		VCT:           wire.VCT,
		TransactionID: wire.TransactionID,
		Payee:         wire.Payee,
		PISP:          wire.PISP,
		ExecutionDate: wire.ExecutionDate,
		RiskData:      wire.RiskData,
		IAT:           wire.IAT,
		EXP:           wire.EXP,
	}
	if len(wire.PaymentAmount) > 0 && string(wire.PaymentAmount) != "null" {
		if err := out.PaymentAmount.unmarshalTrusted(wire.PaymentAmount); err != nil {
			return fmt.Errorf("%w: PaymentMandate.payment_amount: %w", ErrInvalidMandate, err)
		}
	}
	if len(wire.PaymentInstrument) > 0 && string(wire.PaymentInstrument) != "null" {
		if err := out.PaymentInstrument.unmarshalTrusted(wire.PaymentInstrument); err != nil {
			return fmt.Errorf("%w: PaymentMandate.payment_instrument: %w", ErrInvalidMandate, err)
		}
	}
	*m = out
	return nil
}

// Validate verifies required fields, nested types, and timestamps of PaymentMandate.
func (m *PaymentMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil PaymentMandate", ErrInvalidMandate)
	}
	if m.VCT != VCTPaymentMandate {
		return fmt.Errorf("%w: vct %q, want %q", ErrInvalidMandate, m.VCT, VCTPaymentMandate)
	}
	if m.TransactionID == "" {
		return fmt.Errorf("%w: transaction_id is required", ErrInvalidMandate)
	}
	if err := m.Payee.Validate(); err != nil {
		return fmt.Errorf("payee: %w", err)
	}
	if m.PISP != nil {
		if err := m.PISP.Validate(); err != nil {
			return fmt.Errorf("pisp: %w", err)
		}
	}
	if err := m.PaymentAmount.Validate(); err != nil {
		return fmt.Errorf("payment_amount: %w", err)
	}
	if err := m.PaymentInstrument.Validate(); err != nil {
		return fmt.Errorf("payment_instrument: %w", err)
	}
	if m.ExecutionDate != "" {
		if _, err := parseISO8601Time(m.ExecutionDate); err != nil {
			return fmt.Errorf("%w: execution_date: %w", ErrInvalidMandate, err)
		}
	}
	return validateTimeWindow(m.IAT, 0, m.EXP)
}

// OpenCheckoutMandate represents the canonical AP2 v0.2 Open Checkout Mandate
// (`vct: "mandate.checkout.open.1"`).
type OpenCheckoutMandate struct {
	VCT              string         `json:"vct"`
	TypedConstraints ConstraintList `json:"-"`
	CNF              map[string]any `json:"cnf"`
	IAT              int64          `json:"iat,omitzero"`
	EXP              int64          `json:"exp,omitzero"`
}

// MarshalJSON serializes OpenCheckoutMandate in AP2 v0.2 format.
func (m OpenCheckoutMandate) MarshalJSON() ([]byte, error) {
	vct := m.VCT
	if vct == "" {
		vct = VCTOpenCheckoutMandate
	}
	cs := m.TypedConstraints
	if cs == nil {
		cs = ConstraintList{}
	}
	return json.Marshal(struct {
		VCT         string         `json:"vct"`
		Constraints ConstraintList `json:"constraints"`
		CNF         map[string]any `json:"cnf"`
		IAT         int64          `json:"iat,omitzero"`
		EXP         int64          `json:"exp,omitzero"`
	}{
		VCT:         vct,
		Constraints: cs,
		CNF:         m.CNF,
		IAT:         m.IAT,
		EXP:         m.EXP,
	})
}

// UnmarshalJSON decodes OpenCheckoutMandate from AP2 v0.2 JSON, rejecting
// duplicate JSON keys and floating-point amounts/quantities.
func (m *OpenCheckoutMandate) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: OpenCheckoutMandate JSON: %w", ErrInvalidMandate, err)
	}
	var wire struct {
		VCT         string          `json:"vct"`
		Constraints json.RawMessage `json:"constraints"`
		CNF         map[string]any  `json:"cnf"`
		IAT         int64           `json:"iat,omitzero"`
		EXP         int64           `json:"exp,omitzero"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrInvalidMandate, err)
	}
	var constraints ConstraintList
	if len(wire.Constraints) > 0 {
		if err := constraints.unmarshalTrusted(wire.Constraints); err != nil {
			return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrInvalidMandate, err)
		}
	}
	*m = OpenCheckoutMandate{
		VCT:              wire.VCT,
		TypedConstraints: constraints,
		CNF:              wire.CNF,
		IAT:              wire.IAT,
		EXP:              wire.EXP,
	}
	return nil
}

// Validate validates OpenCheckoutMandate per AP2 v0.2 invariants.
func (m *OpenCheckoutMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil OpenCheckoutMandate", ErrInvalidMandate)
	}
	if m.VCT != VCTOpenCheckoutMandate {
		return fmt.Errorf("%w: vct %q, want %q", ErrInvalidMandate, m.VCT, VCTOpenCheckoutMandate)
	}
	if len(m.CNF) == 0 {
		return fmt.Errorf("%w: OpenCheckoutMandate cnf is required", ErrInvalidMandate)
	}
	hasLineItems := false
	for i, c := range m.TypedConstraints {
		if c == nil {
			return fmt.Errorf("%w: constraints[%d] is nil", ErrInvalidMandate, i)
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if c.ConstraintType() == ConstraintCheckoutLineItems {
			hasLineItems = true
		}
	}
	if !hasLineItems {
		return fmt.Errorf("%w: OpenCheckoutMandate requires %s constraint", ErrInvalidMandate, ConstraintCheckoutLineItems)
	}
	return validateTimeWindow(m.IAT, 0, m.EXP)
}

// OpenPaymentMandate represents the canonical AP2 v0.2 Open Payment Mandate
// (`vct: "mandate.payment.open.1"`).
type OpenPaymentMandate struct {
	VCT               string             `json:"vct"`
	TypedConstraints  ConstraintList     `json:"-"`
	CNF               map[string]any     `json:"cnf"`
	Payee             *Merchant          `json:"payee,omitzero"`
	PaymentAmount     *Amount            `json:"payment_amount,omitzero"`
	PaymentInstrument *PaymentInstrument `json:"payment_instrument,omitzero"`
	PISP              *PISP              `json:"pisp,omitzero"`
	ExecutionDate     string             `json:"execution_date,omitzero"`
	RiskData          map[string]any     `json:"risk_data,omitzero"`
	IAT               int64              `json:"iat,omitzero"`
	EXP               int64              `json:"exp,omitzero"`
}

// MarshalJSON serializes OpenPaymentMandate in AP2 v0.2 format.
func (m OpenPaymentMandate) MarshalJSON() ([]byte, error) {
	vct := m.VCT
	if vct == "" {
		vct = VCTOpenPaymentMandate
	}
	cs := m.TypedConstraints
	if cs == nil {
		cs = ConstraintList{}
	}
	return json.Marshal(struct {
		VCT               string             `json:"vct"`
		Constraints       ConstraintList     `json:"constraints"`
		CNF               map[string]any     `json:"cnf"`
		Payee             *Merchant          `json:"payee,omitzero"`
		PaymentAmount     *Amount            `json:"payment_amount,omitzero"`
		PaymentInstrument *PaymentInstrument `json:"payment_instrument,omitzero"`
		PISP              *PISP              `json:"pisp,omitzero"`
		ExecutionDate     string             `json:"execution_date,omitzero"`
		RiskData          map[string]any     `json:"risk_data,omitzero"`
		IAT               int64              `json:"iat,omitzero"`
		EXP               int64              `json:"exp,omitzero"`
	}{
		VCT:               vct,
		Constraints:       cs,
		CNF:               m.CNF,
		Payee:             m.Payee,
		PaymentAmount:     m.PaymentAmount,
		PaymentInstrument: m.PaymentInstrument,
		PISP:              m.PISP,
		ExecutionDate:     m.ExecutionDate,
		RiskData:          m.RiskData,
		IAT:               m.IAT,
		EXP:               m.EXP,
	})
}

// UnmarshalJSON decodes OpenPaymentMandate from AP2 v0.2 JSON, rejecting
// duplicate JSON keys and floating-point monetary amounts.
func (m *OpenPaymentMandate) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: OpenPaymentMandate JSON: %w", ErrInvalidMandate, err)
	}
	var wire struct {
		VCT               string          `json:"vct"`
		Constraints       json.RawMessage `json:"constraints"`
		CNF               map[string]any  `json:"cnf"`
		Payee             *Merchant       `json:"payee,omitzero"`
		PaymentAmount     json.RawMessage `json:"payment_amount,omitzero"`
		PaymentInstrument json.RawMessage `json:"payment_instrument,omitzero"`
		PISP              *PISP           `json:"pisp,omitzero"`
		ExecutionDate     string          `json:"execution_date,omitzero"`
		RiskData          map[string]any  `json:"risk_data,omitzero"`
		IAT               int64           `json:"iat,omitzero"`
		EXP               int64           `json:"exp,omitzero"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrInvalidMandate, err)
	}
	var constraints ConstraintList
	if len(wire.Constraints) > 0 {
		if err := constraints.unmarshalTrusted(wire.Constraints); err != nil {
			return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrInvalidMandate, err)
		}
	}
	out := OpenPaymentMandate{
		VCT:              wire.VCT,
		TypedConstraints: constraints,
		CNF:              wire.CNF,
		Payee:            wire.Payee,
		PISP:             wire.PISP,
		ExecutionDate:    wire.ExecutionDate,
		RiskData:         wire.RiskData,
		IAT:              wire.IAT,
		EXP:              wire.EXP,
	}
	if len(wire.PaymentAmount) > 0 && string(wire.PaymentAmount) != "null" {
		var amt Amount
		if err := amt.unmarshalTrusted(wire.PaymentAmount); err != nil {
			return fmt.Errorf("%w: OpenPaymentMandate.payment_amount: %w", ErrInvalidMandate, err)
		}
		out.PaymentAmount = &amt
	}
	if len(wire.PaymentInstrument) > 0 && string(wire.PaymentInstrument) != "null" {
		var inst PaymentInstrument
		if err := inst.unmarshalTrusted(wire.PaymentInstrument); err != nil {
			return fmt.Errorf("%w: OpenPaymentMandate.payment_instrument: %w", ErrInvalidMandate, err)
		}
		out.PaymentInstrument = &inst
	}
	*m = out
	return nil
}

// Validate validates OpenPaymentMandate per AP2 v0.2 invariants.
func (m *OpenPaymentMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil OpenPaymentMandate", ErrInvalidMandate)
	}
	if m.VCT != VCTOpenPaymentMandate {
		return fmt.Errorf("%w: vct %q, want %q", ErrInvalidMandate, m.VCT, VCTOpenPaymentMandate)
	}
	if len(m.CNF) == 0 {
		return fmt.Errorf("%w: OpenPaymentMandate cnf is required", ErrInvalidMandate)
	}
	hasPaymentRef := false
	for i, c := range m.TypedConstraints {
		if c == nil {
			return fmt.Errorf("%w: constraints[%d] is nil", ErrInvalidMandate, i)
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if c.ConstraintType() == ConstraintPaymentReference {
			hasPaymentRef = true
		}
	}
	if !hasPaymentRef {
		return fmt.Errorf("%w: OpenPaymentMandate requires %s constraint", ErrInvalidMandate, ConstraintPaymentReference)
	}
	if m.Payee != nil {
		if err := m.Payee.Validate(); err != nil {
			return fmt.Errorf("payee: %w", err)
		}
	}
	if m.PaymentAmount != nil {
		if err := m.PaymentAmount.Validate(); err != nil {
			return fmt.Errorf("payment_amount: %w", err)
		}
	}
	if m.PaymentInstrument != nil {
		if err := m.PaymentInstrument.Validate(); err != nil {
			return fmt.Errorf("payment_instrument: %w", err)
		}
	}
	if m.PISP != nil {
		if err := m.PISP.Validate(); err != nil {
			return fmt.Errorf("pisp: %w", err)
		}
	}
	if m.ExecutionDate != "" {
		if _, err := parseISO8601Time(m.ExecutionDate); err != nil {
			return fmt.Errorf("%w: execution_date: %w", ErrInvalidMandate, err)
		}
	}
	return validateTimeWindow(m.IAT, 0, m.EXP)
}

func validateTimeWindow(iat, nbf, exp int64) error {
	if iat < 0 || nbf < 0 || exp < 0 {
		return fmt.Errorf("%w: timestamps must be non-negative", ErrInvalidMandate)
	}
	if iat > 0 && exp > 0 && iat >= exp {
		return fmt.Errorf("%w: issued_at %d must precede expires_at %d", ErrInvalidMandate, iat, exp)
	}
	if nbf > 0 && exp > 0 && nbf >= exp {
		return fmt.Errorf("%w: not_before %d must precede expires_at %d", ErrInvalidMandate, nbf, exp)
	}
	return nil
}
