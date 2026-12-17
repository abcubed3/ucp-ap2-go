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

// OpenCheckoutMandate represents the AP2 v0.2 Open Checkout Mandate
// (`vct: "mandate.checkout.open.1"`). During Phases 1-2, legacy pre-v0.2 fields
// are retained behind [MandateType] until Phase 3 migration completes.
type OpenCheckoutMandate struct {
	// Canonical AP2 v0.2 fields:
	VCT              string         `json:"vct,omitzero"`
	TypedConstraints ConstraintList `json:"-"`
	CNF              map[string]any `json:"cnf,omitzero"`
	IAT              int64          `json:"iat,omitzero"`
	EXP              int64          `json:"exp,omitzero"`

	// Transitional legacy pre-v0.2 fields retained until Phase 3.
	MandateType   string      `json:"mandate_type,omitzero"`
	MandateID     string      `json:"mandate_id,omitzero"`
	Issuer        string      `json:"issuer,omitzero"`
	Subject       string      `json:"subject,omitzero"`
	PromptSummary string      `json:"prompt_summary,omitzero"`
	Constraints   Constraints `json:"-"`
	CartItems     []LineItem  `json:"cart_items,omitzero"`
	IssuedAt      int64       `json:"issued_at,omitzero"`
	NotBefore     int64       `json:"not_before,omitzero"`
	ExpiresAt     int64       `json:"expires_at,omitzero"`
}

type openCheckoutV2Wire struct {
	VCT         string         `json:"vct"`
	Constraints ConstraintList `json:"constraints"`
	CNF         map[string]any `json:"cnf"`
	IAT         int64          `json:"iat,omitzero"`
	EXP         int64          `json:"exp,omitzero"`
}

type openCheckoutLegacyWire struct {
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

// MarshalJSON serializes OpenCheckoutMandate in AP2 v0.2 format when VCT is set,
// or legacy pre-v0.2 format otherwise.
func (m OpenCheckoutMandate) MarshalJSON() ([]byte, error) {
	if m.VCT != "" || len(m.TypedConstraints) > 0 || m.CNF != nil {
		vct := m.VCT
		if vct == "" {
			vct = VCTOpenCheckoutMandate
		}
		cs := m.TypedConstraints
		if cs == nil {
			cs = ConstraintList{}
		}
		return json.Marshal(openCheckoutV2Wire{
			VCT:         vct,
			Constraints: cs,
			CNF:         m.CNF,
			IAT:         m.IAT,
			EXP:         m.EXP,
		})
	}
	return json.Marshal(openCheckoutLegacyWire{
		MandateType:   m.MandateType,
		MandateID:     m.MandateID,
		Issuer:        m.Issuer,
		Subject:       m.Subject,
		PromptSummary: m.PromptSummary,
		Constraints:   m.Constraints,
		CartItems:     m.CartItems,
		IssuedAt:      m.IssuedAt,
		NotBefore:     m.NotBefore,
		ExpiresAt:     m.ExpiresAt,
	})
}

// UnmarshalJSON decodes OpenCheckoutMandate from AP2 v0.2 or legacy JSON,
// rejecting duplicate JSON keys and floating-point amounts/quantities.
func (m *OpenCheckoutMandate) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: OpenCheckoutMandate JSON: %w", ErrInvalidMandate, err)
	}
	var probe struct {
		VCT string `json:"vct"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrInvalidMandate, err)
	}
	if probe.VCT != "" {
		var wire openCheckoutV2Wire
		if err := json.Unmarshal(data, &wire); err != nil {
			return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrInvalidMandate, err)
		}
		*m = OpenCheckoutMandate{
			VCT:              wire.VCT,
			TypedConstraints: wire.Constraints,
			CNF:              wire.CNF,
			IAT:              wire.IAT,
			EXP:              wire.EXP,
		}
		return nil
	}
	var leg openCheckoutLegacyWire
	if err := json.Unmarshal(data, &leg); err != nil {
		return fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrInvalidMandate, err)
	}
	*m = OpenCheckoutMandate{
		MandateType:   leg.MandateType,
		MandateID:     leg.MandateID,
		Issuer:        leg.Issuer,
		Subject:       leg.Subject,
		PromptSummary: leg.PromptSummary,
		Constraints:   leg.Constraints,
		CartItems:     leg.CartItems,
		IssuedAt:      leg.IssuedAt,
		NotBefore:     leg.NotBefore,
		ExpiresAt:     leg.ExpiresAt,
	}
	return nil
}

// Validate validates OpenCheckoutMandate according to its version (v0.2 when VCT
// is set, or legacy when MandateType is set).
func (m *OpenCheckoutMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil OpenCheckoutMandate", ErrInvalidMandate)
	}
	if m.VCT != "" || len(m.TypedConstraints) > 0 || m.CNF != nil {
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

// OpenPaymentMandate represents the AP2 v0.2 Open Payment Mandate
// (`vct: "mandate.payment.open.1"`). During Phases 1-2, legacy pre-v0.2 fields
// are retained behind [MandateType] until Phase 3 migration completes.
type OpenPaymentMandate struct {
	// Canonical AP2 v0.2 fields:
	VCT               string             `json:"vct,omitzero"`
	TypedConstraints  ConstraintList     `json:"-"`
	CNF               map[string]any     `json:"cnf,omitzero"`
	Payee             *Merchant          `json:"payee,omitzero"`
	PaymentAmount     *Amount            `json:"payment_amount,omitzero"`
	PaymentInstrument *PaymentInstrument `json:"payment_instrument,omitzero"`
	PISP              *PISP              `json:"pisp,omitzero"`
	ExecutionDate     string             `json:"execution_date,omitzero"`
	RiskData          map[string]any     `json:"risk_data,omitzero"`
	IAT               int64              `json:"iat,omitzero"`
	EXP               int64              `json:"exp,omitzero"`

	// Transitional legacy pre-v0.2 fields retained until Phase 3.
	MandateType string      `json:"mandate_type,omitzero"`
	MandateID   string      `json:"mandate_id,omitzero"`
	Issuer      string      `json:"issuer,omitzero"`
	Subject     string      `json:"subject,omitzero"`
	PayerID     string      `json:"payer_id,omitzero"`
	Constraints Constraints `json:"-"`
	IssuedAt    int64       `json:"issued_at,omitzero"`
	NotBefore   int64       `json:"not_before,omitzero"`
	ExpiresAt   int64       `json:"expires_at,omitzero"`
}

type openPaymentV2Wire struct {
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
}

type openPaymentLegacyWire struct {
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

// MarshalJSON serializes OpenPaymentMandate in AP2 v0.2 format when VCT is set,
// or legacy pre-v0.2 format otherwise.
func (m OpenPaymentMandate) MarshalJSON() ([]byte, error) {
	if m.VCT != "" || len(m.TypedConstraints) > 0 || m.CNF != nil {
		vct := m.VCT
		if vct == "" {
			vct = VCTOpenPaymentMandate
		}
		cs := m.TypedConstraints
		if cs == nil {
			cs = ConstraintList{}
		}
		return json.Marshal(openPaymentV2Wire{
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
	return json.Marshal(openPaymentLegacyWire{
		MandateType: m.MandateType,
		MandateID:   m.MandateID,
		Issuer:      m.Issuer,
		Subject:     m.Subject,
		PayerID:     m.PayerID,
		Constraints: m.Constraints,
		IssuedAt:    m.IssuedAt,
		NotBefore:   m.NotBefore,
		ExpiresAt:   m.ExpiresAt,
	})
}

// UnmarshalJSON decodes OpenPaymentMandate from AP2 v0.2 or legacy JSON,
// rejecting duplicate JSON keys and floating-point monetary amounts.
func (m *OpenPaymentMandate) UnmarshalJSON(data []byte) error {
	if _, err := jcs.Canonicalize(data); err != nil {
		return fmt.Errorf("%w: OpenPaymentMandate JSON: %w", ErrInvalidMandate, err)
	}
	var probe struct {
		VCT string `json:"vct"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrInvalidMandate, err)
	}
	if probe.VCT != "" {
		var wire openPaymentV2Wire
		if err := json.Unmarshal(data, &wire); err != nil {
			return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrInvalidMandate, err)
		}
		*m = OpenPaymentMandate{
			VCT:               wire.VCT,
			TypedConstraints:  wire.Constraints,
			CNF:               wire.CNF,
			Payee:             wire.Payee,
			PaymentAmount:     wire.PaymentAmount,
			PaymentInstrument: wire.PaymentInstrument,
			PISP:              wire.PISP,
			ExecutionDate:     wire.ExecutionDate,
			RiskData:          wire.RiskData,
			IAT:               wire.IAT,
			EXP:               wire.EXP,
		}
		return nil
	}
	var leg openPaymentLegacyWire
	if err := json.Unmarshal(data, &leg); err != nil {
		return fmt.Errorf("%w: OpenPaymentMandate: %w", ErrInvalidMandate, err)
	}
	*m = OpenPaymentMandate{
		MandateType: leg.MandateType,
		MandateID:   leg.MandateID,
		Issuer:      leg.Issuer,
		Subject:     leg.Subject,
		PayerID:     leg.PayerID,
		Constraints: leg.Constraints,
		IssuedAt:    leg.IssuedAt,
		NotBefore:   leg.NotBefore,
		ExpiresAt:   leg.ExpiresAt,
	}
	return nil
}

// Validate validates OpenPaymentMandate according to its version (v0.2 when VCT
// is set, or legacy when MandateType is set).
func (m *OpenPaymentMandate) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil OpenPaymentMandate", ErrInvalidMandate)
	}
	if m.VCT != "" || len(m.TypedConstraints) > 0 || m.CNF != nil {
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

func validateTimeWindow(iat, nbf, exp int64) error {
	if iat < 0 || nbf < 0 || exp < 0 {
		return fmt.Errorf("%w: timestamps must be non-negative", ErrInvalidMandate)
	}
	if nbf > 0 && exp > 0 && nbf >= exp {
		return fmt.Errorf("%w: not_before %d must precede expires_at %d", ErrInvalidMandate, nbf, exp)
	}
	return nil
}
