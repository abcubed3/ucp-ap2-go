package mandate

import (
	"fmt"
	"slices"
)

// CheckoutMandateBuilder constructs and validates an AP2 v0.2 [CheckoutMandate].
type CheckoutMandateBuilder struct {
	m CheckoutMandate
}

// NewCheckoutMandateBuilder returns a new builder initialized with `vct: "mandate.checkout.1"`.
func NewCheckoutMandateBuilder() *CheckoutMandateBuilder {
	return &CheckoutMandateBuilder{
		m: CheckoutMandate{VCT: VCTCheckoutMandate},
	}
}

// CheckoutJWT sets the merchant-signed checkout_jwt compact JWS.
func (b *CheckoutMandateBuilder) CheckoutJWT(jwt string) *CheckoutMandateBuilder {
	b.m.CheckoutJWT = jwt
	return b
}

// CheckoutHash sets the base64url digest of checkout_jwt.
func (b *CheckoutMandateBuilder) CheckoutHash(hash string) *CheckoutMandateBuilder {
	b.m.CheckoutHash = hash
	return b
}

// IssuedAt sets iat in Unix seconds.
func (b *CheckoutMandateBuilder) IssuedAt(iat int64) *CheckoutMandateBuilder {
	b.m.IAT = iat
	return b
}

// ExpiresAt sets exp in Unix seconds.
func (b *CheckoutMandateBuilder) ExpiresAt(exp int64) *CheckoutMandateBuilder {
	b.m.EXP = exp
	return b
}

// Build validates and returns a copy of [CheckoutMandate].
func (b *CheckoutMandateBuilder) Build() (*CheckoutMandate, error) {
	out := b.m
	out.VCT = VCTCheckoutMandate
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenCheckoutMandateV2Builder constructs and validates an AP2 v0.2 [OpenCheckoutMandate].
type OpenCheckoutMandateV2Builder struct {
	m OpenCheckoutMandate
}

// NewOpenCheckoutMandateV2Builder returns a builder initialized with `vct: "mandate.checkout.open.1"`.
func NewOpenCheckoutMandateV2Builder() *OpenCheckoutMandateV2Builder {
	return &OpenCheckoutMandateV2Builder{
		m: OpenCheckoutMandate{VCT: VCTOpenCheckoutMandate},
	}
}

// CNF sets the RFC 7800 confirmation claim (`{"jwk": ...}`).
func (b *OpenCheckoutMandateV2Builder) CNF(cnf map[string]any) *OpenCheckoutMandateV2Builder {
	b.m.CNF = cnf
	return b
}

// AddConstraint appends a typed checkout constraint.
func (b *OpenCheckoutMandateV2Builder) AddConstraint(c Constraint) *OpenCheckoutMandateV2Builder {
	b.m.TypedConstraints = append(b.m.TypedConstraints, c)
	return b
}

// IssuedAt sets iat in Unix seconds.
func (b *OpenCheckoutMandateV2Builder) IssuedAt(iat int64) *OpenCheckoutMandateV2Builder {
	b.m.IAT = iat
	return b
}

// ExpiresAt sets exp in Unix seconds.
func (b *OpenCheckoutMandateV2Builder) ExpiresAt(exp int64) *OpenCheckoutMandateV2Builder {
	b.m.EXP = exp
	return b
}

// Build validates and returns a copy of [OpenCheckoutMandate].
func (b *OpenCheckoutMandateV2Builder) Build() (*OpenCheckoutMandate, error) {
	out := b.m
	out.VCT = VCTOpenCheckoutMandate
	out.TypedConstraints = slices.Clone(b.m.TypedConstraints)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	for _, c := range out.TypedConstraints {
		li, ok := c.(CheckoutLineItemsConstraint)
		if !ok {
			continue
		}
		for i, item := range li.Items {
			if len(item.AcceptableItems) == 0 {
				return nil, fmt.Errorf("%w: %s.items[%d] (%q) acceptable_items must be non-empty", ErrInvalidMandate, ConstraintCheckoutLineItems, i, item.ID)
			}
		}
	}
	return &out, nil
}

// PaymentMandateBuilder constructs and validates an AP2 v0.2 [PaymentMandate].
type PaymentMandateBuilder struct {
	m PaymentMandate
}

// NewPaymentMandateBuilder returns a builder initialized with `vct: "mandate.payment.1"`.
func NewPaymentMandateBuilder() *PaymentMandateBuilder {
	return &PaymentMandateBuilder{
		m: PaymentMandate{VCT: VCTPaymentMandate},
	}
}

// TransactionID sets transaction_id (the checkout_jwt hash).
func (b *PaymentMandateBuilder) TransactionID(txID string) *PaymentMandateBuilder {
	b.m.TransactionID = txID
	return b
}

// Payee sets the receiving merchant.
func (b *PaymentMandateBuilder) Payee(payee Merchant) *PaymentMandateBuilder {
	b.m.Payee = payee
	return b
}

// PISP sets the optional Payment Initiation Service Provider.
func (b *PaymentMandateBuilder) PISP(pisp PISP) *PaymentMandateBuilder {
	cp := pisp
	b.m.PISP = &cp
	return b
}

// PaymentAmount sets the minor-unit transaction amount.
func (b *PaymentMandateBuilder) PaymentAmount(amt Amount) *PaymentMandateBuilder {
	b.m.PaymentAmount = amt
	return b
}

// PaymentInstrument sets the authorized payment instrument.
func (b *PaymentMandateBuilder) PaymentInstrument(inst PaymentInstrument) *PaymentMandateBuilder {
	b.m.PaymentInstrument = inst
	return b
}

// ExecutionDate sets the optional ISO-8601 execution date.
func (b *PaymentMandateBuilder) ExecutionDate(isoDate string) *PaymentMandateBuilder {
	b.m.ExecutionDate = isoDate
	return b
}

// RiskData sets risk_data signals.
func (b *PaymentMandateBuilder) RiskData(rd map[string]any) *PaymentMandateBuilder {
	b.m.RiskData = rd
	return b
}

// IssuedAt sets iat in Unix seconds.
func (b *PaymentMandateBuilder) IssuedAt(iat int64) *PaymentMandateBuilder {
	b.m.IAT = iat
	return b
}

// ExpiresAt sets exp in Unix seconds.
func (b *PaymentMandateBuilder) ExpiresAt(exp int64) *PaymentMandateBuilder {
	b.m.EXP = exp
	return b
}

// Build validates and returns a copy of [PaymentMandate].
func (b *PaymentMandateBuilder) Build() (*PaymentMandate, error) {
	out := b.m
	out.VCT = VCTPaymentMandate
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenPaymentMandateV2Builder constructs and validates an AP2 v0.2 [OpenPaymentMandate].
type OpenPaymentMandateV2Builder struct {
	m OpenPaymentMandate
}

// NewOpenPaymentMandateV2Builder returns a builder initialized with `vct: "mandate.payment.open.1"`.
func NewOpenPaymentMandateV2Builder() *OpenPaymentMandateV2Builder {
	return &OpenPaymentMandateV2Builder{
		m: OpenPaymentMandate{VCT: VCTOpenPaymentMandate},
	}
}

// CNF sets the RFC 7800 confirmation claim (`{"jwk": ...}`).
func (b *OpenPaymentMandateV2Builder) CNF(cnf map[string]any) *OpenPaymentMandateV2Builder {
	b.m.CNF = cnf
	return b
}

// AddConstraint appends a typed payment constraint.
func (b *OpenPaymentMandateV2Builder) AddConstraint(c Constraint) *OpenPaymentMandateV2Builder {
	b.m.TypedConstraints = append(b.m.TypedConstraints, c)
	return b
}

// Payee pre-sets an immutable Payee on OpenPaymentMandate.
func (b *OpenPaymentMandateV2Builder) Payee(payee Merchant) *OpenPaymentMandateV2Builder {
	cp := payee
	b.m.Payee = &cp
	return b
}

// PaymentAmount pre-sets an immutable PaymentAmount on OpenPaymentMandate.
func (b *OpenPaymentMandateV2Builder) PaymentAmount(amt Amount) *OpenPaymentMandateV2Builder {
	cp := amt
	b.m.PaymentAmount = &cp
	return b
}

// PaymentInstrument pre-sets an immutable PaymentInstrument on OpenPaymentMandate.
func (b *OpenPaymentMandateV2Builder) PaymentInstrument(inst PaymentInstrument) *OpenPaymentMandateV2Builder {
	cp := inst
	b.m.PaymentInstrument = &cp
	return b
}

// PISP pre-sets an immutable PISP on OpenPaymentMandate.
func (b *OpenPaymentMandateV2Builder) PISP(pisp PISP) *OpenPaymentMandateV2Builder {
	cp := pisp
	b.m.PISP = &cp
	return b
}

// ExecutionDate pre-sets an immutable ExecutionDate on OpenPaymentMandate.
func (b *OpenPaymentMandateV2Builder) ExecutionDate(isoDate string) *OpenPaymentMandateV2Builder {
	b.m.ExecutionDate = isoDate
	return b
}

// RiskData sets risk_data signals.
func (b *OpenPaymentMandateV2Builder) RiskData(rd map[string]any) *OpenPaymentMandateV2Builder {
	b.m.RiskData = rd
	return b
}

// IssuedAt sets iat in Unix seconds.
func (b *OpenPaymentMandateV2Builder) IssuedAt(iat int64) *OpenPaymentMandateV2Builder {
	b.m.IAT = iat
	return b
}

// ExpiresAt sets exp in Unix seconds.
func (b *OpenPaymentMandateV2Builder) ExpiresAt(exp int64) *OpenPaymentMandateV2Builder {
	b.m.EXP = exp
	return b
}

// Build validates and returns a copy of [OpenPaymentMandate].
func (b *OpenPaymentMandateV2Builder) Build() (*OpenPaymentMandate, error) {
	out := b.m
	out.VCT = VCTOpenPaymentMandate
	out.TypedConstraints = slices.Clone(b.m.TypedConstraints)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}
