package mandate

import "slices"

// OpenCheckoutMandateBuilder constructs and validates an OpenCheckoutMandate.
type OpenCheckoutMandateBuilder struct {
	m OpenCheckoutMandate
}

// NewOpenCheckoutMandateBuilder returns a new builder initialized with MandateType set.
func NewOpenCheckoutMandateBuilder() *OpenCheckoutMandateBuilder {
	return &OpenCheckoutMandateBuilder{
		m: OpenCheckoutMandate{MandateType: TypeOpenCheckout},
	}
}

// MandateID sets the mandate identifier.
func (b *OpenCheckoutMandateBuilder) MandateID(id string) *OpenCheckoutMandateBuilder {
	b.m.MandateID = id
	return b
}

// Issuer sets the mandate issuer.
func (b *OpenCheckoutMandateBuilder) Issuer(iss string) *OpenCheckoutMandateBuilder {
	b.m.Issuer = iss
	return b
}

// Subject sets the delegated agent subject.
func (b *OpenCheckoutMandateBuilder) Subject(sub string) *OpenCheckoutMandateBuilder {
	b.m.Subject = sub
	return b
}

// PromptSummary sets the human-readable user intent summary.
func (b *OpenCheckoutMandateBuilder) PromptSummary(summary string) *OpenCheckoutMandateBuilder {
	b.m.PromptSummary = summary
	return b
}

// Constraints replaces the mandate constraints.
func (b *OpenCheckoutMandateBuilder) Constraints(c Constraints) *OpenCheckoutMandateBuilder {
	b.m.Constraints = cloneConstraints(c)
	return b
}

// MaxAmount sets the maximum authorized checkout total.
func (b *OpenCheckoutMandateBuilder) MaxAmount(amount Money) *OpenCheckoutMandateBuilder {
	b.m.Constraints.MaxAmount = amount
	return b
}

// AllowedMerchants sets the permitted merchant identifiers.
func (b *OpenCheckoutMandateBuilder) AllowedMerchants(merchants ...string) *OpenCheckoutMandateBuilder {
	b.m.Constraints.AllowedMerchants = slices.Clone(merchants)
	return b
}

// AllowedSKUs sets the permitted product SKU identifiers.
func (b *OpenCheckoutMandateBuilder) AllowedSKUs(skus ...string) *OpenCheckoutMandateBuilder {
	b.m.Constraints.AllowedSKUs = slices.Clone(skus)
	return b
}

// AddCartItem appends a preferred line item.
func (b *OpenCheckoutMandateBuilder) AddCartItem(item LineItem) *OpenCheckoutMandateBuilder {
	b.m.CartItems = append(b.m.CartItems, item)
	return b
}

// IssuedAt sets the issuance timestamp in Unix seconds.
func (b *OpenCheckoutMandateBuilder) IssuedAt(iat int64) *OpenCheckoutMandateBuilder {
	b.m.IssuedAt = iat
	return b
}

// NotBefore sets the not-before timestamp in Unix seconds.
func (b *OpenCheckoutMandateBuilder) NotBefore(nbf int64) *OpenCheckoutMandateBuilder {
	b.m.NotBefore = nbf
	return b
}

// ExpiresAt sets the expiration timestamp in Unix seconds.
func (b *OpenCheckoutMandateBuilder) ExpiresAt(exp int64) *OpenCheckoutMandateBuilder {
	b.m.ExpiresAt = exp
	return b
}

// Build validates and returns a copy of the OpenCheckoutMandate.
func (b *OpenCheckoutMandateBuilder) Build() (*OpenCheckoutMandate, error) {
	out := b.m
	out.MandateType = TypeOpenCheckout
	out.Constraints = cloneConstraints(b.m.Constraints)
	out.CartItems = slices.Clone(b.m.CartItems)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

// ClosedCheckoutMandateBuilder constructs and validates a ClosedCheckoutMandate.
type ClosedCheckoutMandateBuilder struct {
	m ClosedCheckoutMandate
}

// NewClosedCheckoutMandateBuilder returns a new builder initialized with MandateType set.
func NewClosedCheckoutMandateBuilder() *ClosedCheckoutMandateBuilder {
	return &ClosedCheckoutMandateBuilder{
		m: ClosedCheckoutMandate{MandateType: TypeClosedCheckout},
	}
}

// MandateID sets the mandate identifier.
func (b *ClosedCheckoutMandateBuilder) MandateID(id string) *ClosedCheckoutMandateBuilder {
	b.m.MandateID = id
	return b
}

// CheckoutID sets the merchant checkout session identifier.
func (b *ClosedCheckoutMandateBuilder) CheckoutID(id string) *ClosedCheckoutMandateBuilder {
	b.m.CheckoutID = id
	return b
}

// MerchantID sets the merchant identifier.
func (b *ClosedCheckoutMandateBuilder) MerchantID(id string) *ClosedCheckoutMandateBuilder {
	b.m.MerchantID = id
	return b
}

// CheckoutHash sets the JCS SHA-256 base64url digest of the checkout payload.
func (b *ClosedCheckoutMandateBuilder) CheckoutHash(hash string) *ClosedCheckoutMandateBuilder {
	b.m.CheckoutHash = hash
	return b
}

// OpenCheckoutMandateHash binds this Closed Mandate to its parent OpenCheckoutMandate digest.
func (b *ClosedCheckoutMandateBuilder) OpenCheckoutMandateHash(hash string) *ClosedCheckoutMandateBuilder {
	b.m.OpenCheckoutMandateHash = hash
	return b
}

// Total sets the exact authorized checkout total.
func (b *ClosedCheckoutMandateBuilder) Total(total Money) *ClosedCheckoutMandateBuilder {
	b.m.Total = total
	return b
}

// AddLineItem appends a checkout line item.
func (b *ClosedCheckoutMandateBuilder) AddLineItem(item LineItem) *ClosedCheckoutMandateBuilder {
	b.m.LineItems = append(b.m.LineItems, item)
	return b
}

// ShippingAddress sets the optional shipping destination.
func (b *ClosedCheckoutMandateBuilder) ShippingAddress(addr string) *ClosedCheckoutMandateBuilder {
	b.m.ShippingAddress = addr
	return b
}

// IssuedAt sets the issuance timestamp in Unix seconds.
func (b *ClosedCheckoutMandateBuilder) IssuedAt(iat int64) *ClosedCheckoutMandateBuilder {
	b.m.IssuedAt = iat
	return b
}

// NotBefore sets the not-before timestamp in Unix seconds.
func (b *ClosedCheckoutMandateBuilder) NotBefore(nbf int64) *ClosedCheckoutMandateBuilder {
	b.m.NotBefore = nbf
	return b
}

// ExpiresAt sets the expiration timestamp in Unix seconds.
func (b *ClosedCheckoutMandateBuilder) ExpiresAt(exp int64) *ClosedCheckoutMandateBuilder {
	b.m.ExpiresAt = exp
	return b
}

// Build validates and returns a copy of the ClosedCheckoutMandate.
func (b *ClosedCheckoutMandateBuilder) Build() (*ClosedCheckoutMandate, error) {
	out := b.m
	out.MandateType = TypeClosedCheckout
	out.LineItems = slices.Clone(b.m.LineItems)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenPaymentMandateBuilder constructs and validates an OpenPaymentMandate.
type OpenPaymentMandateBuilder struct {
	m OpenPaymentMandate
}

// NewOpenPaymentMandateBuilder returns a new builder initialized with MandateType set.
func NewOpenPaymentMandateBuilder() *OpenPaymentMandateBuilder {
	return &OpenPaymentMandateBuilder{
		m: OpenPaymentMandate{MandateType: TypeOpenPayment},
	}
}

// MandateID sets the mandate identifier.
func (b *OpenPaymentMandateBuilder) MandateID(id string) *OpenPaymentMandateBuilder {
	b.m.MandateID = id
	return b
}

// Issuer sets the mandate issuer.
func (b *OpenPaymentMandateBuilder) Issuer(iss string) *OpenPaymentMandateBuilder {
	b.m.Issuer = iss
	return b
}

// Subject sets the delegated agent subject.
func (b *OpenPaymentMandateBuilder) Subject(sub string) *OpenPaymentMandateBuilder {
	b.m.Subject = sub
	return b
}

// PayerID sets the payer identifier.
func (b *OpenPaymentMandateBuilder) PayerID(payerID string) *OpenPaymentMandateBuilder {
	b.m.PayerID = payerID
	return b
}

// Constraints replaces the payment constraints.
func (b *OpenPaymentMandateBuilder) Constraints(c Constraints) *OpenPaymentMandateBuilder {
	b.m.Constraints = cloneConstraints(c)
	return b
}

// MaxAmount sets the maximum authorized payment amount.
func (b *OpenPaymentMandateBuilder) MaxAmount(amount Money) *OpenPaymentMandateBuilder {
	b.m.Constraints.MaxAmount = amount
	return b
}

// AllowedMerchants sets the permitted merchant identifiers.
func (b *OpenPaymentMandateBuilder) AllowedMerchants(merchants ...string) *OpenPaymentMandateBuilder {
	b.m.Constraints.AllowedMerchants = slices.Clone(merchants)
	return b
}

// AllowedInstruments sets the permitted payment instrument IDs or types.
func (b *OpenPaymentMandateBuilder) AllowedInstruments(instruments ...string) *OpenPaymentMandateBuilder {
	b.m.Constraints.AllowedInstruments = slices.Clone(instruments)
	return b
}

// IssuedAt sets the issuance timestamp in Unix seconds.
func (b *OpenPaymentMandateBuilder) IssuedAt(iat int64) *OpenPaymentMandateBuilder {
	b.m.IssuedAt = iat
	return b
}

// NotBefore sets the not-before timestamp in Unix seconds.
func (b *OpenPaymentMandateBuilder) NotBefore(nbf int64) *OpenPaymentMandateBuilder {
	b.m.NotBefore = nbf
	return b
}

// ExpiresAt sets the expiration timestamp in Unix seconds.
func (b *OpenPaymentMandateBuilder) ExpiresAt(exp int64) *OpenPaymentMandateBuilder {
	b.m.ExpiresAt = exp
	return b
}

// Build validates and returns a copy of the OpenPaymentMandate.
func (b *OpenPaymentMandateBuilder) Build() (*OpenPaymentMandate, error) {
	out := b.m
	out.MandateType = TypeOpenPayment
	out.Constraints = cloneConstraints(b.m.Constraints)
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

// ClosedPaymentMandateBuilder constructs and validates a ClosedPaymentMandate.
type ClosedPaymentMandateBuilder struct {
	m ClosedPaymentMandate
}

// NewClosedPaymentMandateBuilder returns a new builder initialized with MandateType set.
func NewClosedPaymentMandateBuilder() *ClosedPaymentMandateBuilder {
	return &ClosedPaymentMandateBuilder{
		m: ClosedPaymentMandate{MandateType: TypeClosedPayment},
	}
}

// MandateID sets the mandate identifier.
func (b *ClosedPaymentMandateBuilder) MandateID(id string) *ClosedPaymentMandateBuilder {
	b.m.MandateID = id
	return b
}

// MerchantID sets the merchant identifier.
func (b *ClosedPaymentMandateBuilder) MerchantID(id string) *ClosedPaymentMandateBuilder {
	b.m.MerchantID = id
	return b
}

// CheckoutMandateHash sets the SHA-256 base64url digest of the ClosedCheckoutMandate VDC.
func (b *ClosedPaymentMandateBuilder) CheckoutMandateHash(hash string) *ClosedPaymentMandateBuilder {
	b.m.CheckoutMandateHash = hash
	return b
}

// OpenPaymentMandateHash binds this Closed Mandate to its parent OpenPaymentMandate digest.
func (b *ClosedPaymentMandateBuilder) OpenPaymentMandateHash(hash string) *ClosedPaymentMandateBuilder {
	b.m.OpenPaymentMandateHash = hash
	return b
}

// Amount sets the exact authorized payment amount.
func (b *ClosedPaymentMandateBuilder) Amount(amount Money) *ClosedPaymentMandateBuilder {
	b.m.Amount = amount
	return b
}

// Instrument sets the authorized payment instrument.
func (b *ClosedPaymentMandateBuilder) Instrument(inst PaymentInstrument) *ClosedPaymentMandateBuilder {
	b.m.Instrument = inst
	return b
}

// PayerID sets the payer identifier.
func (b *ClosedPaymentMandateBuilder) PayerID(payerID string) *ClosedPaymentMandateBuilder {
	b.m.PayerID = payerID
	return b
}

// IssuedAt sets the issuance timestamp in Unix seconds.
func (b *ClosedPaymentMandateBuilder) IssuedAt(iat int64) *ClosedPaymentMandateBuilder {
	b.m.IssuedAt = iat
	return b
}

// NotBefore sets the not-before timestamp in Unix seconds.
func (b *ClosedPaymentMandateBuilder) NotBefore(nbf int64) *ClosedPaymentMandateBuilder {
	b.m.NotBefore = nbf
	return b
}

// ExpiresAt sets the expiration timestamp in Unix seconds.
func (b *ClosedPaymentMandateBuilder) ExpiresAt(exp int64) *ClosedPaymentMandateBuilder {
	b.m.ExpiresAt = exp
	return b
}

// Build validates and returns a copy of the ClosedPaymentMandate.
func (b *ClosedPaymentMandateBuilder) Build() (*ClosedPaymentMandate, error) {
	out := b.m
	out.MandateType = TypeClosedPayment
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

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
