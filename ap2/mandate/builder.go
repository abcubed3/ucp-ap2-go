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
