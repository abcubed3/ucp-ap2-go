package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
)

// CheckoutContext captures the normalized checkout fields extracted from a
// verified `checkout_jwt` (or UCP checkout JSON) for constraint evaluation.
type CheckoutContext struct {
	ID          string
	Merchant    *mandate.Merchant
	LineItems   []CartLineItem
	Currency    string
	TotalAmount int64
	HasTotal    bool
}

// CheckoutConstraintEvaluator evaluates a single checkout constraint against checkout.
type CheckoutConstraintEvaluator func(c mandate.Constraint, checkout *CheckoutContext) error

// PaymentConstraintEvaluator evaluates a single payment constraint against closed
// and usage context.
type PaymentConstraintEvaluator func(c mandate.Constraint, closed *mandate.PaymentMandate, openCheckoutSDHash string, usage *MandateUsageContext) error

// ConstraintRegistry maps AP2 constraint `type` strings to deterministic
// evaluators, failing closed with [ErrUnresolvedConstraint] for any unknown type.
type ConstraintRegistry struct {
	checkout map[string]CheckoutConstraintEvaluator
	payment  map[string]PaymentConstraintEvaluator
}

// NewConstraintRegistry returns an empty [ConstraintRegistry].
func NewConstraintRegistry() *ConstraintRegistry {
	return &ConstraintRegistry{
		checkout: make(map[string]CheckoutConstraintEvaluator),
		payment:  make(map[string]PaymentConstraintEvaluator),
	}
}

var defaultConstraintRegistry = DefaultConstraintRegistry()

func effectiveConstraintRegistry(r *ConstraintRegistry) *ConstraintRegistry {
	if r != nil {
		return r
	}
	return defaultConstraintRegistry
}

// DefaultConstraintRegistry returns a [ConstraintRegistry] populated with all
// 2 AP2 v0.2 checkout constraint evaluators and all 8 payment constraint evaluators.
func DefaultConstraintRegistry() *ConstraintRegistry {
	r := NewConstraintRegistry()
	r.RegisterCheckoutEvaluator(mandate.ConstraintCheckoutAllowedMerchants, evaluateCheckoutAllowedMerchants)
	r.RegisterCheckoutEvaluator(mandate.ConstraintCheckoutLineItems, evaluateCheckoutLineItems)

	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentAmountRange, evaluatePaymentAmountRange)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentAllowedPayees, evaluatePaymentAllowedPayees)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentAllowedInstruments, evaluatePaymentAllowedInstruments)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentAllowedPISPs, evaluatePaymentAllowedPISPs)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentReference, evaluatePaymentReference)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentAgentRecurrence, evaluatePaymentAgentRecurrence)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentBudget, evaluatePaymentBudget)
	r.RegisterPaymentEvaluator(mandate.ConstraintPaymentExecutionDate, evaluatePaymentExecutionDate)
	return r
}

// RegisterCheckoutEvaluator registers or overrides an evaluator for constraintType.
func (r *ConstraintRegistry) RegisterCheckoutEvaluator(constraintType string, eval CheckoutConstraintEvaluator) {
	if r == nil || constraintType == "" || eval == nil {
		return
	}
	r.checkout[constraintType] = eval
}

// RegisterPaymentEvaluator registers or overrides an evaluator for constraintType.
func (r *ConstraintRegistry) RegisterPaymentEvaluator(constraintType string, eval PaymentConstraintEvaluator) {
	if r == nil || constraintType == "" || eval == nil {
		return
	}
	r.payment[constraintType] = eval
}

// EvaluateCheckout evaluates all constraints on an AP2 v0.2 [mandate.OpenCheckoutMandate],
// failing closed on any unknown or unsatisfied constraint.
func (r *ConstraintRegistry) EvaluateCheckout(open *mandate.OpenCheckoutMandate, checkout *CheckoutContext) error {
	if open == nil {
		return fmt.Errorf("%w: nil OpenCheckoutMandate", ErrInvalidMandate)
	}
	if checkout == nil {
		return fmt.Errorf("%w: missing checkout context", ErrUnresolvedConstraint)
	}
	for _, c := range open.TypedConstraints {
		if c == nil {
			return fmt.Errorf("%w: nil checkout constraint", ErrUnresolvedConstraint)
		}
		eval, ok := r.checkout[c.ConstraintType()]
		if !ok {
			return fmt.Errorf("%w: unknown checkout constraint type %q", ErrUnresolvedConstraint, c.ConstraintType())
		}
		if err := eval(c, checkout); err != nil {
			return err
		}
	}
	return nil
}

// EvaluatePayment evaluates pre-set claims, recurrence co-presence invariants,
// and all constraints on an AP2 v0.2 [mandate.OpenPaymentMandate], failing closed
// on any unknown or unsatisfied constraint.
func (r *ConstraintRegistry) EvaluatePayment(open *mandate.OpenPaymentMandate, closed *mandate.PaymentMandate, openCheckoutSDHash string, usage *MandateUsageContext) error {
	if open == nil || closed == nil {
		return fmt.Errorf("%w: nil mandate", ErrInvalidMandate)
	}
	if err := CheckPresetPaymentClaims(open, closed); err != nil {
		return err
	}

	hasRecurrence := false
	hasAmountRange := false
	hasBudget := false
	for _, c := range open.TypedConstraints {
		if c == nil {
			return fmt.Errorf("%w: nil payment constraint", ErrUnresolvedConstraint)
		}
		switch c.ConstraintType() {
		case mandate.ConstraintPaymentAgentRecurrence:
			hasRecurrence = true
		case mandate.ConstraintPaymentAmountRange:
			hasAmountRange = true
		case mandate.ConstraintPaymentBudget:
			hasBudget = true
		}
	}
	if hasRecurrence && (!hasAmountRange || !hasBudget) {
		return fmt.Errorf("%w: %s requires both %s and %s constraints", ErrUnresolvedConstraint, mandate.ConstraintPaymentAgentRecurrence, mandate.ConstraintPaymentAmountRange, mandate.ConstraintPaymentBudget)
	}

	for _, c := range open.TypedConstraints {
		eval, ok := r.payment[c.ConstraintType()]
		if !ok {
			return fmt.Errorf("%w: unknown payment constraint type %q", ErrUnresolvedConstraint, c.ConstraintType())
		}
		if err := eval(c, closed, openCheckoutSDHash, usage); err != nil {
			return err
		}
	}
	return nil
}

// MerchantMatches compares candidate and allowed per AP2 v0.2 rules:
// matches by ID when both carry non-empty ID, otherwise requires exact
// non-empty Name and normalized Website equality.
func MerchantMatches(candidate, allowed mandate.Merchant) bool {
	if candidate.ID != "" && allowed.ID != "" {
		return candidate.ID == allowed.ID
	}
	if candidate.Name == "" || candidate.Name != allowed.Name {
		return false
	}
	cw := normalizeWebsite(candidate.Website)
	aw := normalizeWebsite(allowed.Website)
	return cw != "" && cw == aw
}

func normalizeWebsite(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.ToLower(trimmed), "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

func evaluateCheckoutAllowedMerchants(c mandate.Constraint, checkout *CheckoutContext) error {
	am, ok := c.(mandate.CheckoutAllowedMerchantsConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	if len(am.Allowed) == 0 {
		return fmt.Errorf("%w: checkout.allowed_merchants has no revealed allowed merchants", ErrUnresolvedConstraint)
	}
	if checkout.Merchant == nil {
		return fmt.Errorf("%w: missing merchant in checkout payload", ErrUnresolvedConstraint)
	}
	for _, allowed := range am.Allowed {
		if MerchantMatches(*checkout.Merchant, allowed) {
			return nil
		}
	}
	return fmt.Errorf("%w: merchant %q not in allowed_merchants", ErrUnresolvedConstraint, checkout.Merchant.Name)
}

func evaluateCheckoutLineItems(c mandate.Constraint, checkout *CheckoutContext) error {
	li, ok := c.(mandate.CheckoutLineItemsConstraint)
	if !ok {
		return fmt.Errorf("%w: unexpected constraint type %T", ErrUnresolvedConstraint, c)
	}
	return EvaluateLineItemsMaxFlow(checkout.LineItems, li.Items)
}

// ExtractCheckoutContext parses an AP2 / UCP checkout JSON payload into a
// normalized [CheckoutContext] for constraint evaluation.
func ExtractCheckoutContext(checkoutPayload []byte) (*CheckoutContext, error) {
	if len(bytes.TrimSpace(checkoutPayload)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout payload", ErrCheckoutDigestMismatch)
	}
	if err := jcs.Validate(checkoutPayload); err != nil {
		return nil, fmt.Errorf("%w: checkout payload JSON: %w", ErrCheckoutDigestMismatch, err)
	}
	return extractCheckoutContextTrusted(checkoutPayload)
}

// ExtractCheckoutContextFromCanonical parses an already RFC 8785 canonicalized
// (or [jcs.Validate]-checked) AP2 / UCP checkout JSON payload into a normalized
// [CheckoutContext] without repeating JCS validation.
func ExtractCheckoutContextFromCanonical(canonicalPayload []byte) (*CheckoutContext, error) {
	if len(bytes.TrimSpace(canonicalPayload)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout payload", ErrCheckoutDigestMismatch)
	}
	return extractCheckoutContextTrusted(canonicalPayload)
}

func extractCheckoutContextTrusted(checkoutPayload []byte) (*CheckoutContext, error) {
	var raw struct {
		ID       string            `json:"id"`
		Currency string            `json:"currency"`
		Merchant *mandate.Merchant `json:"merchant"`
		Totals   []struct {
			Type   string `json:"type"`
			Amount int64  `json:"amount"`
		} `json:"totals"`
		LineItems []struct {
			ID       string `json:"id"`
			SKU      string `json:"sku"`
			Quantity int64  `json:"quantity"`
			Item     *struct {
				ID    string `json:"id"`
				Title string `json:"title"`
				Price int64  `json:"price"`
			} `json:"item"`
		} `json:"line_items"`
	}
	if err := json.Unmarshal(checkoutPayload, &raw); err != nil {
		return nil, fmt.Errorf("%w: decoding checkout payload: %w", ErrCheckoutDigestMismatch, err)
	}

	ctx := &CheckoutContext{
		ID:       raw.ID,
		Merchant: raw.Merchant,
		Currency: raw.Currency,
	}
	for _, t := range raw.Totals {
		if t.Type == "total" {
			if ctx.HasTotal {
				return nil, fmt.Errorf("%w: duplicate total entry in checkout payload", ErrCheckoutDigestMismatch)
			}
			if t.Amount < 0 {
				return nil, fmt.Errorf("%w: negative total amount in checkout payload", ErrCheckoutDigestMismatch)
			}
			ctx.TotalAmount = t.Amount
			ctx.HasTotal = true
		}
	}
	if len(raw.LineItems) > 0 {
		ctx.LineItems = make([]CartLineItem, 0, len(raw.LineItems))
		for _, li := range raw.LineItems {
			if li.Quantity < 0 {
				return nil, fmt.Errorf("%w: negative line item quantity in checkout payload", ErrCheckoutDigestMismatch)
			}
			item := CartLineItem{Quantity: li.Quantity}
			switch {
			case li.Item != nil && li.Item.ID != "":
				item.ID = li.Item.ID
				item.Title = li.Item.Title
				item.Price = li.Item.Price
			case li.SKU != "":
				item.ID = li.SKU
			default:
				item.ID = li.ID
			}
			ctx.LineItems = append(ctx.LineItems, item)
		}
	}
	return ctx, nil
}
