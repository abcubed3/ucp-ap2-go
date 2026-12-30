package mandate

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// CheckoutMandateFromMap hydrates a [CheckoutMandate] directly from a verified
// claim map (such as one decoded by [jcs.DecodeObject]) without re-marshaling
// to JSON, enforcing strict integer parsing on timestamp fields.
func CheckoutMandateFromMap(m map[string]any) (CheckoutMandate, error) {
	if m == nil {
		return CheckoutMandate{}, fmt.Errorf("%w: CheckoutMandate: nil map", ErrInvalidMandate)
	}
	var out CheckoutMandate
	var err error
	if out.VCT, err = optionalStringField(m, "vct"); err != nil {
		return CheckoutMandate{}, fmt.Errorf("%w: CheckoutMandate.vct: %w", ErrInvalidMandate, err)
	}
	if out.CheckoutJWT, err = optionalStringField(m, "checkout_jwt"); err != nil {
		return CheckoutMandate{}, fmt.Errorf("%w: CheckoutMandate.checkout_jwt: %w", ErrInvalidMandate, err)
	}
	if out.CheckoutHash, err = optionalStringField(m, "checkout_hash"); err != nil {
		return CheckoutMandate{}, fmt.Errorf("%w: CheckoutMandate.checkout_hash: %w", ErrInvalidMandate, err)
	}
	if out.IAT, err = optionalStrictInt64Field(m, "iat"); err != nil {
		return CheckoutMandate{}, fmt.Errorf("%w: CheckoutMandate.iat: %w", ErrInvalidMandate, err)
	}
	if out.EXP, err = optionalStrictInt64Field(m, "exp"); err != nil {
		return CheckoutMandate{}, fmt.Errorf("%w: CheckoutMandate.exp: %w", ErrInvalidMandate, err)
	}
	return out, nil
}

// PaymentMandateFromMap hydrates a [PaymentMandate] directly from a verified
// claim map without re-marshaling to JSON, enforcing strict integer parsing on
// monetary amounts and timestamps.
func PaymentMandateFromMap(m map[string]any) (PaymentMandate, error) {
	if m == nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate: nil map", ErrInvalidMandate)
	}
	var out PaymentMandate
	var err error
	if out.VCT, err = optionalStringField(m, "vct"); err != nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.vct: %w", ErrInvalidMandate, err)
	}
	if out.TransactionID, err = optionalStringField(m, "transaction_id"); err != nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.transaction_id: %w", ErrInvalidMandate, err)
	}
	if rawPayee, ok := m["payee"]; ok && rawPayee != nil {
		pm, ok := rawPayee.(map[string]any)
		if !ok {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.payee: expected object", ErrInvalidMandate)
		}
		if out.Payee, err = merchantFromMap(pm); err != nil {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.payee: %w", ErrInvalidMandate, err)
		}
	}
	if rawPISP, ok := m["pisp"]; ok && rawPISP != nil {
		pm, ok := rawPISP.(map[string]any)
		if !ok {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.pisp: expected object", ErrInvalidMandate)
		}
		p, err := pispFromMap(pm)
		if err != nil {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.pisp: %w", ErrInvalidMandate, err)
		}
		out.PISP = &p
	}
	if rawAmt, ok := m["payment_amount"]; ok && rawAmt != nil {
		am, ok := rawAmt.(map[string]any)
		if !ok {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.payment_amount: expected object", ErrInvalidMandate)
		}
		if out.PaymentAmount, err = amountFromMap(am); err != nil {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.payment_amount: %w", ErrInvalidMandate, err)
		}
	}
	if rawInst, ok := m["payment_instrument"]; ok && rawInst != nil {
		im, ok := rawInst.(map[string]any)
		if !ok {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.payment_instrument: expected object", ErrInvalidMandate)
		}
		if out.PaymentInstrument, err = paymentInstrumentFromMap(im); err != nil {
			return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.payment_instrument: %w", ErrInvalidMandate, err)
		}
	}
	if out.ExecutionDate, err = optionalStringField(m, "execution_date"); err != nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.execution_date: %w", ErrInvalidMandate, err)
	}
	if out.RiskData, err = optionalMapField(m, "risk_data"); err != nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.risk_data: %w", ErrInvalidMandate, err)
	}
	if out.IAT, err = optionalStrictInt64Field(m, "iat"); err != nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.iat: %w", ErrInvalidMandate, err)
	}
	if out.EXP, err = optionalStrictInt64Field(m, "exp"); err != nil {
		return PaymentMandate{}, fmt.Errorf("%w: PaymentMandate.exp: %w", ErrInvalidMandate, err)
	}
	return out, nil
}

// OpenCheckoutMandateFromMap hydrates an [OpenCheckoutMandate] directly from a
// verified claim map without re-marshaling to JSON, enforcing strict integer
// parsing on line-item quantities, prices, and timestamps.
func OpenCheckoutMandateFromMap(m map[string]any) (OpenCheckoutMandate, error) {
	if m == nil {
		return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate: nil map", ErrInvalidMandate)
	}
	var out OpenCheckoutMandate
	var err error
	if out.VCT, err = optionalStringField(m, "vct"); err != nil {
		return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate.vct: %w", ErrInvalidMandate, err)
	}
	if rawConstraints, ok := m["constraints"]; ok && rawConstraints != nil {
		arr, ok := rawConstraints.([]any)
		if !ok {
			return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate.constraints: expected array", ErrInvalidMandate)
		}
		if out.TypedConstraints, err = ConstraintListFromSlice(arr); err != nil {
			return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate: %w", ErrInvalidMandate, err)
		}
	}
	if out.CNF, err = optionalMapField(m, "cnf"); err != nil {
		return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate.cnf: %w", ErrInvalidMandate, err)
	}
	if out.IAT, err = optionalStrictInt64Field(m, "iat"); err != nil {
		return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate.iat: %w", ErrInvalidMandate, err)
	}
	if out.EXP, err = optionalStrictInt64Field(m, "exp"); err != nil {
		return OpenCheckoutMandate{}, fmt.Errorf("%w: OpenCheckoutMandate.exp: %w", ErrInvalidMandate, err)
	}
	return out, nil
}

// OpenPaymentMandateFromMap hydrates an [OpenPaymentMandate] directly from a
// verified claim map without re-marshaling to JSON, enforcing strict integer
// parsing on monetary amounts, constraint bounds, and timestamps.
func OpenPaymentMandateFromMap(m map[string]any) (OpenPaymentMandate, error) {
	if m == nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate: nil map", ErrInvalidMandate)
	}
	var out OpenPaymentMandate
	var err error
	if out.VCT, err = optionalStringField(m, "vct"); err != nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.vct: %w", ErrInvalidMandate, err)
	}
	if rawConstraints, ok := m["constraints"]; ok && rawConstraints != nil {
		arr, ok := rawConstraints.([]any)
		if !ok {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.constraints: expected array", ErrInvalidMandate)
		}
		if out.TypedConstraints, err = ConstraintListFromSlice(arr); err != nil {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate: %w", ErrInvalidMandate, err)
		}
	}
	if out.CNF, err = optionalMapField(m, "cnf"); err != nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.cnf: %w", ErrInvalidMandate, err)
	}
	if rawPayee, ok := m["payee"]; ok && rawPayee != nil {
		pm, ok := rawPayee.(map[string]any)
		if !ok {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.payee: expected object", ErrInvalidMandate)
		}
		payee, err := merchantFromMap(pm)
		if err != nil {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.payee: %w", ErrInvalidMandate, err)
		}
		out.Payee = &payee
	}
	if rawAmt, ok := m["payment_amount"]; ok && rawAmt != nil {
		am, ok := rawAmt.(map[string]any)
		if !ok {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.payment_amount: expected object", ErrInvalidMandate)
		}
		amt, err := amountFromMap(am)
		if err != nil {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.payment_amount: %w", ErrInvalidMandate, err)
		}
		out.PaymentAmount = &amt
	}
	if rawInst, ok := m["payment_instrument"]; ok && rawInst != nil {
		im, ok := rawInst.(map[string]any)
		if !ok {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.payment_instrument: expected object", ErrInvalidMandate)
		}
		inst, err := paymentInstrumentFromMap(im)
		if err != nil {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.payment_instrument: %w", ErrInvalidMandate, err)
		}
		out.PaymentInstrument = &inst
	}
	if rawPISP, ok := m["pisp"]; ok && rawPISP != nil {
		pm, ok := rawPISP.(map[string]any)
		if !ok {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.pisp: expected object", ErrInvalidMandate)
		}
		p, err := pispFromMap(pm)
		if err != nil {
			return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.pisp: %w", ErrInvalidMandate, err)
		}
		out.PISP = &p
	}
	if out.ExecutionDate, err = optionalStringField(m, "execution_date"); err != nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.execution_date: %w", ErrInvalidMandate, err)
	}
	if out.RiskData, err = optionalMapField(m, "risk_data"); err != nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.risk_data: %w", ErrInvalidMandate, err)
	}
	if out.IAT, err = optionalStrictInt64Field(m, "iat"); err != nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.iat: %w", ErrInvalidMandate, err)
	}
	if out.EXP, err = optionalStrictInt64Field(m, "exp"); err != nil {
		return OpenPaymentMandate{}, fmt.Errorf("%w: OpenPaymentMandate.exp: %w", ErrInvalidMandate, err)
	}
	return out, nil
}

// ConstraintListFromSlice hydrates a [ConstraintList] directly from a decoded
// JSON array slice without re-marshaling to JSON.
func ConstraintListFromSlice(items []any) (ConstraintList, error) {
	if items == nil {
		return nil, nil
	}
	out := make(ConstraintList, 0, len(items))
	for i, elem := range items {
		cm, ok := elem.(map[string]any)
		if !ok || cm == nil {
			return nil, fmt.Errorf("constraints[%d]: %w: expected object", i, ErrInvalidMandate)
		}
		c, err := constraintFromMap(cm)
		if err != nil {
			return nil, fmt.Errorf("constraints[%d]: %w", i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

func constraintFromMap(m map[string]any) (Constraint, error) {
	typ, err := optionalStringField(m, "type")
	if err != nil {
		return nil, fmt.Errorf("%w: type: %w", ErrInvalidMandate, err)
	}
	if typ == "" {
		return nil, fmt.Errorf("%w: constraint missing non-empty type", ErrInvalidMandate)
	}

	switch typ {
	case ConstraintCheckoutAllowedMerchants:
		allowed, err := merchantSliceField(m, "allowed")
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return CheckoutAllowedMerchantsConstraint{Type: typ, Allowed: allowed}, nil

	case ConstraintCheckoutLineItems:
		var items []LineItemRequirements
		if rawItems, ok := m["items"]; ok && rawItems != nil {
			arr, ok := rawItems.([]any)
			if !ok {
				return nil, fmt.Errorf("%w: items must be an array", ErrInvalidMandate)
			}
			items = make([]LineItemRequirements, len(arr))
			for idx, elem := range arr {
				im, ok := elem.(map[string]any)
				if !ok || im == nil {
					return nil, fmt.Errorf("%w: items[%d]: expected object", ErrInvalidMandate, idx)
				}
				id, err := optionalStringField(im, "id")
				if err != nil {
					return nil, fmt.Errorf("%w: items[%d].id: %w", ErrInvalidMandate, idx, err)
				}
				qty, err := optionalStrictInt64Field(im, "quantity")
				if err != nil {
					return nil, fmt.Errorf("%w: items[%d].quantity: %w", ErrInvalidMandate, idx, err)
				}
				var acc []Item
				if rawAcc, ok := im["acceptable_items"]; ok && rawAcc != nil {
					accArr, ok := rawAcc.([]any)
					if !ok {
						return nil, fmt.Errorf("%w: items[%d].acceptable_items: expected array", ErrInvalidMandate, idx)
					}
					acc = make([]Item, len(accArr))
					for j, aElem := range accArr {
						am, ok := aElem.(map[string]any)
						if !ok || am == nil {
							return nil, fmt.Errorf("%w: items[%d].acceptable_items[%d]: expected object", ErrInvalidMandate, idx, j)
						}
						aid, err := optionalStringField(am, "id")
						if err != nil {
							return nil, fmt.Errorf("%w: items[%d].acceptable_items[%d].id: %w", ErrInvalidMandate, idx, j, err)
						}
						title, err := optionalStringField(am, "title")
						if err != nil {
							return nil, fmt.Errorf("%w: items[%d].acceptable_items[%d].title: %w", ErrInvalidMandate, idx, j, err)
						}
						price, err := optionalStrictInt64Field(am, "price")
						if err != nil {
							return nil, fmt.Errorf("%w: items[%d].acceptable_items[%d].price: %w", ErrInvalidMandate, idx, j, err)
						}
						imgURL, err := optionalStringField(am, "image_url")
						if err != nil {
							return nil, fmt.Errorf("%w: items[%d].acceptable_items[%d].image_url: %w", ErrInvalidMandate, idx, j, err)
						}
						acc[j] = Item{
							ID:       aid,
							Title:    title,
							Price:    price,
							ImageURL: imgURL,
						}
					}
				}
				items[idx] = LineItemRequirements{
					ID:              id,
					AcceptableItems: acc,
					Quantity:        qty,
				}
			}
		}
		return CheckoutLineItemsConstraint{Type: typ, Items: items}, nil

	case ConstraintPaymentAmountRange:
		rawMax, hasMax := m["max"]
		if !hasMax {
			return nil, fmt.Errorf("%w: %s.max is required", ErrInvalidMandate, typ)
		}
		maxInt, err := parseStrictInt64Value(rawMax)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.max: %w", ErrInvalidMandate, typ, err)
		}
		var minPtr *int64
		if rawMin, ok := m["min"]; ok && rawMin != nil {
			minInt, err := parseStrictInt64Value(rawMin)
			if err != nil {
				return nil, fmt.Errorf("%w: %s.min: %w", ErrInvalidMandate, typ, err)
			}
			minPtr = &minInt
		}
		cur, err := optionalStringField(m, "currency")
		if err != nil {
			return nil, fmt.Errorf("%w: %s.currency must be a string", ErrInvalidMandate, typ)
		}
		return PaymentAmountRangeConstraint{Type: typ, Currency: cur, Max: maxInt, Min: minPtr}, nil

	case ConstraintPaymentAllowedPayees:
		allowed, err := merchantSliceField(m, "allowed")
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidMandate, err)
		}
		return PaymentAllowedPayeesConstraint{Type: typ, Allowed: allowed}, nil

	case ConstraintPaymentAllowedInstruments:
		var allowed []PaymentInstrument
		if rawAllowed, ok := m["allowed"]; ok && rawAllowed != nil {
			arr, ok := rawAllowed.([]any)
			if !ok {
				return nil, fmt.Errorf("%w: allowed must be an array", ErrInvalidMandate)
			}
			allowed = make([]PaymentInstrument, len(arr))
			for i, elem := range arr {
				im, ok := elem.(map[string]any)
				if !ok || im == nil {
					return nil, fmt.Errorf("%w: allowed[%d]: expected object", ErrInvalidMandate, i)
				}
				if allowed[i], err = paymentInstrumentFromMap(im); err != nil {
					return nil, fmt.Errorf("%w: allowed[%d]: %w", ErrInvalidMandate, i, err)
				}
			}
		}
		return PaymentAllowedInstrumentsConstraint{Type: typ, Allowed: allowed}, nil

	case ConstraintPaymentAllowedPISPs:
		var allowed []PISP
		if rawAllowed, ok := m["allowed"]; ok && rawAllowed != nil {
			arr, ok := rawAllowed.([]any)
			if !ok {
				return nil, fmt.Errorf("%w: allowed must be an array", ErrInvalidMandate)
			}
			allowed = make([]PISP, len(arr))
			for i, elem := range arr {
				pm, ok := elem.(map[string]any)
				if !ok || pm == nil {
					return nil, fmt.Errorf("%w: allowed[%d]: expected object", ErrInvalidMandate, i)
				}
				if allowed[i], err = pispFromMap(pm); err != nil {
					return nil, fmt.Errorf("%w: allowed[%d]: %w", ErrInvalidMandate, i, err)
				}
			}
		}
		return PaymentAllowedPISPsConstraint{Type: typ, Allowed: allowed}, nil

	case ConstraintPaymentReference:
		refID, err := optionalStringField(m, "conditional_transaction_id")
		if err != nil {
			return nil, fmt.Errorf("%w: conditional_transaction_id: %w", ErrInvalidMandate, err)
		}
		return PaymentReferenceConstraint{Type: typ, ConditionalTransactionID: refID}, nil

	case ConstraintPaymentAgentRecurrence:
		var maxOcc *int64
		if rawOcc, ok := m["max_occurrences"]; ok && rawOcc != nil {
			n, err := parseStrictInt64Value(rawOcc)
			if err != nil {
				return nil, fmt.Errorf("%w: %s.max_occurrences: %w", ErrInvalidMandate, typ, err)
			}
			maxOcc = &n
		}
		freq, err := optionalStringField(m, "frequency")
		if err != nil {
			return nil, fmt.Errorf("%w: %s.frequency must be a string", ErrInvalidMandate, typ)
		}
		return PaymentAgentRecurrenceConstraint{Type: typ, Frequency: freq, MaxOccurrences: maxOcc}, nil

	case ConstraintPaymentBudget:
		rawMax, hasMax := m["max"]
		if !hasMax {
			return nil, fmt.Errorf("%w: %s.max is required", ErrInvalidMandate, typ)
		}
		maxInt, err := parseWholeNumberInt64Value(rawMax)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.max: %w", ErrInvalidMandate, typ, err)
		}
		cur, err := optionalStringField(m, "currency")
		if err != nil {
			return nil, fmt.Errorf("%w: %s.currency must be a string", ErrInvalidMandate, typ)
		}
		return PaymentBudgetConstraint{Type: typ, Max: maxInt, Currency: cur}, nil

	case ConstraintPaymentExecutionDate:
		nb, err := optionalStringField(m, "not_before")
		if err != nil {
			return nil, fmt.Errorf("%w: not_before: %w", ErrInvalidMandate, err)
		}
		na, err := optionalStringField(m, "not_after")
		if err != nil {
			return nil, fmt.Errorf("%w: not_after: %w", ErrInvalidMandate, err)
		}
		return PaymentExecutionDateConstraint{Type: typ, NotBefore: nb, NotAfter: na}, nil

	default:
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("%w: encoding raw constraint %q: %w", ErrInvalidMandate, typ, err)
		}
		return RawConstraint{Type: typ, Raw: raw}, nil
	}
}

func amountFromMap(m map[string]any) (Amount, error) {
	rawAmt, hasAmt := m["amount"]
	if !hasAmt {
		return Amount{}, fmt.Errorf("%w: amount field is required", ErrInvalidMandate)
	}
	amt, err := parseStrictInt64Value(rawAmt)
	if err != nil {
		return Amount{}, fmt.Errorf("%w: amount: %w", ErrInvalidMandate, err)
	}
	rawCur, hasCur := m["currency"]
	if !hasCur || rawCur == nil {
		return Amount{}, fmt.Errorf("%w: currency must be a string", ErrInvalidMandate)
	}
	cur, ok := rawCur.(string)
	if !ok {
		return Amount{}, fmt.Errorf("%w: currency must be a string", ErrInvalidMandate)
	}
	return Amount{Amount: amt, Currency: cur}, nil
}

func merchantFromMap(m map[string]any) (Merchant, error) {
	var out Merchant
	var err error
	if out.ID, err = optionalStringField(m, "id"); err != nil {
		return Merchant{}, fmt.Errorf("id: %w", err)
	}
	if out.Name, err = optionalStringField(m, "name"); err != nil {
		return Merchant{}, fmt.Errorf("name: %w", err)
	}
	if out.Website, err = optionalStringField(m, "website"); err != nil {
		return Merchant{}, fmt.Errorf("website: %w", err)
	}
	return out, nil
}

func merchantSliceField(m map[string]any, key string) ([]Merchant, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an array", key)
	}
	out := make([]Merchant, len(arr))
	for i, elem := range arr {
		mm, ok := elem.(map[string]any)
		if !ok || mm == nil {
			return nil, fmt.Errorf("%s[%d]: expected object", key, i)
		}
		var err error
		if out[i], err = merchantFromMap(mm); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
		}
	}
	return out, nil
}

func pispFromMap(m map[string]any) (PISP, error) {
	var out PISP
	var err error
	if out.LegalName, err = optionalStringField(m, "legal_name"); err != nil {
		return PISP{}, fmt.Errorf("legal_name: %w", err)
	}
	if out.BrandName, err = optionalStringField(m, "brand_name"); err != nil {
		return PISP{}, fmt.Errorf("brand_name: %w", err)
	}
	if out.DomainName, err = optionalStringField(m, "domain_name"); err != nil {
		return PISP{}, fmt.Errorf("domain_name: %w", err)
	}
	return out, nil
}

func paymentInstrumentFromMap(m map[string]any) (PaymentInstrument, error) {
	var out PaymentInstrument
	var err error
	if out.ID, err = optionalStringField(m, "id"); err != nil {
		return PaymentInstrument{}, fmt.Errorf("%w: payment instrument.id: %w", ErrInvalidMandate, err)
	}
	if out.Type, err = optionalStringField(m, "type"); err != nil {
		return PaymentInstrument{}, fmt.Errorf("%w: payment instrument.type: %w", ErrInvalidMandate, err)
	}
	if out.Description, err = optionalStringField(m, "description"); err != nil {
		return PaymentInstrument{}, fmt.Errorf("%w: payment instrument.description: %w", ErrInvalidMandate, err)
	}
	for k, v := range m {
		if k == "id" || k == "type" || k == "description" {
			continue
		}
		if out.Extensions == nil {
			out.Extensions = make(map[string]json.RawMessage, len(m))
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return PaymentInstrument{}, fmt.Errorf("%w: payment instrument.%s: %w", ErrInvalidMandate, k, err)
		}
		out.Extensions[k] = raw
	}
	return out, nil
}

func optionalStringField(m map[string]any, key string) (string, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("expected string, got %T", v)
	}
	return s, nil
}

func optionalMapField(m map[string]any, key string) (map[string]any, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil
	}
	sub, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected object, got %T", v)
	}
	return sub, nil
}

func optionalStrictInt64Field(m map[string]any, key string) (int64, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, nil
	}
	return parseStrictInt64Value(v)
}

func parseStrictInt64Value(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return parseStrictInt64String(string(n))
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case int16:
		return int64(n), nil
	case int8:
		return int64(n), nil
	case uint:
		if uint64(n) > math.MaxInt64 {
			return 0, fmt.Errorf("integer %d overflows int64", n)
		}
		return int64(n), nil
	case uint64:
		if n > math.MaxInt64 {
			return 0, fmt.Errorf("integer %d overflows int64", n)
		}
		return int64(n), nil
	case uint32:
		return int64(n), nil
	case uint16:
		return int64(n), nil
	case uint8:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("expected integer JSON number, got %T", v)
	}
}

func parseStrictInt64String(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return 0, errors.New("expected integer JSON number")
	}
	if s[0] != '-' && (s[0] < '0' || s[0] > '9') {
		return 0, fmt.Errorf("expected integer JSON number, got %q", s)
	}
	for i := range len(s) {
		c := s[i]
		if c == '.' || c == 'e' || c == 'E' {
			return 0, fmt.Errorf("non-integer JSON number %q", s)
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

func parseWholeNumberInt64Value(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return parseWholeNumberInt64String(string(n))
	case int64, int, int32, int16, int8, uint, uint64, uint32, uint16, uint8:
		return parseStrictInt64Value(v)
	default:
		return 0, fmt.Errorf("expected integer JSON number, got %T", v)
	}
}

func parseWholeNumberInt64String(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return 0, errors.New("expected integer JSON number")
	}
	if s[0] != '-' && (s[0] < '0' || s[0] > '9') {
		return 0, fmt.Errorf("expected integer JSON number, got %q", s)
	}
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
	if dot < 0 {
		return strconv.ParseInt(s, 10, 64)
	}
	if dot == 0 || dot == len(s)-1 {
		return 0, fmt.Errorf("non-integer JSON number %q", s)
	}
	for i := dot + 1; i < len(s); i++ {
		if s[i] != '0' {
			return 0, fmt.Errorf("non-integer JSON number %q", s)
		}
	}
	return strconv.ParseInt(s[:dot], 10, 64)
}
