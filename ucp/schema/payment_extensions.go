package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
)

// AmountMinorUnits returns the instrument's split contribution amount in minor
// units regardless of whether it was decoded from an integer (UCP 2026-08-25)
// or a Money object.
func (v *PaymentInstrument) AmountMinorUnits() (int64, bool) {
	if v == nil || v.Amount == nil {
		return 0, false
	}
	return v.Amount.Amount, true
}

// MarshalJSON implements json.Marshaler for [PaymentInstrument]. When Amount
// has an empty Currency (decoded from a canonical UCP 2026-08-25 integer minor-unit
// amount), it emits the integer minor-unit wire form instead of a partial Money object.
func (v PaymentInstrument) MarshalJSON() ([]byte, error) {
	type alias PaymentInstrument
	if v.Amount != nil && v.Amount.Currency == "" {
		cp := v
		cp.Amount = nil
		base, err := marshalWithExtensions(alias(cp), v.Extensions, paymentInstrumentKnownKeys)
		if err != nil {
			return nil, err
		}
		return SpliceTopLevelFields(base, map[string]json.RawMessage{
			"amount": json.RawMessage(strconv.FormatInt(v.Amount.Amount, 10)),
		})
	}
	return marshalWithExtensions(alias(v), v.Extensions, paymentInstrumentKnownKeys)
}

type paymentInstrumentWire struct {
	ID         string                     `json:"id,omitzero"`
	HandlerID  string                     `json:"handler_id"`
	Type       string                     `json:"type"`
	Token      string                     `json:"token,omitzero"`
	Credential json.RawMessage            `json:"credential,omitzero"`
	Amount     json.RawMessage            `json:"amount,omitzero"`
	ScheduleID string                     `json:"schedule_id,omitzero"`
	Extensions map[string]json.RawMessage `json:",embed"`
}

func (v *PaymentInstrument) applyWire(a *paymentInstrumentWire) error {
	v.ID = a.ID
	v.HandlerID = a.HandlerID
	v.Type = a.Type
	v.Token = a.Token
	v.Credential = a.Credential
	v.ScheduleID = a.ScheduleID
	v.Extensions = a.Extensions
	v.Amount = nil

	rawAmt := bytes.TrimSpace(a.Amount)
	if len(rawAmt) == 0 || bytes.Equal(rawAmt, []byte("null")) {
		return nil
	}
	switch rawAmt[0] {
	case '{':
		var m Money
		if err := jsonv2.Unmarshal(rawAmt, &m, unmarshalV2Options); err != nil {
			return fmt.Errorf("schema: decoding PaymentInstrument.amount: %w", err)
		}
		v.Amount = &m
		return nil
	default:
		n, err := strconv.ParseInt(string(rawAmt), 10, 64)
		if err != nil {
			return fmt.Errorf("schema: PaymentInstrument.amount must be Money object or integer minor units: %w", err)
		}
		v.Amount = &Money{Amount: n}
		return nil
	}
}

// UnmarshalJSON implements json.Unmarshaler for [PaymentInstrument], accepting
// both Money objects and UCP 2026-08-25 integer minor-unit amounts while
// preserving strict duplicate-key rejection.
func (v *PaymentInstrument) UnmarshalJSON(data []byte) error {
	var a paymentInstrumentWire
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	return v.applyWire(&a)
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom for [PaymentInstrument].
func (v *PaymentInstrument) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a paymentInstrumentWire
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	return v.applyWire(&a)
}

// Validate checks schema constraints on [PaymentInstrument], permitting integer
// minor-unit amounts (where Money.Currency is empty) as well as full Money objects.
func (v *PaymentInstrument) Validate() error {
	if v == nil {
		return errors.New("PaymentInstrument: nil value")
	}
	var errs []error
	if v.HandlerID == "" {
		errs = append(errs, errors.New("handler_id: required"))
	}
	if v.Type == "" {
		errs = append(errs, errors.New("type: required"))
	}
	if v.Amount != nil {
		if v.Amount.Amount < 0 {
			errs = append(errs, fmt.Errorf("amount: minimum is 0"))
		}
		if v.Amount.Currency != "" {
			if err := v.Amount.Validate(); err != nil {
				errs = append(errs, fmt.Errorf("amount: %w", err))
			}
		}
	}
	if err := validateKnownExtensions(v.Extensions); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func isSelectableTermsJSON(raw json.RawMessage) bool {
	return firstArrayElemKind(raw) == '{'
}

type paymentBlockTermsField struct {
	legacy *PaymentTerms
	raw    json.RawMessage
}

func (f *paymentBlockTermsField) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	switch dec.PeekKind() {
	case 'n':
		return dec.SkipValue()
	case '{':
		val, err := dec.ReadValue()
		if err != nil {
			return err
		}
		var pt PaymentTerms
		if err := jsonv2.Unmarshal(val, &pt, unmarshalV2Options); err != nil {
			return fmt.Errorf("schema: decoding payment.terms object: %w", err)
		}
		f.legacy = &pt
		return nil
	case '[':
		val, err := dec.ReadValue()
		if err != nil {
			return err
		}
		var terms []SelectablePaymentTerm
		if err := jsonv2.Unmarshal(val, &terms, unmarshalV2Options); err != nil {
			return fmt.Errorf("schema: decoding payment.terms array: %w", err)
		}
		f.raw = bytes.TrimSpace(val)
		return nil
	default:
		return fmt.Errorf("schema: payment.terms must be an object or array, got %q", dec.PeekKind())
	}
}

type paymentBlockWireUnmarshal struct {
	paymentBlockAlias
	ParsedTerms paymentBlockTermsField     `json:"terms"`
	Extensions  map[string]json.RawMessage `json:",embed"`
}

func (v *PaymentBlock) applyWireUnmarshal(a *paymentBlockWireUnmarshal) {
	*v = PaymentBlock(a.paymentBlockAlias)
	v.Extensions = a.Extensions
	if a.ParsedTerms.legacy != nil {
		v.Terms = a.ParsedTerms.legacy
	}
	if len(a.ParsedTerms.raw) > 0 {
		if v.Extensions == nil {
			v.Extensions = make(map[string]json.RawMessage, 1)
		}
		v.Extensions["terms"] = a.ParsedTerms.raw
	}
}

// MarshalJSON implements json.Marshaler for [PaymentBlock], emitting the
// canonical UCP 2026-08-25 payment.terms array when populated via
// [PaymentBlock.SetSelectableTerms] or decoded from an array wire payload, and
// the legacy PaymentTerms object otherwise.
func (v PaymentBlock) MarshalJSON() ([]byte, error) {
	type alias PaymentBlock
	if rawTerms, ok := v.Extensions["terms"]; ok && isSelectableTermsJSON(rawTerms) {
		cp := v
		cp.Terms = nil
		extNoTerms := make(map[string]json.RawMessage, len(v.Extensions))
		for k, val := range v.Extensions {
			if k == "terms" {
				continue
			}
			extNoTerms[k] = val
		}
		if len(extNoTerms) == 0 {
			extNoTerms = nil
		}
		base, err := marshalWithExtensions(alias(cp), extNoTerms, paymentBlockKnownKeys)
		if err != nil {
			return nil, err
		}
		return SpliceTopLevelFields(base, map[string]json.RawMessage{
			"terms": bytes.TrimSpace(rawTerms),
		})
	}
	return marshalWithExtensions(alias(v), v.Extensions, paymentBlockKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler for [PaymentBlock], accepting both
// legacy PaymentTerms objects and UCP 2026-08-25 selectable term arrays.
func (v *PaymentBlock) UnmarshalJSON(data []byte) error {
	var a paymentBlockWireUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	v.applyWireUnmarshal(&a)
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom for [PaymentBlock].
func (v *PaymentBlock) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a paymentBlockWireUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	v.applyWireUnmarshal(&a)
	return nil
}

// SelectableTerms returns the decoded UCP 2026-08-25 [SelectablePaymentTerm]
// entries stored on v when present.
func (v *PaymentBlock) SelectableTerms() ([]SelectablePaymentTerm, bool, error) {
	if v == nil || v.Extensions == nil {
		return nil, false, nil
	}
	raw, ok := v.Extensions["terms"]
	if !ok || !isSelectableTermsJSON(raw) {
		return nil, false, nil
	}
	var terms []SelectablePaymentTerm
	if err := jsonv2.Unmarshal(raw, &terms, unmarshalV2Options); err != nil {
		return nil, true, fmt.Errorf("schema: decoding selectable payment.terms: %w", err)
	}
	return terms, true, nil
}

// SetSelectableTerms stores canonical UCP 2026-08-25 selectable payment terms on v
// and clears the legacy PaymentTerms pointer.
func (v *PaymentBlock) SetSelectableTerms(terms []SelectablePaymentTerm) error {
	if v == nil {
		return nil
	}
	if len(terms) == 0 {
		if v.Extensions != nil {
			delete(v.Extensions, "terms")
			if len(v.Extensions) == 0 {
				v.Extensions = nil
			}
		}
		return nil
	}
	raw, err := json.Marshal(terms)
	if err != nil {
		return fmt.Errorf("schema: encoding selectable payment.terms: %w", err)
	}
	if v.Extensions == nil {
		v.Extensions = make(map[string]json.RawMessage, 1)
	}
	v.Extensions["terms"] = raw
	v.Terms = nil
	return nil
}

// Validate checks schema constraints on [PaymentBlock], including selectable
// payment terms and selected_term_id membership when both are present.
func (v *PaymentBlock) Validate() error {
	if v == nil {
		return errors.New("PaymentBlock: nil value")
	}
	var errs []error
	for i := range v.Handlers {
		if err := v.Handlers[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("handlers[%d]: %w", i, err))
		}
	}
	for i := range v.Instruments {
		if err := v.Instruments[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("instruments[%d]: %w", i, err))
		}
	}
	if v.Terms != nil {
		if err := v.Terms.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("terms: %w", err))
		}
	}
	terms, hasSelectable, tErr := v.SelectableTerms()
	if tErr != nil {
		errs = append(errs, fmt.Errorf("terms: %w", tErr))
	} else if hasSelectable {
		foundSelected := v.SelectedTermID == ""
		for i := range terms {
			if err := terms[i].Validate(); err != nil {
				errs = append(errs, fmt.Errorf("terms[%d]: %w", i, err))
			}
			if terms[i].ID == v.SelectedTermID {
				foundSelected = true
			}
		}
		if !foundSelected {
			errs = append(errs, fmt.Errorf("selected_term_id: %q not found in terms", v.SelectedTermID))
		}
	}
	if v.AcceptedTerm != nil {
		if err := v.AcceptedTerm.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("accepted_term: %w", err))
		}
	}
	for i := range v.Schedules {
		if err := v.Schedules[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("schedules[%d]: %w", i, err))
		}
	}
	if len(v.Extensions) > 0 {
		var filtered map[string]json.RawMessage
		if hasSelectable {
			filtered = make(map[string]json.RawMessage, len(v.Extensions))
			for k, val := range v.Extensions {
				if k == "terms" {
					continue
				}
				filtered[k] = val
			}
		} else {
			filtered = v.Extensions
		}
		if err := validateKnownExtensions(filtered); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// Validate checks schema constraints on [BusinessSplitPaymentsConfig].
func (c *BusinessSplitPaymentsConfig) Validate() error {
	if c == nil {
		return errors.New("BusinessSplitPaymentsConfig: nil value")
	}
	if len(c.AllowedCombinations) == 0 {
		return errors.New("allowed_combinations: requires at least 1 combination")
	}
	var errs []error
	for i, combo := range c.AllowedCombinations {
		if len(combo) == 0 {
			errs = append(errs, fmt.Errorf("allowed_combinations[%d]: requires at least 1 instrument group", i))
			continue
		}
		for j, g := range combo {
			if len(g.Types) == 0 {
				errs = append(errs, fmt.Errorf("allowed_combinations[%d][%d].types: requires at least 1 type", i, j))
			}
			for k, t := range g.Types {
				if t == "" {
					errs = append(errs, fmt.Errorf("allowed_combinations[%d][%d].types[%d]: empty type", i, j, k))
				}
			}
			if g.Min != nil && *g.Min < 0 {
				errs = append(errs, fmt.Errorf("allowed_combinations[%d][%d].min: must be >= 0", i, j))
			}
			maxVal := 1
			if g.Max != nil {
				if *g.Max < 1 {
					errs = append(errs, fmt.Errorf("allowed_combinations[%d][%d].max: must be >= 1", i, j))
				}
				maxVal = *g.Max
			}
			minVal := 0
			if g.Min != nil {
				minVal = *g.Min
			}
			if maxVal < minVal {
				errs = append(errs, fmt.Errorf("allowed_combinations[%d][%d]: max (%d) < min (%d)", i, j, maxVal, minVal))
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}
