package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

// FulfillmentMethod models a structured UCP 2026-08-25 fulfillment.methods[]
// object entry (carrying method type, line_item_ids, destinations, and groups).
type FulfillmentMethod struct {
	ID                    string                     `json:"id,omitzero"`
	Type                  string                     `json:"type,omitzero"`
	LineItemIDs           []string                   `json:"line_item_ids,omitzero"`
	Destinations          []map[string]any           `json:"destinations,omitzero"`
	SelectedDestinationID string                     `json:"selected_destination_id,omitzero"`
	Groups                []FulfillmentMethodGroup   `json:"groups,omitzero"`
	Extensions            map[string]json.RawMessage `json:"-"`
}

var fulfillmentMethodKnownKeys = map[string]struct{}{
	"id":                      {},
	"type":                    {},
	"line_item_ids":           {},
	"destinations":            {},
	"selected_destination_id": {},
	"groups":                  {},
}

type fulfillmentMethodAlias FulfillmentMethod

type fulfillmentMethodUnmarshal struct {
	fulfillmentMethodAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v FulfillmentMethod) MarshalJSON() ([]byte, error) {
	type alias FulfillmentMethod
	return marshalWithExtensions(alias(v), v.Extensions, fulfillmentMethodKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *FulfillmentMethod) UnmarshalJSON(data []byte) error {
	var a fulfillmentMethodUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMethod(a.fulfillmentMethodAlias)
	v.Extensions = a.Extensions
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom while preserving Extensions.
func (v *FulfillmentMethod) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a fulfillmentMethodUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMethod(a.fulfillmentMethodAlias)
	v.Extensions = a.Extensions
	return nil
}

// FulfillmentMethodGroup models a package group within a structured
// [FulfillmentMethod].
type FulfillmentMethodGroup struct {
	ID               string                    `json:"id,omitzero"`
	LineItemIDs      []string                  `json:"line_item_ids,omitzero"`
	SelectedOptionID string                    `json:"selected_option_id,omitzero"`
	Options          []FulfillmentMethodOption `json:"options,omitzero"`
}

// FulfillmentMethodOption models a selectable fulfillment option inside a
// structured [FulfillmentMethodGroup].
type FulfillmentMethodOption struct {
	ID          string  `json:"id,omitzero"`
	Title       string  `json:"title,omitzero"`
	Description string  `json:"description,omitzero"`
	Totals      []Total `json:"totals,omitzero"`
}

type fulfillmentMethodsField struct {
	types []string
	raw   json.RawMessage
}

func (f *fulfillmentMethodsField) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	switch dec.PeekKind() {
	case 'n':
		return dec.SkipValue()
	case '[':
	default:
		return fmt.Errorf("schema: fulfillment.methods must be an array, got %q", dec.PeekKind())
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != '[' {
		return fmt.Errorf("schema: expected '[' for fulfillment.methods")
	}
	if dec.PeekKind() == ']' {
		_, err = dec.ReadToken()
		f.types = []string{}
		return err
	}
	if dec.PeekKind() == '"' {
		out := make([]string, 0, 2)
		for dec.PeekKind() != ']' {
			val, rErr := dec.ReadValue()
			if rErr != nil {
				return rErr
			}
			switch string(val) {
			case `"shipping"`:
				out = append(out, "shipping")
			case `"pickup"`:
				out = append(out, "pickup")
			case `"digital"`:
				out = append(out, "digital")
			default:
				if len(val) < 2 || val[0] != '"' {
					return fmt.Errorf("schema: fulfillment.methods must contain strings or objects")
				}
				var s string
				if err := jsonv2.Unmarshal(val, &s, unmarshalV2Options); err != nil {
					return err
				}
				out = append(out, s)
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		f.types = out
		return nil
	}
	// Structured object entries: reconstruct array raw slice for lossless preservation.
	var buf bytes.Buffer
	buf.WriteByte('[')
	var methodTypes []string
	first := true
	for dec.PeekKind() != ']' {
		val, rErr := dec.ReadValue()
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return rErr
		}
		var m FulfillmentMethod
		if uErr := jsonv2.Unmarshal(val, &m, unmarshalV2Options); uErr != nil {
			return fmt.Errorf("schema: decoding structured fulfillment.methods: %w", uErr)
		}
		if m.Type != "" {
			methodTypes = append(methodTypes, m.Type)
		} else {
			methodTypes = append(methodTypes, "shipping")
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		buf.Write(bytes.TrimSpace(val))
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	buf.WriteByte(']')
	f.types = methodTypes
	f.raw = buf.Bytes()
	return nil
}

type fulfillmentWireUnmarshal struct {
	fulfillmentAlias
	ParsedMethods fulfillmentMethodsField      `json:"methods"`
	Extensions    map[string]json.RawMessage `json:",embed"`
}

func firstArrayElemKind(raw json.RawMessage) byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '[' {
		return 0
	}
	rest := bytes.TrimSpace(trimmed[1:])
	if len(rest) == 0 || rest[0] == ']' {
		return 0
	}
	return rest[0]
}

func isStructuredMethodsJSON(raw json.RawMessage) bool {
	return firstArrayElemKind(raw) == '{'
}

func (v *Fulfillment) applyWireUnmarshal(a *fulfillmentWireUnmarshal) {
	*v = Fulfillment(a.fulfillmentAlias)
	v.Extensions = a.Extensions
	if a.ParsedMethods.types != nil {
		v.Methods = a.ParsedMethods.types
	}
	if len(a.ParsedMethods.raw) > 0 {
		if v.Extensions == nil {
			v.Extensions = make(map[string]json.RawMessage, 1)
		}
		v.Extensions["methods"] = a.ParsedMethods.raw
	}
}

// MarshalJSON implements json.Marshaler for [Fulfillment], emitting structured
// fulfillment.methods objects when stored via [Fulfillment.SetStructuredMethods]
// or decoded from a structured UCP 2026-08-25 payload, and string enum values
// otherwise.
func (v Fulfillment) MarshalJSON() ([]byte, error) {
	type alias Fulfillment
	if rawMethods, ok := v.Extensions["methods"]; ok && isStructuredMethodsJSON(rawMethods) {
		cp := v
		cp.Methods = nil
		extNoMethods := make(map[string]json.RawMessage, len(v.Extensions))
		for k, val := range v.Extensions {
			if k == "methods" {
				continue
			}
			extNoMethods[k] = val
		}
		if len(extNoMethods) == 0 {
			extNoMethods = nil
		}
		base, err := marshalWithExtensions(alias(cp), extNoMethods, fulfillmentKnownKeys)
		if err != nil {
			return nil, err
		}
		return SpliceTopLevelFields(base, map[string]json.RawMessage{
			"methods": bytes.TrimSpace(rawMethods),
		})
	}
	return marshalWithExtensions(alias(v), v.Extensions, fulfillmentKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler for [Fulfillment], accepting both
// string enum arrays (e.g. ["shipping"]) and structured UCP 2026-08-25 object
// arrays in fulfillment.methods while preserving strict duplicate-key rejection
// in a single pass.
func (v *Fulfillment) UnmarshalJSON(data []byte) error {
	var a fulfillmentWireUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	v.applyWireUnmarshal(&a)
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom for
// [Fulfillment] in a single pass safely across nested decoder depths.
func (v *Fulfillment) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a fulfillmentWireUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	v.applyWireUnmarshal(&a)
	return nil
}

// StructuredMethods returns the decoded structured [FulfillmentMethod] entries
// when v was populated from (or set with) UCP 2026-08-25 method objects.
func (v *Fulfillment) StructuredMethods() ([]FulfillmentMethod, bool, error) {
	if v == nil || v.Extensions == nil {
		return nil, false, nil
	}
	raw, ok := v.Extensions["methods"]
	if !ok || !isStructuredMethodsJSON(raw) {
		return nil, false, nil
	}
	var methods []FulfillmentMethod
	if err := jsonv2.Unmarshal(raw, &methods, unmarshalV2Options); err != nil {
		return nil, true, fmt.Errorf("schema: decoding structured fulfillment.methods: %w", err)
	}
	return methods, true, nil
}

// SetStructuredMethods stores structured UCP 2026-08-25 method objects on v
// and synchronizes v.Methods with their method types.
func (v *Fulfillment) SetStructuredMethods(methods []FulfillmentMethod) error {
	if v == nil {
		return nil
	}
	if len(methods) == 0 {
		if v.Extensions != nil {
			delete(v.Extensions, "methods")
			if len(v.Extensions) == 0 {
				v.Extensions = nil
			}
		}
		v.Methods = nil
		return nil
	}
	raw, err := json.Marshal(methods)
	if err != nil {
		return fmt.Errorf("schema: encoding structured fulfillment.methods: %w", err)
	}
	if v.Extensions == nil {
		v.Extensions = make(map[string]json.RawMessage, 1)
	}
	v.Extensions["methods"] = raw
	types := make([]string, len(methods))
	for i, m := range methods {
		if m.Type != "" {
			types[i] = m.Type
		} else {
			types[i] = "shipping"
		}
	}
	v.Methods = types
	return nil
}
