package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Standard UCP 2026-08-25 fulfillment destination discriminator values.
const (
	DestinationTypeShippingAddress  = "shipping_address"
	DestinationTypeBusinessLocation = "business_location"
)

// FulfillmentDestination models a typed UCP 2026-08-25 fulfillment destination
// discriminated by Type ("shipping_address" or "business_location").
type FulfillmentDestination struct {
	ID              string                     `json:"id,omitzero"`
	Type            string                     `json:"type,omitzero"`
	Name            string                     `json:"name,omitzero"`
	FirstName       string                     `json:"first_name,omitzero"`
	LastName        string                     `json:"last_name,omitzero"`
	FullName        string                     `json:"full_name,omitzero"`
	StreetAddress   string                     `json:"street_address,omitzero"`
	ExtendedAddress string                     `json:"extended_address,omitzero"`
	AddressLocality string                     `json:"address_locality,omitzero"`
	AddressRegion   string                     `json:"address_region,omitzero"`
	PostalCode      string                     `json:"postal_code,omitzero"`
	AddressCountry  string                     `json:"address_country,omitzero"`
	PhoneNumber     string                     `json:"phone_number,omitzero"`
	Address         *PostalAddress             `json:"address,omitzero"`
	Extensions      map[string]json.RawMessage `json:"-"`
}

var fulfillmentDestinationKnownKeys = map[string]struct{}{
	"id":               {},
	"type":             {},
	"name":             {},
	"first_name":       {},
	"last_name":        {},
	"full_name":        {},
	"street_address":   {},
	"extended_address": {},
	"address_locality": {},
	"address_region":   {},
	"postal_code":      {},
	"address_country":  {},
	"phone_number":     {},
	"address":          {},
}

type fulfillmentDestinationAlias FulfillmentDestination

type fulfillmentDestinationUnmarshal struct {
	fulfillmentDestinationAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v FulfillmentDestination) MarshalJSON() ([]byte, error) {
	type alias FulfillmentDestination
	return marshalWithExtensions(alias(v), v.Extensions, fulfillmentDestinationKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *FulfillmentDestination) UnmarshalJSON(data []byte) error {
	var a fulfillmentDestinationUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentDestination(a.fulfillmentDestinationAlias)
	v.Extensions = a.Extensions
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom while preserving Extensions.
func (v *FulfillmentDestination) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a fulfillmentDestinationUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentDestination(a.fulfillmentDestinationAlias)
	v.Extensions = a.Extensions
	return nil
}

// Validate checks schema constraints on [FulfillmentDestination].
func (v *FulfillmentDestination) Validate() error {
	if v == nil {
		return errors.New("FulfillmentDestination: nil value")
	}
	var errs []error
	if v.AddressCountry != "" && len(v.AddressCountry) != 2 {
		errs = append(errs, fmt.Errorf("address_country: expected 2-letter ISO code, got %q", v.AddressCountry))
	}
	if v.Address != nil {
		if err := v.Address.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("address: %w", err))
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

// ToPostalAddress converts v into a canonical [PostalAddress] when country is present.
func (v *FulfillmentDestination) ToPostalAddress() *PostalAddress {
	if v == nil {
		return nil
	}
	if v.Address != nil && v.Address.Country != "" {
		cp := *v.Address
		return &cp
	}
	if v.AddressCountry == "" {
		return nil
	}
	return &PostalAddress{
		StreetAddress: v.StreetAddress,
		Locality:      v.AddressLocality,
		Region:        v.AddressRegion,
		PostalCode:    v.PostalCode,
		Country:       v.AddressCountry,
	}
}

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

// TypedDestinations decodes v.Destinations into typed [FulfillmentDestination] structs.
func (v *FulfillmentMethod) TypedDestinations() ([]FulfillmentDestination, error) {
	if v == nil || len(v.Destinations) == 0 {
		return nil, nil
	}
	out := make([]FulfillmentDestination, len(v.Destinations))
	for i, d := range v.Destinations {
		raw, err := json.Marshal(d)
		if err != nil {
			return nil, fmt.Errorf("destinations[%d]: %w", i, err)
		}
		if err := jsonv2.Unmarshal(raw, &out[i], unmarshalV2Options); err != nil {
			return nil, fmt.Errorf("destinations[%d]: %w", i, err)
		}
	}
	return out, nil
}

// SetTypedDestinations encodes typed [FulfillmentDestination] structs onto v.Destinations.
func (v *FulfillmentMethod) SetTypedDestinations(dests []FulfillmentDestination) error {
	if v == nil {
		return nil
	}
	if len(dests) == 0 {
		v.Destinations = nil
		return nil
	}
	out := make([]map[string]any, len(dests))
	for i, d := range dests {
		raw, err := json.Marshal(d)
		if err != nil {
			return fmt.Errorf("destinations[%d]: %w", i, err)
		}
		if err := json.Unmarshal(raw, &out[i]); err != nil {
			return fmt.Errorf("destinations[%d]: %w", i, err)
		}
	}
	v.Destinations = out
	return nil
}

// Validate checks schema constraints on [FulfillmentMethod], including
// dependentRequired (non-empty destinations requires type) and nested groups.
func (v *FulfillmentMethod) Validate() error {
	if v == nil {
		return errors.New("FulfillmentMethod: nil value")
	}
	var errs []error
	if len(v.Destinations) > 0 && v.Type == "" {
		errs = append(errs, errors.New("type: required when destinations are present"))
	}
	dests, dErr := v.TypedDestinations()
	if dErr != nil {
		errs = append(errs, dErr)
	} else {
		for i := range dests {
			if err := dests[i].Validate(); err != nil {
				errs = append(errs, fmt.Errorf("destinations[%d]: %w", i, err))
			}
		}
	}
	for i := range v.Groups {
		if err := v.Groups[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("groups[%d]: %w", i, err))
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

// FulfillmentMethodGroup models a package group within a structured
// [FulfillmentMethod].
type FulfillmentMethodGroup struct {
	ID               string                     `json:"id,omitzero"`
	LineItemIDs      []string                   `json:"line_item_ids,omitzero"`
	SelectedOptionID string                     `json:"selected_option_id,omitzero"`
	Options          []FulfillmentMethodOption  `json:"options,omitzero"`
	Extensions       map[string]json.RawMessage `json:"-"`
}

var fulfillmentMethodGroupKnownKeys = map[string]struct{}{
	"id":                 {},
	"line_item_ids":      {},
	"selected_option_id": {},
	"options":            {},
}

type fulfillmentMethodGroupAlias FulfillmentMethodGroup

type fulfillmentMethodGroupUnmarshal struct {
	fulfillmentMethodGroupAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v FulfillmentMethodGroup) MarshalJSON() ([]byte, error) {
	type alias FulfillmentMethodGroup
	return marshalWithExtensions(alias(v), v.Extensions, fulfillmentMethodGroupKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *FulfillmentMethodGroup) UnmarshalJSON(data []byte) error {
	var a fulfillmentMethodGroupUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMethodGroup(a.fulfillmentMethodGroupAlias)
	v.Extensions = a.Extensions
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom while preserving Extensions.
func (v *FulfillmentMethodGroup) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a fulfillmentMethodGroupUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMethodGroup(a.fulfillmentMethodGroupAlias)
	v.Extensions = a.Extensions
	return nil
}

// Validate checks schema constraints on [FulfillmentMethodGroup].
func (v *FulfillmentMethodGroup) Validate() error {
	if v == nil {
		return errors.New("FulfillmentMethodGroup: nil value")
	}
	var errs []error
	for i := range v.Options {
		if err := v.Options[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("options[%d]: %w", i, err))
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

// FulfillmentMethodOption models a selectable fulfillment option inside a
// structured [FulfillmentMethodGroup].
type FulfillmentMethodOption struct {
	ID                      string                     `json:"id,omitzero"`
	Title                   string                     `json:"title,omitzero"`
	Description             string                     `json:"description,omitzero"`
	Carrier                 string                     `json:"carrier,omitzero"`
	EarliestFulfillmentTime string                     `json:"earliest_fulfillment_time,omitzero"`
	LatestFulfillmentTime   string                     `json:"latest_fulfillment_time,omitzero"`
	Totals                  []Total                    `json:"totals,omitzero"`
	Extensions              map[string]json.RawMessage `json:"-"`
}

var fulfillmentMethodOptionKnownKeys = map[string]struct{}{
	"id":                        {},
	"title":                     {},
	"description":               {},
	"carrier":                   {},
	"earliest_fulfillment_time": {},
	"latest_fulfillment_time":   {},
	"totals":                    {},
}

type fulfillmentMethodOptionAlias FulfillmentMethodOption

type fulfillmentMethodOptionUnmarshal struct {
	fulfillmentMethodOptionAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v FulfillmentMethodOption) MarshalJSON() ([]byte, error) {
	type alias FulfillmentMethodOption
	return marshalWithExtensions(alias(v), v.Extensions, fulfillmentMethodOptionKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *FulfillmentMethodOption) UnmarshalJSON(data []byte) error {
	var a fulfillmentMethodOptionUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMethodOption(a.fulfillmentMethodOptionAlias)
	v.Extensions = a.Extensions
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom while preserving Extensions.
func (v *FulfillmentMethodOption) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a fulfillmentMethodOptionUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMethodOption(a.fulfillmentMethodOptionAlias)
	v.Extensions = a.Extensions
	return nil
}

// Validate checks schema constraints on [FulfillmentMethodOption].
func (v *FulfillmentMethodOption) Validate() error {
	if v == nil {
		return errors.New("FulfillmentMethodOption: nil value")
	}
	var errs []error
	if v.EarliestFulfillmentTime != "" {
		if err := validateStringFormat("earliest_fulfillment_time", "date-time", v.EarliestFulfillmentTime); err != nil {
			errs = append(errs, err)
		}
	}
	if v.LatestFulfillmentTime != "" {
		if err := validateStringFormat("latest_fulfillment_time", "date-time", v.LatestFulfillmentTime); err != nil {
			errs = append(errs, err)
		}
	}
	for i := range v.Totals {
		if err := v.Totals[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("totals[%d]: %w", i, err))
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

// Validate checks schema constraints on [Fulfillment]. When structured
// fulfillment.methods[] objects are present, each object is validated with open
// method type semantics; otherwise flat string Methods validate against the
// canonical shipping/pickup/digital set.
func (v *Fulfillment) Validate() error {
	if v == nil {
		return errors.New("Fulfillment: nil value")
	}
	var errs []error
	methods, hasStructured, sErr := v.StructuredMethods()
	switch {
	case sErr != nil:
		errs = append(errs, sErr)
	case hasStructured:
		for i := range methods {
			if err := methods[i].Validate(); err != nil {
				errs = append(errs, fmt.Errorf("methods[%d]: %w", i, err))
			}
		}
	default:
		for i, elem := range v.Methods {
			switch elem {
			case "shipping", "pickup", "digital":
			default:
				errs = append(errs, fmt.Errorf("methods[%d]: invalid enum value %q", i, elem))
			}
		}
	}
	for i := range v.Options {
		if err := v.Options[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("options[%d]: %w", i, err))
		}
	}
	if v.Destination != nil {
		if err := v.Destination.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("destination: %w", err))
		}
	}
	if v.TimeWindow != nil {
		if err := v.TimeWindow.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("time_window: %w", err))
		}
	}
	for i := range v.Groups {
		if err := v.Groups[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("groups[%d]: %w", i, err))
		}
	}
	for i := range v.AvailableMethods {
		if err := v.AvailableMethods[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("available_methods[%d]: %w", i, err))
		}
	}
	if len(v.Extensions) > 0 {
		filtered := v.Extensions
		if hasStructured {
			filtered = make(map[string]json.RawMessage, len(v.Extensions))
			for k, val := range v.Extensions {
				if k == "methods" {
					continue
				}
				filtered[k] = val
			}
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

// ToStructuredMethods converts flat or structured [Fulfillment] data into a
// slice of canonical UCP 2026-08-25 [FulfillmentMethod] entries.
func (v *Fulfillment) ToStructuredMethods(defaultLineItemIDs []string) []FulfillmentMethod {
	if v == nil {
		return nil
	}
	if methods, ok, err := v.StructuredMethods(); err == nil && ok && len(methods) > 0 {
		return methods
	}
	makeDest := func(addr *PostalAddress, locID, destID string) (string, []map[string]any) {
		if addr != nil {
			d := map[string]any{
				"id":              destID,
				"type":            DestinationTypeShippingAddress,
				"address_country": addr.Country,
			}
			if addr.StreetAddress != "" {
				d["street_address"] = addr.StreetAddress
			}
			if addr.Locality != "" {
				d["address_locality"] = addr.Locality
			}
			if addr.Region != "" {
				d["address_region"] = addr.Region
			}
			if addr.PostalCode != "" {
				d["postal_code"] = addr.PostalCode
			}
			return destID, []map[string]any{d}
		}
		if locID != "" {
			return locID, []map[string]any{{
				"id":   locID,
				"type": DestinationTypeBusinessLocation,
			}}
		}
		return "", nil
	}
	convertOpts := func(opts []FulfillmentOption) []FulfillmentMethodOption {
		if len(opts) == 0 {
			return nil
		}
		out := make([]FulfillmentMethodOption, len(opts))
		for i, o := range opts {
			out[i] = FulfillmentMethodOption{
				ID:          o.ID,
				Title:       o.Title,
				Description: o.Description,
				Totals:      []Total{{Type: "total", Amount: o.Cost.Amount}},
			}
		}
		return out
	}

	if len(v.Groups) > 0 {
		out := make([]FulfillmentMethod, len(v.Groups))
		for i, g := range v.Groups {
			mType := g.Method
			if mType == "" {
				if i < len(v.Methods) && v.Methods[i] != "" {
					mType = v.Methods[i]
				} else {
					mType = "shipping"
				}
			}
			addr := g.Destination
			if addr == nil {
				addr = v.Destination
			}
			locID := g.LocationID
			if locID == "" {
				locID = v.LocationID
			}
			selDestID, dests := makeDest(addr, locID, fmt.Sprintf("dest_%d", i+1))
			lineIDs := slices.Clone(g.LineItemIDs)
			if len(lineIDs) == 0 {
				lineIDs = slices.Clone(defaultLineItemIDs)
			}
			out[i] = FulfillmentMethod{
				ID:                    fmt.Sprintf("method_%d", i+1),
				Type:                  mType,
				LineItemIDs:           lineIDs,
				Destinations:          dests,
				SelectedDestinationID: selDestID,
				Groups: []FulfillmentMethodGroup{{
					ID:               g.ID,
					LineItemIDs:      slices.Clone(lineIDs),
					SelectedOptionID: g.SelectedOptionID,
					Options:          convertOpts(g.Options),
				}},
			}
		}
		return out
	}

	methodTypes := v.Methods
	if len(methodTypes) == 0 {
		methodTypes = []string{"shipping"}
	}
	selDestID, dests := makeDest(v.Destination, v.LocationID, "dest_1")
	out := make([]FulfillmentMethod, len(methodTypes))
	for i, mt := range methodTypes {
		lineIDs := slices.Clone(defaultLineItemIDs)
		m := FulfillmentMethod{
			ID:          fmt.Sprintf("method_%d", i+1),
			Type:        mt,
			LineItemIDs: lineIDs,
		}
		if i == 0 {
			m.Destinations = dests
			m.SelectedDestinationID = selDestID
			if len(v.Options) > 0 || v.SelectedOptionID != "" {
				m.Groups = []FulfillmentMethodGroup{{
					ID:               "group_1",
					LineItemIDs:      slices.Clone(lineIDs),
					SelectedOptionID: v.SelectedOptionID,
					Options:          convertOpts(v.Options),
				}}
			}
		}
		out[i] = m
	}
	return out
}

func decodeFulfillmentFilters(filters map[string]any) (*FulfillmentDestinationFilter, []string, error) {
	if len(filters) == 0 {
		return nil, nil, nil
	}
	var dest *FulfillmentDestinationFilter
	if rawDest, ok := filters["fulfills_to"]; ok && rawDest != nil {
		b, err := json.Marshal(rawDest)
		if err != nil {
			return nil, nil, fmt.Errorf("schema: encoding filters.fulfills_to: %w", err)
		}
		var f FulfillmentDestinationFilter
		if err := jsonv2.Unmarshal(b, &f, unmarshalV2Options); err != nil {
			return nil, nil, fmt.Errorf("schema: decoding filters.fulfills_to: %w", err)
		}
		if err := f.Validate(); err != nil {
			return nil, nil, fmt.Errorf("schema: invalid filters.fulfills_to: %w", err)
		}
		dest = &f
	}
	var methods []string
	if rawMethods, ok := filters["methods"]; ok && rawMethods != nil {
		b, err := json.Marshal(rawMethods)
		if err != nil {
			return nil, nil, fmt.Errorf("schema: encoding filters.methods: %w", err)
		}
		if err := jsonv2.Unmarshal(b, &methods, unmarshalV2Options); err != nil {
			return nil, nil, fmt.Errorf("schema: decoding filters.methods: %w", err)
		}
	}
	return dest, methods, nil
}

func setFulfillmentFilters(filters *map[string]any, dest *FulfillmentDestinationFilter, methods []string) error {
	if dest == nil && len(methods) == 0 {
		if *filters != nil {
			delete(*filters, "fulfills_to")
			delete(*filters, "methods")
		}
		return nil
	}
	if *filters == nil {
		*filters = make(map[string]any, 2)
	}
	if dest != nil {
		if err := dest.Validate(); err != nil {
			return err
		}
		b, err := json.Marshal(dest)
		if err != nil {
			return err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		(*filters)["fulfills_to"] = m
	} else {
		delete(*filters, "fulfills_to")
	}
	if len(methods) > 0 {
		(*filters)["methods"] = slices.Clone(methods)
	} else {
		delete(*filters, "methods")
	}
	return nil
}

// FulfillmentFilters extracts typed fulfills_to and methods fulfillment filters.
func (r *CatalogSearchRequest) FulfillmentFilters() (*FulfillmentDestinationFilter, []string, error) {
	if r == nil {
		return nil, nil, nil
	}
	return decodeFulfillmentFilters(r.Filters)
}

// SetFulfillmentFilters sets or clears fulfills_to and methods fulfillment filters.
func (r *CatalogSearchRequest) SetFulfillmentFilters(dest *FulfillmentDestinationFilter, methods []string) error {
	if r == nil {
		return nil
	}
	return setFulfillmentFilters(&r.Filters, dest, methods)
}

// FulfillmentFilters extracts typed fulfills_to and methods fulfillment filters.
func (r *CatalogLookupRequest) FulfillmentFilters() (*FulfillmentDestinationFilter, []string, error) {
	if r == nil {
		return nil, nil, nil
	}
	return decodeFulfillmentFilters(r.Filters)
}

// SetFulfillmentFilters sets or clears fulfills_to and methods fulfillment filters.
func (r *CatalogLookupRequest) SetFulfillmentFilters(dest *FulfillmentDestinationFilter, methods []string) error {
	if r == nil {
		return nil
	}
	return setFulfillmentFilters(&r.Filters, dest, methods)
}

// FulfillmentFilters extracts typed fulfills_to and methods fulfillment filters.
func (r *GetProductRequest) FulfillmentFilters() (*FulfillmentDestinationFilter, []string, error) {
	if r == nil {
		return nil, nil, nil
	}
	return decodeFulfillmentFilters(r.Filters)
}

// SetFulfillmentFilters sets or clears fulfills_to and methods fulfillment filters.
func (r *GetProductRequest) SetFulfillmentFilters(dest *FulfillmentDestinationFilter, methods []string) error {
	if r == nil {
		return nil
	}
	return setFulfillmentFilters(&r.Filters, dest, methods)
}
