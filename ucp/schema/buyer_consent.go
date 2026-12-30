package schema

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// NewBuyerConsent constructs a canonical UCP 2026-08-25 [BuyerConsentExtension]
// keyed by reverse-DNS purpose identifiers.
func NewBuyerConsent(purposes map[string]ConsentEntry) (*BuyerConsentExtension, error) {
	bc := &BuyerConsentExtension{}
	if err := bc.SetPurposes(purposes); err != nil {
		return nil, err
	}
	return bc, nil
}

func (v *BuyerConsentExtension) hasFlatFields() bool {
	return v.Source != "" || v.Description != "" || len(v.Links) > 0 || len(v.Segments) > 0 || len(v.Entries) > 0 || v.UpdatedAt != ""
}

func (v *BuyerConsentExtension) hasPurposeMapKey() bool {
	for k := range v.Extensions {
		if IsValidReverseDomainName(k) {
			return true
		}
	}
	return false
}

func (v *BuyerConsentExtension) isPurposeMapMode() bool {
	return !v.hasFlatFields() && v.hasPurposeMapKey()
}

// MarshalJSON implements json.Marshaler for [BuyerConsentExtension]. When v
// represents a canonical UCP 2026-08-25 reverse-DNS purpose map (no flat fields
// set and at least one reverse-DNS key in Extensions), only the map entries are
// emitted so no spurious top-level "granted": false field appears on the wire.
func (v BuyerConsentExtension) MarshalJSON() ([]byte, error) {
	if v.isPurposeMapMode() {
		return marshalSortedRawMap(v.Extensions)
	}
	type alias BuyerConsentExtension
	return marshalWithExtensions(alias(v), v.Extensions, buyerConsentExtensionKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler for [BuyerConsentExtension] while
// preserving strict duplicate-key rejection.
func (v *BuyerConsentExtension) UnmarshalJSON(data []byte) error {
	var a buyerConsentExtensionUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = BuyerConsentExtension(a.buyerConsentExtensionAlias)
	v.Extensions = a.Extensions
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom for
// [BuyerConsentExtension] while preserving strict duplicate-key rejection.
func (v *BuyerConsentExtension) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a buyerConsentExtensionUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = BuyerConsentExtension(a.buyerConsentExtensionAlias)
	v.Extensions = a.Extensions
	return nil
}

// Purposes returns the decoded canonical UCP 2026-08-25 reverse-DNS purpose map
// entries stored on v. The boolean reports whether v carries any purpose-map entries.
func (v *BuyerConsentExtension) Purposes() (map[string]ConsentEntry, bool, error) {
	if v == nil || len(v.Extensions) == 0 {
		return nil, false, nil
	}
	var out map[string]ConsentEntry
	for _, k := range slices.Sorted(maps.Keys(v.Extensions)) {
		if !IsValidReverseDomainName(k) {
			continue
		}
		var entry ConsentEntry
		if err := jsonv2.Unmarshal(v.Extensions[k], &entry, unmarshalV2Options); err != nil {
			return nil, true, fmt.Errorf("buyer_consent[%q]: %w", k, err)
		}
		if out == nil {
			out = make(map[string]ConsentEntry, len(v.Extensions))
		}
		out[k] = entry
	}
	if len(out) == 0 {
		return nil, false, nil
	}
	return out, true, nil
}

// SetPurposes replaces v with a canonical UCP 2026-08-25 reverse-DNS purpose map.
func (v *BuyerConsentExtension) SetPurposes(purposes map[string]ConsentEntry) error {
	if v == nil {
		return errors.New("BuyerConsentExtension: nil receiver")
	}
	if len(purposes) == 0 {
		for k := range v.Extensions {
			if IsValidReverseDomainName(k) {
				delete(v.Extensions, k)
			}
		}
		if len(v.Extensions) == 0 {
			v.Extensions = nil
		}
		return nil
	}
	ext := make(map[string]json.RawMessage, len(purposes))
	for _, k := range slices.Sorted(maps.Keys(purposes)) {
		if !IsValidReverseDomainName(k) {
			return fmt.Errorf("buyer_consent: invalid reverse-DNS purpose key %q", k)
		}
		entry := purposes[k]
		if err := entry.Validate(); err != nil {
			return fmt.Errorf("buyer_consent[%q]: %w", k, err)
		}
		raw, err := json.Marshal(entry)
		if err != nil {
			return fmt.Errorf("buyer_consent[%q]: %w", k, err)
		}
		ext[k] = raw
	}
	v.Granted = false
	v.Source = ""
	v.Description = ""
	v.Links = nil
	v.Segments = nil
	v.Entries = nil
	v.UpdatedAt = ""
	v.Extensions = ext
	return nil
}

// Purpose returns the decoded [ConsentEntry] for a single reverse-DNS purpose key.
func (v *BuyerConsentExtension) Purpose(id string) (ConsentEntry, bool, error) {
	if v == nil || v.Extensions == nil {
		return ConsentEntry{}, false, nil
	}
	raw, ok := v.Extensions[id]
	if !ok || len(raw) == 0 {
		return ConsentEntry{}, false, nil
	}
	var entry ConsentEntry
	if err := jsonv2.Unmarshal(raw, &entry, unmarshalV2Options); err != nil {
		return ConsentEntry{}, true, fmt.Errorf("buyer_consent[%q]: %w", id, err)
	}
	return entry, true, nil
}

// IsGranted resolves the effective consent state for purposeID (and optional
// segmentID) using UCP 2026-08-25 segment-overrides-parent semantics. When
// v uses the legacy flat shape, it falls back to flat Segments / top-level Granted.
func (v *BuyerConsentExtension) IsGranted(purposeID string, segmentID ...string) (granted bool, found bool) {
	if v == nil {
		return false, false
	}
	var seg string
	if len(segmentID) > 0 {
		seg = segmentID[0]
	}
	if entry, ok, err := v.Purpose(purposeID); err == nil && ok {
		if seg != "" && entry.Segments != nil {
			if st, hasSeg := entry.Segments[seg]; hasSeg {
				return st.Granted, true
			}
		}
		return entry.Granted, true
	}
	if seg != "" && v.Segments != nil {
		if st, hasSeg := v.Segments[seg]; hasSeg {
			return st.Granted, true
		}
	}
	if v.hasFlatFields() {
		return v.Granted, true
	}
	return false, false
}

// Validate checks schema constraints on v for both canonical UCP 2026-08-25
// reverse-DNS purpose maps and legacy flat consent objects. Per upstream
// ucp_request annotations, description is optional on requests; use
// [BuyerConsentExtension.ValidateResponse] to enforce response-required fields.
func (v *BuyerConsentExtension) Validate() error {
	return v.validate(false)
}

// ValidateResponse checks all schema constraints including response-required
// description fields on purposes/entries and source on segments.
func (v *BuyerConsentExtension) ValidateResponse() error {
	return v.validate(true)
}

func (v *BuyerConsentExtension) validate(requireResponseFields bool) error {
	if v == nil {
		return errors.New("BuyerConsentExtension: nil value")
	}
	if v.isPurposeMapMode() {
		var errs []error
		for _, k := range slices.Sorted(maps.Keys(v.Extensions)) {
			if !IsValidReverseDomainName(k) {
				errs = append(errs, fmt.Errorf("buyer_consent: invalid reverse-DNS purpose key %q", k))
				continue
			}
			var entry ConsentEntry
			if err := jsonv2.Unmarshal(v.Extensions[k], &entry, unmarshalV2Options); err != nil {
				errs = append(errs, fmt.Errorf("buyer_consent[%q]: %w", k, err))
				continue
			}
			if err := entry.Validate(); err != nil {
				errs = append(errs, fmt.Errorf("buyer_consent[%q]: %w", k, err))
			}
			if requireResponseFields && entry.Description == "" {
				errs = append(errs, fmt.Errorf("buyer_consent[%q].description: required in response", k))
			}
			for _, sk := range slices.Sorted(maps.Keys(entry.Segments)) {
				if !IsValidReverseDomainName(sk) {
					errs = append(errs, fmt.Errorf("buyer_consent[%q].segments[%q]: invalid reverse-DNS key", k, sk))
				}
				if requireResponseFields {
					seg := entry.Segments[sk]
					if seg.Source == "" {
						errs = append(errs, fmt.Errorf("buyer_consent[%q].segments[%q].source: required in response", k, sk))
					}
					if seg.Description == "" {
						errs = append(errs, fmt.Errorf("buyer_consent[%q].segments[%q].description: required in response", k, sk))
					}
				}
			}
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		return nil
	}

	var errs []error
	if v.Source == "" {
		errs = append(errs, errors.New("source: required"))
	} else {
		switch v.Source {
		case "business", "platform":
		default:
			errs = append(errs, fmt.Errorf("source: invalid enum value %q", v.Source))
		}
	}
	if requireResponseFields && v.Description == "" {
		errs = append(errs, errors.New("description: required in response"))
	}
	for i := range v.Links {
		if err := v.Links[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("links[%d]: %w", i, err))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(v.Segments)) {
		elem := v.Segments[k]
		if err := elem.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("segments[%q]: %w", k, err))
		}
		if requireResponseFields && elem.Source == "" {
			errs = append(errs, fmt.Errorf("segments[%q].source: required in response", k))
		}
	}
	for i := range v.Entries {
		if err := v.Entries[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("entries[%d]: %w", i, err))
		}
		if requireResponseFields && v.Entries[i].Description == "" {
			errs = append(errs, fmt.Errorf("entries[%d].description: required in response", i))
		}
	}
	if v.UpdatedAt != "" {
		if err := validateStringFormat("updated_at", "date-time", v.UpdatedAt); err != nil {
			errs = append(errs, err)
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

func marshalSortedRawMap(m map[string]json.RawMessage) ([]byte, error) {
	keys := slices.Sorted(maps.Keys(m))
	buf := make([]byte, 0, len(keys)*64+2)
	buf = append(buf, '{')
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		var err error
		buf, err = jsontext.AppendQuote(buf, k)
		if err != nil {
			return nil, err
		}
		buf = append(buf, ':')
		raw := m[k]
		if len(raw) == 0 {
			buf = append(buf, "null"...)
		} else {
			buf = append(buf, raw...)
		}
	}
	buf = append(buf, '}')
	return buf, nil
}
