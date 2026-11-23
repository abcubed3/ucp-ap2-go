package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Standard UCP 2026-08-25 capability and extension identifiers.
const (
	CapabilityCheckoutID  = "dev.ucp.shopping.checkout"
	CapabilityCartID      = "dev.ucp.shopping.cart"
	CapabilityCatalogID   = "dev.ucp.shopping.catalog"
	CapabilityLocationID  = "dev.ucp.common.location"
	CapabilityOrderID     = "dev.ucp.shopping.order"
	DiscountExtensionID   = "dev.ucp.shopping.discount"
	LoyaltyExtensionID    = "dev.ucp.common.loyalty"
	AP2MandateExtensionID = "dev.ucp.common.payment.ap2_mandate"
)

// Error implements the error interface for RecoverableError without exposing buyer PII
// (only structured code and severity are included; callers should format sanitized messages explicitly).
func (e *RecoverableError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("ucp recoverable error [%s] (%s)", e.Code, e.Severity)
}

func marshalWithExtensions(base any, ext map[string]json.RawMessage, knownKeys map[string]struct{}) ([]byte, error) {
	baseBytes, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	if len(ext) == 0 {
		return baseBytes, nil
	}

	// Collect non-known, non-empty extension keys in deterministic sorted order.
	keys := make([]string, 0, len(ext))
	extraLen := 0
	for k, v := range ext {
		if _, isKnown := knownKeys[k]; isKnown {
			continue
		}
		trimmedVal := bytes.TrimSpace(v)
		if len(trimmedVal) == 0 {
			continue
		}
		if !json.Valid(trimmedVal) {
			return nil, fmt.Errorf("schema: invalid JSON in extension %q", k)
		}
		keys = append(keys, k)
		extraLen += len(k) + len(trimmedVal) + 4
	}
	if len(keys) == 0 {
		return baseBytes, nil
	}
	slices.Sort(keys)

	trimmedBase := bytes.TrimSpace(baseBytes)
	if len(trimmedBase) < 2 || trimmedBase[0] != '{' || trimmedBase[len(trimmedBase)-1] != '}' {
		return nil, fmt.Errorf("schema: base marshaled value is not a JSON object")
	}

	var buf bytes.Buffer
	buf.Grow(len(trimmedBase) + extraLen)
	buf.Write(trimmedBase[:len(trimmedBase)-1])
	needComma := len(trimmedBase) > 2
	for _, k := range keys {
		if needComma {
			buf.WriteByte(',')
		}
		needComma = true
		keyJSON, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		buf.Write(keyJSON)
		buf.WriteByte(':')
		buf.Write(bytes.TrimSpace(ext[k]))
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func unmarshalWithExtensions(data []byte, dst any, knownKeys map[string]struct{}, ext *map[string]json.RawMessage) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	var extra map[string]json.RawMessage
	for k, v := range all {
		if _, isKnown := knownKeys[k]; isKnown {
			continue
		}
		if extra == nil {
			extra = make(map[string]json.RawMessage)
		}
		extra[k] = bytes.Clone(v)
	}
	*ext = extra
	return nil
}

// DecodeExtension unmarshals a named extension payload from ext into out.
func DecodeExtension(ext map[string]json.RawMessage, key string, out any) (bool, error) {
	raw, ok := ext[key]
	if !ok || len(bytes.TrimSpace(raw)) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return true, fmt.Errorf("decoding extension %q: %w", key, err)
	}
	return true, nil
}

// EncodeExtension marshals val into ext under key, initializing the map if needed.
func EncodeExtension(ext *map[string]json.RawMessage, key string, val any) error {
	if val == nil {
		if *ext != nil {
			delete(*ext, key)
		}
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("encoding extension %q: %w", key, err)
	}
	if *ext == nil {
		*ext = make(map[string]json.RawMessage)
	}
	(*ext)[key] = raw
	return nil
}

// CloneExtensions returns a deep copy of an extension map.
func CloneExtensions(ext map[string]json.RawMessage) map[string]json.RawMessage {
	if len(ext) == 0 {
		return nil
	}
	out := maps.Clone(ext)
	for k, v := range out {
		out[k] = bytes.Clone(v)
	}
	return out
}

func validateKnownExtensions(ext map[string]json.RawMessage) error {
	if len(ext) == 0 {
		return nil
	}
	var errs []error
	if rawDisc, ok := ext[DiscountExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawDisc)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", DiscountExtensionID))
			} else {
				var d DiscountsExtension
				if err := json.Unmarshal(trimmed, &d); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", DiscountExtensionID, err))
				} else if err := d.Validate(); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", DiscountExtensionID, err))
				}
			}
		}
	}
	if rawLoy, ok := ext[LoyaltyExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawLoy)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", LoyaltyExtensionID))
			} else {
				var l LoyaltyExtension
				if err := json.Unmarshal(trimmed, &l); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", LoyaltyExtensionID, err))
				} else if err := l.Validate(); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", LoyaltyExtensionID, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

func resolveDiscounts(typed *DiscountsExtension, ext map[string]json.RawMessage) (*DiscountsExtension, bool, error) {
	if typed != nil {
		return typed, true, nil
	}
	var d DiscountsExtension
	ok, err := DecodeExtension(ext, DiscountExtensionID, &d)
	if !ok || err != nil {
		return nil, ok, err
	}
	return &d, true, nil
}

func resolveLoyalty(typed *LoyaltyExtension, ext map[string]json.RawMessage) (*LoyaltyExtension, bool, error) {
	if typed != nil {
		return typed, true, nil
	}
	var l LoyaltyExtension
	ok, err := DecodeExtension(ext, LoyaltyExtensionID, &l)
	if !ok || err != nil {
		return nil, ok, err
	}
	return &l, true, nil
}

// DiscountsExtension returns the typed Discounts extension block if present.
func (c *Cart) DiscountsExtension() (*DiscountsExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveDiscounts(c.Discounts, c.Extensions)
}

// SetDiscountsExtension attaches a typed Discounts extension block.
func (c *Cart) SetDiscountsExtension(d *DiscountsExtension) {
	c.Discounts = d
	if c.Extensions != nil {
		delete(c.Extensions, DiscountExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (c *Cart) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveLoyalty(c.Loyalty, c.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (c *Cart) SetLoyaltyExtension(l *LoyaltyExtension) {
	c.Loyalty = l
	if c.Extensions != nil {
		delete(c.Extensions, LoyaltyExtensionID)
	}
}

// DiscountsExtension returns the typed Discounts extension block if present.
func (c *Checkout) DiscountsExtension() (*DiscountsExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveDiscounts(c.Discounts, c.Extensions)
}

// SetDiscountsExtension attaches a typed Discounts extension block.
func (c *Checkout) SetDiscountsExtension(d *DiscountsExtension) {
	c.Discounts = d
	if c.Extensions != nil {
		delete(c.Extensions, DiscountExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (c *Checkout) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveLoyalty(c.Loyalty, c.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (c *Checkout) SetLoyaltyExtension(l *LoyaltyExtension) {
	c.Loyalty = l
	if c.Extensions != nil {
		delete(c.Extensions, LoyaltyExtensionID)
	}
}

// DiscountsExtension returns the typed Discounts extension block if present.
func (o *Order) DiscountsExtension() (*DiscountsExtension, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return resolveDiscounts(o.Discounts, o.Extensions)
}

// SetDiscountsExtension attaches a typed Discounts extension block.
func (o *Order) SetDiscountsExtension(d *DiscountsExtension) {
	o.Discounts = d
	if o.Extensions != nil {
		delete(o.Extensions, DiscountExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (o *Order) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return resolveLoyalty(o.Loyalty, o.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (o *Order) SetLoyaltyExtension(l *LoyaltyExtension) {
	o.Loyalty = l
	if o.Extensions != nil {
		delete(o.Extensions, LoyaltyExtensionID)
	}
}

// DiscountsExtension returns the typed Discounts extension block if present.
func (r *CreateCheckoutRequest) DiscountsExtension() (*DiscountsExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveDiscounts(r.Discounts, r.Extensions)
}

// SetDiscountsExtension attaches a typed Discounts extension block.
func (r *CreateCheckoutRequest) SetDiscountsExtension(d *DiscountsExtension) {
	r.Discounts = d
	if r.Extensions != nil {
		delete(r.Extensions, DiscountExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (r *CreateCheckoutRequest) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveLoyalty(r.Loyalty, r.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (r *CreateCheckoutRequest) SetLoyaltyExtension(l *LoyaltyExtension) {
	r.Loyalty = l
	if r.Extensions != nil {
		delete(r.Extensions, LoyaltyExtensionID)
	}
}
