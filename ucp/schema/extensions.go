package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
)

// Standard UCP 2026-08-25 capability and extension identifiers.
const (
	CapabilityCheckoutID      = "dev.ucp.shopping.checkout"
	CapabilityCartID          = "dev.ucp.shopping.cart"
	CapabilityCatalogSearchID = "dev.ucp.shopping.catalog.search"
	CapabilityCatalogLookupID = "dev.ucp.shopping.catalog.lookup"
	CapabilityCatalogFeedID   = "dev.ucp.shopping.catalog.feed"
	// CapabilityCatalogID is the legacy umbrella catalog capability identifier
	// retained for backward compatibility; prefer [CapabilityCatalogSearchID],
	// [CapabilityCatalogLookupID], and [CapabilityCatalogFeedID].
	CapabilityCatalogID         = "dev.ucp.shopping.catalog"
	CapabilityLocationID        = "dev.ucp.common.location"
	CapabilityLocationSearchID  = "dev.ucp.common.location.search"
	CapabilityLocationLookupID  = "dev.ucp.common.location.lookup"
	CapabilityAskID             = "dev.ucp.common.ask"
	CapabilityPermalinkID       = "dev.ucp.shopping.permalink"
	CapabilityOrderID           = "dev.ucp.shopping.order"
	CapabilityIdentityLinkingID = "dev.ucp.common.identity_linking"
	DiscountExtensionID         = "dev.ucp.shopping.discount"
	LoyaltyExtensionID          = "dev.ucp.common.loyalty"
	AP2MandateExtensionID       = "dev.ucp.common.payment.ap2_mandate"
)

// TrustedIdentityProvider describes a trusted identity provider declared under
// dev.ucp.common.identity_linking capability config.providers for Accelerated
// IdP OAuth Identity Chaining.
type TrustedIdentityProvider struct {
	Issuer          string   `json:"issuer"`
	JWKSURI         string   `json:"jwks_uri,omitzero"`
	TokenEndpoint   string   `json:"token_endpoint,omitzero"`
	GrantTypes      []string `json:"grant_types,omitzero"`
	ScopesSupported []string `json:"scopes_supported,omitzero"`
}

// IdentityLinkingConfig models the capability config object for
// dev.ucp.common.identity_linking in a /.well-known/ucp profile.
type IdentityLinkingConfig struct {
	AuthorizationServer string                    `json:"authorization_server,omitzero"`
	Providers           []TrustedIdentityProvider `json:"providers,omitzero"`
	ScopesSupported     []string                  `json:"scopes_supported,omitzero"`
}

// ParseIdentityLinkingConfig decodes the config payload of a
// dev.ucp.common.identity_linking [CapabilityEntry].
func ParseIdentityLinkingConfig(entry CapabilityEntry) (*IdentityLinkingConfig, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &IdentityLinkingConfig{}, nil
	}
	var cfg IdentityLinkingConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("schema: decoding %s config: %w", CapabilityIdentityLinkingID, err)
	}
	return &cfg, nil
}

// Standard UCP 2026-08-25 message presentation hints.
const (
	MessagePresentationInline     = "inline"
	MessagePresentationDisclosure = "disclosure"
)

// Message is an alias for [CheckoutMessage], matching UCP's shared message primitive.
type Message = CheckoutMessage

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

var unmarshalV2Options = jsonv2.JoinOptions(
	jsontext.AllowDuplicateNames(true),
	jsonv2.MatchCaseInsensitiveNames(true),
)

func unmarshalWithExtensions(data []byte, dst any, ext *map[string]json.RawMessage) (bool, error) {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return false, nil
	}
	if err := jsonv2.Unmarshal(data, dst, unmarshalV2Options); err != nil {
		return false, err
	}
	*ext = normalizeExtensions(*ext)
	return true, nil
}

func unmarshalWithExtensionsFrom(dec *jsontext.Decoder, dst any, ext *map[string]json.RawMessage) (bool, error) {
	if dec.PeekKind() == 'n' {
		if err := dec.SkipValue(); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := jsonv2.UnmarshalDecode(dec, dst, unmarshalV2Options); err != nil {
		return false, err
	}
	*ext = normalizeExtensions(*ext)
	return true, nil
}

func normalizeExtensions(ext map[string]json.RawMessage) map[string]json.RawMessage {
	if len(ext) == 0 {
		return nil
	}
	for k, v := range ext {
		ext[k] = bytes.Clone(v)
	}
	return ext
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

// ParseTopLevelEnvelope performs a shallow JSON object parse of raw, returning
// top-level keys mapped to their raw JSON bytes without decoding nested values.
func ParseTopLevelEnvelope(raw []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
	}
	if env == nil {
		return nil, errors.New("schema: expected top-level JSON object")
	}
	return env, nil
}

// SpliceTopLevelFields applies top-level field removals and updates onto the
// JSON object in raw while preserving the exact raw bytes of untouched fields.
func SpliceTopLevelFields(raw []byte, updates map[string]json.RawMessage, removals ...string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}

	type kv struct {
		key string
		val json.RawMessage
	}
	entries := make([]kv, 0, 16)
	indexByKey := make(map[string]int, 16)

	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("schema: reading JSON object key: %w", err)
		}
		key, ok := kt.(string)
		if !ok {
			return nil, errors.New("schema: expected string JSON object key")
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("schema: reading JSON value for %q: %w", key, err)
		}
		trimmedVal := bytes.TrimSpace(val)
		if idx, exists := indexByKey[key]; exists {
			entries[idx].val = trimmedVal
		} else {
			indexByKey[key] = len(entries)
			entries = append(entries, kv{key: key, val: trimmedVal})
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("schema: closing JSON object: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("schema: trailing JSON data after object")
	}

	if len(updates) == 0 && len(removals) == 0 {
		return bytes.Clone(raw), nil
	}

	validatedUpdates := make(map[string]json.RawMessage, len(updates))
	for k, v := range updates {
		tv := bytes.TrimSpace(v)
		if len(tv) == 0 || !json.Valid(tv) {
			return nil, fmt.Errorf("schema: invalid JSON for top-level field %q", k)
		}
		validatedUpdates[k] = tv
	}

	removeSet := make(map[string]struct{}, len(removals))
	for _, r := range removals {
		removeSet[r] = struct{}{}
	}

	kept := make([]kv, 0, len(entries)+len(validatedUpdates))
	seen := make(map[string]bool, len(entries)+len(validatedUpdates))
	for _, entry := range entries {
		if newVal, hasUpdate := validatedUpdates[entry.key]; hasUpdate {
			kept = append(kept, kv{key: entry.key, val: newVal})
			seen[entry.key] = true
			continue
		}
		if _, removed := removeSet[entry.key]; removed {
			continue
		}
		kept = append(kept, entry)
		seen[entry.key] = true
	}

	newKeys := make([]string, 0, len(validatedUpdates))
	for k := range validatedUpdates {
		if !seen[k] {
			newKeys = append(newKeys, k)
		}
	}
	slices.Sort(newKeys)
	for _, k := range newKeys {
		kept = append(kept, kv{key: k, val: validatedUpdates[k]})
	}

	var buf bytes.Buffer
	buf.Grow(len(trimmed) + 64)
	buf.WriteByte('{')
	for i, entry := range kept {
		if i > 0 {
			buf.WriteByte(',')
		}
		keyJSON, err := json.Marshal(entry.key)
		if err != nil {
			return nil, err
		}
		buf.Write(keyJSON)
		buf.WriteByte(':')
		buf.Write(entry.val)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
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
