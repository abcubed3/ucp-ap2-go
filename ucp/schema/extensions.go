package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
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
	CapabilityCatalogID              = "dev.ucp.shopping.catalog"
	CapabilityLocationID             = "dev.ucp.common.location"
	CapabilityLocationSearchID       = "dev.ucp.common.location.search"
	CapabilityLocationLookupID       = "dev.ucp.common.location.lookup"
	CapabilityAskID                  = "dev.ucp.common.ask"
	CapabilityPermalinkID            = "dev.ucp.shopping.permalink"
	CapabilityOrderID                = "dev.ucp.shopping.order"
	CapabilityIdentityLinkingID      = "dev.ucp.common.identity_linking"
	DiscountExtensionID              = "dev.ucp.shopping.discount"
	FulfillmentExtensionID           = "dev.ucp.shopping.fulfillment"
	BuyerConsentExtensionID          = "dev.ucp.shopping.buyer_consent"
	LoyaltyExtensionID               = "dev.ucp.common.loyalty"
	PaymentAuthenticationExtensionID = "dev.ucp.common.payment.authentication"
	SplitPaymentsExtensionID         = "dev.ucp.common.payment.split_payments"
	PaymentTermsExtensionID          = "dev.ucp.common.payment.terms"
	AP2MandateExtensionID            = "dev.ucp.common.payment.ap2_mandate"
)

// Standard UCP 2026-08-25 reverse-DNS buyer consent purpose and segment identifiers.
const (
	ConsentPurposeMarketing     = "dev.ucp.consent.marketing"
	ConsentPurposeAnalytics     = "dev.ucp.consent.analytics"
	ConsentPurposePreferences   = "dev.ucp.consent.preferences"
	ConsentPurposeSaleOrSharing = "dev.ucp.consent.sale_or_sharing"

	ConsentMarketingEmail = "dev.ucp.consent.marketing.email"
	ConsentMarketingSMS   = "dev.ucp.consent.marketing.sms"
)

// Standard UCP 2026-08-25 policy type identifiers.
const (
	PolicyTypeReturn   = "dev.ucp.shopping.policy.return"
	PolicyTypeWarranty = "dev.ucp.shopping.policy.warranty"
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

// ScopePolicy models a per-scope policy entry in dev.ucp.common.identity_linking
// config.scopes (UCP 2026-08-25).
type ScopePolicy struct {
	Description *RichDescription           `json:"description,omitzero"`
	Extensions  map[string]json.RawMessage `json:"-"`
}

var scopePolicyKnownKeys = map[string]struct{}{
	"description": {},
}

type scopePolicyAlias ScopePolicy

type scopePolicyUnmarshal struct {
	scopePolicyAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v ScopePolicy) MarshalJSON() ([]byte, error) {
	type alias ScopePolicy
	return marshalWithExtensions(alias(v), v.Extensions, scopePolicyKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *ScopePolicy) UnmarshalJSON(data []byte) error {
	var a scopePolicyUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = ScopePolicy(a.scopePolicyAlias)
	v.Extensions = a.Extensions
	return nil
}

// IdentityProviderMechanism models an entry in dev.ucp.common.identity_linking
// config.providers["<idp>"] arrays (UCP 2026-08-25).
type IdentityProviderMechanism struct {
	Type           string                     `json:"type"`
	AuthURL        string                     `json:"auth_url,omitzero"`
	RequiredClaims []string                   `json:"required_claims,omitzero"`
	Extensions     map[string]json.RawMessage `json:"-"`
}

var identityProviderMechanismKnownKeys = map[string]struct{}{
	"type":            {},
	"auth_url":        {},
	"required_claims": {},
}

type identityProviderMechanismAlias IdentityProviderMechanism

type identityProviderMechanismUnmarshal struct {
	identityProviderMechanismAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v IdentityProviderMechanism) MarshalJSON() ([]byte, error) {
	type alias IdentityProviderMechanism
	return marshalWithExtensions(alias(v), v.Extensions, identityProviderMechanismKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *IdentityProviderMechanism) UnmarshalJSON(data []byte) error {
	var a identityProviderMechanismUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = IdentityProviderMechanism(a.identityProviderMechanismAlias)
	v.Extensions = a.Extensions
	return nil
}

// IdentityLinkingConfig models the capability config object for
// dev.ucp.common.identity_linking in a /.well-known/ucp profile, supporting
// both legacy list fields (providers/scopes_supported) and canonical UCP
// 2026-08-25 map fields (providers map / scopes map).
type IdentityLinkingConfig struct {
	AuthorizationServer string                                 `json:"authorization_server,omitzero"`
	Providers           []TrustedIdentityProvider              `json:"providers,omitzero"`
	ProviderMechanisms  map[string][]IdentityProviderMechanism `json:"-"`
	ScopesSupported     []string                               `json:"scopes_supported,omitzero"`
	Scopes              map[string]ScopePolicy                 `json:"scopes,omitzero"`
}

// ParseIdentityLinkingConfig decodes the config payload of a
// dev.ucp.common.identity_linking [CapabilityEntry], accepting both legacy
// array-shaped providers and canonical UCP 2026-08-25 map-shaped providers/scopes.
func ParseIdentityLinkingConfig(entry CapabilityEntry) (*IdentityLinkingConfig, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &IdentityLinkingConfig{}, nil
	}
	var raw struct {
		AuthorizationServer string                 `json:"authorization_server"`
		Providers           json.RawMessage        `json:"providers"`
		ScopesSupported     []string               `json:"scopes_supported"`
		Scopes              map[string]ScopePolicy `json:"scopes"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("schema: decoding %s config: %w", CapabilityIdentityLinkingID, err)
	}
	cfg := &IdentityLinkingConfig{
		AuthorizationServer: raw.AuthorizationServer,
		ScopesSupported:     raw.ScopesSupported,
		Scopes:              raw.Scopes,
	}
	pRaw := bytes.TrimSpace(raw.Providers)
	if len(pRaw) > 0 && !bytes.Equal(pRaw, []byte("null")) {
		switch pRaw[0] {
		case '[':
			if err := json.Unmarshal(pRaw, &cfg.Providers); err != nil {
				return nil, fmt.Errorf("schema: decoding %s config.providers array: %w", CapabilityIdentityLinkingID, err)
			}
		case '{':
			if err := json.Unmarshal(pRaw, &cfg.ProviderMechanisms); err != nil {
				return nil, fmt.Errorf("schema: decoding %s config.providers map: %w", CapabilityIdentityLinkingID, err)
			}
		default:
			return nil, fmt.Errorf("schema: %s config.providers must be an array or object", CapabilityIdentityLinkingID)
		}
	}
	return cfg, nil
}

// FulfillmentMultiDestinationRule declares a fulfillment method type that allows
// multiple destinations in a single cart or checkout session.
type FulfillmentMultiDestinationRule struct {
	Method     string                     `json:"method"`
	Extensions map[string]json.RawMessage `json:"-"`
}

var fulfillmentMultiDestinationRuleKnownKeys = map[string]struct{}{
	"method": {},
}

type fulfillmentMultiDestinationRuleAlias FulfillmentMultiDestinationRule

type fulfillmentMultiDestinationRuleUnmarshal struct {
	fulfillmentMultiDestinationRuleAlias
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MarshalJSON implements json.Marshaler while preserving Extensions.
func (v FulfillmentMultiDestinationRule) MarshalJSON() ([]byte, error) {
	type alias FulfillmentMultiDestinationRule
	return marshalWithExtensions(alias(v), v.Extensions, fulfillmentMultiDestinationRuleKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.
func (v *FulfillmentMultiDestinationRule) UnmarshalJSON(data []byte) error {
	var a fulfillmentMultiDestinationRuleUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = FulfillmentMultiDestinationRule(a.fulfillmentMultiDestinationRuleAlias)
	v.Extensions = a.Extensions
	return nil
}

// BusinessFulfillmentConfig models business-level dev.ucp.shopping.fulfillment
// capability configuration in /.well-known/ucp (UCP 2026-08-25).
type BusinessFulfillmentConfig struct {
	MultiDestination   []FulfillmentMultiDestinationRule `json:"multi_destination,omitzero"`
	MethodCombinations [][]string                        `json:"method_combinations,omitzero"`
}

// Validate checks constraints on [BusinessFulfillmentConfig].
func (c *BusinessFulfillmentConfig) Validate() error {
	if c == nil {
		return errors.New("BusinessFulfillmentConfig: nil value")
	}
	var errs []error
	for i, rule := range c.MultiDestination {
		if rule.Method == "" {
			errs = append(errs, fmt.Errorf("multi_destination[%d].method: required", i))
		}
	}
	for i, combo := range c.MethodCombinations {
		if len(combo) == 0 {
			errs = append(errs, fmt.Errorf("method_combinations[%d]: must not be empty", i))
			continue
		}
		for j, m := range combo {
			if m == "" {
				errs = append(errs, fmt.Errorf("method_combinations[%d][%d]: empty method", i, j))
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// ParseBusinessFulfillmentConfig decodes the config object of a business-side
// dev.ucp.shopping.fulfillment [CapabilityEntry].
func ParseBusinessFulfillmentConfig(entry CapabilityEntry) (*BusinessFulfillmentConfig, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &BusinessFulfillmentConfig{}, nil
	}
	var cfg BusinessFulfillmentConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("schema: decoding %s business config: %w", FulfillmentExtensionID, err)
	}
	return &cfg, nil
}

// PlatformFulfillmentConfig models platform-level dev.ucp.shopping.fulfillment
// capability configuration in a platform profile (UCP 2026-08-25).
type PlatformFulfillmentConfig struct {
	SupportsMultiGroup bool `json:"supports_multi_group,omitzero"`
}

// ParsePlatformFulfillmentConfig decodes the config object of a platform-side
// dev.ucp.shopping.fulfillment [CapabilityEntry].
func ParsePlatformFulfillmentConfig(entry CapabilityEntry) (*PlatformFulfillmentConfig, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &PlatformFulfillmentConfig{}, nil
	}
	var cfg PlatformFulfillmentConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("schema: decoding %s platform config: %w", FulfillmentExtensionID, err)
	}
	return &cfg, nil
}

// InstrumentGroup constrains how many instruments of matching types may fill a
// slot in a [BusinessSplitPaymentsConfig] combination (UCP 2026-08-25).
type InstrumentGroup struct {
	Types []string `json:"types"`
	Min   *int     `json:"min,omitzero"`
	Max   *int     `json:"max,omitzero"`
}

// BusinessSplitPaymentsConfig models business-level
// dev.ucp.common.payment.split_payments capability configuration (UCP 2026-08-25).
type BusinessSplitPaymentsConfig struct {
	AllowedCombinations [][]InstrumentGroup `json:"allowed_combinations"`
}

// ParseBusinessSplitPaymentsConfig decodes the config object of a
// dev.ucp.common.payment.split_payments [CapabilityEntry].
func ParseBusinessSplitPaymentsConfig(entry CapabilityEntry) (*BusinessSplitPaymentsConfig, error) {
	trimmed := bytes.TrimSpace(entry.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &BusinessSplitPaymentsConfig{}, nil
	}
	var cfg BusinessSplitPaymentsConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("schema: decoding %s config: %w", SplitPaymentsExtensionID, err)
	}
	return &cfg, nil
}

// EmbeddedBindingConfig models the optional config object carried on an
// embedded [ServiceBinding] in a /.well-known/ucp profile.
type EmbeddedBindingConfig struct {
	ECVersion      string         `json:"ec_version,omitzero"`
	Delegate       []string       `json:"delegate,omitzero"`
	DelegateConfig map[string]any `json:"delegate_config,omitzero"`
}

// ParseEmbeddedBindingConfig decodes the optional config payload of an embedded
// [ServiceBinding]. It supports both array form ("delegate": ["payment.credential"])
// and map form ("delegate": {"payment.credential": true, ...}), as well as an
// explicit "delegate_config" object.
func ParseEmbeddedBindingConfig(binding ServiceBinding) (*EmbeddedBindingConfig, error) {
	trimmed := bytes.TrimSpace(binding.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &EmbeddedBindingConfig{}, nil
	}
	if trimmed[0] != '{' {
		return nil, errors.New("schema: embedded binding config must be a JSON object")
	}
	var raw struct {
		ECVersion      string          `json:"ec_version"`
		Delegate       json.RawMessage `json:"delegate"`
		DelegateConfig map[string]any  `json:"delegate_config"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("schema: decoding embedded binding config: %w", err)
	}
	cfg := &EmbeddedBindingConfig{
		ECVersion:      raw.ECVersion,
		DelegateConfig: raw.DelegateConfig,
	}
	if dRaw := bytes.TrimSpace(raw.Delegate); len(dRaw) > 0 && !bytes.Equal(dRaw, []byte("null")) {
		switch dRaw[0] {
		case '[':
			var list []string
			if err := json.Unmarshal(dRaw, &list); err != nil {
				return nil, fmt.Errorf("schema: decoding embedded binding config.delegate array: %w", err)
			}
			cfg.Delegate = dedupeNonEmptyStrings(list)
		case '{':
			var obj map[string]any
			if err := json.Unmarshal(dRaw, &obj); err != nil {
				return nil, fmt.Errorf("schema: decoding embedded binding config.delegate object: %w", err)
			}
			if cfg.DelegateConfig == nil {
				cfg.DelegateConfig = obj
			}
			var enabled []string
			for _, k := range slices.Sorted(maps.Keys(obj)) {
				v := obj[k]
				if b, ok := v.(bool); ok && !b {
					continue
				}
				if v != nil {
					enabled = append(enabled, k)
				}
			}
			cfg.Delegate = dedupeNonEmptyStrings(enabled)
		default:
			return nil, errors.New("schema: embedded binding config.delegate must be a JSON array or object")
		}
	}
	return cfg, nil
}

func dedupeNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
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

func hasCaseInsensitiveKey(known map[string]struct{}, key string) bool {
	if _, ok := known[key]; ok {
		return true
	}
	for k := range known {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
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
		if hasCaseInsensitiveKey(knownKeys, k) {
			return nil, fmt.Errorf("schema: extension key %q collides case-insensitively with known field", k)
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

	out := make([]byte, 0, len(trimmedBase)+extraLen)
	out = append(out, trimmedBase[:len(trimmedBase)-1]...)
	needComma := len(trimmedBase) > 2
	for _, k := range keys {
		if needComma {
			out = append(out, ',')
		}
		needComma = true
		out, err = jsontext.AppendQuote(out, k)
		if err != nil {
			return nil, err
		}
		out = append(out, ':')
		out = append(out, bytes.TrimSpace(ext[k])...)
	}
	out = append(out, '}')
	return out, nil
}

var unmarshalV2Options = jsonv2.JoinOptions(
	jsontext.AllowDuplicateNames(false),
	jsonv2.MatchCaseInsensitiveNames(false),
)

// unmarshalDecodeV2Options omits decoder-level jsontext.AllowDuplicateNames(false)
// because jsonv2.UnmarshalDecode inherits that setting from the active outer decoder;
// re-passing it inside nested UnmarshalJSONFrom calls corrupts the decoder's
// namespace stack on type mismatches (masking errors with "object keyspace is in an invalid state").
var unmarshalDecodeV2Options = jsonv2.MatchCaseInsensitiveNames(false)

func isJSONNull(data []byte) bool {
	return bytes.Equal(bytes.TrimSpace(data), []byte("null"))
}

func unmarshalWithExtensions(data []byte, dst any, ext *map[string]json.RawMessage) (bool, error) {
	if isJSONNull(data) {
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
	if dec.StackDepth() == 0 {
		// Top-level calls (including encoding/json v1, which creates a decoder
		// with AllowDuplicateNames(true)) decode on a fresh strict v2 decoder
		// without mutating decoder-level options mid-stream; all nested
		// UnmarshalJSONFrom calls then inherit AllowDuplicateNames(false) on
		// the single-pass fast path below.
		raw, err := dec.ReadValue()
		if err != nil {
			return false, err
		}
		if err := jsonv2.Unmarshal(raw, dst, unmarshalV2Options); err != nil {
			return false, err
		}
	} else {
		if err := jsonv2.UnmarshalDecode(dec, dst, unmarshalDecodeV2Options); err != nil {
			return false, err
		}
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

// EnvelopeField represents a single top-level JSON object entry in original
// wire order.
type EnvelopeField struct {
	Key string
	Raw json.RawMessage
}

// ParsedEnvelope holds the top-level fields of a JSON object in original wire
// order alongside an index for O(1) key lookup.
type ParsedEnvelope struct {
	raw    []byte
	fields []EnvelopeField
	index  map[string]int
}

// Get returns the trimmed raw JSON bytes for key and true if key exists in e.
func (e *ParsedEnvelope) Get(key string) (json.RawMessage, bool) {
	if e == nil {
		return nil, false
	}
	idx, ok := e.index[key]
	if !ok {
		return nil, false
	}
	return e.fields[idx].Raw, true
}

// Has reports whether key exists at the top level of e.
func (e *ParsedEnvelope) Has(key string) bool {
	if e == nil {
		return false
	}
	_, ok := e.index[key]
	return ok
}

// Len returns the number of top-level fields in e.
func (e *ParsedEnvelope) Len() int {
	if e == nil {
		return 0
	}
	return len(e.fields)
}

// Map returns a newly allocated map of top-level keys to their raw JSON values.
func (e *ParsedEnvelope) Map() map[string]json.RawMessage {
	if e == nil {
		return nil
	}
	out := make(map[string]json.RawMessage, len(e.fields))
	for _, f := range e.fields {
		out[f.Key] = f.Raw
	}
	return out
}

// ParseEnvelope performs a shallow JSON object parse of raw, recording
// top-level keys in original wire order with their raw JSON value slices
// without decoding nested values. It strictly rejects duplicate top-level keys
// and trailing tokens.
func ParseEnvelope(raw []byte) (*ParsedEnvelope, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), jsontext.AllowDuplicateNames(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}
		return nil, errors.New("schema: expected top-level JSON object")
	}
	fields := make([]EnvelopeField, 0, 12)
	index := make(map[string]int, 12)
	for dec.PeekKind() != '}' {
		kt, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}
		if kt.Kind() != '"' {
			return nil, errors.New("schema: expected string JSON object key")
		}
		key := kt.String()
		if _, dup := index[key]; dup {
			return nil, fmt.Errorf("schema: duplicate top-level JSON key %q", key)
		}
		val, err := dec.ReadValue()
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}
		index[key] = len(fields)
		fields = append(fields, EnvelopeField{
			Key: key,
			Raw: bytes.Clone(bytes.TrimSpace(val)),
		})
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, fmt.Errorf("schema: closing JSON object: %w", err)
	}
	if dec.PeekKind() != 0 {
		return nil, errors.New("schema: trailing JSON data after object")
	}
	return &ParsedEnvelope{
		raw:    raw,
		fields: fields,
		index:  index,
	}, nil
}

// Splice applies top-level field removals and updates directly onto e's
// ordered entries without re-scanning raw JSON bytes. Untouched fields preserve
// their exact wire bytes and ordering; newly inserted keys are appended in
// lexicographical order, matching [SpliceTopLevelFields].
func (e *ParsedEnvelope) Splice(updates map[string]json.RawMessage, removals ...string) ([]byte, error) {
	if e == nil {
		return nil, errors.New("schema: expected top-level JSON object")
	}

	var validatedUpdates map[string]json.RawMessage
	extraCap := 0
	if len(updates) > 0 {
		validatedUpdates = make(map[string]json.RawMessage, len(updates))
		for k, v := range updates {
			tv := bytes.TrimSpace(v)
			if len(tv) == 0 || !json.Valid(tv) {
				return nil, fmt.Errorf("schema: invalid JSON for top-level field %q", k)
			}
			validatedUpdates[k] = tv
			extraCap += len(k) + len(tv) + 4
		}
	}

	var removeSet map[string]struct{}
	if len(removals) > 0 {
		removeSet = make(map[string]struct{}, len(removals))
		for _, r := range removals {
			removeSet[r] = struct{}{}
		}
	}

	if len(validatedUpdates) == 0 && len(removeSet) == 0 {
		return bytes.Clone(e.raw), nil
	}

	capHint := len(e.raw) + extraCap + 16
	out := make([]byte, 0, capHint)
	out = append(out, '{')
	wrote := false
	var err error

	for _, f := range e.fields {
		if newVal, hasUpdate := validatedUpdates[f.Key]; hasUpdate {
			if wrote {
				out = append(out, ',')
			}
			wrote = true
			out, err = jsontext.AppendQuote(out, f.Key)
			if err != nil {
				return nil, err
			}
			out = append(out, ':')
			out = append(out, newVal...)
			continue
		}
		if _, removed := removeSet[f.Key]; removed {
			continue
		}
		if wrote {
			out = append(out, ',')
		}
		wrote = true
		out, err = jsontext.AppendQuote(out, f.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, ':')
		out = append(out, f.Raw...)
	}

	if len(validatedUpdates) > 0 {
		var newKeys []string
		for k := range validatedUpdates {
			if _, ok := e.index[k]; !ok {
				newKeys = append(newKeys, k)
			}
		}
		slices.Sort(newKeys)
		for _, k := range newKeys {
			if wrote {
				out = append(out, ',')
			}
			wrote = true
			out, err = jsontext.AppendQuote(out, k)
			if err != nil {
				return nil, err
			}
			out = append(out, ':')
			out = append(out, validatedUpdates[k]...)
		}
	}

	out = append(out, '}')
	return out, nil
}

const (
	maxJSONScanDepth       = 10000
	smallEnvelopeThreshold = 16
)

// TopLevelField represents a single top-level key/value member of a parsed
// JSON object in source order. RawValue references the trimmed JSON value
// bytes in the source buffer without cloning.
type TopLevelField struct {
	Key      string
	rawKey   []byte
	RawValue json.RawMessage
}

// TopLevelEnvelope is an ordered, shallow-parsed JSON object that records
// top-level member slices without cloning untouched values. It supports
// direct lookup, in-place field updates/removals, and single-pass
// serialization without re-decoding the source JSON.
type TopLevelEnvelope struct {
	raw     []byte
	fields  []TopLevelField
	index   map[string]int
	removed []bool
	added   []TopLevelField
	dirty   bool
}

// ParseOrderedTopLevelEnvelope scans raw once as a top-level JSON object,
// strictly rejecting duplicate top-level keys, malformed JSON, and trailing
// tokens. Untouched value slices reference raw directly without cloning.
func ParseOrderedTopLevelEnvelope(raw []byte) (*TopLevelEnvelope, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}

	env := &TopLevelEnvelope{
		raw:    trimmed,
		fields: make([]TopLevelField, 0, 12),
	}

	pos := skipJSONSpace(trimmed, 1)
	if pos >= len(trimmed) {
		return nil, errors.New("schema: invalid top-level JSON object: unexpected EOF")
	}
	if trimmed[pos] == '}' {
		pos = skipJSONSpace(trimmed, pos+1)
		if pos != len(trimmed) {
			return nil, errors.New("schema: trailing JSON data after object")
		}
		return env, nil
	}

	for {
		if pos >= len(trimmed) || trimmed[pos] != '"' {
			return nil, errors.New("schema: expected string JSON object key")
		}
		keyStart := pos
		keyEnd, hasEscape, err := scanJSONString(trimmed, pos)
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}
		var key string
		var rawKey []byte
		if !hasEscape {
			key = string(trimmed[keyStart+1 : keyEnd-1])
			rawKey = trimmed[keyStart:keyEnd]
		} else {
			if err := json.Unmarshal(trimmed[keyStart:keyEnd], &key); err != nil {
				return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
			}
		}

		if env.findFieldIndex(key) >= 0 {
			return nil, fmt.Errorf("schema: duplicate top-level JSON key %q", key)
		}

		pos = skipJSONSpace(trimmed, keyEnd)
		if pos >= len(trimmed) || trimmed[pos] != ':' {
			return nil, errors.New("schema: invalid top-level JSON object: expected ':'")
		}
		pos = skipJSONSpace(trimmed, pos+1)
		if pos >= len(trimmed) {
			return nil, errors.New("schema: invalid top-level JSON object: unexpected EOF")
		}
		valStart := pos
		valEnd, err := scanJSONValue(trimmed, pos, 1)
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}

		idx := len(env.fields)
		env.fields = append(env.fields, TopLevelField{
			Key:      key,
			rawKey:   rawKey,
			RawValue: trimmed[valStart:valEnd],
		})
		if env.index != nil {
			env.index[key] = idx
		} else if len(env.fields) == smallEnvelopeThreshold+1 {
			env.index = make(map[string]int, len(env.fields)*2)
			for i := range env.fields {
				env.index[env.fields[i].Key] = i
			}
		}

		pos = skipJSONSpace(trimmed, valEnd)
		if pos >= len(trimmed) {
			return nil, errors.New("schema: closing JSON object: unexpected EOF")
		}
		if trimmed[pos] == ',' {
			pos = skipJSONSpace(trimmed, pos+1)
			continue
		}
		if trimmed[pos] == '}' {
			pos = skipJSONSpace(trimmed, pos+1)
			if pos != len(trimmed) {
				return nil, errors.New("schema: trailing JSON data after object")
			}
			return env, nil
		}
		return nil, errors.New("schema: closing JSON object: expected ',' or '}'")
	}
}

func (e *TopLevelEnvelope) findFieldIndex(key string) int {
	if e.index != nil {
		if idx, ok := e.index[key]; ok {
			return idx
		}
		return -1
	}
	for i := range e.fields {
		if e.fields[i].Key == key {
			return i
		}
	}
	return -1
}

// Get returns the raw JSON value for key if present and not deleted.
func (e *TopLevelEnvelope) Get(key string) (json.RawMessage, bool) {
	if e == nil {
		return nil, false
	}
	if idx := e.findFieldIndex(key); idx >= 0 {
		if len(e.removed) > idx && e.removed[idx] {
			return nil, false
		}
		return e.fields[idx].RawValue, true
	}
	for i := range e.added {
		if e.added[i].Key == key {
			return e.added[i].RawValue, true
		}
	}
	return nil, false
}

// Has reports whether key is present and not deleted.
func (e *TopLevelEnvelope) Has(key string) bool {
	_, ok := e.Get(key)
	return ok
}

// Len returns the number of active top-level fields.
func (e *TopLevelEnvelope) Len() int {
	if e == nil {
		return 0
	}
	n := len(e.fields) + len(e.added)
	for _, r := range e.removed {
		if r {
			n--
		}
	}
	return n
}

// Fields returns the parsed original top-level fields in source order.
// Callers must not mutate the returned slice or its elements.
func (e *TopLevelEnvelope) Fields() []TopLevelField {
	if e == nil {
		return nil
	}
	return e.fields
}

// Dirty reports whether any Set, SetRaw, or Delete operation modified the envelope.
func (e *TopLevelEnvelope) Dirty() bool {
	return e != nil && e.dirty
}

// Set validates rawVal as JSON and sets key to the trimmed value.
func (e *TopLevelEnvelope) Set(key string, rawVal json.RawMessage) error {
	tv := bytes.TrimSpace(rawVal)
	if len(tv) == 0 || !json.Valid(tv) {
		return fmt.Errorf("schema: invalid JSON for top-level field %q", key)
	}
	e.SetRaw(key, tv)
	return nil
}

// SetRaw sets key to an already-validated JSON slice without re-running json.Valid.
func (e *TopLevelEnvelope) SetRaw(key string, validRawVal json.RawMessage) {
	tv := bytes.TrimSpace(validRawVal)
	if idx := e.findFieldIndex(key); idx >= 0 {
		if len(e.removed) > idx {
			e.removed[idx] = false
		}
		e.fields[idx].RawValue = tv
		e.dirty = true
		return
	}
	for i := range e.added {
		if e.added[i].Key == key {
			e.added[i].RawValue = tv
			e.dirty = true
			return
		}
	}
	e.added = append(e.added, TopLevelField{
		Key:      key,
		RawValue: tv,
	})
	e.dirty = true
}

// Delete removes key from the envelope if present, reporting whether it existed.
func (e *TopLevelEnvelope) Delete(key string) bool {
	if e == nil {
		return false
	}
	if idx := e.findFieldIndex(key); idx >= 0 {
		if len(e.removed) == 0 {
			e.removed = make([]bool, len(e.fields))
		}
		if e.removed[idx] {
			return false
		}
		e.removed[idx] = true
		e.dirty = true
		return true
	}
	for i := range e.added {
		if e.added[i].Key == key {
			e.added = slices.Delete(e.added, i, i+1)
			e.dirty = true
			return true
		}
	}
	return false
}

// AppendJSON appends the serialized JSON object directly to dst.
// Untouched envelopes append their trimmed source bytes directly.
// Modified envelopes preserve source key order for existing keys and append
// newly added keys in deterministic sorted order.
func (e *TopLevelEnvelope) AppendJSON(dst []byte) ([]byte, error) {
	if e == nil {
		return append(dst, '{', '}'), nil
	}
	if !e.dirty {
		return append(dst, e.raw...), nil
	}
	dst = append(dst, '{')
	wrote := false
	for i := range e.fields {
		if len(e.removed) > i && e.removed[i] {
			continue
		}
		if wrote {
			dst = append(dst, ',')
		}
		wrote = true
		f := &e.fields[i]
		if len(f.rawKey) > 0 {
			dst = append(dst, f.rawKey...)
		} else {
			var err error
			dst, err = jsontext.AppendQuote(dst, f.Key)
			if err != nil {
				return nil, err
			}
		}
		dst = append(dst, ':')
		dst = append(dst, f.RawValue...)
	}
	if len(e.added) > 0 {
		if len(e.added) > 1 {
			slices.SortFunc(e.added, func(a, b TopLevelField) int {
				return strings.Compare(a.Key, b.Key)
			})
		}
		for i := range e.added {
			if wrote {
				dst = append(dst, ',')
			}
			wrote = true
			var err error
			dst, err = jsontext.AppendQuote(dst, e.added[i].Key)
			if err != nil {
				return nil, err
			}
			dst = append(dst, ':')
			dst = append(dst, e.added[i].RawValue...)
		}
	}
	dst = append(dst, '}')
	return dst, nil
}

// Bytes returns the serialized JSON object as a newly allocated byte slice.
func (e *TopLevelEnvelope) Bytes() ([]byte, error) {
	if e == nil {
		return []byte("{}"), nil
	}
	if !e.dirty {
		return bytes.Clone(e.raw), nil
	}
	est := len(e.raw) + 64
	for i := range e.added {
		est += len(e.added[i].Key) + len(e.added[i].RawValue) + 4
	}
	buf := make([]byte, 0, est)
	return e.AppendJSON(buf)
}

// SplitJSONArray scans raw once as a JSON array and returns zero-copy slices
// referencing each trimmed element in raw. It rejects malformed JSON and
// trailing tokens.
func SplitJSONArray(raw []byte) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("schema: expected JSON array")
	}
	pos := skipJSONSpace(trimmed, 1)
	if pos >= len(trimmed) {
		return nil, errors.New("schema: invalid JSON array: unexpected EOF")
	}
	if trimmed[pos] == ']' {
		pos = skipJSONSpace(trimmed, pos+1)
		if pos != len(trimmed) {
			return nil, errors.New("schema: trailing JSON data after array")
		}
		return []json.RawMessage{}, nil
	}
	out := make([]json.RawMessage, 0, 8)
	for {
		if pos >= len(trimmed) {
			return nil, errors.New("schema: invalid JSON array: unexpected EOF")
		}
		valStart := pos
		valEnd, err := scanJSONValue(trimmed, pos, 1)
		if err != nil {
			return nil, fmt.Errorf("schema: invalid JSON array: %w", err)
		}
		out = append(out, trimmed[valStart:valEnd])
		pos = skipJSONSpace(trimmed, valEnd)
		if pos >= len(trimmed) {
			return nil, errors.New("schema: closing JSON array: unexpected EOF")
		}
		if trimmed[pos] == ',' {
			pos = skipJSONSpace(trimmed, pos+1)
			continue
		}
		if trimmed[pos] == ']' {
			pos = skipJSONSpace(trimmed, pos+1)
			if pos != len(trimmed) {
				return nil, errors.New("schema: trailing JSON data after array")
			}
			return out, nil
		}
		return nil, errors.New("schema: closing JSON array: expected ',' or ']'")
	}
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// scanJSONString scans a JSON string starting at b[i] == '"' and returns the
// index immediately after the closing '"', whether any backslash escape was
// encountered, and any syntax/UTF-8 error.
func scanJSONString(b []byte, i int) (int, bool, error) {
	if i >= len(b) || b[i] != '"' {
		return 0, false, errors.New("expected '\"'")
	}
	i++
	hasEscape := false
	for i < len(b) {
		c := b[i]
		if c == '"' {
			return i + 1, hasEscape, nil
		}
		if c == '\\' {
			hasEscape = true
			i++
			if i >= len(b) {
				return 0, true, errors.New("unterminated string escape")
			}
			switch b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				if i+4 >= len(b) {
					return 0, true, errors.New("truncated \\u escape")
				}
				if !isHexDigit(b[i+1]) || !isHexDigit(b[i+2]) || !isHexDigit(b[i+3]) || !isHexDigit(b[i+4]) {
					return 0, true, errors.New("invalid \\u hex escape")
				}
				i += 5
			default:
				return 0, true, errors.New("invalid string escape")
			}
			continue
		}
		if c < 0x20 {
			return 0, hasEscape, errors.New("unescaped control character in string")
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			return 0, hasEscape, errors.New("invalid UTF-8 in string")
		}
		i += size
	}
	return 0, hasEscape, errors.New("unterminated JSON string")
}

func scanJSONNumber(b []byte, i int) (int, error) {
	if i < len(b) && b[i] == '-' {
		i++
	}
	if i >= len(b) {
		return 0, errors.New("invalid JSON number")
	}
	switch {
	case b[i] == '0':
		i++
		if i < len(b) && b[i] >= '0' && b[i] <= '9' {
			return 0, errors.New("leading zero in JSON number")
		}
	case b[i] >= '1' && b[i] <= '9':
		i++
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	default:
		return 0, errors.New("invalid JSON number")
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return 0, errors.New("invalid fraction in JSON number")
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return 0, errors.New("invalid exponent in JSON number")
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	return i, nil
}

func scanJSONValue(b []byte, i, depth int) (int, error) {
	if i >= len(b) {
		return 0, errors.New("unexpected EOF")
	}
	switch b[i] {
	case '"':
		end, _, err := scanJSONString(b, i)
		return end, err
	case '{':
		if depth >= maxJSONScanDepth {
			return 0, errors.New("exceeded max JSON nesting depth")
		}
		i = skipJSONSpace(b, i+1)
		if i >= len(b) {
			return 0, errors.New("unterminated JSON object")
		}
		if b[i] == '}' {
			return i + 1, nil
		}
		for {
			if i >= len(b) || b[i] != '"' {
				return 0, errors.New("expected string JSON object key")
			}
			var err error
			i, _, err = scanJSONString(b, i)
			if err != nil {
				return 0, err
			}
			i = skipJSONSpace(b, i)
			if i >= len(b) || b[i] != ':' {
				return 0, errors.New("expected ':' after object key")
			}
			i = skipJSONSpace(b, i+1)
			i, err = scanJSONValue(b, i, depth+1)
			if err != nil {
				return 0, err
			}
			i = skipJSONSpace(b, i)
			if i >= len(b) {
				return 0, errors.New("unterminated JSON object")
			}
			if b[i] == ',' {
				i = skipJSONSpace(b, i+1)
				continue
			}
			if b[i] == '}' {
				return i + 1, nil
			}
			return 0, errors.New("expected ',' or '}' in JSON object")
		}
	case '[':
		if depth >= maxJSONScanDepth {
			return 0, errors.New("exceeded max JSON nesting depth")
		}
		i = skipJSONSpace(b, i+1)
		if i >= len(b) {
			return 0, errors.New("unterminated JSON array")
		}
		if b[i] == ']' {
			return i + 1, nil
		}
		for {
			var err error
			i, err = scanJSONValue(b, i, depth+1)
			if err != nil {
				return 0, err
			}
			i = skipJSONSpace(b, i)
			if i >= len(b) {
				return 0, errors.New("unterminated JSON array")
			}
			if b[i] == ',' {
				i = skipJSONSpace(b, i+1)
				continue
			}
			if b[i] == ']' {
				return i + 1, nil
			}
			return 0, errors.New("expected ',' or ']' in JSON array")
		}
	case 't':
		if i+4 <= len(b) && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
			return i + 4, nil
		}
		return 0, errors.New("invalid JSON literal")
	case 'f':
		if i+5 <= len(b) && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
			return i + 5, nil
		}
		return 0, errors.New("invalid JSON literal")
	case 'n':
		if i+4 <= len(b) && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
			return i + 4, nil
		}
		return 0, errors.New("invalid JSON literal")
	default:
		if b[i] == '-' || (b[i] >= '0' && b[i] <= '9') {
			return scanJSONNumber(b, i)
		}
		return 0, errors.New("invalid JSON value")
	}
}

// validateTopLevelObject validates a trimmed top-level JSON object in a single
// pass with zero heap allocations for objects with <= 16 top-level keys.
func validateTopLevelObject(trimmed []byte) error {
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("schema: expected top-level JSON object")
	}
	pos := skipJSONSpace(trimmed, 1)
	if pos >= len(trimmed) {
		return errors.New("schema: invalid top-level JSON object: unexpected EOF")
	}
	if trimmed[pos] == '}' {
		pos = skipJSONSpace(trimmed, pos+1)
		if pos != len(trimmed) {
			return errors.New("schema: trailing JSON data after object")
		}
		return nil
	}

	var smallKeys [smallEnvelopeThreshold][]byte
	smallCount := 0
	var seenMap map[string]struct{}

	for {
		if pos >= len(trimmed) || trimmed[pos] != '"' {
			return errors.New("schema: expected string JSON object key")
		}
		keyStart := pos
		keyEnd, hasEscape, err := scanJSONString(trimmed, pos)
		if err != nil {
			return fmt.Errorf("schema: reading JSON object key: %w", err)
		}

		if !hasEscape && seenMap == nil {
			rawKey := trimmed[keyStart+1 : keyEnd-1]
			for j := range smallCount {
				if bytes.Equal(smallKeys[j], rawKey) {
					return fmt.Errorf("schema: duplicate top-level JSON key %q", string(rawKey))
				}
			}
			if smallCount < smallEnvelopeThreshold {
				smallKeys[smallCount] = rawKey
				smallCount++
			} else {
				seenMap = make(map[string]struct{}, smallEnvelopeThreshold*2)
				for j := range smallCount {
					seenMap[string(smallKeys[j])] = struct{}{}
				}
				seenMap[string(rawKey)] = struct{}{}
			}
		} else {
			var key string
			if !hasEscape {
				key = string(trimmed[keyStart+1 : keyEnd-1])
			} else {
				if err := json.Unmarshal(trimmed[keyStart:keyEnd], &key); err != nil {
					return fmt.Errorf("schema: reading JSON object key: %w", err)
				}
			}
			if seenMap == nil {
				seenMap = make(map[string]struct{}, smallEnvelopeThreshold*2)
				for j := range smallCount {
					seenMap[string(smallKeys[j])] = struct{}{}
				}
			}
			if _, dup := seenMap[key]; dup {
				return fmt.Errorf("schema: duplicate top-level JSON key %q", key)
			}
			seenMap[key] = struct{}{}
		}

		pos = skipJSONSpace(trimmed, keyEnd)
		if pos >= len(trimmed) || trimmed[pos] != ':' {
			return errors.New("schema: invalid top-level JSON object: expected ':'")
		}
		pos = skipJSONSpace(trimmed, pos+1)
		if pos >= len(trimmed) {
			return errors.New("schema: invalid top-level JSON object: unexpected EOF")
		}
		pos, err = scanJSONValue(trimmed, pos, 1)
		if err != nil {
			return fmt.Errorf("schema: reading JSON value: %w", err)
		}

		pos = skipJSONSpace(trimmed, pos)
		if pos >= len(trimmed) {
			return errors.New("schema: closing JSON object: unexpected EOF")
		}
		if trimmed[pos] == ',' {
			pos = skipJSONSpace(trimmed, pos+1)
			continue
		}
		if trimmed[pos] == '}' {
			pos = skipJSONSpace(trimmed, pos+1)
			if pos != len(trimmed) {
				return errors.New("schema: trailing JSON data after object")
			}
			return nil
		}
		return errors.New("schema: closing JSON object: expected ',' or '}'")
	}
}

// ParseTopLevelEnvelope performs a shallow JSON object parse of raw, returning
// top-level keys mapped to their raw JSON bytes without decoding nested values.
// It strictly rejects duplicate top-level keys and trailing tokens.
func ParseTopLevelEnvelope(raw []byte) (map[string]json.RawMessage, error) {
	parsed, err := ParseOrderedTopLevelEnvelope(raw)
	if err != nil {
		return nil, err
	}
	env := make(map[string]json.RawMessage, len(parsed.fields))
	for i := range parsed.fields {
		env[parsed.fields[i].Key] = bytes.Clone(parsed.fields[i].RawValue)
	}
	return env, nil
}

// SpliceTopLevelFields applies top-level field removals and updates onto the
// JSON object in raw while preserving the exact raw bytes of untouched fields.
// It strictly rejects duplicate top-level keys and trailing tokens.
func SpliceTopLevelFields(raw []byte, updates map[string]json.RawMessage, removals ...string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}

	if len(updates) == 0 && len(removals) == 0 {
		if err := validateTopLevelObject(trimmed); err != nil {
			return nil, err
		}
		return bytes.Clone(raw), nil
	}

	var validatedUpdates map[string]json.RawMessage
	if len(updates) > 0 {
		validatedUpdates = make(map[string]json.RawMessage, len(updates))
		for k, v := range updates {
			tv := bytes.TrimSpace(v)
			if len(tv) == 0 || !json.Valid(tv) {
				return nil, fmt.Errorf("schema: invalid JSON for top-level field %q", k)
			}
			validatedUpdates[k] = tv
		}
	}

	parsed, err := ParseOrderedTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, err
	}

	for _, r := range removals {
		parsed.Delete(r)
	}
	for k, v := range validatedUpdates {
		parsed.SetRaw(k, v)
	}

	parsed.dirty = true
	return parsed.Bytes()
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
	if rawFul, ok := ext[FulfillmentExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawFul)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", FulfillmentExtensionID))
			} else {
				var f Fulfillment
				if err := json.Unmarshal(trimmed, &f); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", FulfillmentExtensionID, err))
				} else if err := f.Validate(); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", FulfillmentExtensionID, err))
				}
			}
		}
	}
	if rawConsent, ok := ext[BuyerConsentExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawConsent)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", BuyerConsentExtensionID))
			} else {
				var bc BuyerConsentExtension
				if err := json.Unmarshal(trimmed, &bc); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", BuyerConsentExtensionID, err))
				} else if err := bc.Validate(); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", BuyerConsentExtensionID, err))
				}
			}
		}
	}
	if rawAuth, ok := ext[PaymentAuthenticationExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawAuth)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", PaymentAuthenticationExtensionID))
			} else {
				var ar PaymentAuthenticationExtension
				if err := json.Unmarshal(trimmed, &ar); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", PaymentAuthenticationExtensionID, err))
				} else if err := ar.Validate(); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", PaymentAuthenticationExtensionID, err))
				}
			}
		}
	}
	if err := validateKnownFoodExtensions(ext); err != nil {
		errs = append(errs, err)
	}
	if rawBooking, ok := ext[LodgingBookingExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawBooking)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", LodgingBookingExtensionID))
			} else {
				var lb LodgingBooking
				if err := json.Unmarshal(trimmed, &lb); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", LodgingBookingExtensionID, err))
				} else if err := ValidateLodgingBooking(&lb); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", LodgingBookingExtensionID, err))
				}
			}
		}
	}
	if rawCancel, ok := ext[LodgingCancellationExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawCancel)
		if len(trimmed) > 0 {
			policies, _, err := decodeLodgingCancellationPolicies(map[string]json.RawMessage{
				LodgingCancellationExtensionID: trimmed,
			})
			if err != nil {
				errs = append(errs, err)
			} else {
				var stay *StayPeriod
				if b, hasB, bErr := decodeLodgingBooking(ext); bErr == nil && hasB {
					stay = &b.Stay
				}
				for i := range policies {
					if err := ValidateCancellationPolicy(&policies[i], stay); err != nil {
						errs = append(errs, fmt.Errorf("%s[%d]: %w", LodgingCancellationExtensionID, i, err))
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

func resolveBuyerConsent(buyer *Buyer, ext map[string]json.RawMessage) (*BuyerConsentExtension, bool, error) {
	if buyer != nil && buyer.Consent != nil {
		return buyer.Consent, true, nil
	}
	var bc BuyerConsentExtension
	ok, err := DecodeExtension(ext, BuyerConsentExtensionID, &bc)
	if !ok || err != nil {
		return nil, ok, err
	}
	return &bc, true, nil
}

func setBuyerConsent(buyer **Buyer, ext map[string]json.RawMessage, bc *BuyerConsentExtension) {
	if bc == nil {
		if *buyer != nil {
			(*buyer).Consent = nil
		}
	} else {
		if *buyer == nil {
			*buyer = &Buyer{}
		}
		(*buyer).Consent = bc
	}
	if ext != nil {
		delete(ext, BuyerConsentExtensionID)
	}
}

func resolveFulfillment(typed *Fulfillment, ext map[string]json.RawMessage) (*Fulfillment, bool, error) {
	if typed != nil {
		return typed, true, nil
	}
	var f Fulfillment
	ok, err := DecodeExtension(ext, FulfillmentExtensionID, &f)
	if !ok || err != nil {
		return nil, ok, err
	}
	return &f, true, nil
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

// BuyerConsent returns the typed Buyer Consent extension block if present on
// Buyer.Consent or Extensions[BuyerConsentExtensionID].
func (c *Cart) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(c.Buyer, c.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block to Cart.Buyer.Consent.
func (c *Cart) SetBuyerConsent(bc *BuyerConsentExtension) {
	if c == nil {
		return
	}
	setBuyerConsent(&c.Buyer, c.Extensions, bc)
}

// BuyerConsent returns the typed Buyer Consent extension block if present.
func (r *CreateCartRequest) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(r.Buyer, r.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block.
func (r *CreateCartRequest) SetBuyerConsent(bc *BuyerConsentExtension) {
	if r == nil {
		return
	}
	setBuyerConsent(&r.Buyer, r.Extensions, bc)
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (r *CreateCartRequest) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveLoyalty(r.Loyalty, r.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (r *CreateCartRequest) SetLoyaltyExtension(l *LoyaltyExtension) {
	r.Loyalty = l
	if r.Extensions != nil {
		delete(r.Extensions, LoyaltyExtensionID)
	}
}

// BuyerConsent returns the typed Buyer Consent extension block if present.
func (r *UpdateCartRequest) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(r.Buyer, r.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block.
func (r *UpdateCartRequest) SetBuyerConsent(bc *BuyerConsentExtension) {
	if r == nil {
		return
	}
	setBuyerConsent(&r.Buyer, r.Extensions, bc)
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (r *UpdateCartRequest) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveLoyalty(r.Loyalty, r.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (r *UpdateCartRequest) SetLoyaltyExtension(l *LoyaltyExtension) {
	r.Loyalty = l
	if r.Extensions != nil {
		delete(r.Extensions, LoyaltyExtensionID)
	}
}

// BuyerConsent returns the typed Buyer Consent extension block if present on
// Buyer.Consent or Extensions[BuyerConsentExtensionID].
func (c *Checkout) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(c.Buyer, c.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block to Checkout.Buyer.Consent.
func (c *Checkout) SetBuyerConsent(bc *BuyerConsentExtension) {
	if c == nil {
		return
	}
	setBuyerConsent(&c.Buyer, c.Extensions, bc)
}

// FulfillmentExtension returns the typed Fulfillment extension block if present.
func (c *Checkout) FulfillmentExtension() (*Fulfillment, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveFulfillment(c.Fulfillment, c.Extensions)
}

// SetFulfillmentExtension attaches a typed Fulfillment extension block.
func (c *Checkout) SetFulfillmentExtension(f *Fulfillment) {
	c.Fulfillment = f
	if c.Extensions != nil {
		delete(c.Extensions, FulfillmentExtensionID)
	}
}

// BuyerConsent returns the typed Buyer Consent extension block if present.
func (r *CreateCheckoutRequest) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(r.Buyer, r.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block.
func (r *CreateCheckoutRequest) SetBuyerConsent(bc *BuyerConsentExtension) {
	if r == nil {
		return
	}
	setBuyerConsent(&r.Buyer, r.Extensions, bc)
}

// FulfillmentExtension returns the typed Fulfillment extension block if present.
func (r *CreateCheckoutRequest) FulfillmentExtension() (*Fulfillment, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveFulfillment(r.Fulfillment, r.Extensions)
}

// SetFulfillmentExtension attaches a typed Fulfillment extension block.
func (r *CreateCheckoutRequest) SetFulfillmentExtension(f *Fulfillment) {
	r.Fulfillment = f
	if r.Extensions != nil {
		delete(r.Extensions, FulfillmentExtensionID)
	}
}

// BuyerConsent returns the typed Buyer Consent extension block if present.
func (r *UpdateCheckoutRequest) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(r.Buyer, r.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block.
func (r *UpdateCheckoutRequest) SetBuyerConsent(bc *BuyerConsentExtension) {
	if r == nil {
		return
	}
	setBuyerConsent(&r.Buyer, r.Extensions, bc)
}

// BuyerConsent returns the typed Buyer Consent extension block if present on
// CompleteCheckoutRequest.Buyer.Consent or Extensions[BuyerConsentExtensionID].
func (r *CompleteCheckoutRequest) BuyerConsent() (*BuyerConsentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveBuyerConsent(r.Buyer, r.Extensions)
}

// SetBuyerConsent attaches a typed Buyer Consent extension block to CompleteCheckoutRequest.Buyer.Consent.
func (r *CompleteCheckoutRequest) SetBuyerConsent(bc *BuyerConsentExtension) {
	if r == nil {
		return
	}
	setBuyerConsent(&r.Buyer, r.Extensions, bc)
}

// DiscountsExtension returns the typed Discounts extension block if present.
func (r *UpdateCheckoutRequest) DiscountsExtension() (*DiscountsExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveDiscounts(r.Discounts, r.Extensions)
}

// SetDiscountsExtension attaches a typed Discounts extension block.
func (r *UpdateCheckoutRequest) SetDiscountsExtension(d *DiscountsExtension) {
	r.Discounts = d
	if r.Extensions != nil {
		delete(r.Extensions, DiscountExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present.
func (r *UpdateCheckoutRequest) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveLoyalty(r.Loyalty, r.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block.
func (r *UpdateCheckoutRequest) SetLoyaltyExtension(l *LoyaltyExtension) {
	r.Loyalty = l
	if r.Extensions != nil {
		delete(r.Extensions, LoyaltyExtensionID)
	}
}

// FulfillmentExtension returns the typed Fulfillment extension block if present.
func (r *UpdateCheckoutRequest) FulfillmentExtension() (*Fulfillment, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveFulfillment(r.Fulfillment, r.Extensions)
}

// SetFulfillmentExtension attaches a typed Fulfillment extension block.
func (r *UpdateCheckoutRequest) SetFulfillmentExtension(f *Fulfillment) {
	r.Fulfillment = f
	if r.Extensions != nil {
		delete(r.Extensions, FulfillmentExtensionID)
	}
}

// FulfillmentExtension returns the typed Fulfillment extension block if present.
func (o *Order) FulfillmentExtension() (*Fulfillment, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	var direct *Fulfillment
	if o.Fulfillment != nil {
		var dest *PostalAddress
		if o.Fulfillment.Destination != nil {
			cp := *o.Fulfillment.Destination
			dest = &cp
		}
		var tw *FulfillmentTimeWindow
		if o.Fulfillment.TimeWindow != nil {
			cp := *o.Fulfillment.TimeWindow
			tw = &cp
		}
		direct = &Fulfillment{
			Methods:          slices.Clone(o.Fulfillment.Methods),
			SelectedOptionID: o.Fulfillment.SelectedOptionID,
			Options:          slices.Clone(o.Fulfillment.Options),
			Destination:      dest,
			LocationID:       o.Fulfillment.LocationID,
			Instructions:     o.Fulfillment.Instructions,
			TimeWindow:       tw,
			Groups:           slices.Clone(o.Fulfillment.Groups),
			Extensions:       CloneExtensions(o.Fulfillment.Extensions),
		}
	}
	return resolveFulfillment(direct, o.Extensions)
}

// SetFulfillmentExtension attaches a typed Fulfillment extension block.
func (o *Order) SetFulfillmentExtension(f *Fulfillment) {
	o.Fulfillment = OrderFulfillmentFromFulfillment(f)
	if o.Extensions != nil {
		delete(o.Extensions, FulfillmentExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present on CatalogItem.
func (c *CatalogItem) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return resolveLoyalty(c.Loyalty, c.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block on CatalogItem.
func (c *CatalogItem) SetLoyaltyExtension(l *LoyaltyExtension) {
	c.Loyalty = l
	if c.Extensions != nil {
		delete(c.Extensions, LoyaltyExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present on CatalogSearchResponse.
func (r *CatalogSearchResponse) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveLoyalty(r.Loyalty, r.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block on CatalogSearchResponse.
func (r *CatalogSearchResponse) SetLoyaltyExtension(l *LoyaltyExtension) {
	r.Loyalty = l
	if r.Extensions != nil {
		delete(r.Extensions, LoyaltyExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present on CatalogLookupEntry.
func (e *CatalogLookupEntry) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if e == nil {
		return nil, false, nil
	}
	return resolveLoyalty(e.Loyalty, e.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block on CatalogLookupEntry.
func (e *CatalogLookupEntry) SetLoyaltyExtension(l *LoyaltyExtension) {
	e.Loyalty = l
	if e.Extensions != nil {
		delete(e.Extensions, LoyaltyExtensionID)
	}
}

// LoyaltyExtension returns the typed Loyalty extension block if present on CatalogLookupResponse.
func (r *CatalogLookupResponse) LoyaltyExtension() (*LoyaltyExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return resolveLoyalty(r.Loyalty, r.Extensions)
}

// SetLoyaltyExtension attaches a typed Loyalty extension block on CatalogLookupResponse.
func (r *CatalogLookupResponse) SetLoyaltyExtension(l *LoyaltyExtension) {
	r.Loyalty = l
	if r.Extensions != nil {
		delete(r.Extensions, LoyaltyExtensionID)
	}
}
