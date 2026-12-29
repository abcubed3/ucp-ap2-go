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
	AP2MandateExtensionID            = "dev.ucp.common.payment.ap2_mandate"
)

// Standard UCP 2026-08-25 reverse-DNS buyer consent segment identifiers.
const (
	ConsentMarketingEmail = "dev.ucp.consent.marketing.email"
	ConsentMarketingSMS   = "dev.ucp.consent.marketing.sms"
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

// ParseTopLevelEnvelope performs a shallow JSON object parse of raw, returning
// top-level keys mapped to their raw JSON bytes without decoding nested values.
// It strictly rejects duplicate top-level keys and trailing tokens.
func ParseTopLevelEnvelope(raw []byte) (map[string]json.RawMessage, error) {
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
	env := make(map[string]json.RawMessage, 12)
	for dec.PeekKind() != '}' {
		kt, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}
		if kt.Kind() != '"' {
			return nil, errors.New("schema: expected string JSON object key")
		}
		key := kt.String()
		if _, dup := env[key]; dup {
			return nil, fmt.Errorf("schema: duplicate top-level JSON key %q", key)
		}
		val, err := dec.ReadValue()
		if err != nil {
			return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
		}
		env[key] = bytes.Clone(bytes.TrimSpace(val))
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, fmt.Errorf("schema: closing JSON object: %w", err)
	}
	if dec.PeekKind() != 0 {
		return nil, errors.New("schema: trailing JSON data after object")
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

	var removeSet map[string]struct{}
	if len(removals) > 0 {
		removeSet = make(map[string]struct{}, len(removals))
		for _, r := range removals {
			removeSet[r] = struct{}{}
		}
	}

	noEdits := len(validatedUpdates) == 0 && len(removeSet) == 0
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), jsontext.AllowDuplicateNames(false))
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, fmt.Errorf("schema: invalid top-level JSON object: %w", err)
	}
	if tok.Kind() != '{' {
		return nil, errors.New("schema: expected top-level JSON object")
	}

	var out []byte
	if !noEdits {
		out = make([]byte, 0, len(trimmed)+64)
		out = append(out, '{')
	}
	seen := make(map[string]struct{}, 16)
	wrote := false

	for dec.PeekKind() != '}' {
		kt, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("schema: reading JSON object key: %w", err)
		}
		if kt.Kind() != '"' {
			return nil, errors.New("schema: expected string JSON object key")
		}
		key := kt.String()
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("schema: duplicate top-level JSON key %q", key)
		}
		seen[key] = struct{}{}
		val, err := dec.ReadValue()
		if err != nil {
			return nil, fmt.Errorf("schema: reading JSON value for %q: %w", key, err)
		}
		if noEdits {
			continue
		}
		if newVal, hasUpdate := validatedUpdates[key]; hasUpdate {
			if wrote {
				out = append(out, ',')
			}
			wrote = true
			out, err = jsontext.AppendQuote(out, key)
			if err != nil {
				return nil, err
			}
			out = append(out, ':')
			out = append(out, newVal...)
			continue
		}
		if _, removed := removeSet[key]; removed {
			continue
		}
		if wrote {
			out = append(out, ',')
		}
		wrote = true
		out, err = jsontext.AppendQuote(out, key)
		if err != nil {
			return nil, err
		}
		out = append(out, ':')
		out = append(out, bytes.TrimSpace(val)...)
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, fmt.Errorf("schema: closing JSON object: %w", err)
	}
	if dec.PeekKind() != 0 {
		return nil, errors.New("schema: trailing JSON data after object")
	}

	if noEdits {
		return bytes.Clone(raw), nil
	}

	if len(validatedUpdates) > 0 {
		var newKeys []string
		for k := range validatedUpdates {
			if _, ok := seen[k]; !ok {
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
