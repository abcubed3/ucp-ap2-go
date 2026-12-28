package delegation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

// OpenID4VP and Digital Credentials API (DPC) protocol constants.
const (
	ProtocolOpenID4VPUnsigned = "openid4vp-v1-unsigned"
	ResponseTypeVPToken       = "vp_token"
	ResponseModeDCAPI         = "dc_api"
	FormatDCSDJWT             = "dc+sd-jwt"
	VCTEMVCoDPC = "com.emvco.dpc"
	// ClientIDSchemeX509SANDNS is a legacy OpenID4VP draft client_id_scheme value.
	//
	// Deprecated: OpenID4VP 1.0 removed client_id_scheme; unsigned dc_api
	// requests omit client_id_scheme.
	ClientIDSchemeX509SANDNS = "x509_san_dns"
	//nolint:gosec // Default DCQL query identifier constant, not a secret.
	DefaultDPCCredentialID = "dpc_credential"

	maxDCQLCredentials    = 64
	maxDCQLClaimsPerCred  = 128
	maxDCQLPathDepth      = 16
	maxDCQLCredentialSets = 32
)

var (
	// ErrInvalidRequest indicates an invalid OpenID4VP authorization request or DCQL query.
	ErrInvalidRequest = errors.New("delegation: invalid authorization request")
	// ErrPANDisallowed indicates a DCQL query attempted to request raw primary account numbers.
	ErrPANDisallowed = fmt.Errorf("%w: raw PAN claim paths are disallowed for DPC privacy minimization", ErrInvalidRequest)
)

// DCQLQuery models an OpenID4VP Digital Credentials Query Language (DCQL) query.
type DCQLQuery struct {
	Credentials    []CredentialQuery    `json:"credentials"`
	CredentialSets []CredentialSetQuery `json:"credential_sets,omitzero"`
}

// CredentialQuery requests a specific credential format, VCT values, and claim paths.
type CredentialQuery struct {
	ID     string         `json:"id"`
	Format string         `json:"format"`
	Meta   CredentialMeta `json:"meta"`
	Claims []ClaimQuery   `json:"claims,omitzero"`
}

// CredentialMeta constrains matching credentials by SD-JWT VC `vct` values.
type CredentialMeta struct {
	VCTValues []string `json:"vct_values"`
}

// ClaimPathElementKind identifies the type of an OpenID4VP 1.0 Section 7.1
// DCQL claims path pointer element.
type ClaimPathElementKind uint8

const (
	// ClaimPathElementInvalid is the zero value of [ClaimPathElementKind].
	ClaimPathElementInvalid ClaimPathElementKind = iota
	// ClaimPathElementString selects an object member by string key.
	ClaimPathElementString
	// ClaimPathElementIndex selects an array element by non-negative integer index.
	ClaimPathElementIndex
	// ClaimPathElementWildcard selects all elements of an array (JSON null).
	ClaimPathElementWildcard
)

// ClaimPathElement represents a single element in an OpenID4VP 1.0 Section 7.1
// DCQL claims path pointer: a string key, a non-negative integer array index,
// or a JSON null wildcard.
type ClaimPathElement struct {
	kind  ClaimPathElementKind
	key   string
	index int
}

// ClaimPathString returns a [ClaimPathElement] selecting an object property by key.
func ClaimPathString(key string) ClaimPathElement {
	return ClaimPathElement{kind: ClaimPathElementString, key: key}
}

// ClaimPathIndex returns a [ClaimPathElement] selecting an array element by non-negative integer index.
func ClaimPathIndex(index int) ClaimPathElement {
	return ClaimPathElement{kind: ClaimPathElementIndex, index: index}
}

// ClaimPathWildcard returns a [ClaimPathElement] representing a JSON null array wildcard.
func ClaimPathWildcard() ClaimPathElement {
	return ClaimPathElement{kind: ClaimPathElementWildcard}
}

// Kind returns the element kind.
func (e ClaimPathElement) Kind() ClaimPathElementKind {
	return e.kind
}

// Key returns the string key for a [ClaimPathElementString] element.
func (e ClaimPathElement) Key() string {
	return e.key
}

// Index returns the integer index for a [ClaimPathElementIndex] element.
func (e ClaimPathElement) Index() int {
	return e.index
}

// IsWildcard reports whether e is a JSON null array wildcard element.
func (e ClaimPathElement) IsWildcard() bool {
	return e.kind == ClaimPathElementWildcard
}

// Validate checks that e is a valid OpenID4VP 1.0 Section 7.1 claim path element
// and satisfies DPC PAN/CVV privacy minimization rules.
func (e ClaimPathElement) Validate() error {
	switch e.kind {
	case ClaimPathElementString:
		if strings.TrimSpace(e.key) == "" {
			return fmt.Errorf("%w: claim path segment must not be empty", ErrInvalidRequest)
		}
		if isDisallowedPANSegment(e.key) {
			return fmt.Errorf("%w: %q", ErrPANDisallowed, e.key)
		}
		return nil
	case ClaimPathElementIndex:
		if e.index < 0 {
			return fmt.Errorf("%w: claim path index must be non-negative, got %d", ErrInvalidRequest, e.index)
		}
		return nil
	case ClaimPathElementWildcard:
		return nil
	default:
		return fmt.Errorf("%w: invalid claim path element", ErrInvalidRequest)
	}
}

// MarshalJSON encodes e as a JSON string, non-negative integer, or null.
func (e ClaimPathElement) MarshalJSON() ([]byte, error) {
	switch e.kind {
	case ClaimPathElementString:
		return json.Marshal(e.key)
	case ClaimPathElementIndex:
		if e.index < 0 {
			return nil, fmt.Errorf("%w: claim path index must be non-negative, got %d", ErrInvalidRequest, e.index)
		}
		return json.Marshal(e.index)
	case ClaimPathElementWildcard:
		return []byte("null"), nil
	default:
		return nil, fmt.Errorf("%w: invalid claim path element", ErrInvalidRequest)
	}
}

// UnmarshalJSON decodes an OpenID4VP 1.0 Section 7.1 claim path element from a
// JSON string, non-negative integer, or null.
func (e *ClaimPathElement) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*e = ClaimPathWildcard()
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("%w: invalid claim path string element: %w", ErrInvalidRequest, err)
		}
		*e = ClaimPathString(s)
		return nil
	}
	if len(trimmed) > 0 && (trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')) {
		var num json.Number
		if err := json.Unmarshal(trimmed, &num); err != nil {
			return fmt.Errorf("%w: invalid claim path integer element: %w", ErrInvalidRequest, err)
		}
		idx, err := strconv.Atoi(string(trimmed))
		if err != nil {
			return fmt.Errorf("%w: claim path index must be an integer, got %s", ErrInvalidRequest, string(trimmed))
		}
		if idx < 0 {
			return fmt.Errorf("%w: claim path index must be non-negative, got %d", ErrInvalidRequest, idx)
		}
		*e = ClaimPathIndex(idx)
		return nil
	}
	return fmt.Errorf("%w: claim path element must be a string, non-negative integer, or null", ErrInvalidRequest)
}

// ClaimQuery selects an individual selectively-disclosable or flat claim path.
// When PathElements is non-empty, it is serialized under "path" instead of Path.
type ClaimQuery struct {
	Path         []string           `json:"path"`
	PathElements []ClaimPathElement `json:"-"`
}

// MarshalJSON encodes [ClaimQuery], serializing PathElements under "path" when
// populated and falling back to Path otherwise.
func (c ClaimQuery) MarshalJSON() ([]byte, error) {
	if len(c.PathElements) > 0 {
		return json.Marshal(struct {
			Path []ClaimPathElement `json:"path"`
		}{Path: c.PathElements})
	}
	return json.Marshal(struct {
		Path []string `json:"path"`
	}{Path: c.Path})
}

// UnmarshalJSON decodes a [ClaimQuery] "path" array into PathElements, and
// also populates Path when every element is a string key.
func (c *ClaimQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	canon, err := jcs.Canonicalize(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid claim query JSON: %w", ErrInvalidRequest, err)
	}
	var wire struct {
		Path []ClaimPathElement `json:"path"`
	}
	if err := json.Unmarshal(canon, &wire); err != nil {
		return err
	}
	c.PathElements = wire.Path
	allStrings := len(wire.Path) > 0
	for _, elem := range wire.Path {
		if elem.Kind() != ClaimPathElementString {
			allStrings = false
			break
		}
	}
	if allStrings {
		c.Path = make([]string, len(wire.Path))
		for i, elem := range wire.Path {
			c.Path[i] = elem.Key()
		}
	} else {
		c.Path = nil
	}
	return nil
}

// CredentialSetQuery groups alternative credential ID combinations satisfying a query.
type CredentialSetQuery struct {
	Options  [][]string `json:"options"`
	Required bool       `json:"required"`
}

// UnmarshalJSON decodes a [CredentialSetQuery], defaulting an omitted
// "required" key to true per OpenID4VP 1.0 Section 6.2.
func (c *CredentialSetQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	canon, err := jcs.Canonicalize(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid credential_set JSON: %w", ErrInvalidRequest, err)
	}
	var wire struct {
		Options  [][]string `json:"options"`
		Required *bool      `json:"required"`
	}
	if err := json.Unmarshal(canon, &wire); err != nil {
		return err
	}
	c.Options = wire.Options
	if wire.Required == nil {
		c.Required = true
	} else {
		c.Required = *wire.Required
	}
	return nil
}

// Validate checks DCQL query structural invariants and privacy rules.
func (q DCQLQuery) Validate() error {
	if len(q.Credentials) == 0 {
		return fmt.Errorf("%w: dcql_query.credentials must not be empty", ErrInvalidRequest)
	}
	if len(q.Credentials) > maxDCQLCredentials {
		return fmt.Errorf("%w: dcql_query.credentials exceeds max (%d)", ErrInvalidRequest, maxDCQLCredentials)
	}
	if len(q.CredentialSets) > maxDCQLCredentialSets {
		return fmt.Errorf("%w: dcql_query.credential_sets exceeds max (%d)", ErrInvalidRequest, maxDCQLCredentialSets)
	}
	seenIDs := make(map[string]struct{}, len(q.Credentials))
	for _, cred := range q.Credentials {
		if strings.TrimSpace(cred.ID) == "" {
			return fmt.Errorf("%w: dcql credential id is required", ErrInvalidRequest)
		}
		if _, dup := seenIDs[cred.ID]; dup {
			return fmt.Errorf("%w: duplicate dcql credential id %q", ErrInvalidRequest, cred.ID)
		}
		seenIDs[cred.ID] = struct{}{}
		if cred.Format != FormatDCSDJWT {
			return fmt.Errorf("%w: unsupported credential format %q (want %q)", ErrInvalidRequest, cred.Format, FormatDCSDJWT)
		}
		if len(cred.Meta.VCTValues) == 0 {
			return fmt.Errorf("%w: meta.vct_values is required", ErrInvalidRequest)
		}
		for _, vct := range cred.Meta.VCTValues {
			if strings.TrimSpace(vct) == "" {
				return fmt.Errorf("%w: empty vct_values entry", ErrInvalidRequest)
			}
		}
		if len(cred.Claims) > maxDCQLClaimsPerCred {
			return fmt.Errorf("%w: dcql credential %q claims exceeds max (%d)", ErrInvalidRequest, cred.ID, maxDCQLClaimsPerCred)
		}
		for _, claim := range cred.Claims {
			if len(claim.PathElements) == 0 && len(claim.Path) == 0 {
				return fmt.Errorf("%w: claim path must not be empty", ErrInvalidRequest)
			}
			if len(claim.PathElements) > maxDCQLPathDepth || len(claim.Path) > maxDCQLPathDepth {
				return fmt.Errorf("%w: claim path exceeds max depth (%d)", ErrInvalidRequest, maxDCQLPathDepth)
			}
			for _, elem := range claim.PathElements {
				if err := elem.Validate(); err != nil {
					return err
				}
			}
			for _, seg := range claim.Path {
				if strings.TrimSpace(seg) == "" {
					return fmt.Errorf("%w: claim path segment must not be empty", ErrInvalidRequest)
				}
				if isDisallowedPANSegment(seg) {
					return fmt.Errorf("%w: %q", ErrPANDisallowed, seg)
				}
			}
		}
	}
	for _, cs := range q.CredentialSets {
		if len(cs.Options) == 0 {
			return fmt.Errorf("%w: credential_set options must not be empty", ErrInvalidRequest)
		}
		for _, opt := range cs.Options {
			if len(opt) == 0 {
				return fmt.Errorf("%w: credential_set option must not be empty", ErrInvalidRequest)
			}
			for _, refID := range opt {
				if _, ok := seenIDs[refID]; !ok {
					return fmt.Errorf("%w: credential_set references unknown id %q", ErrInvalidRequest, refID)
				}
			}
		}
	}
	return nil
}

func isDisallowedPANSegment(seg string) bool {
	norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(seg)), "-", "_")
	switch norm {
	case "pan", "card_number", "cardnumber", "primary_account_number", "primaryaccountnumber",
		"account_number", "accountnumber", "cvv", "cvv2", "cvc", "cvc2",
		"security_code", "securitycode", "card_security_code", "card_verification_value", "card_verification_code":
		return true
	default:
		return false
	}
}

// DPCQueryBuilder constructs privacy-minimizing DCQL queries for `com.emvco.dpc`
// (or caller-specified VCTs).
type DPCQueryBuilder struct {
	credID     string
	vctValues  []string
	claims     []ClaimQuery
	sets       []CredentialSetQuery
	customPath bool
}

// NewDPCQueryBuilder initializes a privacy-minimized DCQL query builder for
// `com.emvco.dpc` targeting `card_last_four`, `card_network_code`, and `credential_id`.
func NewDPCQueryBuilder(credID string) *DPCQueryBuilder {
	if credID == "" {
		credID = DefaultDPCCredentialID
	}
	return &DPCQueryBuilder{
		credID:    credID,
		vctValues: []string{VCTEMVCoDPC},
		claims: []ClaimQuery{
			{Path: []string{"card_last_four"}},
			{Path: []string{"card_network_code"}},
			{Path: []string{"credential_id"}},
		},
	}
}

// VCTValues overrides the credential `meta.vct_values` filter.
func (b *DPCQueryBuilder) VCTValues(vcts ...string) *DPCQueryBuilder {
	b.vctValues = slices.Clone(vcts)
	return b
}

// Claims replaces the requested claim paths (PAN/CVV claim paths fail validation).
func (b *DPCQueryBuilder) Claims(paths ...[]string) *DPCQueryBuilder {
	b.customPath = true
	b.claims = make([]ClaimQuery, 0, len(paths))
	for _, p := range paths {
		b.claims = append(b.claims, ClaimQuery{Path: slices.Clone(p)})
	}
	return b
}

// AddClaim appends an additional requested claim path.
func (b *DPCQueryBuilder) AddClaim(path ...string) *DPCQueryBuilder {
	b.claims = append(b.claims, ClaimQuery{Path: slices.Clone(path)})
	return b
}

// AddClaimPath appends an additional requested claim path using typed
// OpenID4VP 1.0 Section 7.1 path elements (string keys, non-negative integer
// indices, and null wildcards).
func (b *DPCQueryBuilder) AddClaimPath(elements ...ClaimPathElement) *DPCQueryBuilder {
	b.claims = append(b.claims, ClaimQuery{PathElements: slices.Clone(elements)})
	return b
}

// AddCredentialSet appends a DCQL `credential_sets` entry.
func (b *DPCQueryBuilder) AddCredentialSet(required bool, options ...[]string) *DPCQueryBuilder {
	cloned := make([][]string, 0, len(options))
	for _, opt := range options {
		cloned = append(cloned, slices.Clone(opt))
	}
	b.sets = append(b.sets, CredentialSetQuery{
		Options:  cloned,
		Required: required,
	})
	return b
}

// Build validates and returns the constructed [DCQLQuery].
func (b *DPCQueryBuilder) Build() (DCQLQuery, error) {
	q := DCQLQuery{
		Credentials: []CredentialQuery{{
			ID:     b.credID,
			Format: FormatDCSDJWT,
			Meta: CredentialMeta{
				VCTValues: slices.Clone(b.vctValues),
			},
			Claims: slices.Clone(b.claims),
		}},
		CredentialSets: slices.Clone(b.sets),
	}
	if err := q.Validate(); err != nil {
		return DCQLQuery{}, err
	}
	return q, nil
}
