package delegation

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// OpenID4VP and Digital Credentials API (DPC) protocol constants.
const (
	ProtocolOpenID4VPUnsigned = "openid4vp-v1-unsigned"
	ResponseTypeVPToken       = "vp_token"
	ResponseModeDCAPI         = "dc_api"
	FormatDCSDJWT             = "dc+sd-jwt"
	VCTEMVCoDPC               = "com.emvco.dpc"
	ClientIDSchemeX509SANDNS = "x509_san_dns"
	//nolint:gosec // Default DCQL query identifier constant, not a secret.
	DefaultDPCCredentialID = "dpc_credential"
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

// ClaimQuery selects an individual selectively-disclosable or flat claim path.
type ClaimQuery struct {
	Path []string `json:"path"`
}

// CredentialSetQuery groups alternative credential ID combinations satisfying a query.
type CredentialSetQuery struct {
	Options  [][]string `json:"options"`
	Required bool       `json:"required,omitzero"`
}

// Validate checks DCQL query structural invariants and privacy rules.
func (q DCQLQuery) Validate() error {
	if len(q.Credentials) == 0 {
		return fmt.Errorf("%w: dcql_query.credentials must not be empty", ErrInvalidRequest)
	}
	seenIDs := make(map[string]struct{}, len(q.Credentials))
	for _, cred := range q.Credentials {
		if cred.ID == "" {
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
		for _, claim := range cred.Claims {
			if len(claim.Path) == 0 {
				return fmt.Errorf("%w: claim path must not be empty", ErrInvalidRequest)
			}
			for _, seg := range claim.Path {
				if seg == "" {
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
	switch strings.ToLower(strings.TrimSpace(seg)) {
	case "pan", "card_number", "primary_account_number", "account_number", "cvv", "cvc", "security_code":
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
