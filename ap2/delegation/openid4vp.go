package delegation

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

// DPCRequest wraps an OpenID4VP authorization request for W3C Digital
// Credentials API (`navigator.credentials.get`) mediation.
type DPCRequest struct {
	Protocol string               `json:"protocol"`
	Request  AuthorizationRequest `json:"data"`
}

// AuthorizationRequest models an unsigned or signed OpenID4VP request targeting `dc_api`.
type AuthorizationRequest struct {
	ResponseType    string          `json:"response_type"`
	ResponseMode    string          `json:"response_mode"`
	Nonce           string          `json:"nonce"`
	DCQLQuery       DCQLQuery       `json:"dcql_query"`
	TransactionData []string        `json:"transaction_data,omitzero"`
	ClientMetadata  *ClientMetadata `json:"client_metadata,omitzero"`
	ClientID        string          `json:"client_id,omitzero"`
}

// ClientMetadata declares the relying party's supported presentation formats.
type ClientMetadata struct {
	// ClientIDScheme is a legacy OpenID4VP draft field removed in OpenID4VP 1.0.
	//
	// Deprecated: OpenID4VP 1.0 removed client_id_scheme; unsigned dc_api
	// requests omit client_id_scheme.
	ClientIDScheme string             `json:"client_id_scheme,omitzero"`
	VPFormats      VPFormatsSupported `json:"vp_formats_supported"`
}

// VPFormatsSupported declares OpenID4VP `dc+sd-jwt` format algorithm capabilities.
type VPFormatsSupported struct {
	DCSDJWT *SDJWTFormatsSupported `json:"dc+sd-jwt,omitzero"`
}

// SDJWTFormatsSupported lists allowed JWS algorithms for issuer SD-JWTs and holder KB-JWTs.
type SDJWTFormatsSupported struct {
	SDJWTAlgValues []string `json:"sd-jwt_alg_values"`
	KBJWTAlgValues []string `json:"kb-jwt_alg_values"`
}

// Validate checks normative OpenID4VP `dc_api` request fields, high-entropy nonce
// (>=16 bytes decoded or >=22 base64url characters), supported algorithms, and DCQL.
func (r DPCRequest) Validate() error {
	if r.Protocol == "" {
		return fmt.Errorf("%w: protocol is required", ErrInvalidRequest)
	}
	if r.Request.ResponseType != ResponseTypeVPToken {
		return fmt.Errorf("%w: response_type %q, want %q", ErrInvalidRequest, r.Request.ResponseType, ResponseTypeVPToken)
	}
	if r.Request.ResponseMode != ResponseModeDCAPI {
		return fmt.Errorf("%w: response_mode %q, want %q", ErrInvalidRequest, r.Request.ResponseMode, ResponseModeDCAPI)
	}
	if r.Protocol == ProtocolOpenID4VPUnsigned && r.Request.ClientID != "" {
		return fmt.Errorf("%w: client_id must not be set on %s requests", ErrInvalidRequest, ProtocolOpenID4VPUnsigned)
	}
	if !hasSufficientNonceEntropy(r.Request.Nonce) {
		return fmt.Errorf("%w: nonce requires at least 128 bits of entropy (>=16 decoded bytes or >=22 url-safe chars)", ErrInvalidRequest)
	}
	if err := r.Request.DCQLQuery.Validate(); err != nil {
		return err
	}
	if r.Request.ClientMetadata == nil || r.Request.ClientMetadata.VPFormats.DCSDJWT == nil {
		return fmt.Errorf("%w: client_metadata.vp_formats_supported[dc+sd-jwt] is required", ErrInvalidRequest)
	}
	fmts := r.Request.ClientMetadata.VPFormats.DCSDJWT
	if len(fmts.SDJWTAlgValues) == 0 || len(fmts.KBJWTAlgValues) == 0 {
		return fmt.Errorf("%w: sd-jwt_alg_values and kb-jwt_alg_values must both be non-empty", ErrInvalidRequest)
	}
	for _, alg := range fmts.SDJWTAlgValues {
		if !isAllowedJWSAlg(alg) {
			return fmt.Errorf("%w: unsupported sd-jwt_alg_values entry %q", ErrInvalidRequest, alg)
		}
	}
	for _, alg := range fmts.KBJWTAlgValues {
		if !isAllowedJWSAlg(alg) {
			return fmt.Errorf("%w: unsupported kb-jwt_alg_values entry %q", ErrInvalidRequest, alg)
		}
	}
	if len(r.Request.TransactionData) > maxTransactionDataEntries {
		return fmt.Errorf("%w: transaction_data exceeds max entries (%d)", ErrInvalidRequest, maxTransactionDataEntries)
	}
	for i, td := range r.Request.TransactionData {
		if _, err := decodeStrictBase64URL(td); err != nil {
			return fmt.Errorf("%w: transaction_data[%d] invalid base64url: %w", ErrInvalidRequest, i, err)
		}
	}
	return nil
}

// MarshalJSON validates and serializes the [DPCRequest] payload.
func (r DPCRequest) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if r.Protocol == ProtocolOpenID4VPUnsigned && r.Request.ClientMetadata != nil && r.Request.ClientMetadata.ClientIDScheme != "" {
		cm := *r.Request.ClientMetadata
		cm.ClientIDScheme = ""
		r.Request.ClientMetadata = &cm
	}
	type alias DPCRequest
	return json.Marshal(alias(r))
}

func isAllowedJWSAlg(alg string) bool {
	switch alg {
	case vdc.AlgES256, vdc.AlgES384, vdc.AlgES512, vdc.AlgEdDSA:
		return true
	default:
		return false
	}
}

func hasSufficientNonceEntropy(nonce string) bool {
	if nonce == "" || strings.TrimSpace(nonce) != nonce || strings.ContainsAny(nonce, " \t\r\n") {
		return false
	}
	if decoded, err := base64.RawURLEncoding.Strict().DecodeString(nonce); err == nil && len(decoded) >= 16 {
		return true
	}
	if len(nonce) < 22 {
		return false
	}
	for i := range len(nonce) {
		c := nonce[i]
		isUnreserved := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
		if !isUnreserved {
			return false
		}
	}
	return true
}

// GenerateHighEntropyNonce returns a CSPRNG 32-byte (256-bit) unpadded base64url nonce.
func GenerateHighEntropyNonce() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("%w: generating nonce: %w", ErrInvalidRequest, err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

// DPCRequestBuilder fluently constructs and validates [DPCRequest] payloads.
type DPCRequestBuilder struct {
	req DPCRequest
}

// NewDPCRequestBuilder initializes a [DPCRequestBuilder] configured for
// `openid4vp-v1-unsigned`, `vp_token`, `dc_api`, and AP2 `dc+sd-jwt` algorithms.
func NewDPCRequestBuilder() *DPCRequestBuilder {
	return &DPCRequestBuilder{
		req: DPCRequest{
			Protocol: ProtocolOpenID4VPUnsigned,
			Request: AuthorizationRequest{
				ResponseType: ResponseTypeVPToken,
				ResponseMode: ResponseModeDCAPI,
				ClientMetadata: &ClientMetadata{
					VPFormats: VPFormatsSupported{
						DCSDJWT: &SDJWTFormatsSupported{
							SDJWTAlgValues: []string{vdc.AlgES256, vdc.AlgES384, vdc.AlgEdDSA},
							KBJWTAlgValues: []string{vdc.AlgES256, vdc.AlgES384, vdc.AlgEdDSA},
						},
					},
				},
			},
		},
	}
}

// Nonce sets the cryptographic authorization request nonce.
func (b *DPCRequestBuilder) Nonce(nonce string) *DPCRequestBuilder {
	b.req.Request.Nonce = nonce
	return b
}

// ClientID sets an optional relying party client_id (e.g., DNS SAN domain).
func (b *DPCRequestBuilder) ClientID(clientID string) *DPCRequestBuilder {
	b.req.Request.ClientID = clientID
	return b
}

// ClientIDScheme sets client_metadata.client_id_scheme.
//
// Deprecated: OpenID4VP 1.0 removed client_id_scheme; unsigned dc_api
// requests omit client_id_scheme.
func (b *DPCRequestBuilder) ClientIDScheme(scheme string) *DPCRequestBuilder {
	if b.req.Request.ClientMetadata == nil {
		b.req.Request.ClientMetadata = &ClientMetadata{}
	}
	b.req.Request.ClientMetadata.ClientIDScheme = scheme
	return b
}

// VPAlgorithms overrides allowed SD-JWT and KB-JWT JWS algorithms.
func (b *DPCRequestBuilder) VPAlgorithms(sdAlgs, kbAlgs []string) *DPCRequestBuilder {
	if b.req.Request.ClientMetadata == nil {
		b.req.Request.ClientMetadata = &ClientMetadata{}
	}
	b.req.Request.ClientMetadata.VPFormats.DCSDJWT = &SDJWTFormatsSupported{
		SDJWTAlgValues: slices.Clone(sdAlgs),
		KBJWTAlgValues: slices.Clone(kbAlgs),
	}
	return b
}

// DCQLQuery sets the DCQL query structure.
func (b *DPCRequestBuilder) DCQLQuery(q DCQLQuery) *DPCRequestBuilder {
	b.req.Request.DCQLQuery = q
	return b
}

// TransactionData sets the pre-encoded unpadded base64url `transaction_data` entries.
func (b *DPCRequestBuilder) TransactionData(entries []string) *DPCRequestBuilder {
	b.req.Request.TransactionData = slices.Clone(entries)
	return b
}

// Build validates and returns the [DPCRequest]. If Nonce is empty, a 256-bit
// CSPRNG nonce is generated automatically.
func (b *DPCRequestBuilder) Build() (DPCRequest, error) {
	out := b.req
	if out.Request.Nonce == "" {
		n, err := GenerateHighEntropyNonce()
		if err != nil {
			return DPCRequest{}, err
		}
		out.Request.Nonce = n
	}
	if err := out.Validate(); err != nil {
		return DPCRequest{}, err
	}
	return out, nil
}
