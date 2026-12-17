package vdc

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

const (
	// DefaultSDJWTTyp is the default JOSE typ header for issued AP2 SD-JWT credentials.
	DefaultSDJWTTyp = "vc+sd-jwt"
	// KeyBindingJWTTyp is the mandatory JOSE typ header for RFC 9901 Key Binding JWTs.
	KeyBindingJWTTyp = "kb+jwt"
	// DefaultMaxKeyBindingAge is the default maximum freshness window for kb+jwt iat timestamps.
	DefaultMaxKeyBindingAge = 5 * time.Minute
)

// IssueOptions configures RFC 9901 SD-JWT issuance.
type IssueOptions struct {
	Type                string
	KeyID               string
	X5C                 []string
	IncludeJWK          bool
	SDAlg               string
	DecoyCount          int
	SelectivelyDisclose []string
	DisclosureSpec      *DisclosureSpec
	CNF                 *JWK
}

// IssueOption mutates [IssueOptions] for fluent SD-JWT configuration.
type IssueOption func(*IssueOptions)

// WithSDAlg configures `_sd_alg` ("sha-256", "sha-384", or "sha-512").
func WithSDAlg(alg string) IssueOption {
	return func(o *IssueOptions) {
		o.SDAlg = alg
	}
}

// WithDecoyCount injects n cryptographically random decoy digests into `_sd`.
func WithDecoyCount(n int) IssueOption {
	return func(o *IssueOptions) {
		o.DecoyCount = n
	}
}

// WithDisclosureSpec attaches a recursive [DisclosureSpec] tree for nested
// objects and array element disclosures.
func WithDisclosureSpec(spec *DisclosureSpec) IssueOption {
	return func(o *IssueOptions) {
		o.DisclosureSpec = spec
	}
}

// WithSelectivelyDisclose marks top-level claim names as selectively disclosable.
func WithSelectivelyDisclose(claims ...string) IssueOption {
	return func(o *IssueOptions) {
		o.SelectivelyDisclose = append(o.SelectivelyDisclose, claims...)
	}
}

// NewIssueOptions builds an [IssueOptions] from functional [IssueOption] values.
func NewIssueOptions(opts ...IssueOption) IssueOptions {
	var cfg IssueOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// KeyBindingOptions configures RFC 9901 Key Binding JWT attachment.
type KeyBindingOptions struct {
	Audience     string
	Nonce        string
	IssuedAt     int64
	KeyID        string
	HolderSigner crypto.Signer
}

// MandateIssueOptions configures typed AP2 mandate SD-JWT issuance via
// [IssueOpenCheckoutMandate], [IssueOpenPaymentMandate],
// [IssueClosedCheckoutMandate], and [IssueClosedPaymentMandate].
type MandateIssueOptions struct {
	Type                string
	KeyID               string
	X5C                 []string
	IncludeJWK          bool
	SDAlg               string
	DecoyCount          int
	JTI                 string
	Issuer              string
	Subject             string
	Audience            string
	SelectivelyDisclose []string
	DisclosureSpec      *DisclosureSpec
	CNF                 *JWK
	KeyBinding          *KeyBindingOptions
}

// VerifySDJWTOptions configures RFC 9901 SD-JWT verification.
type VerifySDJWTOptions struct {
	IssuerKey         crypto.PublicKey
	AllowEmbeddedJWK  bool
	Now               time.Time
	ClockSkew         time.Duration
	AllowedAlgs       []string
	SupportedCrit     []string
	RequireKeyBinding bool
	// RequireExpiration rejects tokens lacking an exp claim when true.
	RequireExpiration bool
	// MaxKeyBindingAge caps how old a kb+jwt iat timestamp may be relative to Now.
	// Zero defaults to DefaultMaxKeyBindingAge (5m); a negative value disables the age check.
	MaxKeyBindingAge time.Duration
	RequiredClaims   []string
	ExpectedAudience string
	ExpectedNonce    string
	// StrictSaltEntropy requires every disclosure salt to carry >= 16 bytes
	// (>= 22 base64url characters) per RFC 9901 Section 4.2.1.
	StrictSaltEntropy bool
}

// ParsedSDJWT holds the verified claims, disclosures, holder cnf key, and KB-JWT metadata.
type ParsedSDJWT struct {
	Header            JWSHeader
	IssuerKey         *JWK
	SDAlg             string
	Claims            map[string]any
	DisclosedClaims   map[string]any
	UnresolvedDigests int
	CNF               *JWK
	HasKeyBinding     bool
	KBHeader          JWSHeader
	KBClaims          map[string]any
	RawWithoutKB      string
	RawToken          string
}

// DigestToken returns the unpadded base64url SHA-256 digest of a serialized VDC/SD-JWT string.
func DigestToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ClaimsMap converts a Go struct or JSON-serializable value into a claim map while
// preserving integer precision via json.Number.
func ClaimsMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshaling claims: %w", err)
	}
	return decodeJSONMap(raw)
}

// DecodeClaims converts a claims map back into dst (typically a pointer to a mandate struct).
func DecodeClaims(claims map[string]any, dst any) error {
	raw, err := json.Marshal(claims)
	if err != nil {
		return fmt.Errorf("marshaling claim map: %w", err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decoding claims into %T: %w", dst, err)
	}
	return nil
}

// IssueSDJWT creates an RFC 9901 SD-JWT formatted as `<issuer-jwt>~<d1>~...~<dn>~`.
func IssueSDJWT(signer crypto.Signer, claims map[string]any, opts IssueOptions) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	sdAlg := opts.SDAlg
	if sdAlg == "" {
		sdAlg = HashAlgSHA256
	}
	if !SupportedSDAlg(sdAlg) {
		return "", fmt.Errorf("%w: unsupported _sd_alg %q", ErrDisclosureTampered, sdAlg)
	}
	if opts.DecoyCount < 0 || opts.DecoyCount > MaxDecoyDigests {
		return "", fmt.Errorf("%w: decoy count %d out of range [0, %d]", ErrDisclosureTampered, opts.DecoyCount, MaxDecoyDigests)
	}
	for _, claimName := range opts.SelectivelyDisclose {
		if isDisallowedDisclosureClaim(claimName) {
			return "", fmt.Errorf("%w: cannot selectively disclose reserved claim %q", ErrDisclosureTampered, claimName)
		}
	}

	payload := make(map[string]any, len(claims)+4)
	maps.Copy(payload, claims)

	if opts.DisclosureSpec != nil {
		// Normalize typed Go structs/slices into generic JSON map/slice trees
		// so recursive DisclosureSpec traversal handles arbitrary nesting.
		norm, err := ClaimsMap(payload)
		if err != nil {
			return "", err
		}
		payload = norm
	}

	if opts.CNF != nil {
		if _, err := opts.CNF.PublicKey(); err != nil {
			return "", fmt.Errorf("%w: invalid cnf key: %w", ErrCNFKeyMismatch, err)
		}
		payload["cnf"] = map[string]any{"jwk": opts.CNF}
	}

	var spec *DisclosureSpec
	if opts.DisclosureSpec != nil || len(opts.SelectivelyDisclose) > 0 {
		merged := &DisclosureSpec{}
		if opts.DisclosureSpec != nil {
			*merged = *opts.DisclosureSpec
		}
		merged.SDKeys = append(slices.Clone(merged.SDKeys), opts.SelectivelyDisclose...)
		spec = merged
	}

	emitter := &sdEmitter{sdAlg: sdAlg}
	if spec != nil {
		transformed, err := emitter.applyToObject(payload, spec, 0)
		if err != nil {
			return "", err
		}
		payload = transformed
	}

	if opts.DecoyCount > 0 {
		decoys, err := generateDecoyDigests(sdAlg, opts.DecoyCount)
		if err != nil {
			return "", err
		}
		var digests []string
		if existing, ok := payload["_sd"].([]string); ok {
			digests = existing
		}
		digests = append(digests, decoys...)
		slices.Sort(digests)
		payload["_sd"] = digests
	}

	if len(emitter.disclosures) > 0 || opts.DecoyCount > 0 {
		payload["_sd_alg"] = sdAlg
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encoding SD-JWT payload: %w", err)
	}
	canonPayload, err := jcs.Canonicalize(rawPayload)
	if err != nil {
		return "", fmt.Errorf("canonicalizing SD-JWT payload: %w", err)
	}

	typ := opts.Type
	if typ == "" {
		typ = DefaultSDJWTTyp
	}
	hdr := JWSHeader{
		Typ: typ,
		Kid: opts.KeyID,
		X5C: slices.Clone(opts.X5C),
	}
	if opts.IncludeJWK {
		pubJWK, err := JWKFromPublicKey(signer.Public())
		if err != nil {
			return "", err
		}
		hdr.JWK = pubJWK
	}

	issuerJWT, err := SignJWS(signer, hdr, canonPayload)
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString(issuerJWT)
	sb.WriteByte('~')
	for _, d := range emitter.disclosures {
		sb.WriteString(d)
		sb.WriteByte('~')
	}
	return sb.String(), nil
}

// SelectDisclosures returns a derived SD-JWT presentation retaining only top-level
// disclosures whose claim names are listed in keepClaims (removing any prior KB-JWT).
func SelectDisclosures(sdJWT string, keepClaims ...string) (string, error) {
	keepSet := make(map[string]struct{}, len(keepClaims))
	for _, k := range keepClaims {
		keepSet[k] = struct{}{}
	}
	return SelectDisclosuresTree(sdJWT, func(node DisclosureNode) bool {
		if len(node.Path) == 0 && !node.IsArray {
			_, keep := keepSet[node.Name]
			return keep
		}
		return true
	})
}

// AttachKeyBinding appends an RFC 9901 Key Binding JWT (`typ: "kb+jwt"`) bound via
// `sd_hash` over the Issuer-signed JWT and presented disclosures.
func AttachKeyBinding(sdJWT string, holderSigner crypto.Signer, opts KeyBindingOptions) (string, error) {
	if holderSigner == nil {
		return "", fmt.Errorf("%w: nil holder signer", ErrSignatureInvalid)
	}
	if !strings.HasSuffix(sdJWT, "~") {
		return "", fmt.Errorf("%w: SD-JWT without KB-JWT must end with '~'", ErrDisclosureTampered)
	}
	parts := strings.Split(sdJWT, "~")
	if len(parts) < 2 || parts[0] == "" {
		return "", fmt.Errorf("%w: malformed SD-JWT", ErrDisclosureTampered)
	}
	for _, d := range parts[1 : len(parts)-1] {
		if d == "" {
			return "", fmt.Errorf("%w: empty disclosure segment", ErrDisclosureTampered)
		}
	}

	sdAlg, err := extractSDAlgFromCompactJWT(parts[0])
	if err != nil {
		return "", err
	}
	sdHash, err := DigestTokenWithAlg(sdAlg, sdJWT)
	if err != nil {
		return "", err
	}

	iat := opts.IssuedAt
	if iat == 0 {
		iat = time.Now().Unix()
	}

	kbClaims := map[string]any{
		"iat":     iat,
		"sd_hash": sdHash,
	}
	if opts.Audience != "" {
		kbClaims["aud"] = opts.Audience
	}
	if opts.Nonce != "" {
		kbClaims["nonce"] = opts.Nonce
	}

	kbRaw, err := json.Marshal(kbClaims)
	if err != nil {
		return "", fmt.Errorf("marshaling kb+jwt claims: %w", err)
	}
	kbCanon, err := jcs.Canonicalize(kbRaw)
	if err != nil {
		return "", fmt.Errorf("canonicalizing kb+jwt claims: %w", err)
	}

	kbJWT, err := SignJWS(holderSigner, JWSHeader{
		Typ: KeyBindingJWTTyp,
		Kid: opts.KeyID,
	}, kbCanon)
	if err != nil {
		return "", err
	}
	return sdJWT + kbJWT, nil
}

func extractSDAlgFromCompactJWT(compactJWT string) (string, error) {
	jwtParts := strings.Split(compactJWT, ".")
	if len(jwtParts) != 3 {
		return "", fmt.Errorf("%w: malformed issuer JWT", ErrSignatureInvalid)
	}
	payloadBytes, err := decodeStrictBase64URL(jwtParts[1])
	if err != nil {
		return "", fmt.Errorf("%w: decoding issuer JWT payload: %w", ErrSignatureInvalid, err)
	}
	claims, err := decodeJSONMap(payloadBytes)
	if err != nil {
		return "", fmt.Errorf("%w: decoding issuer JWT claims: %w", ErrSignatureInvalid, err)
	}
	if rawAlg, hasAlg := claims["_sd_alg"]; hasAlg {
		algStr, ok := rawAlg.(string)
		if !ok || !SupportedSDAlg(algStr) {
			return "", fmt.Errorf("%w: unsupported _sd_alg %v", ErrDisclosureTampered, rawAlg)
		}
		return algStr, nil
	}
	return HashAlgSHA256, nil
}

type mandateClaimMeta struct {
	mandateID string
	issuer    string
	subject   string
	issuedAt  int64
	notBefore int64
	expiresAt int64
}

// IssueOpenCheckoutMandate validates m, populates standard JWT registered
// claims (jti, iat, nbf, exp, iss, sub, aud), issues an RFC 9901 SD-JWT signed
// by signer, and attaches a kb+jwt signed by opts.KeyBinding.HolderSigner when
// opts.KeyBinding is non-nil.
func IssueOpenCheckoutMandate(signer crypto.Signer, m *mandate.OpenCheckoutMandate, opts MandateIssueOptions) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	return issueMandateSDJWT(signer, m, mandateClaimMeta{
		mandateID: m.MandateID,
		issuer:    m.Issuer,
		subject:   m.Subject,
		issuedAt:  m.IssuedAt,
		notBefore: m.NotBefore,
		expiresAt: m.ExpiresAt,
	}, opts)
}

// IssueOpenPaymentMandate validates m, populates standard JWT registered
// claims (jti, iat, nbf, exp, iss, sub, aud), issues an RFC 9901 SD-JWT signed
// by signer, and attaches a kb+jwt signed by opts.KeyBinding.HolderSigner when
// opts.KeyBinding is non-nil.
func IssueOpenPaymentMandate(signer crypto.Signer, m *mandate.OpenPaymentMandate, opts MandateIssueOptions) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	return issueMandateSDJWT(signer, m, mandateClaimMeta{
		mandateID: m.MandateID,
		issuer:    m.Issuer,
		subject:   m.Subject,
		issuedAt:  m.IssuedAt,
		notBefore: m.NotBefore,
		expiresAt: m.ExpiresAt,
	}, opts)
}

// IssueClosedCheckoutMandate validates m, populates standard JWT registered
// claims (jti, iat, nbf, exp, iss, sub, aud), issues an RFC 9901 SD-JWT signed
// by signer, and attaches a kb+jwt when opts.KeyBinding is non-nil.
func IssueClosedCheckoutMandate(signer crypto.Signer, m *mandate.ClosedCheckoutMandate, opts MandateIssueOptions) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	return issueMandateSDJWT(signer, m, mandateClaimMeta{
		mandateID: m.MandateID,
		issuedAt:  m.IssuedAt,
		notBefore: m.NotBefore,
		expiresAt: m.ExpiresAt,
	}, opts)
}

// IssueClosedPaymentMandate validates m, populates standard JWT registered
// claims (jti, iat, nbf, exp, iss, sub, aud), issues an RFC 9901 SD-JWT signed
// by signer, and attaches a kb+jwt when opts.KeyBinding is non-nil.
func IssueClosedPaymentMandate(signer crypto.Signer, m *mandate.ClosedPaymentMandate, opts MandateIssueOptions) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	return issueMandateSDJWT(signer, m, mandateClaimMeta{
		mandateID: m.MandateID,
		issuedAt:  m.IssuedAt,
		notBefore: m.NotBefore,
		expiresAt: m.ExpiresAt,
	}, opts)
}

func issueMandateSDJWT(signer crypto.Signer, m any, meta mandateClaimMeta, opts MandateIssueOptions) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	if opts.KeyBinding != nil && opts.KeyBinding.HolderSigner == nil {
		return "", fmt.Errorf("%w: key binding options require HolderSigner", ErrMissingKeyBinding)
	}

	claims, err := ClaimsMap(m)
	if err != nil {
		return "", err
	}
	claims["jti"] = cmp.Or(opts.JTI, meta.mandateID)
	if meta.issuedAt > 0 {
		claims["iat"] = meta.issuedAt
	}
	if meta.notBefore > 0 {
		claims["nbf"] = meta.notBefore
	}
	if meta.expiresAt > 0 {
		claims["exp"] = meta.expiresAt
	}
	if iss := cmp.Or(opts.Issuer, meta.issuer); iss != "" {
		claims["iss"] = iss
	}
	if sub := cmp.Or(opts.Subject, meta.subject); sub != "" {
		claims["sub"] = sub
	}
	if opts.Audience != "" {
		claims["aud"] = opts.Audience
	}

	cnf := opts.CNF
	if cnf == nil && opts.KeyBinding != nil {
		cnf, err = JWKFromPublicKey(opts.KeyBinding.HolderSigner.Public())
		if err != nil {
			return "", fmt.Errorf("%w: invalid HolderSigner public key: %w", ErrCNFKeyMismatch, err)
		}
	}

	sdJWT, err := IssueSDJWT(signer, claims, IssueOptions{
		Type:                opts.Type,
		KeyID:               opts.KeyID,
		IncludeJWK:          opts.IncludeJWK,
		SDAlg:               opts.SDAlg,
		DecoyCount:          opts.DecoyCount,
		SelectivelyDisclose: opts.SelectivelyDisclose,
		DisclosureSpec:      opts.DisclosureSpec,
		CNF:                 cnf,
	})
	if err != nil {
		return "", err
	}
	if opts.KeyBinding != nil {
		return AttachKeyBinding(sdJWT, opts.KeyBinding.HolderSigner, *opts.KeyBinding)
	}
	return sdJWT, nil
}

// ParseUnverifiedSDJWT parses the JWT payload and resolves disclosures of a single
// SD-JWT segment WITHOUT verifying JWS signatures or timestamps. Callers must only
// use the result for key discovery or after prior trusted verification.
func ParseUnverifiedSDJWT(token string) (*ParsedSDJWT, error) {
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, fmt.Errorf("%w: invalid empty or whitespace SD-JWT", ErrSignatureInvalid)
	}
	parts := strings.Split(token, "~")
	if len(parts) < 2 || parts[0] == "" {
		return nil, fmt.Errorf("%w: SD-JWT missing '~' framing", ErrSignatureInvalid)
	}
	for _, d := range parts[1 : len(parts)-1] {
		if d == "" {
			return nil, fmt.Errorf("%w: empty intermediate disclosure segment", ErrDisclosureTampered)
		}
	}
	jwtParts := strings.Split(parts[0], ".")
	if len(jwtParts) != 3 || jwtParts[1] == "" {
		return nil, fmt.Errorf("%w: malformed SD-JWT issuer JWT", ErrSignatureInvalid)
	}
	hdr, err := ParseUnverifiedJWSHeader(parts[0])
	if err != nil {
		return nil, err
	}
	rawPayload, err := base64.RawURLEncoding.Strict().DecodeString(jwtParts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decoding SD-JWT payload: %w", ErrSignatureInvalid, err)
	}
	if _, err := jcs.Canonicalize(rawPayload); err != nil {
		return nil, fmt.Errorf("%w: malformed SD-JWT payload JSON: %w", ErrSignatureInvalid, err)
	}
	claims, err := decodeJSONMap(rawPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding SD-JWT claims: %w", ErrSignatureInvalid, err)
	}
	sdAlg := HashAlgSHA256
	if rawAlg, hasAlg := claims["_sd_alg"]; hasAlg {
		if s, ok := rawAlg.(string); ok && SupportedSDAlg(s) {
			sdAlg = s
		}
	}
	disclosed, unresolvedCount, err := resolveDisclosuresTree(claims, parts[1:len(parts)-1], resolveConfig{
		maxDepth: MaxSDNestingDepth,
	})
	if err != nil {
		return nil, err
	}
	cnfJWK, _ := extractCNF(claims)
	return &ParsedSDJWT{
		Header:            hdr,
		SDAlg:             sdAlg,
		Claims:            claims,
		DisclosedClaims:   disclosed,
		UnresolvedDigests: unresolvedCount,
		CNF:               cnfJWK,
		RawWithoutKB:      strings.Join(parts[:len(parts)-1], "~") + "~",
		RawToken:          token,
	}, nil
}

// ParseAndVerifySDJWT verifies an RFC 9901 SD-JWT, validates all headers, signatures,
// time windows, disclosures, required claims, and any attached or required KB-JWT.
func ParseAndVerifySDJWT(token string, opts VerifySDJWTOptions) (*ParsedSDJWT, error) {
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, fmt.Errorf("%w: empty or whitespace-containing SD-JWT", ErrSignatureInvalid)
	}

	parts := strings.Split(token, "~")
	if len(parts) < 2 || parts[0] == "" {
		return nil, fmt.Errorf("%w: SD-JWT must contain at least one '~' separator", ErrSignatureInvalid)
	}
	for _, d := range parts[1 : len(parts)-1] {
		if d == "" {
			return nil, fmt.Errorf("%w: empty intermediate disclosure segment", ErrDisclosureTampered)
		}
	}

	issuerJWS, err := VerifyJWS(opts.IssuerKey, parts[0], JWSVerifyOptions{
		AllowedAlgs:      opts.AllowedAlgs,
		SupportedCrit:    opts.SupportedCrit,
		AllowEmbeddedJWK: opts.AllowEmbeddedJWK,
	})
	if err != nil {
		return nil, err
	}

	if _, err := jcs.Canonicalize(issuerJWS.Payload); err != nil {
		return nil, fmt.Errorf("%w: malformed JWT payload JSON: %w", ErrSignatureInvalid, err)
	}

	claims, err := decodeJSONMap(issuerJWS.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding JWT claims: %w", ErrSignatureInvalid, err)
	}

	sdAlg := HashAlgSHA256
	if rawAlg, hasAlg := claims["_sd_alg"]; hasAlg {
		if s, ok := rawAlg.(string); ok && SupportedSDAlg(s) {
			sdAlg = s
		}
	}

	disclosed, unresolvedCount, err := resolveDisclosuresTree(claims, parts[1:len(parts)-1], resolveConfig{
		strictSalt: opts.StrictSaltEntropy,
		maxDepth:   MaxSDNestingDepth,
	})
	if err != nil {
		return nil, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := validateJWTTimes(claims, now, opts.ClockSkew, opts.RequireExpiration); err != nil {
		return nil, err
	}

	for _, req := range opts.RequiredClaims {
		if _, ok := claims[req]; !ok {
			if unresolvedCount > 0 {
				return nil, fmt.Errorf("%w: required disclosed claim %q was stripped", ErrDisclosureTampered, req)
			}
			return nil, fmt.Errorf("%w: missing required claim %q", ErrDisclosureTampered, req)
		}
	}

	cnfJWK, err := extractCNF(claims)
	if err != nil {
		return nil, err
	}

	rawWithoutKB := strings.Join(parts[:len(parts)-1], "~") + "~"
	kbPart := parts[len(parts)-1]

	parsed := &ParsedSDJWT{
		Header:            issuerJWS.Header,
		IssuerKey:         issuerJWS.Key,
		SDAlg:             sdAlg,
		Claims:            claims,
		DisclosedClaims:   disclosed,
		UnresolvedDigests: unresolvedCount,
		CNF:               cnfJWK,
		RawWithoutKB:      rawWithoutKB,
		RawToken:          token,
	}

	if opts.ExpectedAudience != "" {
		if rawAud, hasAud := claims["aud"]; hasAud {
			if !audienceMatches(rawAud, opts.ExpectedAudience) {
				return nil, fmt.Errorf("%w: issuer jwt aud mismatch", ErrSignatureInvalid)
			}
		}
	}

	if kbPart == "" {
		if opts.RequireKeyBinding {
			return nil, ErrMissingKeyBinding
		}
		if opts.ExpectedAudience != "" {
			if _, hasAud := claims["aud"]; !hasAud {
				return nil, fmt.Errorf("%w: missing aud claim for expected audience", ErrSignatureInvalid)
			}
		}
		if opts.ExpectedNonce != "" {
			nonce, ok := claims["nonce"].(string)
			if !ok || !hmac.Equal([]byte(nonce), []byte(opts.ExpectedNonce)) {
				return nil, fmt.Errorf("%w: missing or mismatched nonce without kb+jwt", ErrSignatureInvalid)
			}
		}
		return parsed, nil
	}

	if cnfJWK == nil {
		return nil, fmt.Errorf("%w: kb+jwt presented without cnf claim", ErrCNFKeyMismatch)
	}
	cnfPub, err := cnfJWK.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid cnf key: %w", ErrCNFKeyMismatch, err)
	}

	kbJWS, err := VerifyJWS(cnfPub, kbPart, JWSVerifyOptions{
		AllowedAlgs:   opts.AllowedAlgs,
		SupportedCrit: opts.SupportedCrit,
		ExpectedTyp:   KeyBindingJWTTyp,
	})
	if err != nil {
		if errorsAreAlgOrCrit(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: kb+jwt verification: %w", ErrCNFKeyMismatch, err)
	}

	if _, err := jcs.Canonicalize(kbJWS.Payload); err != nil {
		return nil, fmt.Errorf("%w: malformed kb+jwt payload: %w", ErrSignatureInvalid, err)
	}
	kbClaims, err := decodeJSONMap(kbJWS.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding kb+jwt claims: %w", ErrSignatureInvalid, err)
	}

	sdHash, ok := kbClaims["sd_hash"].(string)
	if !ok || sdHash == "" {
		return nil, fmt.Errorf("%w: missing kb+jwt sd_hash", ErrDisclosureTampered)
	}
	expectedSDHash, err := DigestTokenWithAlg(sdAlg, rawWithoutKB)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(sdHash), []byte(expectedSDHash)) {
		return nil, fmt.Errorf("%w: kb+jwt sd_hash mismatch", ErrDisclosureTampered)
	}

	if err := validateKBTimes(kbClaims, now, opts.ClockSkew, opts.MaxKeyBindingAge); err != nil {
		return nil, err
	}
	if opts.ExpectedAudience != "" {
		if aud, _ := kbClaims["aud"].(string); aud != opts.ExpectedAudience {
			return nil, fmt.Errorf("%w: kb+jwt aud %q mismatch", ErrSignatureInvalid, aud)
		}
	}
	if opts.ExpectedNonce != "" {
		if nonce, ok := kbClaims["nonce"].(string); !ok || !hmac.Equal([]byte(nonce), []byte(opts.ExpectedNonce)) {
			return nil, fmt.Errorf("%w: kb+jwt nonce mismatch", ErrSignatureInvalid)
		}
	}

	parsed.HasKeyBinding = true
	parsed.KBHeader = kbJWS.Header
	parsed.KBClaims = kbClaims
	return parsed, nil
}

func errorsAreAlgOrCrit(err error) bool {
	return errors.Is(err, ErrAlgDisallowed) || errors.Is(err, ErrCritUnsupported)
}

func audienceMatches(rawAud any, expected string) bool {
	switch aud := rawAud.(type) {
	case string:
		return aud == expected
	case []any:
		if len(aud) == 0 {
			return false
		}
		matched := false
		for _, item := range aud {
			s, ok := item.(string)
			if !ok {
				return false
			}
			if s == expected {
				matched = true
			}
		}
		return matched
	case []string:
		return slices.Contains(aud, expected)
	default:
		return false
	}
}

func decodeJSONMap(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	return m, nil
}

// isDisallowedDisclosureClaim reports whether claimName is forbidden from
// selective disclosure per RFC 9901 Section 9.8 (validity, issuer, and key
// binding claims) or SD-JWT structural claim rules.
func isDisallowedDisclosureClaim(claimName string) bool {
	switch claimName {
	case "", "_sd", "_sd_alg", "...", "exp", "nbf", "iat", "iss", "cnf":
		return true
	default:
		return false
	}
}

func extractCNF(claims map[string]any) (*JWK, error) {
	rawCNF, hasCNF := claims["cnf"]
	if !hasCNF || rawCNF == nil {
		return nil, nil
	}
	cnfMap, ok := rawCNF.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: cnf claim must be an object", ErrCNFKeyMismatch)
	}
	rawJWK, ok := cnfMap["jwk"]
	if !ok || rawJWK == nil {
		return nil, fmt.Errorf("%w: cnf.jwk is required", ErrCNFKeyMismatch)
	}
	jwkBytes, err := json.Marshal(rawJWK)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding cnf.jwk: %w", ErrCNFKeyMismatch, err)
	}
	var jwk JWK
	if err := json.Unmarshal(jwkBytes, &jwk); err != nil {
		return nil, fmt.Errorf("%w: decoding cnf.jwk: %w", ErrCNFKeyMismatch, err)
	}
	if _, err := jwk.PublicKey(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCNFKeyMismatch, err)
	}
	return &jwk, nil
}

func validateJWTTimes(claims map[string]any, now time.Time, skew time.Duration, requireExp bool) error {
	nowUnix := now.Unix()
	if skew < 0 {
		skew = 0
	}
	skewSec := int64(skew.Seconds())

	if rawNBF, ok := claims["nbf"]; ok {
		nbf, err := parseClaimInt64(rawNBF)
		if err != nil {
			return fmt.Errorf("%w: invalid nbf: %w", ErrNotYetValid, err)
		}
		if nowUnix+skewSec < nbf {
			return fmt.Errorf("%w: current time %d precedes nbf %d", ErrNotYetValid, nowUnix, nbf)
		}
	}
	if rawExp, ok := claims["exp"]; ok {
		exp, err := parseClaimInt64(rawExp)
		if err != nil {
			return fmt.Errorf("%w: invalid exp: %w", ErrExpired, err)
		}
		if nowUnix-skewSec >= exp {
			return fmt.Errorf("%w: current time %d reached exp %d", ErrExpired, nowUnix, exp)
		}
	} else if requireExp {
		return fmt.Errorf("%w: missing required exp claim", ErrExpired)
	}
	return nil
}

func validateKBTimes(kbClaims map[string]any, now time.Time, skew, maxAge time.Duration) error {
	rawIAT, ok := kbClaims["iat"]
	if !ok {
		return fmt.Errorf("%w: kb+jwt missing required iat claim", ErrSignatureInvalid)
	}
	iat, err := parseClaimInt64(rawIAT)
	if err != nil {
		return fmt.Errorf("%w: invalid kb+jwt iat: %w", ErrSignatureInvalid, err)
	}
	if skew < 0 {
		skew = 0
	}
	nowUnix := now.Unix()
	skewSec := int64(skew.Seconds())
	if iat > nowUnix+skewSec {
		return fmt.Errorf("%w: kb+jwt iat %d is in the future", ErrNotYetValid, iat)
	}
	if maxAge == 0 {
		maxAge = DefaultMaxKeyBindingAge
	}
	if maxAge > 0 {
		maxAgeSec := int64(maxAge.Seconds())
		if nowUnix-iat > maxAgeSec+skewSec {
			return fmt.Errorf("%w: kb+jwt iat %d exceeds max age %s", ErrExpired, iat, maxAge)
		}
	}
	return nil
}

func parseClaimInt64(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		f, err := x.Float64()
		if err != nil {
			return 0, err
		}
		return floatToInt64Checked(f)
	case float64:
		return floatToInt64Checked(x)
	case int64:
		return x, nil
	default:
		return 0, fmt.Errorf("unexpected numeric type %T (RFC 7519 NumericDate must be a JSON number)", v)
	}
}

func floatToInt64Checked(f float64) (int64, error) {
	const (
		minInt64Float = -9223372036854775808.0 // -2^63
		maxInt64Float = 9223372036854775808.0  //  2^63 (exclusive upper bound)
	)
	if math.IsNaN(f) || math.IsInf(f, 0) || f < minInt64Float || f >= maxInt64Float {
		return 0, fmt.Errorf("numeric claim %v out of int64 range", f)
	}
	return int64(f), nil
}
