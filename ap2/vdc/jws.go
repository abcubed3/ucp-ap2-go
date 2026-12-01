package vdc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
)

// Supported JWS algorithms.
const (
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"
	AlgNone  = "none"
)

var (
	// ErrAlgDisallowed indicates an unsupported, disallowed ("none"), or key-mismatched JWS algorithm.
	ErrAlgDisallowed = errors.New("vdc: algorithm disallowed or mismatched")
	// ErrCritUnsupported indicates an unrecognized, malformed, or unsatisfied JWS crit header.
	ErrCritUnsupported = errors.New("vdc: unsupported crit header")
	// ErrSignatureInvalid indicates a malformed token or failed cryptographic signature check.
	ErrSignatureInvalid = errors.New("vdc: signature invalid")
	// ErrExpired indicates the token or mandate has passed its exp timestamp.
	ErrExpired = errors.New("vdc: token expired")
	// ErrNotYetValid indicates the token is not valid before its nbf timestamp.
	ErrNotYetValid = errors.New("vdc: token not yet valid")
	// ErrCNFKeyMismatch indicates missing or mismatched cnf proof-of-possession key.
	ErrCNFKeyMismatch = errors.New("vdc: cnf key mismatch")
	// ErrDisclosureTampered indicates tampered, duplicate, or stripped required SD-JWT disclosures or sd_hash mismatch.
	ErrDisclosureTampered = errors.New("vdc: disclosure tampered")
	// ErrMissingKeyBinding indicates a required kb+jwt was omitted.
	ErrMissingKeyBinding = errors.New("vdc: missing key binding jwt")
)

// JWSHeader models the JOSE protected header fields used by AP2 VDCs and receipts.
type JWSHeader struct {
	Alg  string   `json:"alg"`
	Typ  string   `json:"typ,omitzero"`
	Kid  string   `json:"kid,omitzero"`
	Crit []string `json:"crit,omitzero"`
	JWK  *JWK     `json:"jwk,omitzero"`
}

// JWSVerifyOptions configures signature and header verification.
type JWSVerifyOptions struct {
	AllowedAlgs   []string
	SupportedCrit []string
	ExpectedTyp   string
	// AllowEmbeddedJWK allows using header.JWK when pub is nil. Must only be used
	// when the caller subsequently validates the returned Key thumbprint against a trusted root.
	AllowEmbeddedJWK bool
}

// ParsedJWS contains the verified JWS header, payload bytes, and signer JWK.
type ParsedJWS struct {
	Header    JWSHeader
	RawHeader map[string]json.RawMessage
	Payload   []byte
	Key       *JWK
}

// CachedPublicKeySigner wraps a [crypto.Signer] (such as a Cloud KMS or HSM
// signer), eagerly validating at construction that its public key is an
// *ecdsa.PublicKey on P-256 or an ed25519.PublicKey and caching the public key
// so subsequent [SignJWS] and [IssueSDJWT] calls never invoke signer.Public()
// per signature.
type CachedPublicKeySigner struct {
	signer crypto.Signer
	pub    crypto.PublicKey
	jwk    *JWK
	alg    string
}

var _ crypto.Signer = (*CachedPublicKeySigner)(nil)

// NewCachedPublicKeySigner validates signer.Public() once (requiring ECDSA
// P-256 or Ed25519) and returns a [CachedPublicKeySigner] that caches the key
// for all future Public() and Sign() calls.
func NewCachedPublicKeySigner(signer crypto.Signer) (*CachedPublicKeySigner, error) {
	if signer == nil {
		return nil, fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	if cached, ok := signer.(*CachedPublicKeySigner); ok {
		if cached == nil || cached.signer == nil {
			return nil, fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
		}
		return cached, nil
	}
	pub := signer.Public()
	jwk, err := JWKFromPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	alg, err := jwk.Algorithm()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	return &CachedPublicKeySigner{
		signer: signer,
		pub:    pub,
		jwk:    jwk,
		alg:    alg,
	}, nil
}

// Public returns the cached validated public key without calling the
// underlying signer's Public() method again.
func (s *CachedPublicKeySigner) Public() crypto.PublicKey {
	if s == nil {
		return nil
	}
	return s.pub
}

// Sign delegates cryptographic signing to the wrapped [crypto.Signer].
func (s *CachedPublicKeySigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s == nil || s.signer == nil {
		return nil, fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	return s.signer.Sign(rng, digest, opts)
}

// Algorithm returns the JWA signing algorithm ("ES256" or "EdDSA") for the
// cached public key.
func (s *CachedPublicKeySigner) Algorithm() string {
	if s == nil {
		return ""
	}
	return s.alg
}

// JWK returns a defensive copy of the cached public [JWK].
func (s *CachedPublicKeySigner) JWK() *JWK {
	if s == nil || s.jwk == nil {
		return nil
	}
	cp := *s.jwk
	cp.KeyOps = slices.Clone(s.jwk.KeyOps)
	return &cp
}

// SignJWS signs payload as an RFC 7515 compact JWS using ES256 or EdDSA.
// If header.Alg is empty, it is inferred from signer.Public().
func SignJWS(signer crypto.Signer, header JWSHeader, payload []byte) (string, error) {
	encodedHeader, encodedPayload, sig, err := signRawJWS(signer, header, payload, false)
	if err != nil {
		return "", err
	}
	return encodedHeader + "." + encodedPayload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// SignDetachedJWS signs payload as an RFC 7515 Appendix F detached JWS (`<header>..<sig>`).
func SignDetachedJWS(signer crypto.Signer, header JWSHeader, payload []byte) (string, error) {
	encodedHeader, _, sig, err := signRawJWS(signer, header, payload, true)
	if err != nil {
		return "", err
	}
	return encodedHeader + ".." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func signRawJWS(signer crypto.Signer, header JWSHeader, payload []byte, detached bool) (string, string, []byte, error) {
	if signer == nil {
		return "", "", nil, fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	pubJWK, err := JWKFromPublicKey(signer.Public())
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	keyAlg, err := pubJWK.Algorithm()
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	if header.Alg == "" {
		header.Alg = keyAlg
	} else if header.Alg != keyAlg {
		return "", "", nil, fmt.Errorf("%w: header alg %q incompatible with key alg %q", ErrAlgDisallowed, header.Alg, keyAlg)
	}

	hdrBytes, err := json.Marshal(header)
	if err != nil {
		return "", "", nil, fmt.Errorf("marshaling JWS header: %w", err)
	}
	canonHdr, err := jcs.Canonicalize(hdrBytes)
	if err != nil {
		return "", "", nil, fmt.Errorf("canonicalizing JWS header: %w", err)
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(canonHdr)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := encodedHeader + "." + encodedPayload

	var sig []byte
	switch header.Alg {
	case AlgES256:
		digest := sha256.Sum256([]byte(signingInput))
		derSig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return "", "", nil, fmt.Errorf("signing ES256: %w", err)
		}
		sig, err = ES256DERToP1363(derSig)
		if err != nil {
			return "", "", nil, fmt.Errorf("transcoding ES256 signature: %w", err)
		}
	case AlgEdDSA:
		sig, err = signer.Sign(rand.Reader, []byte(signingInput), crypto.Hash(0))
		if err != nil {
			return "", "", nil, fmt.Errorf("signing EdDSA: %w", err)
		}
		if len(sig) != ed25519.SignatureSize {
			return "", "", nil, fmt.Errorf("%w: unexpected EdDSA signature length %d", ErrSignatureInvalid, len(sig))
		}
	default:
		return "", "", nil, fmt.Errorf("%w: %q", ErrAlgDisallowed, header.Alg)
	}

	if detached {
		return encodedHeader, "", sig, nil
	}
	return encodedHeader, encodedPayload, sig, nil
}

// VerifyJWS verifies a compact JWS (`header.payload.signature`) against pub.
func VerifyJWS(pub crypto.PublicKey, token string, opts JWSVerifyOptions) (*ParsedJWS, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: compact JWS must have 3 dot-separated segments", ErrSignatureInvalid)
	}
	if parts[0] == "" || parts[2] == "" {
		return nil, fmt.Errorf("%w: empty protected header or signature segment", ErrSignatureInvalid)
	}
	payload, err := decodeStrictBase64URLAllowEmpty(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload base64url: %w", ErrSignatureInvalid, err)
	}
	return verifySegments(pub, parts[0], parts[1], parts[2], payload, opts)
}

// VerifyDetachedJWS verifies an RFC 7515 detached JWS (`header..signature`) over payload.
func VerifyDetachedJWS(pub crypto.PublicKey, token string, payload []byte, opts JWSVerifyOptions) (*ParsedJWS, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] != "" {
		return nil, fmt.Errorf("%w: detached JWS must have empty payload segment", ErrSignatureInvalid)
	}
	if parts[0] == "" || parts[2] == "" {
		return nil, fmt.Errorf("%w: empty protected header or signature segment", ErrSignatureInvalid)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	return verifySegments(pub, parts[0], encodedPayload, parts[2], payload, opts)
}

func verifySegments(pub crypto.PublicKey, encHdr, encPayload, encSig string, payload []byte, opts JWSVerifyOptions) (*ParsedJWS, error) {
	hdrBytes, err := decodeStrictBase64URL(encHdr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid header base64url: %w", ErrSignatureInvalid, err)
	}
	// Canonicalize header first to reject duplicate JSON keys or malformed JSON.
	if _, err := jcs.Canonicalize(hdrBytes); err != nil {
		return nil, fmt.Errorf("%w: malformed header JSON: %w", ErrSignatureInvalid, err)
	}

	var rawHeader map[string]json.RawMessage
	if err := json.Unmarshal(hdrBytes, &rawHeader); err != nil {
		return nil, fmt.Errorf("%w: decoding header map: %w", ErrSignatureInvalid, err)
	}

	var header JWSHeader
	if err := json.Unmarshal(hdrBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: decoding JWS header: %w", ErrSignatureInvalid, err)
	}

	if err := validateHeader(header, rawHeader, opts); err != nil {
		return nil, err
	}

	verifyPub := pub
	if verifyPub == nil {
		if !opts.AllowEmbeddedJWK || header.JWK == nil {
			return nil, fmt.Errorf("%w: no verification public key provided", ErrSignatureInvalid)
		}
		verifyPub, err = header.JWK.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("%w: embedded header jwk: %w", ErrSignatureInvalid, err)
		}
	}

	pubJWK, err := JWKFromPublicKey(verifyPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	expectedAlg, err := pubJWK.Algorithm()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	if header.Alg != expectedAlg {
		return nil, fmt.Errorf("%w: header alg %q does not match key alg %q", ErrAlgDisallowed, header.Alg, expectedAlg)
	}

	sigBytes, err := decodeStrictBase64URL(encSig)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signature base64url: %w", ErrSignatureInvalid, err)
	}

	signingInput := encHdr + "." + encPayload
	switch header.Alg {
	case AlgES256:
		ecPub, ok := verifyPub.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: ES256 requires ECDSA P-256 key", ErrAlgDisallowed)
		}
		derSig, err := ES256P1363ToDER(sigBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ES256 signature encoding: %w", ErrSignatureInvalid, err)
		}
		digest := sha256.Sum256([]byte(signingInput))
		if !ecdsa.VerifyASN1(ecPub, digest[:], derSig) {
			return nil, fmt.Errorf("%w: ES256 verification failed", ErrSignatureInvalid)
		}
	case AlgEdDSA:
		edPub, ok := verifyPub.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: EdDSA requires Ed25519 key", ErrAlgDisallowed)
		}
		if len(sigBytes) != ed25519.SignatureSize {
			return nil, fmt.Errorf("%w: invalid EdDSA signature length %d", ErrSignatureInvalid, len(sigBytes))
		}
		if !ed25519.Verify(edPub, []byte(signingInput), sigBytes) {
			return nil, fmt.Errorf("%w: EdDSA verification failed", ErrSignatureInvalid)
		}
	default:
		return nil, fmt.Errorf("%w: %q", ErrAlgDisallowed, header.Alg)
	}

	return &ParsedJWS{
		Header:    header,
		RawHeader: rawHeader,
		Payload:   payload,
		Key:       pubJWK,
	}, nil
}

func validateHeader(header JWSHeader, rawHeader map[string]json.RawMessage, opts JWSVerifyOptions) error {
	if header.Alg == "" || strings.EqualFold(header.Alg, AlgNone) {
		return fmt.Errorf("%w: alg %q is forbidden", ErrAlgDisallowed, header.Alg)
	}

	allowed := opts.AllowedAlgs
	if len(allowed) == 0 {
		allowed = []string{AlgES256, AlgEdDSA}
	}
	if !slices.Contains(allowed, header.Alg) || (header.Alg != AlgES256 && header.Alg != AlgEdDSA) {
		return fmt.Errorf("%w: alg %q is not permitted", ErrAlgDisallowed, header.Alg)
	}

	if opts.ExpectedTyp != "" && header.Typ != opts.ExpectedTyp {
		return fmt.Errorf("%w: unexpected typ %q, want %q", ErrSignatureInvalid, header.Typ, opts.ExpectedTyp)
	}

	// RFC 7515 §4.1.11: crit MUST NOT be an empty array if present, and every
	// entry MUST appear in the header and be understood by the verifier.
	if _, hasCrit := rawHeader["crit"]; hasCrit {
		if len(header.Crit) == 0 {
			return fmt.Errorf("%w: crit header must be a non-empty array of strings", ErrCritUnsupported)
		}
		for _, ext := range header.Crit {
			if ext == "" || !slices.Contains(opts.SupportedCrit, ext) {
				return fmt.Errorf("%w: critical extension %q not supported", ErrCritUnsupported, ext)
			}
			if _, ok := rawHeader[ext]; !ok {
				return fmt.Errorf("%w: critical extension %q missing from protected header", ErrCritUnsupported, ext)
			}
		}
	}

	return nil
}

func decodeStrictBase64URLAllowEmpty(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	return decodeStrictBase64URL(s)
}

// ES256DERToP1363 transcodes a canonical ASN.1 DER ECDSA P-256 signature into a
// fixed-width 64-byte IEEE P1363 (R || S) signature per RFC 7518 §3.4.
func ES256DERToP1363(der []byte) ([]byte, error) {
	if len(der) < 8 || len(der) > 72 || der[0] != 0x30 {
		return nil, fmt.Errorf("%w: invalid ASN.1 SEQUENCE header", ErrSignatureInvalid)
	}
	seqLen := int(der[1])
	if seqLen&0x80 != 0 || 2+seqLen != len(der) {
		return nil, fmt.Errorf("%w: invalid ASN.1 SEQUENCE length", ErrSignatureInvalid)
	}

	r, rest, err := parseDERInt32(der[2:])
	if err != nil {
		return nil, err
	}
	s, rest, err := parseDERInt32(rest)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing ASN.1 bytes", ErrSignatureInvalid)
	}

	out := make([]byte, 64)
	copy(out[32-len(r):32], r)
	copy(out[64-len(s):64], s)
	return out, nil
}

func parseDERInt32(in []byte) ([]byte, []byte, error) {
	if len(in) < 3 || in[0] != 0x02 {
		return nil, nil, fmt.Errorf("%w: expected ASN.1 INTEGER", ErrSignatureInvalid)
	}
	n := int(in[1])
	if n <= 0 || n > 33 || 2+n > len(in) {
		return nil, nil, fmt.Errorf("%w: invalid ASN.1 INTEGER length %d", ErrSignatureInvalid, n)
	}
	val := in[2 : 2+n]
	if val[0]&0x80 != 0 {
		return nil, nil, fmt.Errorf("%w: negative ASN.1 INTEGER", ErrSignatureInvalid)
	}
	if val[0] == 0x00 {
		if n == 1 || val[1]&0x80 == 0 {
			return nil, nil, fmt.Errorf("%w: non-canonical ASN.1 INTEGER padding", ErrSignatureInvalid)
		}
		val = val[1:]
	}
	if len(val) > 32 || isAllZero(val) {
		return nil, nil, fmt.Errorf("%w: out-of-range P-256 signature scalar", ErrSignatureInvalid)
	}
	return val, in[2+n:], nil
}

// ES256P1363ToDER transcodes a 64-byte IEEE P1363 (R || S) ECDSA P-256 signature
// into canonical ASN.1 DER format.
func ES256P1363ToDER(p1363 []byte) ([]byte, error) {
	if len(p1363) != 64 {
		return nil, fmt.Errorf("%w: expected 64-byte P1363 signature, got %d", ErrSignatureInvalid, len(p1363))
	}
	rEnc, err := encodeDERInt(p1363[:32])
	if err != nil {
		return nil, err
	}
	sEnc, err := encodeDERInt(p1363[32:])
	if err != nil {
		return nil, err
	}

	totalLen := len(rEnc) + len(sEnc)
	if totalLen < 0 || totalLen > 127 {
		return nil, fmt.Errorf("%w: invalid DER sequence length %d", ErrSignatureInvalid, totalLen)
	}
	out := make([]byte, 0, 2+totalLen)
	out = append(out, 0x30, byte(totalLen))
	out = append(out, rEnc...)
	out = append(out, sEnc...)
	return out, nil
}

func encodeDERInt(b []byte) ([]byte, error) {
	i := 0
	for i < len(b) && b[i] == 0x00 {
		i++
	}
	if i == len(b) {
		return nil, fmt.Errorf("%w: zero ECDSA signature component", ErrSignatureInvalid)
	}
	trimmed := b[i:]
	pad := 0
	if trimmed[0]&0x80 != 0 {
		pad = 1
	}
	n := pad + len(trimmed)
	if n < 1 || n > 33 {
		return nil, fmt.Errorf("%w: invalid DER integer length %d", ErrSignatureInvalid, n)
	}
	out := make([]byte, 2+n)
	out[0] = 0x02
	out[1] = byte(n)
	copy(out[2+pad:], trimmed)
	return out, nil
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
