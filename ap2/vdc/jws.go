package vdc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync/atomic"

	"ap2.abcubed3.dev/jcs"
)

// Supported JWS algorithms.
const (
	AlgES256 = "ES256"
	AlgES384 = "ES384"
	AlgES512 = "ES512"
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
	// ErrMalformedToken indicates a syntactically malformed token, payload JSON, or missing/invalid required claim such as iat.
	ErrMalformedToken = errors.New("vdc: malformed token")
	// ErrAudienceMismatch indicates a missing, malformed, or mismatched aud claim.
	ErrAudienceMismatch = errors.New("vdc: audience mismatch")
	// ErrNonceMismatch indicates a missing or mismatched nonce claim.
	ErrNonceMismatch = errors.New("vdc: nonce mismatch")
)

var (
	p256Order = elliptic.P256().Params().N
	p256HalfN = new(big.Int).Rsh(p256Order, 1)

	p384Order = elliptic.P384().Params().N
	p384HalfN = new(big.Int).Rsh(p384Order, 1)

	p521Order = elliptic.P521().Params().N
	p521HalfN = new(big.Int).Rsh(p521Order, 1)
)

type ecdsaAlgParams struct {
	curve    elliptic.Curve
	hash     crypto.Hash
	coordLen int
	sum      func([]byte) []byte
	order    *big.Int
	halfN    *big.Int
}

func lookupECDSAAlg(alg string) (ecdsaAlgParams, bool) {
	switch alg {
	case AlgES256:
		return ecdsaAlgParams{
			curve:    elliptic.P256(),
			hash:     crypto.SHA256,
			coordLen: 32,
			sum: func(b []byte) []byte {
				d := sha256.Sum256(b)
				return d[:]
			},
			order: p256Order,
			halfN: p256HalfN,
		}, true
	case AlgES384:
		return ecdsaAlgParams{
			curve:    elliptic.P384(),
			hash:     crypto.SHA384,
			coordLen: 48,
			sum: func(b []byte) []byte {
				d := sha512.Sum384(b)
				return d[:]
			},
			order: p384Order,
			halfN: p384HalfN,
		}, true
	case AlgES512:
		return ecdsaAlgParams{
			curve:    elliptic.P521(),
			hash:     crypto.SHA512,
			coordLen: 66,
			sum: func(b []byte) []byte {
				d := sha512.Sum512(b)
				return d[:]
			},
			order: p521Order,
			halfN: p521HalfN,
		}, true
	default:
		return ecdsaAlgParams{}, false
	}
}

// JWSHeader models the JOSE protected header fields used by AP2 VDCs and receipts.
type JWSHeader struct {
	Alg     string   `json:"alg"`
	Typ     string   `json:"typ,omitzero"`
	Kid     string   `json:"kid,omitzero"`
	Crit    []string `json:"crit,omitzero"`
	JWK     *JWK     `json:"jwk,omitzero"`
	X5U     string   `json:"x5u,omitzero"`
	X5C     []string `json:"x5c,omitzero"`
	X5T     string   `json:"x5t,omitzero"`
	X5TS256 string   `json:"x5t#S256,omitzero"`
}

// JWSVerifyOptions configures signature and header verification.
type JWSVerifyOptions struct {
	AllowedAlgs   []string
	SupportedCrit []string
	ExpectedTyp   string
	// AllowEmbeddedJWK allows using header.JWK when pub is nil. Must only be used
	// when the caller subsequently validates the returned Key thumbprint against a trusted root.
	AllowEmbeddedJWK bool
	// AllowHighSECDSA opts into accepting non-canonical high-S (S > N/2) ECDSA
	// signatures emitted by external RFC 7515 signers. Defaults to false
	// (strict canonical low-S enforcement).
	AllowHighSECDSA bool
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
// *ecdsa.PublicKey on P-256/P-384/P-521 or an ed25519.PublicKey and caching the
// public key so subsequent [SignJWS] and [IssueSDJWT] calls never invoke
// signer.Public() per signature.
type CachedPublicKeySigner struct {
	signer crypto.Signer
	pub    crypto.PublicKey
	jwk    *JWK
	alg    string
}

var _ crypto.Signer = (*CachedPublicKeySigner)(nil)

// NewCachedPublicKeySigner validates signer.Public() once (requiring ECDSA
// P-256/P-384/P-521 or Ed25519) and returns a [CachedPublicKeySigner] that
// caches the key for all future Public() and Sign() calls.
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

// Algorithm returns the JWA signing algorithm ("ES256", "ES384", "ES512", or
// "EdDSA") for the cached public key.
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
	return s.jwk.clone()
}

// SignJWS signs payload as an RFC 7515 compact JWS using ES256, ES384, ES512, or EdDSA.
// If header.Alg is empty, it is inferred from signer.Public().
func SignJWS(signer crypto.Signer, header JWSHeader, payload []byte) (string, error) {
	signingInput, sig, err := signRawJWS(signer, header, payload, false)
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// SignDetachedJWS signs payload as an RFC 7515 Appendix F detached JWS (`<header>..<sig>`).
func SignDetachedJWS(signer crypto.Signer, header JWSHeader, payload []byte) (string, error) {
	encodedHeader, sig, err := signRawJWS(signer, header, payload, true)
	if err != nil {
		return "", err
	}
	return encodedHeader + ".." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func signRawJWS(signer crypto.Signer, header JWSHeader, payload []byte, detached bool) (string, []byte, error) {
	if signer == nil {
		return "", nil, fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
	}
	var keyAlg string
	var err error
	if cached, ok := signer.(*CachedPublicKeySigner); ok {
		if cached == nil || cached.signer == nil {
			return "", nil, fmt.Errorf("%w: nil signer", ErrSignatureInvalid)
		}
		keyAlg = cached.alg
	} else {
		keyAlg, err = algFromPublicKey(signer.Public())
		if err != nil {
			return "", nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
		}
	}
	if header.Alg == "" {
		header.Alg = keyAlg
	} else if header.Alg != keyAlg {
		return "", nil, fmt.Errorf("%w: header alg %q incompatible with key alg %q", ErrAlgDisallowed, header.Alg, keyAlg)
	}

	hdrBytes, err := json.Marshal(header)
	if err != nil {
		return "", nil, fmt.Errorf("marshaling JWS header: %w", err)
	}
	canonHdr, err := jcs.Canonicalize(hdrBytes)
	if err != nil {
		return "", nil, fmt.Errorf("canonicalizing JWS header: %w", err)
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(canonHdr)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := encodedHeader + "." + encodedPayload

	var sig []byte
	if spec, ok := lookupECDSAAlg(header.Alg); ok {
		digest := spec.sum([]byte(signingInput))
		derSig, err := signer.Sign(rand.Reader, digest, spec.hash)
		if err != nil {
			return "", nil, fmt.Errorf("signing %s: %w", header.Alg, err)
		}
		sig, err = ECDSADERToP1363(derSig, spec.coordLen)
		if err != nil {
			return "", nil, fmt.Errorf("transcoding %s signature: %w", header.Alg, err)
		}
		sig, _, err = normalizeECDSAP1363LowS(sig, spec)
		if err != nil {
			return "", nil, fmt.Errorf("normalizing %s signature: %w", header.Alg, err)
		}
	} else if header.Alg == AlgEdDSA {
		sig, err = signer.Sign(rand.Reader, []byte(signingInput), crypto.Hash(0))
		if err != nil {
			return "", nil, fmt.Errorf("signing EdDSA: %w", err)
		}
		if len(sig) != ed25519.SignatureSize {
			return "", nil, fmt.Errorf("%w: unexpected EdDSA signature length %d", ErrSignatureInvalid, len(sig))
		}
	} else {
		return "", nil, fmt.Errorf("%w: %q", ErrAlgDisallowed, header.Alg)
	}

	if detached {
		return encodedHeader, sig, nil
	}
	return signingInput, sig, nil
}

type preDecodedJWSHeader struct {
	encHdr    string
	header    JWSHeader
	rawHeader map[string]json.RawMessage
}

type verifiedX5CState struct {
	x5c     []string
	x5t     string
	x5tS256 string
	pub     crypto.PublicKey
	pubJWK  *JWK
}

func (s *verifiedX5CState) matches(header JWSHeader, verifyPub crypto.PublicKey) bool {
	if s == nil || len(header.X5C) == 0 {
		return false
	}
	return s.x5t == header.X5T &&
		s.x5tS256 == header.X5TS256 &&
		slices.Equal(s.x5c, header.X5C) &&
		publicKeysEqual(s.pub, verifyPub)
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch ka := a.(type) {
	case *ecdsa.PublicKey:
		kb, ok := b.(*ecdsa.PublicKey)
		if !ok || ka == nil || kb == nil {
			return false
		}
		return ka == kb || ka.Equal(kb)
	case ed25519.PublicKey:
		kb, ok := b.(ed25519.PublicKey)
		if !ok {
			return false
		}
		return ka.Equal(kb)
	default:
		return false
	}
}

type verifyDebugCountersKey struct{}

type verifyDebugCounters struct {
	headerDecodes         atomic.Uint64
	verifySegmentsX5CJobs atomic.Uint64
}

type jwsVerifyState struct {
	preDecoded  *preDecodedJWSHeader
	verifiedX5C *verifiedX5CState
	counters    *verifyDebugCounters
}

// VerifyJWS verifies a compact JWS (`header.payload.signature`) against pub.
func VerifyJWS(pub crypto.PublicKey, token string, opts JWSVerifyOptions) (*ParsedJWS, error) {
	return verifyJWSWithState(pub, token, opts, nil)
}

func verifyJWSWithState(pub crypto.PublicKey, token string, opts JWSVerifyOptions, state *jwsVerifyState) (*ParsedJWS, error) {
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
	return verifySegmentsWithState(pub, parts[0], parts[1], parts[2], payload, opts, state)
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
	return verifySegmentsWithState(pub, parts[0], encodedPayload, parts[2], payload, opts, nil)
}

func verifySegmentsWithState(pub crypto.PublicKey, encHdr, encPayload, encSig string, payload []byte, opts JWSVerifyOptions, state *jwsVerifyState) (*ParsedJWS, error) {
	var (
		header    JWSHeader
		rawHeader map[string]json.RawMessage
		err       error
	)
	if state != nil && state.preDecoded != nil && state.preDecoded.encHdr == encHdr {
		header = state.preDecoded.header
		rawHeader = state.preDecoded.rawHeader
		if err = validateHeader(header, rawHeader, opts); err != nil {
			return nil, err
		}
	} else {
		if state != nil && state.counters != nil {
			state.counters.headerDecodes.Add(1)
		}
		header, rawHeader, err = decodeAndValidateJWSHeader(encHdr, opts)
		if err != nil {
			return nil, err
		}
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

	x5cPreVerified := state != nil && state.verifiedX5C.matches(header, verifyPub)

	var pubJWK *JWK
	if x5cPreVerified && state.verifiedX5C.pubJWK != nil {
		pubJWK = state.verifiedX5C.pubJWK.clone()
	} else {
		pubJWK, err = JWKFromPublicKey(verifyPub)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
		}
	}
	expectedAlg, err := pubJWK.Algorithm()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
	}
	if header.Alg != expectedAlg {
		return nil, fmt.Errorf("%w: header alg %q does not match key alg %q", ErrAlgDisallowed, header.Alg, expectedAlg)
	}

	if len(header.X5C) > 0 && !x5cPreVerified {
		if state != nil && state.counters != nil {
			state.counters.verifySegmentsX5CJobs.Add(1)
		}
		certs, err := parseX5CEntries(header.X5C)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
		}
		if err := validateCertThumbprints(certs[0], header.X5T, header.X5TS256); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
		}
		certJWK, err := JWKFromPublicKey(certs[0].PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: x5c[0] public key: %w", ErrSignatureInvalid, err)
		}
		if !certJWK.equalCoordinates(pubJWK) {
			return nil, fmt.Errorf("%w: x5c[0] public key does not match verification key", ErrSignatureInvalid)
		}
	}

	sigBytes, err := decodeStrictBase64URL(encSig)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signature base64url: %w", ErrSignatureInvalid, err)
	}

	signingInput := encHdr + "." + encPayload
	if spec, ok := lookupECDSAAlg(header.Alg); ok {
		ecPub, ok := verifyPub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != spec.curve {
			return nil, fmt.Errorf("%w: %s requires matching ECDSA curve key", ErrAlgDisallowed, header.Alg)
		}
		if err := validateECDSAP1363(sigBytes, spec, opts.AllowHighSECDSA); err != nil {
			return nil, fmt.Errorf("%s: %w", header.Alg, err)
		}
		derSig, err := ECDSAP1363ToDER(sigBytes, spec.coordLen)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid %s signature encoding: %w", ErrSignatureInvalid, header.Alg, err)
		}
		digest := spec.sum([]byte(signingInput))
		if !ecdsa.VerifyASN1(ecPub, digest, derSig) {
			return nil, fmt.Errorf("%w: %s verification failed", ErrSignatureInvalid, header.Alg)
		}
	} else if header.Alg == AlgEdDSA {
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
	} else {
		return nil, fmt.Errorf("%w: %q", ErrAlgDisallowed, header.Alg)
	}

	return &ParsedJWS{
		Header:    header,
		RawHeader: rawHeader,
		Payload:   payload,
		Key:       pubJWK,
	}, nil
}

func decodeAndValidateJWSHeader(encHdr string, opts JWSVerifyOptions) (JWSHeader, map[string]json.RawMessage, error) {
	header, rawHeader, err := decodeUnverifiedJWSHeader(encHdr)
	if err != nil {
		return JWSHeader{}, nil, err
	}
	if err := validateHeader(header, rawHeader, opts); err != nil {
		return JWSHeader{}, nil, err
	}
	return header, rawHeader, nil
}

func decodeUnverifiedJWSHeader(encHdr string) (JWSHeader, map[string]json.RawMessage, error) {
	hdrBytes, err := decodeStrictBase64URL(encHdr)
	if err != nil {
		return JWSHeader{}, nil, fmt.Errorf("%w: invalid header base64url: %w", ErrSignatureInvalid, err)
	}
	// Validate header first to reject duplicate JSON keys or malformed JSON.
	if err := jcs.Validate(hdrBytes); err != nil {
		return JWSHeader{}, nil, fmt.Errorf("%w: malformed header JSON: %w", ErrSignatureInvalid, err)
	}

	var rawHeader map[string]json.RawMessage
	if err := json.Unmarshal(hdrBytes, &rawHeader); err != nil {
		return JWSHeader{}, nil, fmt.Errorf("%w: decoding header map: %w", ErrSignatureInvalid, err)
	}

	header, err := decodeJWSHeaderFields(rawHeader)
	if err != nil {
		return JWSHeader{}, nil, fmt.Errorf("%w: decoding JWS header: %w", ErrSignatureInvalid, err)
	}
	return header, rawHeader, nil
}

func parseUnverifiedJWSHeaderWithRaw(token string) (*preDecodedJWSHeader, error) {
	encHdr, rest, ok := strings.Cut(token, ".")
	if !ok || encHdr == "" {
		return nil, fmt.Errorf("%w: compact JWS must have 3 dot-separated segments", ErrSignatureInvalid)
	}
	_, encSig, ok := strings.Cut(rest, ".")
	if !ok || encSig == "" || strings.ContainsRune(encSig, '.') {
		return nil, fmt.Errorf("%w: compact JWS must have 3 dot-separated segments", ErrSignatureInvalid)
	}
	header, rawHeader, err := decodeUnverifiedJWSHeader(encHdr)
	if err != nil {
		return nil, err
	}
	return &preDecodedJWSHeader{
		encHdr:    encHdr,
		header:    header,
		rawHeader: rawHeader,
	}, nil
}

func decodeJWSHeaderFields(raw map[string]json.RawMessage) (JWSHeader, error) {
	var header JWSHeader
	if v, ok := raw["alg"]; ok {
		if err := json.Unmarshal(v, &header.Alg); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["typ"]; ok {
		if err := json.Unmarshal(v, &header.Typ); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["kid"]; ok {
		if err := json.Unmarshal(v, &header.Kid); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["crit"]; ok {
		if err := json.Unmarshal(v, &header.Crit); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["jwk"]; ok {
		if err := json.Unmarshal(v, &header.JWK); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["x5u"]; ok {
		if err := json.Unmarshal(v, &header.X5U); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["x5c"]; ok {
		if err := json.Unmarshal(v, &header.X5C); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["x5t"]; ok {
		if err := json.Unmarshal(v, &header.X5T); err != nil {
			return JWSHeader{}, err
		}
	}
	if v, ok := raw["x5t#S256"]; ok {
		if err := json.Unmarshal(v, &header.X5TS256); err != nil {
			return JWSHeader{}, err
		}
	}
	return header, nil
}

// ParseUnverifiedJWSHeader decodes and validates the structure of a compact JWS
// protected header without verifying the signature. Callers must subsequently
// verify the full token with [VerifyJWS].
func ParseUnverifiedJWSHeader(token string) (JWSHeader, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return JWSHeader{}, fmt.Errorf("%w: compact JWS must have 3 dot-separated segments", ErrSignatureInvalid)
	}
	hdrBytes, err := decodeStrictBase64URL(parts[0])
	if err != nil {
		return JWSHeader{}, fmt.Errorf("%w: invalid header base64url: %w", ErrSignatureInvalid, err)
	}
	if err := jcs.Validate(hdrBytes); err != nil {
		return JWSHeader{}, fmt.Errorf("%w: malformed header JSON: %w", ErrSignatureInvalid, err)
	}
	var header JWSHeader
	if err := json.Unmarshal(hdrBytes, &header); err != nil {
		return JWSHeader{}, fmt.Errorf("%w: decoding JWS header: %w", ErrSignatureInvalid, err)
	}
	return header, nil
}

func isSupportedJWSAlg(alg string) bool {
	switch alg {
	case AlgES256, AlgES384, AlgES512, AlgEdDSA:
		return true
	default:
		return false
	}
}

func isStandardJOSEHeaderParam(name string) bool {
	switch name {
	case "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit":
		return true
	default:
		return false
	}
}

func validateHeader(header JWSHeader, rawHeader map[string]json.RawMessage, opts JWSVerifyOptions) error {
	if header.Alg == "" || strings.EqualFold(header.Alg, AlgNone) {
		return fmt.Errorf("%w: alg %q is forbidden", ErrAlgDisallowed, header.Alg)
	}

	allowed := opts.AllowedAlgs
	if len(allowed) == 0 {
		allowed = []string{AlgES256, AlgES384, AlgES512, AlgEdDSA}
	}
	if !slices.Contains(allowed, header.Alg) || !isSupportedJWSAlg(header.Alg) {
		return fmt.Errorf("%w: alg %q is not permitted", ErrAlgDisallowed, header.Alg)
	}

	if opts.ExpectedTyp != "" && header.Typ != opts.ExpectedTyp {
		return fmt.Errorf("%w: unexpected typ %q, want %q", ErrSignatureInvalid, header.Typ, opts.ExpectedTyp)
	}

	// RFC 7515 §4.1.11: crit MUST NOT be empty or contain duplicates or standard
	// JOSE parameter names; every entry MUST appear in the header and be understood.
	if _, hasCrit := rawHeader["crit"]; hasCrit {
		if len(header.Crit) == 0 {
			return fmt.Errorf("%w: crit header must be a non-empty array of strings", ErrCritUnsupported)
		}
		for i, ext := range header.Crit {
			if ext == "" || isStandardJOSEHeaderParam(ext) {
				return fmt.Errorf("%w: invalid critical extension %q", ErrCritUnsupported, ext)
			}
			for j := range i {
				if header.Crit[j] == ext {
					return fmt.Errorf("%w: duplicate critical extension %q", ErrCritUnsupported, ext)
				}
			}
			if !slices.Contains(opts.SupportedCrit, ext) {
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
	return ECDSADERToP1363(der, 32)
}

// ES256P1363ToDER transcodes a 64-byte IEEE P1363 (R || S) ECDSA P-256 signature
// into canonical ASN.1 DER format.
func ES256P1363ToDER(p1363 []byte) ([]byte, error) {
	return ECDSAP1363ToDER(p1363, 32)
}

// ECDSADERToP1363 transcodes a canonical ASN.1 DER ECDSA signature into a
// fixed-width 2*coordLen-byte IEEE P1363 (R || S) signature (32 for P-256,
// 48 for P-384, 66 for P-521) per RFC 7518 §3.4.
func ECDSADERToP1363(der []byte, coordLen int) ([]byte, error) {
	if coordLen != 32 && coordLen != 48 && coordLen != 66 {
		return nil, fmt.Errorf("%w: unsupported ECDSA coordinate length %d", ErrAlgDisallowed, coordLen)
	}
	if len(der) < 8 || der[0] != 0x30 {
		return nil, fmt.Errorf("%w: invalid ASN.1 SEQUENCE header", ErrSignatureInvalid)
	}
	var seqLen int
	var content []byte
	switch {
	case der[1]&0x80 == 0:
		seqLen = int(der[1])
		content = der[2:]
	case der[1] == 0x81:
		if len(der) < 4 {
			return nil, fmt.Errorf("%w: truncated ASN.1 SEQUENCE length", ErrSignatureInvalid)
		}
		seqLen = int(der[2])
		if seqLen < 128 {
			return nil, fmt.Errorf("%w: non-canonical ASN.1 long-form length %d", ErrSignatureInvalid, seqLen)
		}
		content = der[3:]
	default:
		return nil, fmt.Errorf("%w: unsupported ASN.1 SEQUENCE length encoding", ErrSignatureInvalid)
	}
	if seqLen != len(content) {
		return nil, fmt.Errorf("%w: invalid ASN.1 SEQUENCE length", ErrSignatureInvalid)
	}

	r, rest, err := parseDERIntN(content, coordLen)
	if err != nil {
		return nil, err
	}
	s, rest, err := parseDERIntN(rest, coordLen)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing ASN.1 bytes", ErrSignatureInvalid)
	}

	out := make([]byte, 2*coordLen)
	copy(out[coordLen-len(r):coordLen], r)
	copy(out[2*coordLen-len(s):2*coordLen], s)
	return out, nil
}

func parseDERIntN(in []byte, coordLen int) ([]byte, []byte, error) {
	if len(in) < 3 || in[0] != 0x02 {
		return nil, nil, fmt.Errorf("%w: expected ASN.1 INTEGER", ErrSignatureInvalid)
	}
	n := int(in[1])
	if n <= 0 || n > coordLen+1 || 2+n > len(in) {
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
	if len(val) > coordLen || isAllZero(val) {
		return nil, nil, fmt.Errorf("%w: out-of-range ECDSA signature scalar", ErrSignatureInvalid)
	}
	return val, in[2+n:], nil
}

// ECDSAP1363ToDER transcodes a 2*coordLen-byte IEEE P1363 (R || S) ECDSA
// signature into canonical ASN.1 DER format.
func ECDSAP1363ToDER(p1363 []byte, coordLen int) ([]byte, error) {
	if coordLen != 32 && coordLen != 48 && coordLen != 66 {
		return nil, fmt.Errorf("%w: unsupported ECDSA coordinate length %d", ErrAlgDisallowed, coordLen)
	}
	if len(p1363) != 2*coordLen {
		return nil, fmt.Errorf("%w: expected %d-byte P1363 signature, got %d", ErrSignatureInvalid, 2*coordLen, len(p1363))
	}
	rTrim, rPad, err := derIntBounds(p1363[:coordLen], coordLen)
	if err != nil {
		return nil, err
	}
	sTrim, sPad, err := derIntBounds(p1363[coordLen:], coordLen)
	if err != nil {
		return nil, err
	}

	rLen := 2 + rPad + len(rTrim)
	sLen := 2 + sPad + len(sTrim)
	totalLen := rLen + sLen
	var out []byte
	switch {
	case totalLen <= 127:
		out = make([]byte, 0, 2+totalLen)
		//nolint:gosec // totalLen is bounded to [0, 127] by the case guard.
		out = append(out, 0x30, byte(totalLen))
	case totalLen <= 255:
		out = make([]byte, 0, 3+totalLen)
		out = append(out, 0x30, 0x81, byte(totalLen))
	default:
		return nil, fmt.Errorf("%w: invalid DER sequence length %d", ErrSignatureInvalid, totalLen)
	}
	out = appendDERInt(out, rTrim, rPad)
	out = appendDERInt(out, sTrim, sPad)
	return out, nil
}

func derIntBounds(b []byte, coordLen int) ([]byte, int, error) {
	i := 0
	for i < len(b) && b[i] == 0x00 {
		i++
	}
	if i == len(b) {
		return nil, 0, fmt.Errorf("%w: zero ECDSA signature component", ErrSignatureInvalid)
	}
	trimmed := b[i:]
	pad := 0
	if trimmed[0]&0x80 != 0 {
		pad = 1
	}
	n := pad + len(trimmed)
	if n < 1 || n > coordLen+1 {
		return nil, 0, fmt.Errorf("%w: invalid DER integer length %d", ErrSignatureInvalid, n)
	}
	return trimmed, pad, nil
}

func appendDERInt(dst, trimmed []byte, pad int) []byte {
	n := pad + len(trimmed)
	//nolint:gosec // n is validated by derIntBounds to be in [1, coordLen+1] <= 67.
	dst = append(dst, 0x02, byte(n))
	if pad != 0 {
		dst = append(dst, 0x00)
	}
	return append(dst, trimmed...)
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func normalizeECDSAP1363LowS(p1363 []byte, spec ecdsaAlgParams) ([]byte, bool, error) {
	if len(p1363) != 2*spec.coordLen {
		return nil, false, fmt.Errorf("%w: expected %d-byte P1363 signature, got %d", ErrSignatureInvalid, 2*spec.coordLen, len(p1363))
	}
	r := new(big.Int).SetBytes(p1363[:spec.coordLen])
	s := new(big.Int).SetBytes(p1363[spec.coordLen:])
	if r.Sign() <= 0 || r.Cmp(spec.order) >= 0 {
		return nil, false, fmt.Errorf("%w: ECDSA signature R out of range", ErrSignatureInvalid)
	}
	if s.Sign() <= 0 || s.Cmp(spec.order) >= 0 {
		return nil, false, fmt.Errorf("%w: ECDSA signature S out of range", ErrSignatureInvalid)
	}
	if s.Cmp(spec.halfN) <= 0 {
		return p1363, false, nil
	}
	lowS := new(big.Int).Sub(spec.order, s)
	out := make([]byte, 2*spec.coordLen)
	copy(out[:spec.coordLen], p1363[:spec.coordLen])
	lowS.FillBytes(out[spec.coordLen:])
	return out, true, nil
}

func validateECDSAP1363(p1363 []byte, spec ecdsaAlgParams, allowHighS bool) error {
	if len(p1363) != 2*spec.coordLen {
		return fmt.Errorf("%w: expected %d-byte P1363 signature, got %d", ErrSignatureInvalid, 2*spec.coordLen, len(p1363))
	}
	r := new(big.Int).SetBytes(p1363[:spec.coordLen])
	s := new(big.Int).SetBytes(p1363[spec.coordLen:])
	if r.Sign() <= 0 || r.Cmp(spec.order) >= 0 {
		return fmt.Errorf("%w: ECDSA signature R out of range", ErrSignatureInvalid)
	}
	if s.Sign() <= 0 || s.Cmp(spec.order) >= 0 {
		return fmt.Errorf("%w: ECDSA signature S out of range", ErrSignatureInvalid)
	}
	if !allowHighS && s.Cmp(spec.halfN) > 0 {
		return fmt.Errorf("%w: non-canonical high-S ECDSA signature", ErrSignatureInvalid)
	}
	return nil
}

// CanonicalizeCompactJWS returns token with any ECDSA (ES256, ES384, ES512)
// IEEE P1363 signature segment normalized to canonical low-S form (S <= N/2).
// Non-ECDSA tokens (such as EdDSA) and already-canonical ECDSA tokens are
// returned unchanged.
func CanonicalizeCompactJWS(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return "", fmt.Errorf("%w: compact JWS must have 3 dot-separated segments", ErrSignatureInvalid)
	}
	hdr, err := ParseUnverifiedJWSHeader(token)
	if err != nil {
		return "", err
	}
	spec, ok := lookupECDSAAlg(hdr.Alg)
	if !ok {
		return token, nil
	}
	sigBytes, err := decodeStrictBase64URL(parts[2])
	if err != nil {
		return "", fmt.Errorf("%w: invalid signature base64url: %w", ErrSignatureInvalid, err)
	}
	canonSig, changed, err := normalizeECDSAP1363LowS(sigBytes, spec)
	if err != nil {
		return "", err
	}
	if !changed {
		return token, nil
	}
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(canonSig), nil
}
