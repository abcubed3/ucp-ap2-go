package vdc

import (
	"crypto"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strings"

	"ap2.abcubed3.dev/jcs"
)

// ErrLowEntropyCheckoutJWT indicates an EdDSA checkout_jwt lacks the minimum
// 128-bit nonce/session entropy required to mitigate deterministic-signature
// rainbow-table attacks.
var ErrLowEntropyCheckoutJWT = errors.New("vdc: checkout_jwt lacks sufficient entropy for EdDSA")

// ErrCheckoutJWTMismatch indicates checkout_hash does not match hash(checkout_jwt).
var ErrCheckoutJWTMismatch = errors.New("vdc: checkout_jwt hash mismatch")

// CheckoutJWTConfig configures merchant-signed `checkout_jwt` creation and verification.
type CheckoutJWTConfig struct {
	KeyID                 string
	Typ                   string
	AllowEdDSACheckoutJWT bool
	MinEntropyBytes       int
	AllowedAlgs           []string
	AllowHighSECDSA       bool
}

// SignCheckoutJWT canonicalizes checkoutPayload and signs it as a compact JWS.
// It defaults to non-deterministic ECDSA (`ES256`, `ES384`, `ES512`) and rejects
// `EdDSA` unless AllowEdDSACheckoutJWT is true AND the payload carries >= 128
// bits of nonce/session entropy. Returns `(checkoutJWT, checkoutHashSHA256, nil)`.
func SignCheckoutJWT(signer crypto.Signer, checkoutPayload any, cfg CheckoutJWTConfig) (string, string, error) {
	if signer == nil {
		return "", "", fmt.Errorf("%w: nil checkout signer", ErrSignatureInvalid)
	}
	raw, err := marshalCheckoutPayload(checkoutPayload)
	if err != nil {
		return "", "", err
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", "", fmt.Errorf("%w: canonicalizing checkout_jwt payload: %w", ErrSignatureInvalid, err)
	}

	var alg string
	if cached, ok := signer.(*CachedPublicKeySigner); ok {
		if cached == nil || cached.signer == nil {
			return "", "", fmt.Errorf("%w: nil checkout signer", ErrSignatureInvalid)
		}
		alg = cached.alg
	} else {
		alg, err = algFromPublicKey(signer.Public())
		if err != nil {
			return "", "", fmt.Errorf("%w: %w", ErrAlgDisallowed, err)
		}
	}
	if alg == AlgEdDSA {
		if err := enforceEdDSACheckoutEntropy(canon, cfg); err != nil {
			return "", "", err
		}
	}

	typ := cfg.Typ
	if typ == "" {
		typ = "JWT"
	}
	tok, err := SignJWS(signer, JWSHeader{
		Typ: typ,
		Kid: cfg.KeyID,
	}, canon)
	if err != nil {
		return "", "", err
	}
	hash, err := DigestTokenWithAlg(HashAlgSHA256, tok)
	if err != nil {
		return "", "", err
	}
	return tok, hash, nil
}

// VerifyCheckoutJWT verifies a merchant-signed `checkout_jwt` compact JWS,
// enforces EdDSA rainbow-table entropy rules, and (when expectedHash != "")
// verifies `hash_by_sd_alg(checkout_jwt) == expectedHash`.
func VerifyCheckoutJWT(pub crypto.PublicKey, checkoutJWT, expectedHash, sdAlg string, cfg CheckoutJWTConfig) (*ParsedJWS, error) {
	if checkoutJWT == "" {
		return nil, fmt.Errorf("%w: empty checkout_jwt", ErrSignatureInvalid)
	}
	allowed := cfg.AllowedAlgs
	if len(allowed) == 0 {
		allowed = []string{AlgES256, AlgES384, AlgES512}
		if cfg.AllowEdDSACheckoutJWT {
			allowed = append(allowed, AlgEdDSA)
		}
	}
	parsed, err := VerifyJWS(pub, checkoutJWT, JWSVerifyOptions{
		AllowedAlgs:     allowed,
		AllowHighSECDSA: cfg.AllowHighSECDSA,
	})
	if err != nil {
		return nil, err
	}
	if parsed.Header.Alg == AlgEdDSA {
		canon, err := jcs.Canonicalize(parsed.Payload)
		if err != nil {
			return nil, fmt.Errorf("%w: malformed checkout_jwt payload JSON: %w", ErrSignatureInvalid, err)
		}
		if err := enforceEdDSACheckoutEntropy(canon, cfg); err != nil {
			return nil, err
		}
	}
	if expectedHash != "" {
		actualHash, err := DigestTokenWithAlg(sdAlg, checkoutJWT)
		if err != nil {
			return nil, err
		}
		if !hmac.Equal([]byte(actualHash), []byte(expectedHash)) {
			return nil, fmt.Errorf("%w: got %q, want %q", ErrCheckoutJWTMismatch, actualHash, expectedHash)
		}
	}
	return parsed, nil
}

func marshalCheckoutPayload(payload any) ([]byte, error) {
	switch p := payload.(type) {
	case []byte:
		return p, nil
	case json.RawMessage:
		return p, nil
	case string:
		return []byte(p), nil
	default:
		b, err := json.Marshal(p)
		if err != nil {
			return nil, fmt.Errorf("%w: marshaling checkout payload: %w", ErrSignatureInvalid, err)
		}
		return b, nil
	}
}

func enforceEdDSACheckoutEntropy(canonPayload []byte, cfg CheckoutJWTConfig) error {
	if !cfg.AllowEdDSACheckoutJWT {
		return fmt.Errorf("%w: EdDSA checkout_jwt requires AllowEdDSACheckoutJWT=true", ErrAlgDisallowed)
	}
	minBytes := cfg.MinEntropyBytes
	if minBytes <= 0 {
		minBytes = 16 // 128 bits
	}
	if !hasSufficientCheckoutEntropy(canonPayload, minBytes) {
		return ErrLowEntropyCheckoutJWT
	}
	return nil
}

func hasSufficientCheckoutEntropy(canonPayload []byte, minBytes int) bool {
	m, err := decodeJSONMap(canonPayload)
	if err != nil {
		return false
	}
	for _, field := range []string{"nonce", "jti", "session_id", "checkout_id", "id"} {
		val, ok := m[field].(string)
		if !ok || val == "" {
			continue
		}
		if estimatedEntropyBytes(val) >= minBytes {
			return true
		}
	}
	return false
}

func estimatedEntropyBytes(s string) int {
	if strings.ContainsAny(s, " \t\r\n") {
		return 0
	}
	// Strip common prefixes like "chk_" or UUID hyphens to measure actual random payload.
	trimmed := s
	if _, after, ok := strings.Cut(trimmed, "_"); ok && len(after) >= 16 {
		trimmed = after
	}
	noHyphen := strings.ReplaceAll(trimmed, "-", "")
	if len(noHyphen) < 22 {
		return 0
	}
	// Reject low-diversity / repetitive strings (e.g., "aaaaaaaaaaaaaaaaaaaaaa").
	var seen [4]uint64
	for i := range len(noHyphen) {
		c := noHyphen[i]
		seen[c>>6] |= 1 << (c & 63)
	}
	if bits.OnesCount64(seen[0])+bits.OnesCount64(seen[1])+bits.OnesCount64(seen[2])+bits.OnesCount64(seen[3]) < 8 {
		return 0
	}
	if isHexString(noHyphen) {
		return len(noHyphen) / 2
	}
	// Base64url / high-alphabet token: ~6 bits per char -> 4 chars ~ 3 bytes.
	return (len(noHyphen) * 3) / 4
}

func isHexString(s string) bool {
	for i := range len(s) {
		c := s[i]
		isHexDigit := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHexDigit {
			return false
		}
	}
	return len(s) > 0
}
