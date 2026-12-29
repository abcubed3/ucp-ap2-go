// Package vdc implements RFC 7517 JWK (P-256, P-384, P-521, and Ed25519),
// RFC 7638 thumbprints, RFC 7515/7518 JWS (ES256, ES384, ES512, and EdDSA),
// X.509 x5c chain verification, and RFC 9901 SD-JWT / dSD-JWT delegation chains.
package vdc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 7515/7517 x5t SHA-1 thumbprint interoperability check only
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrInvalidJWK indicates a malformed or unsupported JWK.
var ErrInvalidJWK = errors.New("vdc: invalid JWK")

// JWK represents a public JSON Web Key supporting EC P-256 (ES256),
// P-384 (ES384), P-521 (ES512), and OKP Ed25519 (EdDSA) per RFC 7517 and RFC 8037.
type JWK struct {
	Kty     string   `json:"kty"`
	Crv     string   `json:"crv"`
	X       string   `json:"x"`
	Y       string   `json:"y,omitzero"`
	Kid     string   `json:"kid,omitzero"`
	Use     string   `json:"use,omitzero"`
	Alg     string   `json:"alg,omitzero"`
	KeyOps  []string `json:"key_ops,omitzero"`
	X5U     string   `json:"x5u,omitzero"`
	X5C     []string `json:"x5c,omitzero"`
	X5T     string   `json:"x5t,omitzero"`
	X5TS256 string   `json:"x5t#S256,omitzero"`
}

func ecCurveSpec(crv string) (elliptic.Curve, int, string, bool) {
	switch crv {
	case "P-256":
		return elliptic.P256(), 32, AlgES256, true
	case "P-384":
		return elliptic.P384(), 48, AlgES384, true
	case "P-521":
		// P-521 coordinates are ceil(521 / 8) = 66 bytes per RFC 7518 §6.2.1.2.
		return elliptic.P521(), 66, AlgES512, true
	default:
		return nil, 0, "", false
	}
}

func ecCurveName(c elliptic.Curve) (string, int, bool) {
	switch c {
	case elliptic.P256():
		return "P-256", 32, true
	case elliptic.P384():
		return "P-384", 48, true
	case elliptic.P521():
		return "P-521", 66, true
	default:
		return "", 0, false
	}
}

// JWKFromMap constructs a [JWK] directly from a decoded JSON object map
// without marshaling back to JSON.
func JWKFromMap(m map[string]any) (*JWK, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil JWK map", ErrInvalidJWK)
	}
	var j JWK
	decodeStr := func(key string, dst *string) error {
		v, ok := m[key]
		if !ok || v == nil {
			return nil
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%w: %s must be a string", ErrInvalidJWK, key)
		}
		*dst = s
		return nil
	}
	decodeStrSlice := func(key string, dst *[]string) error {
		v, ok := m[key]
		if !ok || v == nil {
			return nil
		}
		switch arr := v.(type) {
		case []string:
			*dst = slices.Clone(arr)
			return nil
		case []any:
			out := make([]string, len(arr))
			for i, elem := range arr {
				s, ok := elem.(string)
				if !ok {
					return fmt.Errorf("%w: %s[%d] must be a string", ErrInvalidJWK, key, i)
				}
				out[i] = s
			}
			*dst = out
			return nil
		default:
			return fmt.Errorf("%w: %s must be an array of strings", ErrInvalidJWK, key)
		}
	}
	for _, f := range []struct {
		key string
		dst *string
	}{
		{"kty", &j.Kty},
		{"crv", &j.Crv},
		{"x", &j.X},
		{"y", &j.Y},
		{"kid", &j.Kid},
		{"use", &j.Use},
		{"alg", &j.Alg},
		{"x5u", &j.X5U},
		{"x5t", &j.X5T},
		{"x5t#S256", &j.X5TS256},
	} {
		if err := decodeStr(f.key, f.dst); err != nil {
			return nil, err
		}
	}
	if err := decodeStrSlice("key_ops", &j.KeyOps); err != nil {
		return nil, err
	}
	if err := decodeStrSlice("x5c", &j.X5C); err != nil {
		return nil, err
	}
	return &j, nil
}

// JWKFromPublicKey constructs a public JWK from an *ecdsa.PublicKey (P-256,
// P-384, or P-521) or ed25519.PublicKey.
func JWKFromPublicKey(pub crypto.PublicKey) (*JWK, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA public key", ErrInvalidJWK)
		}
		crvName, coordLen, ok := ecCurveName(k.Curve)
		if !ok {
			return nil, fmt.Errorf("%w: unsupported ECDSA curve (P-256, P-384, or P-521 required)", ErrInvalidJWK)
		}
		raw, err := k.Bytes()
		if err != nil {
			return nil, fmt.Errorf("%w: encoding %s public key: %w", ErrInvalidJWK, crvName, err)
		}
		expectedLen := 1 + 2*coordLen
		if len(raw) != expectedLen || raw[0] != 0x04 {
			return nil, fmt.Errorf("%w: unexpected uncompressed EC point length %d for %s", ErrInvalidJWK, len(raw), crvName)
		}
		return &JWK{
			Kty: "EC",
			Crv: crvName,
			X:   base64.RawURLEncoding.EncodeToString(raw[1 : 1+coordLen]),
			Y:   base64.RawURLEncoding.EncodeToString(raw[1+coordLen : expectedLen]),
		}, nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidJWK, len(k))
		}
		return &JWK{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(k),
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported public key type %T", ErrInvalidJWK, pub)
	}
}

// maxX5CChainLen caps the number of certificates accepted in a single x5c array
// to prevent CPU and memory DoS during X.509 parsing and chain verification.
const maxX5CChainLen = 16

func algFromPublicKey(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil {
			return "", fmt.Errorf("%w: nil ECDSA public key", ErrInvalidJWK)
		}
		switch k.Curve {
		case elliptic.P256():
			return AlgES256, nil
		case elliptic.P384():
			return AlgES384, nil
		case elliptic.P521():
			return AlgES512, nil
		default:
			return "", fmt.Errorf("%w: unsupported ECDSA curve (P-256, P-384, or P-521 required)", ErrInvalidJWK)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidJWK, len(k))
		}
		return AlgEdDSA, nil
	default:
		return "", fmt.Errorf("%w: unsupported public key type %T", ErrInvalidJWK, pub)
	}
}

func validateKeyOps(ops []string) error {
	if len(ops) == 0 {
		return nil
	}
	hasVerify := false
	for i, op := range ops {
		switch op {
		case "verify":
			hasVerify = true
		case "sign":
			// Permitted alongside "verify" for dual-purpose JWK descriptors.
		default:
			return fmt.Errorf("%w: unsupported key_ops entry %q", ErrInvalidJWK, op)
		}
		for j := range i {
			if ops[j] == op {
				return fmt.Errorf("%w: duplicate key_ops entry %q", ErrInvalidJWK, op)
			}
		}
	}
	if !hasVerify {
		return fmt.Errorf("%w: key_ops must include \"verify\"", ErrInvalidJWK)
	}
	return nil
}

// PublicKey validates and converts the JWK into a stdlib crypto.PublicKey.
func (j *JWK) PublicKey() (crypto.PublicKey, error) {
	if j == nil {
		return nil, fmt.Errorf("%w: nil JWK", ErrInvalidJWK)
	}
	if j.Use != "" && j.Use != "sig" {
		return nil, fmt.Errorf("%w: unsupported key use %q (must be \"sig\")", ErrInvalidJWK, j.Use)
	}
	if err := validateKeyOps(j.KeyOps); err != nil {
		return nil, err
	}
	expectedAlg, err := j.Algorithm()
	if err != nil {
		return nil, err
	}
	if j.Alg != "" && j.Alg != expectedAlg {
		return nil, fmt.Errorf("%w: jwk alg %q incompatible with key alg %q", ErrInvalidJWK, j.Alg, expectedAlg)
	}

	var pub crypto.PublicKey
	switch j.Kty {
	case "EC":
		curve, coordLen, _, ok := ecCurveSpec(j.Crv)
		if !ok {
			return nil, fmt.Errorf("%w: unsupported EC curve %q", ErrInvalidJWK, j.Crv)
		}
		xb, err := decodeStrictBase64URL(j.X)
		if err != nil || len(xb) != coordLen {
			return nil, fmt.Errorf("%w: invalid %s x coordinate", ErrInvalidJWK, j.Crv)
		}
		yb, err := decodeStrictBase64URL(j.Y)
		if err != nil || len(yb) != coordLen {
			return nil, fmt.Errorf("%w: invalid %s y coordinate", ErrInvalidJWK, j.Crv)
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1:1+coordLen], xb)
		copy(uncompressed[1+coordLen:], yb)
		ecPub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJWK, err)
		}
		pub = ecPub
	case "OKP":
		if j.Crv != "Ed25519" {
			return nil, fmt.Errorf("%w: unsupported OKP curve %q", ErrInvalidJWK, j.Crv)
		}
		if j.Y != "" {
			return nil, fmt.Errorf("%w: OKP key must not carry y coordinate", ErrInvalidJWK)
		}
		xb, err := decodeStrictBase64URL(j.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 x coordinate", ErrInvalidJWK)
		}
		pub = ed25519.PublicKey(xb)
	default:
		return nil, fmt.Errorf("%w: unsupported kty=%q crv=%q", ErrInvalidJWK, j.Kty, j.Crv)
	}

	if len(j.X5C) > 0 {
		certs, err := parseX5CEntries(j.X5C)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJWK, err)
		}
		if err := validateCertThumbprints(certs[0], j.X5T, j.X5TS256); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJWK, err)
		}
		certJWK, err := JWKFromPublicKey(certs[0].PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: x5c[0] public key: %w", ErrInvalidJWK, err)
		}
		if !certJWK.equalCoordinates(j) {
			return nil, fmt.Errorf("%w: x5c[0] public key does not match JWK coordinates", ErrInvalidJWK)
		}
	}

	return pub, nil
}

// Algorithm returns the JWA signing algorithm corresponding to this key
// ("ES256", "ES384", "ES512", or "EdDSA").
func (j *JWK) Algorithm() (string, error) {
	if j == nil {
		return "", fmt.Errorf("%w: nil JWK", ErrInvalidJWK)
	}
	switch j.Kty {
	case "EC":
		if _, _, alg, ok := ecCurveSpec(j.Crv); ok {
			return alg, nil
		}
	case "OKP":
		if j.Crv == "Ed25519" {
			return AlgEdDSA, nil
		}
	}
	return "", fmt.Errorf("%w: unsupported kty=%q crv=%q", ErrInvalidJWK, j.Kty, j.Crv)
}

// Thumbprint computes the RFC 7638 SHA-256 base64url JWK thumbprint.
func (j *JWK) Thumbprint() (string, error) {
	if _, err := j.PublicKey(); err != nil {
		return "", err
	}
	return j.thumbprintValidated()
}

// thumbprintValidated computes the RFC 7638 thumbprint assuming j has already
// passed PublicKey() validation (so Kty, Crv, X, Y are strict ASCII/base64url
// strings requiring no JSON escaping).
func (j *JWK) thumbprintValidated() (string, error) {
	var buf [384]byte
	b := buf[:0]
	switch j.Kty {
	case "EC":
		b = append(b, `{"crv":"`...)
		b = append(b, j.Crv...)
		b = append(b, `","kty":"EC","x":"`...)
		b = append(b, j.X...)
		b = append(b, `","y":"`...)
		b = append(b, j.Y...)
		b = append(b, `"}`...)
	case "OKP":
		b = append(b, `{"crv":"`...)
		b = append(b, j.Crv...)
		b = append(b, `","kty":"OKP","x":"`...)
		b = append(b, j.X...)
		b = append(b, `"}`...)
	default:
		return "", fmt.Errorf("%w: unsupported kty %q", ErrInvalidJWK, j.Kty)
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// Equal reports whether j and other represent the same valid cryptographic
// public key via constant-time coordinate comparison without redundant
// JSON marshaling or double curve validation.
func (j *JWK) Equal(other *JWK) bool {
	if !j.equalCoordinates(other) {
		return false
	}
	if _, err := j.PublicKey(); err != nil {
		return false
	}
	if _, err := other.PublicKey(); err != nil {
		return false
	}
	return true
}

func (j *JWK) equalCoordinates(other *JWK) bool {
	if j == nil || other == nil {
		return false
	}
	if j.Kty != other.Kty || j.Crv != other.Crv {
		return false
	}
	return hmac.Equal([]byte(j.X), []byte(other.X)) && hmac.Equal([]byte(j.Y), []byte(other.Y))
}

func (j *JWK) clone() *JWK {
	if j == nil {
		return nil
	}
	cp := *j
	cp.KeyOps = slices.Clone(j.KeyOps)
	cp.X5C = slices.Clone(j.X5C)
	return &cp
}

func parseX5CEntries(entries []string) ([]*x509.Certificate, error) {
	if len(entries) == 0 {
		return nil, errors.New("empty x5c chain")
	}
	if len(entries) > maxX5CChainLen {
		return nil, fmt.Errorf("x5c chain length %d exceeds max %d", len(entries), maxX5CChainLen)
	}
	certs := make([]*x509.Certificate, 0, len(entries))
	for i, rawB64 := range entries {
		if rawB64 == "" || strings.ContainsAny(rawB64, " \t\r\n") {
			return nil, fmt.Errorf("invalid x5c[%d] base64 encoding", i)
		}
		der, err := base64.StdEncoding.Strict().DecodeString(rawB64)
		if err != nil {
			return nil, fmt.Errorf("decoding x5c[%d] standard base64 DER: %w", i, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing x5c[%d] X.509 certificate: %w", i, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func validateCertThumbprints(leaf *x509.Certificate, x5t, x5tS256 string) error {
	if leaf == nil {
		return errors.New("nil leaf certificate")
	}
	if x5t != "" {
		sum := sha1.Sum(leaf.Raw) // #nosec G401 -- RFC 7515/7517 x5t SHA-1 thumbprint check
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		if !hmac.Equal([]byte(x5t), []byte(want)) {
			return errors.New("x5t thumbprint does not match leaf certificate")
		}
	}
	if x5tS256 != "" {
		sum := sha256.Sum256(leaf.Raw)
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		if !hmac.Equal([]byte(x5tS256), []byte(want)) {
			return errors.New("x5t#S256 thumbprint does not match leaf certificate")
		}
	}
	return nil
}

func decodeStrictBase64URL(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64url segment")
	}
	if strings.ContainsAny(s, "\r\n= \t+/") {
		return nil, errors.New("invalid base64url characters")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
