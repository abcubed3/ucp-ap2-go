// Package vdc implements RFC 7517 JWK (P-256 and Ed25519), RFC 7638 thumbprints,
// RFC 7515/7518 JWS (ES256 and EdDSA), and RFC 9901 SD-JWT with Key Binding JWTs.
package vdc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidJWK indicates a malformed or unsupported JWK.
var ErrInvalidJWK = errors.New("vdc: invalid JWK")

// JWK represents a public JSON Web Key supporting EC P-256 (ES256) and
// OKP Ed25519 (EdDSA) per RFC 7517 and RFC 8037.
type JWK struct {
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y,omitzero"`
	Kid    string   `json:"kid,omitzero"`
	Use    string   `json:"use,omitzero"`
	Alg    string   `json:"alg,omitzero"`
	KeyOps []string `json:"key_ops,omitzero"`
}

// JWKFromPublicKey constructs a public JWK from an *ecdsa.PublicKey (P-256) or
// ed25519.PublicKey.
func JWKFromPublicKey(pub crypto.PublicKey) (*JWK, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: unsupported ECDSA curve (P-256 required)", ErrInvalidJWK)
		}
		raw, err := k.Bytes()
		if err != nil {
			return nil, fmt.Errorf("%w: encoding P-256 public key: %w", ErrInvalidJWK, err)
		}
		if len(raw) != 65 || raw[0] != 0x04 {
			return nil, fmt.Errorf("%w: unexpected uncompressed EC point length %d", ErrInvalidJWK, len(raw))
		}
		return &JWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(raw[1:33]),
			Y:   base64.RawURLEncoding.EncodeToString(raw[33:65]),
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

// PublicKey validates and converts the JWK into a stdlib crypto.PublicKey.
func (j *JWK) PublicKey() (crypto.PublicKey, error) {
	if j == nil {
		return nil, fmt.Errorf("%w: nil JWK", ErrInvalidJWK)
	}
	switch {
	case j.Kty == "EC" && j.Crv == "P-256":
		xb, err := decodeStrictBase64URL(j.X)
		if err != nil || len(xb) != 32 {
			return nil, fmt.Errorf("%w: invalid P-256 x coordinate", ErrInvalidJWK)
		}
		yb, err := decodeStrictBase64URL(j.Y)
		if err != nil || len(yb) != 32 {
			return nil, fmt.Errorf("%w: invalid P-256 y coordinate", ErrInvalidJWK)
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xb)
		copy(uncompressed[33:65], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJWK, err)
		}
		return pub, nil
	case j.Kty == "OKP" && j.Crv == "Ed25519":
		if j.Y != "" {
			return nil, fmt.Errorf("%w: OKP key must not carry y coordinate", ErrInvalidJWK)
		}
		xb, err := decodeStrictBase64URL(j.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 x coordinate", ErrInvalidJWK)
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("%w: unsupported kty=%q crv=%q", ErrInvalidJWK, j.Kty, j.Crv)
	}
}

// Algorithm returns the JWA signing algorithm corresponding to this key ("ES256" or "EdDSA").
func (j *JWK) Algorithm() (string, error) {
	if j == nil {
		return "", fmt.Errorf("%w: nil JWK", ErrInvalidJWK)
	}
	switch {
	case j.Kty == "EC" && j.Crv == "P-256":
		return AlgES256, nil
	case j.Kty == "OKP" && j.Crv == "Ed25519":
		return AlgEdDSA, nil
	default:
		return "", fmt.Errorf("%w: unsupported kty=%q crv=%q", ErrInvalidJWK, j.Kty, j.Crv)
	}
}

// Thumbprint computes the RFC 7638 SHA-256 base64url JWK thumbprint.
func (j *JWK) Thumbprint() (string, error) {
	if _, err := j.PublicKey(); err != nil {
		return "", err
	}
	var canonical []byte
	var err error
	switch j.Kty {
	case "EC":
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{
			Crv: j.Crv,
			Kty: j.Kty,
			X:   j.X,
			Y:   j.Y,
		})
	case "OKP":
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{
			Crv: j.Crv,
			Kty: j.Kty,
			X:   j.X,
		})
	default:
		return "", fmt.Errorf("%w: unsupported kty %q", ErrInvalidJWK, j.Kty)
	}
	if err != nil {
		return "", fmt.Errorf("%w: encoding thumbprint input: %w", ErrInvalidJWK, err)
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// Equal reports whether j and other represent the same valid cryptographic
// public key via constant-time coordinate comparison without redundant
// JSON marshaling or double curve validation.
func (j *JWK) Equal(other *JWK) bool {
	if j == nil || other == nil {
		return false
	}
	if j.Kty != other.Kty || j.Crv != other.Crv {
		return false
	}
	// Constant-time compare key material strings first; if equal, validate once.
	if !hmac.Equal([]byte(j.X), []byte(other.X)) || !hmac.Equal([]byte(j.Y), []byte(other.Y)) {
		return false
	}
	_, err := j.PublicKey()
	return err == nil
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
