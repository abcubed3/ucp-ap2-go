package ap2bridge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

const (
	// ExtensionID is the UCP capability identifier for AP2 mandate support.
	ExtensionID = schema.AP2MandateExtensionID
	// AP2BlockKey is the top-level JSON key carrying AP2 payloads on UCP messages.
	AP2BlockKey = "ap2"
)

var (
	// ErrMissingAP2Block indicates no top-level "ap2" object was found.
	ErrMissingAP2Block = errors.New("ap2bridge: missing ap2 extension block")
	// ErrMissingMerchantAuthorization indicates ap2.merchant_authorization is empty.
	ErrMissingMerchantAuthorization = errors.New("ap2bridge: missing ap2 merchant_authorization")
	// ErrInvalidCheckoutJSON indicates malformed or non-object checkout JSON.
	ErrInvalidCheckoutJSON = errors.New("ap2bridge: invalid checkout JSON")
	// ErrDuplicateJSONKey indicates a JSON object contained duplicate member keys.
	ErrDuplicateJSONKey = errors.New("ap2bridge: duplicate JSON object key")
	// ErrKeyNotFound indicates no verification key matched the detached JWS header.
	ErrKeyNotFound = errors.New("ap2bridge: verification key not found")
)

// AP2CheckoutBlock represents the "ap2" extension object carried on UCP
// checkouts, completion payloads, and completed orders.
type AP2CheckoutBlock struct {
	MerchantAuthorization string `json:"merchant_authorization,omitzero"`
	CheckoutMandate       string `json:"checkout_mandate,omitzero"`
	PaymentMandate        string `json:"payment_mandate,omitzero"`
	OpenCheckoutMandate   string `json:"open_checkout_mandate,omitzero"`
	OpenPaymentMandate    string `json:"open_payment_mandate,omitzero"`
	CheckoutReceipt       string `json:"checkout_receipt,omitzero"`
	PaymentReceipt        string `json:"payment_receipt,omitzero"`
}

// SignOption configures detached JWS signing in [SignCheckout] and [SignCheckoutRaw].
type SignOption func(*signConfig)

type signConfig struct {
	kid string
	typ string
}

// WithKeyID sets the JOSE kid protected header parameter on the detached JWS.
func WithKeyID(kid string) SignOption {
	return func(c *signConfig) { c.kid = kid }
}

// WithType sets the JOSE typ protected header parameter on the detached JWS.
func WithType(typ string) SignOption {
	return func(c *signConfig) { c.typ = typ }
}

// KeyResolver resolves a verification public key by JWS kid header.
type KeyResolver func(ctx context.Context, keyID string) (crypto.PublicKey, error)

// VerifyAuthOption configures [VerifyMerchantAuthorization] and
// [VerifyMerchantAuthorizationRaw].
type VerifyAuthOption func(*verifyAuthConfig)

type verifyAuthConfig struct {
	allowedAlgs   []string
	supportedCrit []string
	expectedTyp   string
	profile       *discovery.Profile
	resolver      KeyResolver
	ctx           context.Context
}

// WithAllowedAlgs restricts permitted JWS signing algorithms (defaults to ES256 and EdDSA).
func WithAllowedAlgs(algs ...string) VerifyAuthOption {
	return func(c *verifyAuthConfig) { c.allowedAlgs = slices.Clone(algs) }
}

// WithSupportedCrit declares supported critical header parameters.
func WithSupportedCrit(crit ...string) VerifyAuthOption {
	return func(c *verifyAuthConfig) { c.supportedCrit = slices.Clone(crit) }
}

// WithExpectedType requires a matching JOSE typ protected header.
func WithExpectedType(typ string) VerifyAuthOption {
	return func(c *verifyAuthConfig) { c.expectedTyp = typ }
}

// WithProfile resolves merchant signing keys from a discovered UCP profile's
// keys JWK set when no explicit public key is supplied.
func WithProfile(profile *discovery.Profile) VerifyAuthOption {
	return func(c *verifyAuthConfig) { c.profile = profile }
}

// WithKeyResolver sets a dynamic public key resolver used when no explicit
// public key is supplied.
func WithKeyResolver(resolver KeyResolver) VerifyAuthOption {
	return func(c *verifyAuthConfig) { c.resolver = resolver }
}

// WithAuthContext sets the context passed to a configured [KeyResolver].
func WithAuthContext(ctx context.Context) VerifyAuthOption {
	return func(c *verifyAuthConfig) { c.ctx = ctx }
}

// CanonicalCheckoutWithoutAP2 parses rawCheckout as a JSON object, strips only
// the top-level "ap2" key (if present), and returns its RFC 8785 JCS canonical
// byte representation. The returned slice is always a fresh allocation safe
// from sync.Pool aliasing.
func CanonicalCheckoutWithoutAP2(rawCheckout []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(rawCheckout)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: expected JSON object", ErrInvalidCheckoutJSON)
	}
	canon, err := jcs.CanonicalizeExcluding(rawCheckout, AP2BlockKey)
	if err != nil {
		return nil, mapJCSError(err)
	}
	return canon, nil
}

// CheckoutDigest returns the unpadded base64url SHA-256 digest of
// [CanonicalCheckoutWithoutAP2](rawCheckout).
func CheckoutDigest(rawCheckout []byte) (string, error) {
	trimmed := bytes.TrimSpace(rawCheckout)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", fmt.Errorf("%w: expected JSON object", ErrInvalidCheckoutJSON)
	}
	digest, err := jcs.DigestSHA256Base64URLExcluding(rawCheckout, AP2BlockKey)
	if err != nil {
		return "", mapJCSError(err)
	}
	return digest, nil
}

func mapJCSError(err error) error {
	if errors.Is(err, jcs.ErrDuplicateKey) {
		return fmt.Errorf("%w: %w", ErrDuplicateJSONKey, err)
	}
	return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
}

// SignCheckout marshals fresh JSON bytes from checkout, computes a detached JWS
// over RFC 8785 JCS(checkout without "ap2"), attaches it as
// ap2.merchant_authorization on checkout, records the signed payload via
// checkout.SetWireJSON, and returns the detached JWS token.
func SignCheckout(signer crypto.Signer, checkout *schema.Checkout, opts ...SignOption) (string, error) {
	sig, _, err := signCheckoutWithDigest(signer, checkout, opts...)
	return sig, err
}

func signCheckoutWithDigest(signer crypto.Signer, checkout *schema.Checkout, opts ...SignOption) (string, string, error) {
	if checkout == nil {
		return "", "", fmt.Errorf("%w: nil checkout", ErrInvalidCheckoutJSON)
	}
	raw, err := json.Marshal(checkout)
	if err != nil {
		return "", "", fmt.Errorf("marshaling checkout: %w", err)
	}

	updatedRaw, sig, digest, err := signCheckoutRawWithDigest(signer, raw, checkout.Extensions[AP2BlockKey], true, opts...)
	if err != nil {
		return "", "", err
	}

	var block AP2CheckoutBlock
	if existing, ok, err := ExtractAP2Block(checkout); err == nil && ok {
		block = *existing
	}
	block.MerchantAuthorization = sig
	if err := schema.EncodeExtension(&checkout.Extensions, AP2BlockKey, block); err != nil {
		return "", "", err
	}
	checkout.SetWireJSON(updatedRaw)
	return sig, digest, nil
}

// SignCheckoutRaw computes a detached JWS over RFC 8785 JCS(rawCheckout without "ap2"),
// splices ap2.merchant_authorization into a copy of the JSON object while
// preserving untouched fields, and returns the updated JSON bytes and detached JWS.
func SignCheckoutRaw(signer crypto.Signer, rawCheckout []byte, opts ...SignOption) (signedCheckout []byte, merchantAuthJWS string, err error) {
	signedCheckout, merchantAuthJWS, _, err = signCheckoutRawWithDigest(signer, rawCheckout, nil, false, opts...)
	return signedCheckout, merchantAuthJWS, err
}

func signCheckoutRawWithDigest(signer crypto.Signer, rawCheckout []byte, existingAP2 json.RawMessage, hasExistingAP2 bool, opts ...SignOption) (signedCheckout []byte, merchantAuthJWS string, digest string, err error) {
	cachedSigner, err := vdc.NewCachedPublicKeySigner(signer)
	if err != nil {
		return nil, "", "", err
	}

	var cfg signConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	canon, err := CanonicalCheckoutWithoutAP2(rawCheckout)
	if err != nil {
		return nil, "", "", err
	}
	if err := schema.ValidateFoodCheckoutRaw(rawCheckout); err != nil {
		return nil, "", "", fmt.Errorf("ap2bridge: food checkout integrity check failed: %w", err)
	}
	sig, err := vdc.SignDetachedJWS(cachedSigner, vdc.JWSHeader{
		Typ: cfg.typ,
		Kid: cfg.kid,
	}, canon)
	if err != nil {
		return nil, "", "", err
	}

	sum := sha256.Sum256(canon)
	digest = base64.RawURLEncoding.EncodeToString(sum[:])

	var existingRaw json.RawMessage
	var ok bool
	if hasExistingAP2 {
		existingRaw = existingAP2
		ok = true
	} else {
		top, err := schema.ParseTopLevelEnvelope(rawCheckout)
		if err != nil {
			return nil, "", "", fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
		}
		existingRaw, ok = top[AP2BlockKey]
	}

	var block AP2CheckoutBlock
	if ok && len(bytes.TrimSpace(existingRaw)) > 0 && !bytes.Equal(bytes.TrimSpace(existingRaw), []byte("null")) {
		if err := json.Unmarshal(existingRaw, &block); err != nil {
			return nil, "", "", fmt.Errorf("decoding existing ap2 block: %w", err)
		}
	}
	block.MerchantAuthorization = sig
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, "", "", fmt.Errorf("encoding ap2 block: %w", err)
	}

	updated, err := schema.SpliceTopLevelFields(rawCheckout, map[string]json.RawMessage{
		AP2BlockKey: blockBytes,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("encoding signed checkout JSON: %w", err)
	}
	return updated, sig, digest, nil
}

// VerifyMerchantAuthorization verifies ap2.merchant_authorization on checkout
// against pub (or a key resolved via [WithProfile] / [WithKeyResolver]).
// When checkout.WireJSON() is non-empty, it hashes the exact wire bytes
// (excluding top-level "ap2"); otherwise it marshals checkout first.
func VerifyMerchantAuthorization(pub crypto.PublicKey, checkout *schema.Checkout, opts ...VerifyAuthOption) (*vdc.ParsedJWS, error) {
	if checkout == nil {
		return nil, fmt.Errorf("%w: nil checkout", ErrInvalidCheckoutJSON)
	}
	raw := checkout.WireJSON()
	if len(raw) == 0 {
		var err error
		raw, err = json.Marshal(checkout)
		if err != nil {
			return nil, fmt.Errorf("marshaling checkout: %w", err)
		}
	}
	return VerifyMerchantAuthorizationRaw(pub, raw, opts...)
}

// VerifyMerchantAuthorizationRaw verifies ap2.merchant_authorization inside
// rawCheckout over RFC 8785 JCS(rawCheckout without "ap2").
func VerifyMerchantAuthorizationRaw(pub crypto.PublicKey, rawCheckout []byte, opts ...VerifyAuthOption) (*vdc.ParsedJWS, error) {
	var cfg verifyAuthConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	block, ok, err := ExtractAP2BlockFromJSON(rawCheckout)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrMissingAP2Block
	}
	if block.MerchantAuthorization == "" {
		return nil, ErrMissingMerchantAuthorization
	}

	canon, err := CanonicalCheckoutWithoutAP2(rawCheckout)
	if err != nil {
		return nil, err
	}

	verifyPub := pub
	if verifyPub == nil {
		verifyPub, err = resolveAuthKey(block.MerchantAuthorization, cfg)
		if err != nil {
			return nil, err
		}
	}

	return vdc.VerifyDetachedJWS(verifyPub, block.MerchantAuthorization, canon, vdc.JWSVerifyOptions{
		AllowedAlgs:   cfg.allowedAlgs,
		SupportedCrit: cfg.supportedCrit,
		ExpectedTyp:   cfg.expectedTyp,
	})
}

// ExtractAP2Block reads the top-level "ap2" extension block from checkout.
func ExtractAP2Block(checkout *schema.Checkout) (*AP2CheckoutBlock, bool, error) {
	if checkout == nil {
		return nil, false, nil
	}
	var block AP2CheckoutBlock
	ok, err := schema.DecodeExtension(checkout.Extensions, AP2BlockKey, &block)
	if ok || err != nil {
		return &block, ok, err
	}
	if raw := checkout.WireJSON(); len(raw) > 0 {
		return ExtractAP2BlockFromJSON(raw)
	}
	return nil, false, nil
}

// ExtractAP2BlockFromJSON reads the top-level "ap2" extension block from raw JSON bytes.
func ExtractAP2BlockFromJSON(raw []byte) (*AP2CheckoutBlock, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false, nil
	}
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	rawAP2, ok := top[AP2BlockKey]
	if !ok || len(bytes.TrimSpace(rawAP2)) == 0 || bytes.Equal(bytes.TrimSpace(rawAP2), []byte("null")) {
		return nil, false, nil
	}
	var block AP2CheckoutBlock
	if err := json.Unmarshal(rawAP2, &block); err != nil {
		return nil, true, fmt.Errorf("decoding ap2 block: %w", err)
	}
	return &block, true, nil
}

func resolveAuthKey(token string, cfg verifyAuthConfig) (crypto.PublicKey, error) {
	kid, err := peekJWSHeaderKid(token)
	if err != nil {
		return nil, err
	}
	if cfg.resolver != nil {
		ctx := cfg.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		pub, err := cfg.resolver(ctx, kid)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
		}
		if pub == nil {
			return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, kid)
		}
		return pub, nil
	}
	if cfg.profile != nil {
		var matched crypto.PublicKey
		matches := 0
		for _, k := range cfg.profile.Keys {
			if k.Use != "" && k.Use != "sig" {
				continue
			}
			if kid != "" && k.Kid != kid {
				continue
			}
			jwk, err := SigningKeyToJWK(k)
			if err != nil {
				continue
			}
			pub, err := jwk.PublicKey()
			if err != nil {
				continue
			}
			if kid != "" {
				return pub, nil
			}
			matched = pub
			matches++
		}
		if kid == "" {
			if matches == 1 {
				return matched, nil
			}
			if matches > 1 {
				return nil, fmt.Errorf("%w: missing kid with %d signing keys in profile", ErrKeyNotFound, matches)
			}
		}
		return nil, fmt.Errorf("%w: no matching signing key in profile for kid %q", ErrKeyNotFound, kid)
	}
	return nil, ErrKeyNotFound
}

func peekJWSHeaderKid(token string) (string, error) {
	hdrSeg, _, ok := strings.Cut(token, ".")
	if !ok || hdrSeg == "" {
		return "", fmt.Errorf("%w: malformed JWS header segment", vdc.ErrSignatureInvalid)
	}
	hdrBytes, err := base64.RawURLEncoding.Strict().DecodeString(hdrSeg)
	if err != nil {
		return "", fmt.Errorf("%w: decoding JWS header: %w", vdc.ErrSignatureInvalid, err)
	}
	var hdr vdc.JWSHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return "", fmt.Errorf("%w: decoding JWS header JSON: %w", vdc.ErrSignatureInvalid, err)
	}
	return hdr.Kid, nil
}
