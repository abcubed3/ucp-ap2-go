package ap2bridge

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
)

const (
	// ExtensionID is the UCP capability identifier for AP2 mandate support.
	ExtensionID = schema.AP2MandateExtensionID
	// AP2BlockKey is the top-level JSON key carrying AP2 payloads on UCP messages.
	AP2BlockKey = "ap2"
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
	kid                 string
	typ                 string
	strictEdDSAEntropy  bool
	minEdDSAEntropyByte int
}

// WithKeyID sets the JOSE kid protected header parameter on the detached JWS.
func WithKeyID(kid string) SignOption {
	return func(c *signConfig) { c.kid = kid }
}

// WithType sets the JOSE typ protected header parameter on the detached JWS.
func WithType(typ string) SignOption {
	return func(c *signConfig) { c.typ = typ }
}

// WithStrictEdDSAEntropy requires at least 128 bits of non-repetitive nonce/id
// entropy when signing ap2.merchant_authorization with deterministic EdDSA.
func WithStrictEdDSAEntropy(strict bool) SignOption {
	return func(c *signConfig) {
		c.strictEdDSAEntropy = strict
		if strict && c.minEdDSAEntropyByte <= 0 {
			c.minEdDSAEntropyByte = 16
		}
	}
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

// WithAllowedAlgs restricts permitted JWS signing algorithms (defaults to ES256,
// ES384, ES512, and EdDSA).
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
// byte representation.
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
	if isDuplicateKeyErr(err) {
		return fmt.Errorf("%w: %w", ErrDuplicateJSONKey, err)
	}
	return fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
}

func isDuplicateKeyErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), jcs.ErrDuplicateKey.Error())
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
	env, err := schema.ParseOrderedTopLevelEnvelope(rawCheckout)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	return signCheckoutEnvelopeWithCanon(cachedSigner, cfg, env, canon, existingAP2, hasExistingAP2)
}

func signCheckoutEnvelopeWithDigest(signer crypto.Signer, env *schema.TopLevelEnvelope, rawInput []byte, rawFresh bool, existingAP2 json.RawMessage, hasExistingAP2 bool, opts ...SignOption) (signedCheckout []byte, merchantAuthJWS string, digest string, err error) {
	if env == nil {
		return nil, "", "", fmt.Errorf("%w: expected JSON object", ErrInvalidCheckoutJSON)
	}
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

	rawToCanon := rawInput
	if !rawFresh || len(rawToCanon) == 0 {
		rawToCanon, err = env.Bytes()
		if err != nil {
			return nil, "", "", fmt.Errorf("encoding checkout JSON: %w", err)
		}
	}
	canon, err := CanonicalCheckoutWithoutAP2(rawToCanon)
	if err != nil {
		return nil, "", "", err
	}
	return signCheckoutEnvelopeWithCanon(cachedSigner, cfg, env, canon, existingAP2, hasExistingAP2)
}

func signCheckoutEnvelopeWithCanon(cachedSigner crypto.Signer, cfg signConfig, env *schema.TopLevelEnvelope, canon []byte, existingAP2 json.RawMessage, hasExistingAP2 bool) (signedCheckout []byte, merchantAuthJWS string, digest string, err error) {
	if err := validateFoodCheckoutTopLevelEnvelope(env); err != nil {
		return nil, "", "", fmt.Errorf("ap2bridge: food checkout integrity check failed: %w", err)
	}

	if cfg.strictEdDSAEntropy {
		jwk, err := vdc.JWKFromPublicKey(cachedSigner.Public())
		if err == nil {
			if alg, _ := jwk.Algorithm(); alg == vdc.AlgEdDSA && !hasCheckoutEntropyBytes(canon, cfg.minEdDSAEntropyByte) {
				return nil, "", "", fmt.Errorf("%w: %w: checkout id/nonce lacks %d-byte entropy for EdDSA", ErrMerchantAuthorizationInvalid, vdc.ErrLowEntropyCheckoutJWT, cfg.minEdDSAEntropyByte)
			}
		}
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
		existingRaw, ok = env.Get(AP2BlockKey)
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

	env.SetRaw(AP2BlockKey, blockBytes)
	updated, err := env.Bytes()
	if err != nil {
		return nil, "", "", fmt.Errorf("encoding signed checkout JSON: %w", err)
	}
	return updated, sig, digest, nil
}

// VerifyMerchantAuthorization verifies ap2.merchant_authorization on checkout
// against pub (or a key resolved via [WithProfile] / [WithKeyResolver]).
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
	parsed, _, _, err := verifyMerchantAuthorizationRawCanon(pub, rawCheckout, opts...)
	return parsed, err
}

func verifyMerchantAuthorizationRawCanon(pub crypto.PublicKey, rawCheckout []byte, opts ...VerifyAuthOption) (*vdc.ParsedJWS, *AP2CheckoutBlock, []byte, error) {
	var cfg verifyAuthConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	block, ok, err := ExtractAP2BlockFromJSON(rawCheckout)
	if err != nil {
		return nil, nil, nil, err
	}
	if !ok {
		return nil, nil, nil, ErrMissingAP2Block
	}
	if block.MerchantAuthorization == "" {
		return nil, nil, nil, ErrMerchantAuthorizationMissing
	}

	canon, err := CanonicalCheckoutWithoutAP2(rawCheckout)
	if err != nil {
		return nil, nil, nil, err
	}

	verifyPub := pub
	if verifyPub == nil {
		verifyPub, err = resolveAuthKey(block.MerchantAuthorization, cfg)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %w", ErrMerchantAuthorizationInvalid, err)
		}
	}

	allowedAlgs := cfg.allowedAlgs
	if len(allowedAlgs) == 0 {
		allowedAlgs = []string{vdc.AlgES256, vdc.AlgES384, vdc.AlgES512, vdc.AlgEdDSA}
	}
	parsed, err := vdc.VerifyDetachedJWS(verifyPub, block.MerchantAuthorization, canon, vdc.JWSVerifyOptions{
		AllowedAlgs:   allowedAlgs,
		SupportedCrit: cfg.supportedCrit,
		ExpectedTyp:   cfg.expectedTyp,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrMerchantAuthorizationInvalid, err)
	}
	return parsed, block, canon, nil
}

// ReconstructCheckoutJWTFromMerchantAuth reconstructs a standard compact JWS
// from rawCheckout's detached ap2.merchant_authorization signature over
// JCS(rawCheckout \ "ap2"), returning (compactJWT, sha256Hash, nil).
func ReconstructCheckoutJWTFromMerchantAuth(rawCheckout []byte, sdAlg string) (string, string, error) {
	block, ok, err := ExtractAP2BlockFromJSON(rawCheckout)
	if err != nil {
		return "", "", err
	}
	if !ok || block.MerchantAuthorization == "" {
		return "", "", ErrMerchantAuthorizationMissing
	}
	canon, err := CanonicalCheckoutWithoutAP2(rawCheckout)
	if err != nil {
		return "", "", err
	}
	return reconstructCheckoutJWTFromParts(block.MerchantAuthorization, canon, sdAlg)
}

func reconstructCheckoutJWTFromParts(merchantAuth string, canon []byte, sdAlg string) (string, string, error) {
	hdrSeg, sigSeg, ok := strings.Cut(merchantAuth, "..")
	if !ok || hdrSeg == "" || sigSeg == "" {
		return "", "", fmt.Errorf("%w: malformed detached merchant_authorization", ErrMerchantAuthorizationInvalid)
	}
	payloadSeg := base64.RawURLEncoding.EncodeToString(canon)
	compactJWT := hdrSeg + "." + payloadSeg + "." + sigSeg
	hash, err := vdc.DigestTokenWithAlg(cmp.Or(sdAlg, vdc.HashAlgSHA256), compactJWT)
	if err != nil {
		return "", "", err
	}
	return compactJWT, hash, nil
}

// MintCheckoutMandateInput configures UCP nested ap2.checkout_mandate creation.
type MintCheckoutMandateInput struct {
	Checkout            *schema.Checkout
	RawCheckout         []byte
	MerchantProfile     *discovery.Profile
	MerchantPublicKey   crypto.PublicKey
	MerchantKeyResolver KeyResolver
	AllowedAlgs         []string

	// HolderSigner signs the kb+jwt binding on direct SD-JWT+kb or the
	// terminal delegation hop when OpenCheckoutChain is non-empty.
	HolderSigner crypto.Signer
	// IssuerSigner signs the direct SD-JWT (defaults to HolderSigner when nil).
	IssuerSigner crypto.Signer
	IssuerKeyID  string
	IssuerX5C    []string
	HolderKeyID  string
	// OpenCheckoutChain switches minting into Autonomous dSD-JWT delegation mode,
	// appending a terminal KB-SD-JWT CheckoutMandate hop via HolderSigner.
	OpenCheckoutChain string
	HashMode          string

	CheckoutJWT string
	Audience    string
	Nonce       string
	IssuedAt    int64
	ExpiresAt   int64
	SDAlg       string
	Clock       func() time.Time
}

// MintUCPCheckoutMandate verifies checkout.ap2.merchant_authorization against the
// merchant's signing keys and mints an AP2 v0.2 CheckoutMandate SD-JWT+kb (or
// delegated dSD-JWT chain when OpenCheckoutChain is set) embedding the complete
// signed Checkout JSON (including ap2.merchant_authorization).
func MintUCPCheckoutMandate(ctx context.Context, in MintCheckoutMandateInput) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rawCheckout := bytes.Clone(in.RawCheckout)
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		if in.Checkout == nil {
			return "", fmt.Errorf("%w: checkout or raw_checkout is required", ErrInvalidCheckoutJSON)
		}
		if w := in.Checkout.WireJSON(); len(w) > 0 {
			rawCheckout = bytes.Clone(w)
		} else {
			var err error
			rawCheckout, err = json.Marshal(in.Checkout)
			if err != nil {
				return "", fmt.Errorf("marshaling checkout: %w", err)
			}
		}
	}

	var verifyOpts []VerifyAuthOption
	if in.MerchantProfile != nil {
		verifyOpts = append(verifyOpts, WithProfile(in.MerchantProfile))
	}
	if in.MerchantKeyResolver != nil {
		verifyOpts = append(verifyOpts, WithKeyResolver(in.MerchantKeyResolver))
	}
	if len(in.AllowedAlgs) > 0 {
		verifyOpts = append(verifyOpts, WithAllowedAlgs(in.AllowedAlgs...))
	}
	verifyOpts = append(verifyOpts, WithAuthContext(ctx))

	_, ap2Block, canon, err := verifyMerchantAuthorizationRawCanon(in.MerchantPublicKey, rawCheckout, verifyOpts...)
	if err != nil {
		return "", err
	}

	sdAlg := cmp.Or(in.SDAlg, vdc.HashAlgSHA256)
	chkJWT := in.CheckoutJWT
	var chkHash string
	if chkJWT == "" {
		chkJWT, chkHash, err = reconstructCheckoutJWTFromParts(ap2Block.MerchantAuthorization, canon, sdAlg)
		if err != nil {
			return "", err
		}
	} else {
		chkHash, err = vdc.DigestTokenWithAlg(sdAlg, chkJWT)
		if err != nil {
			return "", err
		}
	}

	var embeddedCheckout map[string]any
	if err := json.Unmarshal(rawCheckout, &embeddedCheckout); err != nil {
		return "", fmt.Errorf("%w: decoding signed checkout JSON: %w", ErrInvalidCheckoutJSON, err)
	}

	now := time.Now()
	if in.Clock != nil {
		now = in.Clock()
	}
	iat := in.IssuedAt
	if iat <= 0 {
		iat = now.Unix()
	}
	exp := in.ExpiresAt
	if exp <= 0 {
		exp = iat + 900
	}

	cm := &mandate.CheckoutMandate{
		VCT:          mandate.VCTCheckoutMandate,
		CheckoutJWT:  chkJWT,
		CheckoutHash: chkHash,
		IAT:          iat,
		EXP:          exp,
	}
	extra := map[string]any{
		"checkout": embeddedCheckout,
	}

	if in.OpenCheckoutChain != "" {
		if in.HolderSigner == nil {
			return "", fmt.Errorf("%w: HolderSigner is required for autonomous CheckoutMandate delegation", ErrMandateInvalidSignature)
		}
		return vdc.DelegateMandate(in.OpenCheckoutChain, in.HolderSigner, vdc.DelegateHopOptions{
			KeyID:               in.HolderKeyID,
			Audience:            in.Audience,
			Nonce:               in.Nonce,
			IssuedAt:            iat,
			HashMode:            in.HashMode,
			SDAlg:               sdAlg,
			DelegatePayloadSpec: vdc.CheckoutMandateDisclosureSpec(),
			ExtraClaims:         extra,
		}, cm)
	}

	issuer := in.IssuerSigner
	if issuer == nil {
		issuer = in.HolderSigner
	}
	if issuer == nil {
		return "", fmt.Errorf("%w: IssuerSigner or HolderSigner is required to mint CheckoutMandate", ErrMandateInvalidSignature)
	}

	var kbOpts *vdc.KeyBindingOptions
	var holderCNF *vdc.JWK
	if in.HolderSigner != nil {
		holderCNF, err = vdc.JWKFromPublicKey(in.HolderSigner.Public())
		if err != nil {
			return "", err
		}
		kbOpts = &vdc.KeyBindingOptions{
			HolderSigner: in.HolderSigner,
			KeyID:        in.HolderKeyID,
			Audience:     in.Audience,
			Nonce:        in.Nonce,
			IssuedAt:     iat,
		}
	}

	return vdc.IssueDirectCheckoutMandate(issuer, cm, vdc.MandateIssueOptions{
		KeyID:       in.IssuerKeyID,
		X5C:         in.IssuerX5C,
		SDAlg:       sdAlg,
		CNF:         holderCNF,
		ExtraClaims: extra,
		KeyBinding:  kbOpts,
	})
}

func hasCheckoutEntropyBytes(canon []byte, minBytes int) bool {
	if minBytes <= 0 {
		minBytes = 16
	}
	var m map[string]any
	if err := json.Unmarshal(canon, &m); err != nil {
		return false
	}
	for _, field := range []string{"nonce", "jti", "session_id", "checkout_id", "id"} {
		s, ok := m[field].(string)
		if !ok || len(s) < 22 {
			continue
		}
		if _, after, cutOK := strings.Cut(s, "_"); cutOK && len(after) >= 16 {
			s = after
		}
		s = strings.ReplaceAll(s, "-", "")
		if len(s) < 22 {
			continue
		}
		distinct := make(map[byte]struct{}, 16)
		for i := range len(s) {
			distinct[s[i]] = struct{}{}
		}
		if len(distinct) >= 8 && (len(s)*3)/4 >= minBytes {
			return true
		}
	}
	return false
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
