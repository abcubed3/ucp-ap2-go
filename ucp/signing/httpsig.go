package signing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

const (
	// AlgECDSAP256SHA256 is the RFC 9421 ecdsa-p256-sha256 algorithm identifier.
	AlgECDSAP256SHA256 = "ecdsa-p256-sha256"
	// DefaultSignatureLabel is the default RFC 9421 signature dictionary label.
	DefaultSignatureLabel = "sig1"
	// DefaultMaxSignatureAge is the default 5m validity window for created timestamps.
	DefaultMaxSignatureAge = 5 * time.Minute
	// DefaultClockSkew is the default allowed clock skew.
	DefaultClockSkew = 30 * time.Second
	// DefaultMaxBodyBytes caps request body buffering during signing/verification.
	DefaultMaxBodyBytes int64 = 1 << 20
)

var (
	// ErrMissingSignature indicates missing Signature or Signature-Input headers.
	ErrMissingSignature = errors.New("signing: missing RFC 9421 Signature or Signature-Input header")
	// ErrUnsupportedAlgorithm indicates an unrecognized or disallowed signature algorithm.
	ErrUnsupportedAlgorithm = errors.New("signing: unsupported RFC 9421 algorithm")
	// ErrSignatureExpired indicates an expired or future-dated signature timestamp.
	ErrSignatureExpired = errors.New("signing: RFC 9421 signature timestamp outside validity window")
	// ErrInvalidSignature indicates cryptographic signature verification failed.
	ErrInvalidSignature = errors.New("signing: invalid RFC 9421 signature")
	// ErrMissingComponent indicates a covered component is absent from the HTTP message.
	ErrMissingComponent = errors.New("signing: missing covered message component")
	// ErrKeyNotFound indicates no verification key was resolved for keyid.
	ErrKeyNotFound = errors.New("signing: verification key not found")
)

// ErrorCode returns a stable, PII-free error code string for signature rejection telemetry.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrMalformedUCPAgent):
		return "malformed_ucp_agent"
	case errors.Is(err, ErrContentDigestMismatch):
		return "content_digest_mismatch"
	case errors.Is(err, ErrMissingSignature):
		return "missing_signature"
	case errors.Is(err, ErrUnsupportedAlgorithm):
		return "unsupported_algorithm"
	case errors.Is(err, ErrSignatureExpired):
		return "signature_expired"
	case errors.Is(err, ErrMissingComponent):
		return "missing_component"
	case errors.Is(err, ErrKeyNotFound):
		return "key_not_found"
	case errors.Is(err, ErrInvalidSignature):
		return "invalid_signature"
	case errors.Is(err, ErrMalformedSFV):
		return "malformed_sfv"
	default:
		return "signing_error"
	}
}

// CachedP256Signer wraps a [crypto.Signer] after eagerly validating that its
// public key is ECDSA P-256, caching the public key so subsequent [Public]
// calls avoid remote KMS lookups.
type CachedP256Signer struct {
	signer crypto.Signer
	pub    *ecdsa.PublicKey
}

// ValidateP256Signer eagerly validates that signer's public key is an ECDSA
// P-256 key (required by UCP RFC 9421, unlike AP2 JWS which supports both
// P-256 and Ed25519) and caches the public key on the returned wrapper.
func ValidateP256Signer(signer crypto.Signer) (*CachedP256Signer, error) {
	if signer == nil {
		return nil, fmt.Errorf("%w: UCP RFC 9421 requires a non-nil ECDSA P-256 crypto.Signer (AP2 supports P-256 or Ed25519)", ErrUnsupportedAlgorithm)
	}
	if cached, ok := signer.(*CachedP256Signer); ok {
		if cached == nil || cached.signer == nil || cached.pub == nil {
			return nil, fmt.Errorf("%w: nil CachedP256Signer", ErrUnsupportedAlgorithm)
		}
		return cached, nil
	}
	if ecPriv, ok := signer.(*ecdsa.PrivateKey); ok && ecPriv == nil {
		return nil, fmt.Errorf("%w: UCP RFC 9421 requires a non-nil ECDSA P-256 private key", ErrUnsupportedAlgorithm)
	}
	rawPub := signer.Public()
	pub, ok := rawPub.(*ecdsa.PublicKey)
	if !ok || pub == nil {
		return nil, fmt.Errorf("%w: UCP RFC 9421 HTTP signatures require ECDSA P-256 (got %T); AP2 JWS supports P-256 or Ed25519, whereas UCP RFC 9421 requires P-256", ErrUnsupportedAlgorithm, rawPub)
	}
	if pub.Curve != elliptic.P256() {
		curveName := "<nil>"
		if pub.Curve != nil && pub.Params() != nil {
			curveName = pub.Params().Name
		}
		return nil, fmt.Errorf("%w: UCP RFC 9421 HTTP signatures require ECDSA P-256 (got curve %s); AP2 JWS supports P-256 or Ed25519, whereas UCP RFC 9421 requires P-256", ErrUnsupportedAlgorithm, curveName)
	}
	return &CachedP256Signer{
		signer: signer,
		pub:    pub,
	}, nil
}

// Public returns the cached ECDSA P-256 public key without invoking the
// underlying signer again.
func (c *CachedP256Signer) Public() crypto.PublicKey {
	return c.pub
}

// PublicKey returns the cached *ecdsa.PublicKey.
func (c *CachedP256Signer) PublicKey() *ecdsa.PublicKey {
	return c.pub
}

// Sign delegates signing to the wrapped [crypto.Signer].
func (c *CachedP256Signer) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return c.signer.Sign(r, digest, opts)
}

// KeyResolver looks up an ECDSA P-256 verification key by keyid.
type KeyResolver func(ctx context.Context, keyID string) (*ecdsa.PublicKey, error)

// StaticKeyResolver returns a [KeyResolver] matching a single expected keyID/public key pair.
func StaticKeyResolver(keyID string, pub *ecdsa.PublicKey) KeyResolver {
	return func(_ context.Context, gotID string) (*ecdsa.PublicKey, error) {
		if pub == nil || (keyID != "" && gotID != keyID) {
			return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, gotID)
		}
		return pub, nil
	}
}

// ProfileKeyResolver resolves EC P-256 verification keys from a merchant's
// /.well-known/ucp signing_keys JWK set. Keys with a non-empty "use" other
// than "sig" are ignored, and an empty keyID is accepted only when the profile
// contains a single valid signing key.
func ProfileKeyResolver(profile *discovery.Profile) KeyResolver {
	return func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
		if profile == nil {
			return nil, ErrKeyNotFound
		}
		if keyID == "" {
			var match *ecdsa.PublicKey
			count := 0
			for _, k := range profile.SigningKeys {
				if k.Use != "" && k.Use != "sig" {
					continue
				}
				pub, err := JWKToECDSAPublicKey(k)
				if err == nil {
					match = pub
					count++
				}
			}
			if count == 1 {
				return match, nil
			}
			return nil, fmt.Errorf("%w: empty keyid with %d candidate keys", ErrKeyNotFound, count)
		}
		for _, k := range profile.SigningKeys {
			if k.Kid != keyID {
				continue
			}
			if k.Use != "" && k.Use != "sig" {
				continue
			}
			pub, err := JWKToECDSAPublicKey(k)
			if err == nil {
				return pub, nil
			}
		}
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
	}
}

// JWKToECDSAPublicKey converts a discovery JWK into an ECDSA P-256 public key.
func JWKToECDSAPublicKey(k discovery.SigningKey) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, fmt.Errorf("%w: unsupported JWK kty=%q crv=%q", ErrUnsupportedAlgorithm, k.Kty, k.Crv)
	}
	xb, err := base64.RawURLEncoding.Strict().DecodeString(k.X)
	if err != nil || len(xb) != 32 {
		return nil, fmt.Errorf("%w: invalid JWK x coordinate", ErrInvalidSignature)
	}
	yb, err := base64.RawURLEncoding.Strict().DecodeString(k.Y)
	if err != nil || len(yb) != 32 {
		return nil, fmt.Errorf("%w: invalid JWK y coordinate", ErrInvalidSignature)
	}
	var uncompressed [65]byte
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xb)
	copy(uncompressed[33:65], yb)

	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
	if err != nil {
		return nil, fmt.Errorf("%w: point not on P-256 curve: %w", ErrInvalidSignature, err)
	}
	return pub, nil
}

// ECDSAPublicKeyToJWK encodes an ECDSA P-256 public key as a discovery SigningKey JWK.
func ECDSAPublicKeyToJWK(kid string, pub *ecdsa.PublicKey) (discovery.SigningKey, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return discovery.SigningKey{}, fmt.Errorf("%w: P-256 key required", ErrUnsupportedAlgorithm)
	}
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 || raw[0] != 0x04 {
		return discovery.SigningKey{}, fmt.Errorf("%w: unexpected P-256 public key encoding", ErrInvalidSignature)
	}
	return discovery.SigningKey{
		Kty: "EC",
		Crv: "P-256",
		Kid: kid,
		Use: "sig",
		Alg: "ES256",
		X:   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		Y:   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}, nil
}

// SignOptions configures [SignRequest].
type SignOptions struct {
	Label             string
	KeyID             string
	PrivateKey        *ecdsa.PrivateKey
	Signer            crypto.Signer
	CoveredComponents []string
	Nonce             string
	Tag               string
	TTL               time.Duration
	Clock             func() time.Time
	MaxBodyBytes      int64
}

// VerifyOptions configures [VerifyRequest].
type VerifyOptions struct {
	Resolver             KeyResolver
	PublicKey            *ecdsa.PublicKey
	Clock                func() time.Time
	MaxAge               time.Duration
	ClockSkew            time.Duration
	DisableClockSkew     bool
	RequiredComponents   []string
	RequireContentDigest bool
	MaxBodyBytes         int64
}

// VerifyResult summarizes a verified RFC 9421 request signature, including the
// buffered request body bytes so downstream handlers avoid re-reading req.Body.
type VerifyResult struct {
	Label             string
	KeyID             string
	Algorithm         string
	Created           time.Time
	CoveredComponents []string
	Body              []byte
}

// SignRequest computes Content-Digest (when body is present or covered) and attaches
// RFC 9421 Signature-Input and Signature headers signed with ecdsa-p256-sha256.
func SignRequest(req *http.Request, opts SignOptions) error {
	if req == nil {
		return errors.New("signing: nil request")
	}
	signer, err := resolveP256Signer(opts)
	if err != nil {
		return err
	}
	if opts.KeyID == "" {
		return fmt.Errorf("%w: keyid is required", ErrKeyNotFound)
	}

	label := opts.Label
	if label == "" {
		label = DefaultSignatureLabel
	}
	if !isValidSFVKey(label) {
		return fmt.Errorf("%w: invalid signature label %q", ErrMalformedSFV, label)
	}
	if !isValidSFVString(opts.KeyID) || !isValidSFVString(opts.Nonce) || !isValidSFVString(opts.Tag) {
		return fmt.Errorf("%w: non-ASCII or control character in signature parameters", ErrMalformedSFV)
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	body, err := readAndRestoreBody(req, maxBody)
	if err != nil {
		return err
	}

	components := opts.CoveredComponents
	if len(components) == 0 {
		components = []string{"@method", "@authority", "@path"}
		if req.URL != nil && req.URL.RawQuery != "" {
			components = append(components, "@query")
		}
		components = append(components, "content-digest")
		if req.Header.Get("UCP-Agent") != "" {
			components = append(components, "ucp-agent")
		}
	}

	if len(body) > 0 || slices.Contains(components, "content-digest") {
		req.Header.Set("Content-Digest", ComputeContentDigest(body))
	}

	now := clock().UTC()
	sigParams := buildSignatureParamsSFV(components, now.Unix(), opts)
	base, err := buildSignatureBase(req, components, sigParams)
	if err != nil {
		return err
	}

	sig, err := signECDSAP256(signer, base)
	if err != nil {
		return err
	}

	req.Header.Set("Signature-Input", label+"="+sigParams)
	req.Header.Set("Signature", label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}

// VerifyRequest verifies RFC 9421 Signature-Input and Signature headers (and
// RFC 9530 Content-Digest when applicable) on req. When RequiredComponents is
// omitted, it enforces a fail-closed baseline covering @method, @authority,
// @path, @query (when present), content-digest (when RequireContentDigest
// is set or a request body is present), and ucp-agent (when UCP-Agent is
// present).
func VerifyRequest(req *http.Request, opts VerifyOptions) (*VerifyResult, error) {
	if req == nil {
		return nil, errors.New("signing: nil request")
	}
	sigInputHeader := strings.Join(req.Header.Values("Signature-Input"), ", ")
	sigHeader := strings.Join(req.Header.Values("Signature"), ", ")
	if strings.TrimSpace(sigInputHeader) == "" || strings.TrimSpace(sigHeader) == "" {
		return nil, ErrMissingSignature
	}

	inDict, err := ParseDictionary(sigInputHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid Signature-Input: %w", ErrInvalidSignature, err)
	}
	sigDict, err := ParseDictionary(sigHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid Signature: %w", ErrInvalidSignature, err)
	}

	inMem, sigMem, err := matchSignatureLabel(inDict, sigDict)
	if err != nil {
		return nil, err
	}
	if !inMem.IsInnerList {
		return nil, fmt.Errorf("%w: Signature-Input member must be an inner list", ErrInvalidSignature)
	}
	if sigMem.IsInnerList || sigMem.Item.Kind != KindByteSeq {
		return nil, fmt.Errorf("%w: Signature member must be a byte sequence", ErrInvalidSignature)
	}

	components := make([]string, len(inMem.InnerList))
	for i, item := range inMem.InnerList {
		if item.Kind != KindString {
			return nil, fmt.Errorf("%w: component identifier must be string", ErrInvalidSignature)
		}
		components[i] = item.Str
	}

	params, err := parseSignatureParams(inMem.Params)
	if err != nil {
		return nil, err
	}
	if params.alg != AlgECDSAP256SHA256 {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedAlgorithm, params.alg, AlgECDSAP256SHA256)
	}

	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	var skew time.Duration
	if !opts.DisableClockSkew {
		skew = opts.ClockSkew
		if skew <= 0 {
			skew = DefaultClockSkew
		}
	}
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxSignatureAge
	}

	now := clock().UTC()
	var createdTime time.Time
	if params.hasCreated {
		createdTime = time.Unix(params.created, 0).UTC()
		if createdTime.After(now.Add(skew)) {
			return nil, fmt.Errorf("%w: created timestamp %s is in the future", ErrSignatureExpired, createdTime)
		}
		if maxAge > 0 && now.Sub(createdTime) > maxAge+skew {
			return nil, fmt.Errorf("%w: signature age exceeds %s", ErrSignatureExpired, maxAge)
		}
	} else if maxAge > 0 {
		return nil, fmt.Errorf("%w: missing required created parameter", ErrSignatureExpired)
	}
	if params.hasExpires {
		expTime := time.Unix(params.expires, 0).UTC()
		if now.After(expTime.Add(skew)) {
			return nil, fmt.Errorf("%w: signature expired at %s", ErrSignatureExpired, expTime)
		}
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	body, err := readAndRestoreBody(req, maxBody)
	if err != nil {
		return nil, err
	}

	cdHeader := strings.Join(req.Header.Values("Content-Digest"), ", ")
	requiredComps := opts.RequiredComponents
	if len(requiredComps) == 0 {
		requiredComps = []string{"@method", "@authority", "@path"}
		if req.URL != nil && req.URL.RawQuery != "" {
			requiredComps = append(requiredComps, "@query")
		}
		if opts.RequireContentDigest || len(body) > 0 || cdHeader != "" {
			requiredComps = append(requiredComps, "content-digest")
		}
		if strings.TrimSpace(req.Header.Get("UCP-Agent")) != "" {
			requiredComps = append(requiredComps, "ucp-agent")
		}
	} else if opts.RequireContentDigest && len(body) > 0 && !slices.Contains(requiredComps, "content-digest") {
		requiredComps = append(slices.Clone(requiredComps), "content-digest")
	}

	for _, reqComp := range requiredComps {
		if !slices.Contains(components, reqComp) {
			return nil, fmt.Errorf("%w: required covered component %q missing", ErrMissingComponent, reqComp)
		}
	}

	if cdHeader != "" || slices.Contains(components, "content-digest") || (opts.RequireContentDigest && len(body) > 0) {
		if err := VerifyContentDigest(cdHeader, body); err != nil {
			return nil, err
		}
	}

	pub, err := resolveVerifyKey(req.Context(), params.keyID, opts)
	if err != nil {
		return nil, err
	}

	base, err := buildSignatureBase(req, components, inMem.RawValue)
	if err != nil {
		return nil, err
	}
	if err := verifyECDSAP256(pub, base, sigMem.Item.Bytes); err != nil {
		if slices.ContainsFunc(components, func(c string) bool { return strings.EqualFold(c, "@path") }) {
			pathVal, _ := resolveComponentValue(req, "@path")
			return nil, fmt.Errorf("%w (verified @path=%q; if mounted behind a prefix-stripping proxy, configure WithBasePath to match the signed path)", err, pathVal)
		}
		return nil, err
	}

	return &VerifyResult{
		Label:             inMem.Key,
		KeyID:             params.keyID,
		Algorithm:         params.alg,
		Created:           createdTime,
		CoveredComponents: components,
		Body:              body,
	}, nil
}

func matchSignatureLabel(inDict, sigDict Dictionary) (SFVMember, SFVMember, error) {
	for _, inMem := range inDict.Members {
		if sigMem, ok := sigDict.ByKey[inMem.Key]; ok {
			return inMem, sigMem, nil
		}
	}
	return SFVMember{}, SFVMember{}, fmt.Errorf("%w: no matching label between Signature-Input and Signature", ErrMissingSignature)
}

type sigParams struct {
	alg        string
	keyID      string
	created    int64
	hasCreated bool
	expires    int64
	hasExpires bool
}

func parseSignatureParams(params []SFVParam) (sigParams, error) {
	var out sigParams
	seen := make(map[string]struct{}, len(params))
	for _, p := range params {
		if _, dup := seen[p.Key]; dup {
			return sigParams{}, fmt.Errorf("%w: duplicate signature parameter %q", ErrMalformedSFV, p.Key)
		}
		seen[p.Key] = struct{}{}
		switch p.Key {
		case "alg":
			if !p.HasVal || p.Value.Kind != KindString {
				return sigParams{}, fmt.Errorf("%w: invalid alg parameter", ErrUnsupportedAlgorithm)
			}
			out.alg = p.Value.Str
		case "keyid":
			if !p.HasVal || p.Value.Kind != KindString {
				return sigParams{}, fmt.Errorf("%w: invalid keyid parameter", ErrKeyNotFound)
			}
			out.keyID = p.Value.Str
		case "created":
			if !p.HasVal || p.Value.Kind != KindInteger {
				return sigParams{}, fmt.Errorf("%w: invalid created parameter", ErrSignatureExpired)
			}
			out.created = p.Value.Int
			out.hasCreated = true
		case "expires":
			if !p.HasVal || p.Value.Kind != KindInteger {
				return sigParams{}, fmt.Errorf("%w: invalid expires parameter", ErrSignatureExpired)
			}
			out.expires = p.Value.Int
			out.hasExpires = true
		}
	}
	return out, nil
}

func resolveVerifyKey(ctx context.Context, keyID string, opts VerifyOptions) (*ecdsa.PublicKey, error) {
	if opts.Resolver != nil {
		pub, err := opts.Resolver(ctx, keyID)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
		}
		if pub == nil {
			return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
		}
		return pub, nil
	}
	if opts.PublicKey != nil {
		return opts.PublicKey, nil
	}
	return nil, ErrKeyNotFound
}

func buildSignatureParamsSFV(components []string, createdUnix int64, opts SignOptions) string {
	var b strings.Builder
	b.WriteByte('(')
	for i, c := range components {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(formatSFVString(strings.ToLower(c)))
	}
	b.WriteByte(')')
	b.WriteString(";created=")
	b.WriteString(strconv.FormatInt(createdUnix, 10))
	if opts.TTL > 0 {
		exp := createdUnix + int64(opts.TTL.Seconds())
		b.WriteString(";expires=")
		b.WriteString(strconv.FormatInt(exp, 10))
	}
	b.WriteString(";keyid=")
	b.WriteString(formatSFVString(opts.KeyID))
	b.WriteString(";alg=")
	b.WriteString(formatSFVString(AlgECDSAP256SHA256))
	if opts.Nonce != "" {
		b.WriteString(";nonce=")
		b.WriteString(formatSFVString(opts.Nonce))
	}
	if opts.Tag != "" {
		b.WriteString(";tag=")
		b.WriteString(formatSFVString(opts.Tag))
	}
	return b.String()
}

func buildSignatureBase(req *http.Request, components []string, sigParamsSFV string) ([]byte, error) {
	seen := make(map[string]struct{}, len(components))
	var b strings.Builder

	for _, rawComp := range components {
		comp := strings.ToLower(rawComp)
		if _, dup := seen[comp]; dup {
			return nil, fmt.Errorf("%w: duplicate covered component %q", ErrInvalidSignature, comp)
		}
		seen[comp] = struct{}{}

		val, err := resolveComponentValue(req, comp)
		if err != nil {
			return nil, err
		}
		b.WriteString(formatSFVString(comp))
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}

	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParamsSFV)
	return []byte(b.String()), nil
}

func resolveComponentValue(req *http.Request, comp string) (string, error) {
	switch comp {
	case "@method":
		if req.Method == "" {
			return "", fmt.Errorf("%w: @method", ErrMissingComponent)
		}
		return strings.ToUpper(req.Method), nil
	case "@authority":
		auth := req.Host
		if auth == "" && req.URL != nil {
			auth = req.URL.Host
		}
		if auth == "" {
			return "", fmt.Errorf("%w: @authority", ErrMissingComponent)
		}
		return strings.ToLower(auth), nil
	case "@scheme":
		if req.URL != nil && req.URL.Scheme != "" {
			return strings.ToLower(req.URL.Scheme), nil
		}
		if req.TLS != nil {
			return "https", nil
		}
		return "http", nil
	case "@path":
		if req.URL == nil {
			return "/", nil
		}
		p := req.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		return p, nil
	case "@query":
		if req.URL == nil || req.URL.RawQuery == "" {
			return "?", nil
		}
		return "?" + req.URL.RawQuery, nil
	case "@request-target":
		if req.URL == nil {
			return "/", nil
		}
		p := req.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		if req.URL.RawQuery != "" {
			return p + "?" + req.URL.RawQuery, nil
		}
		return p, nil
	case "@target-uri":
		if req.URL == nil {
			return "", fmt.Errorf("%w: @target-uri", ErrMissingComponent)
		}
		u := *req.URL
		if u.Scheme == "" {
			if req.TLS != nil {
				u.Scheme = "https"
			} else {
				u.Scheme = "http"
			}
		}
		if u.Host == "" {
			u.Host = req.Host
		}
		if u.Host == "" {
			return "", fmt.Errorf("%w: @target-uri host", ErrMissingComponent)
		}
		return u.String(), nil
	default:
		if strings.HasPrefix(comp, "@") {
			return "", fmt.Errorf("%w: unsupported derived component %q", ErrMissingComponent, comp)
		}
		vals := req.Header.Values(http.CanonicalHeaderKey(comp))
		if len(vals) == 0 {
			return "", fmt.Errorf("%w: header %q", ErrMissingComponent, comp)
		}
		trimmed := make([]string, len(vals))
		for i, v := range vals {
			trimmed[i] = strings.TrimSpace(v)
		}
		return strings.Join(trimmed, ", "), nil
	}
}

func readAndRestoreBody(req *http.Request, maxBytes int64) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maxBytes+1))
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("signing: reading request body: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("signing: request body exceeds %d bytes", maxBytes)
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return data, nil
}

func resolveP256Signer(opts SignOptions) (crypto.Signer, error) {
	signer := opts.Signer
	if signer == nil && opts.PrivateKey != nil {
		signer = opts.PrivateKey
	}
	return ValidateP256Signer(signer)
}

func signECDSAP256(signer crypto.Signer, base []byte) ([]byte, error) {
	digest := sha256.Sum256(base)
	derSig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("signing: ecdsa sign failed: %w", err)
	}
	return transcodeDERToP1363P256(derSig)
}

func transcodeDERToP1363P256(der []byte) ([]byte, error) {
	if len(der) < 8 || len(der) > 72 || der[0] != 0x30 {
		return nil, fmt.Errorf("%w: invalid ASN.1 DER ECDSA signature header", ErrInvalidSignature)
	}
	seqLen := int(der[1])
	if seqLen&0x80 != 0 || 2+seqLen != len(der) {
		return nil, fmt.Errorf("%w: invalid ASN.1 DER ECDSA sequence length", ErrInvalidSignature)
	}
	rBytes, rest, err := parseDERUint256(der[2:])
	if err != nil {
		return nil, err
	}
	sBytes, rest, err := parseDERUint256(rest)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes in ASN.1 DER ECDSA signature", ErrInvalidSignature)
	}
	n := elliptic.P256().Params().N
	r := new(big.Int).SetBytes(rBytes)
	s := new(big.Int).SetBytes(sBytes)
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return nil, fmt.Errorf("%w: ECDSA signature scalar out of P-256 range", ErrInvalidSignature)
	}
	var out [64]byte
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out[:], nil
}

func parseDERUint256(in []byte) ([]byte, []byte, error) {
	if len(in) < 3 || in[0] != 0x02 {
		return nil, nil, fmt.Errorf("%w: expected ASN.1 INTEGER", ErrInvalidSignature)
	}
	length := int(in[1])
	body := in[2:]
	if length <= 0 || length > 33 {
		return nil, nil, fmt.Errorf("%w: invalid ASN.1 INTEGER length %d", ErrInvalidSignature, length)
	}
	if len(body) < length {
		return nil, nil, fmt.Errorf("%w: invalid ASN.1 INTEGER length %d", ErrInvalidSignature, length)
	}
	val := body[:length] // #nosec G602 -- length verified in [1, 33] and <= len(body)
	if len(val) < 1 {
		return nil, nil, fmt.Errorf("%w: invalid ASN.1 INTEGER length %d", ErrInvalidSignature, length)
	}
	if val[0]&0x80 != 0 {
		return nil, nil, fmt.Errorf("%w: negative ASN.1 INTEGER", ErrInvalidSignature)
	}
	if val[0] == 0x00 {
		if len(val) < 2 || val[1]&0x80 == 0 {
			return nil, nil, fmt.Errorf("%w: non-minimal ASN.1 INTEGER padding", ErrInvalidSignature)
		}
		val = val[1:]
	}
	if len(val) > 32 {
		return nil, nil, fmt.Errorf("%w: ASN.1 INTEGER exceeds 32 bytes", ErrInvalidSignature)
	}
	return val, body[length:], nil // #nosec G602 -- length verified in [1, 33] and <= len(body)
}

func verifyECDSAP256(pub *ecdsa.PublicKey, base, sig []byte) error {
	if pub == nil || pub.Curve != elliptic.P256() {
		return fmt.Errorf("%w: P-256 public key required", ErrUnsupportedAlgorithm)
	}
	if len(sig) != 64 {
		return fmt.Errorf("%w: expected 64-byte P1363 signature, got %d", ErrInvalidSignature, len(sig))
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return fmt.Errorf("%w: zero signature scalar", ErrInvalidSignature)
	}
	digest := sha256.Sum256(base)
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return ErrInvalidSignature
	}
	return nil
}
