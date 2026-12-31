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
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/internal/jwkcache"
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
	// maxVerifyLabels bounds per-request multi-label verification work.
	maxVerifyLabels = 8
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
	// ErrKeyResolutionFailed indicates verification key resolution failed due to a lookup or backend error.
	ErrKeyResolutionFailed = errors.New("signing: verification key resolution failed")
	// ErrBodyTooLarge indicates a request or response body exceeded MaxBodyBytes.
	ErrBodyTooLarge = errors.New("signing: message body exceeds maximum size")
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
	case errors.Is(err, ErrBodyTooLarge):
		return "body_too_large"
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
	case errors.Is(err, ErrKeyResolutionFailed):
		return "key_resolution_failed"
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
// /.well-known/ucp keys JWK set. Keys with a non-empty "use" other than "sig"
// or non-empty "alg" other than "ES256" are ignored, and an empty keyID is
// accepted only when the profile contains a single valid signing key.
func ProfileKeyResolver(profile *discovery.Profile) KeyResolver {
	if profile == nil {
		return func(_ context.Context, _ string) (*ecdsa.PublicKey, error) {
			return nil, ErrKeyNotFound
		}
	}
	var (
		byKid      map[string]*ecdsa.PublicKey
		singleKey  *ecdsa.PublicKey
		singleKid  string
		validCount int
	)
	for _, k := range profile.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Alg != "" && k.Alg != "ES256" {
			continue
		}
		pub, err := JWKToECDSAPublicKey(k)
		if err != nil {
			continue
		}
		validCount++
		if validCount == 1 {
			singleKey = pub
			singleKid = k.Kid
			continue
		}
		if byKid == nil {
			byKid = make(map[string]*ecdsa.PublicKey, len(profile.Keys))
			if singleKid != "" {
				byKid[singleKid] = singleKey
			}
		}
		if k.Kid != "" {
			if _, exists := byKid[k.Kid]; !exists {
				byKid[k.Kid] = pub
			}
		}
	}
	return func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
		if keyID == "" {
			if validCount == 1 {
				return singleKey, nil
			}
			return nil, fmt.Errorf("%w: empty keyid with %d candidate keys", ErrKeyNotFound, validCount)
		}
		if validCount == 1 {
			if singleKid != "" && keyID == singleKid {
				return singleKey, nil
			}
			return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
		}
		if pub, ok := byKid[keyID]; ok {
			return pub, nil
		}
		return nil, fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
	}
}

// JWKToECDSAPublicKey converts a discovery JWK into an ECDSA P-256 public key.
func JWKToECDSAPublicKey(k discovery.SigningKey) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, fmt.Errorf("%w: unsupported JWK kty=%q crv=%q", ErrUnsupportedAlgorithm, k.Kty, k.Crv)
	}
	cacheKey := jwkcache.Key{Kty: k.Kty, Crv: k.Crv, X: k.X, Y: k.Y}
	if cached, ok := jwkcache.Default().Get(cacheKey); ok {
		if pub, ok := cached.(*ecdsa.PublicKey); ok && pub != nil && pub.Curve == elliptic.P256() {
			return pub, nil
		}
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
	if !strings.ContainsAny(k.X, "\r\n") && !strings.ContainsAny(k.Y, "\r\n") {
		jwkcache.Default().Put(cacheKey, pub)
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

// SignOptions configures [SignRequest], [SignResponse], and
// [NewResponseSigningMiddleware].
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

// VerifyOptions configures [VerifyRequest] and [VerifyResponse].
type VerifyOptions struct {
	Label                     string
	Resolver                  KeyResolver
	PublicKey                 *ecdsa.PublicKey
	Clock                     func() time.Time
	MaxAge                    time.Duration
	ClockSkew                 time.Duration
	DisableClockSkew          bool
	RequiredComponents        []string
	RequireContentDigest      bool
	AllowMissingContentDigest bool
	MaxBodyBytes              int64
}

// VerifyResult summarizes a verified RFC 9421 request or response signature,
// including the buffered message body bytes so downstream handlers avoid
// re-reading Body.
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
		if len(req.Header.Values("UCP-Agent")) > 0 {
			components = append(components, "ucp-agent")
		}
	}

	parsedComps, err := parseCoveredComponentSpecs(components)
	if err != nil {
		return err
	}

	if len(body) > 0 || slices.ContainsFunc(parsedComps, func(c coveredComponent) bool { return strings.EqualFold(c.name, "content-digest") }) {
		req.Header.Set("Content-Digest", ComputeContentDigest(body))
	}

	now := clock().UTC()
	sigParams, err := buildSignatureParamsFromComponents(parsedComps, now.Unix(), opts)
	if err != nil {
		return err
	}
	base, err := buildSignatureBaseComponents(req, parsedComps, sigParams)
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

// SignResponse computes Content-Digest (when body is present or covered) and
// attaches RFC 9421 Signature-Input and Signature headers to resp signed with
// ecdsa-p256-sha256. When CoveredComponents is empty, it defaults to
// ["@status", "content-digest"]. Request-bound components (using the RFC 9421
// ;req parameter, such as `"@method";req` or `"@authority";req`) are resolved
// against req when provided.
func SignResponse(resp *http.Response, req *http.Request, opts SignOptions) error {
	if resp == nil {
		return errors.New("signing: nil response")
	}
	if resp.StatusCode < 100 || resp.StatusCode > 999 {
		return fmt.Errorf("%w: invalid response status code %d", ErrMissingComponent, resp.StatusCode)
	}
	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	signer, label, clock, maxBody, err := validateSignOptions(opts)
	if err != nil {
		return err
	}

	body, err := readAndRestoreResponseBody(resp, maxBody)
	if err != nil {
		return err
	}

	components := opts.CoveredComponents
	if len(components) == 0 {
		components = []string{"@status", "content-digest"}
	}

	parsedComps, err := parseCoveredComponentSpecs(components)
	if err != nil {
		return err
	}

	coversRespDigest := slices.ContainsFunc(parsedComps, isResponseContentDigestComponent)
	if len(body) > 0 || coversRespDigest {
		resp.Header.Set("Content-Digest", ComputeContentDigest(body))
	}

	now := clock().UTC()
	sigParams, err := buildSignatureParamsFromComponents(parsedComps, now.Unix(), opts)
	if err != nil {
		return err
	}
	base, err := buildResponseSignatureBaseComponents(resp, req, parsedComps, sigParams)
	if err != nil {
		return err
	}

	sig, err := signECDSAP256(signer, base)
	if err != nil {
		return err
	}

	resp.Header.Set("Signature-Input", label+"="+sigParams)
	resp.Header.Set("Signature", label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}

// SignResponseHeaders signs a buffered HTTP response body and status code,
// stripping any stale Content-Digest, Signature, and Signature-Input headers
// from h before computing and setting fresh RFC 9421 headers via [SignResponse].
func SignResponseHeaders(h http.Header, statusCode int, body []byte, req *http.Request, opts SignOptions) error {
	if h == nil {
		return errors.New("signing: nil response header map")
	}
	h.Del("Content-Length")
	h.Del("Content-Digest")
	h.Del("Signature")
	h.Del("Signature-Input")

	resp := &http.Response{
		StatusCode: statusCode,
		Header:     h,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	return SignResponse(resp, req, opts)
}

// NewResponseSigningMiddleware returns an HTTP middleware that buffers
// non-streaming responses and signs them with RFC 9421 ecdsa-p256-sha256
// headers after downstream handlers finish modifying the response body.
// The configured signer is eagerly validated to be ECDSA P-256 and cached.
func NewResponseSigningMiddleware(opts SignOptions) (func(http.Handler) http.Handler, error) {
	cached, _, _, maxBody, err := validateSignOptions(opts)
	if err != nil {
		return nil, err
	}
	signOpts := opts
	signOpts.Signer = cached
	signOpts.PrivateKey = nil
	signOpts.MaxBodyBytes = maxBody

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bw := &responseSigningWriter{
				dst:     w,
				header:  w.Header().Clone(),
				maxBody: maxBody,
			}
			next.ServeHTTP(bw, r)
			if bw.passthrough {
				return
			}
			status := bw.status
			if status == 0 {
				status = http.StatusOK
			}
			body := bw.buf.Bytes()
			signHdr := make(http.Header, len(bw.header)+3)
			for k, vals := range bw.header {
				signHdr[k] = slices.Clone(vals)
			}
			if err := SignResponseHeaders(signHdr, status, body, r, signOpts); err != nil {
				dstHdr := w.Header()
				dstHdr.Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"code":"response_signing_error","message":"failed to sign response"}`)
				return
			}
			dstHdr := w.Header()
			for k, vals := range signHdr {
				dstHdr[k] = vals
			}
			dstHdr.Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(status)
			if len(body) > 0 {
				_, _ = w.Write(body) // #nosec G705 -- re-emitting already-encoded handler response bytes
			}
		})
	}, nil
}

type responseSigningWriter struct {
	dst         http.ResponseWriter
	header      http.Header
	buf         bytes.Buffer
	status      int
	maxBody     int64
	passthrough bool
	wroteHeader bool
}

func (w *responseSigningWriter) Header() http.Header {
	if w.passthrough {
		return w.dst.Header()
	}
	return w.header
}

func (w *responseSigningWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = statusCode
	if isEventStreamContentType(w.header.Get("Content-Type")) {
		w.switchToPassthrough()
	}
}

func (w *responseSigningWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.passthrough {
		return w.dst.Write(p)
	}
	if int64(w.buf.Len()+len(p)) > w.maxBody {
		w.switchToPassthrough()
		return w.dst.Write(p)
	}
	return w.buf.Write(p)
}

func (w *responseSigningWriter) Flush() {
	if !w.passthrough {
		if !w.wroteHeader {
			w.WriteHeader(http.StatusOK)
		}
		if isEventStreamContentType(w.header.Get("Content-Type")) {
			w.switchToPassthrough()
		}
	}
	if w.passthrough {
		if f, ok := w.dst.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (w *responseSigningWriter) Unwrap() http.ResponseWriter {
	return w.dst
}

func (w *responseSigningWriter) switchToPassthrough() {
	if w.passthrough {
		return
	}
	w.passthrough = true
	w.header.Del("Signature")
	w.header.Del("Signature-Input")
	w.header.Del("Content-Digest")
	dstHdr := w.dst.Header()
	for k, vals := range w.header {
		dstHdr[k] = slices.Clone(vals)
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	w.dst.WriteHeader(status)
	if w.buf.Len() > 0 {
		_, _ = w.dst.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

func isEventStreamContentType(ct string) bool {
	mt := strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(mt, ';'); semi >= 0 {
		mt = strings.TrimSpace(mt[:semi])
	}
	return mt == "text/event-stream"
}

func validateSignOptions(opts SignOptions) (*CachedP256Signer, string, func() time.Time, int64, error) {
	signer, err := resolveP256Signer(opts)
	if err != nil {
		return nil, "", nil, 0, err
	}
	if opts.KeyID == "" {
		return nil, "", nil, 0, fmt.Errorf("%w: keyid is required", ErrKeyNotFound)
	}
	label := opts.Label
	if label == "" {
		label = DefaultSignatureLabel
	}
	if !isValidSFVKey(label) {
		return nil, "", nil, 0, fmt.Errorf("%w: invalid signature label %q", ErrMalformedSFV, label)
	}
	if !isValidSFVString(opts.KeyID) || !isValidSFVString(opts.Nonce) || !isValidSFVString(opts.Tag) {
		return nil, "", nil, 0, fmt.Errorf("%w: non-ASCII or control character in signature parameters", ErrMalformedSFV)
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	return signer, label, clock, maxBody, nil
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

	candidates, err := matchSignatureLabels(inDict, sigDict, opts.Label)
	if err != nil {
		return nil, err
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
		if (!opts.AllowMissingContentDigest && (opts.RequireContentDigest || len(body) > 0)) || cdHeader != "" {
			requiredComps = append(requiredComps, "content-digest")
		}
		if len(req.Header.Values("UCP-Agent")) > 0 {
			requiredComps = append(requiredComps, "ucp-agent")
		}
	} else if !opts.AllowMissingContentDigest && opts.RequireContentDigest && len(body) > 0 && !slices.ContainsFunc(requiredComps, func(c string) bool { return strings.EqualFold(c, "content-digest") }) {
		requiredComps = append(slices.Clone(requiredComps), "content-digest")
	}

	var digestCache digestMemo
	var bestErr error
	bestPriority := -1
	for _, cand := range candidates {
		res, keyID, candErr := verifySignatureCandidate(req, cand.inMem, cand.sigMem, opts, body, cdHeader, requiredComps, &digestCache)
		if candErr == nil {
			return res, nil
		}
		wrappedErr := candErr
		if keyID != "" {
			wrappedErr = &verifyLabelError{
				label: cand.inMem.Key,
				keyID: keyID,
				err:   candErr,
			}
		}
		prio := verifyErrorPriority(candErr)
		if bestErr == nil || prio > bestPriority {
			bestErr = wrappedErr
			bestPriority = prio
		}
	}
	return nil, bestErr
}

// VerifyResponse verifies RFC 9421 Signature-Input and Signature headers (and
// RFC 9530 Content-Digest when applicable) on resp. When RequiredComponents is
// omitted, it enforces a fail-closed baseline covering @status and
// content-digest (when RequireContentDigest is set, a response body is present,
// or Content-Digest is present). When req is non-nil, request-bound covered
// components (with the ;req parameter) are resolved against req.
func VerifyResponse(resp *http.Response, req *http.Request, opts VerifyOptions) (*VerifyResult, error) {
	if resp == nil {
		return nil, errors.New("signing: nil response")
	}
	if resp.StatusCode < 100 || resp.StatusCode > 999 {
		return nil, fmt.Errorf("%w: invalid response status code %d", ErrMissingComponent, resp.StatusCode)
	}
	sigInputHeader := strings.Join(resp.Header.Values("Signature-Input"), ", ")
	sigHeader := strings.Join(resp.Header.Values("Signature"), ", ")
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

	candidates, err := matchSignatureLabels(inDict, sigDict, opts.Label)
	if err != nil {
		return nil, err
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	body, err := readAndRestoreResponseBody(resp, maxBody)
	if err != nil {
		return nil, err
	}

	cdHeader := strings.Join(resp.Header.Values("Content-Digest"), ", ")
	requiredComps := opts.RequiredComponents
	if len(requiredComps) == 0 {
		requiredComps = []string{"@status"}
		if (!opts.AllowMissingContentDigest && (opts.RequireContentDigest || len(body) > 0)) || cdHeader != "" {
			requiredComps = append(requiredComps, "content-digest")
		}
	} else if !opts.AllowMissingContentDigest && opts.RequireContentDigest && len(body) > 0 && !slices.ContainsFunc(requiredComps, func(c string) bool { return strings.EqualFold(c, "content-digest") }) {
		requiredComps = append(slices.Clone(requiredComps), "content-digest")
	}

	ctx := context.Background()
	if req != nil {
		ctx = req.Context()
	}

	var digestCache digestMemo
	var bestErr error
	bestPriority := -1
	for _, cand := range candidates {
		res, keyID, candErr := verifyResponseSignatureCandidate(ctx, resp, req, cand.inMem, cand.sigMem, opts, body, cdHeader, requiredComps, &digestCache)
		if candErr == nil {
			return res, nil
		}
		wrappedErr := candErr
		if keyID != "" {
			wrappedErr = &verifyLabelError{
				label: cand.inMem.Key,
				keyID: keyID,
				err:   candErr,
			}
		}
		prio := verifyErrorPriority(candErr)
		if bestErr == nil || prio > bestPriority {
			bestErr = wrappedErr
			bestPriority = prio
		}
	}
	return nil, bestErr
}

func verifyErrorPriority(err error) int {
	switch {
	case errors.Is(err, ErrKeyResolutionFailed):
		return 2
	case errors.Is(err, ErrKeyNotFound):
		return 0
	default:
		return 1
	}
}

type signatureCandidate struct {
	inMem  SFVMember
	sigMem SFVMember
}

type verifyLabelError struct {
	label string
	keyID string
	err   error
}

func (e *verifyLabelError) Error() string          { return e.err.Error() }
func (e *verifyLabelError) Unwrap() error          { return e.err }
func (e *verifyLabelError) SignatureKeyID() string { return e.keyID }

func matchSignatureLabels(inDict, sigDict Dictionary, labelFilter string) ([]signatureCandidate, error) {
	if labelFilter != "" {
		inMem, okIn := inDict.ByKey[labelFilter]
		sigMem, okSig := sigDict.ByKey[labelFilter]
		if !okIn || !okSig {
			return nil, fmt.Errorf("%w: signature label %q not present in both Signature-Input and Signature", ErrMissingSignature, labelFilter)
		}
		return []signatureCandidate{{inMem: inMem, sigMem: sigMem}}, nil
	}
	var candidates []signatureCandidate
	for _, inMem := range inDict.Members {
		if sigMem, ok := sigDict.ByKey[inMem.Key]; ok {
			candidates = append(candidates, signatureCandidate{inMem: inMem, sigMem: sigMem})
			if len(candidates) >= maxVerifyLabels {
				break
			}
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: no matching label between Signature-Input and Signature", ErrMissingSignature)
	}
	return candidates, nil
}

type digestMemo struct {
	checked bool
	err     error
}

func (m *digestMemo) verify(cdHeader string, body []byte) error {
	if m == nil {
		return VerifyContentDigest(cdHeader, body)
	}
	if !m.checked {
		m.err = VerifyContentDigest(cdHeader, body)
		m.checked = true
	}
	return m.err
}

func verifySignatureCandidate(
	req *http.Request,
	inMem, sigMem SFVMember,
	opts VerifyOptions,
	body []byte,
	cdHeader string,
	requiredComps []string,
	digestCache *digestMemo,
) (*VerifyResult, string, error) {
	if !inMem.IsInnerList {
		return nil, "", fmt.Errorf("%w: Signature-Input member must be an inner list", ErrInvalidSignature)
	}
	if sigMem.IsInnerList || sigMem.Item.Kind != KindByteSeq {
		return nil, "", fmt.Errorf("%w: Signature member must be a byte sequence", ErrInvalidSignature)
	}

	components := make([]coveredComponent, len(inMem.InnerList))
	componentStrings := make([]string, len(inMem.InnerList))
	for i, item := range inMem.InnerList {
		comp, err := parseCoveredComponentItem(item)
		if err != nil {
			return nil, "", err
		}
		components[i] = comp
		componentStrings[i] = coveredComponentDisplay(comp)
	}

	params, err := parseSignatureParams(inMem.Params)
	if err != nil {
		return nil, "", err
	}
	if params.hasAlg && params.alg != AlgECDSAP256SHA256 {
		return nil, params.keyID, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedAlgorithm, params.alg, AlgECDSAP256SHA256)
	}

	createdTime, err := validateSignatureTimestamps(params, opts)
	if err != nil {
		return nil, params.keyID, err
	}

	for _, reqComp := range requiredComps {
		if !hasCoveredComponent(components, reqComp) {
			return nil, params.keyID, fmt.Errorf("%w: required covered component %q missing", ErrMissingComponent, reqComp)
		}
	}

	coversContentDigest := slices.ContainsFunc(components, func(c coveredComponent) bool {
		return strings.EqualFold(c.name, "content-digest")
	})
	if cdHeader != "" || coversContentDigest || (!opts.AllowMissingContentDigest && opts.RequireContentDigest && len(body) > 0) {
		if err := digestCache.verify(cdHeader, body); err != nil {
			return nil, params.keyID, err
		}
	}

	pub, err := resolveVerifyKey(req.Context(), params.keyID, opts)
	if err != nil {
		return nil, params.keyID, err
	}
	if pub.Curve != elliptic.P256() {
		return nil, params.keyID, fmt.Errorf("%w: P-256 public key required", ErrUnsupportedAlgorithm)
	}
	alg := params.alg
	if !params.hasAlg {
		alg = AlgECDSAP256SHA256
	}

	canonicalSigParams, err := serializeSFVInnerList(inMem.InnerList, inMem.Params)
	if err != nil {
		return nil, params.keyID, fmt.Errorf("%w: invalid @signature-params: %w", ErrInvalidSignature, err)
	}

	base, err := buildSignatureBaseComponents(req, components, canonicalSigParams)
	if err != nil {
		return nil, params.keyID, err
	}
	if err := verifyECDSAP256(pub, base, sigMem.Item.Bytes); err != nil {
		if slices.ContainsFunc(components, func(c coveredComponent) bool { return len(c.params) == 0 && strings.EqualFold(c.name, "@path") }) {
			pathVal, _ := resolveComponentValue(req, "@path")
			return nil, params.keyID, fmt.Errorf("%w (verified @path=%q; if mounted behind a prefix-stripping proxy, configure WithBasePath to match the signed path)", err, pathVal)
		}
		return nil, params.keyID, err
	}

	return &VerifyResult{
		Label:             inMem.Key,
		KeyID:             params.keyID,
		Algorithm:         alg,
		Created:           createdTime,
		CoveredComponents: componentStrings,
		Body:              body,
	}, params.keyID, nil
}

func verifyResponseSignatureCandidate(
	ctx context.Context,
	resp *http.Response,
	req *http.Request,
	inMem, sigMem SFVMember,
	opts VerifyOptions,
	body []byte,
	cdHeader string,
	requiredComps []string,
	digestCache *digestMemo,
) (*VerifyResult, string, error) {
	if !inMem.IsInnerList {
		return nil, "", fmt.Errorf("%w: Signature-Input member must be an inner list", ErrInvalidSignature)
	}
	if sigMem.IsInnerList || sigMem.Item.Kind != KindByteSeq {
		return nil, "", fmt.Errorf("%w: Signature member must be a byte sequence", ErrInvalidSignature)
	}

	components := make([]coveredComponent, len(inMem.InnerList))
	componentStrings := make([]string, len(inMem.InnerList))
	for i, item := range inMem.InnerList {
		comp, err := parseCoveredComponentItem(item)
		if err != nil {
			return nil, "", err
		}
		components[i] = comp
		componentStrings[i] = coveredComponentDisplay(comp)
	}

	params, err := parseSignatureParams(inMem.Params)
	if err != nil {
		return nil, "", err
	}
	if params.hasAlg && params.alg != AlgECDSAP256SHA256 {
		return nil, params.keyID, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedAlgorithm, params.alg, AlgECDSAP256SHA256)
	}

	createdTime, err := validateSignatureTimestamps(params, opts)
	if err != nil {
		return nil, params.keyID, err
	}

	for _, reqComp := range requiredComps {
		if !hasCoveredComponent(components, reqComp) {
			return nil, params.keyID, fmt.Errorf("%w: required covered component %q missing", ErrMissingComponent, reqComp)
		}
	}

	coversContentDigest := slices.ContainsFunc(components, isResponseContentDigestComponent)
	if cdHeader != "" || coversContentDigest || (!opts.AllowMissingContentDigest && opts.RequireContentDigest && len(body) > 0) {
		if err := digestCache.verify(cdHeader, body); err != nil {
			return nil, params.keyID, err
		}
	}

	pub, err := resolveVerifyKey(ctx, params.keyID, opts)
	if err != nil {
		return nil, params.keyID, err
	}
	if pub.Curve != elliptic.P256() {
		return nil, params.keyID, fmt.Errorf("%w: P-256 public key required", ErrUnsupportedAlgorithm)
	}
	alg := params.alg
	if !params.hasAlg {
		alg = AlgECDSAP256SHA256
	}

	canonicalSigParams, err := serializeSFVInnerList(inMem.InnerList, inMem.Params)
	if err != nil {
		return nil, params.keyID, fmt.Errorf("%w: invalid @signature-params: %w", ErrInvalidSignature, err)
	}

	base, err := buildResponseSignatureBaseComponents(resp, req, components, canonicalSigParams)
	if err != nil {
		return nil, params.keyID, err
	}
	if err := verifyECDSAP256(pub, base, sigMem.Item.Bytes); err != nil {
		return nil, params.keyID, err
	}

	return &VerifyResult{
		Label:             inMem.Key,
		KeyID:             params.keyID,
		Algorithm:         alg,
		Created:           createdTime,
		CoveredComponents: componentStrings,
		Body:              body,
	}, params.keyID, nil
}

func validateSignatureTimestamps(params sigParams, opts VerifyOptions) (time.Time, error) {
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
			return time.Time{}, fmt.Errorf("%w: created timestamp %s is in the future", ErrSignatureExpired, createdTime)
		}
		if maxAge > 0 && now.Sub(createdTime) > maxAge+skew {
			return time.Time{}, fmt.Errorf("%w: signature age exceeds %s", ErrSignatureExpired, maxAge)
		}
	} else if maxAge > 0 {
		return time.Time{}, fmt.Errorf("%w: missing required created parameter", ErrSignatureExpired)
	}
	if params.hasExpires {
		if params.hasCreated && params.expires < params.created {
			return time.Time{}, fmt.Errorf("%w: expires (%d) precedes created (%d)", ErrSignatureExpired, params.expires, params.created)
		}
		expTime := time.Unix(params.expires, 0).UTC()
		if now.After(expTime.Add(skew)) {
			return time.Time{}, fmt.Errorf("%w: signature expired at %s", ErrSignatureExpired, expTime)
		}
	}
	return createdTime, nil
}

func isResponseContentDigestComponent(c coveredComponent) bool {
	if !strings.EqualFold(c.name, "content-digest") {
		return false
	}
	for _, p := range c.params {
		if p.Key == "req" {
			return false
		}
	}
	return true
}

type sigParams struct {
	alg        string
	hasAlg     bool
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
			out.hasAlg = true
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
			if errors.Is(err, ErrKeyNotFound) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", ErrKeyResolutionFailed, err)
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

type coveredComponent struct {
	name   string
	params []SFVParam
	id     string
}

func parseCoveredComponentItem(item SFVItem) (coveredComponent, error) {
	if item.Kind != KindString {
		return coveredComponent{}, fmt.Errorf("%w: component identifier must be string", ErrInvalidSignature)
	}
	if item.Str == "" {
		return coveredComponent{}, fmt.Errorf("%w: empty component identifier", ErrInvalidSignature)
	}
	for i := range len(item.Str) {
		if item.Str[i] >= 'A' && item.Str[i] <= 'Z' {
			return coveredComponent{}, fmt.Errorf("%w: component identifier %q must be lowercase", ErrInvalidSignature, item.Str)
		}
	}
	id, err := serializeSFVItem(item)
	if err != nil {
		return coveredComponent{}, fmt.Errorf("%w: invalid component identifier: %w", ErrInvalidSignature, err)
	}
	return coveredComponent{
		name:   item.Str,
		params: item.Params,
		id:     id,
	}, nil
}

func parseCoveredComponentSpec(raw string) (coveredComponent, error) {
	if strings.HasPrefix(raw, `"`) {
		item, err := parseSingleItem(raw)
		if err != nil {
			return coveredComponent{}, fmt.Errorf("%w: invalid component identifier %q: %w", ErrInvalidSignature, raw, err)
		}
		if item.Kind != KindString {
			return coveredComponent{}, fmt.Errorf("%w: component identifier must be string", ErrInvalidSignature)
		}
		item.Str = strings.ToLower(item.Str)
		return parseCoveredComponentItem(item)
	}
	if name, rest, hasSemi := strings.Cut(raw, ";"); hasSemi {
		item, err := parseSingleItem(formatSFVString(strings.ToLower(name)) + ";" + rest)
		if err != nil {
			return coveredComponent{}, fmt.Errorf("%w: invalid component identifier %q: %w", ErrInvalidSignature, raw, err)
		}
		return parseCoveredComponentItem(item)
	}
	return parseCoveredComponentItem(SFVItem{
		Kind: KindString,
		Str:  strings.ToLower(raw),
	})
}

func parseCoveredComponentSpecs(raws []string) ([]coveredComponent, error) {
	out := make([]coveredComponent, len(raws))
	for i, raw := range raws {
		comp, err := parseCoveredComponentSpec(raw)
		if err != nil {
			return nil, err
		}
		out[i] = comp
	}
	return out, nil
}

func coveredComponentDisplay(c coveredComponent) string {
	if len(c.params) == 0 {
		return c.name
	}
	return c.id
}

func hasCoveredComponent(comps []coveredComponent, reqSpec string) bool {
	// Fast-path unparameterized component names (99%+ of calls, 0 allocs).
	if len(reqSpec) > 0 && reqSpec[0] != '"' && !strings.ContainsRune(reqSpec, ';') {
		for _, c := range comps {
			if len(c.params) == 0 && strings.EqualFold(c.name, reqSpec) {
				return true
			}
		}
		return false
	}
	reqComp, err := parseCoveredComponentSpec(reqSpec)
	if err != nil {
		return false
	}
	for _, c := range comps {
		if c.id == reqComp.id {
			return true
		}
		if len(c.params) == 0 && len(reqComp.params) == 0 && strings.EqualFold(c.name, reqComp.name) {
			return true
		}
	}
	return false
}

func buildSignatureParamsSFV(components []string, createdUnix int64, opts SignOptions) string {
	parsed, err := parseCoveredComponentSpecs(components)
	if err != nil {
		var b strings.Builder
		b.WriteByte('(')
		for i, c := range components {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(formatSFVString(strings.ToLower(c)))
		}
		b.WriteByte(')')
		writeSignOptionsParams(&b, createdUnix, opts)
		return b.String()
	}
	s, err := buildSignatureParamsFromComponents(parsed, createdUnix, opts)
	if err != nil {
		return ""
	}
	return s
}

func buildSignatureParamsFromComponents(components []coveredComponent, createdUnix int64, opts SignOptions) (string, error) {
	items := make([]SFVItem, len(components))
	for i, c := range components {
		items[i] = SFVItem{
			Kind:   KindString,
			Str:    strings.ToLower(c.name),
			Params: c.params,
		}
	}
	params := []SFVParam{
		{Key: "created", HasVal: true, Value: SFVItem{Kind: KindInteger, Int: createdUnix}},
	}
	if opts.TTL > 0 {
		exp := createdUnix + int64(opts.TTL.Seconds())
		params = append(params, SFVParam{Key: "expires", HasVal: true, Value: SFVItem{Kind: KindInteger, Int: exp}})
	}
	params = append(params,
		SFVParam{Key: "keyid", HasVal: true, Value: SFVItem{Kind: KindString, Str: opts.KeyID}},
		SFVParam{Key: "alg", HasVal: true, Value: SFVItem{Kind: KindString, Str: AlgECDSAP256SHA256}},
	)
	if opts.Nonce != "" {
		params = append(params, SFVParam{Key: "nonce", HasVal: true, Value: SFVItem{Kind: KindString, Str: opts.Nonce}})
	}
	if opts.Tag != "" {
		params = append(params, SFVParam{Key: "tag", HasVal: true, Value: SFVItem{Kind: KindString, Str: opts.Tag}})
	}
	return serializeSFVInnerList(items, params)
}

func writeSignOptionsParams(b *strings.Builder, createdUnix int64, opts SignOptions) {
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
}

func buildSignatureBase(req *http.Request, components []string, sigParamsSFV string) ([]byte, error) {
	parsed, err := parseCoveredComponentSpecs(components)
	if err != nil {
		return nil, err
	}
	return buildSignatureBaseComponents(req, parsed, sigParamsSFV)
}

func buildSignatureBaseComponents(req *http.Request, components []coveredComponent, sigParamsSFV string) ([]byte, error) {
	seen := make(map[string]struct{}, len(components))
	var b strings.Builder

	for _, comp := range components {
		if _, dup := seen[comp.id]; dup {
			return nil, fmt.Errorf("%w: duplicate covered component %s", ErrInvalidSignature, comp.id)
		}
		seen[comp.id] = struct{}{}

		val, err := resolveCoveredComponentValue(req, comp)
		if err != nil {
			return nil, err
		}
		b.WriteString(comp.id)
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}

	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParamsSFV)
	return []byte(b.String()), nil
}

func buildResponseSignatureBaseComponents(resp *http.Response, req *http.Request, components []coveredComponent, sigParamsSFV string) ([]byte, error) {
	seen := make(map[string]struct{}, len(components))
	var b strings.Builder

	for _, comp := range components {
		if _, dup := seen[comp.id]; dup {
			return nil, fmt.Errorf("%w: duplicate covered component %s", ErrInvalidSignature, comp.id)
		}
		seen[comp.id] = struct{}{}

		val, err := resolveResponseCoveredComponentValue(resp, req, comp)
		if err != nil {
			return nil, err
		}
		b.WriteString(comp.id)
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}

	b.WriteString(`"@signature-params": `)
	b.WriteString(sigParamsSFV)
	return []byte(b.String()), nil
}

func resolveResponseCoveredComponentValue(resp *http.Response, req *http.Request, comp coveredComponent) (string, error) {
	name := strings.ToLower(comp.name)
	seenParams := make(map[string]struct{}, len(comp.params))
	hasReqParam := false
	var nonReqParams []SFVParam
	for _, p := range comp.params {
		if _, dup := seenParams[p.Key]; dup {
			return "", fmt.Errorf("%w: duplicate parameter %q on component %s", ErrInvalidSignature, p.Key, comp.id)
		}
		seenParams[p.Key] = struct{}{}
		if p.Key == "req" {
			if p.HasVal && (p.Value.Kind != KindBoolean || !p.Value.Bool) {
				return "", fmt.Errorf("%w: ;req parameter must be boolean true", ErrInvalidSignature)
			}
			hasReqParam = true
			continue
		}
		nonReqParams = append(nonReqParams, p)
	}

	if hasReqParam {
		if req == nil {
			return "", fmt.Errorf("%w: request required for covered component %s", ErrMissingComponent, comp.id)
		}
		if name == "@status" {
			return "", fmt.Errorf("%w: @status cannot use ;req parameter", ErrInvalidSignature)
		}
		child := coveredComponent{
			name:   comp.name,
			params: nonReqParams,
			id:     comp.id,
		}
		return resolveCoveredComponentValue(req, child)
	}

	if strings.HasPrefix(name, "@") {
		if name == "@status" {
			if len(comp.params) > 0 {
				return "", fmt.Errorf("%w: unsupported parameters on derived component %q", ErrInvalidSignature, comp.name)
			}
			if resp == nil || resp.StatusCode < 100 || resp.StatusCode > 999 {
				return "", fmt.Errorf("%w: @status", ErrMissingComponent)
			}
			return strconv.Itoa(resp.StatusCode), nil
		}
		return "", fmt.Errorf("%w: unsupported response derived component %q (use ;req for request-bound components)", ErrMissingComponent, name)
	}

	var vals []string
	if resp != nil && resp.Header != nil {
		vals = resp.Header.Values(http.CanonicalHeaderKey(name))
	}
	return formatHeaderComponentValue(name, vals, comp)
}

func resolveCoveredComponentValue(req *http.Request, comp coveredComponent) (string, error) {
	name := strings.ToLower(comp.name)
	seenParams := make(map[string]struct{}, len(comp.params))
	for _, p := range comp.params {
		if _, dup := seenParams[p.Key]; dup {
			return "", fmt.Errorf("%w: duplicate parameter %q on component %s", ErrInvalidSignature, p.Key, comp.id)
		}
		seenParams[p.Key] = struct{}{}
	}

	if strings.HasPrefix(name, "@") {
		if name == "@query-param" {
			var queryParamName string
			hasName := false
			for _, p := range comp.params {
				if p.Key != "name" {
					return "", fmt.Errorf("%w: unsupported parameter %q on @query-param", ErrInvalidSignature, p.Key)
				}
				if !p.HasVal || p.Value.Kind != KindString {
					return "", fmt.Errorf("%w: @query-param ;name parameter must be a string", ErrInvalidSignature)
				}
				queryParamName = p.Value.Str
				hasName = true
			}
			if !hasName {
				return "", fmt.Errorf("%w: @query-param requires ;name parameter", ErrInvalidSignature)
			}
			return resolveQueryParam(req, queryParamName)
		}
		if len(comp.params) > 0 {
			return "", fmt.Errorf("%w: unsupported parameters on derived component %q", ErrInvalidSignature, comp.name)
		}
		return resolveComponentValue(req, name)
	}

	vals := resolveHeaderLines(req, name)
	return formatHeaderComponentValue(name, vals, comp)
}

func formatHeaderComponentValue(name string, vals []string, comp coveredComponent) (string, error) {
	var (
		useSF  bool
		useBS  bool
		useKey bool
		keyVal string
	)
	for _, p := range comp.params {
		switch p.Key {
		case "sf":
			if p.HasVal && (p.Value.Kind != KindBoolean || !p.Value.Bool) {
				return "", fmt.Errorf("%w: ;sf parameter must be boolean true", ErrInvalidSignature)
			}
			useSF = true
		case "bs":
			if p.HasVal && (p.Value.Kind != KindBoolean || !p.Value.Bool) {
				return "", fmt.Errorf("%w: ;bs parameter must be boolean true", ErrInvalidSignature)
			}
			useBS = true
		case "key":
			if !p.HasVal || p.Value.Kind != KindString {
				return "", fmt.Errorf("%w: ;key parameter must be a string", ErrInvalidSignature)
			}
			useKey = true
			keyVal = p.Value.Str
		default:
			return "", fmt.Errorf("%w: unsupported component parameter %q on %q", ErrInvalidSignature, p.Key, comp.name)
		}
	}

	modeCount := 0
	if useSF {
		modeCount++
	}
	if useBS {
		modeCount++
	}
	if useKey {
		modeCount++
	}
	if modeCount > 1 {
		return "", fmt.Errorf("%w: incompatible component parameters on %s", ErrInvalidSignature, comp.id)
	}

	if len(vals) == 0 {
		return "", fmt.Errorf("%w: header %q", ErrMissingComponent, name)
	}

	if useBS {
		encoded := make([]string, len(vals))
		for i, v := range vals {
			encoded[i] = serializeSFVByteSeq([]byte(strings.Trim(v, " \t")))
		}
		return strings.Join(encoded, ", "), nil
	}

	trimmed := make([]string, len(vals))
	for i, v := range vals {
		trimmed[i] = strings.TrimSpace(v)
	}
	combined := strings.Join(trimmed, ", ")

	if useKey {
		dict, err := parseDictionary(combined, true)
		if err != nil {
			return "", fmt.Errorf("%w: invalid dictionary header %q: %w", ErrInvalidSignature, name, err)
		}
		mem, ok := dict.ByKey[keyVal]
		if !ok {
			return "", fmt.Errorf("%w: dictionary key %q in header %q", ErrMissingComponent, keyVal, name)
		}
		if mem.IsInnerList {
			val, err := serializeSFVInnerList(mem.InnerList, mem.Params)
			if err != nil {
				return "", fmt.Errorf("%w: serializing dictionary member %q: %w", ErrInvalidSignature, keyVal, err)
			}
			return val, nil
		}
		val, err := serializeSFVItem(mem.Item)
		if err != nil {
			return "", fmt.Errorf("%w: serializing dictionary member %q: %w", ErrInvalidSignature, keyVal, err)
		}
		return val, nil
	}

	if useSF {
		val, err := canonicalizeStructuredField(combined)
		if err != nil {
			return "", fmt.Errorf("%w: invalid structured field header %q: %w", ErrInvalidSignature, name, err)
		}
		return val, nil
	}

	return combined, nil
}

func resolveHeaderLines(req *http.Request, lowerName string) []string {
	vals := req.Header.Values(http.CanonicalHeaderKey(lowerName))
	if len(vals) == 0 && lowerName == "host" && req.Host != "" {
		return []string{req.Host}
	}
	return vals
}

func resolveQueryParam(req *http.Request, paramName string) (string, error) {
	if req.URL == nil || req.URL.RawQuery == "" {
		return "", fmt.Errorf("%w: query parameter %q", ErrMissingComponent, paramName)
	}
	var (
		found    bool
		foundVal string
	)
	for seg := range strings.SplitSeq(req.URL.RawQuery, "&") {
		if seg == "" {
			continue
		}
		rawKey, rawVal, _ := strings.Cut(seg, "=")
		decodedKey, err := url.QueryUnescape(rawKey)
		if err != nil {
			return "", fmt.Errorf("%w: invalid percent-encoding in query parameter name: %w", ErrInvalidSignature, err)
		}
		if decodedKey != paramName {
			continue
		}
		if found {
			return "", fmt.Errorf("%w: duplicate query parameter %q", ErrInvalidSignature, paramName)
		}
		decodedVal, err := url.QueryUnescape(rawVal)
		if err != nil {
			return "", fmt.Errorf("%w: invalid percent-encoding in query parameter %q: %w", ErrInvalidSignature, paramName, err)
		}
		found = true
		foundVal = percentEncodeRFC3986(decodedVal)
	}
	if !found {
		return "", fmt.Errorf("%w: query parameter %q", ErrMissingComponent, paramName)
	}
	return foundVal, nil
}

func percentEncodeRFC3986(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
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
		vals := resolveHeaderLines(req, comp)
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
		return nil, fmt.Errorf("%w: request body exceeds %d bytes", ErrBodyTooLarge, maxBytes)
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return data, nil
}

func readAndRestoreResponseBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("signing: reading response body: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: response body exceeds %d bytes", ErrBodyTooLarge, maxBytes)
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

func resolveP256Signer(opts SignOptions) (*CachedP256Signer, error) {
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

// p256Order is the NIST P-256 curve order N in big-endian bytes.
var p256Order = [32]byte{
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
	0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
}

func isValidP256Scalar(b []byte) bool {
	var padded [32]byte
	if len(b) == 0 || len(b) > 32 {
		return false
	}
	copy(padded[32-len(b):], b)
	nonZero := false
	for _, v := range padded {
		if v != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		return false
	}
	return bytes.Compare(padded[:], p256Order[:]) < 0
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
	if !isValidP256Scalar(rBytes) || !isValidP256Scalar(sBytes) {
		return nil, fmt.Errorf("%w: ECDSA signature scalar out of P-256 range", ErrInvalidSignature)
	}
	var out [64]byte
	copy(out[32-len(rBytes):32], rBytes)
	copy(out[64-len(sBytes):64], sBytes)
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

func encodeDERUint256(dst, v []byte) int {
	for len(v) > 1 && v[0] == 0 {
		v = v[1:]
	}
	pad := 0
	if v[0]&0x80 != 0 {
		pad = 1
	}
	dst[0] = 0x02
	dst[1] = byte(len(v) + pad) // #nosec G115 -- P-256 scalar component length + sign pad is at most 33 bytes
	if pad == 1 {
		dst[2] = 0x00
	}
	copy(dst[2+pad:], v)
	return 2 + pad + len(v)
}

func verifyECDSAP256(pub *ecdsa.PublicKey, base, sig []byte) error {
	if pub == nil || pub.Curve != elliptic.P256() {
		return fmt.Errorf("%w: P-256 public key required", ErrUnsupportedAlgorithm)
	}
	if len(sig) != 64 {
		return fmt.Errorf("%w: expected 64-byte P1363 signature, got %d", ErrInvalidSignature, len(sig))
	}
	if !isValidP256Scalar(sig[:32]) || !isValidP256Scalar(sig[32:]) {
		return fmt.Errorf("%w: invalid signature scalar", ErrInvalidSignature)
	}
	var der [72]byte
	n := encodeDERUint256(der[2:], sig[:32])
	n += encodeDERUint256(der[2+n:], sig[32:])
	der[0] = 0x30
	der[1] = byte(n) // #nosec G115 -- P-256 ASN.1 DER sequence body is at most 70 bytes
	digest := sha256.Sum256(base)
	if !ecdsa.VerifyASN1(pub, digest[:], der[:2+n]) {
		return ErrInvalidSignature
	}
	return nil
}
