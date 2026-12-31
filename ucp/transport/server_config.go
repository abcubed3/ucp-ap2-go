package transport

import (
	"net/http"
	"strings"
	"time"

	"ucp.abcubed3.dev/signing"
)

// DefaultMaxServerBodyBytes is the default inbound HTTP request body limit
// (1 MiB) shared across UCP server transports.
const DefaultMaxServerBodyBytes int64 = 1 << 20

// HTTPServerConfig holds shared inbound HTTP server option state across UCP
// transports (REST, MCP, A2A, reverse proxy, and ConnectRPC/gRPC).
type HTTPServerConfig struct {
	BasePath          string
	VerifyOptions     *signing.VerifyOptions
	RequireSignatures bool
	SignResponses     *signing.SignOptions
	MaxBodyBytes      int64
}

// NormalizeBasePath trims whitespace, ensures a leading "/" for non-empty
// prefixes, and strips trailing slashes so "/" normalizes to "".
func NormalizeBasePath(prefix string) string {
	p := strings.TrimSpace(prefix)
	if p != "" && !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

// SetBasePath normalizes and stores prefix on c.
func (c *HTTPServerConfig) SetBasePath(prefix string) {
	c.BasePath = NormalizeBasePath(prefix)
}

// SetVerifySignatures clones opts into c.VerifyOptions and enables signature
// enforcement.
func (c *HTTPServerConfig) SetVerifySignatures(opts signing.VerifyOptions) {
	cp := opts
	c.VerifyOptions = &cp
	c.RequireSignatures = true
}

// SetRequireSignatures sets signature enforcement on c and clears
// c.VerifyOptions when required is false so verification is cleanly disabled.
func (c *HTTPServerConfig) SetRequireSignatures(required bool) {
	c.RequireSignatures = required
	if !required {
		c.VerifyOptions = nil
	}
}

// SetSignResponses clones opts into c.SignResponses.
func (c *HTTPServerConfig) SetSignResponses(opts signing.SignOptions) {
	cp := opts
	c.SignResponses = &cp
}

// SetMaxBodyBytes updates c.MaxBodyBytes when n is positive.
func (c *HTTPServerConfig) SetMaxBodyBytes(n int64) {
	if n > 0 {
		c.MaxBodyBytes = n
	}
}

// EffectiveMaxBodyBytes returns c.MaxBodyBytes when positive or
// [DefaultMaxServerBodyBytes] otherwise.
func (c *HTTPServerConfig) EffectiveMaxBodyBytes() int64 {
	if c == nil || c.MaxBodyBytes <= 0 {
		return DefaultMaxServerBodyBytes
	}
	return c.MaxBodyBytes
}

// SignaturesRequired reports whether inbound RFC 9421 signature verification is
// enabled on c.
func (c *HTTPServerConfig) SignaturesRequired() bool {
	if c == nil {
		return false
	}
	return c.RequireSignatures || c.VerifyOptions != nil
}

// MethodRequiresContentDigest reports whether r's HTTP method normally carries
// a request body and therefore enforces Content-Digest by default.
func MethodRequiresContentDigest(r *http.Request) bool {
	if r == nil {
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		return false
	default:
		return true
	}
}

// ResolveVerifyOptions merges caller-supplied VerifyOptions with transport
// defaults for r. It clamps MaxBodyBytes to maxBodyBytes (defaulting to
// [DefaultMaxServerBodyBytes]), restores a nil Clock (defaulting to time.Now),
// and preserves fail-closed RequireContentDigest enforcement for body-bearing
// requests unless AllowMissingContentDigest is explicitly set.
func ResolveVerifyOptions(
	r *http.Request,
	base *signing.VerifyOptions,
	maxBodyBytes int64,
	clock func() time.Time,
) signing.VerifyOptions {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxServerBodyBytes
	}
	if clock == nil {
		clock = time.Now
	}
	requireDigest := MethodRequiresContentDigest(r)

	var opts signing.VerifyOptions
	if base != nil {
		opts = *base
	}
	if opts.MaxBodyBytes <= 0 || opts.MaxBodyBytes > maxBodyBytes {
		opts.MaxBodyBytes = maxBodyBytes
	}
	if opts.Clock == nil {
		opts.Clock = clock
	}
	switch {
	case opts.AllowMissingContentDigest:
		opts.RequireContentDigest = false
	case requireDigest:
		opts.RequireContentDigest = true
	default:
		if r != nil && r.ContentLength <= 0 && r.Header.Get("Content-Digest") == "" {
			opts.RequireContentDigest = false
		}
	}
	return opts
}

// ResolveVerifyOptions merges c.VerifyOptions with c's effective body limit and
// clock defaults for r.
func (c *HTTPServerConfig) ResolveVerifyOptions(r *http.Request, clock func() time.Time) signing.VerifyOptions {
	var base *signing.VerifyOptions
	if c != nil {
		base = c.VerifyOptions
	}
	return ResolveVerifyOptions(r, base, c.EffectiveMaxBodyBytes(), clock)
}

// NewResponseSigningMiddleware builds an RFC 9421 response-signing middleware
// from signOpts using defaultClock and defaultMaxBodyBytes when unset.
// It returns (nil, nil) when signOpts is nil.
func NewResponseSigningMiddleware(
	signOpts *signing.SignOptions,
	defaultClock func() time.Time,
	defaultMaxBodyBytes int64,
) (func(http.Handler) http.Handler, error) {
	if signOpts == nil {
		return nil, nil
	}
	opts := *signOpts
	if opts.Clock == nil {
		if defaultClock != nil {
			opts.Clock = defaultClock
		} else {
			opts.Clock = time.Now
		}
	}
	if opts.MaxBodyBytes <= 0 && defaultMaxBodyBytes > 0 {
		opts.MaxBodyBytes = defaultMaxBodyBytes
	}
	return signing.NewResponseSigningMiddleware(opts)
}

// ResponseSigningMiddleware builds an RFC 9421 response-signing middleware for
// c.SignResponses using clock and c.EffectiveMaxBodyBytes() as defaults.
// It returns (nil, nil) when c.SignResponses is nil.
func (c *HTTPServerConfig) ResponseSigningMiddleware(clock func() time.Time) (func(http.Handler) http.Handler, error) {
	if c == nil {
		return nil, nil
	}
	return NewResponseSigningMiddleware(c.SignResponses, clock, c.EffectiveMaxBodyBytes())
}
