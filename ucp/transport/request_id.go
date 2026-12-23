package transport

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/internal/pii"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

const (
	// HeaderRequestID is the HTTP header carrying the per-request correlation ID.
	HeaderRequestID = "Request-Id"
	// MaxRequestIDLength bounds accepted Request-Id header values to prevent
	// unbounded cardinality and header/log abuse.
	MaxRequestIDLength = pii.MaxRequestIDLength
)

type (
	requestIDContextKey    struct{}
	responseMetaContextKey struct{}
)

// ResponseMeta captures sanitized HTTP response metadata (the echoed
// [HeaderRequestID] and HTTP status code) recorded during a client transport
// call via [WithResponseMeta].
type ResponseMeta struct {
	RequestID  string
	StatusCode int
}

// WithResponseMeta returns a derived context that records sanitized response
// metadata (echoed [HeaderRequestID] and HTTP status code) into dst when a
// client call receives an HTTP response (on both success and failure).
// If dst is nil, ctx is returned unchanged.
func WithResponseMeta(ctx context.Context, dst *ResponseMeta) context.Context {
	if dst == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, responseMetaContextKey{}, dst)
}

// RecordResponseMeta populates any [*ResponseMeta] attached to ctx via
// [WithResponseMeta] with statusCode and the sanitized [HeaderRequestID] from
// header. It is a no-op when no recorder is attached to ctx.
func RecordResponseMeta(ctx context.Context, statusCode int, header http.Header) {
	if ctx == nil {
		return
	}
	dst, ok := ctx.Value(responseMetaContextKey{}).(*ResponseMeta)
	if !ok || dst == nil {
		return
	}
	dst.StatusCode = statusCode
	if header != nil {
		dst.RequestID = SanitizeRequestID(header.Get(HeaderRequestID))
	} else {
		dst.RequestID = ""
	}
}

// ValidateRequestID reports whether id is a non-empty ASCII token composed
// strictly of [A-Za-z0-9._-] with length <= [MaxRequestIDLength].
func ValidateRequestID(id string) bool {
	return pii.ValidateRequestID(id)
}

// SanitizeRequestID returns id if it satisfies [ValidateRequestID], or "" otherwise.
func SanitizeRequestID(id string) string {
	return pii.SanitizeRequestID(id)
}

// GenerateRequestID returns a cryptographically random RFC 4122 UUIDv4 string
// suitable for use in the [HeaderRequestID] header and telemetry spans.
func GenerateRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("transport: generating Request-Id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ContextWithRequestID attaches id to ctx when it satisfies [ValidateRequestID].
// Invalid or empty IDs are ignored to prevent log injection.
func ContextWithRequestID(ctx context.Context, id string) context.Context {
	if !ValidateRequestID(id) {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestIDContextKey{}, id)
}

// RequestIDFromContext returns the validated Request-Id stored in ctx, or "".
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return SanitizeRequestID(id)
}

// ResolveOrGenerateRequestID returns the first valid Request-Id found in h or
// ctx, or generates a fresh UUIDv4 via [GenerateRequestID] when none is present
// or valid.
func ResolveOrGenerateRequestID(ctx context.Context, h http.Header) string {
	if h != nil {
		if id := SanitizeRequestID(h.Get(HeaderRequestID)); id != "" {
			return id
		}
	}
	if id := RequestIDFromContext(ctx); id != "" {
		return id
	}
	id, err := GenerateRequestID()
	if err != nil {
		return ""
	}
	return id
}

// RequestIDMiddleware resolves or generates a validated Request-Id on inbound
// HTTP requests, stores it in the request context via [ContextWithRequestID],
// and echoes it on the HTTP response [HeaderRequestID] header.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := ResolveOrGenerateRequestID(r.Context(), r.Header)
		if reqID != "" {
			w.Header().Set(HeaderRequestID, reqID)
			r = r.WithContext(ContextWithRequestID(r.Context(), reqID))
		}
		next.ServeHTTP(w, r)
	})
}

// AgentProfileHandler constructs an [http.Handler] serving a validated
// /.well-known/ucp-agent profile document with ECDSA P-256 JWKs, ETag /
// Cache-Control headers, and [HeaderRequestID] correlation echoing.
func AgentProfileHandler(cfg signing.AgentProfileConfig) (http.Handler, error) {
	h, err := signing.NewAgentProfileHandler(cfg)
	if err != nil {
		return nil, err
	}
	return RequestIDMiddleware(h), nil
}

// NewDiscoveryHandler constructs an [http.Handler] serving validated
// /.well-known/ucp discovery profile(s) with ?version= selection, ETag /
// Cache-Control headers, and [HeaderRequestID] correlation echoing.
func NewDiscoveryHandler(cfg discovery.HandlerConfig) (http.Handler, error) {
	h, err := discovery.NewHandler(cfg)
	if err != nil {
		return nil, err
	}
	return RequestIDMiddleware(h), nil
}

// DiscoveryHandlerOption customizes [ServiceWrapper.DiscoveryHandler].
type DiscoveryHandlerOption func(*discovery.HandlerConfig)

// WithDiscoveryCacheMaxAge overrides the Cache-Control max-age emitted by
// [ServiceWrapper.DiscoveryHandler] (default 5m; negative emits "no-store").
func WithDiscoveryCacheMaxAge(d time.Duration) DiscoveryHandlerOption {
	return func(cfg *discovery.HandlerConfig) {
		cfg.CacheMaxAge = d
	}
}

// WithDiscoveryStrictVersion configures [ServiceWrapper.DiscoveryHandler] to
// return HTTP 404 when a request specifies an unrecognized ?version= value
// instead of falling back to the primary profile.
func WithDiscoveryStrictVersion(strict bool) DiscoveryHandlerOption {
	return func(cfg *discovery.HandlerConfig) {
		cfg.StrictVersion = strict
	}
}

// DiscoveryHandler constructs an [http.Handler] serving the merchant discovery
// profile(s) configured on w (via [WithMerchantProfile], [WithServerProfiles],
// or [WithMerchantProfileResolver]) wrapped with [RequestIDMiddleware].
func (w *ServiceWrapper) DiscoveryHandler(opts ...DiscoveryHandlerOption) (http.Handler, error) {
	if w == nil || w.engine == nil {
		return nil, errors.New("transport: nil service wrapper")
	}
	cfg := discovery.HandlerConfig{
		AllowInsecureLoopback: w.engine.cfg.allowInsecureLoopback,
	}
	if resolver := w.engine.cfg.merchantProfileResolver; resolver != nil {
		cfg.ProfileProvider = func(r *http.Request) ([]*discovery.Profile, error) {
			meta := RequestMeta{
				Transport: TransportREST,
				Operation: "discovery",
				Headers:   r.Header,
				RequestID: RequestIDFromContext(r.Context()),
			}
			profiles, _, err := resolver(r.Context(), r.Header, meta)
			if err != nil {
				return nil, err
			}
			return profiles, nil
		}
	} else if len(w.engine.cfg.serverProfiles) > 0 {
		cfg.Profiles = w.engine.cfg.serverProfiles
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return NewDiscoveryHandler(cfg)
}
