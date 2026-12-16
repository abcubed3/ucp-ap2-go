package transport

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"

	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

const (
	// HeaderRequestID is the HTTP header carrying the per-request correlation ID.
	HeaderRequestID = "Request-Id"
	// MaxRequestIDLength bounds accepted Request-Id header values to prevent
	// unbounded cardinality and header/log abuse.
	MaxRequestIDLength = 128
)

type requestIDContextKey struct{}

// ValidateRequestID reports whether id is a non-empty ASCII token composed
// strictly of [A-Za-z0-9._-] with length <= [MaxRequestIDLength].
func ValidateRequestID(id string) bool {
	if len(id) == 0 || len(id) > MaxRequestIDLength {
		return false
	}
	for i := range len(id) {
		b := id[i]
		if (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' {
			continue
		}
		return false
	}
	return true
}

// SanitizeRequestID returns id if it satisfies [ValidateRequestID], or "" otherwise.
func SanitizeRequestID(id string) string {
	if !ValidateRequestID(id) {
		return ""
	}
	return id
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
