package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

type bearerTokenContextKey struct{}
type linkedIdentityContextKey struct{}

// WithBearerToken attaches an OAuth 2.0 Bearer access token to ctx for
// outbound UCP client requests.
func WithBearerToken(ctx context.Context, token string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return ctx
	}
	return context.WithValue(ctx, bearerTokenContextKey{}, token)
}

// BearerTokenFromContext extracts an OAuth 2.0 Bearer access token stored by
// [WithBearerToken].
func BearerTokenFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(bearerTokenContextKey{}).(string)
	return v
}

// ContextWithIdentity attaches a verified [*LinkedIdentity] to ctx.
func ContextWithIdentity(ctx context.Context, id *LinkedIdentity) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id == nil {
		return ctx
	}
	return context.WithValue(ctx, linkedIdentityContextKey{}, id.Clone())
}

// FromContext extracts a verified [*LinkedIdentity] attached by
// [ContextWithIdentity].
func FromContext(ctx context.Context) (*LinkedIdentity, bool) {
	if ctx == nil {
		return nil, false
	}
	id, ok := ctx.Value(linkedIdentityContextKey{}).(*LinkedIdentity)
	return id, ok && id != nil
}

// ParseBearerHeader parses an RFC 6750 HTTP Authorization header value and
// returns the Bearer token. Returns [ErrInvalidToken] if the header is missing,
// uses another scheme, or contains a malformed token.
func ParseBearerHeader(header string) (string, error) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty Authorization header", ErrInvalidToken)
	}
	scheme, rest, ok := strings.Cut(trimmed, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", fmt.Errorf("%w: expected Bearer authorization scheme", ErrInvalidToken)
	}
	tok := strings.TrimSpace(rest)
	if tok == "" || !isValidBearerToken(tok) {
		return "", fmt.Errorf("%w: malformed Bearer access token", ErrInvalidToken)
	}
	return tok, nil
}

// ExtractBearerToken extracts an OAuth 2.0 Bearer token from HTTP headers.
// When no Bearer Authorization header is present, it returns ("", false, nil).
// When a Bearer header is present but malformed or duplicated, it returns
// ("", true, ErrInvalidToken).
func ExtractBearerToken(h http.Header) (token string, present bool, err error) {
	if len(h) == 0 {
		return "", false, nil
	}
	vals := h.Values("Authorization")
	if len(vals) == 0 {
		return "", false, nil
	}
	var found string
	for _, v := range vals {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		scheme, _, hasSpace := strings.Cut(trimmed, " ")
		if !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		if !hasSpace {
			return "", true, fmt.Errorf("%w: empty Bearer token", ErrInvalidToken)
		}
		tok, parseErr := ParseBearerHeader(trimmed)
		if parseErr != nil {
			return "", true, parseErr
		}
		if present {
			return "", true, fmt.Errorf("%w: multiple Bearer Authorization headers", ErrInvalidToken)
		}
		found = tok
		present = true
	}
	return found, present, nil
}

// isValidBearerToken validates RFC 6750 §2.1 b64token syntax (no whitespace or
// control characters).
func isValidBearerToken(tok string) bool {
	if tok == "" {
		return false
	}
	for i := range len(tok) {
		c := tok[i]
		isValid := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '='
		if !isValid {
			return false
		}
	}
	return true
}

// isValidScopeToken validates RFC 6749 §3.3 scope-token characters (NQCHAR:
// 0x21, 0x23-0x5B, 0x5D-0x7E — visible ASCII excluding space, quote, backslash).
func isValidScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7E || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ParseScopes splits a whitespace-delimited OAuth 2.0 scope string into a
// deduplicated slice preserving first-seen order.
func ParseScopes(scopeStr string) []string {
	if strings.TrimSpace(scopeStr) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for part := range strings.FieldsSeq(scopeStr) {
		if _, exists := seen[part]; exists {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

// HasAnyScope reports whether granted contains at least one scope from required.
func HasAnyScope(granted []string, required ...string) bool {
	if len(required) == 0 {
		return true
	}
	for _, req := range required {
		if req != "" && slices.Contains(granted, req) {
			return true
		}
	}
	return false
}

// HasAllScopes reports whether granted contains every scope in required.
func HasAllScopes(granted []string, required ...string) bool {
	for _, req := range required {
		if req == "" {
			continue
		}
		if !slices.Contains(granted, req) {
			return false
		}
	}
	return true
}

// RequiredScopesForOperation returns the UCP OAuth 2.0 scopes required for a
// standard UCP operation identifier, or nil if the operation does not require
// a specific OAuth scope by default.
func RequiredScopesForOperation(op string) []string {
	switch op {
	case "create_checkout", "get_checkout", "update_checkout", "complete_checkout", "cancel_checkout":
		return []string{ScopeCheckoutManage}
	case "get_order", "list_orders":
		return []string{ScopeOrderRead}
	case "update_order", "cancel_order":
		return []string{ScopeOrderManage}
	case "ask":
		return []string{ScopeAskRead}
	default:
		return nil
	}
}

// CheckOperationScopes verifies that id holds the required OAuth scopes for op.
// If customScopes is non-empty, it overrides [RequiredScopesForOperation](op).
func CheckOperationScopes(id *LinkedIdentity, op string, customScopes ...string) error {
	required := customScopes
	if len(required) == 0 {
		required = RequiredScopesForOperation(op)
	}
	if len(required) == 0 {
		return nil
	}
	if id == nil {
		return ErrInvalidToken
	}
	if !HasAllScopes(id.Scopes, required...) {
		return &ScopeError{
			Operation: op,
			Required:  slices.Clone(required),
			Granted:   slices.Clone(id.Scopes),
		}
	}
	return nil
}

// FormatWWWAuthenticate formats an RFC 6750 WWW-Authenticate Bearer challenge
// header value for an authentication or authorization error.
func FormatWWWAuthenticate(err error) string {
	var scopeErr *ScopeError
	if errors.As(err, &scopeErr) {
		return scopeErr.WWWAuthenticate()
	}
	if errors.Is(err, ErrInsufficientScope) {
		return `Bearer error="insufficient_scope"`
	}
	if errors.Is(err, ErrInvalidToken) {
		if strings.Contains(err.Error(), "missing bearer") {
			return "Bearer"
		}
		return `Bearer error="invalid_token"`
	}
	return "Bearer"
}
