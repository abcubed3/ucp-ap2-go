// Package identity implements the UCP dev.ucp.common.identity_linking
// capability using OAuth 2.0 (RFC 8414 Authorization Server Metadata,
// RFC 7636 PKCE S256, RFC 7523 private_key_jwt, RFC 7009 Token Revocation,
// RFC 7591 Dynamic Client Registration, and UCP Accelerated IdP Chaining)
// using only the Go standard library and internal ucp/ap2 packages.
package identity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// Standard UCP Identity Linking capability identifier, OAuth 2.0 scopes, grant
// types, and protocol constants.
const (
	// CapabilityID is the UCP capability identifier for OAuth 2.0 Identity Linking.
	CapabilityID = schema.CapabilityIdentityLinkingID

	// Standard UCP OAuth 2.0 scopes.
	ScopeCheckoutManage = "dev.ucp.shopping.checkout:manage"
	ScopeOrderRead      = "dev.ucp.shopping.order:read"
	ScopeOrderManage    = "dev.ucp.shopping.order:manage"
	ScopeAskRead        = "dev.ucp.common.ask:read"

	// OAuth 2.0 grant and client assertion types.
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"                                   // #nosec G101 -- OAuth 2.0 protocol grant_type identifier
	GrantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer"     // #nosec G101 -- RFC 7523 grant_type identifier
	GrantTypeTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange" // #nosec G101 -- RFC 8693 grant_type identifier
	ClientAssertionTypeJWT     = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	// Supported token endpoint authentication methods.
	AuthMethodClientSecretBasic = "client_secret_basic" // #nosec G101 -- RFC 6749 auth method identifier
	AuthMethodPrivateKeyJWT     = "private_key_jwt"
	AuthMethodNone              = "none"

	// CodeChallengeMethodS256 is the RFC 7636 SHA-256 PKCE challenge method required by UCP.
	CodeChallengeMethodS256 = "S256"

	// WellKnownOAuthPath is the RFC 8414 well-known URI suffix for OAuth 2.0 metadata.
	WellKnownOAuthPath = "/.well-known/oauth-authorization-server"
)

var (
	// ErrInvalidToken indicates a missing, malformed, expired, or unverified Bearer access token.
	ErrInvalidToken = errors.New("identity: invalid access token")
	// ErrInsufficientScope indicates a valid access token lacks the OAuth scopes required for an operation.
	ErrInsufficientScope = errors.New("identity: insufficient OAuth scope")
	// ErrOAuthMetadata indicates an invalid, unreachable, or non-conforming RFC 8414 metadata document.
	ErrOAuthMetadata = errors.New("identity: invalid OAuth authorization server metadata")
	// ErrOAuthRequest indicates invalid local OAuth 2.0 request parameters.
	ErrOAuthRequest = errors.New("identity: invalid OAuth request")
	// ErrOAuthError indicates an error response returned by an OAuth 2.0 authorization server.
	ErrOAuthError = errors.New("identity: OAuth authorization server error")
)

// OAuthError represents a sanitized error returned by an OAuth 2.0 endpoint
// (token, revocation, or dynamic client registration).
type OAuthError struct {
	StatusCode  int
	ErrorCode   string
	Description string
	ErrorURI    string
}

// Error implements error without leaking secrets or PII.
func (e *OAuthError) Error() string {
	if e == nil {
		return "<nil>"
	}
	code := ScrubSecrets(e.ErrorCode)
	desc := ScrubSecrets(e.Description)
	switch {
	case code != "" && desc != "":
		return fmt.Sprintf("identity: OAuth HTTP %d [%s]: %s", e.StatusCode, code, desc)
	case code != "":
		return fmt.Sprintf("identity: OAuth HTTP %d [%s]", e.StatusCode, code)
	case desc != "":
		return fmt.Sprintf("identity: OAuth HTTP %d: %s", e.StatusCode, desc)
	default:
		return fmt.Sprintf("identity: OAuth HTTP %d", e.StatusCode)
	}
}

// Unwrap returns [ErrOAuthError] for errors.Is matching.
func (e *OAuthError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrOAuthError
}

// ScopeError describes an OAuth 2.0 insufficient_scope authorization failure.
type ScopeError struct {
	Operation string
	Required  []string
	Granted   []string
}

// Error implements error without exposing raw tokens or user PII.
func (e *ScopeError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if len(e.Required) > 0 {
		return fmt.Sprintf("%s: operation %s requires scope %q", ErrInsufficientScope.Error(), e.Operation, strings.Join(e.Required, " "))
	}
	return ErrInsufficientScope.Error()
}

// Is matches [ErrInsufficientScope].
func (e *ScopeError) Is(target error) bool {
	return target == ErrInsufficientScope
}

// WWWAuthenticate formats an RFC 6750 Bearer challenge header value for this scope error.
func (e *ScopeError) WWWAuthenticate() string {
	if e == nil || len(e.Required) == 0 {
		return `Bearer error="insufficient_scope"`
	}
	var clean []string
	for _, s := range e.Required {
		if isValidScopeToken(s) {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return `Bearer error="insufficient_scope"`
	}
	return fmt.Sprintf(`Bearer error="insufficient_scope", scope=%q`, strings.Join(clean, " "))
}

// LinkedIdentity represents an authenticated buyer identity resolved from a
// verified OAuth 2.0 Bearer access token.
type LinkedIdentity struct {
	Subject   string         `json:"sub"`
	Issuer    string         `json:"iss,omitzero"`
	ClientID  string         `json:"client_id,omitzero"`
	Scopes    []string       `json:"scopes,omitzero"`
	ExpiresAt time.Time      `json:"exp,omitzero"`
	Claims    map[string]any `json:"claims,omitzero"`
}

// Clone returns a defensive deep copy of id.
func (id *LinkedIdentity) Clone() *LinkedIdentity {
	if id == nil {
		return nil
	}
	cp := *id
	cp.Scopes = slices.Clone(id.Scopes)
	if id.Claims != nil {
		cp.Claims = cloneClaimsMap(id.Claims)
	}
	return &cp
}

func cloneClaimsMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := maps.Clone(m)
	for k, v := range out {
		out[k] = cloneClaimValue(v)
	}
	return out
}

func cloneClaimValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneClaimsMap(tv)
	case []any:
		cp := make([]any, len(tv))
		for i, elem := range tv {
			cp[i] = cloneClaimValue(elem)
		}
		return cp
	case []string:
		return slices.Clone(tv)
	default:
		return v
	}
}

// IsExpired reports whether id has a non-zero ExpiresAt at or before now.
func (id *LinkedIdentity) IsExpired(now time.Time) bool {
	if id == nil || id.ExpiresAt.IsZero() {
		return false
	}
	return !now.Before(id.ExpiresAt)
}

// HasScope reports whether scope is present in id.Scopes.
func (id *LinkedIdentity) HasScope(scope string) bool {
	if id == nil || scope == "" {
		return false
	}
	return slices.Contains(id.Scopes, scope)
}

// HasAnyScope reports whether id holds at least one of the required scopes.
func (id *LinkedIdentity) HasAnyScope(required ...string) bool {
	if id == nil {
		return false
	}
	return HasAnyScope(id.Scopes, required...)
}

// HasAllScopes reports whether id holds every scope in required.
func (id *LinkedIdentity) HasAllScopes(required ...string) bool {
	if id == nil {
		return len(required) == 0
	}
	return HasAllScopes(id.Scopes, required...)
}

// TokenVerifier validates inbound OAuth 2.0 Bearer access tokens on UCP servers
// and proxies.
type TokenVerifier interface {
	VerifyAccessToken(ctx context.Context, token string) (*LinkedIdentity, error)
}

// TokenVerifierFunc adapts an ordinary function to [TokenVerifier].
type TokenVerifierFunc func(ctx context.Context, token string) (*LinkedIdentity, error)

// VerifyAccessToken calls f(ctx, token).
func (f TokenVerifierFunc) VerifyAccessToken(ctx context.Context, token string) (*LinkedIdentity, error) {
	return f(ctx, token)
}

// TokenSource supplies OAuth 2.0 Bearer access tokens for outbound UCP client
// requests.
type TokenSource interface {
	AccessToken(ctx context.Context) (string, error)
}

// TokenSourceFunc adapts an ordinary function to [TokenSource].
type TokenSourceFunc func(ctx context.Context) (string, error)

// AccessToken calls f(ctx).
func (f TokenSourceFunc) AccessToken(ctx context.Context) (string, error) {
	return f(ctx)
}

type staticTokenSource struct {
	token string
}

func (s staticTokenSource) AccessToken(ctx context.Context) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	return s.token, nil
}

// StaticTokenSource returns a [TokenSource] that always supplies token.
func StaticTokenSource(token string) TokenSource {
	return staticTokenSource{token: strings.TrimSpace(token)}
}

const maxScrubbedErrorLen = 512

var (
	authHeaderSecretPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
	emailSecretPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	panSecretPattern        = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	phoneSecretPattern      = regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}|\b\d{10})\b`)
	urlUserinfoPattern      = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/]+@`)
)

// ScrubSecrets redacts explicit secret strings, Bearer/Basic credentials, URL
// userinfo, emails, phone numbers, and Luhn-valid card numbers from s and caps
// the output length to 512 bytes on a UTF-8 boundary.
func ScrubSecrets(s string, secrets ...string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
			if esc := url.QueryEscape(secret); esc != secret {
				s = strings.ReplaceAll(s, esc, "[REDACTED]")
			}
		}
	}
	s = authHeaderSecretPattern.ReplaceAllString(s, "$1 [REDACTED]")
	s = urlUserinfoPattern.ReplaceAllString(s, "${1}[REDACTED]@")
	s = emailSecretPattern.ReplaceAllString(s, "[REDACTED]")
	s = panSecretPattern.ReplaceAllStringFunc(s, func(m string) string {
		if passesLuhn(m) {
			return "[REDACTED]"
		}
		return m
	})
	s = phoneSecretPattern.ReplaceAllString(s, "[REDACTED]")
	if len(s) <= maxScrubbedErrorLen {
		return s
	}
	cut := maxScrubbedErrorLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func passesLuhn(s string) bool {
	var digits [19]int
	n := 0
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			if n >= len(digits) {
				return false
			}
			digits[n] = int(c - '0')
			n++
		}
	}
	if n < 13 || n > 19 {
		return false
	}
	sum := 0
	dbl := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if dbl {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		dbl = !dbl
	}
	return sum%10 == 0
}
