package identity

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

const (
	defaultAssertionLifetime = 60 * time.Second
	maxAssertionLifetime     = 5 * time.Minute
)

// GeneratePKCE generates an RFC 7636 PKCE verifier (43 base64url characters
// from 32 random bytes) and its S256 code_challenge.
func GeneratePKCE() (verifier, challenge string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("identity: generating PKCE entropy: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw[:])
	challenge, err = PKCEChallengeS256(verifier)
	if err != nil {
		return "", "", err
	}
	return verifier, challenge, nil
}

// PKCEChallengeS256 computes the RFC 7636 S256 code_challenge for verifier.
func PKCEChallengeS256(verifier string) (string, error) {
	if len(verifier) < 43 || len(verifier) > 128 {
		return "", fmt.Errorf("%w: PKCE verifier length must be 43..128 characters", ErrOAuthRequest)
	}
	for i := range len(verifier) {
		c := verifier[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if !isUnreserved {
			return "", fmt.Errorf("%w: PKCE verifier contains invalid character", ErrOAuthRequest)
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// AuthorizationRequest defines parameters for building an OAuth 2.0
// Authorization Code + PKCE (S256) authorization URL.
type AuthorizationRequest struct {
	ClientID            string
	RedirectURI         string
	Scopes              []string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string // defaults to "S256"; only "S256" is permitted
	Nonce               string
	Prompt              string
	LoginHint           string
	ExtraParams         map[string]string
}

// BuildAuthorizationURL constructs a validated OAuth 2.0 Authorization Code +
// PKCE S256 URL against an HTTPS authorization endpoint.
func BuildAuthorizationURL(meta *AuthorizationServerMetadata, req AuthorizationRequest) (string, error) {
	return BuildAuthorizationURLWithOptions(meta, req, discovery.URLValidationOptions{})
}

// BuildAuthorizationURLWithOptions constructs a validated OAuth 2.0
// Authorization Code + PKCE S256 URL honoring opts.
func BuildAuthorizationURLWithOptions(meta *AuthorizationServerMetadata, req AuthorizationRequest, opts discovery.URLValidationOptions) (string, error) {
	if meta == nil || strings.TrimSpace(meta.AuthorizationEndpoint) == "" {
		return "", fmt.Errorf("%w: missing authorization_endpoint", ErrOAuthMetadata)
	}
	authURL, err := validateOAuthEndpointURL(meta.AuthorizationEndpoint, opts)
	if err != nil {
		return "", fmt.Errorf("%w: invalid authorization_endpoint: %w", ErrOAuthMetadata, err)
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return "", fmt.Errorf("%w: client_id is required", ErrOAuthRequest)
	}
	if err := validateRedirectURI(req.RedirectURI); err != nil {
		return "", fmt.Errorf("%w: invalid redirect_uri: %w", ErrOAuthRequest, err)
	}
	if strings.TrimSpace(req.State) == "" {
		return "", fmt.Errorf("%w: state is required", ErrOAuthRequest)
	}
	if strings.TrimSpace(req.CodeChallenge) == "" {
		return "", fmt.Errorf("%w: code_challenge is required", ErrOAuthRequest)
	}
	method := cmp.Or(strings.TrimSpace(req.CodeChallengeMethod), CodeChallengeMethodS256)
	if method != CodeChallengeMethodS256 {
		return "", fmt.Errorf("%w: unsupported code_challenge_method %q (only S256 is permitted)", ErrOAuthRequest, method)
	}
	if len(meta.CodeChallengeMethodsSupported) > 0 && !slices.Contains(meta.CodeChallengeMethodsSupported, CodeChallengeMethodS256) {
		return "", fmt.Errorf("%w: authorization server does not advertise S256 PKCE support", ErrOAuthMetadata)
	}
	if len(req.Scopes) == 0 {
		return "", fmt.Errorf("%w: at least one OAuth scope is required", ErrOAuthRequest)
	}
	for _, sc := range req.Scopes {
		if !isValidScopeToken(sc) {
			return "", fmt.Errorf("%w: invalid OAuth scope %q", ErrOAuthRequest, ScrubSecrets(sc))
		}
	}

	q := authURL.Query()
	for _, k := range slices.Sorted(maps.Keys(req.ExtraParams)) {
		if isReservedAuthParam(k) {
			return "", fmt.Errorf("%w: extra param %q cannot override reserved OAuth parameter", ErrOAuthRequest, k)
		}
		q.Set(k, req.ExtraParams[k])
	}
	q.Set("response_type", "code")
	q.Set("client_id", req.ClientID)
	q.Set("redirect_uri", req.RedirectURI)
	q.Set("scope", strings.Join(req.Scopes, " "))
	q.Set("state", req.State)
	q.Set("code_challenge", req.CodeChallenge)
	q.Set("code_challenge_method", CodeChallengeMethodS256)
	if req.Nonce != "" {
		q.Set("nonce", req.Nonce)
	}
	if req.Prompt != "" {
		q.Set("prompt", req.Prompt)
	}
	if req.LoginHint != "" {
		q.Set("login_hint", req.LoginHint)
	}
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

func isReservedAuthParam(k string) bool {
	switch strings.ToLower(k) {
	case "response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method":
		return true
	default:
		return false
	}
}

func validateRedirectURI(raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("empty or contains whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.User != nil {
		return discovery.ErrUserinfoDisallowed
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return discovery.ErrQueryOrFragmentDisallowed
	}
	// Permit HTTPS redirect URIs or RFC 8252 §7.3 loopback HTTP URIs.
	if _, err := discovery.ValidateURLWithOptions(raw, discovery.URLValidationOptions{AllowInsecureLoopback: true}); err != nil {
		return err
	}
	return nil
}

// ClientAuth configures OAuth 2.0 client authentication for token and
// revocation endpoints (client_secret_basic, private_key_jwt, or none).
type ClientAuth struct {
	// Method selects the authentication mechanism: "client_secret_basic",
	// "private_key_jwt", or "none". When empty, it is inferred from Signer or
	// ClientSecret.
	Method       string
	ClientID     string
	ClientSecret string
	// Signer is an ECDSA P-256 (ES256) crypto.Signer used for private_key_jwt
	// (RFC 7523). Wrapping with vdc.NewCachedPublicKeySigner is recommended.
	Signer crypto.Signer
	KeyID  string
	// AssertionLifetime controls the exp-iat validity window for private_key_jwt
	// assertions (default 60s, capped at 5m).
	AssertionLifetime time.Duration
}

// TokenExchangeRequest holds parameters for an OAuth 2.0 authorization_code
// token exchange with PKCE code_verifier.
type TokenExchangeRequest struct {
	ClientAuth
	Code         string
	RedirectURI  string
	CodeVerifier string
	// Audience optionally overrides the private_key_jwt aud claim (defaults to token_endpoint).
	Audience string
}

// RefreshRequest holds parameters for an OAuth 2.0 refresh_token grant.
type RefreshRequest struct {
	ClientAuth
	RefreshToken string
	Scopes       []string
	Audience     string
}

// RevocationRequest holds parameters for an RFC 7009 token revocation call.
type RevocationRequest struct {
	ClientAuth
	Token         string
	TokenTypeHint string
	Audience      string
}

// DynamicClientRegistrationRequest holds parameters for RFC 7591 dynamic client
// registration.
type DynamicClientRegistrationRequest struct {
	InitialAccessToken      string   `json:"-"`
	ClientName              string   `json:"client_name,omitzero"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitzero"`
	ResponseTypes           []string `json:"response_types,omitzero"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitzero"`
	Scope                   string   `json:"scope,omitzero"`
	JWKSURI                 string   `json:"jwks_uri,omitzero"`
	ClientURI               string   `json:"client_uri,omitzero"`
	Contacts                []string `json:"contacts,omitzero"`
	SoftwareID              string   `json:"software_id,omitzero"`
	SoftwareVersion         string   `json:"software_version,omitzero"`
}

// DynamicClientRegistrationResponse models an RFC 7591 client registration
// response. Its String method redacts ClientSecret and RegistrationAccessToken.
type DynamicClientRegistrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitzero"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at,omitzero"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitzero"`
	RegistrationAccessToken string   `json:"registration_access_token,omitzero"`
	RegistrationClientURI   string   `json:"registration_client_uri,omitzero"`
	RedirectURIs            []string `json:"redirect_uris,omitzero"`
	GrantTypes              []string `json:"grant_types,omitzero"`
	ResponseTypes           []string `json:"response_types,omitzero"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitzero"`
	Scope                   string   `json:"scope,omitzero"`
	ClientName              string   `json:"client_name,omitzero"`
}

// String formats r without exposing ClientSecret or RegistrationAccessToken.
func (r *DynamicClientRegistrationResponse) String() string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("DynamicClientRegistrationResponse{client_id=%q, auth_method=%q}", r.ClientID, r.TokenEndpointAuthMethod)
}

// IDPChainRequest holds parameters for UCP Accelerated IdP identity chaining
// (urn:ietf:params:oauth:grant-type:jwt-bearer).
type IDPChainRequest struct {
	ClientAuth
	// Assertion is the signed JWT assertion from a trusted identity provider.
	Assertion string
	// ProviderIssuer identifies the issuing IdP when checking against TrustedProviders.
	ProviderIssuer string
	// TrustedProviders optionally enforces that ProviderIssuer is declared in
	// the merchant profile's dev.ucp.common.identity_linking config.providers.
	TrustedProviders []schema.TrustedIdentityProvider
	Scopes           []string
	// GrantType defaults to GrantTypeJWTBearer ("urn:ietf:params:oauth:grant-type:jwt-bearer").
	GrantType string
	Audience  string
}

// TokenResponse models an OAuth 2.0 token endpoint response. Its String method
// redacts access, refresh, and ID tokens.
type TokenResponse struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type"`
	ExpiresIn    int64     `json:"expires_in,omitzero"`
	RefreshToken string    `json:"refresh_token,omitzero"`
	Scope        string    `json:"scope,omitzero"`
	IDToken      string    `json:"id_token,omitzero"`
	IssuedAt     time.Time `json:"-"`
}

// String formats r without exposing raw token material.
func (r *TokenResponse) String() string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("TokenResponse{token_type=%q, expires_in=%d, scope=%q}", r.TokenType, r.ExpiresIn, r.Scope)
}

// Scopes returns the deduplicated list of scopes granted in r.Scope.
func (r *TokenResponse) Scopes() []string {
	if r == nil {
		return nil
	}
	return ParseScopes(r.Scope)
}

// ExpiresAt computes the token expiration timestamp when IssuedAt and ExpiresIn
// are set, returning the zero time otherwise.
func (r *TokenResponse) ExpiresAt() time.Time {
	if r == nil || r.IssuedAt.IsZero() || r.ExpiresIn <= 0 {
		return time.Time{}
	}
	return r.IssuedAt.Add(time.Duration(r.ExpiresIn) * time.Second)
}

// Clone returns a shallow copy of r safe for independent mutation.
func (r *TokenResponse) Clone() *TokenResponse {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

// ClientOption configures an OAuth 2.0 [Client].
type ClientOption func(*Client)

// WithClientHTTPClient injects a custom *http.Client (redirects remain blocked
// and SSRF dial controls apply unless [WithClientAllowPrivateNetworks](true) is set).
func WithClientHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) { c.customClient = hc }
}

// WithClientAllowPrivateNetworks permits loopback and private network targets for testing.
func WithClientAllowPrivateNetworks(allow bool) ClientOption {
	return func(c *Client) { c.allowPrivate = allow }
}

// WithClientAllowInsecureLoopback permits plain HTTP endpoints strictly on
// localhost, 127.0.0.1, and [::1] for local development.
func WithClientAllowInsecureLoopback(allow bool) ClientOption {
	return func(c *Client) { c.allowInsecureLoopback = allow }
}

// WithClientRequestTimeout sets the fallback per-request deadline when ctx has no deadline.
func WithClientRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.requestTimeout = d
		}
	}
}

// WithClientMaxBodyBytes sets the maximum OAuth endpoint response body size in bytes.
func WithClientMaxBodyBytes(n int64) ClientOption {
	return func(c *Client) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithClientClock overrides the clock used for JWT client assertions and token timestamps.
func WithClientClock(clock func() time.Time) ClientOption {
	return func(c *Client) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithClientTelemetryHook attaches a [telemetry.Hook] for trace propagation on outbound OAuth calls.
func WithClientTelemetryHook(hook telemetry.Hook) ClientOption {
	return func(c *Client) { c.hook = telemetry.Safe(hook) }
}

// Client executes SSRF-hardened OAuth 2.0 token exchange, refresh, revocation,
// dynamic client registration, and Accelerated IdP chaining requests.
type Client struct {
	allowPrivate          bool
	allowInsecureLoopback bool
	maxBodyBytes          int64
	requestTimeout        time.Duration
	clock                 func() time.Time
	customClient          *http.Client
	httpClient            *http.Client
	hook                  telemetry.Hook
}

// NewClient constructs an SSRF-hardened OAuth 2.0 [Client].
func NewClient(opts ...ClientOption) *Client {
	c := &Client{
		maxBodyBytes:   DefaultMaxBodyBytes,
		requestTimeout: DefaultRequestTimeout,
		clock:          time.Now,
		hook:           telemetry.Nop(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	c.httpClient = buildSafeHTTPClient(c.customClient, c.allowPrivate, c.allowInsecureLoopback)
	return c
}

var defaultClient = NewClient()

// ExchangeCode exchanges an authorization code + PKCE code_verifier using the
// default SSRF-hardened [Client].
func ExchangeCode(ctx context.Context, meta *AuthorizationServerMetadata, req TokenExchangeRequest) (*TokenResponse, error) {
	return defaultClient.ExchangeCode(ctx, meta, req)
}

// RefreshToken exchanges a refresh token using the default SSRF-hardened [Client].
func RefreshToken(ctx context.Context, meta *AuthorizationServerMetadata, req RefreshRequest) (*TokenResponse, error) {
	return defaultClient.RefreshToken(ctx, meta, req)
}

// RevokeToken revokes an access or refresh token (RFC 7009) using the default
// SSRF-hardened [Client].
func RevokeToken(ctx context.Context, meta *AuthorizationServerMetadata, req RevocationRequest) error {
	return defaultClient.RevokeToken(ctx, meta, req)
}

// RegisterClient performs RFC 7591 dynamic client registration using the default
// SSRF-hardened [Client].
func RegisterClient(ctx context.Context, meta *AuthorizationServerMetadata, req DynamicClientRegistrationRequest) (*DynamicClientRegistrationResponse, error) {
	return defaultClient.RegisterClient(ctx, meta, req)
}

// ExchangeIDPAssertion performs UCP Accelerated IdP JWT bearer token exchange
// using the default SSRF-hardened [Client].
func ExchangeIDPAssertion(ctx context.Context, meta *AuthorizationServerMetadata, req IDPChainRequest) (*TokenResponse, error) {
	return defaultClient.ExchangeIDPAssertion(ctx, meta, req)
}

func (c *Client) urlValidationOpts() discovery.URLValidationOptions {
	return discovery.URLValidationOptions{AllowInsecureLoopback: c.allowInsecureLoopback}
}

// BuildAuthorizationURL constructs an OAuth 2.0 Authorization Code + PKCE S256
// URL honoring c's loopback policy.
func (c *Client) BuildAuthorizationURL(meta *AuthorizationServerMetadata, req AuthorizationRequest) (string, error) {
	if c == nil {
		return BuildAuthorizationURL(meta, req)
	}
	return BuildAuthorizationURLWithOptions(meta, req, c.urlValidationOpts())
}

// ExchangeCode exchanges an OAuth 2.0 authorization code and PKCE code_verifier
// at meta.TokenEndpoint using client_secret_basic, private_key_jwt, or none.
func (c *Client) ExchangeCode(ctx context.Context, meta *AuthorizationServerMetadata, req TokenExchangeRequest) (*TokenResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil OAuth client", ErrOAuthRequest)
	}
	endpoint, err := c.requireEndpoint(meta, func(m *AuthorizationServerMetadata) string { return m.TokenEndpoint }, "token_endpoint")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Code) == "" {
		return nil, fmt.Errorf("%w: authorization code is required", ErrOAuthRequest)
	}
	if err := validateRedirectURI(req.RedirectURI); err != nil {
		return nil, fmt.Errorf("%w: invalid redirect_uri: %w", ErrOAuthRequest, err)
	}
	if req.CodeVerifier != "" {
		if _, err := PKCEChallengeS256(req.CodeVerifier); err != nil {
			return nil, err
		}
	}

	form := url.Values{
		"grant_type":   {GrantTypeAuthorizationCode},
		"code":         {req.Code},
		"redirect_uri": {req.RedirectURI},
	}
	if req.CodeVerifier != "" {
		form.Set("code_verifier", req.CodeVerifier)
	}
	aud := cmp.Or(strings.TrimSpace(req.Audience), endpoint.String())
	return c.doTokenRequest(ctx, endpoint.String(), req.ClientAuth, aud, form, req.Code, req.CodeVerifier, req.ClientSecret)
}

// RefreshToken requests a refreshed access token from meta.TokenEndpoint.
func (c *Client) RefreshToken(ctx context.Context, meta *AuthorizationServerMetadata, req RefreshRequest) (*TokenResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil OAuth client", ErrOAuthRequest)
	}
	endpoint, err := c.requireEndpoint(meta, func(m *AuthorizationServerMetadata) string { return m.TokenEndpoint }, "token_endpoint")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		return nil, fmt.Errorf("%w: refresh_token is required", ErrOAuthRequest)
	}
	form := url.Values{
		"grant_type":    {GrantTypeRefreshToken},
		"refresh_token": {req.RefreshToken},
	}
	if len(req.Scopes) > 0 {
		for _, sc := range req.Scopes {
			if !isValidScopeToken(sc) {
				return nil, fmt.Errorf("%w: invalid OAuth scope %q", ErrOAuthRequest, ScrubSecrets(sc))
			}
		}
		form.Set("scope", strings.Join(req.Scopes, " "))
	}
	aud := cmp.Or(strings.TrimSpace(req.Audience), endpoint.String())
	return c.doTokenRequest(ctx, endpoint.String(), req.ClientAuth, aud, form, req.RefreshToken, req.ClientSecret)
}

// RevokeToken revokes an access or refresh token at meta.RevocationEndpoint
// per RFC 7009.
func (c *Client) RevokeToken(ctx context.Context, meta *AuthorizationServerMetadata, req RevocationRequest) error {
	if c == nil {
		return fmt.Errorf("%w: nil OAuth client", ErrOAuthRequest)
	}
	endpoint, err := c.requireEndpoint(meta, func(m *AuthorizationServerMetadata) string { return m.RevocationEndpoint }, "revocation_endpoint")
	if err != nil {
		return err
	}
	if strings.TrimSpace(req.Token) == "" {
		return fmt.Errorf("%w: token is required for revocation", ErrOAuthRequest)
	}
	form := url.Values{
		"token": {req.Token},
	}
	if hint := strings.TrimSpace(req.TokenTypeHint); hint != "" {
		if hint != "access_token" && hint != "refresh_token" {
			return fmt.Errorf("%w: unsupported token_type_hint %q", ErrOAuthRequest, hint)
		}
		form.Set("token_type_hint", hint)
	}
	aud := cmp.Or(strings.TrimSpace(req.Audience), endpoint.String())
	headers := make(http.Header)
	authSecrets, err := c.applyClientAuth(headers, form, req.ClientAuth, aud)
	if err != nil {
		return err
	}
	headers.Set("Content-Type", "application/x-www-form-urlencoded")
	headers.Set("Accept", "application/json")

	secrets := make([]string, 0, 2+len(authSecrets))
	secrets = append(secrets, req.Token, req.ClientSecret)
	secrets = append(secrets, authSecrets...)
	status, body, err := c.doPost(ctx, endpoint.String(), headers, []byte(form.Encode()), secrets...)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return decodeOAuthError(status, body, secrets...)
	}
	return nil
}

// RegisterClient performs RFC 7591 dynamic client registration at
// meta.RegistrationEndpoint.
func (c *Client) RegisterClient(ctx context.Context, meta *AuthorizationServerMetadata, req DynamicClientRegistrationRequest) (*DynamicClientRegistrationResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil OAuth client", ErrOAuthRequest)
	}
	endpoint, err := c.requireEndpoint(meta, func(m *AuthorizationServerMetadata) string { return m.RegistrationEndpoint }, "registration_endpoint")
	if err != nil {
		return nil, err
	}
	if len(req.RedirectURIs) == 0 {
		return nil, fmt.Errorf("%w: at least one redirect_uri is required for client registration", ErrOAuthRequest)
	}
	for _, ru := range req.RedirectURIs {
		if err := validateRedirectURI(ru); err != nil {
			return nil, fmt.Errorf("%w: invalid redirect_uri: %w", ErrOAuthRequest, err)
		}
	}
	if req.JWKSURI != "" {
		if _, err := validateOAuthEndpointURL(req.JWKSURI, c.urlValidationOpts()); err != nil {
			return nil, fmt.Errorf("%w: invalid jwks_uri: %w", ErrOAuthRequest, err)
		}
	}
	if req.ClientURI != "" {
		if _, err := validateOAuthEndpointURL(req.ClientURI, c.urlValidationOpts()); err != nil {
			return nil, fmt.Errorf("%w: invalid client_uri: %w", ErrOAuthRequest, err)
		}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling registration request: %w", ErrOAuthRequest, err)
	}
	headers := http.Header{
		"Content-Type": {"application/json"},
		"Accept":       {"application/json"},
	}
	if tok := strings.TrimSpace(req.InitialAccessToken); tok != "" {
		headers.Set("Authorization", "Bearer "+tok)
	}

	status, body, err := c.doPost(ctx, endpoint.String(), headers, payload, req.InitialAccessToken)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, decodeOAuthError(status, body, req.InitialAccessToken)
	}
	var out DynamicClientRegistrationResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("%w: decoding registration response: %w", ErrOAuthError, err)
	}
	if strings.TrimSpace(out.ClientID) == "" {
		return nil, fmt.Errorf("%w: registration response missing client_id", ErrOAuthError)
	}
	return &out, nil
}

// ExchangeIDPAssertion exchanges a trusted identity provider JWT assertion for
// a merchant access token (UCP Accelerated IdP / OAuth Identity Chaining).
func (c *Client) ExchangeIDPAssertion(ctx context.Context, meta *AuthorizationServerMetadata, req IDPChainRequest) (*TokenResponse, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil OAuth client", ErrOAuthRequest)
	}
	endpoint, err := c.requireEndpoint(meta, func(m *AuthorizationServerMetadata) string { return m.TokenEndpoint }, "token_endpoint")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Assertion) == "" {
		return nil, fmt.Errorf("%w: IdP assertion is required", ErrOAuthRequest)
	}
	grantType := cmp.Or(strings.TrimSpace(req.GrantType), GrantTypeJWTBearer)
	if len(req.TrustedProviders) > 0 {
		if err := validateTrustedProvider(req.ProviderIssuer, grantType, req.TrustedProviders, c.urlValidationOpts()); err != nil {
			return nil, err
		}
	}

	form := url.Values{
		"grant_type": {grantType},
		"assertion":  {req.Assertion},
	}
	if len(req.Scopes) > 0 {
		for _, sc := range req.Scopes {
			if !isValidScopeToken(sc) {
				return nil, fmt.Errorf("%w: invalid OAuth scope %q", ErrOAuthRequest, ScrubSecrets(sc))
			}
		}
		form.Set("scope", strings.Join(req.Scopes, " "))
	}
	aud := cmp.Or(strings.TrimSpace(req.Audience), endpoint.String())
	return c.doTokenRequest(ctx, endpoint.String(), req.ClientAuth, aud, form, req.Assertion, req.ClientSecret)
}

func validateTrustedProvider(providerIssuer, grantType string, providers []schema.TrustedIdentityProvider, opts discovery.URLValidationOptions) error {
	if strings.TrimSpace(providerIssuer) == "" {
		return fmt.Errorf("%w: provider_issuer is required when TrustedProviders is set", ErrOAuthRequest)
	}
	wantIss, err := canonicalIssuerForMatch(providerIssuer, opts)
	if err != nil {
		return fmt.Errorf("%w: invalid provider_issuer: %w", ErrOAuthRequest, err)
	}
	for _, p := range providers {
		candIss, err := canonicalIssuerForMatch(p.Issuer, opts)
		if err != nil {
			continue
		}
		if candIss != wantIss {
			continue
		}
		if len(p.GrantTypes) > 0 && !slices.Contains(p.GrantTypes, grantType) {
			return fmt.Errorf("%w: grant_type %q not allowed for trusted provider %q", ErrOAuthRequest, grantType, discovery.ScrubURLForTelemetry(wantIss))
		}
		return nil
	}
	return fmt.Errorf("%w: identity provider %q is not in merchant config.providers", ErrOAuthRequest, discovery.ScrubURLForTelemetry(wantIss))
}

func (c *Client) requireEndpoint(meta *AuthorizationServerMetadata, pick func(*AuthorizationServerMetadata) string, name string) (*url.URL, error) {
	if meta == nil {
		return nil, fmt.Errorf("%w: nil authorization server metadata", ErrOAuthMetadata)
	}
	raw := strings.TrimSpace(pick(meta))
	if raw == "" {
		return nil, fmt.Errorf("%w: missing %s", ErrOAuthMetadata, name)
	}
	u, err := validateOAuthEndpointURL(raw, c.urlValidationOpts())
	if err != nil {
		return nil, fmt.Errorf("%w: invalid %s: %w", ErrOAuthMetadata, name, err)
	}
	return u, nil
}

func (c *Client) doTokenRequest(
	ctx context.Context,
	endpoint string,
	auth ClientAuth,
	audience string,
	form url.Values,
	secrets ...string,
) (*TokenResponse, error) {
	headers := make(http.Header)
	authSecrets, err := c.applyClientAuth(headers, form, auth, audience)
	if err != nil {
		return nil, err
	}
	if len(authSecrets) > 0 {
		combined := make([]string, 0, len(secrets)+len(authSecrets))
		combined = append(combined, secrets...)
		combined = append(combined, authSecrets...)
		secrets = combined
	}
	headers.Set("Content-Type", "application/x-www-form-urlencoded")
	headers.Set("Accept", "application/json")

	now := c.clock()
	status, body, err := c.doPost(ctx, endpoint, headers, []byte(form.Encode()), secrets...)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, decodeOAuthError(status, body, secrets...)
	}
	var out TokenResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("%w: decoding token response: %w", ErrOAuthError, err)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return nil, fmt.Errorf("%w: token response missing access_token", ErrOAuthError)
	}
	if strings.TrimSpace(out.TokenType) == "" {
		out.TokenType = "Bearer"
	}
	out.IssuedAt = now
	return &out, nil
}

func (c *Client) applyClientAuth(headers http.Header, form url.Values, auth ClientAuth, audience string) ([]string, error) {
	if strings.TrimSpace(auth.ClientID) == "" {
		return nil, fmt.Errorf("%w: client_id is required", ErrOAuthRequest)
	}
	method := strings.TrimSpace(auth.Method)
	if method == "" {
		switch {
		case auth.Signer != nil:
			method = AuthMethodPrivateKeyJWT
		case auth.ClientSecret != "":
			method = AuthMethodClientSecretBasic
		default:
			method = AuthMethodNone
		}
	}

	switch method {
	case AuthMethodClientSecretBasic:
		if auth.ClientSecret == "" {
			return nil, fmt.Errorf("%w: client_secret is required for client_secret_basic", ErrOAuthRequest)
		}
		// RFC 6749 §2.3.1: form-URL-encode client_id and client_secret before Basic base64 encoding.
		creds := url.QueryEscape(auth.ClientID) + ":" + url.QueryEscape(auth.ClientSecret)
		encoded := base64.StdEncoding.EncodeToString([]byte(creds))
		headers.Set("Authorization", "Basic "+encoded)
		return []string{auth.ClientSecret, encoded}, nil

	case AuthMethodPrivateKeyJWT:
		if auth.Signer == nil {
			return nil, fmt.Errorf("%w: signer is required for private_key_jwt", ErrOAuthRequest)
		}
		assertion, err := SignClientAssertion(auth.Signer, auth.KeyID, auth.ClientID, audience, c.clock(), auth.AssertionLifetime)
		if err != nil {
			return nil, err
		}
		form.Set("client_id", auth.ClientID)
		form.Set("client_assertion_type", ClientAssertionTypeJWT)
		form.Set("client_assertion", assertion)
		return []string{assertion}, nil

	case AuthMethodNone:
		form.Set("client_id", auth.ClientID)
		return nil, nil

	default:
		return nil, fmt.Errorf("%w: unsupported client authentication method %q", ErrOAuthRequest, method)
	}
}

// SignClientAssertion signs an RFC 7523 private_key_jwt client assertion using
// ECDSA P-256 (ES256) via ap2/vdc compact JWS.
func SignClientAssertion(signer crypto.Signer, keyID, clientID, audience string, now time.Time, lifetime time.Duration) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("%w: nil signer for private_key_jwt", ErrOAuthRequest)
	}
	if strings.TrimSpace(clientID) == "" {
		return "", fmt.Errorf("%w: client_id is required for private_key_jwt", ErrOAuthRequest)
	}
	if strings.TrimSpace(audience) == "" {
		return "", fmt.Errorf("%w: audience is required for private_key_jwt", ErrOAuthRequest)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if lifetime <= 0 {
		lifetime = defaultAssertionLifetime
	}
	if lifetime > maxAssertionLifetime {
		lifetime = maxAssertionLifetime
	}

	var jtiBuf [16]byte
	if _, err := rand.Read(jtiBuf[:]); err != nil {
		return "", fmt.Errorf("identity: generating assertion jti: %w", err)
	}

	claims := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Jti string `json:"jti"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{
		Iss: clientID,
		Sub: clientID,
		Aud: audience,
		Jti: hex.EncodeToString(jtiBuf[:]),
		Iat: now.Unix(),
		Exp: now.Add(lifetime).Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("identity: marshaling client assertion claims: %w", err)
	}

	jwtToken, err := vdc.SignJWS(signer, vdc.JWSHeader{
		Alg: vdc.AlgES256,
		Typ: "JWT",
		Kid: keyID,
	}, payload)
	if err != nil {
		return "", fmt.Errorf("%w: signing private_key_jwt assertion: %w", ErrOAuthRequest, err)
	}
	return jwtToken, nil
}

func (c *Client) doPost(ctx context.Context, endpoint string, headers http.Header, body []byte, secrets ...string) (int, []byte, error) {
	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.requestTimeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, c.requestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("identity: building request to %s: %s", discovery.ScrubURLForTelemetry(endpoint), ScrubSecrets(err.Error(), secrets...))
	}
	for k, vals := range headers {
		req.Header[k] = slices.Clone(vals)
	}
	telemetry.InjectHTTP(reqCtx, c.hook, req.Header)

	resp, err := c.httpClient.Do(req) // #nosec G107,G704 -- URL validated by requireEndpoint and dialer guarded by SSRFDialControl
	if err != nil {
		return 0, nil, sanitizeHTTPError("POST "+discovery.ScrubURLForTelemetry(endpoint), err, secrets...)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil, fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
	}

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes+1))
	if readErr != nil {
		return resp.StatusCode, nil, sanitizeHTTPError("reading response from "+discovery.ScrubURLForTelemetry(endpoint), readErr, secrets...)
	}
	if int64(len(respBody)) > c.maxBodyBytes {
		return resp.StatusCode, nil, fmt.Errorf("%w: exceeded %d bytes", discovery.ErrResponseTooLarge, c.maxBodyBytes)
	}
	return resp.StatusCode, respBody, nil
}

func sanitizeHTTPError(action string, err error, secrets ...string) error {
	if errors.Is(err, discovery.ErrSSRFBlocked) {
		return fmt.Errorf("identity: %s: %w", action, discovery.ErrSSRFBlocked)
	}
	if errors.Is(err, discovery.ErrRedirectBlocked) {
		return fmt.Errorf("identity: %s: %w", action, discovery.ErrRedirectBlocked)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("identity: %s: %w", action, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("identity: %s: %w", action, context.DeadlineExceeded)
	}
	return fmt.Errorf("identity: %s: %s", action, ScrubSecrets(err.Error(), secrets...))
}

func decodeOAuthError(statusCode int, body []byte, secrets ...string) error {
	var payload struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		ErrorURI         string `json:"error_uri"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		_ = json.Unmarshal(body, &payload)
	}
	return &OAuthError{
		StatusCode:  statusCode,
		ErrorCode:   ScrubSecrets(payload.Error, secrets...),
		Description: ScrubSecrets(payload.ErrorDescription, secrets...),
		ErrorURI:    discovery.ScrubURLForTelemetry(payload.ErrorURI),
	}
}
