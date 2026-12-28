package identity

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultEarlyExpiry is the default proactive refresh window before a cached
// access token's [TokenResponse.ExpiresAt], matching golang.org/x/oauth2's
// 10-second defaultExpiryDelta.
const DefaultEarlyExpiry = 10 * time.Second

// CachingTokenSourceOption configures a [CachingTokenSource].
type CachingTokenSourceOption func(*CachingTokenSource)

// WithEarlyExpiry overrides how far in advance of [TokenResponse.ExpiresAt] a
// [CachingTokenSource] refreshes a cached access token. Non-negative durations
// are accepted (0 refreshes only once the token reaches ExpiresAt).
func WithEarlyExpiry(d time.Duration) CachingTokenSourceOption {
	return func(s *CachingTokenSource) {
		if d >= 0 {
			s.earlyExpiry = d
		}
	}
}

// WithTokenSourceClock overrides the clock used by [CachingTokenSource] to
// evaluate token expiration. When unset, the backing [Client]'s clock is used
// (or [time.Now]).
func WithTokenSourceClock(clock func() time.Time) CachingTokenSourceOption {
	return func(s *CachingTokenSource) {
		if clock != nil {
			s.clock = clock
		}
	}
}

// WithOnRefresh registers a callback invoked with a cloned [*TokenResponse]
// after each successful refresh and before callers receive the new access
// token. Use this hook to persist rotated refresh tokens to durable storage.
//
// The callback executes while the refresh lock is held and must not call back
// into the same [CachingTokenSource].
func WithOnRefresh(fn func(ctx context.Context, tok *TokenResponse) error) CachingTokenSourceOption {
	return func(s *CachingTokenSource) {
		s.onRefresh = fn
	}
}

// CachingTokenSource is a concurrency-safe [TokenSource] that caches an OAuth
// 2.0 [*TokenResponse], proactively refreshes tokens entering the early-expiry
// window via [Client.RefreshToken], coalesces concurrent refreshes, and tracks
// refresh-token rotation.
type CachingTokenSource struct {
	client      *Client
	meta        *AuthorizationServerMetadata
	req         RefreshRequest
	earlyExpiry time.Duration
	clock       func() time.Time
	onRefresh   func(ctx context.Context, tok *TokenResponse) error

	mu           sync.RWMutex
	token        *TokenResponse
	refreshToken string
	inflight     *inflightTokenRefresh
}

type inflightTokenRefresh struct {
	done  chan struct{}
	token string
	err   error
}

var _ TokenSource = (*CachingTokenSource)(nil)

// NewRefreshingTokenSource constructs a concurrency-safe [CachingTokenSource]
// backed by client (or the default SSRF-hardened [Client] when client is nil).
//
// If req.RefreshToken is empty and initial carries a non-empty RefreshToken,
// the initial refresh token is used. An initial token with an empty AccessToken
// is never cached.
func NewRefreshingTokenSource(
	client *Client,
	meta *AuthorizationServerMetadata,
	req RefreshRequest,
	initial *TokenResponse,
	opts ...CachingTokenSourceOption,
) (*CachingTokenSource, error) {
	if client == nil {
		client = defaultClient
	}
	return client.NewRefreshingTokenSource(meta, req, initial, opts...)
}

// NewRefreshingTokenSource constructs a concurrency-safe [CachingTokenSource]
// that delegates all OAuth 2.0 refresh_token calls to c, preserving c's SSRF
// dial controls, private_key_jwt signing, RFC 8414 metadata checks, and secret
// scrubbing.
func (c *Client) NewRefreshingTokenSource(
	meta *AuthorizationServerMetadata,
	req RefreshRequest,
	initial *TokenResponse,
	opts ...CachingTokenSourceOption,
) (*CachingTokenSource, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil OAuth client", ErrOAuthRequest)
	}
	if _, err := c.requireEndpoint(meta, func(m *AuthorizationServerMetadata) string { return m.TokenEndpoint }, "token_endpoint"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return nil, fmt.Errorf("%w: client_id is required", ErrOAuthRequest)
	}
	for _, sc := range req.Scopes {
		if !isValidScopeToken(sc) {
			return nil, fmt.Errorf("%w: invalid OAuth scope %q", ErrOAuthRequest, ScrubSecrets(sc))
		}
	}

	var initialRT string
	if initial != nil {
		initialRT = strings.TrimSpace(initial.RefreshToken)
	}
	refreshToken := cmp.Or(strings.TrimSpace(req.RefreshToken), initialRT)
	if refreshToken == "" {
		return nil, fmt.Errorf("%w: refresh_token is required", ErrOAuthRequest)
	}

	clock := c.clock
	if clock == nil {
		clock = time.Now
	}

	reqCopy := req
	reqCopy.RefreshToken = ""
	reqCopy.Scopes = slices.Clone(req.Scopes)

	var cached *TokenResponse
	if initial != nil && strings.TrimSpace(initial.AccessToken) != "" {
		cached = initial.Clone()
		cached.AccessToken = strings.TrimSpace(cached.AccessToken)
		if strings.TrimSpace(cached.RefreshToken) == "" {
			cached.RefreshToken = refreshToken
		}
	}

	src := &CachingTokenSource{
		client:       c,
		meta:         meta.Clone(),
		req:          reqCopy,
		earlyExpiry:  DefaultEarlyExpiry,
		clock:        clock,
		token:        cached,
		refreshToken: refreshToken,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(src)
		}
	}
	return src, nil
}

// AccessToken implements [TokenSource]. It returns the cached Bearer access
// token without network I/O when the token is non-empty and its ExpiresAt is
// strictly after now + earlyExpiry. Otherwise it serializes refresh via a
// mutex, re-checks validity for waiting callers, delegates the refresh to
// [Client.RefreshToken], tracks refresh-token rotation, and invokes any
// configured OnRefresh callback before returning the new token.
func (s *CachingTokenSource) AccessToken(ctx context.Context) (string, error) {
	if s == nil {
		return "", fmt.Errorf("%w: nil caching token source", ErrOAuthRequest)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	// Fast path: concurrent read lock when a valid cached token is available.
	s.mu.RLock()
	if s.isTokenValidLocked(s.clock()) {
		tok := s.token.AccessToken
		s.mu.RUnlock()
		return tok, nil
	}
	s.mu.RUnlock()

	// Slow path: singleflight-coalesce concurrent refreshes without holding
	// s.mu across network I/O or onRefresh persistence callbacks.
	s.mu.Lock()
	if s.isTokenValidLocked(s.clock()) {
		tok := s.token.AccessToken
		s.mu.Unlock()
		return tok, nil
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return "", err
	}
	if call := s.inflight; call != nil {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-call.done:
			return call.token, call.err
		}
	}
	call := &inflightTokenRefresh{done: make(chan struct{})}
	s.inflight = call
	prevRefreshToken := s.refreshToken
	refreshReq := s.req
	refreshReq.RefreshToken = prevRefreshToken
	s.mu.Unlock()

	refreshCtx := context.WithoutCancel(ctx)
	if s.client != nil && s.client.requestTimeout > 0 {
		var cancel context.CancelFunc
		refreshCtx, cancel = context.WithTimeout(refreshCtx, s.client.requestTimeout)
		go func() {
			defer cancel()
			s.runRefresh(refreshCtx, call, prevRefreshToken, refreshReq)
		}()
	} else {
		go s.runRefresh(refreshCtx, call, prevRefreshToken, refreshReq)
	}

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-call.done:
		return call.token, call.err
	}
}

func (s *CachingTokenSource) runRefresh(ctx context.Context, call *inflightTokenRefresh, prevRefreshToken string, refreshReq RefreshRequest) {
	defer func() {
		s.mu.Lock()
		if s.inflight == call {
			s.inflight = nil
		}
		s.mu.Unlock()
		close(call.done)
	}()

	refreshed, err := s.client.RefreshToken(ctx, s.meta, refreshReq)
	if err != nil {
		call.err = err
		return
	}
	if refreshed == nil || strings.TrimSpace(refreshed.AccessToken) == "" {
		call.err = fmt.Errorf("%w: token response missing access_token", ErrOAuthError)
		return
	}
	refreshed.AccessToken = strings.TrimSpace(refreshed.AccessToken)

	// Track refresh-token rotation; retain the previous refresh token when the
	// authorization server omits refresh_token in the response.
	nextRefreshToken := prevRefreshToken
	if rt := strings.TrimSpace(refreshed.RefreshToken); rt != "" {
		nextRefreshToken = rt
		refreshed.RefreshToken = rt
	} else {
		refreshed.RefreshToken = nextRefreshToken
	}

	// Update stored refresh token before running OnRefresh so a rotated
	// single-use refresh token is not lost if persistence fails transiently.
	s.mu.Lock()
	s.refreshToken = nextRefreshToken
	s.mu.Unlock()

	if s.onRefresh != nil {
		if cbErr := s.onRefresh(ctx, refreshed.Clone()); cbErr != nil {
			call.err = &scrubbedError{
				msg: fmt.Sprintf("identity: persist refreshed token: %s", ScrubSecrets(
					cbErr.Error(),
					refreshed.AccessToken,
					refreshed.RefreshToken,
					prevRefreshToken,
					refreshed.IDToken,
					s.req.ClientSecret,
				)),
				err: cbErr,
			}
			return
		}
	}

	s.mu.Lock()
	s.token = refreshed
	s.mu.Unlock()
	call.token = refreshed.AccessToken
}

// Token returns a read-only shallow copy of the currently cached
// [*TokenResponse], or nil if no token has been cached yet.
func (s *CachingTokenSource) Token() *TokenResponse {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.token.Clone()
}

func (s *CachingTokenSource) isTokenValidLocked(now time.Time) bool {
	if s.token == nil || strings.TrimSpace(s.token.AccessToken) == "" {
		return false
	}
	exp := s.token.ExpiresAt()
	if exp.IsZero() {
		return false
	}
	return exp.After(now.Add(s.earlyExpiry))
}

type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string {
	return e.msg
}

func (e *scrubbedError) Unwrap() error {
	return e.err
}
