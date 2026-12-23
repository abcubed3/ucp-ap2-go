package identity_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
)

func TestCachingTokenSourceCacheHitAndEarlyExpiryRefresh(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0).UTC()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = ts
	}

	var calls atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  fmt.Sprintf("at_refreshed_%d", n),
			"token_type":    "Bearer",
			"expires_in":    120,
			"refresh_token": fmt.Sprintf("rt_%d", n),
			"scope":         identity.ScopeCheckoutManage,
		})
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(
		identity.WithClientHTTPClient(srv.Client()),
		identity.WithClientClock(clock),
	)

	initial := &identity.TokenResponse{
		AccessToken:  "at_initial",
		TokenType:    "Bearer",
		ExpiresIn:    60,
		RefreshToken: "rt_initial",
		Scope:        identity.ScopeCheckoutManage,
		IssuedAt:     now,
	}

	src, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth: identity.ClientAuth{
			ClientID:     "agent-1",
			ClientSecret: "secret-1",
		},
	}, initial)
	if err != nil {
		t.Fatalf("NewRefreshingTokenSource: %v", err)
	}

	// Verify TokenSource interface satisfaction.
	var ts identity.TokenSource = src

	// Mutating caller's initial token must not affect cached token.
	initial.AccessToken = "mutated_by_caller"

	// Valid at t+49s (11s remaining > default 10s earlyExpiry): cache hit, zero HTTP calls.
	setNow(now.Add(49 * time.Second))
	got, err := ts.AccessToken(t.Context())
	if err != nil {
		t.Fatalf("AccessToken (cache hit): %v", err)
	}
	if got != "at_initial" {
		t.Fatalf("AccessToken = %q, want %q", got, "at_initial")
	}
	if calls.Load() != 0 {
		t.Fatalf("token endpoint calls = %d, want 0", calls.Load())
	}

	// Token() snapshot returns a shallow copy; mutating it must not affect cache.
	snap := src.Token()
	if snap == nil || snap.AccessToken != "at_initial" || snap.RefreshToken != "rt_initial" {
		t.Fatalf("unexpected Token() snapshot: %+v", snap)
	}
	snap.AccessToken = "mutated_snapshot"
	if again := src.Token(); again.AccessToken != "at_initial" {
		t.Fatalf("Token() snapshot mutation leaked into cache: %q", again.AccessToken)
	}

	// Advance to t+50s (10s remaining == default earlyExpiry): triggers single refresh.
	setNow(now.Add(1 * time.Second))
	got, err = ts.AccessToken(t.Context())
	if err != nil {
		t.Fatalf("AccessToken (early expiry refresh): %v", err)
	}
	if got != "at_refreshed_1" {
		t.Fatalf("AccessToken = %q, want %q", got, "at_refreshed_1")
	}
	if calls.Load() != 1 {
		t.Fatalf("token endpoint calls = %d, want 1", calls.Load())
	}

	// Subsequent call while fresh returns from cache without another refresh.
	setNow(now.Add(100 * time.Second))
	got, err = ts.AccessToken(t.Context())
	if err != nil {
		t.Fatalf("AccessToken (second cache hit): %v", err)
	}
	if got != "at_refreshed_1" {
		t.Fatalf("AccessToken = %q, want %q", got, "at_refreshed_1")
	}
	if calls.Load() != 1 {
		t.Fatalf("token endpoint calls = %d, want 1", calls.Load())
	}
}

func TestCachingTokenSourceCustomEarlyExpiryAndClock(t *testing.T) {
	t.Parallel()

	base := time.Unix(1750000000, 0).UTC()
	current := base

	var calls atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("at_%d", n),
			"token_type":   "Bearer",
			"expires_in":   100,
		})
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(
		identity.WithClientHTTPClient(srv.Client()),
		identity.WithClientClock(func() time.Time { return current }),
	)

	initial := &identity.TokenResponse{
		AccessToken: "at_0",
		TokenType:   "Bearer",
		ExpiresIn:   100,
		IssuedAt:    base,
	}

	src, err := identity.NewRefreshingTokenSource(client, meta, identity.RefreshRequest{
		ClientAuth:   identity.ClientAuth{ClientID: "agent-1", ClientSecret: "sec-1"},
		RefreshToken: "rt_0",
	}, initial,
		identity.WithEarlyExpiry(30*time.Second),
		identity.WithTokenSourceClock(func() time.Time { return current }),
	)
	if err != nil {
		t.Fatalf("NewRefreshingTokenSource: %v", err)
	}

	// At t+69s (31s left > 30s earlyExpiry): still cached.
	current = base.Add(69 * time.Second)
	tok, err := src.AccessToken(t.Context())
	if err != nil || tok != "at_0" || calls.Load() != 0 {
		t.Fatalf("at t+69s: tok=%q err=%v calls=%d", tok, err, calls.Load())
	}

	// At t+70s (30s left == 30s earlyExpiry): refreshes.
	current = base.Add(70 * time.Second)
	tok, err = src.AccessToken(t.Context())
	if err != nil || tok != "at_1" || calls.Load() != 1 {
		t.Fatalf("at t+70s: tok=%q err=%v calls=%d", tok, err, calls.Load())
	}
}

func TestCachingTokenSourceConcurrentRefreshCoalescing(t *testing.T) {
	t.Parallel()

	base := time.Unix(1750000000, 0).UTC()
	var calls atomic.Int32
	var persisted atomic.Bool

	refreshStarted := make(chan struct{})
	releaseRefresh := make(chan struct{})

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			close(refreshStarted)
			<-releaseRefresh
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at_coalesced",
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": "rt_rotated",
		})
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(
		identity.WithClientHTTPClient(srv.Client()),
		identity.WithClientClock(func() time.Time { return base }),
	)

	// Expired initial token.
	initial := &identity.TokenResponse{
		AccessToken:  "at_expired",
		TokenType:    "Bearer",
		ExpiresIn:    10,
		RefreshToken: "rt_old",
		IssuedAt:     base.Add(-20 * time.Second),
	}

	var onRefreshCalls atomic.Int32
	src, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth: identity.ClientAuth{ClientID: "agent-1", ClientSecret: "sec-1"},
	}, initial, identity.WithOnRefresh(func(_ context.Context, tok *identity.TokenResponse) error {
		onRefreshCalls.Add(1)
		if tok.AccessToken != "at_coalesced" || tok.RefreshToken != "rt_rotated" {
			return fmt.Errorf("unexpected callback token: %+v", tok)
		}
		persisted.Store(true)
		return nil
	}))
	if err != nil {
		t.Fatalf("NewRefreshingTokenSource: %v", err)
	}

	const goroutines = 32
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	tokens := make(chan string, goroutines)

	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := src.AccessToken(t.Context())
			if err != nil {
				errs <- err
				return
			}
			// OnRefresh must have completed before any caller receives the new token.
			if !persisted.Load() {
				errs <- errors.New("caller received token before OnRefresh completed")
				return
			}
			tokens <- tok
		}()
	}

	<-refreshStarted
	close(releaseRefresh)
	wg.Wait()
	close(errs)
	close(tokens)

	for err := range errs {
		t.Fatalf("concurrent AccessToken error: %v", err)
	}
	count := 0
	for tok := range tokens {
		count++
		if tok != "at_coalesced" {
			t.Fatalf("caller got %q, want %q", tok, "at_coalesced")
		}
	}
	if count != goroutines {
		t.Fatalf("received %d tokens, want %d", count, goroutines)
	}
	if calls.Load() != 1 {
		t.Fatalf("token endpoint calls = %d, want exactly 1", calls.Load())
	}
	if onRefreshCalls.Load() != 1 {
		t.Fatalf("OnRefresh calls = %d, want exactly 1", onRefreshCalls.Load())
	}
}

func TestCachingTokenSourceRefreshTokenRotationAndPreservation(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0).UTC()
	var step atomic.Int32
	var seenRefreshTokens []string
	var mu sync.Mutex

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		mu.Lock()
		seenRefreshTokens = append(seenRefreshTokens, r.PostForm.Get("refresh_token"))
		mu.Unlock()

		n := step.Add(1)
		resp := map[string]any{
			"access_token": fmt.Sprintf("at_%d", n),
			"token_type":   "Bearer",
			"expires_in":   60,
		}
		// Step 1 rotates refresh token; Step 2 omits refresh_token; Step 3 rotates again.
		switch n {
		case 1:
			resp["refresh_token"] = "rt_rotated_1"
		case 2:
			// Omit refresh_token to verify prior refresh token is preserved.
		case 3:
			resp["refresh_token"] = "rt_rotated_3"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(
		identity.WithClientHTTPClient(srv.Client()),
		identity.WithClientClock(func() time.Time { return now }),
	)

	var callbackTokens []*identity.TokenResponse
	src, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth:   identity.ClientAuth{ClientID: "agent-1", ClientSecret: "sec-1"},
		RefreshToken: "rt_initial",
	}, nil, identity.WithOnRefresh(func(_ context.Context, tok *identity.TokenResponse) error {
		callbackTokens = append(callbackTokens, tok.Clone())
		// Mutate argument to verify clone isolation.
		tok.AccessToken = "mutated_in_callback"
		tok.RefreshToken = "mutated_rt_in_callback"
		return nil
	}))
	if err != nil {
		t.Fatalf("NewRefreshingTokenSource: %v", err)
	}

	if src.Token() != nil {
		t.Fatalf("expected nil Token() before first refresh, got %+v", src.Token())
	}

	// Refresh 1: sends rt_initial, receives rt_rotated_1.
	tok1, err := src.AccessToken(t.Context())
	if err != nil || tok1 != "at_1" {
		t.Fatalf("refresh 1: tok=%q err=%v", tok1, err)
	}
	if snap := src.Token(); snap == nil || snap.AccessToken != "at_1" || snap.RefreshToken != "rt_rotated_1" {
		t.Fatalf("after refresh 1, Token() = %+v", snap)
	}

	// Refresh 2: sends rt_rotated_1, server omits refresh_token -> keeps rt_rotated_1.
	now = now.Add(60 * time.Second)
	tok2, err := src.AccessToken(t.Context())
	if err != nil || tok2 != "at_2" {
		t.Fatalf("refresh 2: tok=%q err=%v", tok2, err)
	}
	if snap := src.Token(); snap == nil || snap.RefreshToken != "rt_rotated_1" {
		t.Fatalf("after refresh 2, Token() = %+v, want preserved rt_rotated_1", snap)
	}

	// Refresh 3: still sends rt_rotated_1, receives rt_rotated_3.
	now = now.Add(60 * time.Second)
	tok3, err := src.AccessToken(t.Context())
	if err != nil || tok3 != "at_3" {
		t.Fatalf("refresh 3: tok=%q err=%v", tok3, err)
	}
	if snap := src.Token(); snap == nil || snap.RefreshToken != "rt_rotated_3" {
		t.Fatalf("after refresh 3, Token() = %+v, want rt_rotated_3", snap)
	}

	wantSent := []string{"rt_initial", "rt_rotated_1", "rt_rotated_1"}
	if len(seenRefreshTokens) != len(wantSent) {
		t.Fatalf("sent refresh tokens = %v, want %v", seenRefreshTokens, wantSent)
	}
	for i := range wantSent {
		if seenRefreshTokens[i] != wantSent[i] {
			t.Fatalf("refresh #%d sent %q, want %q", i+1, seenRefreshTokens[i], wantSent[i])
		}
	}

	wantCallbackRTs := []string{"rt_rotated_1", "rt_rotated_1", "rt_rotated_3"}
	if len(callbackTokens) != len(wantCallbackRTs) {
		t.Fatalf("callback count = %d, want %d", len(callbackTokens), len(wantCallbackRTs))
	}
	for i, wantRT := range wantCallbackRTs {
		if callbackTokens[i].RefreshToken != wantRT {
			t.Fatalf("callback #%d RefreshToken = %q, want %q", i+1, callbackTokens[i].RefreshToken, wantRT)
		}
	}
}

func TestCachingTokenSourceOnRefreshErrorScrubbingAndRecovery(t *testing.T) {
	t.Parallel()

	now := time.Unix(1750000000, 0).UTC()
	const (
		clientSecret = "super_client_secret_xyz"
		rt1          = "rt_secret_one"
		rt2          = "rt_secret_two"
		rt3          = "rt_secret_three"
		at2          = "at_secret_two"
		at3          = "at_secret_three"
	)

	var call atomic.Int32
	var secondRefreshRT string
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		n := call.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  at2,
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": rt2,
			})
			return
		}
		secondRefreshRT = r.PostForm.Get("refresh_token")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  at3,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": rt3,
		})
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(
		identity.WithClientHTTPClient(srv.Client()),
		identity.WithClientClock(func() time.Time { return now }),
	)

	errPersist := errors.New("storage unavailable")
	var failOnce atomic.Bool
	failOnce.Store(true)

	src, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth: identity.ClientAuth{
			ClientID:     "agent-1",
			ClientSecret: clientSecret,
		},
		RefreshToken: rt1,
	}, nil, identity.WithOnRefresh(func(_ context.Context, tok *identity.TokenResponse) error {
		if failOnce.CompareAndSwap(true, false) {
			// Deliberately include raw secrets in callback error to verify scrubbing.
			return fmt.Errorf("%w: access=%s refresh=%s old=%s secret=%s", errPersist, tok.AccessToken, tok.RefreshToken, rt1, clientSecret)
		}
		return nil
	}))
	if err != nil {
		t.Fatalf("NewRefreshingTokenSource: %v", err)
	}

	// First call fails in OnRefresh: error surfaces, preserves errors.Is, and scrubs all secrets.
	_, err = src.AccessToken(t.Context())
	if err == nil {
		t.Fatal("expected error from failing OnRefresh, got nil")
	}
	if !errors.Is(err, errPersist) {
		t.Fatalf("expected errors.Is(err, errPersist), got %v", err)
	}
	for _, secret := range []string{at2, rt1, rt2, clientSecret} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret %q: %v", secret, err)
		}
	}
	// Unpersisted access token must not be cached.
	if src.Token() != nil {
		t.Fatalf("expected nil Token() after failed OnRefresh, got %+v", src.Token())
	}

	// Second call succeeds: mutex was cleanly unlocked and rotated rt2 was retained!
	tok, err := src.AccessToken(t.Context())
	if err != nil {
		t.Fatalf("recovery AccessToken failed: %v", err)
	}
	if tok != at3 {
		t.Fatalf("recovery AccessToken = %q, want %q", tok, at3)
	}
	if secondRefreshRT != rt2 {
		t.Fatalf("second refresh used %q, want rotated %q", secondRefreshRT, rt2)
	}
}

func TestCachingTokenSourceContextCancellationAndEmptyInitialAccessToken(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at_fresh",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(identity.WithClientHTTPClient(srv.Client()))

	// Initial token with whitespace-only AccessToken must not be cached.
	src, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth: identity.ClientAuth{ClientID: "agent-1", ClientSecret: "sec-1"},
	}, &identity.TokenResponse{
		AccessToken:  "   ",
		RefreshToken: "rt_seed",
		ExpiresIn:    3600,
		IssuedAt:     time.Now(),
	})
	if err != nil {
		t.Fatalf("NewRefreshingTokenSource: %v", err)
	}
	if src.Token() != nil {
		t.Fatalf("expected empty initial AccessToken not to be cached, got %+v", src.Token())
	}

	// Cancelled context must fail without hitting token endpoint.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := src.AccessToken(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("AccessToken(canceled) err = %v, want context.Canceled", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on canceled context, got %d", calls.Load())
	}

	// Valid context triggers refresh using rt_seed.
	tok, err := src.AccessToken(t.Context())
	if err != nil || tok != "at_fresh" || calls.Load() != 1 {
		t.Fatalf("AccessToken = (%q, %v), calls=%d", tok, err, calls.Load())
	}
}

func TestCachingTokenSourceInheritsClientSecurityControls(t *testing.T) {
	t.Parallel()

	t.Run("private_key_jwt signing via Client.RefreshToken", func(t *testing.T) {
		t.Parallel()

		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		signer, err := vdc.NewCachedPublicKeySigner(privKey)
		if err != nil {
			t.Fatalf("NewCachedPublicKeySigner: %v", err)
		}

		var gotAssertionType, gotAssertion string
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			gotAssertionType = r.PostForm.Get("client_assertion_type")
			gotAssertion = r.PostForm.Get("client_assertion")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at_jwt_client",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		}))

		meta := &identity.AuthorizationServerMetadata{
			Issuer:        "https://auth.example",
			TokenEndpoint: "https://auth.example/oauth/token",
		}
		client := identity.NewClient(identity.WithClientHTTPClient(srv.Client()))

		src, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
			ClientAuth: identity.ClientAuth{
				Method:   identity.AuthMethodPrivateKeyJWT,
				ClientID: "agent-jwt-1",
				Signer:   signer,
				KeyID:    "k1",
			},
			RefreshToken: "rt_jwt",
		}, nil)
		if err != nil {
			t.Fatalf("NewRefreshingTokenSource: %v", err)
		}

		tok, err := src.AccessToken(t.Context())
		if err != nil || tok != "at_jwt_client" {
			t.Fatalf("AccessToken = (%q, %v), want at_jwt_client", tok, err)
		}
		if gotAssertionType != identity.ClientAssertionTypeJWT || gotAssertion == "" {
			t.Fatalf("expected private_key_jwt assertion, got type=%q", gotAssertionType)
		}
		if _, err := vdc.VerifyJWS(&privKey.PublicKey, gotAssertion, vdc.JWSVerifyOptions{
			AllowedAlgs: []string{vdc.AlgES256},
			ExpectedTyp: "JWT",
		}); err != nil {
			t.Fatalf("VerifyJWS(client_assertion): %v", err)
		}
	})

	t.Run("default client enforces SSRF blocking when client is nil", func(t *testing.T) {
		t.Parallel()

		meta := &identity.AuthorizationServerMetadata{
			Issuer:        "https://127.0.0.1",
			TokenEndpoint: "https://127.0.0.1/oauth/token",
		}
		src, err := identity.NewRefreshingTokenSource(nil, meta, identity.RefreshRequest{
			ClientAuth:   identity.ClientAuth{ClientID: "agent-1", ClientSecret: "sec-1"},
			RefreshToken: "rt_1",
		}, nil)
		if err != nil {
			t.Fatalf("NewRefreshingTokenSource: %v", err)
		}
		if _, err := src.AccessToken(t.Context()); !errors.Is(err, discovery.ErrSSRFBlocked) {
			t.Fatalf("AccessToken(SSRF) err = %v, want discovery.ErrSSRFBlocked", err)
		}
	})
}

func TestCachingTokenSourceValidationAndNilReceivers(t *testing.T) {
	t.Parallel()

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient()

	var nilClient *identity.Client
	if _, err := nilClient.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth:   identity.ClientAuth{ClientID: "agent-1"},
		RefreshToken: "rt_1",
	}, nil); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("nil client err = %v, want ErrOAuthRequest", err)
	}

	if _, err := client.NewRefreshingTokenSource(nil, identity.RefreshRequest{
		ClientAuth:   identity.ClientAuth{ClientID: "agent-1"},
		RefreshToken: "rt_1",
	}, nil); !errors.Is(err, identity.ErrOAuthMetadata) {
		t.Fatalf("nil meta err = %v, want ErrOAuthMetadata", err)
	}

	if _, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		RefreshToken: "rt_1",
	}, nil); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("missing client_id err = %v, want ErrOAuthRequest", err)
	}

	if _, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth: identity.ClientAuth{ClientID: "agent-1"},
	}, nil); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("missing refresh_token err = %v, want ErrOAuthRequest", err)
	}

	if _, err := client.NewRefreshingTokenSource(meta, identity.RefreshRequest{
		ClientAuth:   identity.ClientAuth{ClientID: "agent-1"},
		RefreshToken: "rt_1",
		Scopes:       []string{"bad scope"},
	}, nil); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("invalid scope err = %v, want ErrOAuthRequest", err)
	}

	var nilSrc *identity.CachingTokenSource
	if _, err := nilSrc.AccessToken(t.Context()); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("nil source AccessToken err = %v, want ErrOAuthRequest", err)
	}
	if nilSrc.Token() != nil {
		t.Fatalf("nil source Token() = %+v, want nil", nilSrc.Token())
	}
}
