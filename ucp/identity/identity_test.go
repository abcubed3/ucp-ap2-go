package identity_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

func TestMetadataURLPathInsertionRFC8414(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		issuer  string
		opts    discovery.URLValidationOptions
		want    string
		wantErr error
	}{
		{
			name:   "origin root without trailing slash",
			issuer: "https://auth.example",
			want:   "https://auth.example/.well-known/oauth-authorization-server",
		},
		{
			name:   "origin root with trailing slash",
			issuer: "https://auth.example/",
			want:   "https://auth.example/.well-known/oauth-authorization-server",
		},
		{
			name:   "single path segment inserted after well-known",
			issuer: "https://auth.example/tenant1",
			want:   "https://auth.example/.well-known/oauth-authorization-server/tenant1",
		},
		{
			name:   "single path segment with trailing slash trimmed",
			issuer: "https://auth.example/tenant1/",
			want:   "https://auth.example/.well-known/oauth-authorization-server/tenant1",
		},
		{
			name:   "nested path segments preserved",
			issuer: "https://AUTH.Example/org/tenant-a/v2",
			want:   "https://auth.example/.well-known/oauth-authorization-server/org/tenant-a/v2",
		},
		{
			name:    "plain HTTP rejected by default",
			issuer:  "http://localhost:8080/tenant1",
			wantErr: discovery.ErrInsecureScheme,
		},
		{
			name:   "plain HTTP loopback allowed when opted in",
			issuer: "http://127.0.0.1:8080/tenant1",
			opts:   discovery.URLValidationOptions{AllowInsecureLoopback: true},
			want:   "http://127.0.0.1:8080/.well-known/oauth-authorization-server/tenant1",
		},
		{
			name:    "plain HTTP non-loopback rejected even with loopback opt-in",
			issuer:  "http://auth.example/tenant1",
			opts:    discovery.URLValidationOptions{AllowInsecureLoopback: true},
			wantErr: discovery.ErrInsecureScheme,
		},
		{
			name:    "userinfo rejected",
			issuer:  "https://user:pass@auth.example/tenant1",
			wantErr: discovery.ErrUserinfoDisallowed,
		},
		{
			name:    "query string rejected",
			issuer:  "https://auth.example/tenant1?foo=bar",
			wantErr: discovery.ErrQueryOrFragmentDisallowed,
		},
		{
			name:    "fragment rejected",
			issuer:  "https://auth.example/tenant1#frag",
			wantErr: discovery.ErrQueryOrFragmentDisallowed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := identity.MetadataURLWithOptions(tc.issuer, tc.opts)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("MetadataURLWithOptions(%q) err = %v, want %v", tc.issuer, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("MetadataURLWithOptions(%q) unexpected err: %v", tc.issuer, err)
			}
			if got.String() != tc.want {
				t.Fatalf("MetadataURLWithOptions(%q) = %q, want %q", tc.issuer, got.String(), tc.want)
			}
		})
	}
}

func TestMetadataHandlerGETHEADETagAndMethodNotAllowed(t *testing.T) {
	t.Parallel()

	meta := identity.AuthorizationServerMetadata{
		Issuer:                        "https://auth.example",
		AuthorizationEndpoint:         "https://auth.example/oauth/authorize",
		TokenEndpoint:                 "https://auth.example/oauth/token",
		RevocationEndpoint:            "https://auth.example/oauth/revoke",
		RegistrationEndpoint:          "https://auth.example/oauth/register",
		JWKSURI:                       "https://auth.example/.well-known/jwks.json",
		ScopesSupported:               []string{identity.ScopeCheckoutManage, identity.ScopeOrderRead},
		ResponseTypesSupported:        []string{"code"},
		GrantTypesSupported:           []string{identity.GrantTypeAuthorizationCode, identity.GrantTypeRefreshToken},
		CodeChallengeMethodsSupported: []string{identity.CodeChallengeMethodS256},
	}
	h := identity.NewMetadataHandler(meta)

	// POST rejected with 405.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, identity.WellKnownOAuthPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}

	// GET returns 200 + ETag + Cache-Control.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, identity.WellKnownOAuthPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected non-empty ETag header")
	}
	if rec.Header().Get("Cache-Control") == "" {
		t.Fatal("expected Cache-Control header")
	}
	var decoded identity.AuthorizationServerMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decoding response JSON: %v", err)
	}
	if decoded.Issuer != meta.Issuer || decoded.TokenEndpoint != meta.TokenEndpoint {
		t.Fatalf("decoded metadata mismatch: %+v", decoded)
	}

	// Conditional GET with matching ETag returns 304 Not Modified.
	req304 := httptest.NewRequest(http.MethodGet, identity.WellKnownOAuthPath, nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("conditional GET status = %d, want 304", rec304.Code)
	}
	if rec304.Body.Len() != 0 {
		t.Fatalf("expected empty 304 body, got %d bytes", rec304.Body.Len())
	}

	// HEAD returns 200 with empty body.
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, identity.WellKnownOAuthPath, nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d bodyLen=%d, want 200/0", recHead.Code, recHead.Body.Len())
	}
}

func TestMetadataFetcherSSRFRedirectsBodyCapAndIssuerMismatch(t *testing.T) {
	t.Parallel()

	t.Run("SSRF private IP blocked even with custom http.Client", func(t *testing.T) {
		t.Parallel()
		customClient := &http.Client{Transport: &http.Transport{}}
		fetcher := identity.NewMetadataFetcher(identity.WithHTTPClient(customClient))
		for _, target := range []string{
			"https://10.0.0.1",
			"https://192.168.1.10",
			"https://169.254.169.254",
			"https://127.0.0.1",
		} {
			_, err := fetcher.Fetch(t.Context(), target)
			if !errors.Is(err, discovery.ErrSSRFBlocked) {
				t.Fatalf("Fetch(%q) err = %v, want discovery.ErrSSRFBlocked", target, err)
			}
		}
	})

	t.Run("plain HTTP rejected without AllowInsecureLoopback", func(t *testing.T) {
		t.Parallel()
		fetcher := identity.NewMetadataFetcher()
		_, err := fetcher.Fetch(t.Context(), "http://127.0.0.1:8080")
		if !errors.Is(err, discovery.ErrInsecureScheme) {
			t.Fatalf("Fetch(http://127.0.0.1) err = %v, want discovery.ErrInsecureScheme", err)
		}
	})

	t.Run("redirects blocked", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example/.well-known/oauth-authorization-server", http.StatusFound)
		}))
		fetcher := identity.NewMetadataFetcher(identity.WithHTTPClient(srv.Client()))
		_, err := fetcher.Fetch(t.Context(), "https://auth.example")
		if !errors.Is(err, discovery.ErrRedirectBlocked) {
			t.Fatalf("Fetch(redirect) err = %v, want discovery.ErrRedirectBlocked", err)
		}
	})

	t.Run("response exceeding maxBodyBytes rejected", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("a"), 2048))
		}))
		fetcher := identity.NewMetadataFetcher(
			identity.WithHTTPClient(srv.Client()),
			identity.WithMaxBodyBytes(1024),
		)
		_, err := fetcher.Fetch(t.Context(), "https://auth.example")
		if !errors.Is(err, discovery.ErrResponseTooLarge) {
			t.Fatalf("Fetch(oversized) err = %v, want discovery.ErrResponseTooLarge", err)
		}
	})

	t.Run("RFC 8414 issuer mismatch rejected", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTestServer(t, identity.NewMetadataHandler(identity.AuthorizationServerMetadata{
			Issuer:        "https://evil.example/tenant1",
			TokenEndpoint: "https://evil.example/oauth/token",
		}))
		fetcher := identity.NewMetadataFetcher(identity.WithHTTPClient(srv.Client()))
		_, err := fetcher.Fetch(t.Context(), "https://auth.example/tenant1")
		if !errors.Is(err, identity.ErrOAuthMetadata) {
			t.Fatalf("Fetch(issuer mismatch) err = %v, want ErrOAuthMetadata", err)
		}
	})

	t.Run("path-aware issuer fetched at inserted well-known path", func(t *testing.T) {
		t.Parallel()
		var gotPath string
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			identity.NewMetadataHandler(identity.AuthorizationServerMetadata{
				Issuer:                "https://auth.example/tenant1",
				AuthorizationEndpoint: "https://auth.example/tenant1/authorize",
				TokenEndpoint:         "https://auth.example/tenant1/token",
			}).ServeHTTP(w, r)
		}))
		fetcher := identity.NewMetadataFetcher(identity.WithHTTPClient(srv.Client()))
		meta, err := fetcher.Fetch(t.Context(), "https://auth.example/tenant1")
		if err != nil {
			t.Fatalf("Fetch(path issuer) err: %v", err)
		}
		if gotPath != "/.well-known/oauth-authorization-server/tenant1" {
			t.Fatalf("requested path = %q, want /.well-known/oauth-authorization-server/tenant1", gotPath)
		}
		if meta.Issuer != "https://auth.example/tenant1" {
			t.Fatalf("meta.Issuer = %q, want https://auth.example/tenant1", meta.Issuer)
		}
	})
}

func TestMetadataFetcherCacheETag304AndLRUEvictionSynctest(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var hits atomic.Int64
		var revals atomic.Int64

		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			issuer := "https://" + r.Host
			if rest := strings.TrimPrefix(r.URL.Path, identity.WellKnownOAuthPath); rest != "" {
				issuer += rest
			}
			etag := `"` + issuer + `-v1"`
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "max-age=30")
			w.Header().Set("ETag", etag)
			if r.Header.Get("If-None-Match") == etag {
				revals.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			hits.Add(1)
			_ = json.NewEncoder(w).Encode(identity.AuthorizationServerMetadata{
				Issuer:        issuer,
				TokenEndpoint: issuer + "/token",
			})
		}))

		var events []telemetry.DiscoveryEvent
		var evMu sync.Mutex
		hook := &captureDiscoveryHook{
			onDisc: func(ev telemetry.DiscoveryEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		}

		fetcher := identity.NewMetadataFetcher(
			identity.WithHTTPClient(srv.Client()),
			identity.WithCacheMaxEntries(2),
			identity.WithCacheDefaultTTL(30*time.Second),
			identity.WithTelemetryHook(hook),
		)

		// 1. Initial fetch -> network miss.
		m1, err := fetcher.Fetch(t.Context(), "https://auth1.example")
		if err != nil {
			t.Fatalf("Fetch(1): %v", err)
		}
		if m1.TokenEndpoint != "https://auth1.example/token" || hits.Load() != 1 {
			t.Fatalf("unexpected first fetch: %+v hits=%d", m1, hits.Load())
		}

		// 2. Immediate repeat -> cache hit (no extra network call).
		if _, err := fetcher.Fetch(t.Context(), "https://auth1.example"); err != nil {
			t.Fatalf("Fetch(cached): %v", err)
		}
		if hits.Load() != 1 || revals.Load() != 0 {
			t.Fatalf("expected cache hit; hits=%d revals=%d", hits.Load(), revals.Load())
		}

		// 3. Advance fake clock past max-age=30s -> ETag 304 revalidation.
		time.Sleep(31 * time.Second)
		if _, err := fetcher.Fetch(t.Context(), "https://auth1.example"); err != nil {
			t.Fatalf("Fetch(reval): %v", err)
		}
		if revals.Load() != 1 || hits.Load() != 1 {
			t.Fatalf("expected 304 revalidation; hits=%d revals=%d", hits.Load(), revals.Load())
		}

		// 4. LRU eviction with CacheMaxEntries=2: add auth2 and auth3 -> auth1 evicted.
		if _, err := fetcher.Fetch(t.Context(), "https://auth2.example"); err != nil {
			t.Fatalf("Fetch(auth2): %v", err)
		}
		if _, err := fetcher.Fetch(t.Context(), "https://auth3.example"); err != nil {
			t.Fatalf("Fetch(auth3): %v", err)
		}
		if fetcher.CacheLen() != 2 {
			t.Fatalf("CacheLen() = %d, want 2", fetcher.CacheLen())
		}

		// Fetching auth1 again must miss (not 304) because auth1 was evicted.
		beforeHits := hits.Load()
		if _, err := fetcher.Fetch(t.Context(), "https://auth1.example"); err != nil {
			t.Fatalf("Fetch(auth1 after eviction): %v", err)
		}
		if hits.Load() != beforeHits+1 {
			t.Fatalf("expected full refetch after LRU eviction; hits=%d, want %d", hits.Load(), beforeHits+1)
		}

		evMu.Lock()
		defer evMu.Unlock()
		if len(events) < 3 {
			t.Fatalf("expected telemetry events, got %d", len(events))
		}
		if events[0].CacheOutcome != telemetry.CacheOutcomeMiss ||
			events[1].CacheOutcome != telemetry.CacheOutcomeHit ||
			events[2].CacheOutcome != telemetry.CacheOutcomeRevalidated {
			t.Fatalf("unexpected cache outcomes: %s, %s, %s",
				events[0].CacheOutcome, events[1].CacheOutcome, events[2].CacheOutcome)
		}
	})
}

func TestPKCEAndBuildAuthorizationURL(t *testing.T) {
	t.Parallel()

	// Official RFC 7636 Appendix B test vector.
	const rfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	gotChallenge, err := identity.PKCEChallengeS256(rfcVerifier)
	if err != nil {
		t.Fatalf("PKCEChallengeS256(RFC vector): %v", err)
	}
	if gotChallenge != rfcChallenge {
		t.Fatalf("PKCEChallengeS256 = %q, want %q", gotChallenge, rfcChallenge)
	}

	v1, c1, err := identity.GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE(): %v", err)
	}
	if len(v1) < 43 || len(v1) > 128 {
		t.Fatalf("verifier len = %d, want 43..128", len(v1))
	}
	c1Again, err := identity.PKCEChallengeS256(v1)
	if err != nil || c1Again != c1 {
		t.Fatalf("PKCE challenge not deterministic: %q vs %q (err=%v)", c1Again, c1, err)
	}

	meta := &identity.AuthorizationServerMetadata{
		Issuer:                        "https://auth.example",
		AuthorizationEndpoint:         "https://auth.example/oauth/authorize",
		CodeChallengeMethodsSupported: []string{identity.CodeChallengeMethodS256},
	}

	authURLStr, err := identity.BuildAuthorizationURL(meta, identity.AuthorizationRequest{
		ClientID:      "agent_client_1",
		RedirectURI:   "https://agent.example/oauth/callback",
		Scopes:        []string{identity.ScopeCheckoutManage, identity.ScopeOrderRead},
		State:         "state_xyz_123",
		CodeChallenge: c1,
		Nonce:         "nonce_1",
		ExtraParams:   map[string]string{"resource": "https://merchant.example"},
	})
	if err != nil {
		t.Fatalf("BuildAuthorizationURL: %v", err)
	}
	parsed, err := url.Parse(authURLStr)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	q := parsed.Query()
	if q.Get("response_type") != "code" ||
		q.Get("client_id") != "agent_client_1" ||
		q.Get("redirect_uri") != "https://agent.example/oauth/callback" ||
		q.Get("scope") != identity.ScopeCheckoutManage+" "+identity.ScopeOrderRead ||
		q.Get("state") != "state_xyz_123" ||
		q.Get("code_challenge") != c1 ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("nonce") != "nonce_1" ||
		q.Get("resource") != "https://merchant.example" {
		t.Fatalf("unexpected authorization URL query: %v", q)
	}

	// Reject plain PKCE method.
	if _, err := identity.BuildAuthorizationURL(meta, identity.AuthorizationRequest{
		ClientID:            "agent_client_1",
		RedirectURI:         "https://agent.example/oauth/callback",
		Scopes:              []string{identity.ScopeCheckoutManage},
		State:               "s1",
		CodeChallenge:       c1,
		CodeChallengeMethod: "plain",
	}); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("expected ErrOAuthRequest for plain PKCE, got %v", err)
	}

	// Reject reserved extra param override.
	if _, err := identity.BuildAuthorizationURL(meta, identity.AuthorizationRequest{
		ClientID:      "agent_client_1",
		RedirectURI:   "https://agent.example/oauth/callback",
		Scopes:        []string{identity.ScopeCheckoutManage},
		State:         "s1",
		CodeChallenge: c1,
		ExtraParams:   map[string]string{"client_id": "spoofed"},
	}); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("expected ErrOAuthRequest for reserved ExtraParams override, got %v", err)
	}
}

func TestOAuthClientFlowsExchangeRefreshRevokeRegisterAndIDPChain(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	cachedSigner, err := vdc.NewCachedPublicKeySigner(privKey)
	if err != nil {
		t.Fatalf("NewCachedPublicKeySigner: %v", err)
	}

	verifier, _, err := identity.GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}

	const (
		clientID     = "agent_client_01"
		clientSecret = "super_secret_oauth_value_999"
		authCode     = "auth_code_secret_123"
		refreshTok   = "refresh_token_secret_456"
		idpAssertion = "idp_jwt_assertion_secret_789"
	)

	var (
		gotBasicAuth   string
		gotForm        url.Values
		gotRegBody     map[string]any
		gotRegAuth     string
		gotRevokeToken string
		gotRevokeHint  string
	)

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			gotBasicAuth = r.Header.Get("Authorization")
			gotForm = r.PostForm
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at_issued_01",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": refreshTok,
				"scope":         identity.ScopeCheckoutManage + " " + identity.ScopeOrderRead,
			})
		case "/oauth/revoke":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			gotRevokeToken = r.PostForm.Get("token")
			gotRevokeHint = r.PostForm.Get("token_type_hint")
			w.WriteHeader(http.StatusOK)
		case "/oauth/register":
			gotRegAuth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&gotRegBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":                 "dyn_client_42",
				"client_secret":             "dyn_secret_do_not_log",
				"registration_access_token": "reg_tok_do_not_log",
				"redirect_uris":             []string{"https://agent.example/cb"},
			})
		default:
			http.NotFound(w, r)
		}
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:               "https://auth.example",
		TokenEndpoint:        "https://auth.example/oauth/token",
		RevocationEndpoint:   "https://auth.example/oauth/revoke",
		RegistrationEndpoint: "https://auth.example/oauth/register",
	}

	client := identity.NewClient(
		identity.WithClientHTTPClient(srv.Client()),
		identity.WithClientClock(func() time.Time { return fixedNow }),
	)

	// 1. ExchangeCode with client_secret_basic.
	tokResp, err := client.ExchangeCode(t.Context(), meta, identity.TokenExchangeRequest{
		ClientAuth: identity.ClientAuth{
			Method:       identity.AuthMethodClientSecretBasic,
			ClientID:     clientID,
			ClientSecret: clientSecret,
		},
		Code:         authCode,
		RedirectURI:  "https://agent.example/cb",
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("ExchangeCode(client_secret_basic): %v", err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID)+":"+url.QueryEscape(clientSecret)))
	if gotBasicAuth != wantBasic {
		t.Fatalf("Authorization = %q, want %q", gotBasicAuth, wantBasic)
	}
	if gotForm.Get("grant_type") != identity.GrantTypeAuthorizationCode ||
		gotForm.Get("code") != authCode ||
		gotForm.Get("code_verifier") != verifier {
		t.Fatalf("unexpected exchange form: %v", gotForm)
	}
	if tokResp.AccessToken != "at_issued_01" || !tokResp.ExpiresAt().Equal(fixedNow.Add(time.Hour)) {
		t.Fatalf("unexpected TokenResponse: %+v", tokResp)
	}
	if strings.Contains(tokResp.String(), "at_issued_01") || strings.Contains(tokResp.String(), refreshTok) {
		t.Fatalf("TokenResponse.String() leaked token material: %q", tokResp.String())
	}

	// 2. ExchangeCode with private_key_jwt (verify ES256 signature and RFC 7523 claims).
	_, err = client.ExchangeCode(t.Context(), meta, identity.TokenExchangeRequest{
		ClientAuth: identity.ClientAuth{
			Method:   identity.AuthMethodPrivateKeyJWT,
			ClientID: clientID,
			Signer:   cachedSigner,
			KeyID:    "agent-k1",
		},
		Code:         authCode,
		RedirectURI:  "https://agent.example/cb",
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("ExchangeCode(private_key_jwt): %v", err)
	}
	if gotBasicAuth != "" {
		t.Fatalf("expected empty Authorization header for private_key_jwt, got %q", gotBasicAuth)
	}
	if gotForm.Get("client_assertion_type") != identity.ClientAssertionTypeJWT {
		t.Fatalf("client_assertion_type = %q, want %q", gotForm.Get("client_assertion_type"), identity.ClientAssertionTypeJWT)
	}
	parsedJWT, err := vdc.VerifyJWS(&privKey.PublicKey, gotForm.Get("client_assertion"), vdc.JWSVerifyOptions{
		AllowedAlgs: []string{vdc.AlgES256},
		ExpectedTyp: "JWT",
	})
	if err != nil {
		t.Fatalf("VerifyJWS(client_assertion): %v", err)
	}
	if parsedJWT.Header.Kid != "agent-k1" {
		t.Fatalf("JWT kid = %q, want agent-k1", parsedJWT.Header.Kid)
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Jti string `json:"jti"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(parsedJWT.Payload, &claims); err != nil {
		t.Fatalf("decoding assertion claims: %v", err)
	}
	if claims.Iss != clientID || claims.Sub != clientID || claims.Aud != meta.TokenEndpoint ||
		claims.Jti == "" || claims.Iat != fixedNow.Unix() || claims.Exp != fixedNow.Add(60*time.Second).Unix() {
		t.Fatalf("unexpected private_key_jwt claims: %+v", claims)
	}

	// 3. RefreshToken.
	refreshed, err := client.RefreshToken(t.Context(), meta, identity.RefreshRequest{
		ClientAuth: identity.ClientAuth{
			ClientID: clientID,
			Signer:   cachedSigner,
			KeyID:    "agent-k1",
		},
		RefreshToken: refreshTok,
		Scopes:       []string{identity.ScopeCheckoutManage},
	})
	if err != nil {
		t.Fatalf("RefreshToken: %v", err)
	}
	if gotForm.Get("grant_type") != identity.GrantTypeRefreshToken || gotForm.Get("refresh_token") != refreshTok {
		t.Fatalf("unexpected refresh form: %v", gotForm)
	}
	if len(refreshed.Scopes()) != 2 {
		t.Fatalf("refreshed.Scopes() = %v, want 2 scopes", refreshed.Scopes())
	}

	// 4. RevokeToken (RFC 7009).
	if err := client.RevokeToken(t.Context(), meta, identity.RevocationRequest{
		ClientAuth: identity.ClientAuth{
			ClientID:     clientID,
			ClientSecret: clientSecret,
		},
		Token:         "at_issued_01",
		TokenTypeHint: "access_token",
	}); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if gotRevokeToken != "at_issued_01" || gotRevokeHint != "access_token" {
		t.Fatalf("revoke form mismatch: token=%q hint=%q", gotRevokeToken, gotRevokeHint)
	}

	// 5. RegisterClient (RFC 7591).
	regResp, err := client.RegisterClient(t.Context(), meta, identity.DynamicClientRegistrationRequest{
		InitialAccessToken:      "initial_reg_tok",
		ClientName:              "Test Shopping Agent",
		RedirectURIs:            []string{"https://agent.example/cb"},
		TokenEndpointAuthMethod: identity.AuthMethodPrivateKeyJWT,
		JWKSURI:                 "https://agent.example/.well-known/jwks.json",
	})
	if err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if gotRegAuth != "Bearer initial_reg_tok" || regResp.ClientID != "dyn_client_42" {
		t.Fatalf("unexpected registration result: auth=%q resp=%+v", gotRegAuth, regResp)
	}
	if strings.Contains(regResp.String(), "dyn_secret_do_not_log") || strings.Contains(regResp.String(), "reg_tok_do_not_log") {
		t.Fatalf("DynamicClientRegistrationResponse.String() leaked secrets: %q", regResp.String())
	}

	// 6. ExchangeIDPAssertion (UCP Accelerated IdP Chaining with schema.IdentityLinkingConfig).
	capEntry := schema.CapabilityEntry{
		Version: schema.SpecVersion,
		Config: json.RawMessage(`{
			"authorization_server": "https://auth.example",
			"providers": [{"issuer": "https://idp.trusted.example", "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"]}]
		}`),
	}
	parsedCfg, err := schema.ParseIdentityLinkingConfig(capEntry)
	if err != nil {
		t.Fatalf("ParseIdentityLinkingConfig: %v", err)
	}
	if _, err := client.ExchangeIDPAssertion(t.Context(), meta, identity.IDPChainRequest{
		ClientAuth: identity.ClientAuth{
			ClientID: clientID,
			Signer:   cachedSigner,
			KeyID:    "agent-k1",
		},
		Assertion:        idpAssertion,
		ProviderIssuer:   "https://idp.trusted.example",
		TrustedProviders: parsedCfg.Providers,
		Scopes:           []string{identity.ScopeCheckoutManage},
	}); err != nil {
		t.Fatalf("ExchangeIDPAssertion(trusted): %v", err)
	}
	if gotForm.Get("grant_type") != identity.GrantTypeJWTBearer || gotForm.Get("assertion") != idpAssertion {
		t.Fatalf("unexpected IDP chain form: %v", gotForm)
	}

	// Untrusted provider issuer must be rejected before calling token endpoint.
	if _, err := client.ExchangeIDPAssertion(t.Context(), meta, identity.IDPChainRequest{
		ClientAuth: identity.ClientAuth{
			ClientID: clientID,
			Signer:   cachedSigner,
		},
		Assertion:        idpAssertion,
		ProviderIssuer:   "https://idp.untrusted.example",
		TrustedProviders: parsedCfg.Providers,
	}); !errors.Is(err, identity.ErrOAuthRequest) {
		t.Fatalf("ExchangeIDPAssertion(untrusted) err = %v, want ErrOAuthRequest", err)
	}
}

func TestOAuthErrorsNeverLeakSecretsOrPII(t *testing.T) {
	t.Parallel()

	const (
		secretVal = "client_secret_DO_NOT_LEAK_777"
		codeVal   = "auth_code_DO_NOT_LEAK_888"
		bearerVal = "bearer_token_DO_NOT_LEAK_999"
	)

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":             "invalid_grant",
			"error_description": "rejected code=" + codeVal + " secret=" + secretVal + " Authorization: Bearer " + bearerVal + " for alice@example.com",
		})
	}))

	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.example",
		TokenEndpoint: "https://auth.example/oauth/token",
	}
	client := identity.NewClient(identity.WithClientHTTPClient(srv.Client()))
	_, err := client.ExchangeCode(t.Context(), meta, identity.TokenExchangeRequest{
		ClientAuth: identity.ClientAuth{
			ClientID:     "agent_1",
			ClientSecret: secretVal,
		},
		Code:        codeVal,
		RedirectURI: "https://agent.example/cb",
	})
	if !errors.Is(err, identity.ErrOAuthError) {
		t.Fatalf("expected ErrOAuthError, got %v", err)
	}
	msg := err.Error()
	for _, forbidden := range []string{secretVal, codeVal, bearerVal, "alice@example.com"} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("OAuth error leaked sensitive value %q: %s", forbidden, msg)
		}
	}
}

func TestBearerHeaderParsingAndScopes(t *testing.T) {
	t.Parallel()

	// Valid Bearer header (case-insensitive scheme).
	h := http.Header{"Authorization": []string{"bearer tok_abc.123-xyz"}}
	tok, present, err := identity.ExtractBearerToken(h)
	if err != nil || !present || tok != "tok_abc.123-xyz" {
		t.Fatalf("ExtractBearerToken = (%q, %v, %v), want (tok_abc.123-xyz, true, nil)", tok, present, err)
	}

	// Non-Bearer scheme treated as absent.
	tok, present, err = identity.ExtractBearerToken(http.Header{"Authorization": []string{"Basic dXNlcjpwYXNz"}})
	if err != nil || present || tok != "" {
		t.Fatalf("ExtractBearerToken(Basic) = (%q, %v, %v), want (\"\", false, nil)", tok, present, err)
	}

	// Malformed Bearer header rejected.
	for _, bad := range []string{"Bearer", "Bearer ", "Bearer has space"} {
		if _, _, err := identity.ExtractBearerToken(http.Header{"Authorization": []string{bad}}); !errors.Is(err, identity.ErrInvalidToken) {
			t.Fatalf("ExtractBearerToken(%q) err = %v, want ErrInvalidToken", bad, err)
		}
	}

	// Operation scope mapping & checking.
	if got := identity.RequiredScopesForOperation("get_order"); len(got) != 1 || got[0] != identity.ScopeOrderRead {
		t.Fatalf("RequiredScopesForOperation(get_order) = %v", got)
	}
	if got := identity.RequiredScopesForOperation("cancel_order"); len(got) != 1 || got[0] != identity.ScopeOrderManage {
		t.Fatalf("RequiredScopesForOperation(cancel_order) = %v", got)
	}
	if got := identity.RequiredScopesForOperation("ask"); len(got) != 1 || got[0] != identity.ScopeAskRead {
		t.Fatalf("RequiredScopesForOperation(ask) = %v", got)
	}

	id := &identity.LinkedIdentity{
		Subject: "usr_1",
		Scopes:  []string{identity.ScopeOrderRead},
	}
	if err := identity.CheckOperationScopes(id, "get_order"); err != nil {
		t.Fatalf("CheckOperationScopes(get_order) unexpected err: %v", err)
	}
	err = identity.CheckOperationScopes(id, "create_checkout")
	if !errors.Is(err, identity.ErrInsufficientScope) {
		t.Fatalf("CheckOperationScopes(create_checkout) err = %v, want ErrInsufficientScope", err)
	}
	if hdr := identity.FormatWWWAuthenticate(err); !strings.Contains(hdr, `error="insufficient_scope"`) || !strings.Contains(hdr, identity.ScopeCheckoutManage) {
		t.Fatalf("FormatWWWAuthenticate = %q", hdr)
	}
}

type captureDiscoveryHook struct {
	telemetry.NopHook
	onDisc func(telemetry.DiscoveryEvent)
}

func (h *captureDiscoveryHook) OnDiscovery(_ context.Context, ev telemetry.DiscoveryEvent) {
	if h.onDisc != nil {
		h.onDisc(ev)
	}
}
