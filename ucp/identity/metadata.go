package identity

import (
	"cmp"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

const (
	// DefaultMaxBodyBytes caps fetched OAuth metadata and token responses at 1 MiB.
	DefaultMaxBodyBytes int64 = discovery.DefaultMaxBodyBytes
	// DefaultRequestTimeout caps outbound OAuth requests without a caller deadline.
	DefaultRequestTimeout = discovery.DefaultRequestTimeout
	// DefaultMaxConcurrentFetches caps concurrent outbound metadata fetches.
	DefaultMaxConcurrentFetches = discovery.DefaultMaxConcurrentFetches
	// DefaultCacheMaxEntries caps entries in the bounded LRU metadata cache.
	DefaultCacheMaxEntries = discovery.DefaultCacheMaxEntries
	// DefaultCacheTTL is the fallback TTL when Cache-Control omits max-age.
	DefaultCacheTTL = discovery.DefaultCacheTTL
	// DefaultCacheMaxTTL is the upper bound on cached metadata TTLs.
	DefaultCacheMaxTTL = discovery.DefaultCacheMaxTTL
	// DefaultNegativeCacheMaxEntries caps entries in the negative-cache ring buffer.
	DefaultNegativeCacheMaxEntries = discovery.DefaultNegativeCacheMaxEntries
	// DefaultNegativeCacheTTL is the default TTL for cached metadata errors.
	DefaultNegativeCacheTTL = discovery.DefaultNegativeCacheTTL

	maxDurationSeconds = math.MaxInt64 / int64(time.Second)
)

// AuthorizationServerMetadata models RFC 8414 OAuth 2.0 Authorization Server
// Metadata used by UCP Identity Linking (dev.ucp.common.identity_linking).
type AuthorizationServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint,omitzero"`
	TokenEndpoint                     string   `json:"token_endpoint,omitzero"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitzero"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitzero"`
	JWKSURI                           string   `json:"jwks_uri,omitzero"`
	ScopesSupported                   []string `json:"scopes_supported,omitzero"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitzero"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitzero"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitzero"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitzero"`
}

// Clone returns a deep copy of m safe for independent mutation.
func (m *AuthorizationServerMetadata) Clone() *AuthorizationServerMetadata {
	if m == nil {
		return nil
	}
	cp := *m
	cp.ScopesSupported = slices.Clone(m.ScopesSupported)
	cp.ResponseTypesSupported = slices.Clone(m.ResponseTypesSupported)
	cp.GrantTypesSupported = slices.Clone(m.GrantTypesSupported)
	cp.TokenEndpointAuthMethodsSupported = slices.Clone(m.TokenEndpointAuthMethodsSupported)
	cp.CodeChallengeMethodsSupported = slices.Clone(m.CodeChallengeMethodsSupported)
	return &cp
}

// Validate checks that m contains valid HTTPS issuer and endpoint URLs without
// userinfo or fragments.
func (m *AuthorizationServerMetadata) Validate() error {
	return m.ValidateWithOptions(discovery.URLValidationOptions{})
}

// ValidateWithOptions checks that m contains valid issuer and endpoint URLs
// under opts without userinfo or fragments.
func (m *AuthorizationServerMetadata) ValidateWithOptions(opts discovery.URLValidationOptions) error {
	if m == nil {
		return fmt.Errorf("%w: nil metadata", ErrOAuthMetadata)
	}
	if _, err := validateIssuerURL(m.Issuer, opts); err != nil {
		return fmt.Errorf("%w: issuer: %w", ErrOAuthMetadata, err)
	}
	for _, ep := range []struct {
		name string
		raw  string
	}{
		{"authorization_endpoint", m.AuthorizationEndpoint},
		{"token_endpoint", m.TokenEndpoint},
		{"revocation_endpoint", m.RevocationEndpoint},
		{"registration_endpoint", m.RegistrationEndpoint},
		{"jwks_uri", m.JWKSURI},
	} {
		if ep.raw == "" {
			continue
		}
		if _, err := validateOAuthEndpointURL(ep.raw, opts); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrOAuthMetadata, ep.name, err)
		}
	}
	return nil
}

// MetadataURL constructs the RFC 8414 Section 3 well-known metadata URL for an
// HTTPS issuer URL. For path-bearing issuers (for example,
// https://auth.example/tenant1), "/.well-known/oauth-authorization-server" is
// inserted between the host and path components.
func MetadataURL(issuerURL string) (*url.URL, error) {
	return MetadataURLWithOptions(issuerURL, discovery.URLValidationOptions{})
}

// MetadataURLWithOptions constructs the RFC 8414 Section 3 well-known metadata
// URL for issuerURL using opts.
func MetadataURLWithOptions(issuerURL string, opts discovery.URLValidationOptions) (*url.URL, error) {
	u, err := validateIssuerURL(issuerURL, opts)
	if err != nil {
		return nil, err
	}
	trimmedPath := strings.TrimSuffix(u.Path, "/")
	if trimmedPath == "" {
		u.Path = WellKnownOAuthPath
	} else {
		if !strings.HasPrefix(trimmedPath, "/") {
			trimmedPath = "/" + trimmedPath
		}
		u.Path = WellKnownOAuthPath + trimmedPath
	}
	u.RawPath = ""
	return u, nil
}

func validateIssuerURL(raw string, opts discovery.URLValidationOptions) (*url.URL, error) {
	u, err := discovery.ValidateURLWithOptions(raw, opts)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, discovery.ErrQueryOrFragmentDisallowed
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2e") || strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") ||
		strings.Contains(u.Path, "\\") || strings.Contains(u.Path, "//") {
		return nil, fmt.Errorf("%w: disallowed path segment in issuer URL", discovery.ErrInvalidURL)
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, fmt.Errorf("%w: dot-segment disallowed in issuer URL", discovery.ErrInvalidURL)
		}
	}
	return u, nil
}

func validateOAuthEndpointURL(raw string, opts discovery.URLValidationOptions) (*url.URL, error) {
	u, err := discovery.ValidateURLWithOptions(raw, opts)
	if err != nil {
		return nil, err
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, discovery.ErrQueryOrFragmentDisallowed
	}
	return u, nil
}

func canonicalIssuerForMatch(raw string, opts discovery.URLValidationOptions) (string, error) {
	u, err := validateIssuerURL(raw, opts)
	if err != nil {
		return "", err
	}
	if u.Path == "/" {
		u.Path = ""
	}
	u.RawPath = ""
	return u.String(), nil
}

// FetcherOption configures a [MetadataFetcher].
type FetcherOption func(*MetadataFetcher)

// WithAllowPrivateNetworks permits loopback and private network targets (for local testing).
func WithAllowPrivateNetworks(allow bool) FetcherOption {
	return func(f *MetadataFetcher) { f.allowPrivate = allow }
}

// WithAllowInsecureLoopback permits plain HTTP metadata discovery strictly on
// localhost, 127.0.0.1, and [::1] while keeping RFC 1918 and other private
// ranges blocked unless [WithAllowPrivateNetworks](true) is also set.
func WithAllowInsecureLoopback(allow bool) FetcherOption {
	return func(f *MetadataFetcher) { f.allowInsecureLoopback = allow }
}

// WithMaxBodyBytes sets the maximum RFC 8414 metadata response size in bytes.
func WithMaxBodyBytes(n int64) FetcherOption {
	return func(f *MetadataFetcher) {
		if n > 0 {
			f.maxBodyBytes = n
		}
	}
}

// WithRequestTimeout sets the fallback per-request deadline when ctx has no deadline.
func WithRequestTimeout(d time.Duration) FetcherOption {
	return func(f *MetadataFetcher) {
		if d > 0 {
			f.requestTimeout = d
		}
	}
}

// WithMaxConcurrentFetches caps concurrent outbound metadata fetches (default 64).
func WithMaxConcurrentFetches(n int) FetcherOption {
	return func(f *MetadataFetcher) {
		if n > 0 {
			f.maxConcurrentFetches = n
		}
	}
}

// WithCacheMaxEntries sets the bounded LRU entry limit (default 256).
func WithCacheMaxEntries(n int) FetcherOption {
	return func(f *MetadataFetcher) {
		if n > 0 {
			f.cacheMaxEntries = n
		}
	}
}

// WithCacheDefaultTTL sets the fallback TTL when Cache-Control omits max-age (default 5m).
func WithCacheDefaultTTL(d time.Duration) FetcherOption {
	return func(f *MetadataFetcher) {
		if d > 0 {
			f.cacheDefaultTTL = d
		}
	}
}

// WithCacheMaxTTL sets the upper bound on cached metadata TTLs (default 24h).
func WithCacheMaxTTL(d time.Duration) FetcherOption {
	return func(f *MetadataFetcher) {
		if d > 0 {
			f.cacheMaxTTL = d
		}
	}
}

// WithNegativeCache configures the isolated negative-cache ring buffer.
// Passing maxEntries <= 0 disables negative caching.
func WithNegativeCache(maxEntries int, ttl time.Duration) FetcherOption {
	return func(f *MetadataFetcher) {
		if maxEntries <= 0 {
			f.disableNegCache = true
			return
		}
		f.disableNegCache = false
		f.negCacheMaxEntries = maxEntries
		if ttl > 0 {
			f.negCacheTTL = ttl
		}
	}
}

// WithDisableCache disables metadata caching on the [MetadataFetcher].
func WithDisableCache() FetcherOption {
	return func(f *MetadataFetcher) { f.disableCache = true }
}

// WithClock overrides the clock used for cache TTL expiration and telemetry timing.
func WithClock(clock func() time.Time) FetcherOption {
	return func(f *MetadataFetcher) {
		if clock != nil {
			f.clock = clock
		}
	}
}

// WithHTTPClient injects a custom *http.Client (redirects remain blocked and
// SSRF dial controls still apply unless [WithAllowPrivateNetworks](true) is set).
func WithHTTPClient(client *http.Client) FetcherOption {
	return func(f *MetadataFetcher) { f.customClient = client }
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive metadata discovery events.
func WithTelemetryHook(hook telemetry.Hook) FetcherOption {
	return func(f *MetadataFetcher) { f.hook = telemetry.Safe(hook) }
}

type inflightMetaFetch struct {
	done       chan struct{}
	meta       *AuthorizationServerMetadata
	statusCode int
	reval      bool
	err        error
}

// MetadataFetcher fetches, validates, and caches RFC 8414 OAuth 2.0
// Authorization Server Metadata with SSRF dial controls, redirect blocking,
// bounded response reading, ETag/TTL LRU caching, and singleflight coalescing.
type MetadataFetcher struct {
	allowPrivate          bool
	allowInsecureLoopback bool
	maxBodyBytes          int64
	requestTimeout        time.Duration
	maxConcurrentFetches  int
	cacheMaxEntries       int
	cacheDefaultTTL       time.Duration
	cacheMaxTTL           time.Duration
	disableCache          bool
	negCacheMaxEntries    int
	negCacheTTL           time.Duration
	disableNegCache       bool
	clock                 func() time.Time
	customClient          *http.Client
	client                *http.Client
	cache                 *metadataCache
	negCache              *negativeCache
	sem                   chan struct{}
	hook                  telemetry.Hook

	inflightMu sync.Mutex
	inflight   map[string]*inflightMetaFetch
}

// NewMetadataFetcher constructs an SSRF-hardened RFC 8414 metadata fetcher.
func NewMetadataFetcher(opts ...FetcherOption) *MetadataFetcher {
	f := &MetadataFetcher{
		maxBodyBytes:         DefaultMaxBodyBytes,
		requestTimeout:       DefaultRequestTimeout,
		maxConcurrentFetches: DefaultMaxConcurrentFetches,
		cacheMaxEntries:      DefaultCacheMaxEntries,
		cacheDefaultTTL:      DefaultCacheTTL,
		cacheMaxTTL:          DefaultCacheMaxTTL,
		negCacheMaxEntries:   DefaultNegativeCacheMaxEntries,
		negCacheTTL:          DefaultNegativeCacheTTL,
		clock:                time.Now,
		hook:                 telemetry.Nop(),
		inflight:             make(map[string]*inflightMetaFetch),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	if !f.disableCache {
		effectiveDefaultTTL := f.cacheDefaultTTL
		if f.cacheMaxTTL > 0 && effectiveDefaultTTL > f.cacheMaxTTL {
			effectiveDefaultTTL = f.cacheMaxTTL
		}
		f.cache = newMetadataCache(f.cacheMaxEntries, effectiveDefaultTTL, f.clock)
		if !f.disableNegCache && f.negCacheMaxEntries > 0 && f.negCacheTTL > 0 {
			f.negCache = newNegativeCache(f.negCacheMaxEntries, f.negCacheTTL, f.clock)
		}
	}
	if f.maxConcurrentFetches > 0 {
		f.sem = make(chan struct{}, f.maxConcurrentFetches)
	}
	f.client = buildSafeHTTPClient(f.customClient, f.allowPrivate, f.allowInsecureLoopback)
	return f
}

func (f *MetadataFetcher) urlValidationOpts() discovery.URLValidationOptions {
	return discovery.URLValidationOptions{AllowInsecureLoopback: f.allowInsecureLoopback}
}

// CacheLen returns the current number of cached metadata entries (0 when disabled).
func (f *MetadataFetcher) CacheLen() int {
	if f == nil || f.cache == nil {
		return 0
	}
	return f.cache.len()
}

// Fetch retrieves, validates, and optionally caches the RFC 8414 metadata for
// issuerURL, inserting "/.well-known/oauth-authorization-server" per RFC 8414 Section 3.
func (f *MetadataFetcher) Fetch(ctx context.Context, issuerURL string) (*AuthorizationServerMetadata, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil metadata fetcher", ErrOAuthMetadata)
	}
	start := f.clock()
	scrubbedIssuer := discovery.ScrubURLForTelemetry(issuerURL)
	spanCtx, endSpan := telemetry.StartDiscovery(ctx, f.hook, scrubbedIssuer)
	ev := telemetry.DiscoveryEvent{BaseURL: scrubbedIssuer}
	defer func() {
		ev.Duration = f.clock().Sub(start)
		if ev.CacheOutcome == "" {
			switch {
			case ev.Err != nil:
				ev.CacheOutcome = telemetry.CacheOutcomeError
			case ev.Revalidated:
				ev.CacheOutcome = telemetry.CacheOutcomeRevalidated
			case ev.CacheHit:
				ev.CacheOutcome = telemetry.CacheOutcomeHit
			default:
				ev.CacheOutcome = telemetry.CacheOutcomeMiss
			}
		}
		endSpan(ev)
	}()

	urlOpts := f.urlValidationOpts()
	expectedIssuer, err := canonicalIssuerForMatch(issuerURL, urlOpts)
	if err != nil {
		ev.Err = err
		return nil, err
	}
	endpointURL, err := MetadataURLWithOptions(issuerURL, urlOpts)
	if err != nil {
		ev.Err = err
		return nil, err
	}
	cacheKey := endpointURL.String()

	var staleETag string
	var staleMeta *AuthorizationServerMetadata
	if f.cache != nil {
		if ent, fresh, found := f.cache.get(cacheKey); found {
			if fresh {
				ev.CacheHit = true
				ev.StatusCode = http.StatusOK
				ev.CacheOutcome = telemetry.CacheOutcomeHit
				return ent.meta, nil
			}
			staleETag = ent.etag
			staleMeta = ent.meta
		}
	}

	if f.negCache != nil {
		if negStatus, hit, negErr := f.negCache.get(cacheKey); hit {
			ev.StatusCode = negStatus
			ev.Err = negErr
			ev.CacheOutcome = telemetry.CacheOutcomeNegativeHit
			return nil, negErr
		}
	}

	f.inflightMu.Lock()
	if call, exists := f.inflight[cacheKey]; exists {
		f.inflightMu.Unlock()
		select {
		case <-spanCtx.Done():
			ev.Err = spanCtx.Err()
			return nil, spanCtx.Err()
		case <-call.done:
			ev.StatusCode = call.statusCode
			ev.Revalidated = call.reval
			ev.CacheHit = call.reval
			ev.Err = call.err
			if call.err != nil {
				return nil, call.err
			}
			return call.meta.Clone(), nil
		}
	}
	call := &inflightMetaFetch{done: make(chan struct{})}
	f.inflight[cacheKey] = call
	f.inflightMu.Unlock()

	fetchCtx := context.WithoutCancel(spanCtx)
	if f.requestTimeout > 0 {
		var cancel context.CancelFunc
		fetchCtx, cancel = context.WithTimeout(fetchCtx, f.requestTimeout)
		go func() {
			defer cancel()
			defer func() {
				f.inflightMu.Lock()
				delete(f.inflight, cacheKey)
				f.inflightMu.Unlock()
				close(call.done)
			}()
			meta, statusCode, revalidated, err := f.fetchNetwork(fetchCtx, cacheKey, expectedIssuer, staleETag, staleMeta)
			call.meta = meta
			call.statusCode = statusCode
			call.reval = revalidated
			call.err = err
			if err != nil && f.negCache != nil && fetchCtx.Err() == nil {
				f.negCache.put(cacheKey, statusCode, err)
			}
		}()
	} else {
		go func() {
			defer func() {
				f.inflightMu.Lock()
				delete(f.inflight, cacheKey)
				f.inflightMu.Unlock()
				close(call.done)
			}()
			meta, statusCode, revalidated, err := f.fetchNetwork(fetchCtx, cacheKey, expectedIssuer, staleETag, staleMeta)
			call.meta = meta
			call.statusCode = statusCode
			call.reval = revalidated
			call.err = err
			if err != nil && f.negCache != nil && fetchCtx.Err() == nil {
				f.negCache.put(cacheKey, statusCode, err)
			}
		}()
	}

	select {
	case <-spanCtx.Done():
		ev.Err = spanCtx.Err()
		return nil, spanCtx.Err()
	case <-call.done:
		ev.StatusCode = call.statusCode
		ev.Revalidated = call.reval
		ev.CacheHit = call.reval
		ev.Err = call.err
		if call.err != nil {
			return nil, call.err
		}
		return call.meta.Clone(), nil
	}
}

func (f *MetadataFetcher) fetchNetwork(
	ctx context.Context,
	cacheKey string,
	expectedIssuer string,
	staleETag string,
	staleMeta *AuthorizationServerMetadata,
) (*AuthorizationServerMetadata, int, bool, error) {
	if f.sem != nil {
		select {
		case f.sem <- struct{}{}:
			defer func() { <-f.sem }()
		case <-ctx.Done():
			return nil, 0, false, ctx.Err()
		}
	}

	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && f.requestTimeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, f.requestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cacheKey, nil)
	if err != nil {
		return nil, 0, false, fmt.Errorf("%w: building request: %w", ErrOAuthMetadata, err)
	}
	req.Header.Set("Accept", "application/json")
	if staleETag != "" {
		req.Header.Set("If-None-Match", staleETag)
	}
	telemetry.InjectHTTP(reqCtx, f.hook, req.Header)

	resp, err := f.client.Do(req) // #nosec G107,G704 -- URL validated by MetadataURLWithOptions and dialer guarded by SSRFDialControl
	if err != nil {
		return nil, 0, false, fmt.Errorf("identity: fetching %s: %w", discovery.ScrubURLForTelemetry(cacheKey), err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
	}

	cc := parseCacheControl(resp.Header.Get("Cache-Control"))
	newETag := resp.Header.Get("ETag")

	if resp.StatusCode == http.StatusNotModified {
		if f.cache != nil && staleMeta != nil {
			if cc.noStore {
				f.cache.delete(cacheKey)
				return staleMeta, resp.StatusCode, true, nil
			}
			ttl := f.resolveTTL(cc)
			if refreshed, ok := f.cache.refresh(cacheKey, newETag, ttl); ok {
				return refreshed, resp.StatusCode, true, nil
			}
			f.cache.put(cacheKey, staleMeta, cmp.Or(newETag, staleETag), ttl)
			return staleMeta, resp.StatusCode, true, nil
		}
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP 304 without cached entry", discovery.ErrUnexpectedStatus)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP %d", discovery.ErrUnexpectedStatus, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: reading response: %w", ErrOAuthMetadata, err)
	}
	if int64(len(body)) > f.maxBodyBytes {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: exceeded %d bytes", discovery.ErrResponseTooLarge, f.maxBodyBytes)
	}

	var meta AuthorizationServerMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: decoding JSON: %w", ErrOAuthMetadata, err)
	}

	urlOpts := f.urlValidationOpts()
	if err := meta.ValidateWithOptions(urlOpts); err != nil {
		return nil, resp.StatusCode, false, err
	}
	gotIssuer, err := canonicalIssuerForMatch(meta.Issuer, urlOpts)
	if err != nil || gotIssuer != expectedIssuer {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: metadata issuer %q does not match expected %q", ErrOAuthMetadata, discovery.ScrubURLForTelemetry(meta.Issuer), discovery.ScrubURLForTelemetry(expectedIssuer))
	}

	if f.cache != nil {
		if cc.noStore {
			f.cache.delete(cacheKey)
		} else {
			ttl := f.resolveTTL(cc)
			f.cache.put(cacheKey, &meta, newETag, ttl)
		}
	}

	return &meta, resp.StatusCode, false, nil
}

func (f *MetadataFetcher) resolveTTL(cc cacheDirectives) time.Duration {
	if cc.noCache {
		return 0
	}
	ttl := f.cacheDefaultTTL
	if cc.hasMaxAge {
		ttl = cc.maxAge
	}
	if ttl < 0 {
		return 0
	}
	if f.cacheMaxTTL > 0 && ttl > f.cacheMaxTTL {
		return f.cacheMaxTTL
	}
	return ttl
}

// NewMetadataHandler returns an [http.Handler] serving RFC 8414 OAuth 2.0
// Authorization Server Metadata on GET/HEAD with Cache-Control and ETag
// conditional 304 Not Modified support.
func NewMetadataHandler(meta AuthorizationServerMetadata) http.Handler {
	encoded, err := json.Marshal(meta)
	if err != nil {
		encoded = []byte("{}")
	}
	sum := sha256.Sum256(encoded)
	etag := fmt.Sprintf(`"oauth-as-%s"`, hex.EncodeToString(sum[:12]))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", etag)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(encoded) // #nosec G705 -- pre-encoded application/json metadata with nosniff header
		}
	})
}

func etagMatches(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	for tag := range strings.SplitSeq(ifNoneMatch, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "*" || tag == etag || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

var defaultTransportDialContextPtr = func() uintptr {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt.DialContext != nil {
		return reflect.ValueOf(dt.DialContext).Pointer()
	}
	return 0
}()

func isDefaultTransportDialContext(tr *http.Transport) bool {
	if tr == nil {
		return true
	}
	if tr.DialContext == nil && tr.Dial == nil { //nolint:staticcheck // checking legacy Dial field for SSRF safety
		return true
	}
	if tr.DialContext != nil && defaultTransportDialContextPtr != 0 {
		return reflect.ValueOf(tr.DialContext).Pointer() == defaultTransportDialContextPtr
	}
	return false
}

func buildSafeHTTPClient(customClient *http.Client, allowPrivate, allowLoopback bool) *http.Client {
	rejectRedirects := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivate {
		if allowLoopback {
			dialer.Control = loopbackOnlyDialControl
		} else {
			dialer.Control = discovery.SSRFDialControl
		}
	}
	defaultTransport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if customClient != nil {
		cloned := *customClient
		cloned.CheckRedirect = rejectRedirects
		if !allowPrivate {
			switch tr := cloned.Transport.(type) {
			case nil:
				cloned.Transport = defaultTransport
			case *http.Transport:
				if isDefaultTransportDialContext(tr) {
					trClone := tr.Clone()
					trClone.DialContext = dialer.DialContext
					trClone.Dial = nil //nolint:staticcheck // clearing legacy Dial field for SSRF safety
					if trClone.MaxIdleConnsPerHost == 0 {
						trClone.MaxIdleConnsPerHost = 32
					}
					if trClone.ResponseHeaderTimeout == 0 {
						trClone.ResponseHeaderTimeout = 10 * time.Second
					}
					cloned.Transport = trClone
				}
			}
		}
		return &cloned
	}
	return &http.Client{
		Transport:     defaultTransport,
		CheckRedirect: rejectRedirects,
	}
}

func loopbackOnlyDialControl(network, address string, rc syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if addr, pErr := netip.ParseAddr(host); pErr == nil && addr.Unmap().IsLoopback() {
		return nil
	}
	return discovery.SSRFDialControl(network, address, rc)
}

type metaCacheEntry struct {
	key       string
	meta      *AuthorizationServerMetadata
	etag      string
	expiresAt time.Time
}

type metadataCache struct {
	mu         sync.Mutex
	maxEntries int
	defaultTTL time.Duration
	clock      func() time.Time
	items      map[string]*list.Element
	lru        *list.List
}

func newMetadataCache(maxEntries int, defaultTTL time.Duration, clock func() time.Time) *metadataCache {
	if maxEntries <= 0 {
		maxEntries = DefaultCacheMaxEntries
	}
	if defaultTTL <= 0 {
		defaultTTL = DefaultCacheTTL
	}
	if clock == nil {
		clock = time.Now
	}
	return &metadataCache{
		maxEntries: maxEntries,
		defaultTTL: defaultTTL,
		clock:      clock,
		items:      make(map[string]*list.Element, maxEntries),
		lru:        list.New(),
	}
}

func (c *metadataCache) get(key string) (entry metaCacheEntry, fresh bool, found bool) {
	c.mu.Lock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return metaCacheEntry{}, false, false
	}
	ent, ok := elem.Value.(*metaCacheEntry)
	if !ok {
		c.mu.Unlock()
		return metaCacheEntry{}, false, false
	}
	c.lru.MoveToFront(elem)
	now := c.clock()
	isFresh := now.Before(ent.expiresAt)
	snapshot := *ent
	c.mu.Unlock()

	snapshot.meta = snapshot.meta.Clone()
	return snapshot, isFresh, true
}

func (c *metadataCache) put(key string, meta *AuthorizationServerMetadata, etag string, ttl time.Duration) {
	cloned := meta.Clone()

	c.mu.Lock()
	defer c.mu.Unlock()

	expiresAt := c.clock().Add(ttl)
	if elem, ok := c.items[key]; ok {
		if ent, ok := elem.Value.(*metaCacheEntry); ok {
			ent.meta = cloned
			ent.etag = etag
			ent.expiresAt = expiresAt
			c.lru.MoveToFront(elem)
			return
		}
	}

	if c.lru.Len() >= c.maxEntries {
		if back := c.lru.Back(); back != nil {
			if evicted, ok := back.Value.(*metaCacheEntry); ok {
				delete(c.items, evicted.key)
			}
			c.lru.Remove(back)
		}
	}

	ent := &metaCacheEntry{
		key:       key,
		meta:      cloned,
		etag:      etag,
		expiresAt: expiresAt,
	}
	elem := c.lru.PushFront(ent)
	c.items[key] = elem
}

func (c *metadataCache) refresh(key, newETag string, ttl time.Duration) (*AuthorizationServerMetadata, bool) {
	c.mu.Lock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	ent, ok := elem.Value.(*metaCacheEntry)
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	if newETag != "" {
		ent.etag = newETag
	}
	ent.expiresAt = c.clock().Add(ttl)
	c.lru.MoveToFront(elem)
	meta := ent.meta
	c.mu.Unlock()

	return meta.Clone(), true
}

func (c *metadataCache) delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		delete(c.items, key)
		c.lru.Remove(elem)
	}
}

func (c *metadataCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

type negCacheEntry struct {
	key        string
	statusCode int
	err        error
	expiresAt  time.Time
}

type negativeCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	clock   func() time.Time
	entries []negCacheEntry
	index   map[string]int
	head    int
}

func newNegativeCache(maxEntries int, ttl time.Duration, clock func() time.Time) *negativeCache {
	if clock == nil {
		clock = time.Now
	}
	return &negativeCache{
		ttl:     ttl,
		clock:   clock,
		entries: make([]negCacheEntry, maxEntries),
		index:   make(map[string]int, maxEntries),
	}
}

func (c *negativeCache) get(key string) (int, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	idx, ok := c.index[key]
	if !ok {
		return 0, false, nil
	}
	ent := c.entries[idx]
	if !c.clock().Before(ent.expiresAt) {
		delete(c.index, key)
		c.entries[idx] = negCacheEntry{}
		return 0, false, nil
	}
	return ent.statusCode, true, ent.err
}

func (c *negativeCache) put(key string, statusCode int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	expiresAt := c.clock().Add(c.ttl)
	if idx, ok := c.index[key]; ok {
		c.entries[idx].statusCode = statusCode
		c.entries[idx].err = err
		c.entries[idx].expiresAt = expiresAt
		return
	}
	if old := c.entries[c.head]; old.key != "" {
		delete(c.index, old.key)
	}
	c.entries[c.head] = negCacheEntry{
		key:        key,
		statusCode: statusCode,
		err:        err,
		expiresAt:  expiresAt,
	}
	c.index[key] = c.head
	c.head = (c.head + 1) % len(c.entries)
}

type cacheDirectives struct {
	noStore   bool
	noCache   bool
	hasMaxAge bool
	maxAge    time.Duration
}

func parseCacheControl(header string) cacheDirectives {
	var d cacheDirectives
	if header == "" {
		return d
	}
	for part := range strings.SplitSeq(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, hasVal := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "no-store":
			d.noStore = true
		case "no-cache":
			d.noCache = true
		case "max-age":
			if !hasVal {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			if !isASCIIDigits(val) {
				continue
			}
			secs, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				if errors.Is(err, strconv.ErrRange) {
					d.hasMaxAge = true
					d.maxAge = time.Duration(math.MaxInt64)
				}
				continue
			}
			d.hasMaxAge = true
			if secs > maxDurationSeconds {
				d.maxAge = time.Duration(math.MaxInt64)
			} else {
				d.maxAge = time.Duration(secs) * time.Second
			}
		}
	}
	return d
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
