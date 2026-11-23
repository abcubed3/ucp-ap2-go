package discovery

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

// Profile represents a UCP /.well-known/ucp discovery profile.
type Profile = schema.Profile

// ProfileUCPMeta represents the top-level ucp metadata section in a Profile.
type ProfileUCPMeta = schema.ProfileUCPMeta

// ServiceEntry describes transport bindings for a UCP service namespace.
type ServiceEntry = schema.ServiceEntry

// TransportBinding describes a REST, MCP, A2A, or Embedded endpoint binding.
type TransportBinding = schema.TransportBinding

// Capability describes a declared UCP capability or extension.
type Capability = schema.CapabilityMeta

// SigningKey describes a JWK verification key published in a Profile.
type SigningKey = schema.SigningKey

// PaymentConfig describes declared payment handlers on a Profile.
type PaymentConfig = schema.PaymentConfig

// PaymentHandlerRef describes an individual payment handler entry.
type PaymentHandlerRef = schema.PaymentHandlerRef

const (
	// DefaultMaxBodyBytes caps fetched profile documents at 1 MiB.
	DefaultMaxBodyBytes int64 = 1 << 20
	// DefaultRequestTimeout caps individual profile fetches without a caller deadline.
	DefaultRequestTimeout = 10 * time.Second
)

var (
	// ErrRedirectBlocked indicates an HTTP 3xx redirect was rejected.
	ErrRedirectBlocked = errors.New("discovery: HTTP redirects are disallowed")
	// ErrResponseTooLarge indicates the /.well-known/ucp response exceeded the size limit.
	ErrResponseTooLarge = errors.New("discovery: response body exceeds limit")
	// ErrSSRFBlocked indicates a resolved IP target falls in a forbidden local/private range.
	ErrSSRFBlocked = errors.New("discovery: SSRF target address blocked")
	// ErrUnexpectedStatus indicates a non-200 HTTP response status.
	ErrUnexpectedStatus = errors.New("discovery: unexpected HTTP status")
)

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved & broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
}

// IsBlockedAddr reports whether addr is non-global, loopback, private (RFC 1918 / ULA fc00::/7),
// link-local (169.254.0.0/16 / fe80::/10), CGNAT, NAT64/6to4/Teredo, multicast,
// reserved, or unspecified.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if !a.IsGlobalUnicast() ||
		a.IsLoopback() ||
		a.IsPrivate() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsMulticast() ||
		a.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// SSRFDialControl rejects socket connections to blocked private/loopback/link-local IPs.
func SSRFDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, address)
	}
	if IsBlockedAddr(addr) {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr.Unmap())
	}
	return nil
}

// Option configures a [Fetcher].
type Option func(*Fetcher)

// WithAllowPrivateNetworks permits loopback and private network targets (for local testing).
func WithAllowPrivateNetworks(allow bool) Option {
	return func(f *Fetcher) { f.allowPrivate = allow }
}

// WithMaxBodyBytes sets the maximum /.well-known/ucp response size in bytes.
func WithMaxBodyBytes(n int64) Option {
	return func(f *Fetcher) {
		if n > 0 {
			f.maxBodyBytes = n
		}
	}
}

// WithRequestTimeout sets the fallback per-request deadline when ctx has no deadline.
func WithRequestTimeout(d time.Duration) Option {
	return func(f *Fetcher) {
		if d > 0 {
			f.requestTimeout = d
		}
	}
}

// WithCacheMaxEntries sets the bounded LRU entry limit (default 256).
func WithCacheMaxEntries(n int) Option {
	return func(f *Fetcher) {
		if n > 0 {
			f.cacheMaxEntries = n
		}
	}
}

// WithCacheDefaultTTL sets the fallback TTL when Cache-Control omits max-age (default 5m).
func WithCacheDefaultTTL(d time.Duration) Option {
	return func(f *Fetcher) {
		if d > 0 {
			f.cacheDefaultTTL = d
		}
	}
}

// WithClock overrides the clock used for cache TTL expiration and telemetry timing.
func WithClock(clock func() time.Time) Option {
	return func(f *Fetcher) {
		if clock != nil {
			f.clock = clock
		}
	}
}

// WithDisableCache disables profile caching on the [Fetcher].
func WithDisableCache() Option {
	return func(f *Fetcher) { f.disableCache = true }
}

// WithHTTPClient injects a custom *http.Client (redirects are still blocked).
func WithHTTPClient(client *http.Client) Option {
	return func(f *Fetcher) { f.customClient = client }
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive discovery events.
func WithTelemetryHook(hook telemetry.Hook) Option {
	return func(f *Fetcher) { f.hook = telemetry.Safe(hook) }
}

type inflightFetch struct {
	done       chan struct{}
	profile    *Profile
	statusCode int
	reval      bool
	err        error
}

// Fetcher fetches, validates, and caches merchant /.well-known/ucp profiles.
type Fetcher struct {
	allowPrivate    bool
	maxBodyBytes    int64
	requestTimeout  time.Duration
	cacheMaxEntries int
	cacheDefaultTTL time.Duration
	disableCache    bool
	clock           func() time.Time
	customClient    *http.Client
	client          *http.Client
	cache           *profileCache
	hook            telemetry.Hook

	inflightMu sync.Mutex
	inflight   map[string]*inflightFetch
}

// NewFetcher constructs an SSRF-hardened /.well-known/ucp discovery fetcher.
func NewFetcher(opts ...Option) *Fetcher {
	f := &Fetcher{
		maxBodyBytes:    DefaultMaxBodyBytes,
		requestTimeout:  DefaultRequestTimeout,
		cacheMaxEntries: DefaultCacheMaxEntries,
		cacheDefaultTTL: DefaultCacheTTL,
		clock:           time.Now,
		hook:            telemetry.Nop(),
		inflight:        make(map[string]*inflightFetch),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	if !f.disableCache {
		f.cache = newProfileCache(f.cacheMaxEntries, f.cacheDefaultTTL, f.clock)
	}
	f.client = f.buildHTTPClient()
	return f
}

func (f *Fetcher) buildHTTPClient() *http.Client {
	rejectRedirects := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !f.allowPrivate {
		dialer.Control = SSRFDialControl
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

	if f.customClient != nil {
		cloned := *f.customClient
		cloned.CheckRedirect = rejectRedirects
		if !f.allowPrivate {
			switch tr := cloned.Transport.(type) {
			case nil:
				cloned.Transport = defaultTransport
			case *http.Transport:
				if tr.DialContext == nil && tr.Dial == nil { //nolint:staticcheck // checking legacy Dial field for SSRF safety
					trClone := tr.Clone()
					trClone.DialContext = dialer.DialContext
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

// CacheLen returns the current number of cached profiles (0 when disabled).
func (f *Fetcher) CacheLen() int {
	if f.cache == nil {
		return 0
	}
	return f.cache.len()
}

// FetchProfile fetches, verifies, and optionally caches the /.well-known/ucp profile
// for baseURL, coalescing concurrent misses/revalidations for the same URL.
func (f *Fetcher) FetchProfile(ctx context.Context, baseURL string) (*Profile, error) {
	start := f.clock()
	ev := telemetry.DiscoveryEvent{BaseURL: baseURL}
	defer func() {
		ev.Duration = f.clock().Sub(start)
		f.hook.OnDiscovery(ctx, ev)
	}()

	endpointURL, err := EndpointURL(baseURL)
	if err != nil {
		ev.Err = err
		return nil, err
	}
	cacheKey := endpointURL.String()

	var staleETag string
	var staleProfile *Profile
	if f.cache != nil {
		if ent, fresh, found := f.cache.get(cacheKey); found {
			if fresh {
				ev.CacheHit = true
				ev.StatusCode = http.StatusOK
				return ent.profile, nil
			}
			staleETag = ent.etag
			staleProfile = ent.profile
		}
	}

	f.inflightMu.Lock()
	if call, exists := f.inflight[cacheKey]; exists {
		f.inflightMu.Unlock()
		select {
		case <-ctx.Done():
			ev.Err = ctx.Err()
			return nil, ctx.Err()
		case <-call.done:
			ev.StatusCode = call.statusCode
			ev.Revalidated = call.reval
			ev.CacheHit = call.reval
			ev.Err = call.err
			if call.err != nil {
				return nil, call.err
			}
			return cloneProfile(call.profile), nil
		}
	}
	call := &inflightFetch{done: make(chan struct{})}
	f.inflight[cacheKey] = call
	f.inflightMu.Unlock()

	defer func() {
		f.inflightMu.Lock()
		delete(f.inflight, cacheKey)
		f.inflightMu.Unlock()
		close(call.done)
	}()

	prof, statusCode, revalidated, err := f.fetchNetwork(ctx, cacheKey, staleETag, staleProfile)
	call.profile = prof
	call.statusCode = statusCode
	call.reval = revalidated
	call.err = err

	ev.StatusCode = statusCode
	ev.Revalidated = revalidated
	ev.CacheHit = revalidated
	ev.Err = err
	if err != nil {
		return nil, err
	}
	return cloneProfile(prof), nil
}

func (f *Fetcher) fetchNetwork(ctx context.Context, cacheKey, staleETag string, staleProfile *Profile) (*Profile, int, bool, error) {
	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && f.requestTimeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, f.requestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cacheKey, nil)
	if err != nil {
		return nil, 0, false, fmt.Errorf("discovery: building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if staleETag != "" {
		req.Header.Set("If-None-Match", staleETag)
	}

	resp, err := f.client.Do(req) // #nosec G107,G704 -- URL validated by DiscoveryEndpoint and dialer hardened by SSRFDialControl
	if err != nil {
		return nil, 0, false, fmt.Errorf("discovery: fetching %s: %w", cacheKey, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP %d", ErrRedirectBlocked, resp.StatusCode)
	}

	cc := parseCacheControl(resp.Header.Get("Cache-Control"))
	newETag := resp.Header.Get("ETag")

	if resp.StatusCode == http.StatusNotModified {
		if f.cache != nil && staleProfile != nil {
			if cc.noStore {
				f.cache.delete(cacheKey)
				return staleProfile, resp.StatusCode, true, nil
			}
			ttl := f.resolveTTL(cc)
			if prof, ok := f.cache.refresh(cacheKey, newETag, ttl); ok {
				return prof, resp.StatusCode, true, nil
			}
			// Entry was evicted while revalidation was in flight; restore it cleanly.
			f.cache.put(cacheKey, staleProfile, cmp.Or(newETag, staleETag), ttl)
			return staleProfile, resp.StatusCode, true, nil
		}
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP 304 without cached entry", ErrUnexpectedStatus)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP %d", ErrUnexpectedStatus, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("discovery: reading response: %w", err)
	}
	if int64(len(body)) > f.maxBodyBytes {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: exceeded %d bytes", ErrResponseTooLarge, f.maxBodyBytes)
	}

	var profile Profile
	if err := json.Unmarshal(body, &profile); err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("discovery: decoding profile: %w", err)
	}
	if err := VerifyProfileAuthorities(&profile); err != nil {
		return nil, resp.StatusCode, false, err
	}

	if f.cache != nil {
		if cc.noStore {
			f.cache.delete(cacheKey)
		} else {
			ttl := f.resolveTTL(cc)
			f.cache.put(cacheKey, &profile, newETag, ttl)
		}
	}

	return &profile, resp.StatusCode, false, nil
}

func (f *Fetcher) resolveTTL(cc cacheDirectives) time.Duration {
	if cc.noCache {
		return 0
	}
	if cc.hasMaxAge {
		return cc.maxAge
	}
	return f.cacheDefaultTTL
}

// CloneProfile returns a deep copy of p safe for independent mutation.
func CloneProfile(p *Profile) *Profile {
	return cloneProfile(p)
}

func cloneProfile(p *Profile) *Profile {
	if p == nil {
		return nil
	}
	out := *p
	out.Extensions = schema.CloneExtensions(p.Extensions)
	out.UCP.Extensions = schema.CloneExtensions(p.UCP.Extensions)

	if p.SigningKeys != nil {
		out.SigningKeys = slices.Clone(p.SigningKeys)
	}
	if p.Payment != nil {
		pm := *p.Payment
		if p.Payment.Handlers != nil {
			pm.Handlers = make([]PaymentHandlerRef, len(p.Payment.Handlers))
			for i, h := range p.Payment.Handlers {
				h.Config = bytes.Clone(h.Config)
				pm.Handlers[i] = h
			}
		}
		out.Payment = &pm
	}
	if p.UCP.Capabilities != nil {
		out.UCP.Capabilities = make([]Capability, len(p.UCP.Capabilities))
		for i, c := range p.UCP.Capabilities {
			c.Extends = slices.Clone(c.Extends)
			c.Config = bytes.Clone(c.Config)
			c.Extensions = schema.CloneExtensions(c.Extensions)
			out.UCP.Capabilities[i] = c
		}
	}
	if p.UCP.Services != nil {
		out.UCP.Services = maps.Clone(p.UCP.Services)
		for k, svc := range out.UCP.Services {
			svc.REST = cloneBinding(svc.REST)
			svc.MCP = cloneBinding(svc.MCP)
			svc.A2A = cloneBinding(svc.A2A)
			svc.Embedded = cloneBinding(svc.Embedded)
			out.UCP.Services[k] = svc
		}
	}
	return &out
}

func cloneBinding(b *TransportBinding) *TransportBinding {
	if b == nil {
		return nil
	}
	cp := *b
	cp.AllowedOrigins = slices.Clone(b.AllowedOrigins)
	return &cp
}
