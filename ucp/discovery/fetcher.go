package discovery

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/schema/legacy"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/telemetry"
)

// Profile represents a UCP /.well-known/ucp discovery profile.
type Profile = schema.Profile

// ProfileUCPMeta represents the top-level ucp metadata section in a Profile.
type ProfileUCPMeta = schema.ProfileUCPMeta

// ServiceBinding describes a REST, MCP, A2A, or Embedded binding for a UCP service.
type ServiceBinding = schema.ServiceBinding

// CapabilityEntry describes a declared UCP capability or extension entry.
type CapabilityEntry = schema.CapabilityEntry

// PaymentHandlerEntry describes an individual payment handler entry under ucp.payment_handlers.
type PaymentHandlerEntry = schema.PaymentHandlerEntry

// SigningKey describes a JWK verification key published in a Profile.
type SigningKey = schema.SigningKey

const (
	// DefaultMaxBodyBytes caps fetched profile documents at 1 MiB.
	DefaultMaxBodyBytes int64 = 1 << 20
	// DefaultRequestTimeout caps individual profile fetches without a caller deadline.
	DefaultRequestTimeout = 10 * time.Second
	// DefaultMaxConcurrentFetches caps concurrent outbound network discovery fetches.
	DefaultMaxConcurrentFetches = 64
	// DefaultNegativeCacheMaxEntries caps entries in the negative-cache ring buffer.
	DefaultNegativeCacheMaxEntries = 256
	// DefaultNegativeCacheTTL is the default TTL for cached discovery errors.
	DefaultNegativeCacheTTL = 15 * time.Second
	// DefaultRefreshCooldown is the minimum interval between forced profile
	// refreshes for the same URL (e.g. on unrecognized signing key ID).
	DefaultRefreshCooldown = 30 * time.Second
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

// UnexpectedStatusError represents a non-200 HTTP response status returned
// during discovery. It wraps [ErrUnexpectedStatus] for [errors.Is] compatibility
// while exposing the HTTP StatusCode for retry classification.
type UnexpectedStatusError struct {
	StatusCode int
	Detail     string
}

// Error implements error.
func (e *UnexpectedStatusError) Error() string {
	if e == nil {
		return ErrUnexpectedStatus.Error()
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", ErrUnexpectedStatus.Error(), e.Detail)
	}
	return fmt.Sprintf("%s: HTTP %d", ErrUnexpectedStatus.Error(), e.StatusCode)
}

// Unwrap returns [ErrUnexpectedStatus] so errors.Is(err, ErrUnexpectedStatus) matches.
func (e *UnexpectedStatusError) Unwrap() error {
	return ErrUnexpectedStatus
}

var defaultTransportDialContextPtr = func() uintptr {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt.DialContext != nil {
		return reflect.ValueOf(dt.DialContext).Pointer()
	}
	return 0
}()

// isDefaultTransportDialContext reports whether tr has no custom dialer or
// still points at http.DefaultTransport's DialContext (e.g. via Clone()).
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

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved & broadcast
	netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 SIIT IPv4-translated
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
	netip.MustParsePrefix("2001:2::/48"),     // RFC 5180 benchmarking
	netip.MustParsePrefix("2001:10::/28"),    // RFC 4843 ORCHID
	netip.MustParsePrefix("2001:20::/28"),    // RFC 7343 ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("3fff::/20"),       // RFC 9637 documentation
	netip.MustParsePrefix("5f00::/16"),       // RFC 9602 SRv6 SIDs
	netip.MustParsePrefix("fec0::/10"),       // RFC 3879 deprecated site-local
}

// IsBlockedAddr reports whether addr is non-global, loopback, private (RFC 1918 / ULA fc00::/7),
// link-local (169.254.0.0/16 / fe80::/10), CGNAT, NAT64/6to4/Teredo, multicast,
// reserved, unspecified, or carries an IPv6 zone identifier.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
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
	return checkDialAddress(address, false)
}

func loopbackOnlyDialControl(_, address string, _ syscall.RawConn) error {
	return checkDialAddress(address, true)
}

func checkDialAddress(address string, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, address)
	}
	return checkIPSSRF(addr, allowLoopback)
}

func checkIPSSRF(addr netip.Addr, allowLoopback bool) error {
	unmapped := addr.Unmap()
	if allowLoopback && unmapped.IsLoopback() {
		return nil
	}
	if IsBlockedAddr(unmapped) {
		if unmapped.IsLoopback() {
			return fmt.Errorf("%w: %s (use WithAllowInsecureLoopback(true) for local loopback or WithAllowPrivateNetworks(true) for private networks)", ErrSSRFBlocked, unmapped)
		}
		return fmt.Errorf("%w: %s (use WithAllowPrivateNetworks(true) to permit private or non-public network targets)", ErrSSRFBlocked, unmapped)
	}
	return nil
}

// HardenHTTPClient clones customClient (or creates a new *http.Client) and
// enforces redirect blocking and SSRF controls across default transports,
// *http.Transport instances with custom DialContext/Dial/DialTLSContext/DialTLS,
// and wrapped http.RoundTripper implementations.
//
// For *http.Transport instances, HardenHTTPClient injects SSRFDialControl on
// default dialers and wraps custom DialContext/Dial dialers with pre-dial DNS
// resolution, IP literal pinning (preventing DNS rebinding while preserving TLS
// SNI in http.Transport), and post-connect peer IP validation on all net.Conn
// types. Custom DialTLSContext/DialTLS dialers receive pre-dial DNS resolution
// (rejecting blocked targets before any socket dial) and post-connect peer IP
// validation on *tls.Conn and wrapped net.Conn values while preserving original
// hostnames for TLS SNI (ServerName) verification.
//
// For custom http.RoundTripper wrappers that implement Unwrap() http.RoundTripper
// (or Base() http.RoundTripper) alongside WithBase(http.RoundTripper) http.RoundTripper,
// HardenHTTPClient clones and hardens the underlying *http.Transport at the dialer
// layer in addition to pre-request DNS validation.
//
// Security note: Opaque custom http.RoundTripper implementations that bypass
// *http.Transport (and do not expose a re-wrappable base transport) are wrapped
// with pre-request DNS resolution and SSRF validation before RoundTrip is
// invoked, but cannot be pinned at the socket layer against DNS rebinding.
// Callers using custom middleware (such as tracing or logging RoundTrippers)
// should wrap an already-hardened *http.Transport for full socket-level
// DNS-rebinding protection.
//
// When maxIdlePerHost <= 0, 32 is used. When respHeaderTimeout <= 0, 10s is used.
func HardenHTTPClient(customClient *http.Client, allowPrivate, allowLoopback bool, maxIdlePerHost int, respHeaderTimeout time.Duration) *http.Client {
	if maxIdlePerHost <= 0 {
		maxIdlePerHost = 32
	}
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = 10 * time.Second
	}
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
			dialer.Control = SSRFDialControl
		}
	}
	defaultTransport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          max(maxIdlePerHost, 32),
		MaxIdleConnsPerHost:   maxIdlePerHost,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if customClient == nil {
		return &http.Client{
			Transport:     defaultTransport,
			CheckRedirect: rejectRedirects,
		}
	}
	cloned := *customClient
	cloned.CheckRedirect = rejectRedirects
	if allowPrivate {
		return &cloned
	}
	cloned.Transport = hardenRoundTripper(cloned.Transport, defaultTransport, dialer, allowLoopback, maxIdlePerHost, respHeaderTimeout, 0)
	return &cloned
}

const maxRoundTripperUnwrapDepth = 8

type roundTripperUnwrapper interface {
	Unwrap() http.RoundTripper
}

type roundTripperBaseAccessor interface {
	Base() http.RoundTripper
}

type roundTripperRewrapper interface {
	WithBase(http.RoundTripper) http.RoundTripper
}

func hardenRoundTripper(
	rt http.RoundTripper,
	defaultTransport *http.Transport,
	dialer *net.Dialer,
	allowLoopback bool,
	maxIdlePerHost int,
	respHeaderTimeout time.Duration,
	depth int,
) http.RoundTripper {
	if rt == nil {
		return defaultTransport
	}
	if tr, ok := rt.(*http.Transport); ok {
		return hardenHTTPTransport(tr, dialer, allowLoopback, maxIdlePerHost, respHeaderTimeout)
	}
	if guarded, ok := rt.(*ssrfGuardedRoundTripper); ok && depth < maxRoundTripperUnwrapDepth {
		return hardenRoundTripper(guarded.base, defaultTransport, dialer, allowLoopback, maxIdlePerHost, respHeaderTimeout, depth+1)
	}
	if depth < maxRoundTripperUnwrapDepth {
		if rewrapper, ok := rt.(roundTripperRewrapper); ok {
			var inner http.RoundTripper
			if u, ok := rt.(roundTripperUnwrapper); ok {
				inner = u.Unwrap()
			} else if b, ok := rt.(roundTripperBaseAccessor); ok {
				inner = b.Base()
			}
			if inner != nil && inner != rt {
				hardenedInner := hardenRoundTripper(inner, defaultTransport, dialer, allowLoopback, maxIdlePerHost, respHeaderTimeout, depth+1)
				if rewrapped := rewrapper.WithBase(hardenedInner); rewrapped != nil {
					return &ssrfGuardedRoundTripper{
						base:          rewrapped,
						allowLoopback: allowLoopback,
					}
				}
			}
		}
	}
	return &ssrfGuardedRoundTripper{
		base:          rt,
		allowLoopback: allowLoopback,
	}
}

func hardenHTTPTransport(
	tr *http.Transport,
	dialer *net.Dialer,
	allowLoopback bool,
	maxIdlePerHost int,
	respHeaderTimeout time.Duration,
) *http.Transport {
	trClone := tr.Clone()
	switch {
	case tr == http.DefaultTransport || isDefaultTransportDialContext(tr):
		trClone.DialContext = dialer.DialContext
		trClone.Dial = nil //nolint:staticcheck // clearing legacy Dial field for SSRF safety
	case trClone.DialContext != nil:
		trClone.DialContext = wrapDialContextSSRF(trClone.DialContext, allowLoopback, true)
	case trClone.Dial != nil: //nolint:staticcheck // wrapping legacy Dial field for SSRF safety
		legacyDial := trClone.Dial //nolint:staticcheck // wrapping legacy Dial field for SSRF safety
		trClone.Dial = nil         //nolint:staticcheck // clearing legacy Dial field after wrapping into DialContext
		trClone.DialContext = wrapDialContextSSRF(func(_ context.Context, network, addr string) (net.Conn, error) {
			return legacyDial(network, addr)
		}, allowLoopback, true)
	default:
		trClone.DialContext = dialer.DialContext
	}
	if trClone.DialTLSContext != nil {
		trClone.DialTLSContext = wrapDialContextSSRF(trClone.DialTLSContext, allowLoopback, false)
	} else if trClone.DialTLS != nil { //nolint:staticcheck // wrapping legacy DialTLS field for SSRF safety
		legacyDialTLS := trClone.DialTLS //nolint:staticcheck // wrapping legacy DialTLS field for SSRF safety
		trClone.DialTLS = nil            //nolint:staticcheck // clearing legacy DialTLS field after wrapping into DialTLSContext
		trClone.DialTLSContext = wrapDialContextSSRF(func(_ context.Context, network, addr string) (net.Conn, error) {
			return legacyDialTLS(network, addr)
		}, allowLoopback, false)
	}
	if trClone.MaxIdleConnsPerHost == 0 {
		trClone.MaxIdleConnsPerHost = maxIdlePerHost
	}
	if trClone.ResponseHeaderTimeout == 0 {
		trClone.ResponseHeaderTimeout = respHeaderTimeout
	}
	return trClone
}

func ipNetworkFor(network string) string {
	switch network {
	case "tcp4", "udp4", "ip4":
		return "ip4"
	case "tcp6", "udp6", "ip6":
		return "ip6"
	default:
		return "ip"
	}
}

func resolveAndValidateHost(ctx context.Context, network, host string, allowLoopback bool) ([]netip.Addr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ssrfErr := checkIPSSRF(ip, allowLoopback); ssrfErr != nil {
			return nil, ssrfErr
		}
		return []netip.Addr{ip}, nil
	}
	trimmed := strings.TrimSuffix(strings.ToLower(host), ".")
	if !allowLoopback && (trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost")) {
		return nil, fmt.Errorf("%w: %s (use WithAllowInsecureLoopback(true) for local loopback or WithAllowPrivateNetworks(true) for private networks)", ErrSSRFBlocked, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, ipNetworkFor(network), host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no IP addresses resolved for %q", ErrSSRFBlocked, host)
	}
	for _, ip := range ips {
		if ssrfErr := checkIPSSRF(ip, allowLoopback); ssrfErr != nil {
			return nil, ssrfErr
		}
	}
	return ips, nil
}

func isHTTPTestFakeNetDialer(fn func(context.Context, string, string) (net.Conn, error)) bool {
	if fn == nil {
		return false
	}
	f := runtime.FuncForPC(reflect.ValueOf(fn).Pointer())
	if f == nil {
		return false
	}
	return strings.HasPrefix(f.Name(), "net/http/httptest.(*Server).startFakeNet.")
}

func wrapDialContextSSRF(
	orig func(ctx context.Context, network, address string) (net.Conn, error),
	allowLoopback bool,
	pinIP bool,
) func(ctx context.Context, network, address string) (net.Conn, error) {
	isFakeNet := isHTTPTestFakeNetDialer(orig)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			host = address
			port = ""
		}
		_, isIPLiteral := netip.ParseAddr(host)
		var ips []netip.Addr
		if isFakeNet {
			if ip, err := netip.ParseAddr(host); err == nil {
				if ssrfErr := checkIPSSRF(ip, allowLoopback); ssrfErr != nil {
					return nil, ssrfErr
				}
			} else {
				trimmed := strings.TrimSuffix(strings.ToLower(host), ".")
				if !allowLoopback && (trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost")) {
					return nil, fmt.Errorf("%w: %s (use WithAllowInsecureLoopback(true) for local loopback or WithAllowPrivateNetworks(true) for private networks)", ErrSSRFBlocked, host)
				}
			}
		} else {
			var resolveErr error
			ips, resolveErr = resolveAndValidateHost(ctx, network, host, allowLoopback)
			if resolveErr != nil {
				return nil, resolveErr
			}
		}

		var (
			conn    net.Conn
			dialErr error
		)
		if !isFakeNet && pinIP && isIPLiteral != nil {
			for _, ip := range ips {
				if ctx != nil && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				target := ip.String()
				if port != "" {
					target = net.JoinHostPort(target, port)
				}
				c, err := orig(ctx, network, target)
				if err == nil && c != nil {
					conn = c
					dialErr = nil
					break
				}
				if err != nil {
					dialErr = err
				}
			}
		} else {
			conn, dialErr = orig(ctx, network, address)
		}
		if dialErr != nil || conn == nil {
			return conn, dialErr
		}
		// Enforce SSRF on resolved peer addresses for all net.Conn types
		// (including *tls.Conn and wrapped connections), while leaving
		// genuine in-memory test addresses (e.g. net.Pipe, httptest.NewTestServer)
		// untouched.
		if !isFakeNet {
			if raddr := conn.RemoteAddr(); raddr != nil {
				if ip, ok := extractRemoteIP(raddr); ok {
					if ssrfErr := checkIPSSRF(ip, allowLoopback); ssrfErr != nil {
						_ = conn.Close()
						return nil, ssrfErr
					}
				}
			}
		}
		return conn, nil
	}
}

func extractRemoteIP(addr net.Addr) (netip.Addr, bool) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.AddrPort().Addr(), true
	case *net.UDPAddr:
		return a.AddrPort().Addr(), true
	case *net.IPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.WithZone(a.Zone), true
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
		if ip, pErr := netip.ParseAddr(host); pErr == nil {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

type ssrfGuardedRoundTripper struct {
	base          http.RoundTripper
	allowLoopback bool
}

func (rt *ssrfGuardedRoundTripper) Unwrap() http.RoundTripper {
	return rt.base
}

func (rt *ssrfGuardedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil && req.URL != nil {
		if host := req.URL.Hostname(); host != "" {
			if _, err := resolveAndValidateHost(req.Context(), "ip", host, rt.allowLoopback); err != nil {
				// Allow in-memory RoundTripper test doubles (e.g. httptest.NewRecorder
				// handlers targeting RFC 2606 .example hostnames) to run when the
				// hostname does not exist in DNS; real network transports will fail
				// with NXDOMAIN anyway, while any host that resolves to a blocked IP
				// is rejected above before RoundTrip is invoked.
				var dnsErr *net.DNSError
				if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
					return nil, err
				}
			}
		}
	}
	return rt.base.RoundTrip(req)
}

// Option configures a [Fetcher].
type Option func(*Fetcher)

// WithAllowPrivateNetworks permits loopback and private network targets (for local testing).
func WithAllowPrivateNetworks(allow bool) Option {
	return func(f *Fetcher) { f.allowPrivate = allow }
}

// WithAllowInsecureLoopback permits plain HTTP discovery strictly on localhost,
// 127.0.0.1, and [::1] and permits loopback dial targets while keeping RFC 1918
// and other private ranges blocked unless [WithAllowPrivateNetworks](true) is set.
func WithAllowInsecureLoopback(allow bool) Option {
	return func(f *Fetcher) { f.allowInsecureLoopback = allow }
}

// WithMaxConcurrentFetches caps concurrent outbound network fetches (default 64).
func WithMaxConcurrentFetches(n int) Option {
	return func(f *Fetcher) {
		if n > 0 {
			f.maxConcurrentFetches = n
		}
	}
}

// WithNegativeCache configures the isolated negative-cache ring buffer
// (default 256 entries, 15s TTL). Passing maxEntries <= 0 disables negative caching.
func WithNegativeCache(maxEntries int, ttl time.Duration) Option {
	return func(f *Fetcher) {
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

// WithCacheMaxTTL sets the upper bound on cached profile TTLs (default 24h).
func WithCacheMaxTTL(d time.Duration) Option {
	return func(f *Fetcher) {
		if d > 0 {
			f.cacheMaxTTL = d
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

// WithSpecRegistry configures the [*spec.Registry] used to validate fetched
// profile payloads against profile.schema.json. Passing nil retains the
// default [spec.DefaultRegistry].
func WithSpecRegistry(reg *spec.Registry) Option {
	return func(f *Fetcher) {
		if reg != nil {
			f.specRegistry = reg
		}
	}
}

// WithCodecRegistry configures the [*schema.CodecRegistry] used to normalize
// down-level UCP profile payloads (whose ucp.version is not directly registered
// in the spec registry) before canonical schema validation and decoding.
func WithCodecRegistry(reg *schema.CodecRegistry) Option {
	return func(f *Fetcher) {
		f.codecRegistry = reg
	}
}

// WithLegacyCodecs enables the built-in down-level UCP "2026-04-08",
// "2026-01-23", and "2026-01-11" [schema.RawVersionCodec] adapters when
// fetching and validating discovery profiles (cloning any configured registry
// or [schema.DefaultCodecRegistry] so shared global state is never mutated).
func WithLegacyCodecs() Option {
	return func(f *Fetcher) {
		var reg *schema.CodecRegistry
		if f.codecRegistry != nil {
			reg = f.codecRegistry.Clone()
		} else {
			reg = schema.DefaultCodecRegistry().Clone()
		}
		legacy.Register(reg)
		f.codecRegistry = reg
	}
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
	cache                 *profileCache
	negCache              *negativeCache
	sem                   chan struct{}
	hook                  telemetry.Hook
	specRegistry          *spec.Registry
	codecRegistry         *schema.CodecRegistry

	inflightMu sync.Mutex
	inflight   map[string]*inflightFetch

	refreshMu       sync.Mutex
	lastRefresh     map[string]time.Time
	refreshCooldown time.Duration

	cloneCount atomic.Int64
}

// NewFetcher constructs an SSRF-hardened /.well-known/ucp discovery fetcher.
func NewFetcher(opts ...Option) *Fetcher {
	f := &Fetcher{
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
		specRegistry:         spec.DefaultRegistry(),
		inflight:             make(map[string]*inflightFetch),
		lastRefresh:          make(map[string]time.Time),
		refreshCooldown:      DefaultRefreshCooldown,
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
		f.cache = newProfileCache(f.cacheMaxEntries, effectiveDefaultTTL, f.clock)
		if !f.disableNegCache && f.negCacheMaxEntries > 0 && f.negCacheTTL > 0 {
			f.negCache = newNegativeCache(f.negCacheMaxEntries, f.negCacheTTL, f.clock)
		}
	}
	if f.maxConcurrentFetches > 0 {
		f.sem = make(chan struct{}, f.maxConcurrentFetches)
	}
	f.client = f.buildHTTPClient()
	return f
}

func (f *Fetcher) urlValidationOpts() URLValidationOptions {
	return URLValidationOptions{AllowInsecureLoopback: f.allowInsecureLoopback}
}

// URLValidationOptions returns the URL validation policy configured on f.
func (f *Fetcher) URLValidationOptions() URLValidationOptions {
	if f == nil {
		return URLValidationOptions{}
	}
	return f.urlValidationOpts()
}

// DocumentResponse contains the raw response body and caching metadata returned
// by [Fetcher.FetchDocumentConditional].
type DocumentResponse struct {
	StatusCode   int
	Body         []byte
	ETag         string
	CacheControl string
}

// FetchDocument performs an SSRF-hardened, redirect-blocked, size-bounded
// HTTP GET for rawURL using f's configured HTTP client, URL validation policy,
// concurrency semaphore, and request timeout without consulting or populating
// any cache.
func (f *Fetcher) FetchDocument(ctx context.Context, rawURL string) ([]byte, error) {
	resp, err := f.fetchDocumentRaw(ctx, rawURL, "", false)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// FetchDocumentConditional performs an SSRF-hardened, redirect-blocked,
// size-bounded HTTP GET for rawURL with an optional If-None-Match ETag and
// returns the HTTP status code, response body, ETag, and Cache-Control headers.
// When the server responds with HTTP 304 Not Modified, Body is nil and
// StatusCode is [http.StatusNotModified].
func (f *Fetcher) FetchDocumentConditional(ctx context.Context, rawURL, ifNoneMatch string) (*DocumentResponse, error) {
	return f.fetchDocumentRaw(ctx, rawURL, ifNoneMatch, true)
}

func (f *Fetcher) fetchDocumentRaw(ctx context.Context, rawURL, ifNoneMatch string, allowNotModified bool) (*DocumentResponse, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil discovery fetcher", ErrInvalidURL)
	}
	targetURL, err := ValidateProfileURLWithOptions(rawURL, f.urlValidationOpts())
	if err != nil {
		return nil, err
	}
	if f.sem != nil {
		select {
		case f.sem <- struct{}{}:
			defer func() { <-f.sem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && f.requestTimeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, f.requestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("discovery: building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if tag := strings.TrimSpace(ifNoneMatch); tag != "" {
		req.Header.Set("If-None-Match", tag)
	}
	telemetry.InjectHTTP(reqCtx, f.hook, req.Header)

	resp, err := f.client.Do(req) // #nosec G107,G704 -- URL validated by ValidateProfileURLWithOptions and dialer hardened by SSRFDialControl
	if err != nil {
		return nil, fmt.Errorf("discovery: fetching %s: %w", ScrubURLForTelemetry(targetURL.String()), err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if allowNotModified && resp.StatusCode == http.StatusNotModified {
		return &DocumentResponse{
			StatusCode:   resp.StatusCode,
			ETag:         resp.Header.Get("ETag"),
			CacheControl: strings.Join(resp.Header.Values("Cache-Control"), ", "),
		}, nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: HTTP %d", ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &UnexpectedStatusError{StatusCode: resp.StatusCode}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("discovery: reading response: %w", err)
	}
	if int64(len(body)) > f.maxBodyBytes {
		return nil, fmt.Errorf("%w: exceeded %d bytes", ErrResponseTooLarge, f.maxBodyBytes)
	}
	return &DocumentResponse{
		StatusCode:   resp.StatusCode,
		Body:         body,
		ETag:         resp.Header.Get("ETag"),
		CacheControl: strings.Join(resp.Header.Values("Cache-Control"), ", "),
	}, nil
}

func (f *Fetcher) buildHTTPClient() *http.Client {
	return HardenHTTPClient(f.customClient, f.allowPrivate, f.allowInsecureLoopback, 32, 10*time.Second)
}

// CacheLen returns the current number of cached profiles (0 when disabled).
func (f *Fetcher) CacheLen() int {
	if f.cache == nil {
		return 0
	}
	return f.cache.len()
}

// FetchProfileURL fetches, verifies, and optionally caches a profile hosted at
// the exact profileURL without rewriting its path to /.well-known/ucp.
// The returned [*Profile] is a deep copy safe for independent mutation.
func (f *Fetcher) FetchProfileURL(ctx context.Context, profileURL string) (*Profile, error) {
	return f.fetchProfileResolved(ctx, profileURL, ValidateProfileURLWithOptions, false, false)
}

// FetchProfileURLReadOnly fetches, verifies, and optionally caches a profile
// hosted at the exact profileURL without rewriting its path to /.well-known/ucp,
// returning the shared immutable cached [*Profile] without deep cloning.
//
// Callers MUST treat the returned [*Profile] and all nested maps, slices, and
// byte slices as strictly read-only. Callers that need to mutate the returned
// profile must use [Fetcher.FetchProfileURL] or [CloneProfile].
func (f *Fetcher) FetchProfileURLReadOnly(ctx context.Context, profileURL string) (*Profile, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil discovery fetcher", ErrInvalidURL)
	}
	return f.fetchProfileResolved(ctx, profileURL, ValidateProfileURLWithOptions, false, true)
}

func (f *Fetcher) cloneForReturn(p *Profile) *Profile {
	if p == nil {
		return nil
	}
	f.cloneCount.Add(1)
	return cloneProfile(p)
}

// RefreshProfileURL forces a cooldown-bounded singleflight refresh of
// profileURL (for example, after encountering an unrecognized signing key ID
// during key rotation). If a forced refresh was already attempted within the
// cooldown window, it returns the normal cached/fetched profile without
// forcing an extra upstream request.
func (f *Fetcher) RefreshProfileURL(ctx context.Context, profileURL string) (*Profile, bool, error) {
	if f == nil {
		return nil, false, fmt.Errorf("%w: nil discovery fetcher", ErrInvalidURL)
	}
	endpointURL, err := ValidateProfileURLWithOptions(profileURL, f.urlValidationOpts())
	if err != nil {
		return nil, false, err
	}
	cacheKey := endpointURL.String()
	now := f.clock()

	allowed := false
	f.refreshMu.Lock()
	cooldown := f.refreshCooldown
	if cooldown <= 0 {
		cooldown = DefaultRefreshCooldown
	}
	if prev, ok := f.lastRefresh[cacheKey]; !ok || !now.Before(prev.Add(cooldown)) {
		maxRefreshEntries := f.cacheMaxEntries
		if maxRefreshEntries <= 0 {
			maxRefreshEntries = DefaultCacheMaxEntries
		}
		if len(f.lastRefresh) >= maxRefreshEntries {
			for k, ts := range f.lastRefresh {
				if !now.Before(ts.Add(cooldown)) {
					delete(f.lastRefresh, k)
				}
			}
			if len(f.lastRefresh) >= maxRefreshEntries {
				// Evict only the single oldest entry rather than clearing all active cooldowns.
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, ts := range f.lastRefresh {
					if first || ts.Before(oldestTime) {
						oldestKey = k
						oldestTime = ts
						first = false
					}
				}
				if !first {
					// Fail closed if the oldest entry is still inside the cooldown window.
					if now.Before(oldestTime.Add(cooldown)) {
						f.refreshMu.Unlock()
						prof, fetchErr := f.fetchProfileResolved(ctx, profileURL, ValidateProfileURLWithOptions, false, false)
						return prof, false, fetchErr
					}
					delete(f.lastRefresh, oldestKey)
				}
			}
		}
		f.lastRefresh[cacheKey] = now
		allowed = true
	}
	f.refreshMu.Unlock()

	if !allowed {
		prof, fetchErr := f.fetchProfileResolved(ctx, profileURL, ValidateProfileURLWithOptions, false, false)
		return prof, false, fetchErr
	}
	prof, fetchErr := f.fetchProfileResolved(ctx, profileURL, ValidateProfileURLWithOptions, true, false)
	return prof, true, fetchErr
}

// FetchProfile fetches, verifies, and optionally caches the /.well-known/ucp profile
// for baseURL, coalescing concurrent misses/revalidations for the same URL.
// The returned [*Profile] is a deep copy safe for independent mutation.
func (f *Fetcher) FetchProfile(ctx context.Context, baseURL string) (*Profile, error) {
	return f.fetchProfileResolved(ctx, baseURL, EndpointURLWithOptions, false, false)
}

func (f *Fetcher) fetchProfileResolved(
	ctx context.Context,
	rawTarget string,
	resolve func(string, URLValidationOptions) (*url.URL, error),
	forceRefresh bool,
	readOnly bool,
) (*Profile, error) {
	start := f.clock()
	scrubbedBase := ScrubURLForTelemetry(rawTarget)
	ctx, endSpan := telemetry.StartDiscovery(ctx, f.hook, scrubbedBase)
	ev := telemetry.DiscoveryEvent{BaseURL: scrubbedBase}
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

	endpointURL, err := resolve(rawTarget, f.urlValidationOpts())
	if err != nil {
		ev.Err = err
		return nil, err
	}
	cacheKey := endpointURL.String()

	var staleETag string
	var staleProfile *Profile
	if f.cache != nil {
		if ent, fresh, found := f.cache.get(cacheKey); found {
			if fresh && !forceRefresh {
				ev.CacheHit = true
				ev.StatusCode = http.StatusOK
				ev.CacheOutcome = telemetry.CacheOutcomeHit
				if ent.profile != nil {
					ev.SpecVersion = ent.profile.UCP.Version
				}
				if readOnly {
					return ent.profile, nil
				}
				return f.cloneForReturn(ent.profile), nil
			}
			staleETag = ent.etag
			staleProfile = ent.profile
		}
	}

	if f.negCache != nil && !forceRefresh {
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
		case <-ctx.Done():
			ev.Err = ctx.Err()
			return nil, ctx.Err()
		case <-call.done:
			ev.StatusCode = call.statusCode
			ev.Revalidated = call.reval
			ev.CacheHit = call.reval
			ev.Err = call.err
			if call.profile != nil {
				ev.SpecVersion = call.profile.UCP.Version
			}
			if call.err != nil {
				return nil, call.err
			}
			if readOnly {
				return call.profile, nil
			}
			return f.cloneForReturn(call.profile), nil
		}
	}
	call := &inflightFetch{done: make(chan struct{})}
	f.inflight[cacheKey] = call
	f.inflightMu.Unlock()

	// Run network fetch detached from the leader's cancellation so a single
	// caller aborting/timing out never poisons coalesced waiters.
	fetchCtx := context.WithoutCancel(ctx)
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
			prof, statusCode, revalidated, err := f.fetchNetwork(fetchCtx, cacheKey, staleETag, staleProfile)
			call.profile = prof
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
			prof, statusCode, revalidated, err := f.fetchNetwork(fetchCtx, cacheKey, staleETag, staleProfile)
			call.profile = prof
			call.statusCode = statusCode
			call.reval = revalidated
			call.err = err
			if err != nil && f.negCache != nil && fetchCtx.Err() == nil {
				f.negCache.put(cacheKey, statusCode, err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		ev.Err = ctx.Err()
		return nil, ctx.Err()
	case <-call.done:
		ev.StatusCode = call.statusCode
		ev.Revalidated = call.reval
		ev.CacheHit = call.reval
		ev.Err = call.err
		if call.profile != nil {
			ev.SpecVersion = call.profile.UCP.Version
		}
		if call.err != nil {
			return nil, call.err
		}
		if readOnly {
			return call.profile, nil
		}
		return f.cloneForReturn(call.profile), nil
	}
}

func (f *Fetcher) fetchNetwork(ctx context.Context, cacheKey, staleETag string, staleProfile *Profile) (*Profile, int, bool, error) {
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
		return nil, 0, false, fmt.Errorf("discovery: building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if staleETag != "" {
		req.Header.Set("If-None-Match", staleETag)
	}
	telemetry.InjectHTTP(reqCtx, f.hook, req.Header)

	resp, err := f.client.Do(req) // #nosec G107,G704 -- URL validated by DiscoveryEndpoint and dialer hardened by SSRFDialControl
	if err != nil {
		return nil, 0, false, fmt.Errorf("discovery: fetching %s: %w", ScrubURLForTelemetry(cacheKey), err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: HTTP %d", ErrRedirectBlocked, resp.StatusCode)
	}

	cc := parseCacheControl(strings.Join(resp.Header.Values("Cache-Control"), ", "))
	newETag := resp.Header.Get("ETag")

	if resp.StatusCode == http.StatusNotModified {
		if f.negCache != nil {
			f.negCache.delete(cacheKey)
		}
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
		return nil, resp.StatusCode, false, &UnexpectedStatusError{StatusCode: resp.StatusCode, Detail: "HTTP 304 without cached entry"}
	}

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, false, &UnexpectedStatusError{StatusCode: resp.StatusCode}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("discovery: reading response: %w", err)
	}
	if int64(len(body)) > f.maxBodyBytes {
		return nil, resp.StatusCode, false, fmt.Errorf("%w: exceeded %d bytes", ErrResponseTooLarge, f.maxBodyBytes)
	}

	reg := f.specRegistry
	if reg == nil {
		reg = spec.DefaultRegistry()
	}
	decodeBody := body
	validateBody := body
	var valVersion string
	if f.codecRegistry != nil {
		var probe struct {
			UCP struct {
				Version string `json:"version"`
			} `json:"ucp"`
		}
		if err := json.Unmarshal(body, &probe); err != nil {
			return nil, resp.StatusCode, false, fmt.Errorf("discovery: decoding profile: %w", err)
		}
		valVersion = probe.UCP.Version
		if probe.UCP.Version != "" && !slices.Contains(reg.SupportedVersions(), probe.UCP.Version) {
			if c, ok := f.codecRegistry.Codec(probe.UCP.Version); ok {
				if rc, isRaw := c.(schema.RawVersionCodec); isRaw && rc != nil {
					normalized, normErr := rc.NormalizeRequestJSON("profile", body)
					if normErr != nil {
						return nil, resp.StatusCode, false, fmt.Errorf("discovery: normalizing %s profile: %w", probe.UCP.Version, normErr)
					}
					decodeBody = normalized
					validateBody = normalized
					valVersion = schema.SpecVersion
				}
			}
		}
	}
	var profile Profile
	if err := json.Unmarshal(decodeBody, &profile); err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("discovery: decoding profile: %w", err)
	}
	if valVersion == "" {
		valVersion = profile.UCP.Version
	}
	if hasExtendedServiceTransport(&profile) {
		if rewritten, ok := rewriteExtendedTransportsForSchemaValidation(validateBody); ok {
			validateBody = rewritten
		}
	}
	if err := reg.ValidateWirePayload(valVersion, "profile", validateBody); err != nil {
		return nil, resp.StatusCode, false, fmt.Errorf("discovery: validating profile schema: %w", err)
	}
	if err := VerifyProfileAuthoritiesWithOptions(&profile, f.urlValidationOpts()); err != nil {
		return nil, resp.StatusCode, false, err
	}

	if f.negCache != nil {
		f.negCache.delete(cacheKey)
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

// rewriteExtendedTransportsForSchemaValidation rewrites exact JSON string
// "connect" or "grpc" values of ucp.services.<svc>[i].transport to "rest" on a
// copy of body so Draft 2020-12 schema validation still enforces all other
// constraints (including additionalProperties: false).
func rewriteExtendedTransportsForSchemaValidation(body []byte) ([]byte, bool) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, false
	}
	rawUCP, ok := root["ucp"]
	if !ok {
		return nil, false
	}
	var ucpObj map[string]json.RawMessage
	if err := json.Unmarshal(rawUCP, &ucpObj); err != nil {
		return nil, false
	}
	rawServices, ok := ucpObj["services"]
	if !ok {
		return nil, false
	}
	var services map[string]json.RawMessage
	if err := json.Unmarshal(rawServices, &services); err != nil {
		return nil, false
	}
	changed := false
	for svcName, rawBindings := range services {
		var bindings []json.RawMessage
		if err := json.Unmarshal(rawBindings, &bindings); err != nil {
			continue
		}
		svcChanged := false
		for i, rawBinding := range bindings {
			var b map[string]json.RawMessage
			if err := json.Unmarshal(rawBinding, &b); err != nil {
				continue
			}
			rawTransport, hasTransport := b["transport"]
			if !hasTransport {
				continue
			}
			var transportVal string
			if err := json.Unmarshal(rawTransport, &transportVal); err != nil {
				continue
			}
			if !isExtendedServiceTransport(transportVal) {
				continue
			}
			b["transport"] = json.RawMessage(`"rest"`)
			updatedBinding, err := json.Marshal(b)
			if err != nil {
				return nil, false
			}
			bindings[i] = updatedBinding
			svcChanged = true
		}
		if svcChanged {
			updatedBindings, err := json.Marshal(bindings)
			if err != nil {
				return nil, false
			}
			services[svcName] = updatedBindings
			changed = true
		}
	}
	if !changed {
		return nil, false
	}
	updatedServices, err := json.Marshal(services)
	if err != nil {
		return nil, false
	}
	ucpObj["services"] = updatedServices
	updatedUCP, err := json.Marshal(ucpObj)
	if err != nil {
		return nil, false
	}
	root["ucp"] = updatedUCP
	out, err := json.Marshal(root)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (f *Fetcher) resolveTTL(cc cacheDirectives) time.Duration {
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

	if p.Keys != nil {
		out.Keys = slices.Clone(p.Keys)
	}
	if p.UCP.Services != nil {
		out.UCP.Services = make(map[string][]ServiceBinding, len(p.UCP.Services))
		for k, list := range p.UCP.Services {
			if list == nil {
				out.UCP.Services[k] = nil
				continue
			}
			cpList := make([]ServiceBinding, len(list))
			for i, b := range list {
				b.AllowedOrigins = slices.Clone(b.AllowedOrigins)
				b.Config = bytes.Clone(b.Config)
				cpList[i] = b
			}
			out.UCP.Services[k] = cpList
		}
	}
	if p.UCP.Capabilities != nil {
		out.UCP.Capabilities = make(map[string][]CapabilityEntry, len(p.UCP.Capabilities))
		for k, list := range p.UCP.Capabilities {
			if list == nil {
				out.UCP.Capabilities[k] = nil
				continue
			}
			cpList := make([]CapabilityEntry, len(list))
			for i, c := range list {
				c.Extends = slices.Clone(c.Extends)
				c.Config = bytes.Clone(c.Config)
				c.Extensions = schema.CloneExtensions(c.Extensions)
				cpList[i] = c
			}
			out.UCP.Capabilities[k] = cpList
		}
	}
	if p.UCP.PaymentHandlers != nil {
		out.UCP.PaymentHandlers = make(map[string][]PaymentHandlerEntry, len(p.UCP.PaymentHandlers))
		for k, list := range p.UCP.PaymentHandlers {
			if list == nil {
				out.UCP.PaymentHandlers[k] = nil
				continue
			}
			cpList := make([]PaymentHandlerEntry, len(list))
			for i, h := range list {
				h.Config = bytes.Clone(h.Config)
				cpList[i] = h
			}
			out.UCP.PaymentHandlers[k] = cpList
		}
	}
	if p.UCP.MapOrder != nil {
		out.UCP.MapOrder = make(map[string][]string, len(p.UCP.MapOrder))
		for k, order := range p.UCP.MapOrder {
			out.UCP.MapOrder[k] = slices.Clone(order)
		}
	}
	return &out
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

func (c *negativeCache) delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if idx, ok := c.index[key]; ok {
		delete(c.index, key)
		c.entries[idx] = negCacheEntry{}
	}
}
