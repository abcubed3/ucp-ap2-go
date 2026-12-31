package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/telemetry"
)

func sampleValidProfile(version string) Profile {
	return Profile{
		UCP: ProfileUCPMeta{
			Version: version,
			Services: map[string][]ServiceBinding{
				"dev.ucp.shopping": {
					{
						Version:   version,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint:  "https://shop.merchant.example/ucp",
					},
				},
			},
			Capabilities: map[string][]CapabilityEntry{
				schema.CapabilityCheckoutID: {
					{
						Version: version,
						Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
						Schema:  "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json",
					},
				},
			},
			PaymentHandlers: map[string][]PaymentHandlerEntry{},
		},
	}
}

func TestRejectHTTPAndRedirects(t *testing.T) {
	ctx := t.Context()
	f := NewFetcher(WithAllowPrivateNetworks(true))

	if _, err := ValidateHTTPSURL("http://merchant.example.com"); !errors.Is(err, ErrInsecureScheme) {
		t.Fatalf("ValidateHTTPSURL(http) err = %v, want ErrInsecureScheme", err)
	}
	if _, err := f.FetchProfile(ctx, "http://merchant.example.com"); !errors.Is(err, ErrInsecureScheme) {
		t.Fatalf("FetchProfile(http) err = %v, want ErrInsecureScheme", err)
	}

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com/.well-known/ucp", http.StatusFound)
	}))
	fRedirect := NewFetcher(WithHTTPClient(srv.Client()))
	if _, err := fRedirect.FetchProfile(ctx, "https://merchant.example.com"); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("FetchProfile(302) err = %v, want ErrRedirectBlocked", err)
	}
}

func TestRejectTrailingSlashAndUserinfo(t *testing.T) {
	invalid := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{"trailing slash root", "https://merchant.example.com/", ErrTrailingSlashDisallowed},
		{"trailing slash path", "https://merchant.example.com/ucp/", ErrTrailingSlashDisallowed},
		{"userinfo user:pass", "https://user:pass@merchant.example.com/ucp", ErrUserinfoDisallowed},
		{"userinfo user only", "https://alice@merchant.example.com/ucp", ErrUserinfoDisallowed},
		{"query string", "https://merchant.example.com/ucp?a=1", ErrQueryOrFragmentDisallowed},
		{"fragment", "https://merchant.example.com/ucp#frag", ErrQueryOrFragmentDisallowed},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateEndpointURL(tc.raw); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateEndpointURL(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
			}
		})
	}

	// Verify Punycode IDNA A-label normalization.
	u, err := ValidateEndpointURL("HTTPS://MÜNCHEN.EXAMPLE/ucp")
	if err != nil {
		t.Fatalf("ValidateEndpointURL(IDN) unexpected err = %v", err)
	}
	if u.Host != "xn--mnchen-3ya.example" {
		t.Fatalf("normalized Host = %q, want %q", u.Host, "xn--mnchen-3ya.example")
	}
}

func TestBlockLoopbackAndLinkLocalSSRF(t *testing.T) {
	blockedAddrs := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
		"100.64.0.1",
		"0.1.2.3",
		"192.0.2.1",
		"198.18.0.1",
		"240.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"2002::1",
		"2001::1",
	}
	for _, s := range blockedAddrs {
		addr := netip.MustParseAddr(s)
		if !IsBlockedAddr(addr) {
			t.Fatalf("IsBlockedAddr(%s) = false, want true", s)
		}
		if err := SSRFDialControl("tcp", "["+s+"]:443", nil); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("SSRFDialControl(%s) err = %v, want ErrSSRFBlocked", s, err)
		}
	}

	if IsBlockedAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("public IPv4 unexpectedly blocked")
	}

	// End-to-end loopback TLS server blocked by default Fetcher SSRF control.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(sampleValidProfile("2026-08-25"))
	}))
	defer srv.Close()

	f := NewFetcher()
	if _, err := f.FetchProfile(t.Context(), srv.URL); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("default FetchProfile(%s) err = %v, want ErrSSRFBlocked", srv.URL, err)
	}

	// Custom *http.Client without a custom DialContext must still enforce SSRF dial control.
	fCustom := NewFetcher(WithHTTPClient(&http.Client{Timeout: 2 * time.Second}))
	if _, err := fCustom.FetchProfile(t.Context(), srv.URL); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("custom-client FetchProfile(%s) err = %v, want ErrSSRFBlocked", srv.URL, err)
	}
}

func TestProfileFetchSingleflightCoalescesConcurrentMisses(t *testing.T) {
	var hits atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=60")
		_ = json.NewEncoder(w).Encode(sampleValidProfile("2026-08-25"))
	}))

	f := NewFetcher(WithHTTPClient(srv.Client()))

	const concurrency = 12
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	for range concurrency {
		wg.Go(func() {
			p, err := f.FetchProfile(t.Context(), "https://coalesce.example")
			if err != nil {
				errs <- err
				return
			}
			if p.UCP.Version != "2026-08-25" {
				errs <- fmt.Errorf("unexpected version %q", p.UCP.Version)
			}
		})
	}
	<-started
	time.Sleep(10 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent FetchProfile failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("origin hits = %d, want 1 (singleflight coalescing)", got)
	}
}

func TestVerifyAuthorityMerchantHostAllowedWithUCPSpecURL(t *testing.T) {
	// Merchant hosts on shop.acme-retail.com, while capabilities belong to ucp.dev!
	prof := sampleValidProfile("2026-08-25")
	if err := VerifyProfileAuthorities(&prof); err != nil {
		t.Fatalf("VerifyProfileAuthorities(valid) err = %v", err)
	}

	// IDNA uppercase authority host normalization.
	if err := VerifyAuthority("de.xn--mnchen-3ya.promo", "https://MÜNCHEN.DE/spec"); err != nil {
		t.Fatalf("VerifyAuthority(IDN) err = %v", err)
	}

	// Spoofed authority must be rejected, including dot-boundary bypasses.
	spoofs := []struct {
		id  string
		url string
	}{
		{"dev.ucp.shopping.checkout", "https://evil.example.com/spec"},
		{"dev.ucp_evil.checkout", "https://ucp.dev/spec"},
	}
	for _, tc := range spoofs {
		if err := VerifyAuthority(tc.id, tc.url); !errors.Is(err, ErrAuthorityMismatch) {
			t.Fatalf("VerifyAuthority(%q, %q) err = %v, want ErrAuthorityMismatch", tc.id, tc.url, err)
		}
	}
}

func TestVerifyProfileAuthoritiesRejectsMissingServiceAuthority(t *testing.T) {
	// Service lacking both Spec and Schema must fail with ErrAuthorityMismatch.
	missingBoth := sampleValidProfile("2026-08-25")
	missingBoth.UCP.Services["dev.ucp.shopping"] = []ServiceBinding{
		{
			Version:   "2026-08-25",
			Transport: "rest",
			Endpoint:  "https://shop.merchant.example/ucp",
		},
	}
	if err := VerifyProfileAuthorities(&missingBoth); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("VerifyProfileAuthorities(no spec or schema) err = %v, want ErrAuthorityMismatch", err)
	}

	// Service with empty Spec but valid binding Schema succeeds.
	onlySchema := sampleValidProfile("2026-08-25")
	onlySchema.UCP.Services["dev.ucp.shopping"][0].Spec = ""
	if err := VerifyProfileAuthorities(&onlySchema); err != nil {
		t.Fatalf("VerifyProfileAuthorities(binding schema only) err = %v", err)
	}

	// Service with valid Spec and binding lacking Schema succeeds.
	onlySpec := sampleValidProfile("2026-08-25")
	onlySpec.UCP.Services["dev.ucp.shopping"][0].Schema = ""
	if err := VerifyProfileAuthorities(&onlySpec); err != nil {
		t.Fatalf("VerifyProfileAuthorities(service spec only) err = %v", err)
	}

	// Capability and payment_handlers authority mismatches must be rejected.
	badCap := sampleValidProfile("2026-08-25")
	badCap.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Spec = "https://evil.example/spec"
	if err := VerifyProfileAuthorities(&badCap); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("VerifyProfileAuthorities(bad capability authority) err = %v, want ErrAuthorityMismatch", err)
	}

	badHandlerKey := sampleValidProfile("2026-08-25")
	badHandlerKey.UCP.PaymentHandlers["not_reverse_domain"] = []PaymentHandlerEntry{{ID: "h1", Version: "1.0"}}
	if err := VerifyProfileAuthorities(&badHandlerKey); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("VerifyProfileAuthorities(bad payment_handlers key) err = %v, want ErrAuthorityMismatch", err)
	}

	badHandlerSpec := sampleValidProfile("2026-08-25")
	badHandlerSpec.UCP.PaymentHandlers["com.example.card"] = []PaymentHandlerEntry{
		{ID: "card", Version: "1.0", Spec: "https://evil.example/card"},
	}
	if err := VerifyProfileAuthorities(&badHandlerSpec); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("VerifyProfileAuthorities(bad payment_handlers spec) err = %v, want ErrAuthorityMismatch", err)
	}
}

func TestProfileCacheETag304AndTTLExpirySynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		var noStore atomic.Bool
		currentVersion := "2026-08-25"
		currentETag := `"v1"`

		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if noStore.Load() {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(sampleValidProfile(currentVersion))
				return
			}
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("ETag", currentETag)
			if r.Header.Get("If-None-Match") == currentETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sampleValidProfile(currentVersion))
		}))

		f := NewFetcher(
			WithHTTPClient(srv.Client()),
			WithClock(time.Now),
			WithCacheMaxEntries(256),
		)

		// 1. Cold fetch populates cache.
		p1, err := f.FetchProfile(t.Context(), "https://merchant1.example")
		if err != nil {
			t.Fatalf("fetch 1: %v", err)
		}
		if p1.UCP.Version != "2026-08-25" || calls.Load() != 1 {
			t.Fatalf("fetch 1 calls=%d version=%s", calls.Load(), p1.UCP.Version)
		}

		// 2. Within 60s TTL -> pure cache hit, zero server requests.
		time.Sleep(30 * time.Second)
		p2, err := f.FetchProfile(t.Context(), "https://merchant1.example")
		if err != nil {
			t.Fatalf("fetch 2: %v", err)
		}
		if calls.Load() != 1 || p2.UCP.Version != "2026-08-25" {
			t.Fatalf("expected cache hit; calls=%d", calls.Load())
		}

		// 3. Past 60s TTL -> sends If-None-Match, gets 304 Not Modified, refreshes TTL.
		time.Sleep(31 * time.Second)
		p3, err := f.FetchProfile(t.Context(), "https://merchant1.example")
		if err != nil {
			t.Fatalf("fetch 3: %v", err)
		}
		if calls.Load() != 2 || p3.UCP.Version != "2026-08-25" {
			t.Fatalf("expected ETag 304 revalidation; calls=%d", calls.Load())
		}

		// 4. Subsequent hit within refreshed 60s TTL uses cache without hitting server.
		time.Sleep(10 * time.Second)
		if _, err := f.FetchProfile(t.Context(), "https://merchant1.example"); err != nil {
			t.Fatalf("fetch 4: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected hit after 304 refresh; calls=%d", calls.Load())
		}

		// 5. Cache-Control: no-store must never cache.
		noStore.Store(true)
		if _, err := f.FetchProfile(t.Context(), "https://nostore.example"); err != nil {
			t.Fatalf("nostore fetch 1: %v", err)
		}
		if _, err := f.FetchProfile(t.Context(), "https://nostore.example"); err != nil {
			t.Fatalf("nostore fetch 2: %v", err)
		}
		if calls.Load() != 4 {
			t.Fatalf("expected no-store to hit server twice; calls=%d", calls.Load())
		}

		// 6. Verify 256-entry LRU eviction cap.
		noStore.Store(false)
		for i := range 260 {
			host := fmt.Sprintf("https://lru-%03d.example", i)
			if _, err := f.FetchProfile(t.Context(), host); err != nil {
				t.Fatalf("LRU fetch %s: %v", host, err)
			}
		}
		if got := f.CacheLen(); got != DefaultCacheMaxEntries {
			t.Fatalf("CacheLen() = %d, want %d", got, DefaultCacheMaxEntries)
		}
	})
}

func TestResponseBodyLimitEnforced(t *testing.T) {
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 2048)))
	}))
	f := NewFetcher(
		WithHTTPClient(srv.Client()),
		WithMaxBodyBytes(1024),
		WithDisableCache(),
	)
	if _, err := f.FetchProfile(t.Context(), "https://merchant.example"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("FetchProfile(oversize) err = %v, want ErrResponseTooLarge", err)
	}
}

func TestLoopbackURLValidationAndActionableErrors(t *testing.T) {
	loopbackOpts := URLValidationOptions{AllowInsecureLoopback: true}

	for _, valid := range []string{
		"http://127.0.0.1:8080/ucp",
		"http://localhost:8080/ucp",
		"http://[::1]:8080/ucp",
	} {
		if _, err := ValidateEndpointURLWithOptions(valid, loopbackOpts); err != nil {
			t.Fatalf("ValidateEndpointURLWithOptions(%q, loopback=true) err = %v", valid, err)
		}
		if _, err := ValidateContinueURLWithOptions(valid+"?step=1", loopbackOpts); err != nil {
			t.Fatalf("ValidateContinueURLWithOptions(%q, loopback=true) err = %v", valid, err)
		}
		if _, err := EndpointURLWithOptions(valid, loopbackOpts); err != nil {
			t.Fatalf("EndpointURLWithOptions(%q, loopback=true) err = %v", valid, err)
		}
	}

	// Non-loopback HTTP targets must still be rejected even when AllowInsecureLoopback is true.
	for _, rejected := range []string{
		"http://10.0.0.1:8080/ucp",
		"http://192.168.1.50:8080/ucp",
		"http://merchant.example.com/ucp",
	} {
		_, err := ValidateEndpointURLWithOptions(rejected, loopbackOpts)
		if !errors.Is(err, ErrInsecureScheme) {
			t.Fatalf("ValidateEndpointURLWithOptions(%q, loopback=true) err = %v, want ErrInsecureScheme", rejected, err)
		}
		if !strings.Contains(err.Error(), "WithAllowInsecureLoopback(true)") {
			t.Fatalf("error %q should mention WithAllowInsecureLoopback(true)", err.Error())
		}
	}

	// Default strict HTTPS rejection must guide callers to WithAllowInsecureLoopback(true).
	_, strictErr := ValidateHTTPSURL("http://127.0.0.1:8080/ucp")
	if !errors.Is(strictErr, ErrInsecureScheme) || !strings.Contains(strictErr.Error(), "WithAllowInsecureLoopback(true)") {
		t.Fatalf("ValidateHTTPSURL(loopback) err = %v, want ErrInsecureScheme naming WithAllowInsecureLoopback(true)", strictErr)
	}

	// SSRF dial control errors must name WithAllowInsecureLoopback(true) / WithAllowPrivateNetworks(true).
	if err := SSRFDialControl("tcp", "127.0.0.1:443", nil); !errors.Is(err, ErrSSRFBlocked) || !strings.Contains(err.Error(), "WithAllowInsecureLoopback(true)") {
		t.Fatalf("SSRFDialControl(loopback) err = %v, want ErrSSRFBlocked naming WithAllowInsecureLoopback(true)", err)
	}
	if err := SSRFDialControl("tcp", "10.0.0.1:443", nil); !errors.Is(err, ErrSSRFBlocked) || !strings.Contains(err.Error(), "WithAllowPrivateNetworks(true)") {
		t.Fatalf("SSRFDialControl(10.0.0.1) err = %v, want ErrSSRFBlocked naming WithAllowPrivateNetworks(true)", err)
	}
	if err := loopbackOnlyDialControl("tcp", "127.0.0.1:8080", nil); err != nil {
		t.Fatalf("loopbackOnlyDialControl(127.0.0.1) err = %v", err)
	}
	if err := loopbackOnlyDialControl("tcp", "10.0.0.1:8080", nil); !errors.Is(err, ErrSSRFBlocked) || !strings.Contains(err.Error(), "WithAllowPrivateNetworks(true)") {
		t.Fatalf("loopbackOnlyDialControl(10.0.0.1) err = %v, want ErrSSRFBlocked naming WithAllowPrivateNetworks(true)", err)
	}

	// VerifyProfileAuthoritiesWithOptions allows loopback endpoints/continue_url while keeping authority URLs HTTPS-only.
	prof := sampleValidProfile("2026-08-25")
	prof.UCP.Services["dev.ucp.shopping"][0].Endpoint = "http://127.0.0.1:8080/ucp"
	prof.UCP.Services["dev.ucp.shopping"][0].ContinueURL = "http://localhost:8080/continue"

	if err := VerifyProfileAuthorities(&prof); !errors.Is(err, ErrInsecureScheme) {
		t.Fatalf("VerifyProfileAuthorities(loopback endpoint) err = %v, want ErrInsecureScheme", err)
	}
	if err := VerifyProfileAuthoritiesWithOptions(&prof, loopbackOpts); err != nil {
		t.Fatalf("VerifyProfileAuthoritiesWithOptions(loopback) err = %v", err)
	}
	prof.UCP.Services["dev.ucp.shopping"][0].Spec = "http://localhost:8080/spec"
	if err := VerifyProfileAuthoritiesWithOptions(&prof, loopbackOpts); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("VerifyProfileAuthoritiesWithOptions(http spec) err = %v, want ErrAuthorityMismatch", err)
	}
}

func TestScrubURLForTelemetry(t *testing.T) {
	if got := ScrubURLForTelemetry(""); got != "" {
		t.Fatalf("ScrubURLForTelemetry(\"\") = %q", got)
	}
	if got := ScrubURLForTelemetry("https://secret:pass@merchant.example.com/ucp?a=1"); got != "https://merchant.example.com/ucp?a=1" {
		t.Fatalf("ScrubURLForTelemetry(userinfo) = %q", got)
	}
	if got := ScrubURLForTelemetry("https://user:pass@bad host/ucp"); got != "https://bad host/ucp" {
		t.Fatalf("ScrubURLForTelemetry(malformed userinfo) = %q", got)
	}
	longURL := "https://merchant.example.com/" + strings.Repeat("a", 600)
	scrubbed := ScrubURLForTelemetry(longURL)
	if len(scrubbed) != 512 {
		t.Fatalf("len(ScrubURLForTelemetry(long)) = %d, want 512", len(scrubbed))
	}
}

type discoverySpanHookSpy struct {
	telemetry.NopHook
	mu       sync.Mutex
	events   []telemetry.DiscoveryEvent
	injected atomic.Int32
}

type discCtxKey struct{}

func (s *discoverySpanHookSpy) StartDiscovery(ctx context.Context, _ string) (context.Context, func(telemetry.DiscoveryEvent)) {
	return context.WithValue(ctx, discCtxKey{}, "active"), func(ev telemetry.DiscoveryEvent) {
		s.mu.Lock()
		s.events = append(s.events, ev)
		s.mu.Unlock()
	}
}

func (s *discoverySpanHookSpy) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(telemetry.NegotiateEvent)) {
	return ctx, func(telemetry.NegotiateEvent) {}
}

func (s *discoverySpanHookSpy) StartTransportCall(ctx context.Context, _, _, _ string) (context.Context, func(telemetry.TransportEvent)) {
	return ctx, func(telemetry.TransportEvent) {}
}

func (s *discoverySpanHookSpy) StartWebhook(ctx context.Context, _, _ string) (context.Context, func(telemetry.WebhookEvent)) {
	return ctx, func(telemetry.WebhookEvent) {}
}

func (s *discoverySpanHookSpy) StartAP2Bridge(ctx context.Context, _, _ string) (context.Context, func(telemetry.AP2BridgeEvent)) {
	return ctx, func(telemetry.AP2BridgeEvent) {}
}

func (s *discoverySpanHookSpy) ExtractHTTP(ctx context.Context, _ http.Header) context.Context {
	return ctx
}

func (s *discoverySpanHookSpy) InjectHTTP(ctx context.Context, h http.Header) {
	if ctx.Value(discCtxKey{}) == "active" {
		s.injected.Add(1)
		h.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	}
}

func (s *discoverySpanHookSpy) ExtractMeta(ctx context.Context, _ map[string]any) context.Context {
	return ctx
}

func (s *discoverySpanHookSpy) InjectMeta(context.Context, map[string]any) {}

func TestFetcherLoopbackAndTelemetrySpanPropagation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hook := &discoverySpanHookSpy{}
		var seenTraceparent atomic.Value

		const loopbackBase = "http://127.0.0.1:8080"
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenTraceparent.Store(r.Header.Get("traceparent"))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "max-age=60")
			prof := sampleValidProfile("2026-08-25")
			prof.UCP.Services["dev.ucp.shopping"][0].Endpoint = loopbackBase + "/ucp"
			_ = json.NewEncoder(w).Encode(prof)
		}))

		f := NewFetcher(
			WithHTTPClient(srv.Client()),
			WithClock(time.Now),
			WithAllowInsecureLoopback(true),
			WithTelemetryHook(hook),
		)
		prof, err := f.FetchProfile(t.Context(), loopbackBase)
		if err != nil {
			t.Fatalf("FetchProfile(loopback) err = %v", err)
		}
		if prof.UCP.Version != "2026-08-25" {
			t.Fatalf("Version = %q, want 2026-08-25", prof.UCP.Version)
		}
		if hook.injected.Load() != 1 || seenTraceparent.Load() != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
			t.Fatalf("expected traceparent injection under active span; injected=%d tp=%v", hook.injected.Load(), seenTraceparent.Load())
		}

		// Verify userinfo scrubbing on error event.
		if _, err := f.FetchProfile(t.Context(), "https://alice:secret@merchant.example.com"); !errors.Is(err, ErrUserinfoDisallowed) {
			t.Fatalf("FetchProfile(userinfo) err = %v, want ErrUserinfoDisallowed", err)
		}

		hook.mu.Lock()
		defer hook.mu.Unlock()
		if len(hook.events) != 2 {
			t.Fatalf("discovery events = %d, want 2", len(hook.events))
		}
		if hook.events[0].CacheOutcome != telemetry.CacheOutcomeMiss || hook.events[0].SpecVersion != "2026-08-25" {
			t.Fatalf("event[0] = %+v", hook.events[0])
		}
		if strings.Contains(hook.events[1].BaseURL, "secret") || hook.events[1].CacheOutcome != telemetry.CacheOutcomeError {
			t.Fatalf("event[1] leaked credentials or wrong outcome: %+v", hook.events[1])
		}
	})

	// Verify Fetcher with AllowInsecureLoopback(true) still blocks RFC 1918 dial targets.
	fNoCustom := NewFetcher(
		WithAllowInsecureLoopback(true),
		WithRequestTimeout(2*time.Second),
		WithCacheDefaultTTL(time.Minute),
		WithNegativeCache(0, 0),
	)
	if _, err := fNoCustom.FetchProfile(t.Context(), "https://10.0.0.1:8443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("FetchProfile(10.0.0.1 with loopback-only) err = %v, want ErrSSRFBlocked", err)
	}

	if _, err := ValidateContinueURL("https://merchant.example/continue"); err != nil {
		t.Fatalf("ValidateContinueURL err = %v", err)
	}
	if u, err := EndpointURL("https://merchant.example"); err != nil || u.Path != "/.well-known/ucp" {
		t.Fatalf("EndpointURL = (%v, %v)", u, err)
	}
	p := sampleValidProfile("2026-08-25")
	if CloneProfile(&p) == nil || CloneProfile(nil) != nil {
		t.Fatal("CloneProfile check failed")
	}
}

func TestFetcherMaxConcurrentFetchesBoundedAndNegativeCacheIsolationSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var inFlight atomic.Int32
		var maxSeen atomic.Int32
		gate := make(chan struct{})

		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.Host, "valid") {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "max-age=120")
				_ = json.NewEncoder(w).Encode(sampleValidProfile("2026-08-25"))
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			<-gate
			inFlight.Add(-1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))

		hook := &discoverySpanHookSpy{}
		const maxConc = 16
		f := NewFetcher(
			WithHTTPClient(srv.Client()),
			WithClock(time.Now),
			WithMaxConcurrentFetches(maxConc),
			WithCacheMaxEntries(8),
			WithNegativeCache(16, 15*time.Second),
			WithTelemetryHook(hook),
		)

		// 1. Populate valid LRU cache.
		for i := range 8 {
			if _, err := f.FetchProfile(t.Context(), fmt.Sprintf("https://valid-%d.example", i)); err != nil {
				t.Fatalf("valid fetch %d: %v", i, err)
			}
		}
		if f.CacheLen() != 8 {
			t.Fatalf("CacheLen = %d, want 8", f.CacheLen())
		}

		// 2. Launch 200 concurrent distinct tarpit URLs; semaphore must bound concurrency <= maxConc.
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() {
				_, _ = f.FetchProfile(t.Context(), fmt.Sprintf("https://tarpit-%03d.example", i))
			})
		}
		synctest.Wait()
		if got := maxSeen.Load(); got > maxConc {
			close(gate)
			wg.Wait()
			t.Fatalf("max concurrent network fetches = %d, exceeded cap %d", got, maxConc)
		}
		close(gate)
		wg.Wait()

		// 3. Valid LRU entries must NOT be evicted by negative-cache flood.
		if f.CacheLen() != 8 {
			t.Fatalf("CacheLen after tarpit flood = %d, want 8", f.CacheLen())
		}
		for i := range 8 {
			if _, err := f.FetchProfile(t.Context(), fmt.Sprintf("https://valid-%d.example", i)); err != nil {
				t.Fatalf("valid entry %d lost after tarpit flood: %v", i, err)
			}
		}

		// 4. Negative cache hit for recent failure returns error without hitting network, then expires after 15s.
		var negCalls atomic.Int32
		srvNeg := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			negCalls.Add(1)
			w.WriteHeader(http.StatusBadGateway)
		}))
		fNeg := NewFetcher(
			WithHTTPClient(srvNeg.Client()),
			WithClock(time.Now),
			WithNegativeCache(16, 15*time.Second),
			WithTelemetryHook(hook),
		)
		if _, err := fNeg.FetchProfile(t.Context(), "https://neg-target.example"); !errors.Is(err, ErrUnexpectedStatus) {
			t.Fatalf("first negative fetch err = %v, want ErrUnexpectedStatus", err)
		}
		if negCalls.Load() != 1 {
			t.Fatalf("negCalls = %d, want 1", negCalls.Load())
		}
		beforeHit := len(hook.events)
		if _, err := fNeg.FetchProfile(t.Context(), "https://neg-target.example"); !errors.Is(err, ErrUnexpectedStatus) {
			t.Fatalf("negative cache hit err = %v, want ErrUnexpectedStatus", err)
		}
		if negCalls.Load() != 1 {
			t.Fatalf("negative cache hit should not hit network; negCalls = %d", negCalls.Load())
		}
		if got := hook.events[beforeHit].CacheOutcome; got != telemetry.CacheOutcomeNegativeHit {
			t.Fatalf("CacheOutcome = %q, want %q", got, telemetry.CacheOutcomeNegativeHit)
		}

		time.Sleep(16 * time.Second)
		beforeRetry := len(hook.events)
		_, _ = fNeg.FetchProfile(t.Context(), "https://neg-target.example")
		if negCalls.Load() != 2 {
			t.Fatalf("after TTL expiry expected network retry; negCalls = %d", negCalls.Load())
		}
		if got := hook.events[beforeRetry].CacheOutcome; got != telemetry.CacheOutcomeError {
			t.Fatalf("CacheOutcome after TTL expiry = %q, want %q", got, telemetry.CacheOutcomeError)
		}
	})
}

func TestEndpointURLOriginRootAndValidateProfileURL(t *testing.T) {
	endpointCases := []struct {
		raw  string
		want string
	}{
		{"https://merchant.example", "https://merchant.example/.well-known/ucp"},
		{"https://merchant.example/", "https://merchant.example/.well-known/ucp"},
		{"https://merchant.example/shop", "https://merchant.example/.well-known/ucp"},
		{"https://merchant.example/shop/v1/", "https://merchant.example/.well-known/ucp"},
		{"https://merchant.example/.well-known/ucp", "https://merchant.example/.well-known/ucp"},
		{"https://merchant.example:8443/shop", "https://merchant.example:8443/.well-known/ucp"},
	}
	for _, tc := range endpointCases {
		u, err := EndpointURL(tc.raw)
		if err != nil {
			t.Fatalf("EndpointURL(%q) unexpected err = %v", tc.raw, err)
		}
		if u.String() != tc.want || u.Path != "/.well-known/ucp" {
			t.Fatalf("EndpointURL(%q) = %q (path=%q), want %q", tc.raw, u.String(), u.Path, tc.want)
		}
	}

	profileCases := []struct {
		raw      string
		opts     URLValidationOptions
		wantURL  string
		wantPath string
	}{
		{
			raw:      "https://agent.example/profiles/agent.json",
			wantURL:  "https://agent.example/profiles/agent.json",
			wantPath: "/profiles/agent.json",
		},
		{
			raw:      "HTTPS://MÜNCHEN.EXAMPLE/profiles/agent.json?v=1",
			wantURL:  "https://xn--mnchen-3ya.example/profiles/agent.json?v=1",
			wantPath: "/profiles/agent.json",
		},
		{
			raw:      "http://127.0.0.1:8080/profiles/agent.json",
			opts:     URLValidationOptions{AllowInsecureLoopback: true},
			wantURL:  "http://127.0.0.1:8080/profiles/agent.json",
			wantPath: "/profiles/agent.json",
		},
	}
	for _, tc := range profileCases {
		u, err := ValidateProfileURLWithOptions(tc.raw, tc.opts)
		if err != nil {
			t.Fatalf("ValidateProfileURLWithOptions(%q) unexpected err = %v", tc.raw, err)
		}
		if u.String() != tc.wantURL || u.Path != tc.wantPath {
			t.Fatalf("ValidateProfileURLWithOptions(%q) = %q (path=%q), want %q (path=%q)", tc.raw, u.String(), u.Path, tc.wantURL, tc.wantPath)
		}
	}

	if u, err := ValidateProfileURL("https://agent.example/profiles/agent.json"); err != nil || u.Path != "/profiles/agent.json" {
		t.Fatalf("ValidateProfileURL = (%v, %v)", u, err)
	}

	invalidProfiles := []struct {
		name    string
		raw     string
		opts    URLValidationOptions
		wantErr error
	}{
		{"http without loopback", "http://agent.example/profiles/agent.json", URLValidationOptions{}, ErrInsecureScheme},
		{"http non-loopback with loopback opt", "http://agent.example/profiles/agent.json", URLValidationOptions{AllowInsecureLoopback: true}, ErrInsecureScheme},
		{"ftp scheme", "ftp://agent.example/profiles/agent.json", URLValidationOptions{}, ErrInsecureScheme},
		{"userinfo", "https://user:pass@agent.example/profiles/agent.json", URLValidationOptions{}, ErrUserinfoDisallowed},
		{"fragment", "https://agent.example/profiles/agent.json#section", URLValidationOptions{}, ErrQueryOrFragmentDisallowed},
		{"empty fragment", "https://agent.example/profiles/agent.json#", URLValidationOptions{}, ErrQueryOrFragmentDisallowed},
	}
	for _, tc := range invalidProfiles {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateProfileURLWithOptions(tc.raw, tc.opts); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateProfileURLWithOptions(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestFetchProfileURLAndSubpathDiscoveryExactPaths(t *testing.T) {
	var hits atomic.Int32
	var mu sync.Mutex
	var paths []string

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path != "/profiles/agent.json" && r.URL.Path != "/.well-known/ucp" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=60")
		_ = json.NewEncoder(w).Encode(sampleValidProfile("2026-08-25"))
	}))

	f := NewFetcher(WithHTTPClient(srv.Client()))

	// 1. Direct FetchProfileURL preserves exact path and caches under exact normalized URL.
	p1, err := f.FetchProfileURL(t.Context(), "https://agent.example/profiles/agent.json")
	if err != nil {
		t.Fatalf("FetchProfileURL: %v", err)
	}
	if p1.UCP.Version != "2026-08-25" {
		t.Fatalf("FetchProfileURL version = %q, want 2026-08-25", p1.UCP.Version)
	}
	// Cache hit with uppercase host normalizing to the same cache key.
	if _, err := f.FetchProfileURL(t.Context(), "HTTPS://AGENT.EXAMPLE/profiles/agent.json"); err != nil {
		t.Fatalf("FetchProfileURL(cached): %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 network hit for cached FetchProfileURL, got %d", hits.Load())
	}

	// 2. Merchant FetchProfile with subpath resolves /.well-known/ucp at origin root.
	if _, err := f.FetchProfile(t.Context(), "https://merchant.example/shop"); err != nil {
		t.Fatalf("FetchProfile(subpath): %v", err)
	}
	// Root merchant URL hits the same cache entry as /shop.
	if _, err := f.FetchProfile(t.Context(), "https://merchant.example"); err != nil {
		t.Fatalf("FetchProfile(root): %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 total network hits, got %d", hits.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 2 || paths[0] != "/profiles/agent.json" || paths[1] != "/.well-known/ucp" {
		t.Fatalf("observed request paths = %v, want [/profiles/agent.json /.well-known/ucp]", paths)
	}

	// 3. FetchProfileURL preserves SSRF and redirect blocking.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(sampleValidProfile("2026-08-25"))
	}))
	defer tlsSrv.Close()
	if _, err := NewFetcher().FetchProfileURL(t.Context(), tlsSrv.URL+"/profiles/agent.json"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("FetchProfileURL(loopback SSRF) err = %v, want ErrSSRFBlocked", err)
	}
	redirSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example/profiles/agent.json", http.StatusFound)
	}))
	if _, err := NewFetcher(WithHTTPClient(redirSrv.Client())).FetchProfileURL(t.Context(), "https://agent.example/profiles/agent.json"); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("FetchProfileURL(redirect) err = %v, want ErrRedirectBlocked", err)
	}
}

func TestFetchProfileSchemaValidation(t *testing.T) {
	validWithExtensions := `{
		"ucp": {
			"version": "2026-08-25",
			"x_ucp_ext": {"flag": true},
			"services": {
				"dev.ucp.shopping": [
					{
						"version": "2026-08-25",
						"spec": "https://ucp.dev/2026-08-25/specification/overview",
						"transport": "rest",
						"schema": "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						"endpoint": "https://shop.merchant.example/ucp"
					},
					{
						"version": "2026-08-25",
						"spec": "https://ucp.dev/2026-08-25/specification/overview",
						"transport": "mcp",
						"schema": "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						"endpoint": "https://shop.merchant.example/mcp"
					}
				]
			},
			"capabilities": {
				"dev.ucp.shopping.checkout": [
					{
						"version": "2026-08-25",
						"spec": "https://ucp.dev/2026-08-25/specification/checkout",
						"schema": "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json",
						"x_cap_ext": "ok"
					}
				]
			},
			"payment_handlers": {
				"com.example.pay": [
					{
						"id": "h1",
						"version": "1",
						"spec": "https://example.com/ucp/pay",
						"config": {"mode": "test"}
					}
				]
			},
			"map_order": {
				"payment_handlers": ["com.example.pay"]
			}
		},
		"keys": [
			{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256", "x": "abc", "y": "def"}
		],
		"x_top_ext": "allowed"
	}`

	validEmptyHandlers := `{
		"ucp": {
			"version": "2026-08-25",
			"services": {},
			"payment_handlers": {}
		}
	}`

	invalidPayloads := []struct {
		name string
		body string
	}{
		{
			name: "missing payment_handlers",
			body: `{
				"ucp": {
					"version": "2026-08-25",
					"services": {}
				}
			}`,
		},
		{
			name: "legacy signing_keys rejected",
			body: `{
				"ucp": {
					"version": "2026-08-25",
					"services": {},
					"payment_handlers": {}
				},
				"signing_keys": [
					{"kty": "EC", "kid": "k1"}
				]
			}`,
		},
		{
			name: "ServiceBinding unknown field",
			body: `{
				"ucp": {
					"version": "2026-08-25",
					"services": {
						"dev.ucp.shopping": [
							{
								"version": "2026-08-25",
								"transport": "rest",
								"spec": "https://ucp.dev/2026-08-25/specification/overview",
								"unexpected_service_key": true
							}
						]
					},
					"payment_handlers": {}
				}
			}`,
		},
		{
			name: "ServiceBinding invalid transport",
			body: `{
				"ucp": {
					"version": "2026-08-25",
					"services": {
						"dev.ucp.shopping": [
							{
								"version": "2026-08-25",
								"transport": "soap",
								"spec": "https://ucp.dev/2026-08-25/specification/overview"
							}
						]
					},
					"payment_handlers": {}
				}
			}`,
		},
		{
			name: "SigningKey unknown field",
			body: `{
				"ucp": {
					"version": "2026-08-25",
					"services": {},
					"payment_handlers": {}
				},
				"keys": [
					{"kty": "EC", "kid": "k1", "unexpected_key_field": "bad"}
				]
			}`,
		},
		{
			name: "PaymentHandlerEntry unknown field",
			body: `{
				"ucp": {
					"version": "2026-08-25",
					"services": {},
					"payment_handlers": {
						"com.example.pay": [
							{"id": "h1", "version": "1", "unexpected_handler_field": true}
						]
					}
				}
			}`,
		},
		{
			name: "unregistered UCP version fails closed",
			body: `{"ucp": {"version": "2099-01-01", "services": {}, "payment_handlers": {}}}`,
		},
	}

	var currentBody atomic.Value
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = w.Write([]byte(currentBody.Load().(string)))
	}))

	// Valid profile with top-level and ucp extensions succeeds on both FetchProfile and FetchProfileURL.
	currentBody.Store(validWithExtensions)
	fValid := NewFetcher(WithHTTPClient(srv.Client()))
	if _, err := fValid.FetchProfile(t.Context(), "https://merchant.example"); err != nil {
		t.Fatalf("FetchProfile(valid with extensions) err = %v", err)
	}
	if _, err := fValid.FetchProfileURL(t.Context(), "https://agent.example/profiles/agent.json"); err != nil {
		t.Fatalf("FetchProfileURL(valid with extensions) err = %v", err)
	}

	// Valid profile with empty services and empty payment_handlers succeeds.
	currentBody.Store(validEmptyHandlers)
	fEmpty := NewFetcher(WithHTTPClient(srv.Client()))
	if _, err := fEmpty.FetchProfile(t.Context(), "https://merchant-empty.example"); err != nil {
		t.Fatalf("FetchProfile(empty payment_handlers) err = %v", err)
	}

	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(tc.body)
			f := NewFetcher(WithHTTPClient(srv.Client()), WithNegativeCache(0, 0))
			if _, err := f.FetchProfile(t.Context(), "https://merchant.example"); err == nil {
				t.Fatalf("FetchProfile(%s) succeeded, want schema validation error", tc.name)
			}
			if _, err := f.FetchProfileURL(t.Context(), "https://agent.example/profiles/agent.json"); err == nil {
				t.Fatalf("FetchProfileURL(%s) succeeded, want schema validation error", tc.name)
			}
			if f.CacheLen() != 0 {
				t.Fatalf("invalid profile must not be cached; CacheLen = %d", f.CacheLen())
			}
		})
	}

	// Custom spec.Registry via WithSpecRegistry validates custom versions.
	profileSchemaBytes, err := os.ReadFile("../spec/2026-08-25/schemas/profile.schema.json")
	if err != nil {
		t.Fatalf("ReadFile(profile.schema.json): %v", err)
	}
	customReg := spec.NewRegistry()
	if err := customReg.Register(spec.Bundle{
		Version: "2026-11-15",
		Schemas: map[string][]byte{"profile": profileSchemaBytes},
	}); err != nil {
		t.Fatalf("Register(2026-11-15): %v", err)
	}
	currentBody.Store(`{"ucp": {"version": "2026-11-15", "services": {}, "payment_handlers": {}}}`)
	fCustom := NewFetcher(WithHTTPClient(srv.Client()), WithSpecRegistry(customReg))
	prof, err := fCustom.FetchProfileURL(t.Context(), "https://agent.example/profiles/v2.json")
	if err != nil {
		t.Fatalf("FetchProfileURL(custom registry 2026-11-15) err = %v", err)
	}
	if prof.UCP.Version != "2026-11-15" {
		t.Fatalf("Version = %q, want 2026-11-15", prof.UCP.Version)
	}
}

func TestParseCacheControlMaxAgeOverflowAndBounds(t *testing.T) {
	maxDur := time.Duration(math.MaxInt64)
	cases := []struct {
		name      string
		header    string
		hasMaxAge bool
		wantAge   time.Duration
		noCache   bool
		noStore   bool
	}{
		{
			name:      "normal max-age",
			header:    "public, max-age=60",
			hasMaxAge: true,
			wantAge:   60 * time.Second,
		},
		{
			name:      "zero max-age",
			header:    "max-age=0",
			hasMaxAge: true,
			wantAge:   0,
		},
		{
			name:      "quoted max-age",
			header:    `max-age="120"`,
			hasMaxAge: true,
			wantAge:   120 * time.Second,
		},
		{
			name:      "max safe int64 seconds boundary",
			header:    "max-age=9223372036",
			hasMaxAge: true,
			wantAge:   9223372036 * time.Second,
		},
		{
			name:      "duration overflow boundary +1",
			header:    "max-age=9223372037",
			hasMaxAge: true,
			wantAge:   maxDur,
		},
		{
			name:      "duration overflow 10000000000",
			header:    "max-age=10000000000",
			hasMaxAge: true,
			wantAge:   maxDur,
		},
		{
			name:      "int64 ErrRange positive",
			header:    "max-age=99999999999999999999",
			hasMaxAge: true,
			wantAge:   maxDur,
		},
		{
			name:      "100 years",
			header:    "max-age=3153600000",
			hasMaxAge: true,
			wantAge:   3153600000 * time.Second,
		},
		{
			name:      "negative max-age rejected",
			header:    "max-age=-1",
			hasMaxAge: false,
		},
		{
			name:      "negative ErrRange rejected",
			header:    "max-age=-99999999999999999999",
			hasMaxAge: false,
		},
		{
			name:      "non-numeric rejected",
			header:    "max-age=99999999999999999999abc",
			hasMaxAge: false,
		},
		{
			name:      "no-cache with large max-age",
			header:    "no-cache, max-age=10000000000",
			hasMaxAge: true,
			wantAge:   maxDur,
			noCache:   true,
		},
		{
			name:    "no-store",
			header:  "no-store",
			noStore: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCacheControl(tc.header)
			if got.hasMaxAge != tc.hasMaxAge || got.maxAge != tc.wantAge || got.noCache != tc.noCache || got.noStore != tc.noStore {
				t.Fatalf("parseCacheControl(%q) = %+v, want hasMaxAge=%v maxAge=%v noCache=%v noStore=%v",
					tc.header, got, tc.hasMaxAge, tc.wantAge, tc.noCache, tc.noStore)
			}
			if got.maxAge < 0 {
				t.Fatalf("parseCacheControl(%q) produced negative maxAge %v", tc.header, got.maxAge)
			}
		})
	}
}

func TestResolveTTLCapsDefaultAndMaxAge(t *testing.T) {
	fDefault := NewFetcher()
	if got := fDefault.resolveTTL(parseCacheControl("max-age=10000000000")); got != DefaultCacheMaxTTL {
		t.Fatalf("resolveTTL(overflow) = %v, want %v", got, DefaultCacheMaxTTL)
	}
	if got := fDefault.resolveTTL(parseCacheControl("max-age=99999999999999999999")); got != DefaultCacheMaxTTL {
		t.Fatalf("resolveTTL(ErrRange) = %v, want %v", got, DefaultCacheMaxTTL)
	}
	if got := fDefault.resolveTTL(parseCacheControl("max-age=3153600000")); got != DefaultCacheMaxTTL {
		t.Fatalf("resolveTTL(100y) = %v, want %v", got, DefaultCacheMaxTTL)
	}
	if got := fDefault.resolveTTL(parseCacheControl("max-age=0")); got != 0 {
		t.Fatalf("resolveTTL(max-age=0) = %v, want 0", got)
	}
	if got := fDefault.resolveTTL(parseCacheControl("no-cache, max-age=10000000000")); got != 0 {
		t.Fatalf("resolveTTL(no-cache) = %v, want 0", got)
	}
	if got := fDefault.resolveTTL(cacheDirectives{hasMaxAge: true, maxAge: -5 * time.Second}); got != 0 {
		t.Fatalf("resolveTTL(negative directive) = %v, want 0", got)
	}

	// Default TTL larger than DefaultCacheMaxTTL respects cacheMaxTTL consistently.
	fLargeDefault := NewFetcher(WithCacheDefaultTTL(48 * time.Hour))
	if got := fLargeDefault.resolveTTL(parseCacheControl("")); got != DefaultCacheMaxTTL {
		t.Fatalf("resolveTTL(large default without max override) = %v, want %v", got, DefaultCacheMaxTTL)
	}

	// Custom WithCacheMaxTTL raises or lowers the cap cleanly.
	fCustomMax := NewFetcher(WithCacheDefaultTTL(48*time.Hour), WithCacheMaxTTL(72*time.Hour))
	if got := fCustomMax.resolveTTL(parseCacheControl("")); got != 48*time.Hour {
		t.Fatalf("resolveTTL(48h default with 72h max) = %v, want 48h", got)
	}
	if got := fCustomMax.resolveTTL(parseCacheControl("max-age=99999999999999999999")); got != 72*time.Hour {
		t.Fatalf("resolveTTL(ErrRange with 72h max) = %v, want 72h", got)
	}

	fLowMax := NewFetcher(WithCacheMaxTTL(2 * time.Minute))
	if got := fLowMax.resolveTTL(parseCacheControl("")); got != 2*time.Minute {
		t.Fatalf("resolveTTL(5m default with 2m max) = %v, want 2m", got)
	}
}

func TestProfileCacheMaxAgeOverflowAndPinningBoundedSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		startProfileServer := func(t *testing.T, cacheControl string, hits *atomic.Int32) *httptest.Server {
			t.Helper()
			return httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Cache-Control", cacheControl)
				w.Header().Set("ETag", `"v1"`)
				if r.Header.Get("If-None-Match") == `"v1"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(sampleValidProfile("2026-08-25"))
			}))
		}

		// 1. Overflow check: max-age=10000000000 must cache cleanly instead of wrapping negative,
		// and revalidate after DefaultCacheMaxTTL.
		var overflowHits atomic.Int32
		overflowSrv := startProfileServer(t, "max-age=10000000000", &overflowHits)
		overflowFetcher := NewFetcher(
			WithHTTPClient(overflowSrv.Client()),
			WithClock(time.Now),
		)
		if _, err := overflowFetcher.FetchProfile(t.Context(), "https://overflow.example"); err != nil {
			t.Fatalf("overflow fetch 1: %v", err)
		}
		time.Sleep(1 * time.Second)
		if _, err := overflowFetcher.FetchProfile(t.Context(), "https://overflow.example"); err != nil {
			t.Fatalf("overflow fetch 2: %v", err)
		}
		if got := overflowHits.Load(); got != 1 {
			t.Fatalf("overflowHits after 1s = %d, want 1 (cache hit)", got)
		}
		time.Sleep(DefaultCacheMaxTTL)
		if _, err := overflowFetcher.FetchProfile(t.Context(), "https://overflow.example"); err != nil {
			t.Fatalf("overflow fetch 3: %v", err)
		}
		if got := overflowHits.Load(); got != 2 {
			t.Fatalf("overflowHits after DefaultCacheMaxTTL = %d, want 2 (revalidated)", got)
		}

		// 2. ErrRange check: max-age=99999999999999999999 must saturate to cacheMaxTTL.
		var rangeHits atomic.Int32
		rangeSrv := startProfileServer(t, "max-age=99999999999999999999", &rangeHits)
		rangeFetcher := NewFetcher(
			WithHTTPClient(rangeSrv.Client()),
			WithClock(time.Now),
		)
		if _, err := rangeFetcher.FetchProfile(t.Context(), "https://errrange.example"); err != nil {
			t.Fatalf("errrange fetch 1: %v", err)
		}
		time.Sleep(DefaultCacheMaxTTL - time.Second)
		if _, err := rangeFetcher.FetchProfile(t.Context(), "https://errrange.example"); err != nil {
			t.Fatalf("errrange fetch 2: %v", err)
		}
		if got := rangeHits.Load(); got != 1 {
			t.Fatalf("rangeHits before DefaultCacheMaxTTL = %d, want 1 (cache hit)", got)
		}
		time.Sleep(2 * time.Second)
		if _, err := rangeFetcher.FetchProfile(t.Context(), "https://errrange.example"); err != nil {
			t.Fatalf("errrange fetch 3: %v", err)
		}
		if got := rangeHits.Load(); got != 2 {
			t.Fatalf("rangeHits after DefaultCacheMaxTTL = %d, want 2 (revalidated)", got)
		}

		// 3. Pinning check: max-age=3153600000 (100 years) must expire and revalidate after cacheMaxTTL.
		var pinHits atomic.Int32
		pinSrv := startProfileServer(t, "max-age=3153600000", &pinHits)
		pinFetcher := NewFetcher(
			WithHTTPClient(pinSrv.Client()),
			WithClock(time.Now),
			WithCacheMaxTTL(1*time.Hour),
		)
		if _, err := pinFetcher.FetchProfile(t.Context(), "https://pin.example"); err != nil {
			t.Fatalf("pin fetch 1: %v", err)
		}
		time.Sleep(30 * time.Minute)
		if _, err := pinFetcher.FetchProfile(t.Context(), "https://pin.example"); err != nil {
			t.Fatalf("pin fetch 2: %v", err)
		}
		if got := pinHits.Load(); got != 1 {
			t.Fatalf("pinHits within custom cacheMaxTTL = %d, want 1 (cache hit)", got)
		}
		time.Sleep(30 * 24 * time.Hour)
		if _, err := pinFetcher.FetchProfile(t.Context(), "https://pin.example"); err != nil {
			t.Fatalf("pin fetch 3: %v", err)
		}
		if got := pinHits.Load(); got != 2 {
			t.Fatalf("pinHits after cacheMaxTTL = %d, want 2 (revalidated)", got)
		}

		// 4. max-age=0 must still trigger immediate revalidation.
		var zeroHits atomic.Int32
		zeroSrv := startProfileServer(t, "max-age=0", &zeroHits)
		zeroFetcher := NewFetcher(
			WithHTTPClient(zeroSrv.Client()),
			WithClock(time.Now),
		)
		if _, err := zeroFetcher.FetchProfile(t.Context(), "https://zero.example"); err != nil {
			t.Fatalf("zero fetch 1: %v", err)
		}
		if _, err := zeroFetcher.FetchProfile(t.Context(), "https://zero.example"); err != nil {
			t.Fatalf("zero fetch 2: %v", err)
		}
		if got := zeroHits.Load(); got != 2 {
			t.Fatalf("zeroHits with max-age=0 = %d, want 2 (immediate revalidation)", got)
		}
	})
}

func TestCloneProfileDeepCopy(t *testing.T) {
	orig := sampleValidProfile("2026-08-25")
	orig.Keys = []SigningKey{{Kty: "EC", Crv: "P-256", Kid: "k1"}}
	orig.UCP.Services["dev.ucp.shopping"][0].AllowedOrigins = []string{"https://agent.example"}
	orig.UCP.Services["dev.ucp.shopping"][0].Config = json.RawMessage(`{"a":1}`)
	orig.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Extends = []string{"dev.ucp.shopping.base"}
	orig.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Config = json.RawMessage(`{"b":2}`)
	orig.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Extensions = map[string]json.RawMessage{"com.vendor.x": json.RawMessage(`"v"`)}
	orig.UCP.PaymentHandlers = map[string][]PaymentHandlerEntry{
		"com.example.card": {{ID: "card", Version: "1.0", Config: json.RawMessage(`{"c":3}`)}},
	}
	orig.UCP.MapOrder = map[string][]string{"payment_handlers": {"com.example.card"}}

	cloned := CloneProfile(&orig)
	if cloned == nil {
		t.Fatal("CloneProfile returned nil")
	}
	cloned.Keys[0].Kid = "mutated"
	cloned.UCP.Services["dev.ucp.shopping"][0].AllowedOrigins[0] = "https://mutated.example"
	cloned.UCP.Services["dev.ucp.shopping"][0].Config[0] = 'X'
	cloned.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Extends[0] = "mutated"
	cloned.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Config[0] = 'X'
	cloned.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Extensions["com.vendor.x"] = json.RawMessage(`"mutated"`)
	cloned.UCP.PaymentHandlers["com.example.card"][0].Config[0] = 'X'
	cloned.UCP.MapOrder["payment_handlers"][0] = "mutated"

	if orig.Keys[0].Kid != "k1" ||
		orig.UCP.Services["dev.ucp.shopping"][0].AllowedOrigins[0] != "https://agent.example" ||
		string(orig.UCP.Services["dev.ucp.shopping"][0].Config) != `{"a":1}` ||
		orig.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Extends[0] != "dev.ucp.shopping.base" ||
		string(orig.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Config) != `{"b":2}` ||
		string(orig.UCP.Capabilities["dev.ucp.shopping.checkout"][0].Extensions["com.vendor.x"]) != `"v"` ||
		string(orig.UCP.PaymentHandlers["com.example.card"][0].Config) != `{"c":3}` ||
		orig.UCP.MapOrder["payment_handlers"][0] != "com.example.card" {
		t.Fatalf("CloneProfile mutation leaked into original: %+v", orig)
	}
}

func TestFetchProfileURLLegacy20260408And20260123MinifiedAndStandard(t *testing.T) {
	minified20260408 := `{"keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"},{"kty":"OKP","use":"enc","kid":"enc-x1","crv":"X25519","x":"QZ3G0FHgwBIWoN6xkQPPLxIqnU0qkWVqXQjvFeNJLH8"}],"signing_keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"}],"ucp":{"version":"2026-04-08","services":{"dev.ucp.shopping":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/overview","transport":"rest","schema":"https://ucp.dev/2026-04-08/services/shopping/rest.openapi.json"}]},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/checkout","schema":"https://ucp.dev/2026-04-08/schemas/shopping/checkout.json"}],"dev.ucp.shopping.fulfillment":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/fulfillment","schema":"https://ucp.dev/2026-04-08/schemas/shopping/fulfillment.json","extends":"dev.ucp.shopping.checkout"}],"dev.ucp.shopping.cart":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/cart","schema":"https://ucp.dev/2026-04-08/schemas/shopping/cart.json"}],"dev.ucp.shopping.discount":[{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/discount","schema":"https://ucp.dev/2026-04-08/schemas/shopping/discount.json","extends":["dev.ucp.shopping.cart","dev.ucp.shopping.checkout"]}]},"payment_handlers":{"com.google.pay":[{"id":"gpay_01_23","version":"2026-01-23","spec":"https://pay.google.com/gp/p/ucp/2026-01-23","schema":"https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json","available_instruments":[{"type":"card"}]}]}}}`

	minified20260123 := `{"keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"},{"kty":"OKP","use":"enc","kid":"enc-x1","crv":"X25519","x":"QZ3G0FHgwBIWoN6xkQPPLxIqnU0qkWVqXQjvFeNJLH8"}],"signing_keys":[{"kty":"EC","use":"sig","alg":"ES256","kid":"sig-k1","crv":"P-256","x":"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA","y":"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY"}],"ucp":{"version":"2026-01-23","services":{"dev.ucp.shopping":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/overview","transport":"rest","schema":"https://ucp.dev/2026-01-23/services/shopping/openapi.json"}]},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/checkout","schema":"https://ucp.dev/2026-01-23/schemas/shopping/checkout.json"}],"dev.ucp.shopping.fulfillment":[{"version":"2026-01-23","spec":"https://ucp.dev/2026-01-23/specification/fulfillment","schema":"https://ucp.dev/2026-01-23/schemas/shopping/fulfillment.json","extends":"dev.ucp.shopping.checkout"}]},"payment_handlers":{"com.google.pay":[{"id":"gpay_01_23","version":"2026-01-23","spec":"https://pay.google.com/gp/p/ucp/2026-01-23","schema":"https://pay.google.com/gp/p/ucp/2026-01-23/schemas/config.json"}]}}}`

	pretty20260408 := "{\n  \"keys\": [\n    {\"kty\":\"EC\",\"use\":\"sig\",\"alg\":\"ES256\",\"kid\":\"sig-k1\",\"crv\":\"P-256\",\"x\":\"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA\",\"y\":\"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY\"}\n  ],\n  \"signing_keys\": [\n    {\"kty\":\"EC\",\"use\":\"sig\",\"alg\":\"ES256\",\"kid\":\"sig-k1\",\"crv\":\"P-256\",\"x\":\"WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbWvPzpPS8LA\",\"y\":\"sP4jHHxYqC89HBo8TjrtVOAGHfJDflYxw7MFMxuFMPY\"}\n  ],\n  \"ucp\": {\n    \"version\": \"2026-04-08\",\n    \"services\": {},\n    \"capabilities\": {\n      \"dev.ucp.shopping.checkout\": [{\"version\":\"2026-04-08\",\"spec\":\"https://ucp.dev/2026-04-08/specification/checkout\"}],\n      \"dev.ucp.shopping.fulfillment\": [{\"version\":\"2026-04-08\",\"spec\":\"https://ucp.dev/2026-04-08/specification/fulfillment\",\"extends\":\"dev.ucp.shopping.checkout\"}]\n    },\n    \"payment_handlers\": {}\n  }\n}"

	badAuthority := `{"ucp":{"version":"2026-04-08","services":{},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-04-08","spec":"https://evil.example/checkout"}]},"payment_handlers":{}}}`
	unknownVersion := `{"ucp":{"version":"2099-01-01","services":{},"payment_handlers":{}}}`

	bodies := map[string]string{
		"/profiles/ucp.json":            minified20260408,
		"/.well-known/ucp.json":         pretty20260408,
		"/profiles/2026-01-23/ucp.json": minified20260123,
		"/bad-authority.json":           badAuthority,
		"/unknown-version.json":         unknownVersion,
	}

	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))

	// Default fetcher (without WithLegacyCodecs) MUST fail closed on legacy profiles.
	strictFetcher := NewFetcher(WithHTTPClient(srv.Client()), WithNegativeCache(0, 0))
	for _, path := range []string{"/profiles/ucp.json", "/.well-known/ucp.json", "/profiles/2026-01-23/ucp.json"} {
		if _, err := strictFetcher.FetchProfileURL(t.Context(), "https://agent.example"+path); err == nil {
			t.Fatalf("default FetchProfileURL(%s) succeeded, want fail-closed error", path)
		}
	}

	// Fetcher with WithLegacyCodecs accepts minified and pretty-printed 2026-04-08 and 2026-01-23 profiles.
	legacyFetcher := NewFetcher(
		WithHTTPClient(srv.Client()),
		WithLegacyCodecs(),
		WithNegativeCache(0, 0),
	)
	for _, tc := range []struct {
		path    string
		wantVer string
		wantKey int
	}{
		{"/profiles/ucp.json", "2026-04-08", 2},
		{"/.well-known/ucp.json", "2026-04-08", 1},
		{"/profiles/2026-01-23/ucp.json", "2026-01-23", 2},
	} {
		prof, err := legacyFetcher.FetchProfileURL(t.Context(), "https://agent.example"+tc.path)
		if err != nil {
			t.Fatalf("legacy FetchProfileURL(%s): %v", tc.path, err)
		}
		if prof.UCP.Version != tc.wantVer {
			t.Fatalf("%s version = %q, want %q", tc.path, prof.UCP.Version, tc.wantVer)
		}
		if len(prof.Keys) != tc.wantKey {
			t.Fatalf("%s len(Keys) = %d, want %d", tc.path, len(prof.Keys), tc.wantKey)
		}
		if ext := prof.UCP.Capabilities[schema.FulfillmentExtensionID][0].Extends; len(ext) != 1 || ext[0] != schema.CapabilityCheckoutID {
			t.Fatalf("%s fulfillment extends = %v, want [%s]", tc.path, ext, schema.CapabilityCheckoutID)
		}
	}

	// WithLegacyCodecs still fails closed on authority mismatch and unknown versions.
	if _, err := legacyFetcher.FetchProfileURL(t.Context(), "https://agent.example/bad-authority.json"); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("bad-authority err = %v, want ErrAuthorityMismatch", err)
	}
	if _, err := legacyFetcher.FetchProfileURL(t.Context(), "https://agent.example/unknown-version.json"); err == nil {
		t.Fatal("unknown-version succeeded with WithLegacyCodecs, want error")
	}
}

func TestUnexpectedStatusErrorStructuredStatusCode(t *testing.T) {
	statuses := []int{
		http.StatusNotFound,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable,
		http.StatusNotModified,
	}
	for _, wantStatus := range statuses {
		t.Run(http.StatusText(wantStatus), func(t *testing.T) {
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(wantStatus)
			}))
			f := NewFetcher(WithHTTPClient(srv.Client()), WithDisableCache())

			for _, call := range []struct {
				name string
				fn   func() error
			}{
				{
					name: "FetchProfileURL",
					fn: func() error {
						_, err := f.FetchProfileURL(t.Context(), "https://agent.example/profile.json")
						return err
					},
				},
				{
					name: "FetchProfile",
					fn: func() error {
						_, err := f.FetchProfile(t.Context(), "https://agent.example")
						return err
					},
				},
				{
					name: "FetchDocument",
					fn: func() error {
						_, err := f.FetchDocument(t.Context(), "https://agent.example/doc.json")
						return err
					},
				},
			} {
				err := call.fn()
				if wantStatus == http.StatusNotModified && call.name == "FetchDocument" {
					// FetchDocument treats 3xx (including 304) as ErrRedirectBlocked.
					if !errors.Is(err, ErrRedirectBlocked) {
						t.Fatalf("%s(%d) err = %v, want errors.Is(ErrRedirectBlocked)", call.name, wantStatus, err)
					}
					continue
				}
				if !errors.Is(err, ErrUnexpectedStatus) {
					t.Fatalf("%s(%d) err = %v, want errors.Is(ErrUnexpectedStatus)", call.name, wantStatus, err)
				}
				var statusErr *UnexpectedStatusError
				if !errors.As(err, &statusErr) {
					t.Fatalf("%s(%d) err = %v (%T), want *UnexpectedStatusError", call.name, wantStatus, err, err)
				}
				if statusErr.StatusCode != wantStatus {
					t.Fatalf("%s(%d) StatusCode = %d, want %d", call.name, wantStatus, statusErr.StatusCode, wantStatus)
				}
			}
		})
	}
}

func TestFetchDocumentConditionalAndUncachedFetchDocument(t *testing.T) {
	t.Parallel()

	var (
		hits        atomic.Int32
		lastIfMatch atomic.Value
	)
	const (
		wantETag = `"doc-v1"`
		wantCC   = "public, max-age=300"
		wantBody = `{"ok":true}`
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		inm := r.Header.Get("If-None-Match")
		lastIfMatch.Store(inm)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", wantETag)
		w.Header().Set("Cache-Control", wantCC)
		if inm == wantETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(wantBody))
	}))
	defer srv.Close()

	f := NewFetcher(
		WithHTTPClient(srv.Client()),
		WithAllowPrivateNetworks(true),
	)

	// 1. Initial conditional fetch without If-None-Match returns 200 + metadata.
	resp, err := f.FetchDocumentConditional(t.Context(), srv.URL+"/doc.json", "")
	if err != nil {
		t.Fatalf("FetchDocumentConditional initial: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if string(resp.Body) != wantBody {
		t.Fatalf("Body = %q, want %q", resp.Body, wantBody)
	}
	if resp.ETag != wantETag {
		t.Fatalf("ETag = %q, want %q", resp.ETag, wantETag)
	}
	if resp.CacheControl != wantCC {
		t.Fatalf("CacheControl = %q, want %q", resp.CacheControl, wantCC)
	}

	// 2. Conditional fetch with matching ETag returns 304 and nil Body.
	resp304, err := f.FetchDocumentConditional(t.Context(), srv.URL+"/doc.json", wantETag)
	if err != nil {
		t.Fatalf("FetchDocumentConditional 304: %v", err)
	}
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("StatusCode = %d, want %d", resp304.StatusCode, http.StatusNotModified)
	}
	if resp304.Body != nil {
		t.Fatalf("Body = %q, want nil on 304", resp304.Body)
	}
	if resp304.ETag != wantETag || resp304.CacheControl != wantCC {
		t.Fatalf("304 headers = (%q, %q), want (%q, %q)", resp304.ETag, resp304.CacheControl, wantETag, wantCC)
	}
	if got, _ := lastIfMatch.Load().(string); got != wantETag {
		t.Fatalf("If-None-Match = %q, want %q", got, wantETag)
	}

	// 3. FetchDocument remains strictly uncached on every call.
	before := hits.Load()
	for i := range 3 {
		body, err := f.FetchDocument(t.Context(), srv.URL+"/doc.json")
		if err != nil {
			t.Fatalf("FetchDocument[%d]: %v", i, err)
		}
		if string(body) != wantBody {
			t.Fatalf("FetchDocument[%d] body = %q, want %q", i, body, wantBody)
		}
	}
	if got := hits.Load() - before; got != 3 {
		t.Fatalf("FetchDocument issued %d upstream GETs, want 3 (uncached)", got)
	}
}

func TestFetchDocumentConditionalGuardrails(t *testing.T) {
	t.Parallel()

	// Redirects (other than 304) remain blocked.
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer redirSrv.Close()

	fRedir := NewFetcher(WithHTTPClient(redirSrv.Client()), WithAllowPrivateNetworks(true))
	if _, err := fRedir.FetchDocumentConditional(t.Context(), redirSrv.URL+"/doc.json", ""); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("redirect err = %v, want ErrRedirectBlocked", err)
	}

	// maxBodyBytes limit remains enforced.
	bigSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"0123456789abcdef"}`))
	}))
	defer bigSrv.Close()

	fBig := NewFetcher(
		WithHTTPClient(bigSrv.Client()),
		WithAllowPrivateNetworks(true),
		WithMaxBodyBytes(8),
	)
	if _, err := fBig.FetchDocumentConditional(t.Context(), bigSrv.URL+"/doc.json", ""); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversize err = %v, want ErrResponseTooLarge", err)
	}

	// SSRF dial controls remain enforced.
	fStrict := NewFetcher()
	if _, err := fStrict.FetchDocumentConditional(t.Context(), "https://169.254.169.254/doc.json", ""); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("SSRF err = %v, want ErrSSRFBlocked", err)
	}
}

func TestFetchProfileMutationIsolationAndReadOnlyPointerReuse(t *testing.T) {
	prof := sampleValidProfile(schema.SpecVersion)
	prof.Keys = []SigningKey{{Kty: "EC", Crv: "P-256", Kid: "k1", Use: "sig", Alg: "ES256", X: "aaa", Y: "bbb"}}
	payload, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(payload)
	}))

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	f := NewFetcher(WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))

	// 1. FetchProfileURL returns a clone; mutating it must not affect the cached entry.
	p1, err := f.FetchProfileURL(t.Context(), "https://merchant.example/profile.json")
	if err != nil {
		t.Fatalf("FetchProfileURL: %v", err)
	}
	p1.UCP.Version = "mutated"
	p1.Keys[0].Kid = "mutated-kid"
	p1.UCP.Capabilities["injected.cap"] = []CapabilityEntry{{Version: "1"}}

	p2, err := f.FetchProfileURL(t.Context(), "https://merchant.example/profile.json")
	if err != nil {
		t.Fatalf("FetchProfileURL(2): %v", err)
	}
	if p2 == p1 {
		t.Fatal("FetchProfileURL returned same pointer across calls, want independent clones")
	}
	if p2.UCP.Version != schema.SpecVersion {
		t.Fatalf("cached Version mutated to %q, want %q", p2.UCP.Version, schema.SpecVersion)
	}
	if p2.Keys[0].Kid != "k1" {
		t.Fatalf("cached Keys[0].Kid mutated to %q, want k1", p2.Keys[0].Kid)
	}
	if _, injected := p2.UCP.Capabilities["injected.cap"]; injected {
		t.Fatal("cached Capabilities map was mutated by caller")
	}

	// 2. FetchProfile also isolates the cache from caller mutations.
	pm1, err := f.FetchProfile(t.Context(), "https://merchant.example")
	if err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}
	pm1.Keys[0].Kid = "mutated-well-known"
	pm2, err := f.FetchProfile(t.Context(), "https://merchant.example")
	if err != nil {
		t.Fatalf("FetchProfile(2): %v", err)
	}
	if pm2.Keys[0].Kid != "k1" {
		t.Fatalf("FetchProfile cached Keys[0].Kid mutated to %q, want k1", pm2.Keys[0].Kid)
	}

	// 3. FetchProfileURLReadOnly returns the cached pointer directly with zero clones.
	clonesBefore := f.cloneCount.Load()
	ro1, err := f.FetchProfileURLReadOnly(t.Context(), "https://merchant.example/profile.json")
	if err != nil {
		t.Fatalf("FetchProfileURLReadOnly(1): %v", err)
	}
	ro2, err := f.FetchProfileURLReadOnly(t.Context(), "https://merchant.example/profile.json")
	if err != nil {
		t.Fatalf("FetchProfileURLReadOnly(2): %v", err)
	}
	if ro1 != ro2 {
		t.Fatal("FetchProfileURLReadOnly returned different pointers on warm cache hits, want identical cached pointer")
	}
	if ro1 == p2 {
		t.Fatal("public FetchProfileURL pointer aliases cached read-only pointer")
	}
	if delta := f.cloneCount.Load() - clonesBefore; delta != 0 {
		t.Fatalf("FetchProfileURLReadOnly clone count = %d, want 0", delta)
	}
	if gotHits := hits.Load(); gotHits != 2 {
		t.Fatalf("upstream HTTP hits = %d, want 2 (1 per distinct URL)", gotHits)
	}

	// Nil fetcher guard on FetchProfileURLReadOnly.
	var nilFetcher *Fetcher
	if _, err := nilFetcher.FetchProfileURLReadOnly(t.Context(), "https://merchant.example/profile.json"); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("nil FetchProfileURLReadOnly err = %v, want ErrInvalidURL", err)
	}
}

func TestHTTP304RevalidationCloneCounts(t *testing.T) {
	prof := sampleValidProfile(schema.SpecVersion)
	payload, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}

	var status304Count atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"etag-304"` {
			status304Count.Add(1)
			w.Header().Set("Cache-Control", "max-age=10")
			w.Header().Set("ETag", `"etag-304"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Cache-Control", "max-age=10")
		w.Header().Set("ETag", `"etag-304"`)
		_, _ = w.Write(payload)
	}))

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	f := NewFetcher(WithHTTPClient(srv.Client()), WithClock(clock))
	const targetURL = "https://merchant.example/profile.json"

	// Populate cache via read-only fetch (0 clones).
	cachedPtr, err := f.FetchProfileURLReadOnly(t.Context(), targetURL)
	if err != nil {
		t.Fatalf("initial FetchProfileURLReadOnly: %v", err)
	}
	if got := f.cloneCount.Load(); got != 0 {
		t.Fatalf("initial read-only fetch cloneCount = %d, want 0", got)
	}

	// Expire entry and revalidate via FetchProfileURLReadOnly -> 0 clones, same pointer.
	advance(30 * time.Second)
	clonesBefore := f.cloneCount.Load()
	roReval, err := f.FetchProfileURLReadOnly(t.Context(), targetURL)
	if err != nil {
		t.Fatalf("304 FetchProfileURLReadOnly: %v", err)
	}
	if roReval != cachedPtr {
		t.Fatal("304 FetchProfileURLReadOnly returned different pointer than cached entry")
	}
	if delta := f.cloneCount.Load() - clonesBefore; delta != 0 {
		t.Fatalf("304 FetchProfileURLReadOnly clone count = %d, want 0", delta)
	}

	// Expire entry and revalidate via public FetchProfileURL -> exactly 1 clone, distinct pointer.
	advance(30 * time.Second)
	clonesBefore = f.cloneCount.Load()
	pubReval, err := f.FetchProfileURL(t.Context(), targetURL)
	if err != nil {
		t.Fatalf("304 FetchProfileURL: %v", err)
	}
	if pubReval == cachedPtr {
		t.Fatal("304 FetchProfileURL returned cached pointer instead of a clone")
	}
	if delta := f.cloneCount.Load() - clonesBefore; delta != 1 {
		t.Fatalf("304 FetchProfileURL clone count = %d, want 1", delta)
	}

	if got := status304Count.Load(); got != 2 {
		t.Fatalf("304 responses observed = %d, want 2", got)
	}
}
