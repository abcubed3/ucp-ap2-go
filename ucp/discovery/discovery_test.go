package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func sampleValidProfile(version string) Profile {
	return Profile{
		UCP: ProfileUCPMeta{
			Version: version,
			Services: map[string]ServiceEntry{
				"dev.ucp.shopping": {
					Version: version,
					Spec:    "https://ucp.dev/2026-08-25/specification/overview",
					REST: &TransportBinding{
						Schema:   "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint: "https://shop.merchant.example/ucp",
					},
				},
			},
			Capabilities: []Capability{
				{
					Name:    schema.CapabilityCheckoutID,
					Version: version,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
					Schema:  "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json",
				},
			},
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
	// Service lacking both Spec and any binding Schema must fail with ErrAuthorityMismatch.
	missingBoth := sampleValidProfile("2026-08-25")
	missingBoth.UCP.Services["dev.ucp.shopping"] = ServiceEntry{
		Version: "2026-08-25",
		REST: &TransportBinding{
			Endpoint: "https://shop.merchant.example/ucp",
		},
	}
	if err := VerifyProfileAuthorities(&missingBoth); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("VerifyProfileAuthorities(no spec or schema) err = %v, want ErrAuthorityMismatch", err)
	}

	// Service with empty Spec but valid binding Schema succeeds.
	onlySchema := sampleValidProfile("2026-08-25")
	svc := onlySchema.UCP.Services["dev.ucp.shopping"]
	svc.Spec = ""
	onlySchema.UCP.Services["dev.ucp.shopping"] = svc
	if err := VerifyProfileAuthorities(&onlySchema); err != nil {
		t.Fatalf("VerifyProfileAuthorities(binding schema only) err = %v", err)
	}

	// Service with valid Spec and binding lacking Schema succeeds.
	onlySpec := sampleValidProfile("2026-08-25")
	svc2 := onlySpec.UCP.Services["dev.ucp.shopping"]
	svc2.REST = &TransportBinding{Endpoint: "https://shop.merchant.example/ucp"}
	onlySpec.UCP.Services["dev.ucp.shopping"] = svc2
	if err := VerifyProfileAuthorities(&onlySpec); err != nil {
		t.Fatalf("VerifyProfileAuthorities(service spec only) err = %v", err)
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
