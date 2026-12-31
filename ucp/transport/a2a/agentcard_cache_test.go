package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
)

func buildTestAgentCard(t *testing.T, endpoint string, allowLoopback bool) *a2a.AgentCard {
	t.Helper()
	card, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Name:                  "Cached Merchant",
		Description:           "Merchant for AgentCardCache tests",
		Endpoint:              endpoint,
		Version:               "1.0.0",
		AllowInsecureLoopback: allowLoopback,
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout: true,
			transport.OpGetCheckout:    true,
		},
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}
	return card
}

func TestDefaultAdapterCachesAgentCardAndReusesConnection(t *testing.T) {
	t.Parallel()

	var (
		getCount  atomic.Int32
		connCount atomic.Int32
	)

	var handler http.Handler
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		getCount.Add(1)
		handler.ServeHTTP(w, r)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connCount.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	card := buildTestAgentCard(t, srv.URL+"/a2a", true)
	handler = a2a.AgentCardHandler(card)

	adapter := a2a.NewAdapter(a2a.WithAllowInsecureLoopback(true))
	binding := &schema.ServiceBinding{
		Transport: string(transport.TransportA2A),
		Version:   schema.SpecVersion,
		Endpoint:  srv.URL + a2a.WellKnownAgentCardPath,
	}

	for i := range 10 {
		cli, err := adapter.Bind(t.Context(), transport.DefaultShoppingService, binding, nil)
		if err != nil {
			t.Fatalf("Bind[%d]: %v", i, err)
		}
		if cli == nil {
			t.Fatalf("Bind[%d] returned nil client", i)
		}
	}

	if got := getCount.Load(); got != 1 {
		t.Fatalf("HTTP GET count = %d, want 1", got)
	}
	if got := connCount.Load(); got != 1 {
		t.Fatalf("TCP connection count = %d, want 1", got)
	}
}

func TestNewClientFromProfileWithSharedAgentCardCache(t *testing.T) {
	t.Parallel()

	var getCount atomic.Int32
	var handler http.Handler
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		getCount.Add(1)
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	card := buildTestAgentCard(t, srv.URL+"/a2a", false)
	handler = a2a.AgentCardHandler(card)

	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				transport.DefaultShoppingService: {
					{
						Transport: string(transport.TransportA2A),
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/specification/overview",
						Endpoint:  srv.URL + a2a.WellKnownAgentCardPath,
					},
				},
			},
		},
	}

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
	)
	cache := a2a.NewAgentCardCache()

	for i := range 10 {
		cli, err := a2a.NewClientFromProfile(
			t.Context(),
			profile,
			a2a.WithHTTPClient(srv.Client()),
			a2a.WithAllowPrivateNetworks(true),
			a2a.WithProfileFetcher(fetcher),
			a2a.WithAgentCardCache(cache),
		)
		if err != nil {
			t.Fatalf("NewClientFromProfile[%d]: %v", i, err)
		}
		if cli.Endpoint() != srv.URL+"/a2a" {
			t.Fatalf("Endpoint[%d] = %q, want %q", i, cli.Endpoint(), srv.URL+"/a2a")
		}
	}

	if got := getCount.Load(); got != 1 {
		t.Fatalf("HTTP GET count = %d, want 1", got)
	}
	if cache.Len() != 1 {
		t.Fatalf("cache.Len() = %d, want 1", cache.Len())
	}
}

func TestAgentCardCacheRevalidationAndCloneSafety(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		now         = time.Unix(1_700_000_000, 0).UTC()
		gets        atomic.Int32
		revals      atomic.Int32
		lastIfMatch atomic.Value
	)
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

	var rawCard []byte
	const etag = `"card-etag-1"`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		inm := r.Header.Get("If-None-Match")
		lastIfMatch.Store(inm)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", etag)
		if inm == etag {
			revals.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawCard)
	}))
	defer srv.Close()

	card := buildTestAgentCard(t, srv.URL+"/a2a", false)
	var err error
	rawCard, err = json.Marshal(card)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithClock(clock),
	)
	cache := a2a.NewAgentCardCache(a2a.WithAgentCardCacheClock(clock))
	cardURL := srv.URL + a2a.WellKnownAgentCardPath

	// Initial fetch populates cache.
	got1, err := cache.Fetch(t.Context(), fetcher, cardURL)
	if err != nil {
		t.Fatalf("Fetch 1: %v", err)
	}

	// Mutate returned card aggressively to verify cache isolation.
	got1.Name = "MUTATED"
	got1.SupportedInterfaces[0].URL = "https://evil.example/a2a"
	if len(got1.Capabilities.Extensions) > 0 && got1.Capabilities.Extensions[0].Params != nil {
		got1.Capabilities.Extensions[0].Params["tampered"] = true
	}

	// Second fetch within TTL serves fresh clone without network I/O.
	got2, err := cache.Fetch(t.Context(), fetcher, cardURL)
	if err != nil {
		t.Fatalf("Fetch 2: %v", err)
	}
	if gets.Load() != 1 {
		t.Fatalf("gets = %d, want 1", gets.Load())
	}
	if got2.Name != "Cached Merchant" {
		t.Fatalf("cached card mutated: Name = %q", got2.Name)
	}
	if got2.SupportedInterfaces[0].URL != srv.URL+"/a2a" {
		t.Fatalf("cached card slice mutated: URL = %q", got2.SupportedInterfaces[0].URL)
	}
	if len(got2.Capabilities.Extensions) > 0 {
		if _, tampered := got2.Capabilities.Extensions[0].Params["tampered"]; tampered {
			t.Fatal("cached card extension params map mutated")
		}
	}

	// Advance past 60s max-age; next fetch sends If-None-Match and refreshes TTL on 304.
	advance(61 * time.Second)
	got3, err := cache.Fetch(t.Context(), fetcher, cardURL)
	if err != nil {
		t.Fatalf("Fetch 3 (reval): %v", err)
	}
	if gets.Load() != 2 || revals.Load() != 1 {
		t.Fatalf("gets=%d revals=%d, want 2 and 1", gets.Load(), revals.Load())
	}
	if inm, _ := lastIfMatch.Load().(string); inm != etag {
		t.Fatalf("If-None-Match = %q, want %q", inm, etag)
	}
	if got3 == got2 {
		t.Fatal("Fetch returned shared *AgentCard pointer")
	}

	// Subsequent fetch within refreshed 60s TTL is a cache hit (no new GET).
	advance(30 * time.Second)
	if _, err := cache.Fetch(t.Context(), fetcher, cardURL); err != nil {
		t.Fatalf("Fetch 4 (post-reval hit): %v", err)
	}
	if gets.Load() != 2 {
		t.Fatalf("gets after refreshed TTL hit = %d, want 2", gets.Load())
	}
}

func TestAgentCardCacheControlDirectives(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		ccHeader = "no-store"
		gets     atomic.Int32
		revals   atomic.Int32
	)

	var rawCard []byte
	const etag = `"cc-etag"`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		mu.Lock()
		cc := ccHeader
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", cc)
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			revals.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawCard)
	}))
	defer srv.Close()

	card := buildTestAgentCard(t, srv.URL+"/a2a", false)
	var err error
	rawCard, err = json.Marshal(card)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
	)
	cache := a2a.NewAgentCardCache()
	cardURL := srv.URL + a2a.WellKnownAgentCardPath

	// Cache-Control: no-store must not cache.
	if _, err := cache.Fetch(t.Context(), fetcher, cardURL); err != nil {
		t.Fatalf("no-store Fetch 1: %v", err)
	}
	if _, err := cache.Fetch(t.Context(), fetcher, cardURL); err != nil {
		t.Fatalf("no-store Fetch 2: %v", err)
	}
	if gets.Load() != 2 {
		t.Fatalf("no-store gets = %d, want 2", gets.Load())
	}
	if cache.Len() != 0 {
		t.Fatalf("no-store cache.Len() = %d, want 0", cache.Len())
	}

	// Cache-Control: no-cache stores ETag with 0 TTL and revalidates with 304 on next call.
	mu.Lock()
	ccHeader = "no-cache"
	mu.Unlock()

	if _, err := cache.Fetch(t.Context(), fetcher, cardURL); err != nil {
		t.Fatalf("no-cache Fetch 1: %v", err)
	}
	if _, err := cache.Fetch(t.Context(), fetcher, cardURL); err != nil {
		t.Fatalf("no-cache Fetch 2: %v", err)
	}
	if revals.Load() != 1 {
		t.Fatalf("no-cache revals = %d, want 1", revals.Load())
	}
}

func TestAgentCardCacheSingleflightAndDetachedCancel(t *testing.T) {
	t.Parallel()

	var gets atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	var rawCard []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if gets.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawCard)
	}))
	defer srv.Close()

	card := buildTestAgentCard(t, srv.URL+"/a2a", false)
	var err error
	rawCard, err = json.Marshal(card)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
	)
	cache := a2a.NewAgentCardCache()
	cardURL := srv.URL + a2a.WellKnownAgentCardPath

	// Start leader with cancelable context.
	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leaderErrCh := make(chan error, 1)
	go func() {
		_, err := cache.Fetch(leaderCtx, fetcher, cardURL)
		leaderErrCh <- err
	}()

	// Wait until leader's HTTP request reaches the server.
	<-started

	// Launch concurrent waiters that coalesce onto the leader's in-flight request.
	const waiters = 8
	var wg sync.WaitGroup
	waiterErrs := make([]error, waiters)
	waiterCards := make([]*a2a.AgentCard, waiters)
	for i := range waiters {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := cache.Fetch(t.Context(), fetcher, cardURL)
			waiterCards[idx] = c
			waiterErrs[idx] = err
		}(i)
	}

	// Cancel leader before releasing server response; waiters must still succeed.
	time.Sleep(20 * time.Millisecond)
	cancelLeader()
	if err := <-leaderErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader err = %v, want context.Canceled", err)
	}

	close(release)
	wg.Wait()

	for i, err := range waiterErrs {
		if err != nil {
			t.Fatalf("waiter[%d] err = %v", i, err)
		}
		if waiterCards[i] == nil || waiterCards[i].Name != "Cached Merchant" {
			t.Fatalf("waiter[%d] unexpected card: %+v", i, waiterCards[i])
		}
	}
	if got := gets.Load(); got != 1 {
		t.Fatalf("upstream GET count = %d, want 1", got)
	}
}

func TestAgentCardCachePolicyPartitioning(t *testing.T) {
	t.Parallel()

	// Serve an AgentCard over HTTPS whose endpoint is plain http://127.0.0.1:9999/a2a.
	// It is valid under AllowInsecureLoopback=true, but MUST be rejected under strict HTTPS.
	card := buildTestAgentCard(t, "http://127.0.0.1:9999/a2a", true)
	rawCard, err := json.Marshal(card)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawCard)
	}))
	defer srv.Close()

	cache := a2a.NewAgentCardCache()
	cardURL := srv.URL + a2a.WellKnownAgentCardPath

	loopbackFetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithAllowInsecureLoopback(true),
	)
	strictFetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithAllowInsecureLoopback(false),
	)

	// Populate cache under AllowInsecureLoopback=true.
	if _, err := cache.Fetch(t.Context(), loopbackFetcher, cardURL); err != nil {
		t.Fatalf("loopback Fetch: %v", err)
	}

	// Strict HTTPS caller must NOT receive the loopback-validated cached card.
	if _, err := cache.Fetch(t.Context(), strictFetcher, cardURL); !errors.Is(err, a2a.ErrInvalidAgentCard) {
		t.Fatalf("strict Fetch err = %v, want ErrInvalidAgentCard", err)
	}
}

func TestAgentCardCacheLRUEvictionAndInvalidation(t *testing.T) {
	t.Parallel()

	var gets atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		card := buildTestAgentCard(t, "https://merchant.example"+r.URL.Path+"/rpc", false)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(card)
	}))
	defer srv.Close()

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
	)
	cache := a2a.NewAgentCardCache(a2a.WithAgentCardCacheMaxEntries(2))

	u1 := srv.URL + "/a/agent-card.json"
	u2 := srv.URL + "/b/agent-card.json"
	u3 := srv.URL + "/c/agent-card.json"

	for _, u := range []string{u1, u2} {
		if _, err := cache.Fetch(t.Context(), fetcher, u); err != nil {
			t.Fatalf("Fetch(%s): %v", u, err)
		}
	}
	// Touch u1 so u2 becomes LRU.
	if _, err := cache.Fetch(t.Context(), fetcher, u1); err != nil {
		t.Fatalf("Fetch(u1 hit): %v", err)
	}
	if gets.Load() != 2 {
		t.Fatalf("gets = %d, want 2", gets.Load())
	}

	// Inserting u3 evicts u2.
	if _, err := cache.Fetch(t.Context(), fetcher, u3); err != nil {
		t.Fatalf("Fetch(u3): %v", err)
	}
	if cache.Len() != 2 {
		t.Fatalf("cache.Len() = %d, want 2", cache.Len())
	}

	// u1 should still be cached; u2 should miss.
	if _, err := cache.Fetch(t.Context(), fetcher, u1); err != nil {
		t.Fatalf("Fetch(u1 still cached): %v", err)
	}
	if gets.Load() != 3 {
		t.Fatalf("gets after u1 hit = %d, want 3", gets.Load())
	}
	if _, err := cache.Fetch(t.Context(), fetcher, u2); err != nil {
		t.Fatalf("Fetch(u2 evicted): %v", err)
	}
	if gets.Load() != 4 {
		t.Fatalf("gets after u2 miss = %d, want 4", gets.Load())
	}

	// Invalidate removes u2; Clear empties cache.
	cache.Invalidate(u2)
	if cache.Len() != 1 {
		t.Fatalf("cache.Len() after Invalidate = %d, want 1", cache.Len())
	}
	cache.Clear()
	if cache.Len() != 0 {
		t.Fatalf("cache.Len() after Clear = %d, want 0", cache.Len())
	}
}
