package a2a

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func BenchmarkAgentCardBind(b *testing.B) {
	var handler http.Handler
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	card, err := BuildAgentCard(nil, AgentCardOptions{
		Name:     "Benchmark Merchant",
		Endpoint: srv.URL + "/a2a",
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout: true,
			transport.OpGetCheckout:    true,
		},
	})
	if err != nil {
		b.Fatalf("BuildAgentCard: %v", err)
	}
	handler = AgentCardHandler(card)
	cardURL := srv.URL + WellKnownAgentCardPath

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
	)
	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				transport.DefaultShoppingService: {
					{
						Transport: string(transport.TransportA2A),
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/specification/overview",
						Endpoint:  cardURL,
					},
				},
			},
		},
	}

	b.Run("UncachedFetchAgentCard", func(b *testing.B) {
		ctx := b.Context()
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := FetchAgentCard(ctx, fetcher, cardURL); err != nil {
				b.Fatalf("FetchAgentCard: %v", err)
			}
		}
	})

	b.Run("CachedAgentCardCacheFetch", func(b *testing.B) {
		ctx := b.Context()
		cache := NewAgentCardCache()
		if _, err := cache.Fetch(ctx, fetcher, cardURL); err != nil {
			b.Fatalf("warm cache: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := cache.Fetch(ctx, fetcher, cardURL); err != nil {
				b.Fatalf("cache.Fetch: %v", err)
			}
		}
	})

	b.Run("UncachedNewClientFromProfile", func(b *testing.B) {
		ctx := b.Context()
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := NewClientFromProfile(
				ctx,
				profile,
				WithHTTPClient(srv.Client()),
				WithAllowPrivateNetworks(true),
				WithProfileFetcher(fetcher),
			); err != nil {
				b.Fatalf("NewClientFromProfile: %v", err)
			}
		}
	})

	b.Run("CachedNewClientFromProfile", func(b *testing.B) {
		ctx := b.Context()
		cache := NewAgentCardCache()
		if _, err := NewClientFromProfile(
			ctx,
			profile,
			WithHTTPClient(srv.Client()),
			WithAllowPrivateNetworks(true),
			WithProfileFetcher(fetcher),
			WithAgentCardCache(cache),
		); err != nil {
			b.Fatalf("warm NewClientFromProfile: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := NewClientFromProfile(
				ctx,
				profile,
				WithHTTPClient(srv.Client()),
				WithAllowPrivateNetworks(true),
				WithProfileFetcher(fetcher),
				WithAgentCardCache(cache),
			); err != nil {
				b.Fatalf("NewClientFromProfile: %v", err)
			}
		}
	})
}

func BenchmarkClassifyA2ADeclineJSONFastPath(b *testing.B) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t1","status":{"state":"completed"}}}`)
	opts := discovery.URLValidationOptions{}
	b.ReportAllocs()
	for b.Loop() {
		if ok, _ := classifyA2ADeclineJSON(body, opts); ok {
			b.Fatal("unexpected decline")
		}
	}
}

func BenchmarkMemoryTaskStorePutCheckoutSaturated(b *testing.B) {
	ctx := b.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time { return now }

	for _, n := range []int{256, 1024, 4096, 16384} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			store := NewMemoryTaskStore(n, clock)
			for i := range n {
				rec := TaskRecord{
					Task:      Task{ID: fmt.Sprintf("init_%d", i), Status: TaskStatus{State: TaskStateWorking}},
					Operation: transport.OpCreateCheckout,
				}
				if err := store.Put(ctx, rec, time.Hour); err != nil {
					b.Fatalf("seed %d: %v", i, err)
				}
			}

			b.ReportAllocs()
			b.ResetTimer()
			var seq int
			for b.Loop() {
				seq++
				rec := TaskRecord{
					Task:      Task{ID: fmt.Sprintf("chk_%d", seq), Status: TaskStatus{State: TaskStateWorking}},
					Operation: transport.OpCreateCheckout,
				}
				if err := store.Put(ctx, rec, time.Hour); err != nil {
					b.Fatalf("Put(%d): %v", seq, err)
				}
			}
		})
	}
}
