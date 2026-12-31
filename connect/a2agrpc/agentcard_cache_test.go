package a2agrpc_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"ucp.abcubed3.dev/connect/a2agrpc"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
)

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

	card, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Name:                  "Cached gRPC Merchant",
		Endpoint:              srv.URL + "/a2a",
		GRPCEndpoint:          srv.URL,
		AllowInsecureLoopback: true,
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout: true,
		},
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}
	handler = a2a.AgentCardHandler(card)

	adapter := a2agrpc.NewAdapter(
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithH2C(true),
	)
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

	card, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Name:         "Cached gRPC Merchant",
		Endpoint:     srv.URL + "/a2a",
		GRPCEndpoint: srv.URL,
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout: true,
		},
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}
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
		cli, err := a2agrpc.NewClientFromProfile(
			t.Context(),
			profile,
			a2agrpc.WithHTTPClient(srv.Client()),
			a2agrpc.WithAllowPrivateNetworks(true),
			a2agrpc.WithProfileFetcher(fetcher),
			a2agrpc.WithAgentCardCache(cache),
		)
		if err != nil {
			t.Fatalf("NewClientFromProfile[%d]: %v", i, err)
		}
		if cli.Endpoint() != srv.URL {
			t.Fatalf("Endpoint[%d] = %q, want %q", i, cli.Endpoint(), srv.URL)
		}
	}

	if got := getCount.Load(); got != 1 {
		t.Fatalf("HTTP GET count = %d, want 1", got)
	}
	if cache.Len() != 1 {
		t.Fatalf("cache.Len() = %d, want 1", cache.Len())
	}
}
