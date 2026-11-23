package ucpcheck_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func setupConformanceHarness(t *testing.T) (*ucpcheck.Server, *discovery.Profile, *ecdsa.PrivateKey, *http.Client) {
	t.Helper()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-conf-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"},
				{Name: schema.CapabilityCartID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/cart"},
				{Name: schema.CapabilityCatalogID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"},
				{Name: schema.CapabilityLocationID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/location"},
				{Name: schema.CapabilityOrderID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/order"},
				{Name: schema.DiscountExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/discount", Extends: []string{schema.CapabilityCheckoutID}},
				{Name: schema.LoyaltyExtensionID, Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/loyalty", Extends: []string{schema.CapabilityCheckoutID}},
			},
		},
		SigningKeys: []discovery.SigningKey{agentJWK},
	}

	var merchantSrv *ucpcheck.Server
	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agentProfile)
	})

	testSrv := httptest.NewTestServer(t, rootMux)
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(testSrv.Client()))

	merchantSrv, err = ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithProfileFetcher(fetcher),
		ucpcheck.WithRequireSignatures(true),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	rootMux.Handle("/", merchantSrv)

	discovered, err := fetcher.FetchProfile(t.Context(), "https://merchant.example")
	if err != nil {
		t.Fatalf("FetchProfile(merchant): %v", err)
	}
	sess, err := negotiate.Intersect(discovered, agentProfile)
	if err != nil {
		t.Fatalf("negotiate.Intersect: %v", err)
	}
	if !sess.HasCapability(schema.DiscountExtensionID) || !sess.HasCapability(schema.LoyaltyExtensionID) {
		t.Fatalf("expected Discounts and Loyalty negotiated, got %v", sess.ActiveNames())
	}

	return merchantSrv, discovered, agentKey, testSrv.Client()
}

func TestTransportConformanceREST(t *testing.T) {
	_, prof, agentKey, httpClient := setupConformanceHarness(t)
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}
	client, err := rest.NewClient(
		bindings[transport.TransportREST].Endpoint,
		rest.WithHTTPClient(httpClient),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	out := ucpcheck.RunConformanceSuite(t, client, prof)
	if out.CompletedStatus != "completed" || out.OrderStatus != "confirmed" {
		t.Fatalf("unexpected REST conformance outcome: %+v", out)
	}
}

func TestTransportConformanceMCP(t *testing.T) {
	_, prof, agentKey, httpClient := setupConformanceHarness(t)
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}
	mcpClient, err := mcp.NewClient(
		bindings[transport.TransportMCP].Endpoint,
		mcp.WithHTTPClient(httpClient),
		mcp.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		mcp.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	tools, err := mcpClient.ListTools(t.Context())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 13 {
		t.Fatalf("MCP tools count = %d, want 13", len(tools))
	}
	mcpOut := ucpcheck.RunConformanceSuite(t, mcpClient, prof)

	// Run REST against an identically seeded server to verify strict cross-transport parity.
	_, profREST, agentKeyREST, httpClientREST := setupConformanceHarness(t)
	restClient, err := rest.NewClient(
		profREST.UCP.Services[transport.DefaultShoppingService].REST.Endpoint,
		rest.WithHTTPClient(httpClientREST),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-conf-k1", agentKeyREST),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(parity): %v", err)
	}
	restOut := ucpcheck.RunConformanceSuite(t, restClient, profREST)
	ucpcheck.AssertOutcomesEqual(t, restOut, mcpOut)
}
