package proxy_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestProxyCatalogLookupAndGetProductRESTAndMCP(t *testing.T) {
	t.Parallel()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-cat-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogSearchID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityCatalogLookupID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
			},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	upstreamSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://upstream.merchant.example"),
		ucpcheck.WithRequireUCPAgent(false),
		ucpcheck.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	upstreamTS := httptest.NewTestServer(t, upstreamSrv)

	proxyOpts := []proxy.Option{
		proxy.WithHTTPClient(upstreamTS.Client()),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(upstreamSrv.Profile()),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		),
	}

	restProxy, err := proxy.NewRESTProxyHandler(
		"https://upstream.merchant.example/ucp",
		append([]proxy.Option{proxy.WithBasePath("/ucp")}, proxyOpts...)...,
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		"https://upstream.merchant.example/mcp",
		append([]proxy.Option{proxy.WithRequireMCPSession(true)}, proxyOpts...)...,
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	proxyMux := http.NewServeMux()
	proxyMux.Handle("/ucp/", restProxy)
	proxyMux.Handle("/mcp", mcpProxy)
	proxyMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agentProf)
	})
	proxyTS := httptest.NewTestServer(t, proxyMux)

	restClient, err := rest.NewClient(
		"https://edge.merchant.example/ucp",
		rest.WithHTTPClient(proxyTS.Client()),
		rest.WithAllowPrivateNetworks(true),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-cat-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	mcpClient, err := mcp.NewClient(
		"https://edge.merchant.example/mcp",
		mcp.WithHTTPClient(proxyTS.Client()),
		mcp.WithAllowPrivateNetworks(true),
		mcp.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		mcp.WithSigningKey("agent-cat-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	defer func() { _ = mcpClient.Close() }()

	clients := []struct {
		name   string
		client transport.CatalogClient
	}{
		{"rest_proxy", restClient},
		{"mcp_proxy", mcpClient},
	}

	for _, tc := range clients {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			lookupResp, err := tc.client.LookupCatalog(ctx, &schema.CatalogLookupRequest{
				IDs: []string{"sku_espresso", "sku_espresso", "COF-ESP-001", "var_espresso_24oz", "missing_sku"},
				Context: &schema.BuyerContext{
					AddressCountry: "DE",
					Currency:       "EUR",
					LocationID:     "loc_sf",
				},
			})
			if err != nil {
				t.Fatalf("%s LookupCatalog: %v", tc.name, err)
			}
			if len(lookupResp.Items) != 2 {
				t.Fatalf("%s LookupCatalog items = %d, want 2", tc.name, len(lookupResp.Items))
			}
			if !slices.Equal(lookupResp.Items[0].Inputs, []string{"sku_espresso", "COF-ESP-001"}) {
				t.Fatalf("%s items[0].inputs = %v, want [sku_espresso COF-ESP-001]", tc.name, lookupResp.Items[0].Inputs)
			}
			if lookupResp.Items[0].Product == nil || lookupResp.Items[0].Product.Price.Currency != "EUR" {
				t.Fatalf("%s items[0].product price = %+v, want EUR", tc.name, lookupResp.Items[0].Product)
			}
			if lookupResp.Items[1].Variant == nil || lookupResp.Items[1].Variant.ID != "var_espresso_24oz" {
				t.Fatalf("%s items[1].variant = %+v, want var_espresso_24oz", tc.name, lookupResp.Items[1].Variant)
			}
			if !slices.Equal(lookupResp.UnmatchedIDs, []string{"missing_sku"}) {
				t.Fatalf("%s unmatched_ids = %v, want [missing_sku]", tc.name, lookupResp.UnmatchedIDs)
			}

			prod, err := tc.client.GetProduct(ctx, &schema.GetProductRequest{
				ID:      "sku_espresso",
				Options: map[string]string{"size": "12oz"},
				Context: &schema.BuyerContext{
					AddressCountry: "US",
					PostalCode:     "60607",
					Currency:       "USD",
					LocationID:     "loc_chi",
				},
			})
			if err != nil {
				t.Fatalf("%s GetProduct: %v", tc.name, err)
			}
			if len(prod.Variants) != 1 || prod.Variants[0].ID != "var_espresso_12oz" {
				t.Fatalf("%s GetProduct variants = %+v, want [var_espresso_12oz]", tc.name, prod.Variants)
			}
			if prod.Availability == nil || prod.Availability.Available || prod.Availability.Status != "out_of_stock" {
				t.Fatalf("%s GetProduct availability for loc_chi = %+v, want out_of_stock", tc.name, prod.Availability)
			}
			if len(prod.Media) < 2 || prod.Media[0].Type != "image" || prod.Media[1].Type != "video" {
				t.Fatalf("%s GetProduct media = %+v, want [image, video]", tc.name, prod.Media)
			}
		})
	}
}
