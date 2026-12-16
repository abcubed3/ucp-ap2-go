package proxy_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestRESTAndMCPProxyLookupLocationsAndAsk(t *testing.T) {
	t.Parallel()

	merchant := ucpcheck.NewMerchant("https://upstream.example", nil)
	handlers := transport.Handlers{
		Location: merchant,
		Ask:      merchant,
	}
	prof, err := transport.BuildMerchantProfile(
		"https://proxy.example",
		schema.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint("https://proxy.example/ucp"),
		transport.WithProfileMCPEndpoint("https://proxy.example/mcp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	verifier := identity.TokenVerifierFunc(func(_ context.Context, tok string) (*identity.LinkedIdentity, error) {
		if tok == "tok_proxy_ask" {
			return &identity.LinkedIdentity{Subject: "usr_proxy", Scopes: []string{identity.ScopeAskRead}}, nil
		}
		return nil, identity.ErrInvalidToken
	})

	agentResolver := func(context.Context, string) (*discovery.Profile, error) { return prof, nil }

	// Upstream REST and MCP servers.
	upstreamREST := httptest.NewTestServer(t, rest.NewHandlerFromHandlers(
		handlers,
		rest.WithTokenVerifier(verifier),
		rest.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(agentResolver),
		),
	))
	upstreamMCP := httptest.NewTestServer(t, mcp.NewHandlerFromHandlers(
		handlers,
		mcp.WithTokenVerifier(verifier),
		mcp.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(agentResolver),
		),
	))

	restProxyHandler, err := proxy.NewRESTProxyHandler(
		"https://upstream.example",
		proxy.WithBasePath("/ucp"),
		proxy.WithHTTPClient(upstreamREST.Client()),
		proxy.WithTokenVerifier(verifier),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) { return prof, nil }),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}
	mcpProxyHandler, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithHTTPClient(upstreamMCP.Client()),
		proxy.WithTokenVerifier(verifier),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) { return prof, nil }),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	restProxySrv := httptest.NewTestServer(t, restProxyHandler)
	mcpProxySrv := httptest.NewTestServer(t, mcpProxyHandler)

	restClient, err := rest.NewCommonClientFromProfile(
		prof,
		rest.WithHTTPClient(restProxySrv.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("rest.NewCommonClientFromProfile: %v", err)
	}
	mcpClient, err := mcp.NewCommonClientFromProfile(
		prof,
		mcp.WithHTTPClient(mcpProxySrv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("mcp.NewCommonClientFromProfile: %v", err)
	}
	defer func() { _ = mcpClient.Close() }()

	ctx := t.Context()

	// Exercise both REST and MCP proxies for LookupLocations and Ask.
	for name, tc := range map[string]struct {
		locClient transport.LocationClient
		askClient transport.AskClient
	}{
		"rest_proxy": {locClient: restClient, askClient: restClient},
		"mcp_proxy":  {locClient: mcpClient, askClient: mcpClient},
	} {
		t.Run(name, func(t *testing.T) {
			locResp, err := tc.locClient.LookupLocations(ctx, &schema.LocationLookupRequest{
				IDs: []string{"loc_nyc", "loc_missing"},
			})
			if err != nil {
				t.Fatalf("LookupLocations: %v", err)
			}
			if len(locResp.Locations) != 1 || locResp.Locations[0].ID != "loc_nyc" || len(locResp.UnmatchedIDs) != 1 {
				t.Fatalf("unexpected LookupLocations: %+v", locResp)
			}

			askResp, err := tc.askClient.Ask(identity.WithBearerToken(ctx, "tok_proxy_ask"), &schema.AskRequest{
				Query: "How many loyalty points do I have?",
			})
			if err != nil {
				t.Fatalf("Ask(personalized): %v", err)
			}
			if !askResp.Personalized || askResp.UCP == nil {
				t.Fatalf("unexpected Ask response: %+v", askResp)
			}

			mutResp, err := tc.askClient.Ask(ctx, &schema.AskRequest{
				Query: "cancel my order ord_99",
			})
			if err != nil {
				t.Fatalf("Ask(mutation): %v", err)
			}
			if len(mutResp.Messages) == 0 || mutResp.Messages[0].Code != transport.AskCodeOperationNotPerformed {
				t.Fatalf("unexpected Ask mutation messages: %+v", mutResp.Messages)
			}
		})
	}
}
