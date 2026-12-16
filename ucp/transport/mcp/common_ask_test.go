package mcp_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestMCPBatchLocationLookupAskAndToolsFiltering(t *testing.T) {
	t.Parallel()

	commonDefs := mcp.CommonToolDefinitions()
	if len(commonDefs) != 4 {
		t.Fatalf("CommonToolDefinitions len = %d, want 4", len(commonDefs))
	}

	merchant := ucpcheck.NewMerchant("https://merchant.example", nil)
	handlers := transport.Handlers{
		Location: merchant,
		Ask:      merchant,
	}

	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		handlers,
		transport.WithProfileMCPEndpoint("https://shop.merchant.example/mcp"),
		transport.WithProfileCommonMCPEndpoint("https://common.merchant.example/mcp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	verifier := identity.TokenVerifierFunc(func(_ context.Context, tok string) (*identity.LinkedIdentity, error) {
		switch tok {
		case "tok_mcp_ask":
			return &identity.LinkedIdentity{Subject: "usr_mcp_1", Scopes: []string{identity.ScopeAskRead}}, nil
		case "tok_mcp_no_ask":
			return &identity.LinkedIdentity{Subject: "usr_mcp_1", Scopes: []string{identity.ScopeOrderRead}}, nil
		default:
			return nil, identity.ErrInvalidToken
		}
	})

	handler := mcp.NewHandlerFromHandlers(
		handlers,
		mcp.WithRequireSession(true),
		mcp.WithTokenVerifier(verifier),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return merchantProf, nil
			}),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	client, err := mcp.NewCommonClientFromProfile(
		merchantProf,
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("NewCommonClientFromProfile: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx := t.Context()

	// 1. tools/list reflects ONLY Location + Ask tools (4 tools total).
	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	gotNames := make([]string, len(tools))
	for i, tool := range tools {
		gotNames[i] = tool.Name
	}
	slices.Sort(gotNames)
	wantNames := []string{mcp.ToolAsk, mcp.ToolLookupLocation, mcp.ToolLookupLocations, mcp.ToolSearchLocations}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("tools/list = %v, want %v", gotNames, wantNames)
	}

	// 2. MCP lookup_locations batch call.
	lookupResp, err := client.LookupLocations(ctx, &schema.LocationLookupRequest{
		IDs:     []string{"loc_nyc", "loc_chi", "loc_missing"},
		ItemIDs: []string{"sku_espresso"},
	})
	if err != nil {
		t.Fatalf("LookupLocations: %v", err)
	}
	if len(lookupResp.Locations) != 1 || lookupResp.Locations[0].ID != "loc_nyc" {
		t.Fatalf("LookupLocations filtered by item_ids = %+v, want only loc_nyc", lookupResp.Locations)
	}
	if len(lookupResp.UnmatchedIDs) != 2 {
		t.Fatalf("UnmatchedIDs = %v, want [loc_chi loc_missing]", lookupResp.UnmatchedIDs)
	}

	// 3. MCP public ask -> Personalized=false.
	pubAsk, err := client.Ask(ctx, &schema.AskRequest{
		Query:   "When is Mission Roastery open?",
		Context: &schema.AskContext{LocationID: "loc_sf"},
	})
	if err != nil || pubAsk.Personalized || pubAsk.Answer == "" {
		t.Fatalf("Ask(public) = (%+v, %v)", pubAsk, err)
	}

	// 4. MCP mutation ask -> operation_not_performed message.
	mutAsk, err := client.Ask(ctx, &schema.AskRequest{
		Query: "place an order for espresso",
	})
	if err != nil {
		t.Fatalf("Ask(mutation): %v", err)
	}
	if len(mutAsk.Messages) == 0 || mutAsk.Messages[0].Code != transport.AskCodeOperationNotPerformed {
		t.Fatalf("Ask(mutation) messages = %+v, want operation_not_performed", mutAsk.Messages)
	}

	// 5. MCP personalized ask WITH dev.ucp.common.ask:read -> Personalized=true.
	persAsk, err := client.Ask(identity.WithBearerToken(ctx, "tok_mcp_ask"), &schema.AskRequest{
		Query: "Check my loyalty points balance",
	})
	if err != nil || !persAsk.Personalized {
		t.Fatalf("Ask(personalized) = (%+v, %v), want Personalized=true", persAsk, err)
	}

	// 6. MCP ask WITHOUT dev.ucp.common.ask:read -> ErrForbidden.
	if _, err := client.Ask(identity.WithBearerToken(ctx, "tok_mcp_no_ask"), &schema.AskRequest{
		Query: "Check my loyalty points balance",
	}); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("Ask(insufficient scope) err = %v, want ErrForbidden", err)
	}

	// 7. Server with Location only omits ask from tools/list.
	locOnlyHandler := mcp.NewHandlerFromHandlers(
		transport.Handlers{Location: merchant},
		mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)
	locOnlySrv := httptest.NewTestServer(t, locOnlyHandler)
	locOnlyClient, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(locOnlySrv.Client()))
	if err != nil {
		t.Fatalf("mcp.NewClient(locOnly): %v", err)
	}
	defer func() { _ = locOnlyClient.Close() }()
	locOnlyTools, err := locOnlyClient.ListTools(ctx)
	if err != nil {
		t.Fatalf("locOnly ListTools: %v", err)
	}
	for _, tool := range locOnlyTools {
		if tool.Name == mcp.ToolAsk {
			t.Fatalf("location-only server unexpectedly advertised %s tool", mcp.ToolAsk)
		}
	}
}
