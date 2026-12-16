package transport_test

import (
	"context"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type searchOnlyCatalog struct{}

func (searchOnlyCatalog) SearchCatalog(_ context.Context, _ *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return &schema.CatalogSearchResponse{
		Items: []schema.CatalogItem{
			{ID: "sku_1", Title: "Coffee", Price: schema.Money{Amount: 1000, Currency: "USD"}},
		},
		Total: 1,
	}, nil
}

type lookupOnlyCatalog struct {
	badContinueURL bool
}

func (l lookupOnlyCatalog) LookupCatalog(_ context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	item := schema.CatalogItem{
		ID:    "sku_1",
		Title: "Coffee",
		Price: schema.Money{Amount: 1000, Currency: "USD"},
	}
	if l.badContinueURL {
		item.Actions = []schema.Action{{ID: "act_1", Type: "redirect", ContinueURL: "http://evil.example/phish"}}
	}
	return &schema.CatalogLookupResponse{
		Items: []schema.CatalogLookupEntry{{Product: &item, Inputs: req.IDs}},
	}, nil
}

func (l lookupOnlyCatalog) GetProduct(_ context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	item := &schema.CatalogItem{
		ID:    req.ID,
		Title: "Coffee",
		Price: schema.Money{Amount: 1000, Currency: "USD"},
	}
	if l.badContinueURL {
		item.Actions = []schema.Action{{ID: "act_1", Type: "redirect", ContinueURL: "http://evil.example/phish"}}
	}
	return item, nil
}

func TestSplitCatalogHandlersProfileAndStrictMode(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	// 1. Search-only merchant advertises only dev.ucp.shopping.catalog.search.
	searchHandlers := transport.Handlers{CatalogSearch: searchOnlyCatalog{}}
	searchProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		searchHandlers,
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(search-only): %v", err)
	}
	if len(searchProf.UCP.Capabilities) != 1 || len(searchProf.UCP.Capabilities[schema.CapabilityCatalogSearchID]) != 1 {
		t.Fatalf("unexpected search-only capabilities: %+v", searchProf.UCP.Capabilities)
	}
	searchWrapper := transport.NewServiceWrapperFromHandlers(
		searchHandlers,
		transport.WithMerchantProfile(searchProf),
		transport.WithRequireUCPAgent(false),
	)
	searchOps := searchWrapper.SupportedOperations()
	if len(searchOps) != 1 || !searchOps[transport.OpSearchCatalog] {
		t.Fatalf("search-only SupportedOperations = %v, want [search_catalog]", searchOps)
	}

	// 2. Lookup-only merchant advertises only dev.ucp.shopping.catalog.lookup.
	lookupHandlers := transport.Handlers{CatalogLookup: lookupOnlyCatalog{}}
	lookupProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		lookupHandlers,
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(lookup-only): %v", err)
	}
	if len(lookupProf.UCP.Capabilities) != 1 || len(lookupProf.UCP.Capabilities[schema.CapabilityCatalogLookupID]) != 1 {
		t.Fatalf("unexpected lookup-only capabilities: %+v", lookupProf.UCP.Capabilities)
	}
	lookupWrapper := transport.NewServiceWrapperFromHandlers(
		lookupHandlers,
		transport.WithMerchantProfile(lookupProf),
		transport.WithRequireUCPAgent(false),
	)
	lookupOps := lookupWrapper.SupportedOperations()
	if len(lookupOps) != 2 || !lookupOps[transport.OpLookupCatalog] || !lookupOps[transport.OpGetProduct] {
		t.Fatalf("lookup-only SupportedOperations = %v, want [lookup_catalog get_product]", lookupOps)
	}

	// 3. Backward compatibility: legacy parent dev.ucp.shopping.catalog satisfies
	// granular catalog operations unless WithStrictCapabilityMatching(true) is set.
	legacyProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion}},
			},
		},
	}
	meta := transport.RequestMeta{
		Transport:          transport.TransportREST,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`,
	}

	compatWrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{CatalogSearch: searchOnlyCatalog{}, CatalogLookup: lookupOnlyCatalog{}},
		transport.WithMerchantProfile(legacyProf),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return legacyProf, nil
		}),
	)
	if _, err := compatWrapper.SearchCatalog(ctx, meta, &schema.CatalogSearchRequest{}); err != nil {
		t.Fatalf("compat SearchCatalog err = %v, want nil", err)
	}
	if _, err := compatWrapper.LookupCatalog(ctx, meta, &schema.CatalogLookupRequest{IDs: []string{"sku_1"}}); err != nil {
		t.Fatalf("compat LookupCatalog err = %v, want nil", err)
	}
	if _, err := compatWrapper.GetProduct(ctx, meta, &schema.GetProductRequest{ID: "sku_1"}); err != nil {
		t.Fatalf("compat GetProduct err = %v, want nil", err)
	}

	strictWrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{CatalogSearch: searchOnlyCatalog{}, CatalogLookup: lookupOnlyCatalog{}},
		transport.WithMerchantProfile(legacyProf),
		transport.WithStrictCapabilityMatching(true),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return legacyProf, nil
		}),
	)
	if _, err := strictWrapper.SearchCatalog(ctx, meta, &schema.CatalogSearchRequest{}); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("strict SearchCatalog err = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := strictWrapper.LookupCatalog(ctx, meta, &schema.CatalogLookupRequest{IDs: []string{"sku_1"}}); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("strict LookupCatalog err = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := strictWrapper.GetProduct(ctx, meta, &schema.GetProductRequest{ID: "sku_1"}); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("strict GetProduct err = %v, want ErrUnsupportedCapability", err)
	}

	// 4. ContinueURL validation on LookupCatalog and GetProduct responses.
	badActionWrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{CatalogLookup: lookupOnlyCatalog{badContinueURL: true}},
		transport.WithRequireUCPAgent(false),
	)
	if _, err := badActionWrapper.LookupCatalog(ctx, transport.RequestMeta{}, &schema.CatalogLookupRequest{IDs: []string{"sku_1"}}); !errors.Is(err, transport.ErrInvalidContinueURL) {
		t.Fatalf("LookupCatalog bad action continue_url err = %v, want ErrInvalidContinueURL", err)
	}
	if _, err := badActionWrapper.GetProduct(ctx, transport.RequestMeta{}, &schema.GetProductRequest{ID: "sku_1"}); !errors.Is(err, transport.ErrInvalidContinueURL) {
		t.Fatalf("GetProduct bad action continue_url err = %v, want ErrInvalidContinueURL", err)
	}
}
