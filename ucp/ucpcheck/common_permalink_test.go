package ucpcheck_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/permalink"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestServerCommonServiceLocationFiltersAskAndPermalink(t *testing.T) {
	t.Parallel()

	// Fixed Wednesday 2026-08-26 15:00 UTC (11:00 EDT, 08:00 PDT, 10:00 CDT) — all stores open.
	openClock := func() time.Time { return time.Date(2026, 8, 26, 15, 0, 0, 0, time.UTC) }

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithClock(openClock),
		ucpcheck.WithIdentityLinking(ucpcheck.IdentityLinkingOptions{}),
		ucpcheck.WithPermalink(true),
		ucpcheck.WithRequireUCPAgent(false),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	prof := srv.Profile()
	if err := discovery.VerifyProfileAuthorities(prof); err != nil {
		t.Fatalf("VerifyProfileAuthorities: %v", err)
	}

	// Verify both dev.ucp.shopping and dev.ucp.common are advertised.
	commonBindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultCommonService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings(dev.ucp.common): %v", err)
	}
	if commonBindings[transport.TransportREST] == nil || commonBindings[transport.TransportMCP] == nil {
		t.Fatalf("expected REST and MCP bindings on dev.ucp.common: %+v", commonBindings)
	}

	// Verify dev.ucp.shopping.permalink capability + BuildURL -> GET redirect / POST 405.
	linkURL, err := permalink.BuildURL(prof, permalink.PermalinkIntent{
		Items: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2},
		},
		DiscountCodes: []string{"SAVE10"},
		LocationID:    "loc_nyc",
	})
	if err != nil {
		t.Fatalf("permalink.BuildURL: %v", err)
	}
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, linkURL, nil))
	if getRec.Code != http.StatusFound {
		t.Fatalf("GET /permalink status = %d, want 302 (body=%s)", getRec.Code, getRec.Body.String())
	}
	loc := getRec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://merchant.example/storefront/cart?") || !strings.Contains(loc, "sku_espresso") {
		t.Fatalf("GET /permalink Location = %q", loc)
	}
	postRec := httptest.NewRecorder()
	srv.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, linkURL, nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /permalink status = %d, want 405", postRec.Code)
	}

	// Verify structured OperatingHours, Amenities, SpatialRelation, open_now, and item_ids on Merchant.
	m := srv.Merchant()
	searchResp, err := m.SearchLocations(t.Context(), &schema.LocationSearchRequest{
		Amenities: []string{"wifi", "tasting_bar"},
		OpenNow:   true,
		ItemIDs:   []string{"sku_espresso"},
		Spatial: &schema.SpatialRelation{
			Type:          "serves",
			PostalAddress: &schema.PostalAddress{Country: "US", Region: "NY"},
		},
	})
	if err != nil {
		t.Fatalf("SearchLocations: %v", err)
	}
	if len(searchResp.Locations) != 1 || searchResp.Locations[0].ID != "loc_nyc" {
		t.Fatalf("SearchLocations filtered = %+v, want [loc_nyc]", searchResp.Locations)
	}

	// Verify holiday override closes loc_nyc on Christmas Day.
	xmasMerchant := ucpcheck.NewMerchant("https://merchant.example", func() time.Time {
		return time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	})
	xmasResp, err := xmasMerchant.SearchLocations(t.Context(), &schema.LocationSearchRequest{
		PostalCode: "10012",
		OpenNow:    true,
	})
	if err != nil {
		t.Fatalf("SearchLocations(Christmas): %v", err)
	}
	if len(xmasResp.Locations) != 0 {
		t.Fatalf("expected loc_nyc closed on Christmas override, got %+v", xmasResp.Locations)
	}

	// Verify Ask via REST against ucpcheck.Server with DefaultAccessToken.
	askReq := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/ask", strings.NewReader(`{"query":"How many loyalty points do I have?"}`))
	askReq.Header.Set("Content-Type", "application/json")
	askReq.Header.Set("Authorization", "Bearer "+ucpcheck.DefaultAccessToken)
	askRec := httptest.NewRecorder()
	srv.ServeHTTP(askRec, askReq)
	if askRec.Code != http.StatusOK || !strings.Contains(askRec.Body.String(), `"personalized":true`) {
		t.Fatalf("POST /ucp/ask(auth) = (%d, %s)", askRec.Code, askRec.Body.String())
	}

	// Verify token without dev.ucp.common.ask:read returns 403.
	srv.RegisterAccessToken("tok_no_ask_scope", &identity.LinkedIdentity{
		Subject: "usr_limited",
		Scopes:  []string{identity.ScopeCheckoutManage},
	})
	denyReq := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/ask", strings.NewReader(`{"query":"my points?"}`))
	denyReq.Header.Set("Content-Type", "application/json")
	denyReq.Header.Set("Authorization", "Bearer tok_no_ask_scope")
	denyRec := httptest.NewRecorder()
	srv.ServeHTTP(denyRec, denyReq)
	if denyRec.Code != http.StatusForbidden {
		t.Fatalf("POST /ucp/ask(no scope) status = %d, want 403 (body=%s)", denyRec.Code, denyRec.Body.String())
	}
}
