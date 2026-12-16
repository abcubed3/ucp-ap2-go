package ucpcheck_test

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestUCPCheckServerIdentityLinkingConformanceMode(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithRequireUCPAgent(false),
		ucpcheck.WithClock(func() time.Time { return fixedNow }),
		ucpcheck.WithIdentityLinking(ucpcheck.IdentityLinkingOptions{
			RequireIdentityOps: []string{transport.OpCreateCheckout},
			Providers: []schema.TrustedIdentityProvider{
				{
					Issuer:     "https://idp.trusted.example",
					GrantTypes: []string{identity.GrantTypeJWTBearer},
				},
			},
		}),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewTestServer(t, srv)

	// 1. /.well-known/ucp advertises dev.ucp.common.identity_linking with config.providers.
	profFetcher := discovery.NewFetcher(discovery.WithHTTPClient(ts.Client()))
	prof, err := profFetcher.FetchProfile(t.Context(), "https://merchant.example")
	if err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}
	entries := prof.UCP.Capabilities[schema.CapabilityIdentityLinkingID]
	if len(entries) != 1 {
		t.Fatalf("expected 1 %s entry in profile, got %d", schema.CapabilityIdentityLinkingID, len(entries))
	}
	idCfg, err := schema.ParseIdentityLinkingConfig(entries[0])
	if err != nil {
		t.Fatalf("ParseIdentityLinkingConfig: %v", err)
	}
	if idCfg.AuthorizationServer != "https://merchant.example" || len(idCfg.Providers) != 1 || idCfg.Providers[0].Issuer != "https://idp.trusted.example" {
		t.Fatalf("unexpected identity_linking config: %+v", idCfg)
	}

	// 2. /.well-known/oauth-authorization-server served and discoverable by identity.MetadataFetcher.
	metaFetcher := identity.NewMetadataFetcher(identity.WithHTTPClient(ts.Client()))
	meta, err := metaFetcher.Fetch(t.Context(), idCfg.AuthorizationServer)
	if err != nil {
		t.Fatalf("MetadataFetcher.Fetch: %v", err)
	}
	if meta.Issuer != "https://merchant.example" || meta.TokenEndpoint != "https://merchant.example/oauth/token" {
		t.Fatalf("unexpected OAuth metadata: %+v", meta)
	}

	// 3. REST & MCP enforce built-in mock verifier + scopes and populate Merchant.LastIdentity.
	req := &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1},
		},
	}

	restUnauth, err := rest.NewClient(srv.RESTEndpoint(), rest.WithHTTPClient(ts.Client()))
	if err != nil {
		t.Fatalf("rest.NewClient(unauth): %v", err)
	}
	if _, err := restUnauth.CreateCheckout(t.Context(), req); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("unauthenticated CreateCheckout err = %v, want identity.ErrInvalidToken", err)
	}

	restAuth, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(ts.Client()),
		rest.WithBearerToken(ucpcheck.DefaultAccessToken),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(auth): %v", err)
	}
	if _, err := restAuth.CreateCheckout(t.Context(), req); err != nil {
		t.Fatalf("authenticated REST CreateCheckout: %v", err)
	}
	if last := srv.Merchant().LastIdentity(); last == nil || last.Subject != "usr_ucpcheck_01" {
		t.Fatalf("Merchant.LastIdentity() = %+v, want usr_ucpcheck_01", last)
	}

	// Register a custom token, verify over MCP, then revoke it and verify rejection.
	srv.RegisterAccessToken("tok_custom_mcp", &identity.LinkedIdentity{
		Subject:   "usr_custom_mcp",
		Issuer:    "https://merchant.example",
		Scopes:    []string{identity.ScopeCheckoutManage},
		ExpiresAt: fixedNow.Add(time.Hour),
	})
	mcpAuth, err := mcp.NewClient(
		srv.MCPEndpoint(),
		mcp.WithHTTPClient(ts.Client()),
		mcp.WithBearerToken("tok_custom_mcp"),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = mcpAuth.Close() })
	if _, err := mcpAuth.CreateCheckout(t.Context(), req); err != nil {
		t.Fatalf("authenticated MCP CreateCheckout: %v", err)
	}
	if last := srv.Merchant().LastIdentity(); last == nil || last.Subject != "usr_custom_mcp" {
		t.Fatalf("Merchant.LastIdentity() after MCP = %+v, want usr_custom_mcp", last)
	}

	srv.RevokeAccessToken("tok_custom_mcp")
	if _, err := mcpAuth.CreateCheckout(t.Context(), req); !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("revoked MCP token err = %v, want transport.ErrUnauthorized", err)
	}
}
