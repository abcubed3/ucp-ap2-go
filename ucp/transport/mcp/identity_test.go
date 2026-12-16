package mcp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
)

type mcpIdentityCheckout struct {
	mu       sync.Mutex
	lastCall *transport.CallContext
}

func (s *mcpIdentityCheckout) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if call, ok := transport.CallFromContext(ctx); ok {
		s.mu.Lock()
		cp := *call
		s.lastCall = &cp
		s.mu.Unlock()
	}
	return &schema.Checkout{
		ID:       "chk_mcp_id_1",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{
			{
				ID:         "li_1",
				ItemID:     "sku_1",
				Title:      "Coffee",
				Quantity:   1,
				UnitPrice:  schema.Money{Amount: 1200, Currency: "USD"},
				TotalPrice: schema.Money{Amount: 1200, Currency: "USD"},
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 1200}},
	}, nil
}

func (s *mcpIdentityCheckout) GetCheckout(ctx context.Context, _ string) (*schema.Checkout, error) {
	return s.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
}

func (s *mcpIdentityCheckout) UpdateCheckout(ctx context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return s.GetCheckout(ctx, id)
}

func (s *mcpIdentityCheckout) CompleteCheckout(ctx context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return s.GetCheckout(ctx, id)
}

func (s *mcpIdentityCheckout) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.GetCheckout(ctx, id)
}

func (s *mcpIdentityCheckout) capturedIdentity() *identity.LinkedIdentity {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastCall == nil {
		return nil
	}
	return s.lastCall.Identity
}

func TestMCPIdentityLinkingVerificationAndScopes(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	const (
		validToken   = "tok_mcp_valid_1"
		expiredToken = "tok_mcp_expired_2"
		wrongScopeTk = "tok_mcp_wrong_scope_3"
	)

	verifier := identity.TokenVerifierFunc(func(_ context.Context, token string) (*identity.LinkedIdentity, error) {
		switch token {
		case validToken:
			return &identity.LinkedIdentity{
				Subject:   "usr_mcp_buyer",
				Issuer:    "https://auth.example",
				ClientID:  "agent_mcp",
				Scopes:    []string{identity.ScopeCheckoutManage},
				ExpiresAt: fixedNow.Add(15 * time.Minute),
			}, nil
		case expiredToken:
			return &identity.LinkedIdentity{
				Subject:   "usr_mcp_buyer",
				Scopes:    []string{identity.ScopeCheckoutManage},
				ExpiresAt: fixedNow.Add(-5 * time.Minute),
			}, nil
		case wrongScopeTk:
			return &identity.LinkedIdentity{
				Subject:   "usr_mcp_buyer",
				Scopes:    []string{identity.ScopeAskRead},
				ExpiresAt: fixedNow.Add(15 * time.Minute),
			}, nil
		default:
			return nil, identity.ErrInvalidToken
		}
	})

	svc := &mcpIdentityCheckout{}
	handler := mcp.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		mcp.WithTokenVerifier(verifier),
		mcp.WithRequireLinkedIdentity(transport.OpCreateCheckout),
		mcp.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithClock(func() time.Time { return fixedNow }),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	reqBody := &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{ItemID: "sku_1", Quantity: 1},
		},
	}

	// 1. Missing token -> 401 / ErrUnauthorized.
	noTokClient, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewClient(noTok): %v", err)
	}
	t.Cleanup(func() { _ = noTokClient.Close() })
	_, err = noTokClient.CreateCheckout(t.Context(), reqBody)
	if !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("missing token MCP err = %v, want transport.ErrUnauthorized", err)
	}

	// 2. Expired token -> 401 / ErrUnauthorized.
	expClient, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithBearerToken(expiredToken),
	)
	if err != nil {
		t.Fatalf("NewClient(expired): %v", err)
	}
	t.Cleanup(func() { _ = expClient.Close() })
	_, err = expClient.CreateCheckout(t.Context(), reqBody)
	if !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("expired token MCP err = %v, want transport.ErrUnauthorized", err)
	}

	// 3. Wrong scope -> 403 / ErrForbidden.
	wrongScopeClient, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithBearerToken(wrongScopeTk),
	)
	if err != nil {
		t.Fatalf("NewClient(wrongScope): %v", err)
	}
	t.Cleanup(func() { _ = wrongScopeClient.Close() })
	_, err = wrongScopeClient.CreateCheckout(t.Context(), reqBody)
	if !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("wrong scope MCP err = %v, want transport.ErrForbidden", err)
	}
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong scope MCP StatusError = %+v, want 403", stErr)
	}

	// 4. Valid token -> 200 and CallContext.Identity populated.
	validClient, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithTokenSource(identity.StaticTokenSource(validToken)),
	)
	if err != nil {
		t.Fatalf("NewClient(valid): %v", err)
	}
	t.Cleanup(func() { _ = validClient.Close() })
	chk, err := validClient.CreateCheckout(t.Context(), reqBody)
	if err != nil {
		t.Fatalf("CreateCheckout(valid MCP token): %v", err)
	}
	if chk.ID != "chk_mcp_id_1" {
		t.Fatalf("checkout ID = %q, want chk_mcp_id_1", chk.ID)
	}
	gotID := svc.capturedIdentity()
	if gotID == nil || gotID.Subject != "usr_mcp_buyer" || !gotID.HasScope(identity.ScopeCheckoutManage) {
		t.Fatalf("captured MCP CallContext.Identity = %+v", gotID)
	}

	// 5. Context override via identity.WithBearerToken on client without TokenSource.
	if _, err := noTokClient.CreateCheckout(identity.WithBearerToken(t.Context(), validToken), reqBody); err != nil {
		t.Fatalf("CreateCheckout(context bearer token over MCP): %v", err)
	}
}
