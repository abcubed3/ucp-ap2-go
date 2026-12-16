package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
)

func TestRESTProxyIdentityVerificationForwardingAndHeaderSpoofProtection(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	var upstreamCalls atomic.Int64
	var gotAuth, gotSub, gotIss, gotScopes, gotClientID string

	upstream := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		gotAuth = r.Header.Get("Authorization")
		gotSub = r.Header.Get("UCP-Identity-Subject")
		gotIss = r.Header.Get("UCP-Identity-Issuer")
		gotScopes = r.Header.Get("UCP-Identity-Scopes")
		gotClientID = r.Header.Get("UCP-Identity-Client-Id")

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(&schema.Checkout{
			ID:       "chk_proxy_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{
				{
					ID:         "li_1",
					ItemID:     "sku_1",
					Title:      "Coffee",
					Quantity:   1,
					UnitPrice:  schema.Money{Amount: 1000, Currency: "USD"},
					TotalPrice: schema.Money{Amount: 1000, Currency: "USD"},
				},
			},
			Totals: []schema.Total{{Type: "total", Amount: 1000}},
		})
	}))

	verifier := identity.TokenVerifierFunc(func(_ context.Context, token string) (*identity.LinkedIdentity, error) {
		switch token {
		case "tok_valid":
			return &identity.LinkedIdentity{
				Subject:   "usr_verified_99",
				Issuer:    "https://auth.example",
				ClientID:  "agent_proxy_1",
				Scopes:    []string{identity.ScopeCheckoutManage},
				ExpiresAt: fixedNow.Add(10 * time.Minute),
			}, nil
		case "tok_readonly":
			return &identity.LinkedIdentity{
				Subject:   "usr_verified_99",
				Scopes:    []string{identity.ScopeOrderRead},
				ExpiresAt: fixedNow.Add(10 * time.Minute),
			}, nil
		default:
			return nil, identity.ErrInvalidToken
		}
	})

	handler, err := proxy.NewRESTProxyHandler(
		"https://upstream.example",
		proxy.WithHTTPClient(upstream.Client()),
		proxy.WithTokenVerifier(verifier),
		proxy.WithRequireLinkedIdentity(transport.OpCreateCheckout),
		proxy.WithForwardIdentityHeaders(true),
		proxy.WithUpstreamTokenSource(identity.StaticTokenSource("tok_exchanged_backend")),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithClock(func() time.Time { return fixedNow }),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	body := `{"currency":"USD","line_items":[{"item_id":"sku_1","quantity":1}]}`

	// 1. Missing token -> rejected at proxy (401) without contacting upstream.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://proxy.example/checkout-sessions", strings.NewReader(body))
	req.Header.Set("UCP-Identity-Subject", "spoofed_admin")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || upstreamCalls.Load() != 0 {
		t.Fatalf("missing token: code=%d upstreamCalls=%d, want 401/0", rec.Code, upstreamCalls.Load())
	}

	// 2. Wrong scope -> rejected at proxy (403 + WWW-Authenticate) without contacting upstream.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "https://proxy.example/checkout-sessions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok_readonly")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || upstreamCalls.Load() != 0 {
		t.Fatalf("wrong scope: code=%d upstreamCalls=%d, want 403/0", rec.Code, upstreamCalls.Load())
	}
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) {
		t.Fatalf("missing insufficient_scope WWW-Authenticate: %q", rec.Header().Get("WWW-Authenticate"))
	}

	// 3. Valid token -> spoofed UCP-Identity-* stripped, verified headers + exchanged upstream token injected.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "https://proxy.example/checkout-sessions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok_valid")
	req.Header.Set("UCP-Identity-Subject", "spoofed_admin")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || upstreamCalls.Load() != 1 {
		t.Fatalf("valid token: code=%d upstreamCalls=%d body=%s", rec.Code, upstreamCalls.Load(), rec.Body.String())
	}
	if gotAuth != "Bearer tok_exchanged_backend" ||
		gotSub != "usr_verified_99" ||
		gotIss != "https://auth.example" ||
		gotScopes != identity.ScopeCheckoutManage ||
		gotClientID != "agent_proxy_1" {
		t.Fatalf("unexpected upstream headers: auth=%q sub=%q iss=%q scopes=%q client=%q",
			gotAuth, gotSub, gotIss, gotScopes, gotClientID)
	}
}

func TestMCPProxyIdentityVerificationAndHeaderForwarding(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	var upstreamCalls atomic.Int64
	var gotAuth, gotSub string

	upstream := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		gotAuth = r.Header.Get("Authorization")
		gotSub = r.Header.Get("UCP-Identity-Subject")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"id":"chk_mcp_p1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item_id":"sku_1","title":"Coffee","quantity":1,"unit_price":{"amount":1000,"currency":"USD"},"total_price":{"amount":1000,"currency":"USD"}}],"totals":[{"type":"total","amount":1000}]}}}`))
	}))

	verifier := identity.TokenVerifierFunc(func(_ context.Context, token string) (*identity.LinkedIdentity, error) {
		if token == "tok_mcp_ok" {
			return &identity.LinkedIdentity{
				Subject:   "usr_mcp_proxy_7",
				Issuer:    "https://auth.example",
				Scopes:    []string{identity.ScopeCheckoutManage},
				ExpiresAt: fixedNow.Add(10 * time.Minute),
			}, nil
		}
		return nil, identity.ErrInvalidToken
	})

	handler, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithHTTPClient(upstream.Client()),
		proxy.WithTokenVerifier(verifier),
		proxy.WithRequireLinkedIdentity(transport.OpCreateCheckout),
		proxy.WithForwardIdentityHeaders(true),
		proxy.WithStripAuthorization(true),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithClock(func() time.Time { return fixedNow }),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	rpcBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","line_items":[{"item_id":"sku_1","quantity":1}]}}}`

	// Missing token -> 401 + WWW-Authenticate, upstream not called.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://proxy.example/mcp", strings.NewReader(rpcBody))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || upstreamCalls.Load() != 0 {
		t.Fatalf("MCP missing token: code=%d calls=%d, want 401/0", rec.Code, upstreamCalls.Load())
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate header on MCP proxy 401")
	}

	// Valid token -> Authorization stripped, verified UCP-Identity-Subject forwarded.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "https://proxy.example/mcp", strings.NewReader(rpcBody))
	req.Header.Set("Authorization", "Bearer tok_mcp_ok")
	req.Header.Set("UCP-Identity-Subject", "spoofed_sub")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || upstreamCalls.Load() != 1 {
		t.Fatalf("MCP valid token: code=%d calls=%d body=%s", rec.Code, upstreamCalls.Load(), rec.Body.String())
	}
	if gotAuth != "" || gotSub != "usr_mcp_proxy_7" {
		t.Fatalf("unexpected MCP upstream headers: auth=%q sub=%q", gotAuth, gotSub)
	}
}
