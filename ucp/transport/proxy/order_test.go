package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestRESTProxyOrderLifecycleAndIdempotency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	agentJWK, _ := signing.ECDSAPublicKeyToJWK("proxy-ord-k1", &agentKey.PublicKey)

	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
				schema.CapabilityOrderID:    {{Version: schema.SpecVersion}},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP:  merchantProf.UCP,
		Keys: []discovery.SigningKey{agentJWK},
	}

	upstreamMerchant := ucpcheck.NewMerchant("https://upstream.example", func() time.Time { return now })
	upstreamREST := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: upstreamMerchant, Order: upstreamMerchant},
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		),
	)

	var updateHits atomic.Int32
	var sawHeaders atomic.Bool
	upstreamMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("UCP-Negotiated-Version") == schema.SpecVersion && r.Header.Get("Signature") == "" {
			sawHeaders.Store(true)
		}
		if r.Method == http.MethodPut && r.URL.Path == "/orders/ord_2" {
			updateHits.Add(1)
		}
		upstreamREST.ServeHTTP(w, r)
	})
	upstreamSrv := httptest.NewTestServer(t, upstreamMux)

	proxyHandler, err := proxy.NewRESTProxyHandler(
		"https://upstream.example",
		proxy.WithHTTPClient(upstreamSrv.Client()),
		proxy.WithBasePath("/ucp"),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithMerchantURL("https://proxy.example"),
			transport.WithClock(func() time.Time { return now }),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}
	proxySrv := httptest.NewTestServer(t, proxyHandler)

	cli, err := rest.NewClient(
		"https://proxy.example/ucp",
		rest.WithHTTPClient(proxySrv.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		rest.WithSigningKey("proxy-ord-k1", agentKey),
		rest.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}

	chk, err := cli.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout via REST proxy: %v", err)
	}
	comp, err := cli.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp.Order == nil {
		t.Fatalf("CompleteCheckout via REST proxy = (%+v, %v)", comp, err)
	}

	got, err := cli.GetOrder(ctx, comp.Order.ID)
	if err != nil || got.ID != comp.Order.ID {
		t.Fatalf("GetOrder via REST proxy = (%+v, %v)", got, err)
	}
	if !sawHeaders.Load() {
		t.Fatal("expected proxy to strip verified Signature and inject UCP-Negotiated-Version upstream")
	}

	// PUT /orders/{id} with idempotency replay.
	upd := *got
	upd.Status = "processing"
	idemCtx := transport.WithIdempotencyKey(ctx, "proxy-rest-upd-1")
	u1, err := cli.UpdateOrder(idemCtx, comp.Order.ID, &upd)
	if err != nil || u1.Status != "processing" {
		t.Fatalf("UpdateOrder via REST proxy = (%+v, %v)", u1, err)
	}
	u2, err := cli.UpdateOrder(idemCtx, comp.Order.ID, &upd)
	if err != nil || u2.Status != "processing" {
		t.Fatalf("UpdateOrder replay via REST proxy = (%+v, %v)", u2, err)
	}
	if updateHits.Load() != 1 {
		t.Fatalf("upstream update hits = %d, want 1 (proxy idempotency replay)", updateHits.Load())
	}

	// POST /orders/{id}/cancel.
	canceled, err := cli.CancelOrder(ctx, comp.Order.ID)
	if err != nil || canceled.Status != "canceled" {
		t.Fatalf("CancelOrder via REST proxy = (%+v, %v)", canceled, err)
	}
}

func TestMCPProxyOrderLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
				schema.CapabilityOrderID:    {{Version: schema.SpecVersion}},
			},
		},
	}

	upstreamMerchant := ucpcheck.NewMerchant("https://upstream.example", func() time.Time { return now })
	upstreamMCP := mcp.NewHandlerFromHandlers(
		transport.Handlers{Checkout: upstreamMerchant, Order: upstreamMerchant},
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return discovery.CloneProfile(merchantProf), nil
			}),
		),
	)
	upstreamSrv := httptest.NewTestServer(t, upstreamMCP)

	proxyHandler, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithHTTPClient(upstreamSrv.Client()),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithMerchantURL("https://proxy.example"),
			transport.WithClock(func() time.Time { return now }),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return discovery.CloneProfile(merchantProf), nil
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}
	proxySrv := httptest.NewTestServer(t, proxyHandler)

	cli, err := mcp.NewClient(
		"https://proxy.example/mcp",
		mcp.WithHTTPClient(proxySrv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		mcp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	chk, err := cli.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout via MCP proxy: %v", err)
	}
	comp, err := cli.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp.Order == nil {
		t.Fatalf("CompleteCheckout via MCP proxy = (%+v, %v)", comp, err)
	}

	// get_order via MCP proxy.
	got, err := cli.GetOrder(ctx, comp.Order.ID)
	if err != nil || got.ID != comp.Order.ID {
		t.Fatalf("GetOrder via MCP proxy = (%+v, %v)", got, err)
	}

	// update_order via MCP proxy.
	upd := *got
	upd.Status = "processing"
	upd.Fulfillment.Events = append(upd.Fulfillment.Events, schema.FulfillmentEvent{
		ID:         "fevt_proxy_mcp_1",
		OccurredAt: now.Add(time.Minute).Format(time.RFC3339),
		Type:       schema.FulfillmentEventShipped,
		LineItems:  []schema.OrderLineItemRef{{ID: got.LineItems[0].ID, Quantity: 1}},
	})
	updated, err := cli.UpdateOrder(transport.WithIdempotencyKey(ctx, "proxy-mcp-upd-1"), comp.Order.ID, &upd)
	if err != nil || updated.LineItems[0].Status != schema.OrderLineItemStatusPartial {
		t.Fatalf("UpdateOrder via MCP proxy = (%+v, %v)", updated, err)
	}

	// cancel_order via MCP proxy (verify raw HTTP call works with meta too).
	canceled, err := cli.CancelOrder(transport.WithIdempotencyKey(ctx, "proxy-mcp-cancel-1"), comp.Order.ID)
	if err != nil || canceled.Status != "canceled" {
		t.Fatalf("CancelOrder via MCP proxy = (%+v, %v)", canceled, err)
	}

	// Direct JSON-RPC call verifying invalid order payload on update_order is rejected before upstream.
	badRPC, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      99,
		"method":  "tools/call",
		"params": map[string]any{
			"name": mcp.ToolUpdateOrder,
			"arguments": map[string]any{
				"id":       comp.Order.ID,
				"status":   "not_a_valid_status",
				"currency": "USD",
				"meta": map[string]any{
					"ucp-agent": map[string]any{"profile": "https://agent.example/.well-known/ucp"},
				},
			},
		},
	})
	resp, err := proxySrv.Client().Post("https://proxy.example/mcp", "application/json", bytes.NewReader(badRPC))
	if err != nil {
		t.Fatalf("POST invalid update_order: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("expected invalid update_order to be rejected by proxy schema validation, got 200: %s", rawResp)
	}
}
