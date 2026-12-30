//go:build !js

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

func newTestHunterStack(t *testing.T) (*DealHunter, *hunterAgent, http.Handler) {
	t.Helper()
	bus := demo.NewEventBus(128)
	hunter, err := NewDealHunter(bus)
	if err != nil {
		t.Fatalf("NewDealHunter: %v", err)
	}
	t.Cleanup(func() { _ = hunter.Close() })

	ag, err := newHunterAgent(t.Context(), hunter, "", true)
	if err != nil {
		t.Fatalf("newHunterAgent: %v", err)
	}
	handler, err := newAppServer(hunter, ag, demo.DefaultAllowedOrigins)
	if err != nil {
		t.Fatalf("newAppServer: %v", err)
	}
	return hunter, ag, handler
}

func TestDiscoverAndCompareAcrossThreeTransports(t *testing.T) {
	hunter, _, _ := newTestHunterStack(t)
	ctx := t.Context()

	infos, err := hunter.DiscoverAll(ctx)
	if err != nil {
		t.Fatalf("DiscoverAll: %v", err)
	}
	if len(infos) != 3 {
		t.Fatalf("expected 3 merchants, got %d", len(infos))
	}
	for _, info := range infos {
		if !info.Discovered || info.UCPVersion == "" || len(info.NegotiatedCapabilities) == 0 {
			t.Fatalf("expected fully discovered merchant %+v", info)
		}
	}

	rep, err := hunter.SearchAndCompare(ctx, nil)
	if err != nil {
		t.Fatalf("SearchAndCompare: %v", err)
	}
	if rep.MerchantLegCount != 3 {
		t.Fatalf("expected optimal split across all 3 transports (MCP, A2A, Proxy-REST), got %d legs (%+v)", rep.MerchantLegCount, rep.Items)
	}
	if rep.SavingsCents <= 0 {
		t.Fatalf("expected positive split-cart savings, got %+v", rep)
	}
}

func TestSplitCheckoutWebhooksAndADKChat(t *testing.T) {
	_, _, handler := newTestHunterStack(t)

	body, _ := json.Marshal(chatRequest{SessionID: "dh-s1", Message: "Execute optimal split checkout"})
	req := httptest.NewRequest(http.MethodPost, "/api/chat", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/chat failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp ChatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !strings.Contains(resp.Reply, "Split checkout completed") {
		t.Fatalf("unexpected reply: %s", resp.Reply)
	}
	if len(resp.State.Orders) != 3 {
		t.Fatalf("expected 3 settled orders across MCP/A2A/Proxy-REST, got %d", len(resp.State.Orders))
	}
	for _, o := range resp.State.Orders {
		if o.Status != "settled" || o.CheckoutReceipt == "" || o.PaymentReceipt == "" {
			t.Fatalf("expected settled order with receipts, got %+v", o)
		}
	}
	if len(resp.State.Webhooks) != 3 {
		t.Fatalf("expected 3 verified RFC 9421 inbound webhooks, got %d (events: %+v)", len(resp.State.Webhooks), resp.State.Events)
	}
	for _, wh := range resp.State.Webhooks {
		if !wh.Verified {
			t.Fatalf("expected verified webhook, got %+v", wh)
		}
	}
}

func TestTightBudgetBlocksExcessMerchantLeg(t *testing.T) {
	hunter, _, _ := newTestHunterStack(t)
	ctx := t.Context()

	hunter.UpdateBudget(10000, nil, nil) // $100 cap < full ~$150 split cart
	res, err := hunter.ExecuteSplitCheckout(ctx)
	if err != nil {
		t.Fatalf("ExecuteSplitCheckout: %v", err)
	}
	if res.BlockedCount == 0 {
		t.Fatalf("expected at least one merchant leg blocked by tight $100 budget, got %+v", res)
	}
	if res.Status != "partial_budget_stop" && res.Status != "budget_blocked" {
		t.Fatalf("unexpected status for tight budget: %+v", res)
	}
}

func TestHTTPStateAndEmbeddedUI(t *testing.T) {
	_, _, handler := newTestHunterStack(t)

	for _, path := range []string{"/", "/demo-a11y.css", "/styles.css", "/app.js", "/api/state", "/healthz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, rec.Code)
		}
	}
}
