package mcp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestMCPOrderLifecycleToolsListAndAccessControl(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	keyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	keyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(B): %v", err)
	}
	jwkA, _ := signing.ECDSAPublicKeyToJWK("mcp-agent-a", &keyA.PublicKey)
	jwkB, _ := signing.ECDSAPublicKeyToJWK("mcp-agent-b", &keyB.PublicKey)

	makeProf := func(jwk discovery.SigningKey) *discovery.Profile {
		return &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version: schema.SpecVersion,
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
					schema.CapabilityOrderID:    {{Version: schema.SpecVersion}},
				},
			},
			Keys: []discovery.SigningKey{jwk},
		}
	}
	profA := makeProf(jwkA)
	profB := makeProf(jwkB)

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithClock(func() time.Time { return now }),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
			switch u {
			case "https://agent-a.example/.well-known/ucp":
				return profA, nil
			case "https://agent-b.example/.well-known/ucp":
				return profB, nil
			default:
				return nil, transport.ErrNotFound
			}
		}),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}

	ts := httptest.NewTestServer(t, srv)
	clientA, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(ts.Client()),
		mcp.WithAgentProfileURL("https://agent-a.example/.well-known/ucp"),
		mcp.WithSigningKey("mcp-agent-a", keyA),
		mcp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient(A): %v", err)
	}
	defer func() { _ = clientA.Close() }()

	clientB, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(ts.Client()),
		mcp.WithAgentProfileURL("https://agent-b.example/.well-known/ucp"),
		mcp.WithSigningKey("mcp-agent-b", keyB),
		mcp.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient(B): %v", err)
	}
	defer func() { _ = clientB.Close() }()

	// tools/list advertises all 16 tools including get_order, update_order, cancel_order.
	tools, err := clientA.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make([]string, len(tools))
	for i, td := range tools {
		names[i] = td.Name
	}
	for _, want := range []string{mcp.ToolGetOrder, mcp.ToolUpdateOrder, mcp.ToolCancelOrder} {
		if !slices.Contains(names, want) {
			t.Fatalf("tools/list missing %q: %v", want, names)
		}
	}

	// Create and complete checkout as Agent A.
	chk, err := clientA.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	comp, err := clientA.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp.Order == nil {
		t.Fatalf("CompleteCheckout = (%+v, %v)", comp, err)
	}
	orderID := comp.Order.ID

	// 1. GetOrder via MCP.
	got, err := clientA.GetOrder(ctx, orderID)
	if err != nil || got.ID != orderID || got.Status != "confirmed" {
		t.Fatalf("GetOrder = (%+v, %v)", got, err)
	}

	// 2. Agent B forbidden from reading/canceling Agent A's order.
	if _, err := clientB.GetOrder(ctx, orderID); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("GetOrder(B) err = %v, want ErrForbidden", err)
	}
	if _, err := clientB.CancelOrder(ctx, orderID); !errors.Is(err, transport.ErrForbidden) {
		t.Fatalf("CancelOrder(B) err = %v, want ErrForbidden", err)
	}

	// 3. UpdateOrder via MCP with Idempotency-Key + full fulfillment transition.
	upd := *got
	upd.Status = "processing"
	upd.Fulfillment.Events = append(upd.Fulfillment.Events, schema.FulfillmentEvent{
		ID:             "fevt_mcp_1",
		OccurredAt:     now.Add(5 * time.Minute).Format(time.RFC3339),
		Type:           schema.FulfillmentEventDelivered,
		LineItems:      []schema.OrderLineItemRef{{ID: got.LineItems[0].ID, Quantity: 2}},
		TrackingNumber: "MCP-TRACK-01",
		Carrier:        "DHL",
	})
	idemCtx := transport.WithIdempotencyKey(ctx, "mcp-upd-ord-1")
	updated, err := clientA.UpdateOrder(idemCtx, orderID, &upd)
	if err != nil {
		t.Fatalf("UpdateOrder: %v", err)
	}
	if updated.Status != "fulfilled" || updated.LineItems[0].Status != schema.OrderLineItemStatusFulfilled {
		t.Fatalf("expected order fulfilled after full delivery event, got status=%q item=%+v", updated.Status, updated.LineItems[0])
	}

	// Replay with identical key succeeds; mismatch fails.
	if _, err := clientA.UpdateOrder(idemCtx, orderID, &upd); err != nil {
		t.Fatalf("UpdateOrder replay failed: %v", err)
	}
	badUpd := upd
	badUpd.Status = "canceled"
	if _, err := clientA.UpdateOrder(idemCtx, orderID, &badUpd); err == nil {
		t.Fatal("expected UpdateOrder idempotency mismatch error")
	}

	// 4. Create a second order and cancel it via MCP CancelOrder.
	chk2, err := clientA.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout #2: %v", err)
	}
	comp2, err := clientA.CompleteCheckout(ctx, chk2.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp2.Order == nil {
		t.Fatalf("CompleteCheckout #2 = (%+v, %v)", comp2, err)
	}
	canceled, err := clientA.CancelOrder(transport.WithIdempotencyKey(ctx, "mcp-cancel-ord-2"), comp2.Order.ID)
	if err != nil {
		t.Fatalf("CancelOrder: %v", err)
	}
	if canceled.Status != "canceled" || canceled.LineItems[0].Status != schema.OrderLineItemStatusRemoved {
		t.Fatalf("unexpected canceled order: status=%q item=%+v", canceled.Status, canceled.LineItems[0])
	}
}

func TestMCPOrderToolsOmittedWhenOrderHandlerNilAndNestedOrderArgs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	merchant := ucpcheck.NewMerchant("https://merchant.example", nil)

	// Without Order handler: tools/list must omit get_order, update_order, cancel_order.
	hNoOrder := mcp.NewHandlerFromHandlers(
		transport.Handlers{Checkout: merchant},
		mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)
	tsNoOrder := httptest.NewTestServer(t, hNoOrder)
	cliNoOrder, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(tsNoOrder.Client()))
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	defer func() { _ = cliNoOrder.Close() }()

	tools, err := cliNoOrder.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	for _, td := range tools {
		if td.Name == mcp.ToolGetOrder || td.Name == mcp.ToolUpdateOrder || td.Name == mcp.ToolCancelOrder {
			t.Fatalf("unexpected order tool %q when Handlers.Order == nil", td.Name)
		}
	}

	// Verify nested {"id":"...","order":{...}} arguments also work cleanly on update_order.
	chk, err := merchant.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	comp, err := merchant.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil || comp.Order == nil {
		t.Fatalf("CompleteCheckout = (%+v, %v)", comp, err)
	}

	hOrder := mcp.NewHandlerFromHandlers(
		transport.Handlers{Order: merchant},
		mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)
	nestedOrd := *comp.Order
	nestedOrd.ID = "" // test splicing id from top-level argument
	nestedOrd.Status = "processing"
	rpcBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params": map[string]any{
			"name": mcp.ToolUpdateOrder,
			"arguments": map[string]any{
				"id":    comp.Order.ID,
				"order": nestedOrd,
			},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(rpcBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	hOrder.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("nested update_order status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var rpcResp mcp.RPCResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil || rpcResp.Error != nil {
		t.Fatalf("nested update_order RPC response = (%+v, %v)", rpcResp, err)
	}
}
