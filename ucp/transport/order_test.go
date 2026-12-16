package transport_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
)

type stubOrderService struct {
	getCount    atomic.Int32
	updateCount atomic.Int32
	cancelCount atomic.Int32
	order       schema.Order
}

func (s *stubOrderService) GetOrder(_ context.Context, id string) (*schema.Order, error) {
	s.getCount.Add(1)
	if id != s.order.ID {
		return nil, transport.ErrNotFound
	}
	cp := s.order
	return &cp, nil
}

func (s *stubOrderService) UpdateOrder(_ context.Context, id string, req *schema.Order) (*schema.Order, error) {
	s.updateCount.Add(1)
	if id != s.order.ID {
		return nil, transport.ErrNotFound
	}
	cp := *req
	s.order = cp
	return &cp, nil
}

func (s *stubOrderService) CancelOrder(_ context.Context, id string) (*schema.Order, error) {
	s.cancelCount.Add(1)
	if id != s.order.ID {
		return nil, transport.ErrNotFound
	}
	s.order.Status = "canceled"
	cp := s.order
	return &cp, nil
}

func TestBuildMerchantProfileOrderCapabilityAndWebhookURL(t *testing.T) {
	t.Parallel()

	// Without Order handler or WithOrderWebhookURL, dev.ucp.shopping.order is omitted.
	profNoOrder, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{},
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(no order): %v", err)
	}
	if _, ok := profNoOrder.UCP.Capabilities[schema.CapabilityOrderID]; ok {
		t.Fatal("expected dev.ucp.shopping.order to be omitted when Handlers.Order == nil")
	}

	// With Order handler, dev.ucp.shopping.order is advertised.
	ordSvc := &stubOrderService{}
	profWithOrder, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{Order: ordSvc},
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(with order): %v", err)
	}
	if len(profWithOrder.UCP.Capabilities[schema.CapabilityOrderID]) != 1 {
		t.Fatalf("expected dev.ucp.shopping.order capability entry, got %+v", profWithOrder.UCP.Capabilities)
	}

	// Platform profile with WithOrderWebhookURL advertises config.webhook_url even without Handlers.Order.
	platformProf, err := transport.BuildMerchantProfile(
		"https://platform.example",
		schema.SpecVersion,
		transport.Handlers{},
		transport.WithOrderWebhookURL("https://platform.example/webhooks/orders"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(WithOrderWebhookURL): %v", err)
	}
	gotURL, found, err := webhooks.ResolveOrderWebhookURL(platformProf)
	if err != nil || !found || gotURL != "https://platform.example/webhooks/orders" {
		t.Fatalf("ResolveOrderWebhookURL() = (%q, %v, %v), want https://platform.example/webhooks/orders", gotURL, found, err)
	}

	// Invalid webhook URL (non-HTTPS or userinfo) must be rejected.
	if _, err := transport.BuildMerchantProfile(
		"https://platform.example",
		schema.SpecVersion,
		transport.Handlers{},
		transport.WithOrderWebhookURL("http://platform.example/webhooks/orders"),
	); err == nil {
		t.Fatal("expected non-HTTPS webhook URL to fail")
	}
	if _, err := transport.BuildMerchantProfile(
		"https://platform.example",
		schema.SpecVersion,
		transport.Handlers{},
		transport.WithOrderWebhookURL("https://user:pass@platform.example/webhooks/orders"),
	); err == nil {
		t.Fatal("expected userinfo webhook URL to fail")
	}
}

func TestServiceWrapperOrderOperationsAndIdempotency(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ordSvc := &stubOrderService{
		order: schema.Order{
			ID:         "ord_wrap_1",
			CheckoutID: "chk_wrap_1",
			Status:     "confirmed",
			Currency:   "USD",
			LineItems: []schema.OrderLineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_1", Title: "Espresso", Price: 1850},
				Quantity: schema.OrderLineItemQuantity{Total: 2, Fulfilled: 0},
				Totals:   []schema.Total{{Type: "total", Amount: 3700}},
				Status:   schema.OrderLineItemStatusProcessing,
			}},
			Totals: []schema.Total{{Type: "total", Amount: 3700}},
		},
	}

	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{Order: ordSvc},
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	agentProfWithOrder := discovery.CloneProfile(merchantProf)
	agentProfNoOrder := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
	}

	w := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{Order: ordSvc},
		transport.WithMerchantProfile(merchantProf),
		transport.WithMerchantURL("https://merchant.example"),
		transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
			if u == "https://agent-no-order.example/.well-known/ucp" {
				return agentProfNoOrder, nil
			}
			return agentProfWithOrder, nil
		}),
	)

	ops := w.SupportedOperations()
	if !ops[transport.OpGetOrder] || !ops[transport.OpUpdateOrder] || !ops[transport.OpCancelOrder] || len(ops) != 3 {
		t.Fatalf("SupportedOperations() = %v, want only 3 order ops", ops)
	}

	// Missing dev.ucp.shopping.order negotiation rejects get_order with ErrUnsupportedCapability.
	_, err = w.GetOrder(ctx, transport.RequestMeta{
		Transport:          transport.TransportREST,
		AgentProfileHeader: `profile="https://agent-no-order.example/.well-known/ucp"`,
	}, "ord_wrap_1")
	if !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("GetOrder without negotiated order capability err = %v, want ErrUnsupportedCapability", err)
	}

	meta := transport.RequestMeta{
		Transport:          transport.TransportREST,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`,
	}

	// GetOrder succeeds and attaches UCP metadata.
	got, err := w.GetOrder(ctx, meta, "ord_wrap_1")
	if err != nil || got.Value == nil || got.Value.ID != "ord_wrap_1" || got.Negotiated == nil {
		t.Fatalf("GetOrder = (%+v, %v)", got, err)
	}

	// UpdateOrder with Idempotency-Key replays cached response and rejects payload mismatch.
	updReq := *got.Value
	updReq.Status = "processing"
	updReq.UCP = nil
	updMeta := meta
	updMeta.IdempotencyKey = "idem-ord-upd-1"

	res1, err := w.UpdateOrder(ctx, updMeta, "ord_wrap_1", &updReq)
	if err != nil || res1.Value.Status != "processing" {
		t.Fatalf("UpdateOrder #1 = (%+v, %v)", res1, err)
	}
	res2, err := w.UpdateOrder(ctx, updMeta, "ord_wrap_1", &updReq)
	if err != nil || res2.Value.Status != "processing" {
		t.Fatalf("UpdateOrder replay = (%+v, %v)", res2, err)
	}
	if ordSvc.updateCount.Load() != 1 {
		t.Fatalf("updateCount = %d, want 1 (replayed)", ordSvc.updateCount.Load())
	}

	mismatchReq := updReq
	mismatchReq.Status = "fulfilled"
	if _, err := w.UpdateOrder(ctx, updMeta, "ord_wrap_1", &mismatchReq); !errors.Is(err, transport.ErrIdempotencyMismatch) {
		t.Fatalf("UpdateOrder mismatch err = %v, want ErrIdempotencyMismatch", err)
	}

	// CancelOrder with Idempotency-Key replays cached response.
	cancelMeta := meta
	cancelMeta.IdempotencyKey = "idem-ord-cancel-1"
	c1, err := w.CancelOrder(ctx, cancelMeta, "ord_wrap_1")
	if err != nil || c1.Value.Status != "canceled" {
		t.Fatalf("CancelOrder #1 = (%+v, %v)", c1, err)
	}
	c2, err := w.CancelOrder(ctx, cancelMeta, "ord_wrap_1")
	if err != nil || c2.Value.Status != "canceled" {
		t.Fatalf("CancelOrder replay = (%+v, %v)", c2, err)
	}
	if ordSvc.cancelCount.Load() != 1 {
		t.Fatalf("cancelCount = %d, want 1 (replayed)", ordSvc.cancelCount.Load())
	}

	// Raw JSON HandleEnvelope exercises order decoding/encoding via CodecRegistry.
	rawUpd, _ := json.Marshal(&updReq)
	_, err = w.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpGetOrder,
		ResourceID: "ord_wrap_1",
		Meta:       meta,
	})
	if err != nil {
		t.Fatalf("HandleEnvelope(get_order): %v", err)
	}
	// Mismatched path vs body ID fails with ErrInvalidRequest.
	_, err = w.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  transport.OpUpdateOrder,
		ResourceID: "ord_other",
		Meta:       meta,
		RawRequest: rawUpd,
	})
	if !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("HandleEnvelope(update_order id mismatch) err = %v, want ErrInvalidRequest", err)
	}
}
