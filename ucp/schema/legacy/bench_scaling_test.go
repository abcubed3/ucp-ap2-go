package legacy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/schema/legacy"
	"ucp.abcubed3.dev/transport"
)

type benchCheckoutSvc struct{}

func (benchCheckoutSvc) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	items := make([]schema.LineItem, len(req.LineItems))
	var grandTotal int64
	for i, li := range req.LineItems {
		qty := li.Quantity
		if qty <= 0 {
			qty = 1
		}
		var price int64 = 1250
		if li.Item.Price != nil {
			price = *li.Item.Price
		}
		sub := price * qty
		grandTotal += sub
		items[i] = schema.LineItem{
			ID: fmt.Sprintf("li_%d", i+1),
			Item: schema.ItemRef{
				ID:    li.Item.ID,
				Title: li.Item.Title,
				Price: price,
			},
			Quantity: qty,
			Totals:   []schema.Total{{Type: "subtotal", Amount: sub}},
		}
	}
	return &schema.Checkout{
		ID:        "chk_bench",
		Status:    "ready_for_complete",
		Currency:  req.Currency,
		LineItems: items,
		Totals:    []schema.Total{{Type: "total", Amount: grandTotal}},
	}, nil
}

func (benchCheckoutSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (benchCheckoutSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (benchCheckoutSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func (benchCheckoutSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}

func makeBenchCreateCheckoutPayload(n int, legacyFlat bool) json.RawMessage {
	if legacyFlat {
		type flatLI struct {
			ItemID    string `json:"item_id"`
			Title     string `json:"title"`
			UnitPrice int64  `json:"unit_price"`
			Quantity  int64  `json:"quantity"`
		}
		items := make([]flatLI, n)
		for i := range n {
			items[i] = flatLI{
				ItemID:    fmt.Sprintf("sku_%03d", i+1),
				Title:     fmt.Sprintf("Item %03d", i+1),
				UnitPrice: 1250,
				Quantity:  2,
			}
		}
		b, _ := json.Marshal(map[string]any{
			"currency":   "USD",
			"line_items": items,
		})
		return b
	}
	price := int64(1250)
	items := make([]schema.LineItemInput, n)
	for i := range n {
		items[i] = schema.LineItemInput{
			Item: schema.ItemRefInput{
				ID:    fmt.Sprintf("sku_%03d", i+1),
				Title: fmt.Sprintf("Item %03d", i+1),
				Price: &price,
			},
			Quantity: 2,
		}
	}
	b, _ := json.Marshal(schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: items,
	})
	return b
}

func BenchmarkEnvelopeEngineCheckoutScaling(b *testing.B) {
	svc := benchCheckoutSvc{}
	profCanonical, err := transport.BuildMerchantProfile(
		"https://shop.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: svc},
		transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		b.Fatal(err)
	}
	profLegacy, err := transport.BuildMerchantProfile(
		"https://shop.example",
		legacy.Version20260111,
		transport.Handlers{Checkout: svc},
		transport.WithProfileRESTEndpoint("https://shop.example/ucp"),
	)
	if err != nil {
		b.Fatal(err)
	}

	ctx := context.Background()
	for _, itemCount := range []int{1, 20, 100} {
		b.Run(fmt.Sprintf("Items_%d/Canonical_2026-08-25", itemCount), func(b *testing.B) {
			wrap := transport.NewServiceWrapperFromHandlers(
				transport.Handlers{Checkout: svc},
				transport.WithServerProfiles(profCanonical, profLegacy),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return profCanonical, nil
				}),
				transport.WithLegacyCodecs(),
			)
			rawReq := makeBenchCreateCheckoutPayload(itemCount, false)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := wrap.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation: transport.OpCreateCheckout,
					Meta: transport.RequestMeta{
						Transport:          transport.TransportREST,
						AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`,
					},
					RawRequest: rawReq,
				}); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run(fmt.Sprintf("Items_%d/Legacy_2026-01-11", itemCount), func(b *testing.B) {
			wrap := transport.NewServiceWrapperFromHandlers(
				transport.Handlers{Checkout: svc},
				transport.WithServerProfiles(profCanonical, profLegacy),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return profLegacy, nil
				}),
				transport.WithLegacyCodecs(),
			)
			rawReq := makeBenchCreateCheckoutPayload(itemCount, true)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := wrap.HandleEnvelope(ctx, &transport.OperationEnvelope{
					Operation: transport.OpCreateCheckout,
					Meta: transport.RequestMeta{
						Transport:          transport.TransportREST,
						AgentProfileHeader: `profile="https://agent.example/.well-known/ucp", version="2026-01-11"`,
					},
					RawRequest: rawReq,
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
