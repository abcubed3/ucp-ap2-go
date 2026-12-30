package main

import (
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

func TestInMemoryDealHunterEndToEnd(t *testing.T) {
	bus := demo.NewEventBus(128)
	hunter, err := NewInMemoryDealHunter(bus)
	if err != nil {
		t.Fatalf("NewInMemoryDealHunter: %v", err)
	}
	t.Cleanup(func() { _ = hunter.Close() })
	ctx := t.Context()

	discResp, err := RunLocalChat(ctx, hunter, "Discover 3 Merchants")
	if err != nil || !strings.Contains(discResp.Reply, "3 live UCP") {
		t.Fatalf("unexpected discover response: err=%v reply=%q", err, discResp.Reply)
	}

	compResp, err := RunLocalChat(ctx, hunter, "Compare coffee setup deals")
	if err != nil || compResp.State.Comparison == nil || compResp.State.Comparison.MerchantLegCount != 3 {
		t.Fatalf("expected 3-merchant split comparison, err=%v comp=%+v", err, compResp.State.Comparison)
	}

	buyResp, err := RunLocalChat(ctx, hunter, "Execute optimal split checkout")
	if err != nil || len(buyResp.State.Orders) != 3 {
		t.Fatalf("expected 3 settled orders in-memory, err=%v orders=%d reply=%q", err, len(buyResp.State.Orders), buyResp.Reply)
	}
	if len(buyResp.State.Webhooks) != 3 {
		t.Fatalf("expected 3 verified RFC 9421 webhooks in-memory, got %d", len(buyResp.State.Webhooks))
	}

	hunter.Reset()
	tightResp, err := RunLocalChat(ctx, hunter, "Test tight budget $100 cap and split checkout")
	if err != nil || (!strings.Contains(tightResp.Reply, "blocked") && !strings.Contains(tightResp.Reply, "Partial")) {
		t.Fatalf("expected tight budget guard in-memory, err=%v reply=%q", err, tightResp.Reply)
	}
}
