package ucpcheck

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// ConformanceOutcome summarizes deterministic outcomes from [RunConformanceSuite]
// so REST and MCP executions can be compared for strict parity.
type ConformanceOutcome struct {
	CatalogIDs        []string
	LocationIDs       []string
	CartSubtotal      int64
	CartDiscount      int64
	CartTotal         int64
	CheckoutTotal     int64
	DeclineCode       string
	EscalatedURL      string
	CompletedStatus   string
	OrderStatus       string
	LoyaltyPointsEarn int64
	CanceledStatus    string
}

// RunConformanceSuite executes the full UCP 2026-08-25 transport conformance
// flow against client and returns a [ConformanceOutcome] for cross-transport parity checks.
func RunConformanceSuite(t *testing.T, client transport.CommerceClient, profile *discovery.Profile) ConformanceOutcome {
	t.Helper()
	ctx := t.Context()

	var out ConformanceOutcome

	// 1. Catalog iter.Seq2 pagination across multiple pages.
	for item, err := range client.SearchCatalog(ctx, &schema.CatalogSearchRequest{Limit: 2}) {
		if err != nil {
			t.Fatalf("SearchCatalog: %v", err)
		}
		out.CatalogIDs = append(out.CatalogIDs, item.ID)
	}
	if len(out.CatalogIDs) != 5 {
		t.Fatalf("SearchCatalog count = %d (%v), want 5", len(out.CatalogIDs), out.CatalogIDs)
	}
	lookedUpItem, err := client.LookupCatalogItem(ctx, "sku_espresso")
	if err != nil || lookedUpItem.Price.Amount != 1850 {
		t.Fatalf("LookupCatalogItem(sku_espresso) = (%+v, %v)", lookedUpItem, err)
	}

	// 2. Location iter.Seq2 pagination across multiple pages.
	for loc, err := range client.SearchLocations(ctx, &schema.LocationSearchRequest{Limit: 2}) {
		if err != nil {
			t.Fatalf("SearchLocations: %v", err)
		}
		out.LocationIDs = append(out.LocationIDs, loc.ID)
	}
	if len(out.LocationIDs) != 4 {
		t.Fatalf("SearchLocations count = %d (%v), want 4", len(out.LocationIDs), out.LocationIDs)
	}
	lookedUpLoc, err := client.LookupLocation(ctx, "loc_nyc")
	if err != nil || !lookedUpLoc.PickupEnabled {
		t.Fatalf("LookupLocation(loc_nyc) = (%+v, %v)", lookedUpLoc, err)
	}

	// 3. Cart creation & update with promo Discounts ("SAVE10") and Loyalty.
	cart, err := client.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:      "USD",
		LocationID:    "loc_nyc",
		DiscountCodes: []string{"SAVE10"},
		LineItems: []schema.LineItemInput{
			{ItemID: "sku_espresso", Quantity: 2}, // 2 * 1850 = 3700
		},
		Loyalty: &schema.LoyaltyExtension{
			Account: &schema.LoyaltyAccount{
				ProgramID: DefaultLoyaltyProgramID,
				MemberID:  DefaultLoyaltyMemberID,
			},
			Redemptions: []schema.LoyaltyRedemption{
				{ProgramID: DefaultLoyaltyProgramID, PointsToRedeem: 500},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateCart: %v", err)
	}
	gotCart, err := client.GetCart(ctx, cart.ID)
	if err != nil || gotCart.ID != cart.ID {
		t.Fatalf("GetCart = (%+v, %v)", gotCart, err)
	}
	// Update cart quantity -> 4 * 1850 = 7400; SAVE10 = 740; Loyalty 500 -> total 6160.
	updatedCart, err := client.UpdateCart(ctx, cart.ID, &schema.UpdateCartRequest{
		LineItems:     []schema.LineItemInput{{ItemID: "sku_espresso", Quantity: 4}},
		DiscountCodes: []string{"SAVE10"},
	})
	if err != nil {
		t.Fatalf("UpdateCart: %v", err)
	}
	out.CartSubtotal = findTotalAmount(updatedCart.Totals, "subtotal")
	out.CartDiscount = findTotalAmount(updatedCart.Totals, "discount")
	out.CartTotal = findTotalAmount(updatedCart.Totals, "total")
	if out.CartSubtotal != 7400 || out.CartDiscount != -1240 || out.CartTotal != 6160 {
		t.Fatalf("unexpected updated cart totals: subtotal=%d discount=%d total=%d", out.CartSubtotal, out.CartDiscount, out.CartTotal)
	}

	// 4. Cart-to-Checkout conversion preserving Discounts and Loyalty.
	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		CartID:   updatedCart.ID,
		Currency: "USD",
		Buyer:    &schema.Buyer{FirstName: "Ada", LastName: "Lovelace", Email: "ada@example.com"},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	out.CheckoutTotal = findTotalAmount(chk.Totals, "total")
	if out.CheckoutTotal != 6160 {
		t.Fatalf("checkout total = %d, want 6160", out.CheckoutTotal)
	}
	if chk.Discounts == nil || len(chk.Discounts.Applied) != 1 || chk.Discounts.Applied[0].Code != "SAVE10" {
		t.Fatalf("expected SAVE10 discount applied on checkout: %+v", chk.Discounts)
	}
	if chk.Loyalty == nil || len(chk.Loyalty.Redemptions) != 1 || chk.Loyalty.Redemptions[0].Status != "applied" {
		t.Fatalf("expected loyalty redemption applied on checkout: %+v", chk.Loyalty)
	}

	// 5. Recoverable decline (must scrub buyer PII and match ErrRecoverableDecline).
	_, err = client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			HandlerID: "card",
			Type:      "card",
			Token:     TokenDeclineWithPII,
		},
	})
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) || !errors.Is(err, transport.ErrRecoverableDecline) {
		t.Fatalf("CompleteCheckout(recoverable) err = %v, want RecoverableError", err)
	}
	out.DeclineCode = recErr.Code
	for _, pii := range []string{"alice@example.com", "555-867-5309", "4111-1111-1111-1234"} {
		if strings.Contains(recErr.Error(), pii) || strings.Contains(recErr.Message, pii) {
			t.Fatalf("recoverable error leaked buyer PII %q: %q", pii, recErr.Error())
		}
	}

	// 6. Embedded handoff / continue_url escalation trigger.
	escChk, err := client.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{
		Payment: &schema.PaymentBlock{SelectedInstrumentID: InstrumentEmbedded},
	})
	if err != nil {
		t.Fatalf("UpdateCheckout(embedded): %v", err)
	}
	if escChk.Status != "requires_escalation" || escChk.ContinueURL == "" {
		t.Fatalf("expected requires_escalation with continue_url, got status=%q continue_url=%q", escChk.Status, escChk.ContinueURL)
	}
	out.EscalatedURL = escChk.ContinueURL
	if profile != nil {
		reg := transport.NewTransportRegistry()
		desc, err := reg.ResolveEmbedded(ctx, profile, transport.DefaultShoppingService, escChk)
		if err != nil {
			t.Fatalf("ResolveEmbedded: %v", err)
		}
		if desc.ContinueURL != escChk.ContinueURL || len(desc.AllowedOrigins) == 0 {
			t.Fatalf("unexpected EmbeddedHandoffDescriptor: %+v", desc)
		}
	}

	// 7. Complete checkout and verify confirmed order & earned loyalty points.
	if _, err := client.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{
		Payment: &schema.PaymentBlock{SelectedInstrumentID: "card_1"},
	}); err != nil {
		t.Fatalf("UpdateCheckout(reset): %v", err)
	}
	completed, err := client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "card_1",
			HandlerID: "card",
			Type:      "card",
			Token:     "tok_ok",
		},
	})
	if err != nil {
		t.Fatalf("CompleteCheckout(ok): %v", err)
	}
	if completed.Status != "completed" || completed.Order == nil || completed.Order.Status != "confirmed" {
		t.Fatalf("unexpected completed checkout: %+v", completed)
	}
	out.CompletedStatus = completed.Status
	out.OrderStatus = completed.Order.Status
	out.LoyaltyPointsEarn = completed.Loyalty.PointsEarned
	if out.LoyaltyPointsEarn != 61 {
		t.Fatalf("Loyalty.PointsEarned = %d, want 61", out.LoyaltyPointsEarn)
	}

	// 8. Standalone cart and checkout cancellation lifecycle.
	cartToCancel, err := client.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{ItemID: "sku_filters", Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCart(cancel): %v", err)
	}
	canceledCart, err := client.CancelCart(ctx, cartToCancel.ID)
	if err != nil || canceledCart.Status != "canceled" {
		t.Fatalf("CancelCart = (%+v, %v)", canceledCart, err)
	}

	chkToCancel, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{ItemID: "sku_filters", Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout(cancel): %v", err)
	}
	canceledChk, err := client.CancelCheckout(ctx, chkToCancel.ID)
	if err != nil || canceledChk.Status != "canceled" {
		t.Fatalf("CancelCheckout = (%+v, %v)", canceledChk, err)
	}
	out.CanceledStatus = canceledChk.Status

	return out
}

// AssertOutcomesEqual fails t if REST and MCP [ConformanceOutcome] values diverge.
func AssertOutcomesEqual(t *testing.T, a, b ConformanceOutcome) {
	t.Helper()
	if !slices.Equal(a.CatalogIDs, b.CatalogIDs) {
		t.Fatalf("CatalogIDs mismatch: %v vs %v", a.CatalogIDs, b.CatalogIDs)
	}
	if !slices.Equal(a.LocationIDs, b.LocationIDs) {
		t.Fatalf("LocationIDs mismatch: %v vs %v", a.LocationIDs, b.LocationIDs)
	}
	if a.CartSubtotal != b.CartSubtotal || a.CartDiscount != b.CartDiscount || a.CartTotal != b.CartTotal ||
		a.CheckoutTotal != b.CheckoutTotal || a.DeclineCode != b.DeclineCode || a.EscalatedURL != b.EscalatedURL ||
		a.CompletedStatus != b.CompletedStatus || a.OrderStatus != b.OrderStatus ||
		a.LoyaltyPointsEarn != b.LoyaltyPointsEarn || a.CanceledStatus != b.CanceledStatus {
		t.Fatalf("conformance outcomes diverge:\nA: %+v\nB: %+v", a, b)
	}
}

// RunLiveSmoke performs a live /.well-known/ucp discovery and transport binding
// verification smoke check against baseURL.
func RunLiveSmoke(ctx context.Context, baseURL string, opts ...discovery.Option) error {
	if _, err := discovery.ValidateHTTPSURL(baseURL); err != nil {
		return fmt.Errorf("live smoke: invalid URL: %w", err)
	}
	fetcher := discovery.NewFetcher(opts...)
	prof, err := fetcher.FetchProfile(ctx, baseURL)
	if err != nil {
		return fmt.Errorf("live smoke: discovery failed: %w", err)
	}
	if err := discovery.VerifyProfileAuthorities(prof); err != nil {
		return fmt.Errorf("live smoke: authority verification failed: %w", err)
	}
	transports := transport.SupportedTransports(prof, transport.DefaultShoppingService)
	if len(transports) == 0 {
		return fmt.Errorf("live smoke: no supported UCP shopping transports declared")
	}
	return nil
}
