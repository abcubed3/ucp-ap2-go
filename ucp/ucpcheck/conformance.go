package ucpcheck

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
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

	// 1b. Batch LookupCatalog with deduplication, SKU correlation, and unmatched IDs.
	batchResp, err := client.LookupCatalog(ctx, &schema.CatalogLookupRequest{
		IDs: []string{"sku_espresso", "sku_espresso", "COF-ESP-001", "missing_sku"},
	})
	if err != nil {
		t.Fatalf("LookupCatalog: %v", err)
	}
	if len(batchResp.Items) != 1 || batchResp.Items[0].Product == nil || batchResp.Items[0].Product.ID != "sku_espresso" {
		t.Fatalf("LookupCatalog items = %+v, want 1 deduplicated sku_espresso entry", batchResp.Items)
	}
	if !slices.Equal(batchResp.Items[0].Inputs, []string{"sku_espresso", "COF-ESP-001"}) {
		t.Fatalf("LookupCatalog inputs = %v, want [sku_espresso COF-ESP-001]", batchResp.Items[0].Inputs)
	}
	if !slices.Equal(batchResp.UnmatchedIDs, []string{"missing_sku"}) {
		t.Fatalf("LookupCatalog unmatched_ids = %v, want [missing_sku]", batchResp.UnmatchedIDs)
	}

	// 1c. GetProduct with variant option filtering.
	prodDetail, err := client.GetProduct(ctx, &schema.GetProductRequest{
		ID:      "sku_espresso",
		Options: map[string]string{"size": "12oz"},
	})
	if err != nil {
		t.Fatalf("GetProduct(sku_espresso): %v", err)
	}
	if len(prodDetail.Variants) != 1 || prodDetail.Variants[0].ID != "var_espresso_12oz" {
		t.Fatalf("GetProduct filtered variants = %+v, want [var_espresso_12oz]", prodDetail.Variants)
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
	if err != nil || !lookedUpLoc.PickupEnabled || lookedUpLoc.OperatingHours == nil || len(lookedUpLoc.Amenities) == 0 {
		t.Fatalf("LookupLocation(loc_nyc) = (%+v, %v)", lookedUpLoc, err)
	}
	batchLocs, err := client.LookupLocations(ctx, &schema.LocationLookupRequest{
		IDs: []string{"loc_nyc", "loc_sf", "loc_missing"},
	})
	if err != nil || len(batchLocs.Locations) != 2 || len(batchLocs.UnmatchedIDs) != 1 || batchLocs.UnmatchedIDs[0] != "loc_missing" {
		t.Fatalf("LookupLocations = (%+v, %v)", batchLocs, err)
	}

	// 3. Cart creation & update with promo Discounts ("SAVE10") and Loyalty.
	cart, err := client.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:      "USD",
		LocationID:    "loc_nyc",
		DiscountCodes: []string{"SAVE10"},
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}, // 2 * 1850 = 3700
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
		LineItems:     []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 4}},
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
	for _, pii := range []string{"alice@example.com", "555-867-5309", "4111-1111-1111-1111"} {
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
	orderNegotiated := completed.UCP != nil && len(completed.UCP.Capabilities[schema.CapabilityOrderID]) > 0
	if ordClient, ok := client.(transport.OrderClient); ok && orderNegotiated {
		fetchedOrder, err := ordClient.GetOrder(ctx, completed.Order.ID)
		if err != nil {
			t.Fatalf("GetOrder(%s): %v", completed.Order.ID, err)
		}
		if fetchedOrder.ID != completed.Order.ID || fetchedOrder.Status != "confirmed" {
			t.Fatalf("GetOrder(%s) = %+v, want confirmed order", completed.Order.ID, fetchedOrder)
		}
		if len(fetchedOrder.LineItems) != 1 || fetchedOrder.LineItems[0].Quantity.Total != 4 || fetchedOrder.LineItems[0].Quantity.Fulfilled != 0 {
			t.Fatalf("unexpected GetOrder line_items: %+v", fetchedOrder.LineItems)
		}
		if fetchedOrder.Fulfillment == nil || len(fetchedOrder.Fulfillment.Expectations) == 0 {
			t.Fatalf("expected fulfillment expectations on fetched order: %+v", fetchedOrder.Fulfillment)
		}
	}

	// 8. Standalone cart and checkout cancellation lifecycle.
	cartToCancel, err := client.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_filters"}, Quantity: 1}},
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
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_filters"}, Quantity: 1}},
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
// verification smoke check against baseURL. By default, plain HTTP URLs are
// rejected with [discovery.ErrInsecureScheme] unless the caller explicitly
// passes [discovery.WithAllowInsecureLoopback](true) for local loopback targets.
func RunLiveSmoke(ctx context.Context, baseURL string, opts ...discovery.Option) error {
	fetcher := discovery.NewFetcher(opts...)
	prof, err := fetcher.FetchProfile(ctx, baseURL)
	if err != nil {
		return fmt.Errorf("live smoke: discovery failed: %w", err)
	}
	// FetchProfile already enforced caller discovery.Option URL and authority
	// rules (including WithAllowInsecureLoopback), so a plain HTTP baseURL can
	// only reach this point when loopback HTTP was explicitly enabled.
	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: strings.HasPrefix(strings.ToLower(strings.TrimSpace(baseURL)), "http://"),
	}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(prof, transport.DefaultShoppingService, urlOpts)
	if err != nil {
		return fmt.Errorf("live smoke: transport binding verification failed: %w", err)
	}
	if len(bindings) == 0 {
		return fmt.Errorf("live smoke: no supported UCP shopping transports declared")
	}
	return nil
}

// ExpectedOperationsForProfile returns the sorted list of standard UCP
// commerce operation names corresponding to the capabilities declared in
// profile's /.well-known/ucp metadata.
func ExpectedOperationsForProfile(profile *discovery.Profile) []string {
	if profile == nil {
		return nil
	}
	has := make(map[string]bool, len(profile.UCP.Capabilities))
	for name, entries := range profile.UCP.Capabilities {
		if len(entries) > 0 {
			has[name] = true
		}
	}
	opSet := make(map[string]struct{}, 15)
	addOp := func(op string) { opSet[op] = struct{}{} }
	if has[schema.CapabilityCatalogSearchID] {
		addOp(transport.OpSearchCatalog)
	}
	if has[schema.CapabilityCatalogLookupID] {
		addOp(transport.OpLookupCatalog)
		addOp(transport.OpGetProduct)
	}
	if has[schema.CapabilityCatalogID] {
		addOp(transport.OpSearchCatalog)
		addOp(transport.OpLookupCatalogItem)
	}
	if has[schema.CapabilityLocationID] || has[schema.CapabilityLocationSearchID] {
		addOp(transport.OpSearchLocations)
	}
	if has[schema.CapabilityLocationID] || has[schema.CapabilityLocationLookupID] {
		addOp(transport.OpLookupLocation)
		addOp(transport.OpLookupLocations)
	}
	if has[schema.CapabilityAskID] {
		addOp(transport.OpAsk)
	}
	if has[schema.CapabilityCartID] {
		addOp(transport.OpCreateCart)
		addOp(transport.OpGetCart)
		addOp(transport.OpUpdateCart)
		addOp(transport.OpCancelCart)
	}
	if has[schema.CapabilityCheckoutID] {
		addOp(transport.OpCreateCheckout)
		addOp(transport.OpGetCheckout)
		addOp(transport.OpUpdateCheckout)
		addOp(transport.OpCompleteCheckout)
		addOp(transport.OpCancelCheckout)
	}
	ops := make([]string, 0, len(opSet))
	for op := range opSet {
		ops = append(ops, op)
	}
	if has[schema.CapabilityOrderID] {
		ops = append(ops,
			transport.OpGetOrder,
			transport.OpUpdateOrder,
			transport.OpCancelOrder,
		)
	}
	slices.Sort(ops)
	return ops
}

// AssertPartialCapabilityConformance verifies that a partial-capability server's
// MCP tools/list response and mounted REST routes strictly match the capability
// list advertised in profile (/.well-known/ucp). Undeclared capabilities must
// be omitted from MCP tools/list and return HTTP 404 on REST endpoints.
func AssertPartialCapabilityConformance(t *testing.T, profile *discovery.Profile, restClient *rest.Client, mcpClient *mcp.Client) {
	t.Helper()
	if profile == nil {
		t.Fatal("AssertPartialCapabilityConformance: profile is nil")
	}
	ctx := t.Context()
	expectedOps := ExpectedOperationsForProfile(profile)

	if mcpClient != nil {
		tools, err := mcpClient.ListTools(ctx)
		if err != nil {
			t.Fatalf("MCP ListTools: %v", err)
		}
		gotTools := make([]string, len(tools))
		for i, tool := range tools {
			gotTools[i] = tool.Name
		}
		slices.Sort(gotTools)
		if !slices.Equal(gotTools, expectedOps) {
			t.Fatalf("MCP tools/list mismatch with /.well-known/ucp capabilities:\ngot:  %v\nwant: %v", gotTools, expectedOps)
		}
	}

	if restClient == nil {
		return
	}
	hasCap := func(capID string) bool {
		return len(profile.UCP.Capabilities[capID]) > 0
	}

	hasCatalogSearch := hasCap(schema.CapabilityCatalogSearchID) || hasCap(schema.CapabilityCatalogID)
	hasCatalogLookup := hasCap(schema.CapabilityCatalogLookupID)
	hasLegacyCatalog := hasCap(schema.CapabilityCatalogID)

	if hasCatalogSearch {
		if _, err := restClient.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Limit: 1}); err != nil {
			t.Fatalf("REST SearchCatalogPage on catalog-search-enabled server: %v", err)
		}
	} else {
		_, err := restClient.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Limit: 1})
		assertRESTRouteUnmounted(t, transport.OpSearchCatalog, err)
	}

	if hasCatalogLookup {
		if _, err := restClient.LookupCatalog(ctx, &schema.CatalogLookupRequest{IDs: []string{"sku_espresso"}}); err != nil {
			t.Fatalf("REST LookupCatalog on catalog-lookup-enabled server: %v", err)
		}
		if _, err := restClient.GetProduct(ctx, &schema.GetProductRequest{ID: "sku_espresso"}); err != nil {
			t.Fatalf("REST GetProduct on catalog-lookup-enabled server: %v", err)
		}
	} else {
		_, err := restClient.LookupCatalog(ctx, &schema.CatalogLookupRequest{IDs: []string{"sku_espresso"}})
		assertRESTRouteUnmounted(t, transport.OpLookupCatalog, err)
		_, err = restClient.GetProduct(ctx, &schema.GetProductRequest{ID: "sku_espresso"})
		assertRESTRouteUnmounted(t, transport.OpGetProduct, err)
	}

	if !hasLegacyCatalog {
		_, err := restClient.LookupCatalogItem(ctx, "sku_espresso")
		assertRESTRouteUnmounted(t, transport.OpLookupCatalogItem, err)
	}

	hasLocationSearch := hasCap(schema.CapabilityLocationID) || hasCap(schema.CapabilityLocationSearchID)
	hasLocationLookup := hasCap(schema.CapabilityLocationID) || hasCap(schema.CapabilityLocationLookupID)
	if hasLocationSearch {
		if _, err := restClient.SearchLocationsPage(ctx, &schema.LocationSearchRequest{Limit: 1}); err != nil {
			t.Fatalf("REST SearchLocationsPage on location-enabled server: %v", err)
		}
	} else {
		_, err := restClient.SearchLocationsPage(ctx, &schema.LocationSearchRequest{Limit: 1})
		assertRESTRouteUnmounted(t, transport.OpSearchLocations, err)
	}
	if hasLocationLookup {
		if _, err := restClient.LookupLocations(ctx, &schema.LocationLookupRequest{IDs: []string{"loc_nyc"}}); err != nil {
			t.Fatalf("REST LookupLocations on location-enabled server: %v", err)
		}
	} else {
		_, err := restClient.LookupLocation(ctx, "loc_nyc")
		assertRESTRouteUnmounted(t, transport.OpLookupLocation, err)
		_, err = restClient.LookupLocations(ctx, &schema.LocationLookupRequest{IDs: []string{"loc_nyc"}})
		assertRESTRouteUnmounted(t, transport.OpLookupLocations, err)
	}

	if hasCap(schema.CapabilityAskID) {
		if _, err := restClient.Ask(ctx, &schema.AskRequest{Query: "What are your hours?"}); err != nil {
			t.Fatalf("REST Ask on ask-enabled server: %v", err)
		}
	} else {
		_, err := restClient.Ask(ctx, &schema.AskRequest{Query: "What are your hours?"})
		assertRESTRouteUnmounted(t, transport.OpAsk, err)
	}

	probePrice := int64(1000)
	probeItems := []schema.LineItemInput{{
		Item: schema.ItemRefInput{
			ID:    "sku_probe",
			Title: "Probe Item",
			Price: &probePrice,
		},
		Quantity: 1,
	}}

	if hasCap(schema.CapabilityCartID) {
		cart, err := restClient.CreateCart(ctx, &schema.CreateCartRequest{
			Currency:  "USD",
			LineItems: probeItems,
		})
		if err != nil {
			t.Fatalf("REST CreateCart on cart-enabled server: %v", err)
		}
		if _, err := restClient.GetCart(ctx, cart.ID); err != nil {
			t.Fatalf("REST GetCart on cart-enabled server: %v", err)
		}
		if _, err := restClient.CancelCart(ctx, cart.ID); err != nil {
			t.Fatalf("REST CancelCart on cart-enabled server: %v", err)
		}
	} else {
		_, err := restClient.CreateCart(ctx, &schema.CreateCartRequest{Currency: "USD", LineItems: probeItems})
		assertRESTRouteUnmounted(t, transport.OpCreateCart, err)
		_, err = restClient.GetCart(ctx, "probe_missing")
		assertRESTRouteUnmounted(t, transport.OpGetCart, err)
		_, err = restClient.UpdateCart(ctx, "probe_missing", &schema.UpdateCartRequest{LineItems: probeItems})
		assertRESTRouteUnmounted(t, transport.OpUpdateCart, err)
		_, err = restClient.CancelCart(ctx, "probe_missing")
		assertRESTRouteUnmounted(t, transport.OpCancelCart, err)
	}

	if hasCap(schema.CapabilityCheckoutID) {
		chk, err := restClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: probeItems,
		})
		if err != nil {
			t.Fatalf("REST CreateCheckout on checkout-enabled server: %v", err)
		}
		if _, err := restClient.GetCheckout(ctx, chk.ID); err != nil {
			t.Fatalf("REST GetCheckout on checkout-enabled server: %v", err)
		}
		if _, err := restClient.CancelCheckout(ctx, chk.ID); err != nil {
			t.Fatalf("REST CancelCheckout on checkout-enabled server: %v", err)
		}
	} else {
		_, err := restClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD", LineItems: probeItems})
		assertRESTRouteUnmounted(t, transport.OpCreateCheckout, err)
		_, err = restClient.GetCheckout(ctx, "probe_missing")
		assertRESTRouteUnmounted(t, transport.OpGetCheckout, err)
		_, err = restClient.UpdateCheckout(ctx, "probe_missing", &schema.UpdateCheckoutRequest{LineItems: probeItems})
		assertRESTRouteUnmounted(t, transport.OpUpdateCheckout, err)
		_, err = restClient.CompleteCheckout(ctx, "probe_missing", &schema.CompleteCheckoutRequest{})
		assertRESTRouteUnmounted(t, transport.OpCompleteCheckout, err)
		_, err = restClient.CancelCheckout(ctx, "probe_missing")
		assertRESTRouteUnmounted(t, transport.OpCancelCheckout, err)
	}

	if hasCap(schema.CapabilityOrderID) {
		if hasCap(schema.CapabilityCheckoutID) {
			chk, err := restClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
				Currency:  "USD",
				LineItems: probeItems,
			})
			if err != nil {
				t.Fatalf("REST CreateCheckout for order check: %v", err)
			}
			comp, err := restClient.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
			if err != nil || comp.Order == nil {
				t.Fatalf("REST CompleteCheckout for order check = (%+v, %v)", comp, err)
			}
			if _, err := restClient.GetOrder(ctx, comp.Order.ID); err != nil {
				t.Fatalf("REST GetOrder on order-enabled server: %v", err)
			}
			if _, err := restClient.CancelOrder(ctx, comp.Order.ID); err != nil {
				t.Fatalf("REST CancelOrder on order-enabled server: %v", err)
			}
		}
	} else {
		_, err := restClient.GetOrder(ctx, "probe_missing")
		assertRESTRouteUnmounted(t, transport.OpGetOrder, err)
		_, err = restClient.UpdateOrder(ctx, "probe_missing", &schema.Order{
			ID:        "probe_missing",
			Status:    "processing",
			Currency:  "USD",
			LineItems: []schema.OrderLineItem{},
			Totals:    []schema.Total{},
		})
		assertRESTRouteUnmounted(t, transport.OpUpdateOrder, err)
		_, err = restClient.CancelOrder(ctx, "probe_missing")
		assertRESTRouteUnmounted(t, transport.OpCancelOrder, err)
	}
}

func assertRESTRouteUnmounted(t *testing.T, op string, err error) {
	t.Helper()
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusNotFound {
		t.Fatalf("REST %s on unimplemented capability returned %v, want HTTP 404 StatusError", op, err)
	}
}
