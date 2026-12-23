package rest_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type staticRoundTripper struct {
	body []byte
}

func (rt *staticRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(rt.body)),
		ContentLength: int64(len(rt.body)),
		Request:       req,
	}, nil
}

func sampleCatalogSearchJSON(tb testing.TB, itemCount int) []byte {
	tb.Helper()
	items := make([]schema.CatalogItem, itemCount)
	for i := range items {
		items[i] = schema.CatalogItem{
			ID:          fmt.Sprintf("item_%03d", i),
			Title:       fmt.Sprintf("Running Shoe Model %d", i),
			Description: "Lightweight cushioned road running shoe with breathable mesh upper.",
			Price:       schema.Money{Amount: int64(8999 + i*100), Currency: "USD"},
			InStock:     true,
			ImageURL:    fmt.Sprintf("https://merchant.example/items/item_%03d.png", i),
		}
	}
	raw, err := json.Marshal(schema.CatalogSearchResponse{
		Items:      items,
		Total:      int64(itemCount),
		NextCursor: "cursor_page_2",
	})
	if err != nil {
		tb.Fatalf("marshal catalog search response: %v", err)
	}
	return raw
}

func sampleCheckoutJSON(tb testing.TB) []byte {
	tb.Helper()
	raw, err := json.Marshal(schema.Checkout{
		ID:       "chk_bench_001",
		Status:   "completed",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "item_001", Title: "Running Shoe", Price: 12999},
				Quantity: 2,
				Totals:   []schema.Total{{Type: "subtotal", Amount: 25998}},
			},
			{
				ID:       "li_2",
				Item:     schema.ItemRef{ID: "item_002", Title: "Merino Socks", Price: 1999},
				Quantity: 3,
				Totals:   []schema.Total{{Type: "subtotal", Amount: 5997}},
			},
		},
		Totals: []schema.Total{
			{Type: "subtotal", Amount: 31995},
			{Type: "tax", Amount: 2560},
			{Type: "total", Amount: 34555},
		},
		ContinueURL: "https://merchant.example/checkout/chk_bench_001",
		OrderID:     "ord_bench_001",
	})
	if err != nil {
		tb.Fatalf("marshal checkout response: %v", err)
	}
	return raw
}

func BenchmarkRESTSearchCatalog(b *testing.B) {
	body := sampleCatalogSearchJSON(b, 25)
	cli, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithAllowPrivateNetworks(true),
		rest.WithHTTPClient(&http.Client{Transport: &staticRoundTripper{body: body}}),
	)
	if err != nil {
		b.Fatalf("NewClient: %v", err)
	}
	req := &schema.CatalogSearchRequest{Query: "running shoe", Limit: 25}
	ctx := b.Context()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		resp, err := cli.SearchCatalogPage(ctx, req)
		if err != nil {
			b.Fatalf("SearchCatalogPage: %v", err)
		}
		if len(resp.Items) != 25 {
			b.Fatalf("len(Items) = %d, want 25", len(resp.Items))
		}
	}
}

func BenchmarkRESTCompleteCheckout(b *testing.B) {
	body := sampleCheckoutJSON(b)
	cli, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithAllowPrivateNetworks(true),
		rest.WithHTTPClient(&http.Client{Transport: &staticRoundTripper{body: body}}),
	)
	if err != nil {
		b.Fatalf("NewClient: %v", err)
	}
	req := &schema.CompleteCheckoutRequest{}
	ctx := b.Context()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		chk, err := cli.CompleteCheckout(ctx, "chk_bench_001", req)
		if err != nil {
			b.Fatalf("CompleteCheckout: %v", err)
		}
		if chk.ID != "chk_bench_001" {
			b.Fatalf("chk.ID = %q, want chk_bench_001", chk.ID)
		}
	}
}
