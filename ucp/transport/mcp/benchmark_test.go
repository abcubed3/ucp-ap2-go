package mcp_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
)

type staticMCPRoundTripper struct {
	toolResultBody []byte
}

func (rt *staticMCPRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var rawReq []byte
	if req.Body != nil {
		rawReq, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	var rpcReq struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(rawReq, &rpcReq)

	switch rpcReq.Method {
	case mcp.MethodInitialize:
		respBody := fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"bench","version":"0.1.0"}}}`,
			string(rpcReq.ID), mcp.ProtocolVersion,
		)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(bytes.NewReader([]byte(respBody))),
			ContentLength: int64(len(respBody)),
			Request:       req,
		}, nil
	case mcp.MethodNotificationsInitialized:
		return &http.Response{
			StatusCode: http.StatusAccepted,
			Header:     http.Header{},
			Body:       io.NopCloser(bytes.NewReader(nil)),
			Request:    req,
		}, nil
	default:
		// Splice the incoming JSON-RPC request ID into the pre-encoded tool result.
		var buf bytes.Buffer
		buf.Grow(len(rt.toolResultBody) + len(rpcReq.ID) + 32)
		buf.WriteString(`{"jsonrpc":"2.0","id":`)
		buf.Write(rpcReq.ID)
		buf.WriteString(`,"result":`)
		buf.Write(rt.toolResultBody)
		buf.WriteByte('}')
		b := buf.Bytes()
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(bytes.NewReader(b)),
			ContentLength: int64(len(b)),
			Request:       req,
		}, nil
	}
}

func buildMCPToolResultJSON(tb testing.TB, payload []byte, omitDuplicateText bool) []byte {
	tb.Helper()
	if omitDuplicateText {
		raw, err := json.Marshal(struct {
			StructuredContent json.RawMessage `json:"structuredContent"`
		}{
			StructuredContent: json.RawMessage(payload),
		})
		if err != nil {
			tb.Fatalf("marshal tool result: %v", err)
		}
		return raw
	}
	raw, err := json.Marshal(struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
	}{
		Content: []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}{{Type: "text", Text: string(payload)}},
		StructuredContent: json.RawMessage(payload),
	})
	if err != nil {
		tb.Fatalf("marshal tool result: %v", err)
	}
	return raw
}

func sampleMCPCatalogSearchJSON(tb testing.TB, itemCount int) []byte {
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

func sampleMCPCheckoutJSON(tb testing.TB) []byte {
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

func BenchmarkMCPSearchCatalog(b *testing.B) {
	payload := sampleMCPCatalogSearchJSON(b, 25)
	for _, tc := range []struct {
		name              string
		omitDuplicateText bool
	}{
		{name: "DefaultDualContent", omitDuplicateText: false},
		{name: "OmitDuplicateTextContent", omitDuplicateText: true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			rt := &staticMCPRoundTripper{toolResultBody: buildMCPToolResultJSON(b, payload, tc.omitDuplicateText)}
			cli, err := mcp.NewClient(
				"https://merchant.example/mcp",
				mcp.WithAllowPrivateNetworks(true),
				mcp.WithHTTPClient(&http.Client{Transport: rt}),
			)
			if err != nil {
				b.Fatalf("NewClient: %v", err)
			}
			ctx := b.Context()
			if _, err := cli.Initialize(ctx); err != nil {
				b.Fatalf("Initialize: %v", err)
			}
			req := &schema.CatalogSearchRequest{Query: "running shoe", Limit: 25}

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
		})
	}
}

func BenchmarkMCPCompleteCheckout(b *testing.B) {
	payload := sampleMCPCheckoutJSON(b)
	for _, tc := range []struct {
		name              string
		omitDuplicateText bool
	}{
		{name: "DefaultDualContent", omitDuplicateText: false},
		{name: "OmitDuplicateTextContent", omitDuplicateText: true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			rt := &staticMCPRoundTripper{toolResultBody: buildMCPToolResultJSON(b, payload, tc.omitDuplicateText)}
			cli, err := mcp.NewClient(
				"https://merchant.example/mcp",
				mcp.WithAllowPrivateNetworks(true),
				mcp.WithHTTPClient(&http.Client{Transport: rt}),
			)
			if err != nil {
				b.Fatalf("NewClient: %v", err)
			}
			ctx := b.Context()
			if _, err := cli.Initialize(ctx); err != nil {
				b.Fatalf("Initialize: %v", err)
			}
			req := &schema.CompleteCheckoutRequest{}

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
		})
	}
}
