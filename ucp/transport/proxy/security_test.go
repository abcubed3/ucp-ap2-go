package proxy_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
)

func TestProxySecurityHardening(t *testing.T) {
	var seenHeaders http.Header
	upstream := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		seenHeaders = req.Header.Clone()
		body := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD"}`)
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/json"}},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})

	// 1. REST proxy strips Accept-Encoding, X-Forwarded-*, Forwarded, and rejects bad resource IDs.
	restHandler, err := proxy.NewRESTProxyHandler(
		"https://upstream.example/api",
		proxy.WithRoundTripper(upstream),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://proxy.example/checkout-sessions/chk_1", nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	req.Header.Set("UCP-Identity-Subject", "spoofed-sub")
	rec := httptest.NewRecorder()
	restHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if seenHeaders.Get("Accept-Encoding") != "" {
		t.Fatalf("Accept-Encoding leaked upstream: %q", seenHeaders.Get("Accept-Encoding"))
	}
	if seenHeaders.Get("X-Forwarded-For") != "" || seenHeaders.Get("Forwarded") != "" {
		t.Fatalf("untrusted forwarding headers leaked upstream: %v", seenHeaders)
	}
	if seenHeaders.Get("UCP-Identity-Subject") != "" {
		t.Fatalf("spoofed identity header leaked upstream: %q", seenHeaders.Get("UCP-Identity-Subject"))
	}

	// Bad resource ID rejected before hitting upstream.
	reqBad := httptest.NewRequest(http.MethodGet, "https://proxy.example/checkout-sessions/chk%2Fbad", nil)
	recBad := httptest.NewRecorder()
	restHandler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("bad resource id status = %d, want 400 (body=%s)", recBad.Code, recBad.Body.String())
	}

	// 2. MCP proxy rejects case-folding duplicate JSON-RPC protocol keys.
	mcpHandler, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithRoundTripper(upstream),
		proxy.WithAllowPrivateNetworks(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	reqDup := httptest.NewRequest(http.MethodPost, "https://proxy.example/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`))
	reqDup.Header.Set("Content-Type", "application/json")
	recDup := httptest.NewRecorder()
	mcpHandler.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusBadRequest {
		t.Fatalf("duplicate protocol key status = %d, want 400 (body=%s)", recDup.Code, recDup.Body.String())
	}
	if recDup.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options: nosniff on MCP proxy error")
	}
	_ = context.Background()
}
