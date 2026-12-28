package proxy_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
)

func BenchmarkRESTProxyGetCheckout(b *testing.B) {
	respBody := []byte(`{"id":"chk_1","status":"incomplete","currency":"USD","totals":[{"type":"total","amount":1999}]}`)
	rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/json"}},
			Body:          io.NopCloser(bytes.NewReader(respBody)),
			ContentLength: int64(len(respBody)),
			Request:       req,
		}, nil
	})
	h, err := proxy.NewRESTProxyHandler(
		"https://upstream.example/ucp",
		proxy.WithRoundTripper(rt),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "https://proxy.example/checkout-sessions/chk_1", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}
