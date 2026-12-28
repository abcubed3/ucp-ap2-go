package permalink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func BenchmarkParseRequestWithOptions(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "https://shop.example/buy?item=sku_1:2&utm_source=agent&utm_medium=chat", nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseRequestWithOptions(req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRedirectHandler(b *testing.B) {
	h := NewRedirectHandler(func(_ context.Context, _ *PermalinkIntent) (string, error) {
		return "https://shop.example/cart?populated=1", nil
	}, WithAllowedRedirectOrigins("https://shop.example"))
	req := httptest.NewRequest(http.MethodGet, "https://shop.example/buy?item=sku_1:1", nil)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound && rec.Code != http.StatusSeeOther {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}
