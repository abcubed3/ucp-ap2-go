package profilehttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func BenchmarkComputeETag(b *testing.B) {
	body := []byte(`{"ucp":{"version":"2026-08-25","capabilities":{},"services":{}}}`)
	b.ReportAllocs()
	for b.Loop() {
		_ = ComputeETag(body)
	}
}

func BenchmarkMatchesIfNoneMatch(b *testing.B) {
	etag := `"abc123"`
	b.ReportAllocs()
	for b.Loop() {
		if !MatchesIfNoneMatch(`"other", W/"abc123"`, etag) {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkWriteProfileResponse200(b *testing.B) {
	body := []byte(`{"ucp":{"version":"2026-08-25","capabilities":{},"services":{}}}`)
	etag := ComputeETag(body)
	req := httptest.NewRequest(http.MethodGet, "https://merchant.example/.well-known/ucp", nil)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		WriteProfileResponse(rec, req, body, etag, "public, max-age=300")
	}
}

func BenchmarkWriteProfileResponse304(b *testing.B) {
	body := []byte(`{"ucp":{"version":"2026-08-25","capabilities":{},"services":{}}}`)
	etag := ComputeETag(body)
	req := httptest.NewRequest(http.MethodGet, "https://merchant.example/.well-known/ucp", nil)
	req.Header.Set("If-None-Match", etag)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		WriteProfileResponse(rec, req, body, etag, "public, max-age=300")
	}
}
