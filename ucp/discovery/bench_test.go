package discovery

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func BenchmarkNormalizeHostASCII(b *testing.B) {
	b.Run("ASCII", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := NormalizeHostASCII("merchant.example.com"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Punycode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := NormalizeHostASCII("münchen.example.com"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkValidateURLWithOptions(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ValidateURLWithOptions("https://merchant.example.com/.well-known/ucp", URLValidationOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkIsBlockedAddr(b *testing.B) {
	addr := netip.MustParseAddr("93.184.216.34")
	b.ReportAllocs()
	for b.Loop() {
		_ = IsBlockedAddr(addr)
	}
}

func BenchmarkProfileCacheGetParallel(b *testing.B) {
	c := newProfileCache(64, DefaultCacheTTL, nil)
	prof := &Profile{}
	prof.UCP.Version = "2026-08-25"
	c.put("https://merchant.example/.well-known/ucp", prof, `"etag1"`, DefaultCacheTTL)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, _, ok := c.get("https://merchant.example/.well-known/ucp"); !ok {
				b.Fatal("expected cache hit")
			}
		}
	})
}

func BenchmarkDiscoveryHandlerStatic(b *testing.B) {
	prof := &Profile{}
	prof.UCP.Version = "2026-08-25"
	prof.UCP.Services = map[string][]schema.ServiceBinding{}
	prof.UCP.PaymentHandlers = map[string][]schema.PaymentHandlerEntry{}
	h, err := NewHandler(HandlerConfig{Profile: prof})
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://merchant.example/.well-known/ucp", nil)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}
