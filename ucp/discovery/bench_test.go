package discovery

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"ucp.abcubed3.dev/schema"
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

func buildBench8CapProfile() Profile {
	prof := sampleValidProfile(schema.SpecVersion)
	prof.Keys = []SigningKey{
		{Kty: "EC", Crv: "P-256", Kid: "k1", Use: "sig", Alg: "ES256", X: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Y: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"},
	}
	for i := range 7 {
		name := fmt.Sprintf("dev.ucp.shopping.ext_%d", i)
		prof.UCP.Capabilities[name] = []CapabilityEntry{
			{
				Version: schema.SpecVersion,
				Spec:    fmt.Sprintf("https://ucp.dev/2026-08-25/specification/ext_%d", i),
				Schema:  fmt.Sprintf("https://ucp.dev/2026-08-25/schemas/shopping/ext_%d.json", i),
				Extends: []string{schema.CapabilityCheckoutID},
			},
		}
	}
	return prof
}

func BenchmarkFetchProfileURLHotHit(b *testing.B) {
	payload, err := json.Marshal(buildBench8CapProfile())
	if err != nil {
		b.Fatal(err)
	}
	srv := httptest.NewTestServer(b, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Header().Set("ETag", `"bench-v1"`)
		_, _ = w.Write(payload)
	}))
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	f := NewFetcher(WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	const targetURL = "https://merchant.example/profile.json"
	if _, err := f.FetchProfileURLReadOnly(b.Context(), targetURL); err != nil {
		b.Fatal(err)
	}

	b.Run("ReadOnly", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := f.FetchProfileURLReadOnly(b.Context(), targetURL); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Public", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := f.FetchProfileURL(b.Context(), targetURL); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkFetchProfileURL304Revalidation(b *testing.B) {
	payload, err := json.Marshal(buildBench8CapProfile())
	if err != nil {
		b.Fatal(err)
	}
	srv := httptest.NewTestServer(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"bench-304"` {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", `"bench-304"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", `"bench-304"`)
		_, _ = w.Write(payload)
	}))
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	f := NewFetcher(WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	const targetURL = "https://merchant.example/profile.json"
	if _, err := f.FetchProfileURLReadOnly(b.Context(), targetURL); err != nil {
		b.Fatal(err)
	}

	b.Run("ReadOnly", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := f.FetchProfileURLReadOnly(b.Context(), targetURL); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Public", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := f.FetchProfileURL(b.Context(), targetURL); err != nil {
				b.Fatal(err)
			}
		}
	})
}
