package transport_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
)

func TestNormalizeBasePath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"/", ""},
		{"///", ""},
		{"mcp", "/mcp"},
		{"/mcp", "/mcp"},
		{"/mcp/", "/mcp"},
		{" /ucp/v1/ ", "/ucp/v1"},
	}
	for _, tc := range tests {
		if got := transport.NormalizeBasePath(tc.in); got != tc.want {
			t.Errorf("NormalizeBasePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHTTPServerConfigSetRequireSignaturesClearsVerifyOptions(t *testing.T) {
	var cfg transport.HTTPServerConfig
	cfg.SetVerifySignatures(signing.VerifyOptions{Label: "sig1"})
	if !cfg.SignaturesRequired() || cfg.VerifyOptions == nil {
		t.Fatalf("expected signatures enabled with VerifyOptions set")
	}

	cfg.SetRequireSignatures(false)
	if cfg.SignaturesRequired() {
		t.Fatalf("expected SignaturesRequired() == false after SetRequireSignatures(false)")
	}
	if cfg.VerifyOptions != nil {
		t.Fatalf("expected VerifyOptions == nil after SetRequireSignatures(false), got %+v", cfg.VerifyOptions)
	}
}

func TestResolveVerifyOptions(t *testing.T) {
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	defaultClock := func() time.Time { return fixedNow }
	customNow := fixedNow.Add(time.Hour)
	customClock := func() time.Time { return customNow }

	t.Run("preserves RequireContentDigest on POST when caller omits it", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", bytes.NewReader([]byte(`{}`)))
		opts := transport.ResolveVerifyOptions(req, &signing.VerifyOptions{Label: "sig1"}, 4096, defaultClock)
		if !opts.RequireContentDigest {
			t.Fatal("expected RequireContentDigest == true for POST")
		}
		if opts.MaxBodyBytes != 4096 {
			t.Fatalf("MaxBodyBytes = %d, want 4096", opts.MaxBodyBytes)
		}
		if opts.Clock == nil || !opts.Clock().Equal(fixedNow) {
			t.Fatalf("expected default clock to be restored")
		}
	})

	t.Run("clamps caller MaxBodyBytes and preserves custom Clock", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", bytes.NewReader([]byte(`{}`)))
		opts := transport.ResolveVerifyOptions(req, &signing.VerifyOptions{
			MaxBodyBytes: 8192,
			Clock:        customClock,
		}, 4096, defaultClock)
		if opts.MaxBodyBytes != 4096 {
			t.Fatalf("MaxBodyBytes = %d, want clamped 4096", opts.MaxBodyBytes)
		}
		if !opts.Clock().Equal(customNow) {
			t.Fatalf("expected custom clock to be preserved")
		}
	})

	t.Run("allows explicit opt-out via AllowMissingContentDigest", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", bytes.NewReader([]byte(`{}`)))
		opts := transport.ResolveVerifyOptions(req, &signing.VerifyOptions{
			AllowMissingContentDigest: true,
		}, 4096, defaultClock)
		if opts.RequireContentDigest {
			t.Fatal("expected RequireContentDigest == false when AllowMissingContentDigest is true")
		}
		if !opts.AllowMissingContentDigest {
			t.Fatal("expected AllowMissingContentDigest == true to be preserved")
		}
	})

	t.Run("allows empty GET HEAD DELETE without Content-Digest", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
			req := httptest.NewRequest(method, "https://shop.example/carts/1", nil)
			opts := transport.ResolveVerifyOptions(req, &signing.VerifyOptions{
				RequireContentDigest: true,
			}, 4096, defaultClock)
			if opts.RequireContentDigest {
				t.Fatalf("%s empty request: expected RequireContentDigest == false", method)
			}
		}
	})
}

func TestHTTPServerConfigResponseSigningMiddleware(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return fixedNow }

	var cfg transport.HTTPServerConfig
	mw, err := cfg.ResponseSigningMiddleware(clock)
	if err != nil || mw != nil {
		t.Fatalf("nil SignResponses: got (nonNil=%v, err=%v), want (false, nil)", mw != nil, err)
	}

	cfg.SetSignResponses(signing.SignOptions{KeyID: "k1"})
	if _, err := cfg.ResponseSigningMiddleware(clock); err == nil {
		t.Fatal("expected error for SignOptions missing signer/private key")
	}

	cfg.SetSignResponses(signing.SignOptions{
		KeyID:      "k1",
		PrivateKey: priv,
	})
	mw, err = cfg.ResponseSigningMiddleware(clock)
	if err != nil || mw == nil {
		t.Fatalf("ResponseSigningMiddleware: got (nonNil=%v, err=%v), want (true, nil)", mw != nil, err)
	}
}
