package google

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

func generateTestRootCAPEM(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test Google UCP Root CA",
			Organization: []string{"Test LLC"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return pemBytes, cert
}

func TestAPIKeyMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mw := APIKeyMiddleware("super-secret-key", WithAPIKeySkipPrefixes("/healthz"))
	h := mw(okHandler)

	cases := []struct {
		name       string
		path       string
		apiKey     string
		wantStatus int
	}{
		{"well-known ucp public", "/.well-known/ucp", "", http.StatusOK},
		{"well-known oauth public", "/.well-known/oauth-authorization-server", "", http.StatusOK},
		{"custom skip healthz", "/healthz", "", http.StatusOK},
		{"path traversal blocked", "/.well-known/../ucp/checkout-sessions", "", http.StatusUnauthorized},
		{"missing key blocked", "/ucp/checkout-sessions", "", http.StatusUnauthorized},
		{"wrong key blocked", "/ucp/checkout-sessions", "wrong-key", http.StatusUnauthorized},
		{"valid key allowed", "/ucp/checkout-sessions", "super-secret-key", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://shop.example.com"+tc.path, nil)
			if tc.apiKey != "" {
				req.Header.Set(DefaultAPIKeyHeader, tc.apiKey)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("GET %s status = %d, want %d (body=%s)", tc.path, rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// Empty expected key must fail closed on non-well-known paths while keeping /.well-known/ open.
	closed := APIKeyMiddleware("")(okHandler)
	rec := httptest.NewRecorder()
	closed.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://shop.example.com/ucp/carts", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty expectedKey should fail closed, got %d", rec.Code)
	}
	recWK := httptest.NewRecorder()
	closed.ServeHTTP(recWK, httptest.NewRequest(http.MethodGet, "https://shop.example.com/.well-known/ucp", nil))
	if recWK.Code != http.StatusOK {
		t.Fatalf("well-known should remain public even with empty expectedKey, got %d", recWK.Code)
	}

	// Custom header option.
	customH := APIKeyMiddleware("k1", WithAPIKeyHeader("X-Custom-Key"))(okHandler)
	recCustom := httptest.NewRecorder()
	reqCustom := httptest.NewRequest(http.MethodPost, "https://shop.example.com/ucp/carts", nil)
	reqCustom.Header.Set("X-Custom-Key", "k1")
	customH.ServeHTTP(recCustom, reqCustom)
	if recCustom.Code != http.StatusOK {
		t.Fatalf("custom header status = %d, want 200", recCustom.Code)
	}
}

func TestVerifyRootCACertAndMTLSConfig(t *testing.T) {
	pemBytes, cert := generateTestRootCAPEM(t)
	fp := CertSHA256Fingerprint(cert)

	gotCert, err := VerifyRootCACertFingerprint(pemBytes, fp)
	if err != nil {
		t.Fatalf("VerifyRootCACertFingerprint: %v", err)
	}
	if !gotCert.Equal(cert) {
		t.Fatal("returned certificate does not match input")
	}

	// Lowercase hex without colons should also verify cleanly.
	if _, err := VerifyRootCACertFingerprint(pemBytes, strings.ToLower(strings.ReplaceAll(fp, ":", ""))); err != nil {
		t.Fatalf("VerifyRootCACertFingerprint(compact lowercase): %v", err)
	}

	// Self-signed test cert must NOT match Google's pinned production Root CA fingerprint.
	if _, err := VerifyRootCACert(pemBytes); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("VerifyRootCACert(test cert) err = %v, want ErrFingerprintMismatch", err)
	}

	// Trailing rogue CA certificate in PEM bundle must be rejected so
	// NewMTLSConfig can never load an unverified attacker CA.
	attackerPEM, _ := generateTestRootCAPEM(t)
	bundle := append(append([]byte{}, pemBytes...), attackerPEM...)
	if _, err := VerifyRootCACertFingerprint(bundle, fp); !errors.Is(err, ErrInvalidRootCACert) {
		t.Fatalf("VerifyRootCACertFingerprint(2-cert bundle) err = %v, want ErrInvalidRootCACert", err)
	}

	// Invalid PEM rejected.
	if _, err := VerifyRootCACertFingerprint([]byte("not-pem"), fp); !errors.Is(err, ErrInvalidRootCACert) {
		t.Fatalf("VerifyRootCACertFingerprint(bad pem) err = %v, want ErrInvalidRootCACert", err)
	}

	// NewMTLSConfig enforces TLS 1.3 and fails closed when clientAuth is zero.
	tlsCfg, err := NewMTLSConfig(pemBytes, 0)
	if err != nil {
		t.Fatalf("NewMTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = 0x%x, want TLS 1.3 (0x%x)", tlsCfg.MinVersion, tls.VersionTLS13)
	}
	if tlsCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("ClientAuth = %v, want RequireAndVerifyClientCert", tlsCfg.ClientAuth)
	}

	// Explicit VerifyClientCertIfGiven preserved.
	tlsOpt, err := NewMTLSConfig(pemBytes, tls.VerifyClientCertIfGiven)
	if err != nil {
		t.Fatalf("NewMTLSConfig(VerifyClientCertIfGiven): %v", err)
	}
	if tlsOpt.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ClientAuth = %v, want VerifyClientCertIfGiven", tlsOpt.ClientAuth)
	}

	// Empty or invalid PEM fails.
	if _, err := NewMTLSConfig(nil, tls.RequireAndVerifyClientCert); !errors.Is(err, ErrInvalidRootCACert) {
		t.Fatalf("NewMTLSConfig(nil) err = %v, want ErrInvalidRootCACert", err)
	}
	if _, err := NewMTLSConfig([]byte("bad"), tls.RequireAndVerifyClientCert); !errors.Is(err, ErrInvalidRootCACert) {
		t.Fatalf("NewMTLSConfig(bad) err = %v, want ErrInvalidRootCACert", err)
	}
}

func TestGenerateNGINXMTLSConfig(t *testing.T) {
	cfg := NGINXMTLSConfig{
		ServerName:   "shop.example.com",
		SSLCertPath:  "/etc/ssl/certs/shop.crt",
		SSLKeyPath:   "/etc/ssl/private/shop.key",
		ClientCAPath: "/etc/ssl/certs/google_ucp_root_ca.crt",
		UpstreamURL:  "http://127.0.0.1:8080",
	}
	out, err := GenerateNGINXMTLSConfig(cfg)
	if err != nil {
		t.Fatalf("GenerateNGINXMTLSConfig: %v", err)
	}
	cfg.MCPPath = "/mcp"
	outWithMCP, err := GenerateNGINXMTLSConfig(cfg)
	if err != nil {
		t.Fatalf("GenerateNGINXMTLSConfig(MCP): %v", err)
	}
	for _, want := range []string{"location = /mcp {", "proxy_http_version 1.1;", "proxy_buffering off;", "if ($ssl_client_verify != SUCCESS)"} {
		if !strings.Contains(outWithMCP, want) {
			t.Errorf("NGINX MCP config missing %q:\n%s", want, outWithMCP)
		}
	}
	cfg.MCPPath = ""
	for _, want := range []string{
		"listen 443 ssl http2;",
		"server_name shop.example.com;",
		"ssl_protocols TLSv1.3;",
		"ssl_client_certificate /etc/ssl/certs/google_ucp_root_ca.crt;",
		"ssl_verify_client optional;",
		"location ^~ /.well-known/ {",
		"location ^~ /ucp/ {",
		"if ($ssl_client_verify != SUCCESS)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("NGINX config missing %q:\n%s", want, out)
		}
	}

	// Injection / CRLF / traversal attacks must be rejected.
	badCases := []struct {
		name   string
		mutate func(*NGINXMTLSConfig)
	}{
		{"CRLF in server_name", func(c *NGINXMTLSConfig) { c.ServerName = "shop.example.com;\nadd_header X-Evil 1" }},
		{"semicolon in cert path", func(c *NGINXMTLSConfig) { c.SSLCertPath = "/etc/ssl/a.crt;return 200;" }},
		{"traversal in key path", func(c *NGINXMTLSConfig) { c.SSLKeyPath = "/etc/ssl/../../etc/passwd" }},
		{"brace in client CA", func(c *NGINXMTLSConfig) { c.ClientCAPath = "/tmp/ca.crt}" }},
		{"CRLF in upstream", func(c *NGINXMTLSConfig) { c.UpstreamURL = "http://127.0.0.1:8080\r\n" }},
		{"path in upstream", func(c *NGINXMTLSConfig) { c.UpstreamURL = "http://127.0.0.1:8080/api" }},
		{"trailing slash in upstream", func(c *NGINXMTLSConfig) { c.UpstreamURL = "http://127.0.0.1:8080/" }},
		{"query in upstream", func(c *NGINXMTLSConfig) { c.UpstreamURL = "http://127.0.0.1:8080?x=1" }},
		{"userinfo in upstream", func(c *NGINXMTLSConfig) { c.UpstreamURL = "http://admin:pass@127.0.0.1:8080" }},
		{"bad port", func(c *NGINXMTLSConfig) { c.ListenPort = 70000 }},
		{"traversal in ucp base path", func(c *NGINXMTLSConfig) { c.UCPBasePath = "/ucp/../admin" }},
		{"traversal in mcp path", func(c *NGINXMTLSConfig) { c.MCPPath = "/mcp/../admin" }},
		{"semicolon in mcp path", func(c *NGINXMTLSConfig) { c.MCPPath = "/mcp;return 200" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			tc.mutate(&c)
			if _, err := GenerateNGINXMTLSConfig(c); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestNewGoogleAgentFetcher(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := signing.ECDSAPublicKeyToJWK("g-k1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/2026-04-08":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ucp": map[string]any{
					"version":          Version20260408,
					"services":         map[string]any{},
					"capabilities":     map[string]any{},
					"payment_handlers": map[string]any{},
				},
				"signing_keys": []any{jwk},
			})
		case "/2026-01-23":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ucp": map[string]any{
					"version":          Version20260123,
					"services":         map[string]any{},
					"capabilities":     map[string]any{},
					"payment_handlers": map[string]any{},
				},
				"signing_keys": []any{jwk},
			})
		case "/redirect":
			http.Redirect(w, r, srvURL+"/2026-04-08", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	f := NewGoogleAgentFetcher(discovery.WithAllowInsecureLoopback(true))
	for _, p := range []string{"/2026-04-08", "/2026-01-23"} {
		prof, err := f.FetchProfileURL(t.Context(), srv.URL+p)
		if err != nil {
			t.Fatalf("FetchProfileURL(%s): %v", p, err)
		}
		if len(prof.Keys) != 1 || prof.Keys[0].Kid != "g-k1" {
			t.Fatalf("unexpected keys for %s: %+v", p, prof.Keys)
		}
	}
	if _, err := f.FetchProfileURL(t.Context(), srv.URL+"/redirect"); !errors.Is(err, discovery.ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked, got %v", err)
	}

	// Default fetcher (no loopback opt-in) blocks loopback SSRF.
	strictFetcher := NewGoogleAgentFetcher()
	if _, err := strictFetcher.FetchProfileURL(t.Context(), srv.URL+"/2026-04-08"); err == nil {
		t.Fatal("expected strict NewGoogleAgentFetcher to reject plain HTTP loopback URL")
	}
}

func TestRequireMTLSMiddleware(t *testing.T) {
	handler := RequireMTLSMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Public /.well-known/ucp passes without TLS client cert.
	wkReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://shop.example.com/.well-known/ucp", nil)
	wkRec := httptest.NewRecorder()
	handler.ServeHTTP(wkRec, wkReq)
	if wkRec.Code != http.StatusOK {
		t.Fatalf("/.well-known/ucp status = %d, want 200", wkRec.Code)
	}

	// API route without verified chain is rejected with 403.
	apiReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://shop.example.com/ucp/v1/checkout-sessions", nil)
	apiRec := httptest.NewRecorder()
	handler.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusForbidden {
		t.Fatalf("API without client cert status = %d, want 403", apiRec.Code)
	}

	// Traversal path cannot bypass mTLS requirement.
	travReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://shop.example.com/.well-known/../ucp/v1/checkout-sessions", nil)
	travRec := httptest.NewRecorder()
	handler.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusForbidden {
		t.Fatalf("traversal path status = %d, want 403", travRec.Code)
	}

	// API route with verified chain succeeds.
	okReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://shop.example.com/ucp/v1/checkout-sessions", nil)
	okReq.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{&x509.Certificate{}}}}
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("API with verified client cert status = %d, want 200", okRec.Code)
	}
}
