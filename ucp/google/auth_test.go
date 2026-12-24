package google

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	f := NewGoogleAgentFetcher()
	if f == nil {
		t.Fatal("NewGoogleAgentFetcher returned nil")
	}
}
