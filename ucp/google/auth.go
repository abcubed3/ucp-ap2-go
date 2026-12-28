package google

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

// DefaultAPIKeyHeader is the default HTTP header carrying the merchant API key
// for Google UCP application-layer authentication.
const DefaultAPIKeyHeader = "X-API-Key" // #nosec G101 -- HTTP header name, not a secret

var (
	// ErrInvalidRootCACert indicates a malformed PEM or X.509 certificate.
	ErrInvalidRootCACert = errors.New("google: invalid root CA certificate")
	// ErrFingerprintMismatch indicates a certificate's SHA-256 fingerprint did
	// not match the expected value.
	ErrFingerprintMismatch = errors.New("google: root CA SHA-256 fingerprint mismatch")
)

type apiKeyConfig struct {
	header       string
	skipPrefixes []string
}

// APIKeyOption configures [APIKeyMiddleware].
type APIKeyOption func(*apiKeyConfig)

// WithAPIKeyHeader overrides the HTTP header inspected by [APIKeyMiddleware]
// (default "X-API-Key").
func WithAPIKeyHeader(header string) APIKeyOption {
	return func(c *apiKeyConfig) {
		if h := strings.TrimSpace(header); h != "" {
			c.header = h
		}
	}
}

// WithAPIKeySkipPrefixes configures additional URL path prefixes exempt from
// API key authentication. Note that "/.well-known/" is always exempt per the
// Google UCP specification regardless of the prefixes supplied here.
func WithAPIKeySkipPrefixes(prefixes ...string) APIKeyOption {
	return func(c *apiKeyConfig) {
		for _, p := range prefixes {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" {
				continue
			}
			if !strings.HasPrefix(trimmed, "/") {
				trimmed = "/" + trimmed
			}
			c.skipPrefixes = append(c.skipPrefixes, path.Clean(trimmed))
		}
	}
}

// APIKeyMiddleware enforces constant-time comparison of expectedKey against the
// X-API-Key request header (customizable via [WithAPIKeyHeader]).
//
// Requests targeting "/.well-known/" paths (such as /.well-known/ucp and
// /.well-known/oauth-authorization-server) are NEVER authenticated so Google's
// discovery crawler can always fetch public metadata. Path traversal attempts
// such as "/.well-known/../ucp/checkout-sessions" are canonicalized with
// path.Clean before exemption checks and therefore require authentication.
//
// If expectedKey is empty, all non-exempt requests fail closed with HTTP 401.
func APIKeyMiddleware(expectedKey string, opts ...APIKeyOption) func(http.Handler) http.Handler {
	cfg := apiKeyConfig{
		header:       DefaultAPIKeyHeader,
		skipPrefixes: []string{"/.well-known/"},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	expectedBytes := []byte(expectedKey)
	headerKey := http.CanonicalHeaderKey(cfg.header)
	skipPrefixes := compileSkipPrefixes(cfg.skipPrefixes)

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL != nil && matchesAnySkipPrefix(canonicalRequestPath(r.URL.Path), skipPrefixes) {
				next.ServeHTTP(w, r)
				return
			}

			var got string
			if vals := r.Header[headerKey]; len(vals) > 0 {
				got = vals[0]
			}
			if len(expectedBytes) == 0 || subtle.ConstantTimeCompare([]byte(got), expectedBytes) != 1 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":"unauthorized","message":"invalid or missing API key"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type compiledPrefix struct {
	exact           string
	prefixWithSlash string
}

func compileSkipPrefixes(raw []string) []compiledPrefix {
	out := make([]compiledPrefix, 0, len(raw))
	for _, p := range raw {
		trimmed := strings.TrimSuffix(p, "/")
		if trimmed == "" {
			out = append(out, compiledPrefix{exact: "/"})
			continue
		}
		out = append(out, compiledPrefix{
			exact:           trimmed,
			prefixWithSlash: trimmed + "/",
		})
	}
	return out
}

func matchesAnySkipPrefix(cleanPath string, prefixes []compiledPrefix) bool {
	for _, p := range prefixes {
		if cleanPath == p.exact || (p.prefixWithSlash != "" && strings.HasPrefix(cleanPath, p.prefixWithSlash)) {
			return true
		}
	}
	return false
}

func canonicalRequestPath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	return path.Clean(rawPath)
}

// NewGoogleAgentFetcher constructs an SSRF-hardened [*discovery.Fetcher]
// configured with Google-appropriate defaults (10s request timeout, 5m default
// cache TTL honoring Cache-Control headers, down-level 2026-04-08 / 2026-01-23 /
// 2026-01-11 legacy codec support, and bounded LRU/negative caching).
// Callers may override defaults via [discovery.Option] arguments.
func NewGoogleAgentFetcher(opts ...discovery.Option) *discovery.Fetcher {
	baseOpts := []discovery.Option{
		discovery.WithRequestTimeout(10 * time.Second),
		discovery.WithCacheDefaultTTL(5 * time.Minute),
		discovery.WithLegacyCodecs(),
	}
	baseOpts = append(baseOpts, opts...)
	return discovery.NewFetcher(baseOpts...)
}

// RequireMTLSMiddleware rejects non-exempt requests with HTTP 403 unless the
// TLS connection completed client certificate verification against the server's
// ClientCAs (r.TLS != nil && len(r.TLS.VerifiedChains) > 0).
//
// Like [APIKeyMiddleware], requests targeting "/.well-known/" paths are always
// exempt so Google's discovery crawler can fetch public metadata without mTLS.
// Use this middleware when terminating both public /.well-known/ routes and
// mTLS-protected UCP API routes on a single Go TLS listener configured with
// [NewMTLSConfig](rootCAPEM, tls.VerifyClientCertIfGiven).
func RequireMTLSMiddleware(opts ...APIKeyOption) func(http.Handler) http.Handler {
	cfg := apiKeyConfig{
		skipPrefixes: []string{"/.well-known/"},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	skipPrefixes := compileSkipPrefixes(cfg.skipPrefixes)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL != nil && matchesAnySkipPrefix(canonicalRequestPath(r.URL.Path), skipPrefixes) {
				next.ServeHTTP(w, r)
				return
			}
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"mtls_required","message":"verified client certificate required"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CertSHA256Fingerprint formats cert's raw DER SHA-256 digest as uppercase
// colon-separated hexadecimal bytes (matching [RootCASHA256Fingerprint]).
func CertSHA256Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	var b strings.Builder
	b.Grow(len(sum)*3 - 1)
	const hexChars = "0123456789ABCDEF"
	for i, bt := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteByte(hexChars[bt>>4])
		b.WriteByte(hexChars[bt&0x0f])
	}
	return b.String()
}

// VerifyRootCACert parses a PEM-encoded X.509 certificate and verifies its
// SHA-256 fingerprint against Google's official [RootCASHA256Fingerprint].
func VerifyRootCACert(pemBytes []byte) (*x509.Certificate, error) {
	return VerifyRootCACertFingerprint(pemBytes, RootCASHA256Fingerprint)
}

// VerifyRootCACertFingerprint parses a PEM-encoded X.509 certificate and
// verifies its SHA-256 fingerprint in constant time against expectedSHA256
// (hexadecimal, with or without colon/whitespace separators).
func VerifyRootCACertFingerprint(pemBytes []byte, expectedSHA256 string) (*x509.Certificate, error) {
	expectedDigest, err := decodeSHA256Fingerprint(expectedSHA256)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%w: expected PEM CERTIFICATE block", ErrInvalidRootCACert)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("%w: unexpected trailing data after PEM certificate block", ErrInvalidRootCACert)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRootCACert, err)
	}
	actual := sha256.Sum256(cert.Raw)
	if subtle.ConstantTimeCompare(actual[:], expectedDigest) != 1 {
		return nil, fmt.Errorf("%w: got %s", ErrFingerprintMismatch, CertSHA256Fingerprint(cert))
	}
	return cert, nil
}

func decodeSHA256Fingerprint(raw string) ([]byte, error) {
	cleaned := strings.NewReplacer(":", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(raw)
	if len(cleaned) != 64 {
		return nil, fmt.Errorf("%w: expected 64 hex characters for SHA-256 fingerprint, got %d", ErrFingerprintMismatch, len(cleaned))
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid hex fingerprint: %w", ErrFingerprintMismatch, err)
	}
	return b, nil
}

// NewMTLSConfig constructs a server [*tls.Config] enforcing TLS 1.3 minimum
// (per Google's UCP security requirements) and trusting the PEM certificate(s)
// in rootCAPEM for client certificate verification.
//
// If clientAuth is tls.NoClientCert (the zero value), it defaults fail-closed
// to tls.RequireAndVerifyClientCert. Callers terminating both public
// /.well-known/ discovery and mTLS API routes on the same TLS listener may pass
// tls.VerifyClientCertIfGiven and wrap the handler with [RequireMTLSMiddleware].
func NewMTLSConfig(rootCAPEM []byte, clientAuth tls.ClientAuthType) (*tls.Config, error) {
	if len(rootCAPEM) == 0 {
		return nil, fmt.Errorf("%w: root CA PEM is required", ErrInvalidRootCACert)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rootCAPEM) {
		return nil, fmt.Errorf("%w: no valid PEM certificates found", ErrInvalidRootCACert)
	}
	if clientAuth == tls.NoClientCert {
		clientAuth = tls.RequireAndVerifyClientCert
	}
	return &tls.Config{
		ClientCAs:  pool,
		ClientAuth: clientAuth,
		MinVersion: tls.VersionTLS13,
	}, nil
}

// NGINXMTLSConfig configures [GenerateNGINXMTLSConfig].
type NGINXMTLSConfig struct {
	// ServerName is the public merchant hostname (e.g. "shop.example.com").
	ServerName string
	// ListenPort is the HTTPS listening port (default 443).
	ListenPort int
	// SSLCertPath is the path to the server TLS certificate chain file.
	SSLCertPath string
	// SSLKeyPath is the path to the server TLS private key file.
	SSLKeyPath string
	// ClientCAPath is the path to the Google UCP Root CA bundle (google_ucp_root_ca.crt).
	ClientCAPath string
	// UpstreamURL is the local backend URL (e.g. "http://127.0.0.1:8080").
	UpstreamURL string
	// UCPBasePath is the protected UCP API path prefix (default "/ucp/").
	UCPBasePath string
	// MCPPath optionally configures a protected MCP Streamable HTTP endpoint
	// location block (e.g. "/mcp") with mTLS enforcement and SSE-friendly
	// proxy settings (HTTP/1.1, proxy_buffering off).
	MCPPath string
}

// GenerateNGINXMTLSConfig renders an NGINX server configuration block that
// enforces TLS 1.3, keeps /.well-known/ publicly accessible without a client
// certificate, and enforces mutual TLS (verified against Google's UCP Root CA)
// on the UCP API base path. All configuration fields are strictly validated to
// prevent CRLF or NGINX directive injection.
func GenerateNGINXMTLSConfig(cfg NGINXMTLSConfig) (string, error) {
	if cfg.ServerName == "" {
		return "", errors.New("google: nginx server_name is required")
	}
	if err := validateNGINXToken("server_name", cfg.ServerName); err != nil {
		return "", err
	}
	if _, err := discovery.NormalizeHostASCII(cfg.ServerName); err != nil {
		return "", fmt.Errorf("google: invalid nginx server_name %q: %w", cfg.ServerName, err)
	}
	serverName := cfg.ServerName

	port := cfg.ListenPort
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("google: invalid nginx listen_port %d", port)
	}

	if err := validateNGINXPath("ssl_cert_path", cfg.SSLCertPath); err != nil {
		return "", err
	}
	if err := validateNGINXPath("ssl_key_path", cfg.SSLKeyPath); err != nil {
		return "", err
	}
	if err := validateNGINXPath("client_ca_path", cfg.ClientCAPath); err != nil {
		return "", err
	}

	if cfg.UpstreamURL == "" {
		return "", errors.New("google: nginx upstream_url is required")
	}
	if err := validateNGINXToken("upstream_url", cfg.UpstreamURL); err != nil {
		return "", err
	}
	upstream := cfg.UpstreamURL
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("google: invalid nginx upstream_url %q (expected scheme://host[:port] with no path, query, fragment, or userinfo)", cfg.UpstreamURL)
	}

	ucpPath := cfg.UCPBasePath
	if ucpPath == "" {
		ucpPath = "/ucp/"
	}
	if err := validateNGINXToken("ucp_base_path", ucpPath); err != nil {
		return "", err
	}
	if !strings.HasPrefix(ucpPath, "/") || strings.Contains(ucpPath, "..") {
		return "", fmt.Errorf("google: invalid nginx ucp_base_path %q", cfg.UCPBasePath)
	}
	if !strings.HasSuffix(ucpPath, "/") {
		ucpPath += "/"
	}

	var mcpPath string
	if rawMCP := strings.TrimSpace(cfg.MCPPath); rawMCP != "" {
		if err := validateNGINXToken("mcp_path", rawMCP); err != nil {
			return "", err
		}
		if !strings.HasPrefix(rawMCP, "/") || strings.Contains(rawMCP, "..") {
			return "", fmt.Errorf("google: invalid nginx mcp_path %q", cfg.MCPPath)
		}
		mcpPath = rawMCP
	}

	var b strings.Builder
	fmt.Fprintf(&b, "server {\n")
	fmt.Fprintf(&b, "    listen %d ssl http2;\n", port)
	fmt.Fprintf(&b, "    server_name %s;\n\n", serverName)
	fmt.Fprintf(&b, "    ssl_certificate %s;\n", cfg.SSLCertPath)
	fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", cfg.SSLKeyPath)
	fmt.Fprintf(&b, "    ssl_protocols TLSv1.3;\n\n")
	fmt.Fprintf(&b, "    # Request client certificate optionally at the TLS layer so\n")
	fmt.Fprintf(&b, "    # /.well-known/* remains publicly accessible without mTLS.\n")
	fmt.Fprintf(&b, "    ssl_client_certificate %s;\n", cfg.ClientCAPath)
	fmt.Fprintf(&b, "    ssl_verify_client optional;\n")
	fmt.Fprintf(&b, "    ssl_verify_depth 2;\n\n")
	fmt.Fprintf(&b, "    # Public UCP and OAuth discovery endpoints (no mTLS or API key).\n")
	fmt.Fprintf(&b, "    location ^~ /.well-known/ {\n")
	fmt.Fprintf(&b, "        proxy_pass %s;\n", upstream)
	fmt.Fprintf(&b, "        proxy_set_header Host $host;\n")
	fmt.Fprintf(&b, "        proxy_set_header X-Forwarded-Proto https;\n")
	fmt.Fprintf(&b, "        proxy_set_header X-SSL-Client-Verify \"\";\n")
	fmt.Fprintf(&b, "        proxy_set_header X-SSL-Client-S-DN \"\";\n")
	fmt.Fprintf(&b, "    }\n\n")
	fmt.Fprintf(&b, "    # Protected UCP merchant endpoints (require verified Google client cert).\n")
	fmt.Fprintf(&b, "    location ^~ %s {\n", ucpPath)
	fmt.Fprintf(&b, "        if ($ssl_client_verify != SUCCESS) {\n")
	fmt.Fprintf(&b, "            return 403;\n")
	fmt.Fprintf(&b, "        }\n")
	fmt.Fprintf(&b, "        proxy_pass %s;\n", upstream)
	fmt.Fprintf(&b, "        proxy_set_header Host $host;\n")
	fmt.Fprintf(&b, "        proxy_set_header X-Forwarded-Proto https;\n")
	fmt.Fprintf(&b, "        proxy_set_header X-SSL-Client-Verify $ssl_client_verify;\n")
	fmt.Fprintf(&b, "        proxy_set_header X-SSL-Client-S-DN $ssl_client_s_dn;\n")
	fmt.Fprintf(&b, "    }\n")
	if mcpPath != "" {
		locModifier := "="
		if strings.HasSuffix(mcpPath, "/") {
			locModifier = "^~"
		}
		fmt.Fprintf(&b, "\n    # Protected UCP MCP endpoint (require verified Google client cert).\n")
		fmt.Fprintf(&b, "    location %s %s {\n", locModifier, mcpPath)
		fmt.Fprintf(&b, "        if ($ssl_client_verify != SUCCESS) {\n")
		fmt.Fprintf(&b, "            return 403;\n")
		fmt.Fprintf(&b, "        }\n")
		fmt.Fprintf(&b, "        proxy_pass %s;\n", upstream)
		fmt.Fprintf(&b, "        proxy_http_version 1.1;\n")
		fmt.Fprintf(&b, "        proxy_buffering off;\n")
		fmt.Fprintf(&b, "        proxy_set_header Host $host;\n")
		fmt.Fprintf(&b, "        proxy_set_header X-Forwarded-Proto https;\n")
		fmt.Fprintf(&b, "        proxy_set_header X-SSL-Client-Verify $ssl_client_verify;\n")
		fmt.Fprintf(&b, "        proxy_set_header X-SSL-Client-S-DN $ssl_client_s_dn;\n")
		fmt.Fprintf(&b, "    }\n")
	}
	if ucpPath != "/" {
		fmt.Fprintf(&b, "\n    # Default deny all unmatched paths.\n")
		fmt.Fprintf(&b, "    location / {\n")
		fmt.Fprintf(&b, "        return 404;\n")
		fmt.Fprintf(&b, "    }\n")
	}
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

func validateNGINXPath(field, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("google: nginx %s is required", field)
	}
	if err := validateNGINXToken(field, raw); err != nil {
		return err
	}
	if strings.Contains(raw, "..") {
		return fmt.Errorf("google: nginx %s must not contain path traversal (..)", field)
	}
	return nil
}

func validateNGINXToken(field, val string) error {
	for i := range len(val) {
		c := val[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("google: nginx %s contains disallowed control or whitespace character", field)
		}
		switch c {
		case ';', '{', '}', '"', '\'', '$', '#', '\\', '`':
			return fmt.Errorf("google: nginx %s contains disallowed character %q", field, c)
		}
	}
	return nil
}
