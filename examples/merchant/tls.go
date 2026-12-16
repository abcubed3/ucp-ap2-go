package merchant

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

// DefaultLoopbackAddr is the default plain-HTTP loopback listen address for local quickstarts.
const DefaultLoopbackAddr = "127.0.0.1:8080"

// ListenLoopback binds a TCP listener on addr (defaulting to [DefaultLoopbackAddr])
// and returns the listener, its base URL (`http://...` when useTLS is false or
// `https://...` when useTLS is true), and the ephemeral self-signed certificate
// when TLS is enabled.
func ListenLoopback(ctx context.Context, addr string, useTLS bool) (net.Listener, string, *x509.Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	listenAddr := cmp.Or(addr, DefaultLoopbackAddr)
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return nil, "", nil, fmt.Errorf("merchant: listening on %s: %w", listenAddr, err)
	}
	if !useTLS {
		return ln, "http://" + ln.Addr().String(), nil, nil
	}
	tlsCfg, leaf, err := NewLocalhostTLS("localhost")
	if err != nil {
		_ = ln.Close()
		return nil, "", nil, err
	}
	return tls.NewListener(ln, tlsCfg), "https://" + ln.Addr().String(), leaf, nil
}

// DemoUserKey returns a deterministic ECDSA P-256 buyer root keypair and JWK
// for local quickstart demos when no explicit -user-jwk is supplied.
// Never use this well-known demo key in production.
func DemoUserKey() (*ecdsa.PrivateKey, *vdc.JWK, error) {
	seed := sha256.Sum256([]byte("ucp-ap2-go-quickstart-demo-buyer-v1"))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	if err != nil {
		return nil, nil, fmt.Errorf("merchant: parsing demo user key: %w", err)
	}
	jwk, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("merchant: encoding demo user JWK: %w", err)
	}
	return priv, jwk, nil
}

// NewLocalhostTLS generates an ephemeral ECDSA P-256 self-signed TLS certificate
// valid for loopback IPs (127.0.0.1, ::1) and localhost for local example runs.
func NewLocalhostTLS(commonName string, extraHosts ...string) (*tls.Config, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating TLS key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("generating certificate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-1 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	for _, h := range extraHosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("creating certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing certificate: %w", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}, leaf, nil
}

// NewCertPoolClient constructs an *x509.CertPool trusting certs (in addition to
// system roots) with TLS 1.2+ enforced for local demo communication.
func NewCertPoolClient(certs ...*x509.Certificate) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	added := 0
	for _, c := range certs {
		if c != nil {
			pool.AddCert(c)
			added++
		}
	}
	if added == 0 {
		return nil, errors.New("merchant: at least one certificate is required")
	}
	return pool, nil
}

// WriteCertPEM writes cert as a PEM-encoded CERTIFICATE file to path. When path
// is empty, a temporary file is created in the OS temp directory and its path
// is returned.
func WriteCertPEM(path string, cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("merchant: certificate is required")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	if len(pemBytes) == 0 {
		return "", errors.New("merchant: failed to PEM-encode certificate")
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		f, err := os.CreateTemp("", "ucp-tls-cert-*.pem")
		if err != nil {
			return "", fmt.Errorf("merchant: creating temp TLS cert file: %w", err)
		}
		tmpPath := f.Name()
		if _, err := f.Write(pemBytes); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath) // #nosec G703 -- removing temp file created by os.CreateTemp
			return "", fmt.Errorf("merchant: writing temp TLS cert file: %w", err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmpPath) // #nosec G703 -- removing temp file created by os.CreateTemp
			return "", fmt.Errorf("merchant: closing temp TLS cert file: %w", err)
		}
		return tmpPath, nil
	}
	cleanPath := filepath.Clean(trimmed)
	if err := os.WriteFile(cleanPath, pemBytes, 0o600); err != nil { // #nosec G304,G703 -- example CLI writes user-configured TLS cert path
		return "", fmt.Errorf("merchant: writing TLS cert to %q: %w", cleanPath, err)
	}
	return cleanPath, nil
}

// LoadCertPEM reads and parses one or more PEM-encoded X.509 certificates from path.
func LoadCertPEM(path string) ([]*x509.Certificate, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." {
		return nil, errors.New("merchant: PEM certificate path is required")
	}
	raw, err := os.ReadFile(cleanPath) // #nosec G304,G703 -- example CLI reads user-configured CA cert path
	if err != nil {
		return nil, fmt.Errorf("merchant: reading TLS cert %q: %w", cleanPath, err)
	}
	var certs []*x509.Certificate
	rest := raw
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("merchant: parsing certificate in %q: %w", cleanPath, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("merchant: no PEM CERTIFICATE blocks found in %q", cleanPath)
	}
	return certs, nil
}

// NewTLSHTTPClient returns an *http.Client trusting certs (plus system roots)
// with TLS 1.2+ enforced. Its Transport leaves DialContext nil so UCP clients
// (discovery.Fetcher, rest.Client, mcp.Client) keep SSRF and loopback dial
// controls active when cloning the transport.
func NewTLSHTTPClient(certs ...*x509.Certificate) (*http.Client, error) {
	pool, err := NewCertPoolClient(certs...)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
			ForceAttemptHTTP2: true,
		},
	}, nil
}

// NewTLSHTTPClientFromPEM loads PEM certificates from path and constructs an
// *http.Client via [NewTLSHTTPClient].
func NewTLSHTTPClientFromPEM(path string) (*http.Client, error) {
	certs, err := LoadCertPEM(path)
	if err != nil {
		return nil, err
	}
	return NewTLSHTTPClient(certs...)
}
