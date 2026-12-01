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
	"errors"
	"fmt"
	"math/big"
	"net"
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
