package signing

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

// MTLSConfig configures mutual TLS client transport construction.
//
// By default, [NewMTLSTransport] enforces TLS 1.3 (tls.VersionTLS13). Legacy
// peers that require TLS 1.2 may explicitly opt down via AllowTLS12 or by
// setting MinVersion to tls.VersionTLS12.
type MTLSConfig struct {
	ClientCert    tls.Certificate
	ClientCertPEM []byte
	ClientKeyPEM  []byte
	// ClientCertProvider dynamically supplies the client certificate during
	// TLS handshakes via tls.Config.GetClientCertificate, enabling live
	// certificate rotation without rebuilding transports.
	ClientCertProvider func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	RootCAs            *x509.CertPool
	// RootCAsProvider dynamically supplies the trusted root CA pool during
	// TLS handshakes, enabling live CA bundle rotation without restarting.
	RootCAsProvider func() (*x509.CertPool, error)
	ServerName      string
	// MinVersion overrides the minimum TLS version. Defaults to tls.VersionTLS13.
	// Setting tls.VersionTLS12 is permitted for legacy compatibility only;
	// versions below tls.VersionTLS12 are rejected.
	MinVersion uint16
	// AllowTLS12 opts down the default minimum TLS version from TLS 1.3 to
	// TLS 1.2 for legacy peer compatibility only (default false).
	AllowTLS12           bool
	AllowPrivateNetworks bool
}

// NewMTLSTransport builds an *http.Transport configured for mutual TLS
// (defaulting to TLS 1.3) and SSRF dialer controls (unless AllowPrivateNetworks
// is true for local testing).
func NewMTLSTransport(cfg MTLSConfig) (*http.Transport, error) {
	var certs []tls.Certificate
	var getClientCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)

	switch {
	case cfg.ClientCertProvider != nil:
		provider := cfg.ClientCertProvider
		getClientCert = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := provider(info)
			if err != nil {
				return nil, fmt.Errorf("signing: loading mTLS client certificate: %w", err)
			}
			if cert == nil || len(cert.Certificate) == 0 {
				return nil, errors.New("signing: mTLS client certificate provider returned empty certificate")
			}
			return cert, nil
		}
	case len(cfg.ClientCert.Certificate) > 0:
		certs = []tls.Certificate{cfg.ClientCert}
	case len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0:
		pair, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("signing: loading mTLS client key pair: %w", err)
		}
		certs = []tls.Certificate{pair}
	default:
		return nil, errors.New("signing: mTLS client certificate or ClientCertProvider is required")
	}

	minVer, err := resolveMinTLSVersion(cfg.MinVersion, cfg.AllowTLS12)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !cfg.AllowPrivateNetworks {
		dialer.Control = discovery.SSRFDialControl
	}

	tlsCfg := &tls.Config{
		Certificates:         certs,
		GetClientCertificate: getClientCert,
		RootCAs:              cfg.RootCAs,
		ServerName:           cfg.ServerName,
		MinVersion:           minVer,
	}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if cfg.RootCAsProvider != nil {
		provider := cfg.RootCAsProvider
		fallbackServerName := cfg.ServerName
		// Standard crypto/tls pattern for dynamic RootCAs rotation: disable static
		// verification so VerifyConnection performs full X.509 chain and hostname/IP
		// verification against the freshly loaded CA pool on every handshake.
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- full X.509 chain & hostname/IP verification performed in VerifyConnection via RootCAsProvider
		verifyPeer := func(cs tls.ConnectionState, dialedHost string) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("signing: peer presented no TLS certificates")
			}
			pool, err := provider()
			if err != nil {
				return fmt.Errorf("signing: loading root CA pool: %w", err)
			}
			if pool == nil {
				return errors.New("signing: root CA provider returned nil pool")
			}
			dnsName := cs.ServerName
			if dnsName == "" {
				dnsName = fallbackServerName
			}
			if dnsName == "" {
				dnsName = dialedHost
			}
			if dnsName == "" {
				return errors.New("signing: cannot verify peer certificate without server name or target host")
			}
			intermediates := x509.NewCertPool()
			for _, cert := range cs.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, err = cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName:       dnsName,
				Intermediates: intermediates,
				Roots:         pool,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		}
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyPeer(cs, "")
		}
		// Wire DialTLSContext so IP-literal destinations (where RFC 6066 omits SNI)
		// still undergo strict IP SAN verification against the dialed host.
		// Call tr.DialContext dynamically so callers replacing tr.DialContext work.
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialFn := tr.DialContext
			if dialFn == nil {
				dialFn = dialer.DialContext
			}
			conn, err := dialFn(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			dialedHost, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				dialedHost = addr
			}
			connCfg := tlsCfg.Clone()
			if connCfg.ServerName == "" && net.ParseIP(dialedHost) == nil {
				connCfg.ServerName = dialedHost
			}
			connCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				return verifyPeer(cs, dialedHost)
			}
			tlsConn := tls.Client(conn, connCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return tlsConn, nil
		}
	}

	return tr, nil
}

// MTLSServerOption configures [NewMTLSServerTLSConfig].
type MTLSServerOption func(*mtlsServerConfig)

type mtlsServerConfig struct {
	minVersion         uint16
	allowTLS12         bool
	serverCertProvider func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	clientCAsProvider  func() (*x509.CertPool, error)
}

// WithMinTLSVersion overrides the minimum TLS version on a server mTLS config
// (default tls.VersionTLS13). Setting tls.VersionTLS12 is supported for legacy
// peer compatibility only; versions below tls.VersionTLS12 are rejected.
func WithMinTLSVersion(version uint16) MTLSServerOption {
	return func(c *mtlsServerConfig) { c.minVersion = version }
}

// WithAllowTLS12 explicitly opts down the default minimum TLS version from
// TLS 1.3 to TLS 1.2 for legacy peer compatibility only (default false).
func WithAllowTLS12(allow bool) MTLSServerOption {
	return func(c *mtlsServerConfig) { c.allowTLS12 = allow }
}

// WithServerCertProvider dynamically supplies the server TLS certificate per
// incoming handshake via tls.Config.GetConfigForClient, enabling live
// certificate rotation without reopening listeners.
func WithServerCertProvider(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) MTLSServerOption {
	return func(c *mtlsServerConfig) { c.serverCertProvider = fn }
}

// WithClientCAsProvider dynamically supplies the trusted client CA pool per
// incoming handshake via tls.Config.GetConfigForClient, enabling live CA
// bundle rotation without restarting the server.
func WithClientCAsProvider(fn func() (*x509.CertPool, error)) MTLSServerOption {
	return func(c *mtlsServerConfig) { c.clientCAsProvider = fn }
}

// NewMTLSServerTLSConfig constructs a server *tls.Config requiring verified
// client certificates and defaulting to TLS 1.3 (tls.VersionTLS13). When
// [WithClientCAsProvider] or [WithServerCertProvider] is supplied, the
// corresponding static clientCAs or serverCert argument may be nil/empty and
// certificates/CAs reload dynamically on each handshake via GetConfigForClient.
func NewMTLSServerTLSConfig(clientCAs *x509.CertPool, serverCert tls.Certificate, opts ...MTLSServerOption) (*tls.Config, error) {
	var cfg mtlsServerConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if clientCAs == nil && cfg.clientCAsProvider == nil {
		return nil, errors.New("signing: client CA pool or ClientCAsProvider is required")
	}
	if len(serverCert.Certificate) == 0 && cfg.serverCertProvider == nil {
		return nil, errors.New("signing: server certificate or ServerCertProvider is required")
	}
	minVer, err := resolveMinTLSVersion(cfg.minVersion, cfg.allowTLS12)
	if err != nil {
		return nil, err
	}

	baseCfg := &tls.Config{
		ClientCAs:  clientCAs,
		ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: minVer,
	}
	if len(serverCert.Certificate) > 0 {
		baseCfg.Certificates = []tls.Certificate{serverCert}
	}

	if cfg.clientCAsProvider != nil || cfg.serverCertProvider != nil {
		caProvider := cfg.clientCAsProvider
		certProvider := cfg.serverCertProvider
		baseCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cloned := baseCfg.Clone()
			cloned.GetConfigForClient = nil
			if caProvider != nil {
				pool, err := caProvider()
				if err != nil {
					return nil, fmt.Errorf("signing: loading client CA pool: %w", err)
				}
				if pool == nil {
					return nil, errors.New("signing: client CA provider returned nil pool")
				}
				cloned.ClientCAs = pool
				// Re-verify resumed TLS sessions against the fresh CA pool so
				// revoked client CAs cannot authenticate via session tickets.
				cloned.VerifyConnection = func(cs tls.ConnectionState) error {
					if !cs.DidResume {
						return nil
					}
					if len(cs.PeerCertificates) == 0 {
						return errors.New("signing: resumed TLS session missing client certificate")
					}
					intermediates := x509.NewCertPool()
					for _, cert := range cs.PeerCertificates[1:] {
						intermediates.AddCert(cert)
					}
					_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
						Intermediates: intermediates,
						Roots:         pool,
						KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
					})
					return err
				}
			}
			if certProvider != nil {
				cert, err := certProvider(hello)
				if err != nil {
					return nil, fmt.Errorf("signing: loading server certificate: %w", err)
				}
				if cert == nil || len(cert.Certificate) == 0 {
					return nil, errors.New("signing: server certificate provider returned empty certificate")
				}
				cloned.Certificates = []tls.Certificate{*cert}
			}
			return cloned, nil
		}
	}

	return baseCfg, nil
}

func resolveMinTLSVersion(explicit uint16, allowTLS12 bool) (uint16, error) {
	if explicit != 0 {
		if explicit < tls.VersionTLS12 {
			return 0, fmt.Errorf("signing: TLS version 0x%04x below TLS 1.2 is disallowed", explicit)
		}
		return explicit, nil
	}
	if allowTLS12 {
		return tls.VersionTLS12, nil
	}
	return tls.VersionTLS13, nil
}
