package signing

import (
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
type MTLSConfig struct {
	ClientCert           tls.Certificate
	ClientCertPEM        []byte
	ClientKeyPEM         []byte
	RootCAs              *x509.CertPool
	ServerName           string
	MinVersion           uint16
	AllowPrivateNetworks bool
}

// NewMTLSTransport builds an *http.Transport configured for mutual TLS (TLS 1.2+)
// and SSRF dialer controls (unless AllowPrivateNetworks is true for local testing).
func NewMTLSTransport(cfg MTLSConfig) (*http.Transport, error) {
	var certs []tls.Certificate
	switch {
	case len(cfg.ClientCert.Certificate) > 0:
		certs = []tls.Certificate{cfg.ClientCert}
	case len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0:
		pair, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("signing: loading mTLS client key pair: %w", err)
		}
		certs = []tls.Certificate{pair}
	default:
		return nil, errors.New("signing: mTLS client certificate is required")
	}

	minVer := cfg.MinVersion
	if minVer == 0 || minVer < tls.VersionTLS12 {
		minVer = tls.VersionTLS12
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !cfg.AllowPrivateNetworks {
		dialer.Control = discovery.SSRFDialControl
	}

	return &http.Transport{
		DialContext: dialer.DialContext,
		TLSClientConfig: &tls.Config{
			Certificates: certs,
			RootCAs:      cfg.RootCAs,
			ServerName:   cfg.ServerName,
			MinVersion:   minVer,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}, nil
}

// NewMTLSServerTLSConfig constructs a server *tls.Config requiring verified client certificates.
func NewMTLSServerTLSConfig(clientCAs *x509.CertPool, serverCert tls.Certificate) (*tls.Config, error) {
	if clientCAs == nil {
		return nil, errors.New("signing: client CA pool is required")
	}
	if len(serverCert.Certificate) == 0 {
		return nil, errors.New("signing: server certificate is required")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}, nil
}
