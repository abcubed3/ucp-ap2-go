package signing

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

func generateTestP256Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	return priv
}

func TestRFC9421SignAndVerifyRoundTrip(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	body := []byte(`{"currency":"USD","line_items":[{"item_id":"sku_1","quantity":1}]}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions", bytes.NewReader(body))
	req.Host = "merchant.example.com"

	agentHeader, err := FormatUCPAgent("https://agent.example.com/.well-known/ucp")
	if err != nil {
		t.Fatalf("FormatUCPAgent: %v", err)
	}
	req.Header.Set("UCP-Agent", agentHeader)
	req.Header.Set("Content-Type", "application/json")

	err = SignRequest(req, SignOptions{
		KeyID:      "agent-key-1",
		PrivateKey: priv,
		Clock:      clock,
		Nonce:      "nonce-xyz",
		TTL:        2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	res, err := VerifyRequest(req, VerifyOptions{
		Resolver:           StaticKeyResolver("agent-key-1", &priv.PublicKey),
		Clock:              clock,
		RequiredComponents: []string{"@method", "@authority", "@path", "content-digest", "ucp-agent"},
	})
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	if res.KeyID != "agent-key-1" || res.Algorithm != AlgECDSAP256SHA256 {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}

	// Verify body was restored intact for downstream handlers.
	gotBody, err := io.ReadAll(req.Body)
	if err != nil || !bytes.Equal(gotBody, body) {
		t.Fatalf("restored body = %q (err=%v), want %q", gotBody, err, body)
	}

	// Verify JWK conversion round-trip.
	jwk, err := ECDSAPublicKeyToJWK("agent-key-1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	roundPub, err := JWKToECDSAPublicKey(jwk)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey: %v", err)
	}
	if !roundPub.Equal(&priv.PublicKey) {
		t.Fatal("JWK public key round-trip mismatch")
	}

	// Verify expired signature rejected.
	if _, err := VerifyRequest(req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     func() time.Time { return now.Add(10 * time.Minute) },
	}); !errors.Is(err, ErrSignatureExpired) {
		t.Fatalf("VerifyRequest(expired) err = %v, want ErrSignatureExpired", err)
	}
}

func TestTamperedBodyFailsContentDigest(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	origBody := []byte(`{"amount":1000,"currency":"USD"}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/carts", bytes.NewReader(origBody))
	req.Host = "merchant.example.com"

	if err := SignRequest(req, SignOptions{
		KeyID:      "k1",
		PrivateKey: priv,
		Clock:      func() time.Time { return now },
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	// Tamper body after signing.
	tampered := []byte(`{"amount":1,"currency":"USD"}`)
	req.Body = io.NopCloser(bytes.NewReader(tampered))

	if _, err := VerifyRequest(req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     func() time.Time { return now },
	}); !errors.Is(err, ErrContentDigestMismatch) {
		t.Fatalf("VerifyRequest(tampered body) err = %v, want ErrContentDigestMismatch", err)
	}
}

func TestMalformedUCPAgentDictionaryRejected(t *testing.T) {
	malformed := []string{
		"",
		`profile=http://insecure.example/ucp`,
		`profile="http://insecure.example/ucp"`,
		`profile="https://user:pass@agent.example/ucp"`,
		`profile=token_not_string`,
		`profile="https://agent.example/ucp",`,
		`other="https://agent.example/ucp"`,
		`Profile="https://agent.example/ucp"`,
		`profile="https://agent.example/ucp`,
		`profile="https://agent.example/\x01"`,
	}

	for _, hdr := range malformed {
		if _, err := ParseUCPAgent(hdr); !errors.Is(err, ErrMalformedUCPAgent) {
			t.Fatalf("ParseUCPAgent(%q) err = %v, want ErrMalformedUCPAgent", hdr, err)
		}
	}

	agent, err := ParseUCPAgent(`profile="https://AGENT.EXAMPLE/profile", version="2026-08-25"`)
	if err != nil {
		t.Fatalf("ParseUCPAgent(valid) err = %v", err)
	}
	if agent.Profile != "https://agent.example/profile" {
		t.Fatalf("Profile = %q, want https://agent.example/profile", agent.Profile)
	}
}

func TestMTLSTransportRoundTrip(t *testing.T) {
	caKey := generateTestP256Key(t)
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, ip net.IP, extUsage x509.ExtKeyUsage) tls.Certificate {
		key := generateTestP256Key(t)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
		}
		if ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", cn, err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}

	serverCert := makeLeaf(2, "merchant.example", nil, x509.ExtKeyUsageServerAuth)
	clientCert := makeLeaf(3, "ucp-agent", nil, x509.ExtKeyUsageClientAuth)

	serverTLS, err := NewMTLSServerTLSConfig(pool, serverCert)
	if err != nil {
		t.Fatalf("NewMTLSServerTLSConfig: %v", err)
	}

	// Verify SSRF dial control is active by default when AllowPrivateNetworks is false.
	strictTr, err := NewMTLSTransport(MTLSConfig{
		ClientCert: clientCert,
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("NewMTLSTransport(strict): %v", err)
	}
	if _, err := strictTr.DialContext(t.Context(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("expected strict mTLS transport to block loopback dial")
	}

	// Exercise full mutual TLS handshake + HTTP exchange over an in-memory net.Pipe.
	srvConn, cliConn := net.Pipe()
	defer func() {
		_ = srvConn.Close()
		_ = cliConn.Close()
	}()

	errCh := make(chan error, 1)
	go func() {
		tlsSrv := tls.Server(srvConn, serverTLS)
		if err := tlsSrv.HandshakeContext(t.Context()); err != nil {
			errCh <- err
			return
		}
		state := tlsSrv.ConnectionState()
		if len(state.VerifiedChains) == 0 {
			errCh <- errors.New("server observed no verified client certificate chain")
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(tlsSrv))
		if err != nil {
			errCh <- err
			return
		}
		_ = req.Body.Close()
		_, err = io.WriteString(tlsSrv, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		_ = tlsSrv.Close()
		errCh <- err
	}()

	tr, err := NewMTLSTransport(MTLSConfig{
		ClientCert:           clientCert,
		RootCAs:              pool,
		ServerName:           "merchant.example",
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewMTLSTransport: %v", err)
	}
	tr.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		return cliConn, nil
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr}
	resp, err := client.Get("https://merchant.example/ucp")
	if err != nil {
		t.Fatalf("mTLS GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tr.CloseIdleConnections()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS status = %d, want 200", resp.StatusCode)
	}
	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("mTLS server goroutine failed: %v", srvErr)
	}
}

type mockKMSSigner struct {
	priv  *ecdsa.PrivateKey
	calls atomic.Int32
}

func (m *mockKMSSigner) Public() crypto.PublicKey {
	return &m.priv.PublicKey
}

func (m *mockKMSSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("expected crypto.SHA256 signer opts")
	}
	m.calls.Add(1)
	return m.priv.Sign(rand, digest, opts)
}

func TestSignRequestWithCustomCryptoSignerAndStrictJWK(t *testing.T) {
	priv := generateTestP256Key(t)
	kms := &mockKMSSigner{priv: priv}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	payload := []byte(`{"id":"chk_kms","currency":"USD"}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions", bytes.NewReader(payload))
	req.Host = "merchant.example.com"

	if err := SignRequest(req, SignOptions{
		KeyID:  "kms-key-1",
		Signer: kms,
		Clock:  clock,
	}); err != nil {
		t.Fatalf("SignRequest(Signer): %v", err)
	}
	if kms.calls.Load() != 1 {
		t.Fatalf("kms.Sign calls = %d, want 1", kms.calls.Load())
	}

	res, err := VerifyRequest(req, VerifyOptions{
		Resolver: StaticKeyResolver("kms-key-1", &priv.PublicKey),
		Clock:    clock,
	})
	if err != nil {
		t.Fatalf("VerifyRequest(Signer): %v", err)
	}
	if res.KeyID != "kms-key-1" {
		t.Fatalf("VerifyResult.KeyID = %q, want kms-key-1", res.KeyID)
	}

	// Reject non-P-256 crypto.Signer (e.g. Ed25519 or P-384).
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	reqEd := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/carts", bytes.NewReader(payload))
	if err := SignRequest(reqEd, SignOptions{KeyID: "ed-1", Signer: edPriv, Clock: clock}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("SignRequest(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Strict RFC 7518 §6.2.1.2 32-byte JWK coordinate checks.
	validJWK, err := ECDSAPublicKeyToJWK("k1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	short31 := base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	long33 := base64.RawURLEncoding.EncodeToString(make([]byte, 33))

	badJWKs := []struct {
		name string
		jwk  discovery.SigningKey
	}{
		{
			name: "31-byte X coordinate",
			jwk:  discovery.SigningKey{Kty: "EC", Crv: "P-256", Kid: "k1", X: short31, Y: validJWK.Y},
		},
		{
			name: "31-byte Y coordinate",
			jwk:  discovery.SigningKey{Kty: "EC", Crv: "P-256", Kid: "k1", X: validJWK.X, Y: short31},
		},
		{
			name: "33-byte X coordinate",
			jwk:  discovery.SigningKey{Kty: "EC", Crv: "P-256", Kid: "k1", X: long33, Y: validJWK.Y},
		},
		{
			name: "padded base64url X coordinate",
			jwk:  discovery.SigningKey{Kty: "EC", Crv: "P-256", Kid: "k1", X: validJWK.X + "=", Y: validJWK.Y},
		},
	}
	for _, tc := range badJWKs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := JWKToECDSAPublicKey(tc.jwk); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("JWKToECDSAPublicKey(%s) err = %v, want ErrInvalidSignature", tc.name, err)
			}
		})
	}
}

func TestVerifyRequestRejectsEmptyCoveredComponentsAndInvalidParams(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Craft a valid cryptographic signature covering zero components: ().
	body := []byte(`{"amount":9999}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions/chk_1/complete", bytes.NewReader(body))
	req.Host = "merchant.example.com"
	req.Header.Set("Content-Digest", ComputeContentDigest(body))
	sigParams := buildSignatureParamsSFV(nil, now.Unix(), SignOptions{KeyID: "k1"})
	base, err := buildSignatureBase(req, nil, sigParams)
	if err != nil {
		t.Fatalf("buildSignatureBase(empty): %v", err)
	}
	sig, err := signECDSAP256(priv, base)
	if err != nil {
		t.Fatalf("signECDSAP256: %v", err)
	}
	req.Header.Set("Signature-Input", "sig1="+sigParams)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")

	// Default VerifyRequest MUST reject empty covered components with ErrMissingComponent.
	if _, err := VerifyRequest(req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("VerifyRequest(empty components) err = %v, want ErrMissingComponent", err)
	}

	// SignRequest must reject control characters in parameters and invalid labels.
	badReq := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/carts", bytes.NewReader(body))
	if err := SignRequest(badReq, SignOptions{
		KeyID:      "k1\r\nX-Injected: yes",
		PrivateKey: priv,
		Clock:      clock,
	}); !errors.Is(err, ErrMalformedSFV) {
		t.Fatalf("SignRequest(CRLF keyid) err = %v, want ErrMalformedSFV", err)
	}
	if err := SignRequest(badReq, SignOptions{
		Label:      "BAD;LABEL",
		KeyID:      "k1",
		PrivateKey: priv,
		Clock:      clock,
	}); !errors.Is(err, ErrMalformedSFV) {
		t.Fatalf("SignRequest(invalid label) err = %v, want ErrMalformedSFV", err)
	}

	// ProfileKeyResolver must ignore use="enc" keys and reject empty kid with multiple keys.
	priv2 := generateTestP256Key(t)
	jwk1, _ := ECDSAPublicKeyToJWK("k1", &priv.PublicKey)
	jwk2, _ := ECDSAPublicKeyToJWK("k2", &priv2.PublicKey)
	jwkEnc := jwk1
	jwkEnc.Kid = "enc1"
	jwkEnc.Use = "enc"

	prof := &discovery.Profile{
		SigningKeys: []discovery.SigningKey{jwkEnc, jwk1, jwk2},
	}
	resolver := ProfileKeyResolver(prof)
	if _, err := resolver(t.Context(), "enc1"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("ProfileKeyResolver(use=enc) err = %v, want ErrKeyNotFound", err)
	}
	if _, err := resolver(t.Context(), ""); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("ProfileKeyResolver(empty kid with multiple keys) err = %v, want ErrKeyNotFound", err)
	}
	if pub, err := resolver(t.Context(), "k2"); err != nil || !pub.Equal(&priv2.PublicKey) {
		t.Fatalf("ProfileKeyResolver(k2) = (%v, %v), want priv2", pub, err)
	}
}

func BenchmarkSignVerifyHTTPRequest(b *testing.B) {
	priv := generateTestP256Key(b)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	payload := []byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","totals":[{"type":"total","amount":2500}]}`)

	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions/chk_1/complete", bytes.NewReader(payload))
		req.Host = "merchant.example.com"
		if err := SignRequest(req, SignOptions{
			KeyID:      "bench-key",
			PrivateKey: priv,
			Clock:      clock,
		}); err != nil {
			b.Fatalf("SignRequest: %v", err)
		}
		if _, err := VerifyRequest(req, VerifyOptions{
			PublicKey: &priv.PublicKey,
			Clock:     clock,
		}); err != nil {
			b.Fatalf("VerifyRequest: %v", err)
		}
	}
}
