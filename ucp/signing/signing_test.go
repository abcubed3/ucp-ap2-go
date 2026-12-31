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
	"crypto/sha512"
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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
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

func TestUCPAgentVersionMembersAndLoopbackOptions(t *testing.T) {
	// Dictionary member version round-trip.
	hdr, err := FormatUCPAgentWithVersion("https://AGENT.EXAMPLE/profile", "2026-08-25")
	if err != nil {
		t.Fatalf("FormatUCPAgentWithVersion: %v", err)
	}
	if hdr != `profile="https://agent.example/profile", version="2026-08-25"` {
		t.Fatalf("FormatUCPAgentWithVersion = %q", hdr)
	}
	agent, err := ParseUCPAgent(hdr)
	if err != nil {
		t.Fatalf("ParseUCPAgent(member version): %v", err)
	}
	if agent.Profile != "https://agent.example/profile" || agent.Version != "2026-08-25" {
		t.Fatalf("unexpected UCPAgent: %+v", agent)
	}

	// Empty version omits version member.
	hdrNoVer, err := FormatUCPAgentWithVersion("https://agent.example/profile", "")
	if err != nil {
		t.Fatalf("FormatUCPAgentWithVersion(empty): %v", err)
	}
	if hdrNoVer != `profile="https://agent.example/profile"` {
		t.Fatalf("FormatUCPAgentWithVersion(empty) = %q", hdrNoVer)
	}

	// Item-parameter version + extra dictionary members preserved.
	paramAgent, err := ParseUCPAgent(`profile="https://agent.example/profile";version="2026-11-15", env="prod"`)
	if err != nil {
		t.Fatalf("ParseUCPAgent(item param): %v", err)
	}
	if paramAgent.Version != "2026-11-15" {
		t.Fatalf("Version = %q, want 2026-11-15", paramAgent.Version)
	}
	if envMem, ok := paramAgent.Members["env"]; !ok || envMem.Item.Str != "prod" {
		t.Fatalf("expected extra member env in Members: %+v", paramAgent.Members)
	}

	// Loopback options.
	loopHdr, err := FormatUCPAgentWithOptions("http://127.0.0.1:8080/agent", "2026-08-25", true)
	if err != nil {
		t.Fatalf("FormatUCPAgentWithOptions(loopback): %v", err)
	}
	if _, err := ParseUCPAgentWithOptions(loopHdr, false); !errors.Is(err, ErrMalformedUCPAgent) {
		t.Fatalf("ParseUCPAgentWithOptions(loopback, false) err = %v, want ErrMalformedUCPAgent", err)
	}
	parsedLoop, err := ParseUCPAgentWithOptions(loopHdr, true)
	if err != nil {
		t.Fatalf("ParseUCPAgentWithOptions(loopback, true) err = %v", err)
	}
	if parsedLoop.Profile != "http://127.0.0.1:8080/agent" || parsedLoop.Version != "2026-08-25" {
		t.Fatalf("parsedLoop = %+v", parsedLoop)
	}
	if _, err := FormatUCPAgentWithOptions("http://10.0.0.1:8080/agent", "2026-08-25", true); !errors.Is(err, ErrMalformedUCPAgent) {
		t.Fatalf("FormatUCPAgentWithOptions(RFC1918) err = %v, want ErrMalformedUCPAgent", err)
	}

	// Reject malformed/conflicting versions.
	for _, bad := range []string{
		`profile="https://agent.example/p", version="2026-8-25"`,
		`profile="https://agent.example/p", version="2026-13-01"`,
		`profile="https://agent.example/p", version=2026`,
		`profile="https://agent.example/p";version=token`,
		`profile="https://agent.example/p";version="2026-08-25", version="2026-11-15"`,
	} {
		if _, err := ParseUCPAgent(bad); !errors.Is(err, ErrMalformedUCPAgent) {
			t.Fatalf("ParseUCPAgent(%q) err = %v, want ErrMalformedUCPAgent", bad, err)
		}
	}
	if _, err := FormatUCPAgentWithVersion("https://agent.example/p", "bad-ver"); !errors.Is(err, ErrMalformedUCPAgent) {
		t.Fatalf("FormatUCPAgentWithVersion(bad-ver) err = %v, want ErrMalformedUCPAgent", err)
	}
}

type countingKMSSigner struct {
	priv     crypto.Signer
	pubCalls atomic.Int32
}

func (c *countingKMSSigner) Public() crypto.PublicKey {
	c.pubCalls.Add(1)
	return c.priv.Public()
}

func (c *countingKMSSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return c.priv.Sign(r, digest, opts)
}

func TestValidateP256SignerCachingAndCurveDiagnostics(t *testing.T) {
	priv := generateTestP256Key(t)
	kms := &countingKMSSigner{priv: priv}

	cached, err := ValidateP256Signer(kms)
	if err != nil {
		t.Fatalf("ValidateP256Signer(P-256): %v", err)
	}
	if !cached.PublicKey().Equal(&priv.PublicKey) {
		t.Fatal("CachedP256Signer.PublicKey mismatch")
	}
	if pubFromInterface, ok := cached.Public().(*ecdsa.PublicKey); !ok || !pubFromInterface.Equal(&priv.PublicKey) {
		t.Fatal("CachedP256Signer.Public() mismatch")
	}

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	for range 10 {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions", bytes.NewReader([]byte(`{}`)))
		req.Host = "merchant.example.com"
		if err := SignRequest(req, SignOptions{
			KeyID:  "kms-cached-1",
			Signer: cached,
			Clock:  func() time.Time { return now },
		}); err != nil {
			t.Fatalf("SignRequest(cached): %v", err)
		}
	}
	if got := kms.pubCalls.Load(); got != 1 {
		t.Fatalf("underlying signer.Public() called %d times across 10 signatures, want 1", got)
	}

	// Eagerly reject Ed25519 and P-384 signers with contrasting UCP vs AP2 diagnostics.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_, err = ValidateP256Signer(edPriv)
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("ValidateP256Signer(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if !strings.Contains(err.Error(), "AP2") || !strings.Contains(err.Error(), "P-256") || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("Ed25519 error missing UCP vs AP2 contrast: %q", err.Error())
	}

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P384): %v", err)
	}
	if _, err := ValidateP256Signer(p384Priv); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("ValidateP256Signer(P-384) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := ValidateP256Signer(nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("ValidateP256Signer(nil) err = %v, want ErrUnsupportedAlgorithm", err)
	}
}

func TestVerifyRequestPathMismatchDiagnosticAndErrorCode(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	body := []byte(`{"id":"chk_path"}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/ucp/checkout-sessions", bytes.NewReader(body))
	req.Host = "merchant.example.com"
	if err := SignRequest(req, SignOptions{KeyID: "k1", PrivateKey: priv, Clock: clock}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	// Simulate a prefix-stripping reverse proxy rewriting /ucp/checkout-sessions -> /checkout-sessions.
	req.URL.Path = "/checkout-sessions"
	_, pathErr := VerifyRequest(req, VerifyOptions{PublicKey: &priv.PublicKey, Clock: clock})
	if !errors.Is(pathErr, ErrInvalidSignature) {
		t.Fatalf("VerifyRequest(path mismatch) err = %v, want ErrInvalidSignature", pathErr)
	}
	if !strings.Contains(pathErr.Error(), "@path=\"/checkout-sessions\"") || !strings.Contains(pathErr.Error(), "WithBasePath") {
		t.Fatalf("VerifyRequest(path mismatch) missing @path / WithBasePath hint: %q", pathErr.Error())
	}

	// Verify derived components (@scheme, @query, @request-target, @target-uri) and SFV boolean/bare-key members.
	derivedReq := httptest.NewRequest(http.MethodGet, "https://merchant.example.com/ucp/catalog?q=shoes", nil)
	derivedReq.Host = "merchant.example.com"
	if err := SignRequest(derivedReq, SignOptions{
		KeyID:             "k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@method", "@scheme", "@authority", "@path", "@query", "@request-target", "@target-uri"},
	}); err != nil {
		t.Fatalf("SignRequest(derived components): %v", err)
	}
	if _, err := VerifyRequest(derivedReq, VerifyOptions{
		PublicKey:          &priv.PublicKey,
		Clock:              clock,
		RequiredComponents: []string{"@method", "@scheme", "@authority", "@path", "@query", "@request-target", "@target-uri"},
	}); err != nil {
		t.Fatalf("VerifyRequest(derived components): %v", err)
	}

	dict, err := ParseDictionary(`flag=?1, disabled=?0, bare;p=123`)
	if err != nil {
		t.Fatalf("ParseDictionary(booleans): %v", err)
	}
	if !dict.ByKey["flag"].Item.Bool || dict.ByKey["disabled"].Item.Bool || !dict.ByKey["bare"].Item.Bool {
		t.Fatalf("unexpected boolean members: %+v", dict.ByKey)
	}

	// VerifyContentDigest with sha-512 and invalid header forms.
	sum512 := sha512.Sum512([]byte("hello"))
	cd512 := "sha-512=:" + base64.StdEncoding.EncodeToString(sum512[:]) + ":"
	if err := VerifyContentDigest(cd512, []byte("hello")); err != nil {
		t.Fatalf("VerifyContentDigest(sha-512): %v", err)
	}
	for _, badCD := range []string{"", "sha-256=bad", "sha-512=:AAAA:", "md5=:AAAA:"} {
		if err := VerifyContentDigest(badCD, []byte("hello")); !errors.Is(err, ErrContentDigestMismatch) {
			t.Fatalf("VerifyContentDigest(%q) err = %v, want ErrContentDigestMismatch", badCD, err)
		}
	}

	// Verify unsupported derived component and missing header errors.
	badCompReq := httptest.NewRequest(http.MethodGet, "https://merchant.example.com/ucp", nil)
	if err := SignRequest(badCompReq, SignOptions{
		KeyID:             "k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@unknown-derived"},
	}); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("SignRequest(@unknown-derived) err = %v, want ErrMissingComponent", err)
	}
	if err := SignRequest(badCompReq, SignOptions{
		KeyID:             "k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"x-missing-header"},
	}); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("SignRequest(missing header) err = %v, want ErrMissingComponent", err)
	}
	if _, err := transcodeDERToP1363P256([]byte{0x01, 0x02}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("transcodeDERToP1363P256(invalid) err = %v, want ErrInvalidSignature", err)
	}
	if _, _, err := parseDERUint256([]byte{0x02, 0x02, 0x00, 0x01}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("parseDERUint256(non-minimal) err = %v, want ErrInvalidSignature", err)
	}

	// Verify stable ErrorCode mappings.
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{ErrMissingSignature, "missing_signature"},
		{ErrUnsupportedAlgorithm, "unsupported_algorithm"},
		{ErrSignatureExpired, "signature_expired"},
		{ErrMissingComponent, "missing_component"},
		{ErrKeyNotFound, "key_not_found"},
		{ErrKeyResolutionFailed, "key_resolution_failed"},
		{ErrBodyTooLarge, "body_too_large"},
		{ErrContentDigestMismatch, "content_digest_mismatch"},
		{ErrMalformedUCPAgent, "malformed_ucp_agent"},
		{ErrMalformedSFV, "malformed_sfv"},
		{pathErr, "invalid_signature"},
		{errors.New("other"), "signing_error"},
	}
	for _, tc := range cases {
		if got := ErrorCode(tc.err); got != tc.want {
			t.Fatalf("ErrorCode(%v) = %q, want %q", tc.err, got, tc.want)
		}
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
		Keys: []discovery.SigningKey{jwkEnc, jwk1, jwk2},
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

	singleProf := &discovery.Profile{
		Keys: []discovery.SigningKey{jwkEnc, jwk1},
	}
	singleResolver := ProfileKeyResolver(singleProf)
	if pub, err := singleResolver(t.Context(), ""); err != nil || !pub.Equal(&priv.PublicKey) {
		t.Fatalf("ProfileKeyResolver(empty kid single sig key) = (%v, %v), want priv", pub, err)
	}
}

func TestVerifyRequestRequiresUCPAgentByDefaultWhenPresent(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	agentHeader := `profile="https://agent-a.example/.well-known/ucp"`

	// Signing without "ucp-agent" while UCP-Agent header is present must be rejected by default VerifyRequest.
	reqUnsignedAgent := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/mcp", bytes.NewReader(body))
	reqUnsignedAgent.Host = "merchant.example.com"
	reqUnsignedAgent.Header.Set("UCP-Agent", agentHeader)
	if err := SignRequest(reqUnsignedAgent, SignOptions{
		KeyID:             "agent-a-k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@method", "@authority", "@path", "content-digest"},
	}); err != nil {
		t.Fatalf("SignRequest(omit ucp-agent): %v", err)
	}
	if _, err := VerifyRequest(reqUnsignedAgent, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("VerifyRequest(unsigned UCP-Agent) err = %v, want ErrMissingComponent", err)
	}

	// Explicit custom RequiredComponents omitting "ucp-agent" must continue to be respected.
	if _, err := VerifyRequest(reqUnsignedAgent, VerifyOptions{
		PublicKey:          &priv.PublicKey,
		Clock:              clock,
		RequiredComponents: []string{"@method", "@authority", "@path", "content-digest"},
	}); err != nil {
		t.Fatalf("VerifyRequest(custom RequiredComponents without ucp-agent): %v", err)
	}

	// Default SignRequest covers "ucp-agent" when present and passes default VerifyRequest.
	reqSignedAgent := httptest.NewRequest(http.MethodPost, "https://merchant.example.com/mcp", bytes.NewReader(body))
	reqSignedAgent.Host = "merchant.example.com"
	reqSignedAgent.Header.Set("UCP-Agent", agentHeader)
	if err := SignRequest(reqSignedAgent, SignOptions{
		KeyID:      "agent-a-k1",
		PrivateKey: priv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(default): %v", err)
	}
	res, err := VerifyRequest(reqSignedAgent, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	})
	if err != nil {
		t.Fatalf("VerifyRequest(signed UCP-Agent): %v", err)
	}
	if !slices.Contains(res.CoveredComponents, "ucp-agent") {
		t.Fatalf("CoveredComponents = %v, want ucp-agent included", res.CoveredComponents)
	}
}

func TestBodyTooLargeSentinel(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	largeBody := bytes.Repeat([]byte("a"), 256)

	reqSign := httptest.NewRequest(http.MethodPost, "https://merchant.example/wh", bytes.NewReader(largeBody))
	reqSign.Host = "merchant.example"
	if err := SignRequest(reqSign, SignOptions{
		KeyID:        "k1",
		PrivateKey:   priv,
		Clock:        clock,
		MaxBodyBytes: 64,
	}); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("SignRequest(oversized) err = %v, want ErrBodyTooLarge", err)
	}

	reqVerify := httptest.NewRequest(http.MethodPost, "https://merchant.example/wh", bytes.NewReader(largeBody))
	reqVerify.Host = "merchant.example"
	if err := SignRequest(reqVerify, SignOptions{
		KeyID:      "k1",
		PrivateKey: priv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if _, err := VerifyRequest(reqVerify, VerifyOptions{
		PublicKey:    &priv.PublicKey,
		Clock:        clock,
		MaxBodyBytes: 64,
	}); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("VerifyRequest(oversized) err = %v, want ErrBodyTooLarge", err)
	}

	respSign := &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(largeBody)),
	}
	if err := SignResponse(respSign, nil, SignOptions{
		KeyID:        "k1",
		PrivateKey:   priv,
		Clock:        clock,
		MaxBodyBytes: 64,
	}); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("SignResponse(oversized) err = %v, want ErrBodyTooLarge", err)
	}

	respVerify := &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(largeBody)),
	}
	if err := SignResponse(respVerify, nil, SignOptions{
		KeyID:      "k1",
		PrivateKey: priv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignResponse: %v", err)
	}
	if _, err := VerifyResponse(respVerify, nil, VerifyOptions{
		PublicKey:    &priv.PublicKey,
		Clock:        clock,
		MaxBodyBytes: 64,
	}); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("VerifyResponse(oversized) err = %v, want ErrBodyTooLarge", err)
	}
}

func TestKeyResolutionErrorAndMultiLabelPriority(t *testing.T) {
	priv1 := generateTestP256Key(t)
	priv2 := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	body := []byte(`{"ok":true}`)

	makeSignedReq := func(label, keyID string, key *ecdsa.PrivateKey) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example/wh", bytes.NewReader(body))
		req.Host = "merchant.example"
		if err := SignRequest(req, SignOptions{
			Label:      label,
			KeyID:      keyID,
			PrivateKey: key,
			Clock:      clock,
		}); err != nil {
			t.Fatalf("SignRequest(%s): %v", label, err)
		}
		return req
	}

	// Single-label: resolver returning (nil, nil) or ErrKeyNotFound yields ErrKeyNotFound.
	for _, tc := range []struct {
		name     string
		resolver KeyResolver
	}{
		{"nil_key", func(context.Context, string) (*ecdsa.PublicKey, error) { return nil, nil }},
		{"err_not_found", func(context.Context, string) (*ecdsa.PublicKey, error) { return nil, ErrKeyNotFound }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := makeSignedReq("sig1", "k1", priv1)
			_, err := VerifyRequest(req, VerifyOptions{Resolver: tc.resolver, Clock: clock})
			if !errors.Is(err, ErrKeyNotFound) {
				t.Fatalf("err = %v, want ErrKeyNotFound", err)
			}
			if errors.Is(err, ErrKeyResolutionFailed) {
				t.Fatalf("err = %v, should not wrap ErrKeyResolutionFailed", err)
			}
		})
	}

	// Single-label: transient resolver error yields ErrKeyResolutionFailed (not ErrKeyNotFound).
	transientErr := errors.New("kms temporarily unavailable")
	reqTransient := makeSignedReq("sig1", "k1", priv1)
	_, err := VerifyRequest(reqTransient, VerifyOptions{
		Resolver: func(context.Context, string) (*ecdsa.PublicKey, error) { return nil, transientErr },
		Clock:    clock,
	})
	if !errors.Is(err, ErrKeyResolutionFailed) || !errors.Is(err, transientErr) {
		t.Fatalf("err = %v, want ErrKeyResolutionFailed wrapping transientErr", err)
	}
	if errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("err = %v, should not wrap ErrKeyNotFound", err)
	}

	// Multi-label VerifyRequest: transient ErrKeyResolutionFailed must not be masked by ErrKeyNotFound or ErrInvalidSignature.
	r1 := makeSignedReq("sig1", "k-missing", priv1)
	r2 := makeSignedReq("sig2", "k-transient", priv2)
	combinedReq := httptest.NewRequest(http.MethodPost, "https://merchant.example/wh", bytes.NewReader(body))
	combinedReq.Host = "merchant.example"
	combinedReq.Header.Set("Content-Digest", r1.Header.Get("Content-Digest"))
	combinedReq.Header.Set("Signature-Input", r1.Header.Get("Signature-Input")+", "+r2.Header.Get("Signature-Input"))
	combinedReq.Header.Set("Signature", r1.Header.Get("Signature")+", "+r2.Header.Get("Signature"))

	_, err = VerifyRequest(combinedReq, VerifyOptions{
		Clock: clock,
		Resolver: func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
			if keyID == "k-missing" {
				return nil, ErrKeyNotFound
			}
			return nil, transientErr
		},
	})
	if !errors.Is(err, ErrKeyResolutionFailed) || !errors.Is(err, transientErr) {
		t.Fatalf("multi-label (not_found + transient) err = %v, want ErrKeyResolutionFailed", err)
	}

	// Even when sig1 fails cryptographic verification (wrong key -> ErrInvalidSignature) and sig2 hits transient resolver failure.
	_, err = VerifyRequest(combinedReq, VerifyOptions{
		Clock: clock,
		Resolver: func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
			if keyID == "k-missing" {
				return &priv2.PublicKey, nil // wrong key for priv1 signature -> ErrInvalidSignature
			}
			return nil, transientErr
		},
	})
	if !errors.Is(err, ErrKeyResolutionFailed) || !errors.Is(err, transientErr) {
		t.Fatalf("multi-label (invalid_sig + transient) err = %v, want ErrKeyResolutionFailed", err)
	}

	// Multi-label VerifyResponse: same priority preservation.
	resp1 := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}
	resp2 := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}
	if err := SignResponse(resp1, nil, SignOptions{Label: "sig1", KeyID: "k-missing", PrivateKey: priv1, Clock: clock}); err != nil {
		t.Fatalf("SignResponse(sig1): %v", err)
	}
	if err := SignResponse(resp2, nil, SignOptions{Label: "sig2", KeyID: "k-transient", PrivateKey: priv2, Clock: clock}); err != nil {
		t.Fatalf("SignResponse(sig2): %v", err)
	}
	combinedResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Digest":  {resp1.Header.Get("Content-Digest")},
			"Signature-Input": {resp1.Header.Get("Signature-Input") + ", " + resp2.Header.Get("Signature-Input")},
			"Signature":       {resp1.Header.Get("Signature") + ", " + resp2.Header.Get("Signature")},
		},
		Body: io.NopCloser(bytes.NewReader(body)),
	}
	_, err = VerifyResponse(combinedResp, nil, VerifyOptions{
		Clock: clock,
		Resolver: func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
			if keyID == "k-missing" {
				return nil, ErrKeyNotFound
			}
			return nil, transientErr
		},
	})
	if !errors.Is(err, ErrKeyResolutionFailed) || !errors.Is(err, transientErr) {
		t.Fatalf("VerifyResponse multi-label err = %v, want ErrKeyResolutionFailed", err)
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
