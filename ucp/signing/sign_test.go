package signing

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
)

func TestSignAndVerifyResponseRoundTrip(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", nil)
	req.Host = "merchant.example"
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent"`)

	body := []byte(`{"id":"chk_resp_1","status":"incomplete","currency":"USD"}`)
	resp := &http.Response{
		StatusCode: http.StatusCreated,
		Header: http.Header{
			"Content-Type": []string{"application/json"},
			"Request-Id":   []string{"req-abc-123"},
		},
		Body: io.NopCloser(bytes.NewReader(body)),
	}

	// Default standalone response signing (@status + content-digest).
	if err := SignResponse(resp, req, SignOptions{
		KeyID:      "merchant-k1",
		PrivateKey: priv,
		Clock:      clock,
		TTL:        2 * time.Minute,
	}); err != nil {
		t.Fatalf("SignResponse: %v", err)
	}
	res, err := VerifyResponse(resp, req, VerifyOptions{
		Resolver: StaticKeyResolver("merchant-k1", &priv.PublicKey),
		Clock:    clock,
	})
	if err != nil {
		t.Fatalf("VerifyResponse: %v", err)
	}
	if res.KeyID != "merchant-k1" || res.Algorithm != AlgECDSAP256SHA256 {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}
	if !bytes.Equal(res.Body, body) {
		t.Fatalf("VerifyResult.Body = %q, want %q", res.Body, body)
	}
	gotBody, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(gotBody, body) {
		t.Fatalf("restored resp.Body = %q (err=%v), want %q", gotBody, err, body)
	}

	// Tampering with @status must fail verification.
	tamperedStatus := *resp
	tamperedStatus.StatusCode = http.StatusOK
	tamperedStatus.Body = io.NopCloser(bytes.NewReader(body))
	if _, err := VerifyResponse(&tamperedStatus, req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyResponse(tampered status) err = %v, want ErrInvalidSignature", err)
	}

	// Tampering with response body must fail Content-Digest verification.
	tamperedBody := *resp
	tamperedBody.Body = io.NopCloser(bytes.NewReader([]byte(`{"id":"chk_resp_1","status":"completed"}`)))
	if _, err := VerifyResponse(&tamperedBody, req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrContentDigestMismatch) {
		t.Fatalf("VerifyResponse(tampered body) err = %v, want ErrContentDigestMismatch", err)
	}

	// Expired signature must fail with ErrSignatureExpired.
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if _, err := VerifyResponse(resp, req, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     func() time.Time { return now.Add(10 * time.Minute) },
	}); !errors.Is(err, ErrSignatureExpired) {
		t.Fatalf("VerifyResponse(expired) err = %v, want ErrSignatureExpired", err)
	}
}

func TestSignAndVerifyResponseRequestBoundAndStrictP256(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", nil)
	req.Host = "merchant.example"
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent"`)

	body := []byte(`{"id":"chk_bound","status":"ready_for_complete"}`)
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type": []string{"application/json"},
			"Request-Id":   []string{"req-bound-1"},
		},
		Body: io.NopCloser(bytes.NewReader(body)),
	}

	covered := []string{"@status", "content-digest", "request-id", `"@method";req`, `"@authority";req`, `"@path";req`, `"ucp-agent";req`}
	if err := SignResponse(resp, req, SignOptions{
		KeyID:             "merchant-k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: covered,
	}); err != nil {
		t.Fatalf("SignResponse(request-bound): %v", err)
	}

	res, err := VerifyResponse(resp, req, VerifyOptions{
		PublicKey:          &priv.PublicKey,
		Clock:              clock,
		RequiredComponents: covered,
	})
	if err != nil {
		t.Fatalf("VerifyResponse(request-bound): %v", err)
	}
	if !slices.Contains(res.CoveredComponents, `"@method";req`) {
		t.Fatalf("CoveredComponents = %v, want \"@method\";req", res.CoveredComponents)
	}

	// Missing req when ;req components are covered must fail closed.
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if _, err := VerifyResponse(resp, nil, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("VerifyResponse(nil req for ;req) err = %v, want ErrMissingComponent", err)
	}

	// Mismatched request method must fail cryptographic verification.
	otherReq := httptest.NewRequest(http.MethodGet, "https://merchant.example/ucp/checkout-sessions", nil)
	otherReq.Host = "merchant.example"
	otherReq.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent"`)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if _, err := VerifyResponse(resp, otherReq, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyResponse(mismatched req) err = %v, want ErrInvalidSignature", err)
	}

	// Strict P-256 enforcement: reject Ed25519 and P-384 signers.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if err := SignResponse(&http.Response{StatusCode: 200, Header: make(http.Header)}, req, SignOptions{
		KeyID:  "ed-k1",
		Signer: edPriv,
		Clock:  clock,
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("SignResponse(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := NewResponseSigningMiddleware(SignOptions{
		KeyID:  "ed-k1",
		Signer: edPriv,
		Clock:  clock,
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("NewResponseSigningMiddleware(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Reject disallowed algorithm in Signature-Input.
	badAlgResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Signature-Input": []string{`sig1=("@status");created=1787659200;keyid="k1";alg="ed25519"`},
			"Signature":       []string{`sig1=:AAAA:`},
		},
		Body: io.NopCloser(bytes.NewReader(nil)),
	}
	if _, err := VerifyResponse(badAlgResp, nil, VerifyOptions{
		PublicKey: &priv.PublicKey,
		Clock:     clock,
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("VerifyResponse(alg=ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}
}

func TestResponseSigningMiddleware(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	mw, err := NewResponseSigningMiddleware(SignOptions{
		KeyID:             "mw-k1",
		PrivateKey:        priv,
		Clock:             clock,
		CoveredComponents: []string{"@status", "content-digest", `"@method";req`, `"@authority";req`},
	})
	if err != nil {
		t.Fatalf("NewResponseSigningMiddleware: %v", err)
	}

	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"chk_mw","status":"incomplete"}`))
	}))

	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", nil)
	req.Host = "merchant.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	res, err := VerifyResponse(resp, req, VerifyOptions{
		Resolver: StaticKeyResolver("mw-k1", &priv.PublicKey),
		Clock:    clock,
	})
	if err != nil {
		t.Fatalf("VerifyResponse(middleware): %v", err)
	}
	if res.KeyID != "mw-k1" {
		t.Fatalf("KeyID = %q, want mw-k1", res.KeyID)
	}
}

func TestVerifyAllowMissingContentDigest(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	makePostWithoutDigest := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"hello":"world"}`)))
		req.Host = "merchant.example"
		if err := SignRequest(req, SignOptions{
			KeyID:             "k1",
			PrivateKey:        priv,
			Clock:             clock,
			CoveredComponents: []string{"@method", "@authority", "@path"},
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		req.Header.Del("Content-Digest")
		return req
	}

	// Fail closed by default.
	if _, err := VerifyRequest(makePostWithoutDigest(), VerifyOptions{
		Resolver: StaticKeyResolver("k1", &priv.PublicKey),
		Clock:    clock,
	}); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("default VerifyRequest without Content-Digest err = %v, want ErrMissingComponent", err)
	}

	// Explicit opt-out allows missing Content-Digest on body-bearing request.
	if _, err := VerifyRequest(makePostWithoutDigest(), VerifyOptions{
		Resolver:                  StaticKeyResolver("k1", &priv.PublicKey),
		Clock:                     clock,
		AllowMissingContentDigest: true,
	}); err != nil {
		t.Fatalf("VerifyRequest(AllowMissingContentDigest=true): %v", err)
	}

	// Even with AllowMissingContentDigest=true, a present invalid Content-Digest is still rejected.
	badDigestReq := makePostWithoutDigest()
	badDigestReq.Header.Set("Content-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:")
	if _, err := VerifyRequest(badDigestReq, VerifyOptions{
		Resolver:                  StaticKeyResolver("k1", &priv.PublicKey),
		Clock:                     clock,
		AllowMissingContentDigest: true,
	}); err == nil {
		t.Fatal("expected VerifyRequest to reject tampered Content-Digest header even with AllowMissingContentDigest=true")
	}
}

type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pool *x509.CertPool
}

func makeTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key := generateTestP256Key(t)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(%s): %v", cn, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return testCA{key: key, cert: cert, pool: pool}
}

func (ca testCA) issueLeaf(t *testing.T, serial int64, cn string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key := generateTestP256Key(t)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", cn, err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func runPipeTLSHandshake(ctx context.Context, serverCfg, clientCfg *tls.Config) (uint16, error) {
	srvConn, cliConn := net.Pipe()
	defer func() {
		_ = srvConn.Close()
		_ = cliConn.Close()
	}()

	srvErrCh := make(chan error, 1)
	go func() {
		tlsSrv := tls.Server(srvConn, serverCfg)
		err := tlsSrv.HandshakeContext(ctx)
		_ = srvConn.Close()
		srvErrCh <- err
	}()

	tlsCli := tls.Client(cliConn, clientCfg)
	cliErr := tlsCli.HandshakeContext(ctx)
	ver := tlsCli.ConnectionState().Version
	_ = cliConn.Close()
	srvErr := <-srvErrCh
	if cliErr != nil {
		return ver, cliErr
	}
	return ver, srvErr
}

func TestMTLSTLS13DefaultAndOptDown(t *testing.T) {
	ca := makeTestCA(t, "UCP TLS13 Test CA")
	srvCert := ca.issueLeaf(t, 2, "merchant.example", x509.ExtKeyUsageServerAuth)
	cliCert := ca.issueLeaf(t, 3, "agent.example", x509.ExtKeyUsageClientAuth)

	// Default server config enforces TLS 1.3.
	defaultSrvTLS, err := NewMTLSServerTLSConfig(ca.pool, srvCert)
	if err != nil {
		t.Fatalf("NewMTLSServerTLSConfig: %v", err)
	}
	if defaultSrvTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default server MinVersion = 0x%x, want TLS 1.3 (0x%x)", defaultSrvTLS.MinVersion, tls.VersionTLS13)
	}

	// Default client transport enforces TLS 1.3.
	defaultCliTr, err := NewMTLSTransport(MTLSConfig{
		ClientCert:           cliCert,
		RootCAs:              ca.pool,
		ServerName:           "merchant.example",
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewMTLSTransport: %v", err)
	}
	if defaultCliTr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default client MinVersion = 0x%x, want TLS 1.3 (0x%x)", defaultCliTr.TLSClientConfig.MinVersion, tls.VersionTLS13)
	}

	// Default client <-> default server negotiates TLS 1.3.
	ver, err := runPipeTLSHandshake(t.Context(), defaultSrvTLS, defaultCliTr.TLSClientConfig.Clone())
	if err != nil {
		t.Fatalf("default TLS 1.3 handshake failed: %v", err)
	}
	if ver != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = 0x%x, want TLS 1.3", ver)
	}

	// TLS 1.2-only client MUST fail against default TLS 1.3 server.
	tls12OnlyClient := &tls.Config{
		Certificates: []tls.Certificate{cliCert},
		RootCAs:      ca.pool,
		ServerName:   "merchant.example",
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	if _, err := runPipeTLSHandshake(t.Context(), defaultSrvTLS, tls12OnlyClient.Clone()); err == nil {
		t.Fatal("expected TLS 1.2-only client to fail against default TLS 1.3 server")
	}

	// Server opting down via WithMinTLSVersion(tls.VersionTLS12) accepts TLS 1.2 peer.
	optDownSrvTLS, err := NewMTLSServerTLSConfig(ca.pool, srvCert, WithMinTLSVersion(tls.VersionTLS12))
	if err != nil {
		t.Fatalf("NewMTLSServerTLSConfig(TLS 1.2 opt-down): %v", err)
	}
	ver, err = runPipeTLSHandshake(t.Context(), optDownSrvTLS, tls12OnlyClient.Clone())
	if err != nil {
		t.Fatalf("TLS 1.2 handshake with explicit server opt-down failed: %v", err)
	}
	if ver != tls.VersionTLS12 {
		t.Fatalf("negotiated TLS version = 0x%x, want TLS 1.2", ver)
	}

	// Default TLS 1.3 client MUST fail against TLS 1.2-only server.
	tls12OnlyServer := optDownSrvTLS.Clone()
	tls12OnlyServer.MaxVersion = tls.VersionTLS12
	if _, err := runPipeTLSHandshake(t.Context(), tls12OnlyServer, defaultCliTr.TLSClientConfig.Clone()); err == nil {
		t.Fatal("expected default TLS 1.3 client to fail against TLS 1.2-only server")
	}

	// Client opting down via AllowTLS12 succeeds against TLS 1.2-only server.
	optDownCliTr, err := NewMTLSTransport(MTLSConfig{
		ClientCert:           cliCert,
		RootCAs:              ca.pool,
		ServerName:           "merchant.example",
		AllowTLS12:           true,
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewMTLSTransport(AllowTLS12): %v", err)
	}
	ver, err = runPipeTLSHandshake(t.Context(), tls12OnlyServer, optDownCliTr.TLSClientConfig.Clone())
	if err != nil {
		t.Fatalf("TLS 1.2 handshake with client AllowTLS12 failed: %v", err)
	}
	if ver != tls.VersionTLS12 {
		t.Fatalf("negotiated TLS version = 0x%x, want TLS 1.2", ver)
	}

	// Versions below TLS 1.2 are rejected.
	if _, err := NewMTLSServerTLSConfig(ca.pool, srvCert, WithMinTLSVersion(tls.VersionTLS11)); err == nil {
		t.Fatal("expected NewMTLSServerTLSConfig to reject TLS 1.1")
	}
	if _, err := NewMTLSTransport(MTLSConfig{
		ClientCert:           cliCert,
		RootCAs:              ca.pool,
		MinVersion:           tls.VersionTLS11,
		AllowPrivateNetworks: true,
	}); err == nil {
		t.Fatal("expected NewMTLSTransport to reject TLS 1.1")
	}
}

func TestMTLSLiveCertAndCARotation(t *testing.T) {
	ca1 := makeTestCA(t, "UCP CA v1")
	srvCert1 := ca1.issueLeaf(t, 10, "merchant.example", x509.ExtKeyUsageServerAuth)
	cliCert1 := ca1.issueLeaf(t, 11, "agent.example", x509.ExtKeyUsageClientAuth)

	ca2 := makeTestCA(t, "UCP CA v2")
	srvCert2 := ca2.issueLeaf(t, 20, "merchant.example", x509.ExtKeyUsageServerAuth)
	cliCert2 := ca2.issueLeaf(t, 21, "agent.example", x509.ExtKeyUsageClientAuth)

	var activeClientCAs atomic.Pointer[x509.CertPool]
	var activeServerCert atomic.Pointer[tls.Certificate]
	var activeRootCAs atomic.Pointer[x509.CertPool]
	var activeClientCert atomic.Pointer[tls.Certificate]

	activeClientCAs.Store(ca1.pool)
	activeServerCert.Store(&srvCert1)
	activeRootCAs.Store(ca1.pool)
	activeClientCert.Store(&cliCert1)

	srvTLS, err := NewMTLSServerTLSConfig(
		nil,
		tls.Certificate{},
		WithClientCAsProvider(func() (*x509.CertPool, error) {
			return activeClientCAs.Load(), nil
		}),
		WithServerCertProvider(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeServerCert.Load(), nil
		}),
	)
	if err != nil {
		t.Fatalf("NewMTLSServerTLSConfig(dynamic): %v", err)
	}

	cliTr, err := NewMTLSTransport(MTLSConfig{
		ClientCertProvider: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return activeClientCert.Load(), nil
		},
		RootCAsProvider: func() (*x509.CertPool, error) {
			return activeRootCAs.Load(), nil
		},
		ServerName:           "merchant.example",
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewMTLSTransport(dynamic): %v", err)
	}

	doRequest := func() error {
		srvConn, cliConn := net.Pipe()
		defer func() {
			_ = srvConn.Close()
			_ = cliConn.Close()
		}()
		srvErrCh := make(chan error, 1)
		go func() {
			tlsSrv := tls.Server(srvConn, srvTLS)
			if err := tlsSrv.HandshakeContext(t.Context()); err != nil {
				_ = srvConn.Close()
				srvErrCh <- err
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(tlsSrv))
			if err != nil {
				_ = srvConn.Close()
				srvErrCh <- err
				return
			}
			_ = req.Body.Close()
			_, err = io.WriteString(tlsSrv, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			_ = srvConn.Close()
			srvErrCh <- err
		}()

		tr := cliTr.Clone()
		tr.DialTLSContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			dialedHost, _, err := net.SplitHostPort(addr)
			if err != nil {
				dialedHost = addr
			}
			connCfg := tr.TLSClientConfig.Clone()
			if connCfg.ServerName == "" && net.ParseIP(dialedHost) == nil {
				connCfg.ServerName = dialedHost
			}
			tlsConn := tls.Client(cliConn, connCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			return tlsConn, nil
		}
		client := &http.Client{Transport: tr}
		resp, err := client.Get("https://merchant.example/ucp")
		if err != nil {
			_ = cliConn.Close()
			return errors.Join(err, <-srvErrCh)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = cliConn.Close()
		tr.CloseIdleConnections()
		return <-srvErrCh
	}

	// Generation 1 succeeds.
	if err := doRequest(); err != nil {
		t.Fatalf("mTLS generation 1 failed: %v", err)
	}

	// Rotate server CA + server cert in memory; stale client cert 1 must now fail.
	activeClientCAs.Store(ca2.pool)
	activeServerCert.Store(&srvCert2)
	if err := doRequest(); err == nil {
		t.Fatal("expected stale client cert/root CA to fail after server rotation")
	}

	// Rotate client cert + root CA in memory without reconstructing server or client config.
	activeRootCAs.Store(ca2.pool)
	activeClientCert.Store(&cliCert2)
	if err := doRequest(); err != nil {
		t.Fatalf("mTLS generation 2 after live rotation failed: %v", err)
	}
}

type handlerRoundTripper struct {
	h http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestAgentProfileHandlerDiscoveryAndVerifyRequest(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Reject non-P-256 signing keys eagerly.
	if _, err := NewAgentProfileHandler(AgentProfileConfig{
		Keys: []discovery.SigningKey{{Kty: "OKP", Crv: "Ed25519", Kid: "ed-1", Use: "sig"}},
	}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("NewAgentProfileHandler(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	handler, err := NewAgentProfileHandler(AgentProfileConfig{
		Capabilities: map[string][]discovery.CapabilityEntry{
			"dev.ucp.shopping.checkout": {{
				Version: "2026-08-25",
				Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
			}},
		},
		PublicKeys: map[string]*ecdsa.PublicKey{
			"agent-p256-1": &priv.PublicKey,
		},
		CacheMaxAge: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewAgentProfileHandler: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle(WellKnownAgentProfilePath, handler)

	// Method validation + ETag + 304 Not Modified.
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "https://agent.example"+WellKnownAgentProfilePath, nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /.well-known/ucp-agent status = %d, want 405", postRec.Code)
	}

	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "https://agent.example"+WellKnownAgentProfilePath, nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/ucp-agent status = %d, want 200", getRec.Code)
	}
	etag := getRec.Header().Get("ETag")
	if etag == "" || !strings.Contains(getRec.Header().Get("Cache-Control"), "max-age=600") {
		t.Fatalf("unexpected caching headers: ETag=%q Cache-Control=%q", etag, getRec.Header().Get("Cache-Control"))
	}

	revalReq := httptest.NewRequest(http.MethodGet, "https://agent.example"+WellKnownAgentProfilePath, nil)
	revalReq.Header.Set("If-None-Match", etag)
	revalRec := httptest.NewRecorder()
	mux.ServeHTTP(revalRec, revalReq)
	if revalRec.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match status = %d, want 304", revalRec.Code)
	}

	// Fetch via discovery.Fetcher and verify an inbound signed request using the published JWK.
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(&http.Client{Transport: handlerRoundTripper{h: mux}}),
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithClock(clock),
	)
	profileURL := "https://agent.example" + WellKnownAgentProfilePath
	prof, err := fetcher.FetchProfileURL(t.Context(), profileURL)
	if err != nil {
		t.Fatalf("FetchProfileURL: %v", err)
	}
	if len(prof.Keys) != 1 || prof.Keys[0].Kid != "agent-p256-1" {
		t.Fatalf("fetched Keys = %+v, want agent-p256-1", prof.Keys)
	}

	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"currency":"USD"}`)))
	req.Host = "merchant.example"
	ucpAgent, err := FormatUCPAgent(profileURL)
	if err != nil {
		t.Fatalf("FormatUCPAgent: %v", err)
	}
	req.Header.Set("UCP-Agent", ucpAgent)
	if err := SignRequest(req, SignOptions{
		KeyID:      "agent-p256-1",
		PrivateKey: priv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	verifyRes, err := VerifyRequest(req, VerifyOptions{
		Resolver: ProfileKeyResolver(prof),
		Clock:    clock,
	})
	if err != nil {
		t.Fatalf("VerifyRequest(from /.well-known/ucp-agent): %v", err)
	}
	if verifyRes.KeyID != "agent-p256-1" {
		t.Fatalf("verifyRes.KeyID = %q, want agent-p256-1", verifyRes.KeyID)
	}
}

func TestAgentProfileHandlerTLSServerRoundTrip(t *testing.T) {
	priv := generateTestP256Key(t)
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	handler, err := NewAgentProfileHandler(AgentProfileConfig{
		Capabilities: map[string][]discovery.CapabilityEntry{
			"dev.ucp.shopping.checkout": {{
				Version: "2026-08-25",
				Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
			}},
		},
		PublicKeys: map[string]*ecdsa.PublicKey{
			"tls-agent-k1": &priv.PublicKey,
		},
	})
	if err != nil {
		t.Fatalf("NewAgentProfileHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(WellKnownAgentProfilePath, handler)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(srv.Client()),
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithClock(clock),
	)
	profileURL := srv.URL + WellKnownAgentProfilePath
	prof, err := fetcher.FetchProfileURL(t.Context(), profileURL)
	if err != nil {
		t.Fatalf("FetchProfileURL(TLS): %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"currency":"USD"}`)))
	req.Host = "merchant.example"
	ucpAgent, err := FormatUCPAgent(profileURL)
	if err != nil {
		t.Fatalf("FormatUCPAgent: %v", err)
	}
	req.Header.Set("UCP-Agent", ucpAgent)
	if err := SignRequest(req, SignOptions{
		KeyID:      "tls-agent-k1",
		PrivateKey: priv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if _, err := VerifyRequest(req, VerifyOptions{
		Resolver: ProfileKeyResolver(prof),
		Clock:    clock,
	}); err != nil {
		t.Fatalf("VerifyRequest(TLS /.well-known/ucp-agent): %v", err)
	}
}

func TestJWKToECDSAPublicKeyCacheAndRejectsInvalid(t *testing.T) {
	priv := generateTestP256Key(t)
	validKey, err := ECDSAPublicKeyToJWK("cache-k1", priv.Public().(*ecdsa.PublicKey))
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	pub1, err := JWKToECDSAPublicKey(validKey)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey(1): %v", err)
	}
	pub2, err := JWKToECDSAPublicKey(validKey)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey(2): %v", err)
	}
	if pub1 != pub2 {
		t.Fatal("expected cached *ecdsa.PublicKey pointer on repeat JWKToECDSAPublicKey call")
	}

	// Unsupported kty/crv must fail with ErrUnsupportedAlgorithm.
	if _, err := JWKToECDSAPublicKey(discovery.SigningKey{Kty: "OKP", Crv: "Ed25519", X: validKey.X}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("OKP key err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// Invalid base64url must fail with ErrInvalidSignature and never be cached.
	badB64 := validKey
	badB64.X = "!!!not-base64url!!!"
	for range 2 {
		if _, err := JWKToECDSAPublicKey(badB64); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("bad base64url err = %v, want ErrInvalidSignature", err)
		}
	}

	// Off-curve point (x=0, y=0) must fail with ErrInvalidSignature and never be cached.
	zeros := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	offCurve := discovery.SigningKey{Kty: "EC", Crv: "P-256", Kid: "bad", X: zeros, Y: zeros}
	for range 2 {
		if _, err := JWKToECDSAPublicKey(offCurve); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("off-curve err = %v, want ErrInvalidSignature", err)
		}
	}

	// ProfileKeyResolver single-key and multi-key semantics.
	priv2 := generateTestP256Key(t)
	validKey2, err := ECDSAPublicKeyToJWK("cache-k2", priv2.Public().(*ecdsa.PublicKey))
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(2): %v", err)
	}
	singleRes := ProfileKeyResolver(&discovery.Profile{
		Keys: []discovery.SigningKey{
			{Kty: "EC", Crv: "P-256", Kid: "enc-key", Use: "enc", X: validKey2.X, Y: validKey2.Y},
			validKey,
		},
	})
	if got, err := singleRes(t.Context(), "cache-k1"); err != nil || got != pub1 {
		t.Fatalf("singleRes(cache-k1) = (%v, %v), want cached pub1", got, err)
	}
	if got, err := singleRes(t.Context(), ""); err != nil || got != pub1 {
		t.Fatalf("singleRes(empty) = (%v, %v), want cached pub1", got, err)
	}
	if _, err := singleRes(t.Context(), "unknown"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("singleRes(unknown) err = %v, want ErrKeyNotFound", err)
	}

	multiRes := ProfileKeyResolver(&discovery.Profile{
		Keys: []discovery.SigningKey{validKey, validKey2},
	})
	if got, err := multiRes(t.Context(), "cache-k1"); err != nil || got != pub1 {
		t.Fatalf("multiRes(cache-k1) = (%v, %v), want pub1", got, err)
	}
	if _, err := multiRes(t.Context(), "cache-k2"); err != nil {
		t.Fatalf("multiRes(cache-k2) err = %v", err)
	}
	if _, err := multiRes(t.Context(), ""); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("multiRes(empty) err = %v, want ErrKeyNotFound", err)
	}
}

