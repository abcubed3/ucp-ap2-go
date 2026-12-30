package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSecurityBlockedAddrsAndZones(t *testing.T) {
	for _, raw := range []string{
		"::127.0.0.1",
		"::169.254.169.254",
		"::ffff:0:127.0.0.1",
		"fec0::1",
		"192.88.99.1",
		"2001:2::1",
		"2001:10::1",
		"2001:20::1",
		"3fff::1",
		"5f00::1",
		"fe80::1%eth0",
		"2606:4700:4700::1111%eth0",
	} {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if !IsBlockedAddr(addr) {
			t.Errorf("IsBlockedAddr(%q) = false, want true", raw)
		}
	}

	if _, err := NormalizeHostASCII("2606:4700:4700::1111%eth0"); err == nil {
		t.Fatal("NormalizeHostASCII accepted IPv6 zone ID")
	}
	if _, err := ValidateURLWithOptions("https://example.com:99999/ucp", URLValidationOptions{}); err == nil {
		t.Fatal("ValidateURLWithOptions accepted out-of-range port")
	}
	if _, err := ValidateURLWithOptions("https://example.com:0/ucp", URLValidationOptions{}); err == nil {
		t.Fatal("ValidateURLWithOptions accepted port 0")
	}
}

func TestSecurityDefaultTransportCloneSSRF(t *testing.T) {
	clonedTr := http.DefaultTransport.(*http.Transport).Clone()
	if !isDefaultTransportDialContext(clonedTr) {
		t.Fatal("expected cloned http.DefaultTransport to be recognized as default dial context")
	}
	f := NewFetcher(WithHTTPClient(&http.Client{Transport: clonedTr}))
	if _, err := f.client.Get("https://127.0.0.1:1/.well-known/ucp"); err == nil {
		t.Fatal("expected SSRF block on cloned http.DefaultTransport")
	}
}

type wrappingRT struct {
	base http.RoundTripper
}

func (w wrappingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	return w.base.RoundTrip(req)
}

func TestSecurityCustomDialerAndWrappedRoundTripperSSRF(t *testing.T) {
	// 1. Custom DialContext dialing literal blocked IPs must fail with ErrSSRFBlocked.
	customTr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	fDial := NewFetcher(WithHTTPClient(&http.Client{Transport: customTr}))
	for _, target := range []string{
		"https://127.0.0.1:1/.well-known/ucp",
		"https://10.0.0.1:443/.well-known/ucp",
		"https://169.254.169.254/latest/meta-data/",
	} {
		if _, err := fDial.client.Get(target); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("custom DialContext GET %s err = %v, want ErrSSRFBlocked", target, err)
		}
	}

	// 2. Wrapped non-*http.Transport RoundTripper must block literal private/loopback IPs and localhost.
	fWrap := NewFetcher(WithHTTPClient(&http.Client{Transport: wrappingRT{base: http.DefaultTransport}}))
	for _, target := range []string{
		"https://127.0.0.1:1/.well-known/ucp",
		"https://169.254.169.254/latest/meta-data/",
		"https://localhost:1/.well-known/ucp",
	} {
		if _, err := fWrap.client.Get(target); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("wrapped RoundTripper GET %s err = %v, want ErrSSRFBlocked", target, err)
		}
	}
}

// withStubDefaultDNS starts an in-process UDP DNS server answering A/AAAA
// queries for hosts and temporarily points net.DefaultResolver at it.
func withStubDefaultDNS(t *testing.T, hosts map[string][]netip.Addr) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(udp): %v", err)
	}
	dnsAddr := pc.LocalAddr().String()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			if resp := buildStubDNSResponse(buf[:n], hosts); resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", dnsAddr)
		},
	}
	orig := net.DefaultResolver
	net.DefaultResolver = resolver
	t.Cleanup(func() {
		net.DefaultResolver = orig
		_ = pc.Close()
	})
	return resolver
}

func buildStubDNSResponse(req []byte, hosts map[string][]netip.Addr) []byte {
	if len(req) < 12 {
		return nil
	}
	idx := 12
	var labels []string
	for idx < len(req) {
		l := int(req[idx])
		idx++
		if l == 0 {
			break
		}
		if idx+l > len(req) {
			return nil
		}
		labels = append(labels, strings.ToLower(string(req[idx:idx+l])))
		idx += l
	}
	if idx+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[idx : idx+2])
	qend := idx + 4
	qname := strings.Join(labels, ".")

	addrs, found := hosts[qname]
	var answers [][]byte
	if found {
		for _, a := range addrs {
			a = a.Unmap()
			switch {
			case qtype == 1 && a.Is4():
				b := a.As4()
				rec := []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04}
				rec = append(rec, b[:]...)
				answers = append(answers, rec)
			case qtype == 28 && a.Is6():
				b := a.As16()
				rec := []byte{0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10}
				rec = append(rec, b[:]...)
				answers = append(answers, rec)
			}
		}
	}

	resp := make([]byte, 12, 12+(qend-12)+len(answers)*32)
	copy(resp[0:2], req[0:2])
	if !found {
		resp[2], resp[3] = 0x81, 0x83 // NXDOMAIN
	} else {
		resp[2], resp[3] = 0x81, 0x80 // NOERROR
	}
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))
	resp = append(resp, req[12:qend]...)
	for _, ans := range answers {
		resp = append(resp, ans...)
	}
	return resp
}

func newSelfSignedTLSServer(t *testing.T, dnsName string, handler http.Handler) (port string, clientTLS *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	_, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return p, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}
}

type rewrappableRT struct {
	base http.RoundTripper
	hits *atomic.Int32
}

func (r *rewrappableRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.hits != nil {
		r.hits.Add(1)
	}
	return r.base.RoundTrip(req)
}

func (r *rewrappableRT) Unwrap() http.RoundTripper {
	return r.base
}

func (r *rewrappableRT) WithBase(base http.RoundTripper) http.RoundTripper {
	return &rewrappableRT{base: base, hits: r.hits}
}

func TestSecurityPreDialSSRFCustomTransportsAndDialers(t *testing.T) {
	resolver := withStubDefaultDNS(t, map[string][]netip.Addr{
		"internal.test": {netip.MustParseAddr("127.0.0.1")},
		"private.test":  {netip.MustParseAddr("10.0.0.5")},
		"mixed.test":    {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")},
	})
	localDialer := &net.Dialer{
		Timeout:  2 * time.Second,
		Resolver: resolver,
	}

	var httpsHits atomic.Int32
	httpsPort, tlsCfg := newSelfSignedTLSServer(t, "internal.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpsHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{}`)
	}))

	// Raw TCP listener to verify 0 TCP handshakes occur on blocked DialContext targets.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()
	var tcpAccepts atomic.Int32
	go func() {
		for {
			c, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}
			tcpAccepts.Add(1)
			_ = c.Close()
		}
	}()
	_, tcpPort, err := net.SplitHostPort(tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(tcpLn): %v", err)
	}

	ctx := t.Context()

	// Case 1: Custom opaque RoundTripper wrapper resolving hostname to 127.0.0.1.
	rtClient := &http.Client{
		Transport: wrappingRT{
			base: &http.Transport{
				DialContext:     localDialer.DialContext,
				TLSClientConfig: tlsCfg,
			},
		},
	}
	_, err1 := NewFetcher(WithHTTPClient(rtClient)).FetchProfileURL(ctx, "https://internal.test:"+httpsPort+"/profile.json")
	if !errors.Is(err1, ErrSSRFBlocked) {
		t.Fatalf("Case 1 (custom RoundTripper) err = %v, want ErrSSRFBlocked", err1)
	}
	if got := httpsHits.Load(); got != 0 {
		t.Fatalf("Case 1 (custom RoundTripper) httpsHits = %d, want 0", got)
	}

	// Case 1b: Mixed DNS response (public + loopback) must also be rejected before RoundTrip.
	_, errMixed := NewFetcher(WithHTTPClient(rtClient)).FetchProfileURL(ctx, "https://mixed.test:"+httpsPort+"/profile.json")
	if !errors.Is(errMixed, ErrSSRFBlocked) {
		t.Fatalf("Case 1b (mixed DNS RoundTripper) err = %v, want ErrSSRFBlocked", errMixed)
	}
	if got := httpsHits.Load(); got != 0 {
		t.Fatalf("Case 1b (mixed DNS RoundTripper) httpsHits = %d, want 0", got)
	}

	// Case 2: Custom DialTLSContext returning *tls.Conn.
	tlsClient := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				return tls.DialWithDialer(localDialer, netw, addr, tlsCfg)
			},
		},
	}
	_, err2 := NewFetcher(WithHTTPClient(tlsClient)).FetchProfileURL(ctx, "https://internal.test:"+httpsPort+"/profile.json")
	if !errors.Is(err2, ErrSSRFBlocked) {
		t.Fatalf("Case 2 (custom DialTLSContext) err = %v, want ErrSSRFBlocked", err2)
	}
	if got := httpsHits.Load(); got != 0 {
		t.Fatalf("Case 2 (custom DialTLSContext) httpsHits = %d, want 0", got)
	}

	// Case 3: Custom DialContext closure must reject before TCP handshake (0 Accepts).
	dialClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				return localDialer.DialContext(ctx, netw, addr)
			},
			TLSClientConfig: tlsCfg,
		},
	}
	_, err3 := NewFetcher(WithHTTPClient(dialClient)).FetchProfileURL(ctx, "https://internal.test:"+tcpPort+"/profile.json")
	if !errors.Is(err3, ErrSSRFBlocked) {
		t.Fatalf("Case 3 (custom DialContext) err = %v, want ErrSSRFBlocked", err3)
	}
	if got := tcpAccepts.Load(); got != 0 {
		t.Fatalf("Case 3 (custom DialContext) tcpAccepts = %d, want 0", got)
	}

	// Case 4: Re-wrappable RoundTripper unwraps and hardens the underlying *http.Transport dialer without mutating the original.
	origBase := &http.Transport{}
	var wrapperHits atomic.Int32
	rw := &rewrappableRT{base: origBase, hits: &wrapperHits}
	hardened := HardenHTTPClient(&http.Client{Transport: rw}, false, false, 0, 0)
	if origBase.DialContext != nil {
		t.Fatal("HardenHTTPClient mutated caller's original *http.Transport")
	}
	guarded, ok := hardened.Transport.(*ssrfGuardedRoundTripper)
	if !ok {
		t.Fatalf("hardened.Transport type = %T, want *ssrfGuardedRoundTripper", hardened.Transport)
	}
	rewrapped, ok := guarded.Unwrap().(*rewrappableRT)
	if !ok {
		t.Fatalf("guarded.Unwrap() type = %T, want *rewrappableRT", guarded.Unwrap())
	}
	innerTr, ok := rewrapped.Unwrap().(*http.Transport)
	if !ok || innerTr.DialContext == nil {
		t.Fatalf("rewrapped inner transport = %T (DialContext=%v), want hardened *http.Transport", rewrapped.Unwrap(), innerTr != nil && innerTr.DialContext != nil)
	}
	if _, dialErr := innerTr.DialContext(ctx, "tcp", "127.0.0.1:1"); !errors.Is(dialErr, ErrSSRFBlocked) {
		t.Fatalf("rewrapped inner DialContext(127.0.0.1) err = %v, want ErrSSRFBlocked", dialErr)
	}
	if _, reqErr := hardened.Get("https://private.test:443/profile.json"); !errors.Is(reqErr, ErrSSRFBlocked) {
		t.Fatalf("rewrapped hardened.Get(private.test) err = %v, want ErrSSRFBlocked", reqErr)
	}
	if got := wrapperHits.Load(); got != 0 {
		t.Fatalf("rewrapped middleware invoked %d times on blocked host, want 0", got)
	}
}

func TestSecurityPostConnectTLSConnAndPipeExemption(t *testing.T) {
	// Stub public.test to a public IP so pre-dial check passes, then have the
	// custom DialTLSContext return a *tls.Conn actually connected to 127.0.0.1
	// (simulating DNS rebinding or a custom resolver inside orig).
	withStubDefaultDNS(t, map[string][]netip.Addr{
		"rebind.test": {netip.MustParseAddr("93.184.216.34")},
	})

	httpsPort, tlsCfg := newSelfSignedTLSServer(t, "rebind.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	dialTLS := wrapDialContextSSRF(func(_ context.Context, netw, _ string) (net.Conn, error) {
		cfg := tlsCfg.Clone()
		cfg.ServerName = "rebind.test"
		return tls.Dial(netw, "127.0.0.1:"+httpsPort, cfg)
	}, false, false)

	conn, err := dialTLS(t.Context(), "tcp", "rebind.test:"+httpsPort)
	if !errors.Is(err, ErrSSRFBlocked) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("post-connect *tls.Conn check err = %v, want ErrSSRFBlocked", err)
	}

	// Genuine in-memory net.Pipe connections (non-IP RemoteAddr) must remain exempted.
	dialPipe := wrapDialContextSSRF(func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = c2.Close()
		})
		return c1, nil
	}, false, true)

	pipeConn, pipeErr := dialPipe(t.Context(), "tcp", "rebind.test:443")
	if pipeErr != nil {
		t.Fatalf("in-memory net.Pipe dial err = %v, want nil", pipeErr)
	}
	if pipeConn == nil {
		t.Fatal("in-memory net.Pipe dial returned nil conn")
	}
}

func TestSecurityPinnedIPAndTLSSNIPreservation(t *testing.T) {
	resolver := withStubDefaultDNS(t, map[string][]netip.Addr{
		"loopback.test": {netip.MustParseAddr("127.0.0.1")},
		"private.test":  {netip.MustParseAddr("10.0.0.5")},
	})
	localDialer := &net.Dialer{
		Timeout:  2 * time.Second,
		Resolver: resolver,
	}

	// Certificate is valid ONLY for DNS:loopback.test (not IP 127.0.0.1), and
	// client tlsCfg leaves ServerName empty so TLS verification requires SNI.
	httpsPort, tlsCfg := newSelfSignedTLSServer(t, "loopback.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `ok`)
	}))

	// 1. Custom DialContext pins resolved IP literal (127.0.0.1:<port>) while http.Transport preserves TLS SNI.
	var dialedAddr string
	dialClient := HardenHTTPClient(&http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				dialedAddr = addr
				return localDialer.DialContext(ctx, netw, addr)
			},
			TLSClientConfig: tlsCfg,
		},
	}, false, true, 0, 0)

	resp, err := dialClient.Get("https://loopback.test:" + httpsPort + "/ok")
	if err != nil {
		t.Fatalf("DialContext with allowLoopback + SNI failed: %v", err)
	}
	_ = resp.Body.Close()
	if dialedAddr != "127.0.0.1:"+httpsPort {
		t.Fatalf("DialContext received addr = %q, want pinned IP %q", dialedAddr, "127.0.0.1:"+httpsPort)
	}
	// Private RFC 1918 remains blocked even with allowLoopback=true.
	if _, privErr := dialClient.Get("https://private.test:443/ok"); !errors.Is(privErr, ErrSSRFBlocked) {
		t.Fatalf("DialContext(private.test with allowLoopback) err = %v, want ErrSSRFBlocked", privErr)
	}

	// 2. Custom DialTLSContext preserves TLS SNI (ServerName) verification against DNS:loopback.test.
	tlsClient := HardenHTTPClient(&http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				return tls.DialWithDialer(localDialer, netw, addr, tlsCfg)
			},
		},
	}, false, true, 0, 0)

	resp2, err2 := tlsClient.Get("https://loopback.test:" + httpsPort + "/ok")
	if err2 != nil {
		t.Fatalf("DialTLSContext with allowLoopback + SNI failed: %v", err2)
	}
	_ = resp2.Body.Close()
	if _, privErr := tlsClient.Get("https://private.test:443/ok"); !errors.Is(privErr, ErrSSRFBlocked) {
		t.Fatalf("DialTLSContext(private.test with allowLoopback) err = %v, want ErrSSRFBlocked", privErr)
	}
}
