package discovery

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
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
