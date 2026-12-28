package discovery

import (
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
