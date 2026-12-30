package identity

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"ucp.abcubed3.dev/discovery"
)

func TestSecurityIssuerPathTraversalBlocked(t *testing.T) {
	for _, bad := range []string{
		"https://target.example/a/../../../api/echo",
		"https://target.example/%2e%2e/api",
		"https://target.example/a/%2f/b",
		"https://target.example/a//b",
		"https://target.example/a\\b",
	} {
		if _, err := MetadataURLWithOptions(bad, discovery.URLValidationOptions{}); err == nil {
			t.Errorf("MetadataURLWithOptions(%q) = nil, want error", bad)
		}
	}
}

func TestSecurityScrubSecretsURLEncodedAndMultiAt(t *testing.T) {
	secret := "s3cr3t/val+1="
	got := ScrubSecrets("err "+strings.ReplaceAll(secret, "/", "%2F")+" https://u:p@ss@host.example", secret)
	if strings.Contains(got, "ss@") || strings.Contains(got, secret) {
		t.Fatalf("ScrubSecrets leaked secret/userinfo: %q", got)
	}
	cloned := http.DefaultTransport.(*http.Transport).Clone()
	c := buildSafeHTTPClient(&http.Client{Transport: cloned}, false, false)
	if _, err := c.Get("https://127.0.0.1:1/"); !errors.Is(err, discovery.ErrSSRFBlocked) {
		t.Fatalf("expected SSRF block on cloned http.DefaultTransport, got %v", err)
	}
}
