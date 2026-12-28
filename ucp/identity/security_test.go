package identity

import (
	"net/http"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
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
	if !isDefaultTransportDialContext(cloned) {
		t.Fatal("expected cloned http.DefaultTransport to be recognized")
	}
}
