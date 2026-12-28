package permalink

import (
	"testing"
)

func TestSecuritySubdomainLocalhostBlocked(t *testing.T) {
	if _, err := validatePermalinkURL("https://admin.localhost/cart", options{}); err == nil {
		t.Fatal("expected *.localhost to be blocked")
	}
	if _, err := validatePermalinkURL("https://localhost/cart", options{}); err == nil {
		t.Fatal("expected localhost to be blocked")
	}
}
