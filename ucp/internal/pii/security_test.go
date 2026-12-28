package pii

import (
	"strings"
	"testing"
)

func TestContainsAndRedactPANSecurityCases(t *testing.T) {
	mustCatch := []string{
		"4111111111111111",
		"4111 1111 1111 1111",
		"4111-1111-1111-1111",
		"4111.1111.1111.1111",
		"4111_1111_1111_1111",
		"4111  1111  1111  1111",
		"4111\u00a01111\u00a01111\u00a01111",
		"4111\u20131111\u20131111\u20131111",
		"card_4111111111111111",
		"pan4111111111111111",
		"4111111111111111usd",
		"Order 1234 4111 1111 1111 1111 declined",
	}
	for _, tc := range mustCatch {
		if !ContainsRawPAN(tc) {
			t.Errorf("ContainsRawPAN(%q) = false, want true", tc)
		}
		redacted := RedactPANs(tc)
		if strings.Contains(redacted, "4111") {
			t.Errorf("RedactPANs(%q) = %q, still leaks PAN digits", tc, redacted)
		}
	}

	mustAllow := []string{
		"",
		"order_1234567890",
		"550e8400-e29b-41d4-a716-446655440000",
		"12345678-1234-1234-1234-123456789012",
		"ab4111111111111111cd",
		"tok_abc123def456",
		"item out of stock",
	}
	for _, tc := range mustAllow {
		if ContainsRawPAN(tc) {
			t.Errorf("ContainsRawPAN(%q) = true, want false", tc)
		}
		if got := RedactPANs(tc); got != tc {
			t.Errorf("RedactPANs(%q) = %q, want unchanged", tc, got)
		}
	}
}

func TestSanitizeMessageSecurityCases(t *testing.T) {
	t.Run("control_chars_and_crlf", func(t *testing.T) {
		got := SanitizeMessage("bad\r\nlevel=INFO msg=forged\x00\x1b[31m")
		if strings.ContainsAny(got, "\r\n\x00\x1b") {
			t.Fatalf("control chars remained: %q", got)
		}
	})

	t.Run("bare_jwt_and_auth_schemes", func(t *testing.T) {
		jwt := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEifQ.abcdefghijklmnopqrstuvwxyz123456"
		got := SanitizeMessage("rejected token " + jwt + " DPoP dpop_secret Token tok_secret ApiKey key_secret")
		for _, leak := range []string{jwt, "dpop_secret", "tok_secret", "key_secret"} {
			if strings.Contains(got, leak) {
				t.Fatalf("SanitizeMessage leaked %q in %q", leak, got)
			}
		}
	})

	t.Run("url_userinfo_multi_scheme_and_at_in_password", func(t *testing.T) {
		got := SanitizeMessage("connect postgres://admin:p@ssw0rd@db.internal:5432/app and HTTPS://user:pw@api.example")
		for _, leak := range []string{"admin", "p@ssw0rd", "ssw0rd", "user:pw"} {
			if strings.Contains(got, leak) {
				t.Fatalf("SanitizeMessage leaked %q in %q", leak, got)
			}
		}
	})

	t.Run("ipv4_mapped_ipv6_and_e164_phone", func(t *testing.T) {
		got := SanitizeMessage("from ::ffff:192.0.2.1 call +44 20 7946 0958")
		for _, leak := range []string{"192.0.2.1", "::ffff", "7946"} {
			if strings.Contains(got, leak) {
				t.Fatalf("SanitizeMessage leaked %q in %q", leak, got)
			}
		}
	})

	t.Run("length_cap_and_partial_marker", func(t *testing.T) {
		long := strings.Repeat("a", maxSanitizedMessageLen+500)
		got := SanitizeMessage(long)
		if len(got) > maxSanitizedMessageLen {
			t.Fatalf("len(SanitizeMessage) = %d, want <= %d", len(got), maxSanitizedMessageLen)
		}
	})
}

func TestScrubURLSecurityCases(t *testing.T) {
	got := ScrubURL("not a valid url://user:secret@host/path?access_token=abc#frag")
	for _, leak := range []string{"access_token=abc", "#frag", "secret"} {
		if strings.Contains(got, leak) {
			t.Fatalf("ScrubURL leaked %q in %q", leak, got)
		}
	}
	unicodeURL := "https://example.com/" + strings.Repeat("é", 400)
	trunc := ScrubURL(unicodeURL)
	if len(trunc) > maxTelemetryURLLen {
		t.Fatalf("len(ScrubURL) = %d, want <= %d", len(trunc), maxTelemetryURLLen)
	}
}
