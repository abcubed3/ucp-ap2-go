package pii

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// MaxRequestIDLength bounds accepted Request-Id header values to prevent
// unbounded cardinality and header/log abuse.
const MaxRequestIDLength = 128

const maxTelemetryURLLen = 512

var (
	authHeaderPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
	emailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phonePattern      = regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}|\b\d{10})\b`)
	ipv4Pattern       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern       = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`)
	urlUserinfoRegexp = regexp.MustCompile(`https?://[^/\s@]+@`)
	accessCodePattern = regexp.MustCompile(`(?i)\b((?:gate|door|entry|access|buzzer|building|keypad|lockbox)\s+(?:code|pin|number)(?:\s+is)?\s*[:=#]?\s*)(?:#?[0-9*#][0-9A-Za-z*#-]{1,11})`)
	accessHashPattern = regexp.MustCompile(`(?i)\b((?:gate|door|entry|access|buzzer|building|keypad|lockbox)\s*)#[0-9*#]{2,12}`)
)

// ValidateRequestID reports whether id is a non-empty ASCII token composed
// strictly of [A-Za-z0-9._-] with length <= [MaxRequestIDLength].
func ValidateRequestID(id string) bool {
	if len(id) == 0 || len(id) > MaxRequestIDLength {
		return false
	}
	for i := range len(id) {
		b := id[i]
		if (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' {
			continue
		}
		return false
	}
	return true
}

// SanitizeRequestID returns id if it satisfies [ValidateRequestID], or "" otherwise.
func SanitizeRequestID(id string) string {
	if !ValidateRequestID(id) {
		return ""
	}
	return id
}

// SanitizeMessage redacts common buyer PII and credential patterns (Bearer/Basic
// tokens, emails, phone numbers, Luhn-valid payment card numbers, URL userinfo
// credentials, access codes, and IP addresses) from s.
func SanitizeMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = authHeaderPattern.ReplaceAllString(s, "$1 [REDACTED]")
	s = urlUserinfoRegexp.ReplaceAllString(s, "https://[REDACTED]@")
	s = emailPattern.ReplaceAllString(s, "[REDACTED]")
	s = RedactPANs(s)
	s = phonePattern.ReplaceAllString(s, "[REDACTED]")
	s = accessCodePattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = accessHashPattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
		if addr, err := netip.ParseAddr(m); err == nil && addr.Is4() {
			return "[REDACTED]"
		}
		return m
	})
	s = ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
		if m == "::" || strings.Count(m, ":") < 2 {
			return m
		}
		if addr, err := netip.ParseAddr(m); err == nil && addr.Is6() {
			return "[REDACTED]"
		}
		return m
	})
	return s
}

// ScrubURL strips userinfo, query parameters, and fragments from a URL string
// and truncates it to 512 bytes for safe telemetry logging.
func ScrubURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		out := u.String()
		if len(out) > maxTelemetryURLLen {
			return out[:maxTelemetryURLLen]
		}
		return out
	}
	out := SanitizeMessage(raw)
	if len(out) > maxTelemetryURLLen {
		return out[:maxTelemetryURLLen]
	}
	return out
}
