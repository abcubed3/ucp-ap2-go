package pii

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxRequestIDLength bounds accepted Request-Id header values to prevent
// unbounded cardinality and header/log abuse.
const MaxRequestIDLength = 128

const (
	maxTelemetryURLLen     = 512
	maxSanitizedMessageLen = 2048
)

var (
	authHeaderPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic|DPoP|Token|ApiKey)\s+\S+`)
	jwtPattern        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}(?:~[A-Za-z0-9_~.-]*)?\b`)
	urlUserinfoRegexp = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/]+@`)
	emailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phonePattern      = regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)|\d{1,4})(?:[\s.-]?\d{2,4}){2,4}|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}|\b\d{10})\b`)
	ipv4Pattern       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern       = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})`)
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

func stripControlChars(s string) string {
	hasCtrl := false
	for i := range len(s) {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			hasCtrl = true
			break
		}
	}
	if !hasCtrl {
		return s
	}
	out := make([]byte, len(s))
	for i := range len(s) {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			out[i] = ' '
		} else {
			out[i] = b
		}
	}
	return string(out)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	out := s[:cut]
	// Trim any partial "[REDACTED" marker straddling the truncation boundary.
	if idx := strings.LastIndexByte(out, '['); idx >= 0 {
		rem := out[idx:]
		if len(rem) < len("[REDACTED]") && "[REDACTED]"[:len(rem)] == rem {
			out = strings.TrimRight(out[:idx], " ")
		}
	}
	return out
}

// SanitizeMessage redacts common buyer PII and credential patterns (Bearer/
// Basic/DPoP/Token/ApiKey headers, raw JWT/SD-JWTs, emails, phone numbers,
// Luhn-valid payment card numbers, URL userinfo credentials, access codes, and
// IP addresses), strips ASCII control characters, and caps output length.
func SanitizeMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	// Single-pass scan to skip regexes on clean messages (zero allocs).
	var (
		hasCtrl  bool
		hasDigit bool
		hasAt    bool
		hasColon bool
		hasHash  bool
		hasDot   bool
		hasSpace bool
	)
	for i := range len(s) {
		b := s[i]
		switch {
		case b < 0x20 || b == 0x7f:
			hasCtrl = true
		case b >= '0' && b <= '9':
			hasDigit = true
		case b == '@':
			hasAt = true
		case b == ':':
			hasColon = true
		case b == '#':
			hasHash = true
		case b == '.':
			hasDot = true
		case b == ' ':
			hasSpace = true
		}
	}

	if hasCtrl {
		s = stripControlChars(s)
	}
	if len(s) > maxSanitizedMessageLen {
		s = truncateUTF8(s, maxSanitizedMessageLen)
	}
	if !hasDigit && !hasAt && !hasColon && !hasHash && !hasDot && !hasSpace {
		return s
	}

	if hasSpace {
		s = authHeaderPattern.ReplaceAllString(s, "$1 [REDACTED]")
	}
	if hasDot && strings.Contains(s, "eyJ") {
		s = jwtPattern.ReplaceAllString(s, "[REDACTED]")
	}
	if hasAt && hasColon {
		s = urlUserinfoRegexp.ReplaceAllString(s, "${1}[REDACTED]@")
	}
	if hasAt && hasDot {
		s = emailPattern.ReplaceAllString(s, "[REDACTED]")
	}
	if hasDigit {
		s = RedactPANs(s)
		if len(s) >= 10 {
			s = phonePattern.ReplaceAllString(s, "[REDACTED]")
		}
	}
	if (hasDigit || hasHash) && hasSpace {
		s = accessCodePattern.ReplaceAllString(s, "${1}[REDACTED]")
		if hasHash {
			s = accessHashPattern.ReplaceAllString(s, "${1}[REDACTED]")
		}
	}
	// Run IPv6 before IPv4 so IPv4-mapped IPv6 addresses (e.g. ::ffff:192.0.2.1)
	// are redacted as a single token.
	if hasColon {
		s = ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
			if m == "::" || strings.Count(m, ":") < 2 {
				return m
			}
			if addr, err := netip.ParseAddr(m); err == nil && addr.Is6() {
				return "[REDACTED]"
			}
			return m
		})
	}
	if hasDigit && hasDot {
		s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
			if addr, err := netip.ParseAddr(m); err == nil && addr.Is4() {
				return "[REDACTED]"
			}
			return m
		})
	}
	if len(s) > maxSanitizedMessageLen {
		s = truncateUTF8(s, maxSanitizedMessageLen)
	}
	return s
}

// ScrubURL strips userinfo, query parameters, and fragments from a URL string,
// removes control characters, and truncates it on a UTF-8 boundary to 512 bytes
// for safe telemetry logging.
func ScrubURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = stripControlChars(raw)
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		u.RawFragment = ""
		out := u.String()
		return truncateUTF8(out, maxTelemetryURLLen)
	}
	// Strip query/fragment before falling back to SanitizeMessage on malformed URLs.
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	out := SanitizeMessage(raw)
	return truncateUTF8(out, maxTelemetryURLLen)
}
