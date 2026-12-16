// Package pii provides shared, low-false-positive payment card PAN detection
// and redaction utilities reused by UCP transport sanitization and payment
// tokenization guardrails.
package pii

import "regexp"

// PANPattern matches 13-19 digit candidate card PAN sequences optionally
// separated by single spaces or hyphens at word boundaries.
var PANPattern = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)

// PassesLuhn reports whether the ASCII digits in s form a 13-19 digit sequence
// satisfying the ISO/IEC 7812 Luhn checksum.
func PassesLuhn(s string) bool {
	var digits [19]int
	n := 0
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			if n >= len(digits) {
				return false
			}
			digits[n] = int(c - '0')
			n++
		}
	}
	if n < 13 || n > 19 {
		return false
	}
	sum := 0
	dbl := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if dbl {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		dbl = !dbl
	}
	return sum%10 == 0
}

// ContainsRawPAN reports whether s contains any 13-19 digit Luhn-valid payment
// card PAN sequence. Non-card identifiers such as UUIDs, base64 tokens, and
// non-Luhn numeric IDs return false.
func ContainsRawPAN(s string) bool {
	if len(s) < 13 {
		return false
	}
	for _, m := range PANPattern.FindAllString(s, -1) {
		if PassesLuhn(m) {
			return true
		}
	}
	return false
}

// RedactPANs replaces every 13-19 digit Luhn-valid payment card PAN in s with
// "[REDACTED]".
func RedactPANs(s string) string {
	if len(s) < 13 {
		return s
	}
	return PANPattern.ReplaceAllStringFunc(s, func(m string) string {
		if PassesLuhn(m) {
			return "[REDACTED]"
		}
		return m
	})
}
