// Package pii provides shared, low-false-positive payment card PAN detection
// and redaction utilities reused by UCP transport sanitization and payment
// tokenization guardrails.
package pii

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// PANPattern matches 13-19 digit candidate card PAN sequences optionally
// separated by single spaces or hyphens at word boundaries.
//
// Deprecated for internal scanning: [ContainsRawPAN] and [RedactPANs] use a
// linear digit-group sliding-window scanner that also catches underscore/dot/
// Unicode-dash separators and overlapping group-aligned PANs.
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
	return passesLuhnDigits(digits[:n])
}

func passesLuhnDigits(digits []int) bool {
	n := len(digits)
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

type digitGroup struct {
	start int // byte offset of first digit
	end   int // byte offset right after last digit
	sepOK bool
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isHexLetter(b byte) bool {
	return (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// isSepRune reports whether r is a recognized PAN digit-group separator.
func isSepRune(r rune) bool {
	switch r {
	case ' ', '-', '.', '_', '/', '\t', '\u00A0':
		return true
	default:
		return r >= '\u2010' && r <= '\u2015'
	}
}

// decodeSeparatorSpan checks whether s[from:to] consists of 1 or 2 valid
// separator runes.
func decodeSeparatorSpan(s string, from, to int) bool {
	if from >= to {
		return false
	}
	count := 0
	pos := from
	for pos < to {
		r, size := utf8.DecodeRuneInString(s[pos:to])
		if r == utf8.RuneError && size == 1 {
			return false
		}
		if !isSepRune(r) {
			return false
		}
		count++
		if count > 2 {
			return false
		}
		pos += size
	}
	return count > 0
}

// isUUIDSpan reports whether groups[i:j] looks like a standard 8-4-4-4-12
// hyphenated hex UUID (even if some hex segments happen to be all digits).
func isUUIDAt(s string, start int) bool {
	// Standard UUID length is 36: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	if start < 0 || start+36 > len(s) {
		return false
	}
	for k := range 36 {
		c := s[start+k]
		switch k {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !isASCIIDigit(c) && !isHexLetter(c) {
				return false
			}
		}
	}
	if start > 0 && (isASCIIDigit(s[start-1]) || isHexLetter(s[start-1])) {
		return false
	}
	if start+36 < len(s) && (isASCIIDigit(s[start+36]) || isHexLetter(s[start+36])) {
		return false
	}
	return true
}

func insideUUID(s string, pos, end int) bool {
	// A UUID spans 36 bytes; check if any hyphenated 36-byte UUID overlaps [pos, end).
	lo := max(0, end-36)
	hi := min(pos, len(s)-36)
	for i := lo; i <= hi; i++ {
		if isUUIDAt(s, i) {
			return true
		}
	}
	return false
}

// isHexTokenBound reports whether a digit span [start, end) is directly glued
// to hex letters (e.g. inside a SHA-256 hex digest or base64/UUID chunk) rather
// than being a standalone/prefixed PAN like "card_4111111111111111" or "pan4111...".
func isHexTokenBound(s string, start, end int) bool {
	leftHex := start > 0 && isHexLetter(s[start-1])
	rightHex := end < len(s) && isHexLetter(s[end])
	if leftHex && rightHex {
		return true
	}
	return false
}

// findNextPANMatch scans s starting at byte offset from and returns the byte
// span [matchStart, matchEnd) of the earliest 13-19 digit Luhn-valid PAN.
// It uses a sliding window over digit groups so prefixes like
// "1234 4111 1111 1111 1111" still detect "4111 1111 1111 1111".
func findNextPANMatch(s string, from int) (int, int, bool) {
	n := len(s)
	var groups []digitGroup
	var groupBuf [16]digitGroup
	groups = groupBuf[:0]

	pos := from
	for pos < n {
		// Skip until next ASCII digit.
		for pos < n && !isASCIIDigit(s[pos]) {
			pos++
		}
		if pos >= n {
			break
		}
		// Collect a run of contiguous separator-connected digit groups.
		groups = groups[:0]
		for {
			gStart := pos
			for pos < n && isASCIIDigit(s[pos]) {
				pos++
			}
			gEnd := pos
			groups = append(groups, digitGroup{start: gStart, end: gEnd})

			// Peek ahead for 1-2 separator runes followed by another digit.
			sepStart := pos
			sepEnd := pos
			sepCount := 0
			for sepEnd < n && sepCount < 2 {
				r, size := utf8.DecodeRuneInString(s[sepEnd:])
				if r == utf8.RuneError && size == 1 || !isSepRune(r) {
					break
				}
				sepEnd += size
				sepCount++
			}
			if sepCount > 0 && sepEnd < n && isASCIIDigit(s[sepEnd]) && decodeSeparatorSpan(s, sepStart, sepEnd) {
				groups[len(groups)-1].sepOK = true
				pos = sepEnd
				continue
			}
			break
		}

		// Test every group-aligned window within this run.
		for i := range len(groups) {
			g := groups[i]
			gLen := g.end - g.start
			// Fast-path: a single contiguous digit group of length 13..19.
			if gLen >= 13 && gLen <= 19 {
				if !isHexTokenBound(s, g.start, g.end) && !insideUUID(s, g.start, g.end) && PassesLuhn(s[g.start:g.end]) {
					return g.start, g.end, true
				}
			}
			// Multi-group window starting at group i (only when groups are separated).
			if gLen > 19 || !g.sepOK {
				continue
			}
			var digits [19]int
			dLen := 0
			for k := g.start; k < g.end; k++ {
				digits[dLen] = int(s[k] - '0')
				dLen++
			}
			for j := i + 1; j < len(groups); j++ {
				gj := groups[j]
				gjLen := gj.end - gj.start
				if dLen+gjLen > 19 {
					break
				}
				for k := gj.start; k < gj.end; k++ {
					digits[dLen] = int(s[k] - '0')
					dLen++
				}
				if dLen >= 13 && dLen <= 19 {
					if !isHexTokenBound(s, g.start, gj.end) && !insideUUID(s, g.start, gj.end) && passesLuhnDigits(digits[:dLen]) {
						return g.start, gj.end, true
					}
				}
				if !gj.sepOK {
					break
				}
			}
		}
	}
	return 0, 0, false
}

// ContainsRawPAN reports whether s contains any 13-19 digit Luhn-valid payment
// card PAN sequence. Non-card identifiers such as UUIDs, hex tokens, and
// non-Luhn numeric IDs return false.
func ContainsRawPAN(s string) bool {
	if len(s) < 13 {
		return false
	}
	_, _, ok := findNextPANMatch(s, 0)
	return ok
}

// RedactPANs replaces every 13-19 digit Luhn-valid payment card PAN in s with
// "[REDACTED]".
func RedactPANs(s string) string {
	if len(s) < 13 {
		return s
	}
	start, end, ok := findNextPANMatch(s, 0)
	if !ok {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for ok {
		b.WriteString(s[last:start])
		b.WriteString("[REDACTED]")
		last = end
		start, end, ok = findNextPANMatch(s, last)
	}
	b.WriteString(s[last:])
	return b.String()
}
