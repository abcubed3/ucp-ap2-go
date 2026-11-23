// Package discovery implements SSRF-hardened /.well-known/ucp merchant profile
// discovery, IDNA Punycode URL validation, reverse-domain authority binding,
// and bounded ETag/TTL LRU profile caching.
package discovery

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrInvalidURL indicates a malformed or empty URL.
	ErrInvalidURL = errors.New("discovery: invalid URL")
	// ErrInsecureScheme indicates a non-HTTPS URL scheme.
	ErrInsecureScheme = errors.New("discovery: HTTPS scheme is required")
	// ErrUserinfoDisallowed indicates forbidden userinfo credentials in a URL.
	ErrUserinfoDisallowed = errors.New("discovery: URL userinfo is forbidden")
	// ErrTrailingSlashDisallowed indicates a forbidden trailing slash on an endpoint URL.
	ErrTrailingSlashDisallowed = errors.New("discovery: trailing slash on endpoint URL is forbidden")
	// ErrQueryOrFragmentDisallowed indicates a forbidden query string or fragment on an endpoint URL.
	ErrQueryOrFragmentDisallowed = errors.New("discovery: query string or fragment is forbidden")
	// ErrInvalidHostname indicates a malformed domain name or Punycode label.
	ErrInvalidHostname = errors.New("discovery: invalid hostname")
)

// ValidateHTTPSURL validates that raw is an HTTPS URL without userinfo and
// normalizes its hostname to lowercase ASCII Punycode (IDNA A-labels).
func ValidateHTTPSURL(raw string) (*url.URL, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("%w: empty or contains whitespace", ErrInvalidURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: got %q", ErrInsecureScheme, u.Scheme)
	}
	u.Scheme = "https"
	if u.User != nil {
		return nil, ErrUserinfoDisallowed
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrInvalidHostname)
	}
	normHost, err := NormalizeHostASCII(host)
	if err != nil {
		return nil, err
	}
	if port := u.Port(); port != "" {
		if strings.Contains(normHost, ":") {
			u.Host = "[" + normHost + "]:" + port
		} else {
			u.Host = normHost + ":" + port
		}
	} else {
		if strings.Contains(normHost, ":") {
			u.Host = "[" + normHost + "]"
		} else {
			u.Host = normHost
		}
	}
	return u, nil
}

// ValidateEndpointURL enforces strict UCP endpoint rules: HTTPS-only, no userinfo,
// no trailing slash, no query string, no fragment, and lowercase ASCII Punycode hostname.
func ValidateEndpointURL(raw string) (*url.URL, error) {
	u, err := ValidateHTTPSURL(raw)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, ErrQueryOrFragmentDisallowed
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, ErrQueryOrFragmentDisallowed
	}
	if strings.HasSuffix(u.Path, "/") || strings.HasSuffix(raw, "/") {
		return nil, ErrTrailingSlashDisallowed
	}
	return u, nil
}

// ValidateContinueURL enforces HTTPS and no userinfo on embedded checkout continue_url values.
func ValidateContinueURL(raw string) (*url.URL, error) {
	return ValidateHTTPSURL(raw)
}

// EndpointURL builds the /.well-known/ucp URL for a merchant base URL.
func EndpointURL(baseURL string) (*url.URL, error) {
	u, err := ValidateHTTPSURL(baseURL)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(baseURL, "#") {
		return nil, ErrQueryOrFragmentDisallowed
	}
	path := strings.TrimSuffix(u.Path, "/")
	if !strings.HasSuffix(path, "/.well-known/ucp") {
		path += "/.well-known/ucp"
	}
	u.Path = path
	u.RawPath = ""
	return u, nil
}

// NormalizeHostASCII converts a domain name (or IP literal) to canonical
// lowercase ASCII Punycode (IDNA A-labels).
func NormalizeHostASCII(host string) (string, error) {
	if host == "" {
		return "", fmt.Errorf("%w: empty host", ErrInvalidHostname)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), nil
	}
	// Normalize RFC 3490/UTS #46 Unicode label separators to ASCII dot.
	host = strings.NewReplacer("\u3002", ".", "\uFF0E", ".", "\uFF61", ".").Replace(host)
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("%w: length out of bounds", ErrInvalidHostname)
	}

	labels := strings.Split(host, ".")
	out := make([]string, len(labels))
	for i, lbl := range labels {
		if lbl == "" {
			return "", fmt.Errorf("%w: empty label in %q", ErrInvalidHostname, host)
		}
		enc, err := labelToASCII(lbl)
		if err != nil {
			return "", err
		}
		if len(enc) == 0 || len(enc) > 63 {
			return "", fmt.Errorf("%w: label %q length out of bounds", ErrInvalidHostname, lbl)
		}
		out[i] = enc
	}
	joined := strings.Join(out, ".")
	if len(joined) > 253 {
		return "", fmt.Errorf("%w: encoded domain exceeds 253 bytes", ErrInvalidHostname)
	}
	return joined, nil
}

func labelToASCII(label string) (string, error) {
	if isASCII(label) {
		lower := strings.ToLower(label)
		if !validASCIILabel(lower) {
			return "", fmt.Errorf("%w: invalid ASCII label %q", ErrInvalidHostname, label)
		}
		return lower, nil
	}
	lowered := strings.Map(unicode.ToLower, label)
	encoded, err := punycodeEncode(lowered)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidHostname, err)
	}
	aLabel := "xn--" + encoded
	if !validASCIILabel(aLabel) {
		return "", fmt.Errorf("%w: invalid punycode label %q", ErrInvalidHostname, aLabel)
	}
	return aLabel, nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func validASCIILabel(s string) bool {
	if s == "" || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// RFC 3492 Bootstring Punycode encoder.
const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialBias = 72
	punyInitialN    = 128
	punyDelimiter   = '-'
)

func punycodeEncode(s string) (string, error) {
	runes := []rune(s)
	var out strings.Builder
	basicCount := 0
	for _, r := range runes {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", errors.New("punycode: control character disallowed")
		}
		if r < punyInitialN {
			out.WriteByte(byte(r))
			basicCount++
		}
	}
	if basicCount > 0 {
		out.WriteByte(punyDelimiter)
	}

	n := rune(punyInitialN)
	delta := int64(0)
	bias := punyInitialBias
	handled := basicCount
	total := len(runes)

	const maxInt32 = 1<<31 - 1

	for handled < total {
		m := rune(0x10FFFF)
		found := false
		for _, r := range runes {
			if r >= n && (!found || r < m) {
				m = r
				found = true
			}
		}
		if !found {
			return "", errors.New("punycode: no next code point")
		}
		step := int64(m-n) * int64(handled+1)
		if step > maxInt32-delta {
			return "", errors.New("punycode: overflow")
		}
		delta += step
		n = m

		for _, r := range runes {
			if r < n {
				delta++
				if delta > maxInt32 {
					return "", errors.New("punycode: overflow")
				}
			}
			if r == n {
				q := int(delta)
				for k := punyBase; ; k += punyBase {
					t := punyThreshold(k, bias)
					if q < t {
						break
					}
					d, err := encodeDigit(t + (q-t)%(punyBase-t))
					if err != nil {
						return "", err
					}
					out.WriteByte(d)
					q = (q - t) / (punyBase - t)
				}
				d, err := encodeDigit(q)
				if err != nil {
					return "", err
				}
				out.WriteByte(d)
				bias = adaptBias(int(delta), handled+1, handled == basicCount)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}

func punyThreshold(k, bias int) int {
	if k <= bias+punyTMin {
		return punyTMin
	}
	if k >= bias+punyTMax {
		return punyTMax
	}
	return k - bias
}

func encodeDigit(d int) (byte, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	if d < 0 || d >= len(alphabet) {
		return 0, fmt.Errorf("punycode: digit %d out of range", d)
	}
	return alphabet[d], nil
}

func adaptBias(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((punyBase-punyTMin)*punyTMax)/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (((punyBase - punyTMin + 1) * delta) / (delta + punySkew))
}
