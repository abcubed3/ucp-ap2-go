// Package discovery implements SSRF-hardened /.well-known/ucp merchant profile
// discovery, IDNA Punycode URL validation, reverse-domain authority binding,
// and bounded ETag/TTL LRU profile caching.
package discovery

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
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

// URLValidationOptions configures URL validation rules for UCP endpoints,
// continue_url redirects, and agent profile headers.
type URLValidationOptions struct {
	// AllowInsecureLoopback permits plain HTTP strictly on localhost, 127.0.0.1,
	// and [::1] for local development and loopback sidecars.
	AllowInsecureLoopback bool
}

// ValidateHTTPSURL validates that raw is an HTTPS URL without userinfo and
// normalizes its hostname to lowercase ASCII Punycode (IDNA A-labels).
func ValidateHTTPSURL(raw string) (*url.URL, error) {
	return ValidateURLWithOptions(raw, URLValidationOptions{})
}

// ValidateURLWithOptions validates raw without userinfo and normalizes its
// hostname to lowercase ASCII Punycode (IDNA A-labels). HTTPS is required unless
// opts.AllowInsecureLoopback is true and the host is localhost, 127.0.0.1, or ::1.
func ValidateURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("%w: empty or contains whitespace", ErrInvalidURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	isHTTP := strings.EqualFold(u.Scheme, "http")
	isHTTPS := strings.EqualFold(u.Scheme, "https")
	if !isHTTPS && !isHTTP {
		return nil, fmt.Errorf("%w: got %q (HTTPS is required; for local http://localhost development use WithAllowInsecureLoopback(true))", ErrInsecureScheme, u.Scheme)
	}
	if isHTTP && !opts.AllowInsecureLoopback {
		return nil, fmt.Errorf("%w: got %q (HTTPS is required; pass WithAllowInsecureLoopback(true) to permit http://localhost, http://127.0.0.1, or http://[::1])", ErrInsecureScheme, u.Scheme)
	}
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
	if isHTTP {
		if !isLoopbackHost(normHost) {
			return nil, fmt.Errorf("%w: http scheme is restricted to localhost, 127.0.0.1, or [::1] even with WithAllowInsecureLoopback(true), got %q", ErrInsecureScheme, normHost)
		}
		u.Scheme = "http"
	} else {
		u.Scheme = "https"
	}
	if port := u.Port(); port != "" {
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrInvalidURL, port)
		}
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

func isLoopbackHost(normHost string) bool {
	return normHost == "localhost" || normHost == "127.0.0.1" || normHost == "::1"
}

// ValidateEndpointURL enforces strict UCP endpoint rules: HTTPS-only, no userinfo,
// no trailing slash, no query string, no fragment, and lowercase ASCII Punycode hostname.
func ValidateEndpointURL(raw string) (*url.URL, error) {
	return ValidateEndpointURLWithOptions(raw, URLValidationOptions{})
}

// ValidateEndpointURLWithOptions enforces UCP endpoint rules (no userinfo, no
// trailing slash, no query string, no fragment, lowercase ASCII Punycode hostname)
// with the scheme policy configured in opts.
func ValidateEndpointURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error) {
	u, err := ValidateURLWithOptions(raw, opts)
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
	return ValidateContinueURLWithOptions(raw, URLValidationOptions{})
}

// ValidateContinueURLWithOptions validates embedded checkout continue_url values
// under the scheme policy configured in opts without allowing userinfo.
func ValidateContinueURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error) {
	return ValidateURLWithOptions(raw, opts)
}

// ValidateProfileURL validates that raw is a direct HTTPS profile URL without
// userinfo or fragment and normalizes its hostname to lowercase ASCII Punycode
// without rewriting its path.
func ValidateProfileURL(raw string) (*url.URL, error) {
	return ValidateProfileURLWithOptions(raw, URLValidationOptions{})
}

// ValidateProfileURLWithOptions validates a direct profile URL under the scheme
// policy configured in opts without rewriting its path, rejecting userinfo,
// fragments, and disallowed schemes.
func ValidateProfileURLWithOptions(raw string, opts URLValidationOptions) (*url.URL, error) {
	u, err := ValidateURLWithOptions(raw, opts)
	if err != nil {
		return nil, err
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, ErrQueryOrFragmentDisallowed
	}
	return u, nil
}

// EndpointURL builds the origin-root /.well-known/ucp URL for a merchant base URL.
func EndpointURL(baseURL string) (*url.URL, error) {
	return EndpointURLWithOptions(baseURL, URLValidationOptions{})
}

// EndpointURLWithOptions builds the origin-root /.well-known/ucp URL for a
// merchant base URL per RFC 8615 under the scheme policy configured in opts.
func EndpointURLWithOptions(baseURL string, opts URLValidationOptions) (*url.URL, error) {
	u, err := ValidateURLWithOptions(baseURL, opts)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(baseURL, "#") {
		return nil, ErrQueryOrFragmentDisallowed
	}
	u.Path = "/.well-known/ucp"
	u.RawPath = ""
	return u, nil
}

const maxTelemetryURLLen = 512

// ScrubURLForTelemetry removes any URL userinfo credentials and truncates the
// resulting string to at most 512 bytes on a valid UTF-8 boundary.
func ScrubURLForTelemetry(raw string) string {
	if raw == "" {
		return ""
	}
	scrubbed := raw
	if u, err := url.Parse(raw); err == nil && u != nil {
		if u.User != nil {
			u.User = nil
			scrubbed = u.String()
		}
	} else if idx := strings.Index(raw, "://"); idx >= 0 {
		rest := raw[idx+3:]
		endAuth := strings.IndexAny(rest, "/?#")
		auth := rest
		if endAuth >= 0 {
			auth = rest[:endAuth]
		}
		if at := strings.LastIndexByte(auth, '@'); at >= 0 {
			scrubbed = raw[:idx+3] + rest[at+1:]
		}
	}
	if len(scrubbed) <= maxTelemetryURLLen {
		return scrubbed
	}
	cut := maxTelemetryURLLen
	for cut > 0 && !utf8.RuneStart(scrubbed[cut]) {
		cut--
	}
	return scrubbed[:cut]
}

var unicodeDotReplacer = strings.NewReplacer("\u3002", ".", "\uFF0E", ".", "\uFF61", ".")

func isCanonicalLowerASCIIHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labelLen := 0
	var prev byte
	for i := range len(s) {
		b := s[i]
		if b == '.' {
			if labelLen == 0 || labelLen > 63 || prev == '-' {
				return false
			}
			labelLen = 0
			prev = b
			continue
		}
		if labelLen == 0 && b == '-' {
			return false
		}
		if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
			labelLen++
			if labelLen > 63 {
				return false
			}
			prev = b
			continue
		}
		return false
	}
	return labelLen > 0 && labelLen <= 63 && prev != '-'
}

// NormalizeHostASCII converts a domain name (or IP literal) to canonical
// lowercase ASCII Punycode (IDNA A-labels).
func NormalizeHostASCII(host string) (string, error) {
	if host == "" {
		return "", fmt.Errorf("%w: empty host", ErrInvalidHostname)
	}
	// Fast-path canonical lowercase ASCII hostnames (0 allocs).
	if isCanonicalLowerASCIIHost(host) {
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" {
				return "", fmt.Errorf("%w: IPv6 zone identifier disallowed", ErrInvalidHostname)
			}
			return addr.Unmap().String(), nil
		}
		return host, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("%w: IPv6 zone identifier disallowed", ErrInvalidHostname)
		}
		return addr.Unmap().String(), nil
	}
	if !isASCII(host) {
		// Normalize RFC 3490/UTS #46 Unicode label separators to ASCII dot.
		host = unicodeDotReplacer.Replace(host)
	}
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
