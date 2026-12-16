package embedded

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// OriginOptions configures origin validation for Embedded Checkout Protocol
// postMessage channels and backend relay endpoints.
type OriginOptions struct {
	// AllowInsecureLoopback permits http:// origins strictly on localhost,
	// 127.0.0.1, or [::1] for local development and tests.
	AllowInsecureLoopback bool
}

// URLOption configures ECP continue_url building and parsing helpers.
type URLOption func(*discovery.URLValidationOptions)

// WithAllowInsecureLoopback permits plain HTTP loopback URLs (localhost,
// 127.0.0.1, [::1]) in local development and test harnesses.
func WithAllowInsecureLoopback(allow bool) URLOption {
	return func(o *discovery.URLValidationOptions) {
		o.AllowInsecureLoopback = allow
	}
}

func resolveURLOptions(opts []URLOption) discovery.URLValidationOptions {
	var cfg discovery.URLValidationOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// CanonicalizeOrigin validates raw as a strict web origin (scheme + ASCII
// hostname + optional non-default port) and returns its canonical form.
//
// It requires https:// (unless opts.AllowInsecureLoopback is true and the host
// is localhost, 127.0.0.1, or ::1), strips default ports (:443 for https, :80
// for http), and strictly rejects wildcards (*), "null", userinfo, paths,
// trailing slashes, queries, and fragments.
func CanonicalizeOrigin(raw string, opts OriginOptions) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw {
		return "", fmt.Errorf("%w: empty origin or surrounding whitespace", ErrOriginMismatch)
	}
	if strings.EqualFold(trimmed, "null") {
		return "", fmt.Errorf("%w: opaque \"null\" origin is disallowed", ErrOriginMismatch)
	}
	if trimmed == "*" || strings.Contains(trimmed, "*") {
		return "", fmt.Errorf("%w: wildcard origin %q is disallowed", ErrOriginMismatch, discovery.ScrubURLForTelemetry(trimmed))
	}
	if !strings.Contains(trimmed, "://") {
		return "", fmt.Errorf("%w: origin %q must include scheme", ErrOriginMismatch, discovery.ScrubURLForTelemetry(trimmed))
	}
	if strings.ContainsAny(trimmed, "?#") {
		return "", fmt.Errorf("%w: origin %q must not contain query or fragment", ErrOriginMismatch, discovery.ScrubURLForTelemetry(trimmed))
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: opts.AllowInsecureLoopback}
	u, err := discovery.ValidateURLWithOptions(trimmed, urlOpts)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrOriginMismatch, err)
	}
	if u.Path != "" || u.RawPath != "" || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("%w: origin %q must not contain a path or trailing slash", ErrOriginMismatch, discovery.ScrubURLForTelemetry(trimmed))
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: origin %q must not contain query or fragment", ErrOriginMismatch, discovery.ScrubURLForTelemetry(trimmed))
	}

	host := u.Hostname()
	port := u.Port()
	if port != "" {
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("%w: invalid port %q", ErrOriginMismatch, port)
		}
		if (u.Scheme == "https" && p == 443) || (u.Scheme == "http" && p == 80) {
			port = ""
		} else {
			port = strconv.Itoa(p)
		}
	}

	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	if port != "" {
		return u.Scheme + "://" + hostPart + ":" + port, nil
	}
	return u.Scheme + "://" + hostPart, nil
}

// ValidateOrigin verifies that origin strictly matches one of the HTTPS origins
// in allowed under default (production HTTPS-only) origin rules.
func ValidateOrigin(origin string, allowed []string) error {
	return MatchAllowedOrigin(origin, allowed, OriginOptions{})
}

// MatchAllowedOrigin validates origin against the explicit allowed_origins list
// using canonical scheme, case-insensitive ASCII hostname, and normalized port
// comparison. It fails closed if allowed is empty or contains any invalid,
// wildcard, or null origin.
func MatchAllowedOrigin(origin string, allowed []string, opts OriginOptions) error {
	if len(allowed) == 0 {
		return fmt.Errorf("%w: empty allowed_origins allowlist", ErrOriginMismatch)
	}
	canonOrigin, err := CanonicalizeOrigin(origin, opts)
	if err != nil {
		return err
	}

	matched := false
	for i, candidate := range allowed {
		canonAllowed, cErr := CanonicalizeOrigin(candidate, opts)
		if cErr != nil {
			return fmt.Errorf("%w: invalid allowed_origins[%d]: %w", ErrOriginMismatch, i, cErr)
		}
		if canonOrigin == canonAllowed {
			matched = true
		}
	}
	if !matched {
		return fmt.Errorf("%w: %q is not in allowed_origins", ErrOriginMismatch, discovery.ScrubURLForTelemetry(canonOrigin))
	}
	return nil
}

// FrameAncestorsDirective constructs a validated Content-Security-Policy
// frame-ancestors directive from allowed origins (returning
// "frame-ancestors 'none'" when allowed is empty).
func FrameAncestorsDirective(allowed []string, opts OriginOptions) (string, error) {
	if len(allowed) == 0 {
		return "frame-ancestors 'none'", nil
	}
	seen := make(map[string]struct{}, len(allowed))
	out := make([]string, 0, len(allowed))
	for i, candidate := range allowed {
		canon, err := CanonicalizeOrigin(candidate, opts)
		if err != nil {
			return "", fmt.Errorf("frame-ancestors allowed_origins[%d]: %w", i, err)
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return "frame-ancestors " + strings.Join(out, " "), nil
}

// BuildContinueURL builds a validated ECP continue_url carrying ec_version,
// ec_delegate, and config.delegate query parameters while preserving existing
// merchant query parameters on desc.ContinueURL.
func BuildContinueURL(desc *transport.EmbeddedHandoffDescriptor, opts ...URLOption) (string, error) {
	if desc == nil {
		return "", fmt.Errorf("%w: nil EmbeddedHandoffDescriptor", transport.ErrInvalidContinueURL)
	}
	return desc.BuildContinueURLWithOptions(resolveURLOptions(opts))
}

// ParseHandoffURL validates rawURL and extracts ECP ec_version, ec_delegate,
// and config.delegate parameters into a [*transport.EmbeddedHandoffDescriptor].
func ParseHandoffURL(rawURL string, opts ...URLOption) (*transport.EmbeddedHandoffDescriptor, error) {
	return transport.ParseHandoffURLWithOptions(rawURL, resolveURLOptions(opts))
}

// ExtractBindingConfig decodes any optional embedded binding configuration
// (ec_version, delegate, delegate_config) from binding.Config.
func ExtractBindingConfig(binding *schema.ServiceBinding) (*schema.EmbeddedBindingConfig, error) {
	if binding == nil {
		return &schema.EmbeddedBindingConfig{}, nil
	}
	return schema.ParseEmbeddedBindingConfig(*binding)
}
