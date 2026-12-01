package discovery

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ErrAuthorityMismatch indicates a capability or extension identifier does not
// match the reversed hostname authority of its declared spec or schema URL.
var ErrAuthorityMismatch = errors.New("discovery: reverse-domain authority mismatch")

// ReverseDomain normalizes host to lowercase ASCII Punycode and reverses its DNS
// labels (for example, "ucp.dev" becomes "dev.ucp").
func ReverseDomain(host string) (string, error) {
	norm, err := NormalizeHostASCII(host)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(norm); err == nil {
		return "", fmt.Errorf("%w: IP literal %q cannot be a reverse-domain authority", ErrAuthorityMismatch, host)
	}
	labels := strings.Split(norm, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: host %q must contain at least 2 labels", ErrAuthorityMismatch, host)
	}
	slices.Reverse(labels)
	return strings.Join(labels, "."), nil
}

// VerifyAuthority verifies that identifier exactly equals or is a dot-boundary
// descendant of the reversed lowercase ASCII hostname of authorityURL.
func VerifyAuthority(identifier, authorityURL string) error {
	if !isValidCapabilityIdentifier(identifier) {
		return fmt.Errorf("%w: invalid capability identifier %q", ErrAuthorityMismatch, identifier)
	}
	u, err := ValidateHTTPSURL(authorityURL)
	if err != nil {
		return fmt.Errorf("%w: invalid authority URL %q: %w", ErrAuthorityMismatch, authorityURL, err)
	}
	rev, err := ReverseDomain(u.Hostname())
	if err != nil {
		return err
	}
	if identifier != rev && !strings.HasPrefix(identifier, rev+".") {
		return fmt.Errorf("%w: identifier %q is not under authority %q (%s)", ErrAuthorityMismatch, identifier, rev, u.Hostname())
	}
	return nil
}

func isValidCapabilityIdentifier(id string) bool {
	if len(id) < 3 || strings.HasPrefix(id, ".") || strings.HasSuffix(id, ".") || strings.Contains(id, "..") {
		return false
	}
	labels := strings.Split(id, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
		for i := range len(lbl) {
			c := lbl[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// VerifyProfileAuthorities verifies all service bindings, endpoint URLs, and
// capability/extension authority declarations on p using strict HTTPS-only URL rules.
func VerifyProfileAuthorities(p *Profile) error {
	return VerifyProfileAuthoritiesWithOptions(p, URLValidationOptions{})
}

// VerifyProfileAuthoritiesWithOptions verifies all service bindings, endpoint URLs,
// and capability/extension authority declarations on p. Service endpoint and
// continue_url values honor opts, while spec and schema authority URLs remain HTTPS-only.
func VerifyProfileAuthoritiesWithOptions(p *Profile, opts URLValidationOptions) error {
	if p == nil {
		return errors.New("discovery: nil profile")
	}
	if err := p.Validate(); err != nil {
		return err
	}

	for svcName, svc := range p.UCP.Services {
		hasAuthority := false
		if svc.Spec != "" {
			if err := VerifyAuthority(svcName, svc.Spec); err != nil {
				return fmt.Errorf("service %q spec: %w", svcName, err)
			}
			hasAuthority = true
		}
		bindings := []*TransportBinding{svc.REST, svc.MCP, svc.A2A, svc.Embedded}
		for _, b := range bindings {
			if b == nil {
				continue
			}
			if b.Endpoint != "" {
				if _, err := ValidateEndpointURLWithOptions(b.Endpoint, opts); err != nil {
					return fmt.Errorf("service %q endpoint: %w", svcName, err)
				}
			}
			if b.ContinueURL != "" {
				if _, err := ValidateContinueURLWithOptions(b.ContinueURL, opts); err != nil {
					return fmt.Errorf("service %q continue_url: %w", svcName, err)
				}
			}
			if b.Schema != "" {
				if err := VerifyAuthority(svcName, b.Schema); err != nil {
					return fmt.Errorf("service %q schema: %w", svcName, err)
				}
				hasAuthority = true
			}
		}
		if !hasAuthority {
			return fmt.Errorf("%w: service %q must declare spec or binding schema authority URL", ErrAuthorityMismatch, svcName)
		}
	}

	for _, capEntry := range p.UCP.Capabilities {
		if capEntry.Spec == "" && capEntry.Schema == "" {
			return fmt.Errorf("%w: capability %q must declare spec or schema authority URL", ErrAuthorityMismatch, capEntry.Name)
		}
		if capEntry.Spec != "" {
			if err := VerifyAuthority(capEntry.Name, capEntry.Spec); err != nil {
				return fmt.Errorf("capability %q spec: %w", capEntry.Name, err)
			}
		}
		if capEntry.Schema != "" {
			if err := VerifyAuthority(capEntry.Name, capEntry.Schema); err != nil {
				return fmt.Errorf("capability %q schema: %w", capEntry.Name, err)
			}
		}
	}
	return nil
}
