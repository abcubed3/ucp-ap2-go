package discovery

import (
	"errors"
	"fmt"
	"maps"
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

func isExtendedServiceTransport(t string) bool {
	return t == "connect" || t == "grpc"
}

func hasExtendedServiceTransport(p *Profile) bool {
	if p == nil {
		return false
	}
	for _, bindings := range p.UCP.Services {
		for i := range bindings {
			if isExtendedServiceTransport(bindings[i].Transport) {
				return true
			}
		}
	}
	return false
}

// validateProfileAllowingExtendedTransports delegates to p.Validate() while
// allowing SDK-extended "connect" and "grpc" service binding transports without
// modifying the pinned official UCP 2026-08-25 schema enums.
func validateProfileAllowingExtendedTransports(p *Profile) error {
	if !hasExtendedServiceTransport(p) {
		return p.Validate()
	}
	cp := *p
	if p.UCP.Services != nil {
		services := make(map[string][]ServiceBinding, len(p.UCP.Services))
		for svcName, bindings := range p.UCP.Services {
			cloned := slices.Clone(bindings)
			for i := range cloned {
				if isExtendedServiceTransport(cloned[i].Transport) {
					cloned[i].Transport = "rest"
				}
			}
			services[svcName] = cloned
		}
		cp.UCP.Services = services
	}
	return cp.Validate()
}

// VerifyProfileAuthoritiesWithOptions verifies all service bindings, endpoint URLs,
// and capability/extension authority declarations on p. Service endpoint and
// continue_url values honor opts, while spec and schema authority URLs remain HTTPS-only.
func VerifyProfileAuthoritiesWithOptions(p *Profile, opts URLValidationOptions) error {
	if p == nil {
		return errors.New("discovery: nil profile")
	}
	if err := validateProfileAllowingExtendedTransports(p); err != nil {
		return err
	}

	for _, svcName := range slices.Sorted(maps.Keys(p.UCP.Services)) {
		if !isValidCapabilityIdentifier(svcName) {
			return fmt.Errorf("%w: invalid service identifier %q", ErrAuthorityMismatch, svcName)
		}
		for _, b := range p.UCP.Services[svcName] {
			hasAuthority := false
			if b.Spec != "" {
				if err := VerifyAuthority(svcName, b.Spec); err != nil {
					return fmt.Errorf("service %q spec: %w", svcName, err)
				}
				hasAuthority = true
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
			if !hasAuthority {
				return fmt.Errorf("%w: service %q must declare spec or schema authority URL", ErrAuthorityMismatch, svcName)
			}
		}
	}

	for _, capName := range slices.Sorted(maps.Keys(p.UCP.Capabilities)) {
		if !isValidCapabilityIdentifier(capName) {
			return fmt.Errorf("%w: invalid capability identifier %q", ErrAuthorityMismatch, capName)
		}
		for _, capEntry := range p.UCP.Capabilities[capName] {
			if capEntry.Spec == "" && capEntry.Schema == "" {
				return fmt.Errorf("%w: capability %q must declare spec or schema authority URL", ErrAuthorityMismatch, capName)
			}
			if capEntry.Spec != "" {
				if err := VerifyAuthority(capName, capEntry.Spec); err != nil {
					return fmt.Errorf("capability %q spec: %w", capName, err)
				}
			}
			if capEntry.Schema != "" {
				if err := VerifyAuthority(capName, capEntry.Schema); err != nil {
					return fmt.Errorf("capability %q schema: %w", capName, err)
				}
			}
		}
	}

	for _, handlerName := range slices.Sorted(maps.Keys(p.UCP.PaymentHandlers)) {
		if !isValidCapabilityIdentifier(handlerName) {
			return fmt.Errorf("%w: invalid payment handler identifier %q", ErrAuthorityMismatch, handlerName)
		}
		for _, h := range p.UCP.PaymentHandlers[handlerName] {
			if h.Spec != "" {
				if err := VerifyAuthority(handlerName, h.Spec); err != nil {
					return fmt.Errorf("payment_handlers %q spec: %w", handlerName, err)
				}
			}
			if h.Schema != "" {
				if err := VerifyAuthority(handlerName, h.Schema); err != nil {
					return fmt.Errorf("payment_handlers %q schema: %w", handlerName, err)
				}
			}
		}
	}
	return nil
}
