package vdc

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

// ErrUntrustedX5C indicates an X.509 x5c certificate chain failed parsing,
// key-usage checks, time validity, or root-of-trust verification.
var ErrUntrustedX5C = errors.New("vdc: untrusted or invalid x5c chain")

// KeyProvider resolves the root verification public key for an inbound JWS/SD-JWT
// header at verification time.
type KeyProvider interface {
	ResolveKey(ctx context.Context, header JWSHeader, now time.Time) (crypto.PublicKey, error)
}

// KeyProviderFunc adapts a function to [KeyProvider].
type KeyProviderFunc func(ctx context.Context, header JWSHeader, now time.Time) (crypto.PublicKey, error)

// ResolveKey calls f(ctx, header, now).
func (f KeyProviderFunc) ResolveKey(ctx context.Context, header JWSHeader, now time.Time) (crypto.PublicKey, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil key provider", ErrSignatureInvalid)
	}
	return f(ctx, header, now)
}

// KIDLookupFunc resolves a verification public key by JOSE key ID ("kid").
type KIDLookupFunc func(ctx context.Context, kid string) (crypto.PublicKey, error)

// X5COption configures [X5COrKidKeyProvider].
type X5COption func(*X5COrKidKeyProvider)

// WithDNSName requires the x5c leaf certificate to match dnsName (SAN DNS).
func WithDNSName(dnsName string) X5COption {
	return func(p *X5COrKidKeyProvider) {
		p.dnsName = dnsName
	}
}

// WithExtKeyUsages sets the required extended key usages on x5c verification.
// When omitted, [x509.ExtKeyUsageAny] is used.
func WithExtKeyUsages(usages ...x509.ExtKeyUsage) X5COption {
	return func(p *X5COrKidKeyProvider) {
		p.keyUsages = append([]x509.ExtKeyUsage(nil), usages...)
	}
}

// WithVerifyTime sets a default verification timestamp used when ResolveKey is
// invoked with a zero time.Time.
func WithVerifyTime(now time.Time) X5COption {
	return func(p *X5COrKidKeyProvider) {
		p.defaultNow = now
	}
}

// X5COrKidKeyProvider resolves root verification keys by validating an RFC 7515
// `x5c` certificate chain against TrustedRoots when `x5c` is present, and
// falling back deterministically to `kid` lookup only when `x5c` is absent.
type X5COrKidKeyProvider struct {
	roots      *x509.CertPool
	kidLookup  KIDLookupFunc
	dnsName    string
	keyUsages  []x509.ExtKeyUsage
	defaultNow time.Time
}

// NewX5COrKidKeyProvider constructs an [X5COrKidKeyProvider] with the given
// trusted root CA pool and optional `kid` fallback resolver.
func NewX5COrKidKeyProvider(roots *x509.CertPool, kidLookup KIDLookupFunc, opts ...X5COption) *X5COrKidKeyProvider {
	p := &X5COrKidKeyProvider{
		roots:     roots,
		kidLookup: kidLookup,
		keyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// ResolveKey validates `header.X5C` against the configured trusted root pool
// when `x5c` is present, or falls back to `header.Kid` lookup when `x5c` is absent.
func (p *X5COrKidKeyProvider) ResolveKey(ctx context.Context, header JWSHeader, now time.Time) (crypto.PublicKey, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil X5COrKidKeyProvider", ErrSignatureInvalid)
	}
	if len(header.X5C) > 0 {
		verifyNow := now
		if verifyNow.IsZero() {
			verifyNow = p.defaultNow
		}
		if verifyNow.IsZero() {
			verifyNow = time.Now()
		}
		leaf, err := validateX5CChainWithOptions(header.X5C, p.roots, verifyNow, p.dnsName, p.keyUsages)
		if err != nil {
			return nil, err
		}
		if err := validateCertThumbprints(leaf, header.X5T, header.X5TS256); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUntrustedX5C, err)
		}
		if header.JWK != nil {
			headerPub, err := header.JWK.PublicKey()
			if err != nil {
				return nil, fmt.Errorf("%w: header jwk: %w", ErrUntrustedX5C, err)
			}
			leafJWK, err := JWKFromPublicKey(leaf.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("%w: leaf public key: %w", ErrUntrustedX5C, err)
			}
			headerJWK, err := JWKFromPublicKey(headerPub)
			if err != nil || !leafJWK.equalCoordinates(headerJWK) {
				return nil, fmt.Errorf("%w: x5c leaf key does not match header jwk", ErrUntrustedX5C)
			}
		}
		if _, err := JWKFromPublicKey(leaf.PublicKey); err != nil {
			return nil, fmt.Errorf("%w: unsupported leaf public key: %w", ErrAlgDisallowed, err)
		}
		return leaf.PublicKey, nil
	}

	if header.Kid == "" {
		return nil, fmt.Errorf("%w: missing both x5c and kid in JWS header", ErrSignatureInvalid)
	}
	if p.kidLookup == nil {
		return nil, fmt.Errorf("%w: no kid lookup configured for kid %q", ErrSignatureInvalid, header.Kid)
	}
	pub, err := p.kidLookup(ctx, header.Kid)
	if err != nil {
		return nil, fmt.Errorf("%w: kid %q lookup: %w", ErrSignatureInvalid, header.Kid, err)
	}
	if pub == nil {
		return nil, fmt.Errorf("%w: kid %q resolved to nil key", ErrSignatureInvalid, header.Kid)
	}
	if _, err := JWKFromPublicKey(pub); err != nil {
		return nil, fmt.Errorf("%w: kid %q key: %w", ErrAlgDisallowed, header.Kid, err)
	}
	return pub, nil
}

// ValidateX5CChain parses an RFC 7515 standard-base64 `x5c` certificate chain,
// enforces KeyUsageDigitalSignature on the leaf, and verifies the chain against
// roots at verifyTime.
func ValidateX5CChain(x5c []string, roots *x509.CertPool, verifyTime time.Time) (*x509.Certificate, error) {
	if verifyTime.IsZero() {
		verifyTime = time.Now()
	}
	return validateX5CChainWithOptions(x5c, roots, verifyTime, "", []x509.ExtKeyUsage{x509.ExtKeyUsageAny})
}

func validateX5CChainWithOptions(x5c []string, roots *x509.CertPool, verifyTime time.Time, dnsName string, keyUsages []x509.ExtKeyUsage) (*x509.Certificate, error) {
	if roots == nil {
		return nil, fmt.Errorf("%w: trusted root pool is required", ErrUntrustedX5C)
	}
	certs, err := parseX5CEntries(x5c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrustedX5C, err)
	}
	leaf := certs[0]
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: leaf certificate lacks KeyUsageDigitalSignature", ErrUntrustedX5C)
	}

	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}
	if len(keyUsages) == 0 {
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   verifyTime,
		DNSName:       dnsName,
		KeyUsages:     keyUsages,
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrustedX5C, err)
	}
	return leaf, nil
}

// EncodeX5C encodes X.509 certificates as RFC 7515 §4.1.6 standard base64 DER strings.
func EncodeX5C(certs []*x509.Certificate) []string {
	if len(certs) == 0 {
		return nil
	}
	out := make([]string, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			continue
		}
		out = append(out, base64.StdEncoding.EncodeToString(c.Raw))
	}
	return out
}
