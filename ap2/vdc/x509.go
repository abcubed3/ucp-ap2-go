package vdc

import (
	"container/list"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 7515/7517 x5t SHA-1 thumbprint interoperability check only
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultX5CCacheTTL is the default maximum duration a verified X.509 x5c
	// chain is cached by [X5COrKidKeyProvider].
	DefaultX5CCacheTTL = 5 * time.Minute
	// DefaultX5CCacheMaxEntries is the default maximum number of verified x5c
	// chains retained in an [X5COrKidKeyProvider] trust cache.
	DefaultX5CCacheMaxEntries = 256
)

// ErrUntrustedX5C indicates an X.509 x5c certificate chain failed parsing,
// key-usage checks, time validity, or root-of-trust verification.
var ErrUntrustedX5C = errors.New("vdc: untrusted or invalid x5c chain")

type verifiedX5CContextKey struct{}

type verifiedX5CCarrier struct {
	state *verifiedX5CState
}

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

// WithX5CCacheTTL sets the maximum TTL for cached x5c chain verification
// results. A zero or negative duration disables caching.
func WithX5CCacheTTL(ttl time.Duration) X5COption {
	return func(p *X5COrKidKeyProvider) {
		p.cacheTTL = ttl
	}
}

// WithX5CCacheMaxEntries sets the maximum number of verified x5c chains
// retained in the provider's trust cache. A zero or negative value disables
// caching.
func WithX5CCacheMaxEntries(maxEntries int) X5COption {
	return func(p *X5COrKidKeyProvider) {
		p.cacheMaxEntries = maxEntries
	}
}

type x5cCacheEntry struct {
	key            [sha256.Size]byte
	pub            crypto.PublicKey
	leafJWK        *JWK
	x5t            string
	x5tS256        string
	notBefore      time.Time
	notAfter       time.Time
	cachedAtWall   time.Time
	cachedAtVerify time.Time
}

type x5cTrustCache struct {
	mu         sync.RWMutex
	ttl        time.Duration
	maxEntries int
	entries    map[[sha256.Size]byte]*list.Element
	order      *list.List
}

func newX5CTrustCache(ttl time.Duration, maxEntries int) *x5cTrustCache {
	return &x5cTrustCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		entries:    make(map[[sha256.Size]byte]*list.Element),
		order:      list.New(),
	}
}

func (c *x5cTrustCache) get(key [sha256.Size]byte, verifyNow, wallNow time.Time) (x5cCacheEntry, bool) {
	c.mu.RLock()
	elem, ok := c.entries[key]
	if !ok {
		c.mu.RUnlock()
		return x5cCacheEntry{}, false
	}
	entry := elem.Value.(x5cCacheEntry)
	c.mu.RUnlock()

	if verifyNow.Before(entry.notBefore) || verifyNow.After(entry.notAfter) {
		return x5cCacheEntry{}, false
	}
	wallElapsed := wallNow.Sub(entry.cachedAtWall)
	if wallElapsed < 0 || wallElapsed >= c.ttl {
		return x5cCacheEntry{}, false
	}
	verifyDelta := verifyNow.Sub(entry.cachedAtVerify)
	if verifyDelta < 0 {
		verifyDelta = -verifyDelta
	}
	if verifyDelta >= c.ttl {
		return x5cCacheEntry{}, false
	}
	return entry, true
}

func (c *x5cTrustCache) put(entry x5cCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[entry.key]; ok {
		elem.Value = entry
		c.order.MoveToFront(elem)
		return
	}
	for len(c.entries) >= c.maxEntries {
		back := c.order.Back()
		if back == nil {
			break
		}
		c.order.Remove(back)
		delete(c.entries, back.Value.(x5cCacheEntry).key)
	}
	elem := c.order.PushFront(entry)
	c.entries[entry.key] = elem
}

func (c *x5cTrustCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// X5COrKidKeyProvider resolves root verification keys by validating an RFC 7515
// `x5c` certificate chain against TrustedRoots when `x5c` is present, and
// falling back deterministically to `kid` lookup only when `x5c` is absent.
type X5COrKidKeyProvider struct {
	roots           *x509.CertPool
	kidLookup       KIDLookupFunc
	dnsName         string
	keyUsages       []x509.ExtKeyUsage
	defaultNow      time.Time
	cacheTTL        time.Duration
	cacheMaxEntries int
	cache           *x5cTrustCache
	clock           func() time.Time
	cacheHits       atomic.Uint64
	cacheMisses     atomic.Uint64
}

// NewX5COrKidKeyProvider constructs an [X5COrKidKeyProvider] with the given
// trusted root CA pool and optional `kid` fallback resolver.
func NewX5COrKidKeyProvider(roots *x509.CertPool, kidLookup KIDLookupFunc, opts ...X5COption) *X5COrKidKeyProvider {
	p := &X5COrKidKeyProvider{
		roots:           roots,
		kidLookup:       kidLookup,
		keyUsages:       []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		cacheTTL:        DefaultX5CCacheTTL,
		cacheMaxEntries: DefaultX5CCacheMaxEntries,
		clock:           time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	if p.cacheTTL > 0 && p.cacheMaxEntries > 0 {
		p.cache = newX5CTrustCache(p.cacheTTL, p.cacheMaxEntries)
	}
	return p
}

func (p *X5COrKidKeyProvider) nowWall() time.Time {
	if p.clock != nil {
		return p.clock()
	}
	return time.Now()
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
			verifyNow = p.nowWall()
		}

		var entry x5cCacheEntry
		var cacheHit bool
		var cacheKey [sha256.Size]byte
		var wallNow time.Time
		useCache := p.cache != nil && len(header.X5C) <= maxX5CChainLen
		if useCache {
			cacheKey = hashX5CChain(header.X5C)
			wallNow = p.nowWall()
			entry, cacheHit = p.cache.get(cacheKey, verifyNow, wallNow)
		}

		if cacheHit {
			p.cacheHits.Add(1)
		} else {
			p.cacheMisses.Add(1)
			leaf, notBefore, notAfter, err := verifyX5CChainWithOptions(header.X5C, p.roots, verifyNow, p.dnsName, p.keyUsages)
			if err != nil {
				return nil, err
			}
			leafJWK, err := JWKFromPublicKey(leaf.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("%w: unsupported leaf public key: %w", ErrAlgDisallowed, err)
			}
			var wantX5T, wantX5TS256 string
			if useCache || header.X5T != "" {
				x5tSum := sha1.Sum(leaf.Raw) // #nosec G401 -- RFC 7515/7517 x5t SHA-1 thumbprint check
				wantX5T = base64.RawURLEncoding.EncodeToString(x5tSum[:])
			}
			if useCache || header.X5TS256 != "" {
				x5tS256Sum := sha256.Sum256(leaf.Raw)
				wantX5TS256 = base64.RawURLEncoding.EncodeToString(x5tS256Sum[:])
			}
			entry = x5cCacheEntry{
				key:            cacheKey,
				pub:            leaf.PublicKey,
				leafJWK:        leafJWK,
				x5t:            wantX5T,
				x5tS256:        wantX5TS256,
				notBefore:      notBefore,
				notAfter:       notAfter,
				cachedAtWall:   wallNow,
				cachedAtVerify: verifyNow,
			}
		}

		if err := validateThumbprintStrings(header.X5T, header.X5TS256, entry.x5t, entry.x5tS256); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUntrustedX5C, err)
		}
		if header.JWK != nil {
			headerPub, err := header.JWK.PublicKey()
			if err != nil {
				return nil, fmt.Errorf("%w: header jwk: %w", ErrUntrustedX5C, err)
			}
			headerJWK, err := JWKFromPublicKey(headerPub)
			if err != nil || !entry.leafJWK.equalCoordinates(headerJWK) {
				return nil, fmt.Errorf("%w: x5c leaf key does not match header jwk", ErrUntrustedX5C)
			}
		}
		if useCache && !cacheHit {
			p.cache.put(entry)
		}
		if ctx != nil {
			if carrier, ok := ctx.Value(verifiedX5CContextKey{}).(*verifiedX5CCarrier); ok && carrier != nil {
				carrier.state = &verifiedX5CState{
					x5c:     slices.Clone(header.X5C),
					x5t:     header.X5T,
					x5tS256: header.X5TS256,
					pub:     entry.pub,
					pubJWK:  entry.leafJWK,
				}
			}
		}
		return entry.pub, nil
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
	leaf, _, _, err := verifyX5CChainWithOptions(x5c, roots, verifyTime, "", []x509.ExtKeyUsage{x509.ExtKeyUsageAny})
	return leaf, err
}

func verifyX5CChainWithOptions(x5c []string, roots *x509.CertPool, verifyTime time.Time, dnsName string, keyUsages []x509.ExtKeyUsage) (*x509.Certificate, time.Time, time.Time, error) {
	if roots == nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("%w: trusted root pool is required", ErrUntrustedX5C)
	}
	certs, err := parseX5CEntries(x5c)
	if err != nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("%w: %w", ErrUntrustedX5C, err)
	}
	leaf := certs[0]
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("%w: leaf certificate lacks KeyUsageDigitalSignature", ErrUntrustedX5C)
	}

	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}
	if len(keyUsages) == 0 {
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   verifyTime,
		DNSName:       dnsName,
		KeyUsages:     keyUsages,
	})
	if err != nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("%w: %w", ErrUntrustedX5C, err)
	}

	notBefore := leaf.NotBefore
	notAfter := leaf.NotAfter
	if len(chains) > 0 && len(chains[0]) > 0 {
		chain := chains[0]
		notBefore = chain[0].NotBefore
		notAfter = chain[0].NotAfter
		for _, cert := range chain[1:] {
			if cert.NotBefore.After(notBefore) {
				notBefore = cert.NotBefore
			}
			if cert.NotAfter.Before(notAfter) {
				notAfter = cert.NotAfter
			}
		}
	}
	return leaf, notBefore, notAfter, nil
}

func hashX5CChain(x5c []string) [sha256.Size]byte {
	h := sha256.New()
	var lenBuf [8]byte
	var scratch [256]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(x5c)))
	_, _ = h.Write(lenBuf[:])
	for _, entry := range x5c {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(entry)))
		_, _ = h.Write(lenBuf[:])
		for off := 0; off < len(entry); off += len(scratch) {
			n := copy(scratch[:], entry[off:])
			_, _ = h.Write(scratch[:n])
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

func validateThumbprintStrings(x5t, x5tS256, wantX5T, wantX5TS256 string) error {
	if x5t != "" && !hmac.Equal([]byte(x5t), []byte(wantX5T)) {
		return errors.New("x5t thumbprint does not match leaf certificate")
	}
	if x5tS256 != "" && !hmac.Equal([]byte(x5tS256), []byte(wantX5TS256)) {
		return errors.New("x5t#S256 thumbprint does not match leaf certificate")
	}
	return nil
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
