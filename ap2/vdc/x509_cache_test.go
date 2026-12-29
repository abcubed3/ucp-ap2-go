package vdc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- RFC 7515 x5t SHA-1 thumbprint test fixture
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type cacheTestPKI struct {
	rootKey   *ecdsa.PrivateKey
	rootCert  *x509.Certificate
	interKey  *ecdsa.PrivateKey
	interCert *x509.Certificate
	leafKey   *ecdsa.PrivateKey
	leafCert  *x509.Certificate
	pool      *x509.CertPool
	x5c       []string
	x5t       string
	x5tS256   string
}

func buildCacheTestPKI(t *testing.T, now time.Time, interNotAfter, leafNotAfter time.Time, dnsName string) cacheTestPKI {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(root): %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Cache Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(root): %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("ParseCertificate(root): %v", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(inter): %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Cache Test Intermediate CA"},
		NotBefore:             now.Add(-12 * time.Hour),
		NotAfter:              interNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(inter): %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("ParseCertificate(inter): %v", err)
	}

	leafKey, leafCert := issueCacheTestLeaf(t, interCert, interKey, now.Add(-1*time.Hour), leafNotAfter, dnsName, 3)

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	sha1Sum := sha1.Sum(leafCert.Raw) // #nosec G401 -- RFC 7515 x5t test fixture
	sha256Sum := sha256.Sum256(leafCert.Raw)

	return cacheTestPKI{
		rootKey:   rootKey,
		rootCert:  rootCert,
		interKey:  interKey,
		interCert: interCert,
		leafKey:   leafKey,
		leafCert:  leafCert,
		pool:      pool,
		x5c:       EncodeX5C([]*x509.Certificate{leafCert, interCert}),
		x5t:       base64.RawURLEncoding.EncodeToString(sha1Sum[:]),
		x5tS256:   base64.RawURLEncoding.EncodeToString(sha256Sum[:]),
	}
}

func issueCacheTestLeaf(t *testing.T, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, notBefore, notAfter time.Time, dnsName string, serial int64) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(leaf %d): %v", serial, err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, issuer, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf %d): %v", serial, err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate(leaf %d): %v", serial, err)
	}
	return leafKey, leafCert
}

func TestX5CCacheSecurityEquivalence(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	// Intermediate expires BEFORE leaf so we test the chain validity intersection.
	interNotAfter := now.Add(3 * time.Minute)
	leafNotAfter := now.Add(30 * time.Minute)
	pki := buildCacheTestPKI(t, now, interNotAfter, leafNotAfter, "issuer.example")

	provider := NewX5COrKidKeyProvider(
		pki.pool,
		nil,
		WithDNSName("issuer.example"),
		WithX5CCacheTTL(10*time.Minute),
	)

	validJWK, err := JWKFromPublicKey(&pki.leafKey.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	validHdr := JWSHeader{
		Alg:     AlgES256,
		X5C:     pki.x5c,
		X5T:     pki.x5t,
		X5TS256: pki.x5tS256,
		JWK:     validJWK,
	}

	// Warm cache (miss -> put).
	if _, err := provider.ResolveKey(t.Context(), validHdr, now); err != nil {
		t.Fatalf("initial ResolveKey: %v", err)
	}
	if provider.cacheMisses.Load() != 1 || provider.cacheHits.Load() != 0 {
		t.Fatalf("after warm: misses=%d hits=%d, want 1/0", provider.cacheMisses.Load(), provider.cacheHits.Load())
	}

	// Second call within intermediate validity window hits cache.
	if _, err := provider.ResolveKey(t.Context(), validHdr, now.Add(time.Minute)); err != nil {
		t.Fatalf("cached ResolveKey: %v", err)
	}
	if provider.cacheHits.Load() != 1 {
		t.Fatalf("expected cache hit, got hits=%d", provider.cacheHits.Load())
	}

	// 1. Intermediate cert expires while leaf is still valid -> must fail closed.
	if _, err := provider.ResolveKey(t.Context(), validHdr, interNotAfter.Add(time.Second)); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("expired intermediate: got %v, want ErrUntrustedX5C", err)
	}

	// 2. Not-yet-valid verify time (before leaf NotBefore) -> must fail closed.
	if _, err := provider.ResolveKey(t.Context(), validHdr, pki.leafCert.NotBefore.Add(-time.Second)); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("not-yet-valid leaf: got %v, want ErrUntrustedX5C", err)
	}

	// 3. Mismatched x5t on warm cache -> must fail closed.
	badX5T := validHdr
	badX5T.X5T = "AAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := provider.ResolveKey(t.Context(), badX5T, now); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("mismatched x5t: got %v, want ErrUntrustedX5C", err)
	}

	// 4. Mismatched x5t#S256 on warm cache -> must fail closed.
	badX5TS256 := validHdr
	badX5TS256.X5TS256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := provider.ResolveKey(t.Context(), badX5TS256, now); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("mismatched x5t#S256: got %v, want ErrUntrustedX5C", err)
	}

	// 5. Mismatched header.JWK on warm cache -> must fail closed.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherJWK, _ := JWKFromPublicKey(&otherKey.PublicKey)
	badJWK := validHdr
	badJWK.JWK = otherJWK
	if _, err := provider.ResolveKey(t.Context(), badJWK, now); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("mismatched header.JWK: got %v, want ErrUntrustedX5C", err)
	}

	// 6. Altered x5c chain (missing intermediate) -> must miss cache and fail closed.
	alteredX5C := validHdr
	alteredX5C.X5C = []string{pki.x5c[0]}
	if _, err := provider.ResolveKey(t.Context(), alteredX5C, now); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("altered x5c: got %v, want ErrUntrustedX5C", err)
	}

	// 7. Wrong DNS SAN -> must fail closed and never cache.
	wrongDNSProvider := NewX5COrKidKeyProvider(pki.pool, nil, WithDNSName("wrong.example"))
	if _, err := wrongDNSProvider.ResolveKey(t.Context(), validHdr, now); !errors.Is(err, ErrUntrustedX5C) {
		t.Fatalf("wrong DNS SAN: got %v, want ErrUntrustedX5C", err)
	}
	if wrongDNSProvider.cache.len() != 0 {
		t.Fatalf("failed verification must not be cached, len=%d", wrongDNSProvider.cache.len())
	}

	// 8. Unsupported leaf public key (RSA) -> must fail closed with ErrAlgDisallowed and never cache.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaLeafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "issuer.example"},
		DNSNames:              []string{"issuer.example"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	rsaLeafDER, err := x509.CreateCertificate(rand.Reader, rsaLeafTmpl, pki.interCert, &rsaKey.PublicKey, pki.interKey)
	if err != nil {
		t.Fatalf("CreateCertificate(rsa): %v", err)
	}
	rsaLeafCert, _ := x509.ParseCertificate(rsaLeafDER)
	rsaProvider := NewX5COrKidKeyProvider(pki.pool, nil, WithDNSName("issuer.example"))
	rsaHdr := JWSHeader{
		Alg: AlgES256,
		X5C: EncodeX5C([]*x509.Certificate{rsaLeafCert, pki.interCert}),
	}
	if _, err := rsaProvider.ResolveKey(t.Context(), rsaHdr, now); !errors.Is(err, ErrAlgDisallowed) {
		t.Fatalf("unsupported RSA leaf key: got %v, want ErrAlgDisallowed", err)
	}
	if rsaProvider.cache.len() != 0 {
		t.Fatalf("unsupported key must not be cached, len=%d", rsaProvider.cache.len())
	}
}

func TestX5CCacheTTLExpirationAndDisable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pki := buildCacheTestPKI(t, now, now.Add(12*time.Hour), now.Add(6*time.Hour), "issuer.example")
	hdr := JWSHeader{Alg: AlgES256, X5C: pki.x5c}

	// Wall-clock TTL expiration using deterministic clock.
	var wall atomic.Int64
	wall.Store(now.UnixNano())
	prov := NewX5COrKidKeyProvider(pki.pool, nil, WithDNSName("issuer.example"), WithX5CCacheTTL(2*time.Minute))
	prov.clock = func() time.Time { return time.Unix(0, wall.Load()).UTC() }

	if _, err := prov.ResolveKey(t.Context(), hdr, now); err != nil {
		t.Fatalf("ResolveKey #1: %v", err)
	}
	if _, err := prov.ResolveKey(t.Context(), hdr, now); err != nil {
		t.Fatalf("ResolveKey #2: %v", err)
	}
	if prov.cacheHits.Load() != 1 || prov.cacheMisses.Load() != 1 {
		t.Fatalf("expected 1 hit / 1 miss, got %d/%d", prov.cacheHits.Load(), prov.cacheMisses.Load())
	}

	// Advance wall clock past TTL -> must miss and re-verify.
	wall.Store(now.Add(2*time.Minute + time.Second).UnixNano())
	if _, err := prov.ResolveKey(t.Context(), hdr, now); err != nil {
		t.Fatalf("ResolveKey #3 after wall TTL: %v", err)
	}
	if prov.cacheMisses.Load() != 2 {
		t.Fatalf("expected cache miss after wall TTL expiry, misses=%d", prov.cacheMisses.Load())
	}

	// Advance verifyNow past TTL -> must miss and re-verify.
	if _, err := prov.ResolveKey(t.Context(), hdr, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("ResolveKey #4 after verifyNow TTL: %v", err)
	}
	if prov.cacheMisses.Load() != 3 {
		t.Fatalf("expected cache miss after verifyNow TTL expiry, misses=%d", prov.cacheMisses.Load())
	}

	// Disabled cache via TTL <= 0 or MaxEntries <= 0.
	for _, opt := range []X5COption{
		WithX5CCacheTTL(0),
		WithX5CCacheTTL(-time.Second),
		WithX5CCacheMaxEntries(0),
	} {
		disabled := NewX5COrKidKeyProvider(pki.pool, nil, WithDNSName("issuer.example"), opt)
		if disabled.cache != nil {
			t.Fatal("expected cache to be nil when disabled")
		}
		if _, err := disabled.ResolveKey(t.Context(), hdr, now); err != nil {
			t.Fatalf("disabled ResolveKey #1: %v", err)
		}
		if _, err := disabled.ResolveKey(t.Context(), hdr, now); err != nil {
			t.Fatalf("disabled ResolveKey #2: %v", err)
		}
		if disabled.cacheHits.Load() != 0 || disabled.cacheMisses.Load() != 2 {
			t.Fatalf("disabled cache should never hit: hits=%d misses=%d", disabled.cacheHits.Load(), disabled.cacheMisses.Load())
		}
	}
}

func TestX5CCacheBoundedEvictionAndConcurrency(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pki := buildCacheTestPKI(t, now, now.Add(12*time.Hour), now.Add(6*time.Hour), "issuer.example")

	const maxEntries = 4
	const totalChains = 12
	provider := NewX5COrKidKeyProvider(
		pki.pool,
		nil,
		WithDNSName("issuer.example"),
		WithX5CCacheMaxEntries(maxEntries),
	)

	headers := make([]JWSHeader, 0, totalChains)
	for i := range totalChains {
		_, leafCert := issueCacheTestLeaf(t, pki.interCert, pki.interKey, now.Add(-time.Hour), now.Add(6*time.Hour), "issuer.example", int64(100+i))
		headers = append(headers, JWSHeader{
			Alg: AlgES256,
			X5C: EncodeX5C([]*x509.Certificate{leafCert, pki.interCert}),
		})
	}

	// Sequential insertion proves strict upper bound.
	for i, hdr := range headers {
		if _, err := provider.ResolveKey(t.Context(), hdr, now); err != nil {
			t.Fatalf("ResolveKey(%d): %v", i, err)
		}
		if got := provider.cache.len(); got > maxEntries {
			t.Fatalf("cache len %d exceeded maxEntries %d", got, maxEntries)
		}
	}
	if got := provider.cache.len(); got != maxEntries {
		t.Fatalf("cache len = %d, want %d", got, maxEntries)
	}

	// Concurrent ResolveKey calls across goroutines under -race.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 25 {
				hdr := headers[(worker+i)%len(headers)]
				if _, err := provider.ResolveKey(t.Context(), hdr, now); err != nil {
					t.Errorf("concurrent ResolveKey(%d,%d): %v", worker, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if got := provider.cache.len(); got > maxEntries {
		t.Fatalf("post-concurrency cache len %d exceeded maxEntries %d", got, maxEntries)
	}
}

func TestVerifyChainSinglePassAndCustomKeyProviderFallback(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pki := buildCacheTestPKI(t, now, now.Add(12*time.Hour), now.Add(6*time.Hour), "issuer.example")

	sdToken, err := IssueSDJWT(pki.leafKey, map[string]any{
		"iss": "https://issuer.example",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"sub": "user_1",
	}, IssueOptions{
		X5C: pki.x5c,
	})
	if err != nil {
		t.Fatalf("IssueSDJWT: %v", err)
	}

	// 1. X5COrKidKeyProvider: single-pass header decode, zero duplicate x5c parse in verifySegments, and cache hit on repeat.
	provider := NewX5COrKidKeyProvider(pki.pool, nil, WithDNSName("issuer.example"))
	for call := 1; call <= 2; call++ {
		counters := &verifyDebugCounters{}
		ctx := context.WithValue(t.Context(), verifyDebugCountersKey{}, counters)
		if _, err := VerifyChain(ctx, sdToken, VerifyChainOptions{
			RootKeyProvider:              provider,
			Now:                          now,
			AllowMissingExpectedAudNonce: true,
		}); err != nil {
			t.Fatalf("VerifyChain call %d: %v", call, err)
		}
		if got := counters.headerDecodes.Load(); got != 1 {
			t.Fatalf("call %d: headerDecodes = %d, want 1 (single-pass)", call, got)
		}
		if got := counters.verifySegmentsX5CJobs.Load(); got != 0 {
			t.Fatalf("call %d: verifySegmentsX5CJobs = %d, want 0 (shared x5c state)", call, got)
		}
	}
	if provider.cacheMisses.Load() != 1 || provider.cacheHits.Load() != 1 {
		t.Fatalf("expected 1 miss and 1 hit across 2 calls, got misses=%d hits=%d", provider.cacheMisses.Load(), provider.cacheHits.Load())
	}

	// 2. Custom third-party KeyProvider (not X5COrKidKeyProvider) must still execute full x5c consistency check in verifySegments.
	customCounters := &verifyDebugCounters{}
	customCtx := context.WithValue(t.Context(), verifyDebugCountersKey{}, customCounters)
	customProvider := KeyProviderFunc(func(_ context.Context, _ JWSHeader, _ time.Time) (crypto.PublicKey, error) {
		return &pki.leafKey.PublicKey, nil
	})
	if _, err := VerifyChain(customCtx, sdToken, VerifyChainOptions{
		RootKeyProvider:              customProvider,
		Now:                          now,
		AllowMissingExpectedAudNonce: true,
	}); err != nil {
		t.Fatalf("VerifyChain(custom provider): %v", err)
	}
	if got := customCounters.headerDecodes.Load(); got != 1 {
		t.Fatalf("custom provider headerDecodes = %d, want 1", got)
	}
	if got := customCounters.verifySegmentsX5CJobs.Load(); got != 1 {
		t.Fatalf("custom provider verifySegmentsX5CJobs = %d, want 1 (must not skip x5c check)", got)
	}

	// 3. Custom KeyProvider returning a wrong key for an x5c-carrying token must fail closed in verifySegments.
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongProvider := KeyProviderFunc(func(_ context.Context, _ JWSHeader, _ time.Time) (crypto.PublicKey, error) {
		return &wrongKey.PublicKey, nil
	})
	if _, err := VerifyChain(t.Context(), sdToken, VerifyChainOptions{
		RootKeyProvider:              wrongProvider,
		Now:                          now,
		AllowMissingExpectedAudNonce: true,
	}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("custom provider wrong key: got %v, want ErrSignatureInvalid", err)
	}
}
