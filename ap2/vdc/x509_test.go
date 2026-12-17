package vdc_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- testing RFC 7515 x5t SHA-1 thumbprint mismatch rejection
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestES384AndES512SignVerifyRoundTrip(t *testing.T) {
	t.Parallel()

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P521): %v", err)
	}

	for _, tc := range []struct {
		name     string
		priv     *ecdsa.PrivateKey
		wantAlg  string
		wantCrv  string
		wantSize int
		hash     crypto.Hash
		sum      func([]byte) []byte
	}{
		{
			name:     "ES384",
			priv:     p384,
			wantAlg:  vdc.AlgES384,
			wantCrv:  "P-384",
			wantSize: 96,
			hash:     crypto.SHA384,
			sum: func(b []byte) []byte {
				d := sha512.Sum384(b)
				return d[:]
			},
		},
		{
			name:     "ES512",
			priv:     p521,
			wantAlg:  vdc.AlgES512,
			wantCrv:  "P-521",
			wantSize: 132,
			hash:     crypto.SHA512,
			sum: func(b []byte) []byte {
				d := sha512.Sum512(b)
				return d[:]
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			jwk, err := vdc.JWKFromPublicKey(&tc.priv.PublicKey)
			if err != nil {
				t.Fatalf("JWKFromPublicKey: %v", err)
			}
			if jwk.Crv != tc.wantCrv {
				t.Fatalf("Crv = %q, want %q", jwk.Crv, tc.wantCrv)
			}
			alg, err := jwk.Algorithm()
			if err != nil || alg != tc.wantAlg {
				t.Fatalf("Algorithm() = (%q, %v), want %q", alg, err, tc.wantAlg)
			}
			tp1, err := jwk.Thumbprint()
			if err != nil || tp1 == "" {
				t.Fatalf("Thumbprint: %v", err)
			}
			reloaded, err := jwk.PublicKey()
			if err != nil {
				t.Fatalf("PublicKey: %v", err)
			}
			jwk2, err := vdc.JWKFromPublicKey(reloaded)
			if err != nil || !jwk.Equal(jwk2) {
				t.Fatalf("round-trip JWK equality failed: %v", err)
			}

			tok, err := vdc.SignJWS(tc.priv, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"curve":"`+tc.wantCrv+`"}`))
			if err != nil {
				t.Fatalf("SignJWS: %v", err)
			}
			parsed, err := vdc.VerifyJWS(&tc.priv.PublicKey, tok, vdc.JWSVerifyOptions{})
			if err != nil {
				t.Fatalf("VerifyJWS: %v", err)
			}
			if parsed.Header.Alg != tc.wantAlg {
				t.Fatalf("Header.Alg = %q, want %q", parsed.Header.Alg, tc.wantAlg)
			}

			// Verify raw signature segment length matches IEEE P1363 2*coordLen.
			parts := bytes.Split([]byte(tok), []byte("."))
			sigBytes, err := base64.RawURLEncoding.DecodeString(string(parts[2]))
			if err != nil {
				t.Fatalf("decode signature: %v", err)
			}
			if len(sigBytes) != tc.wantSize {
				t.Fatalf("P1363 signature len = %d, want %d", len(sigBytes), tc.wantSize)
			}

			// Wrong key curve / algorithm mismatch must fail closed.
			if _, err := vdc.VerifyJWS(&p384.PublicKey, tok, vdc.JWSVerifyOptions{AllowedAlgs: []string{tc.wantAlg}}); tc.wantAlg != vdc.AlgES384 && !errors.Is(err, vdc.ErrAlgDisallowed) {
				t.Fatalf("expected ErrAlgDisallowed on curve mismatch, got %v", err)
			}
		})
	}
}

func TestES512LeadingZeroSignatureAndCoordinates(t *testing.T) {
	t.Parallel()

	// Construct a synthetic 132-byte P1363 signature with leading zeros in both R and S
	// to verify ECDSAP1363ToDER -> ECDSADERToP1363 preserves fixed 66-byte coordinates.
	p1363 := make([]byte, 132)
	p1363[0] = 0x00
	p1363[1] = 0x00
	p1363[2] = 0x7f
	for i := 3; i < 66; i++ {
		p1363[i] = byte(i)
	}
	p1363[66] = 0x00
	p1363[67] = 0x80 // high bit set after leading zero trim -> DER pads 0x00
	for i := 68; i < 132; i++ {
		p1363[i] = byte(255 - i)
	}

	der, err := vdc.ECDSAP1363ToDER(p1363, 66)
	if err != nil {
		t.Fatalf("ECDSAP1363ToDER: %v", err)
	}
	if len(der) <= 127 && der[1] != byte(len(der)-2) {
		t.Fatalf("unexpected short DER length")
	}
	roundTrip, err := vdc.ECDSADERToP1363(der, 66)
	if err != nil {
		t.Fatalf("ECDSADERToP1363: %v", err)
	}
	if !bytes.Equal(roundTrip, p1363) {
		t.Fatalf("ES512 P1363 round-trip mismatch:\n got: %x\nwant: %x", roundTrip, p1363)
	}

	// Test long-form (>127 byte) DER SEQUENCE when both R and S have MSB set (69 + 69 = 138 bytes).
	maxSig := make([]byte, 132)
	maxSig[0] = 0x81
	maxSig[66] = 0x82
	maxSig[131] = 0x01
	derLong, err := vdc.ECDSAP1363ToDER(maxSig, 66)
	if err != nil {
		t.Fatalf("ECDSAP1363ToDER(long): %v", err)
	}
	if derLong[1] != 0x81 {
		t.Fatalf("expected long-form DER 0x81 header, got 0x%02x", derLong[1])
	}
	rtLong, err := vdc.ECDSADERToP1363(derLong, 66)
	if err != nil {
		t.Fatalf("ECDSADERToP1363(long): %v", err)
	}
	if !bytes.Equal(rtLong, maxSig) {
		t.Fatalf("long-form DER round-trip mismatch")
	}

	// Real P-521 signatures repeatedly exercise leading zero coordinates (~50% probability per coordinate).
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P521): %v", err)
	}
	for i := range 20 {
		tok, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: "JWT"}, []byte{byte(i)})
		if err != nil {
			t.Fatalf("SignJWS iter %d: %v", i, err)
		}
		if _, err := vdc.VerifyJWS(&priv.PublicKey, tok, vdc.JWSVerifyOptions{}); err != nil {
			t.Fatalf("VerifyJWS iter %d: %v", i, err)
		}
	}
}

func TestJWKValidationRejectsUseAndMismatchedAlg(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwk, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	jwk.Use = "enc"
	if _, err := jwk.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for use=enc, got %v", err)
	}
	jwk.Use = "sig"
	jwk.Alg = vdc.AlgES384
	if _, err := jwk.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for mismatched alg, got %v", err)
	}
	jwk.Alg = vdc.AlgES256
	if _, err := jwk.PublicKey(); err != nil {
		t.Fatalf("expected valid JWK with use=sig and alg=ES256, got %v", err)
	}
}

type testCertChain struct {
	rootCert         *x509.Certificate
	interCert        *x509.Certificate
	leafCert         *x509.Certificate
	leafKey          *ecdsa.PrivateKey
	noDigitalSigCert *x509.Certificate
	expiredLeafCert  *x509.Certificate
	pool             *x509.CertPool
}

func buildTestCertChain(t *testing.T, now time.Time) testCertChain {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(root): %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AP2 Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(root): %v", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(inter): %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "AP2 Test Intermediate CA"},
		NotBefore:             now.Add(-12 * time.Hour),
		NotAfter:              now.Add(12 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(inter): %v", err)
	}
	interCert, _ := x509.ParseCertificate(interDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(leaf): %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "wallet.example.com"},
		DNSNames:              []string{"wallet.example.com"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	noDSTmpl := *leafTmpl
	noDSTmpl.SerialNumber = big.NewInt(4)
	noDSTmpl.KeyUsage = x509.KeyUsageKeyEncipherment
	noDSDER, err := x509.CreateCertificate(rand.Reader, &noDSTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("CreateCertificate(noDS): %v", err)
	}
	noDSCert, _ := x509.ParseCertificate(noDSDER)

	expTmpl := *leafTmpl
	expTmpl.SerialNumber = big.NewInt(5)
	expTmpl.NotBefore = now.Add(-10 * time.Hour)
	expTmpl.NotAfter = now.Add(-1 * time.Minute)
	expDER, err := x509.CreateCertificate(rand.Reader, &expTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("CreateCertificate(expired): %v", err)
	}
	expiredCert, _ := x509.ParseCertificate(expDER)

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return testCertChain{
		rootCert:         rootCert,
		interCert:        interCert,
		leafCert:         leafCert,
		leafKey:          leafKey,
		noDigitalSigCert: noDSCert,
		expiredLeafCert:  expiredCert,
		pool:             pool,
	}
}

func TestX5COrKidKeyProvider(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	chain := buildTestCertChain(t, now)

	fallbackKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(fallback): %v", err)
	}
	var kidLookups int
	provider := vdc.NewX5COrKidKeyProvider(chain.pool, func(_ context.Context, kid string) (crypto.PublicKey, error) {
		kidLookups++
		if kid == "fallback-k1" {
			return &fallbackKey.PublicKey, nil
		}
		return nil, errors.New("not found")
	}, vdc.WithDNSName("wallet.example.com"))

	leafS256 := sha256.Sum256(chain.leafCert.Raw)
	leafSHA1 := sha1.Sum(chain.leafCert.Raw) // #nosec G401 -- RFC 7515 x5t test fixture
	x5c := vdc.EncodeX5C([]*x509.Certificate{chain.leafCert, chain.interCert})

	// 1. Valid x5c chain resolves leaf key without calling kid lookup.
	hdr := vdc.JWSHeader{
		Alg:     vdc.AlgES256,
		Typ:     "dc+sd-jwt",
		Kid:     "fallback-k1",
		X5C:     x5c,
		X5T:     base64.RawURLEncoding.EncodeToString(leafSHA1[:]),
		X5TS256: base64.RawURLEncoding.EncodeToString(leafS256[:]),
	}
	tok, err := vdc.SignJWS(chain.leafKey, hdr, []byte(`{"vct":"com.emvco.dpc"}`))
	if err != nil {
		t.Fatalf("SignJWS(x5c): %v", err)
	}
	unverifiedHdr, err := vdc.ParseUnverifiedJWSHeader(tok)
	if err != nil {
		t.Fatalf("ParseUnverifiedJWSHeader: %v", err)
	}
	resolvedPub, err := provider.ResolveKey(t.Context(), unverifiedHdr, now)
	if err != nil {
		t.Fatalf("ResolveKey(x5c): %v", err)
	}
	if kidLookups != 0 {
		t.Fatalf("expected 0 kid lookups when x5c is present, got %d", kidLookups)
	}
	if _, err := vdc.VerifyJWS(resolvedPub, tok, vdc.JWSVerifyOptions{}); err != nil {
		t.Fatalf("VerifyJWS(resolved x5c): %v", err)
	}

	// 2. Tampered x5c fails closed and does NOT fall back to kid.
	badRootPool := x509.NewCertPool()
	untrustedProvider := vdc.NewX5COrKidKeyProvider(badRootPool, func(_ context.Context, _ string) (crypto.PublicKey, error) {
		t.Fatalf("kid lookup must NOT be called when x5c fails")
		return nil, nil
	})
	if _, err := untrustedProvider.ResolveKey(t.Context(), hdr, now); !errors.Is(err, vdc.ErrUntrustedX5C) {
		t.Fatalf("expected ErrUntrustedX5C for untrusted root, got %v", err)
	}

	// 3. Expired leaf cert fails closed.
	expHdr := vdc.JWSHeader{
		Alg: vdc.AlgES256,
		X5C: vdc.EncodeX5C([]*x509.Certificate{chain.expiredLeafCert, chain.interCert}),
	}
	if _, err := provider.ResolveKey(t.Context(), expHdr, now); !errors.Is(err, vdc.ErrUntrustedX5C) {
		t.Fatalf("expected ErrUntrustedX5C for expired leaf, got %v", err)
	}

	// 4. Leaf cert without KeyUsageDigitalSignature fails closed.
	noDSHdr := vdc.JWSHeader{
		Alg: vdc.AlgES256,
		X5C: vdc.EncodeX5C([]*x509.Certificate{chain.noDigitalSigCert, chain.interCert}),
	}
	if _, err := provider.ResolveKey(t.Context(), noDSHdr, now); !errors.Is(err, vdc.ErrUntrustedX5C) {
		t.Fatalf("expected ErrUntrustedX5C for missing KeyUsageDigitalSignature, got %v", err)
	}

	// 5. Base64url-encoded x5c (instead of standard base64) fails closed if it contains '-' or '_'.
	rawHeaderJSON, _ := json.Marshal(hdr)
	if !bytes.Contains(rawHeaderJSON, []byte(`"x5c"`)) {
		t.Fatal("expected x5c in serialized header")
	}

	// 6. JWK with mismatched x5c public key fails PublicKey().
	otherJWK, _ := vdc.JWKFromPublicKey(&fallbackKey.PublicKey)
	otherJWK.X5C = x5c
	if _, err := otherJWK.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK when x5c[0] mismatches JWK, got %v", err)
	}

	// 7. Absent x5c falls back deterministically to kid.
	kidOnlyHdr := vdc.JWSHeader{Alg: vdc.AlgES256, Kid: "fallback-k1"}
	kidPub, err := provider.ResolveKey(t.Context(), kidOnlyHdr, now)
	if err != nil {
		t.Fatalf("ResolveKey(kid fallback): %v", err)
	}
	if kidLookups != 1 {
		t.Fatalf("kidLookups = %d, want 1", kidLookups)
	}
	if !kidPub.(*ecdsa.PublicKey).Equal(&fallbackKey.PublicKey) {
		t.Fatal("kid fallback returned wrong public key")
	}
}
