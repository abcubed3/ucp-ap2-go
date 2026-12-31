package ap2bridge

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/internal/jwkcache"
)

func TestSigningKeyToJWKAndPublicKeyCacheAndValidation(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK, err := vdc.JWKFromPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecKey := discovery.SigningKey{
		Kty: ecJWK.Kty,
		Crv: ecJWK.Crv,
		X:   ecJWK.X,
		Y:   ecJWK.Y,
		Kid: "ap2-ec-1",
		Use: "sig",
		Alg: "ES256",
	}

	_, pub1, err := signingKeyToJWKAndPublicKey(ecKey)
	if err != nil {
		t.Fatalf("signingKeyToJWKAndPublicKey(EC, 1): %v", err)
	}
	_, pub2, err := signingKeyToJWKAndPublicKey(ecKey)
	if err != nil {
		t.Fatalf("signingKeyToJWKAndPublicKey(EC, 2): %v", err)
	}
	if pub1 != pub2 {
		t.Fatal("expected cached *ecdsa.PublicKey pointer on repeat call")
	}

	// Even when coordinates are cached, invalid Use or Alg must still fail with vdc.ErrInvalidJWK.
	badUse := ecKey
	badUse.Use = "enc"
	if _, _, err := signingKeyToJWKAndPublicKey(badUse); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("bad Use err = %v, want vdc.ErrInvalidJWK", err)
	}
	badAlg := ecKey
	badAlg.Alg = "EdDSA"
	if _, _, err := signingKeyToJWKAndPublicKey(badAlg); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("bad Alg err = %v, want vdc.ErrInvalidJWK", err)
	}

	// Ed25519 key caches and rejects unexpected y coordinate without caching.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edJWK, err := vdc.JWKFromPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edKey := discovery.SigningKey{
		Kty: edJWK.Kty,
		Crv: edJWK.Crv,
		X:   edJWK.X,
		Kid: "ap2-ed-1",
		Use: "sig",
		Alg: "EdDSA",
	}
	if _, gotPub, err := signingKeyToJWKAndPublicKey(edKey); err != nil {
		t.Fatalf("signingKeyToJWKAndPublicKey(Ed25519): %v", err)
	} else if gotEd, ok := gotPub.(ed25519.PublicKey); !ok || !gotEd.Equal(edPub) {
		t.Fatalf("got %T, want matching ed25519.PublicKey", gotPub)
	}

	badEd := edKey
	badEd.Y = "unexpected"
	if _, _, err := signingKeyToJWKAndPublicKey(badEd); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("Ed25519 with y err = %v, want vdc.ErrInvalidJWK", err)
	}
	if _, cached := jwkcache.Default().Get(jwkcache.Key{Kty: badEd.Kty, Crv: badEd.Crv, X: badEd.X, Y: badEd.Y}); cached {
		t.Fatal("invalid Ed25519 key with y coordinate was inserted into jwkcache")
	}

	// Off-curve P-256 key must fail with vdc.ErrInvalidJWK and never be cached.
	zeros := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	offCurve := discovery.SigningKey{Kty: "EC", Crv: "P-256", Kid: "bad", X: zeros, Y: zeros}
	if _, _, err := signingKeyToJWKAndPublicKey(offCurve); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("off-curve err = %v, want vdc.ErrInvalidJWK", err)
	}
	if _, cached := jwkcache.Default().Get(jwkcache.Key{Kty: offCurve.Kty, Crv: offCurve.Crv, X: offCurve.X, Y: offCurve.Y}); cached {
		t.Fatal("off-curve key was inserted into jwkcache")
	}
}

func BenchmarkResolveAuthKeyWithProfile(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	jwk, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	prof := &discovery.Profile{
		Keys: []discovery.SigningKey{
			{Kty: jwk.Kty, Crv: jwk.Crv, X: jwk.X, Y: jwk.Y, Kid: "merch-1", Use: "sig", Alg: "ES256"},
		},
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"merch-1"}`))
	token := hdr + "..sig"
	cfg := verifyAuthConfig{profile: prof}
	if _, err := resolveAuthKey(token, cfg); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := resolveAuthKey(token, cfg); err != nil {
			b.Fatal(err)
		}
	}
}
