package vdc_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func TestES256DERToP1363RoundTrip(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256) failed: %v", err)
	}
	digest := sha256.Sum256([]byte("ap2-es256-test-payload"))
	der, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("SignASN1() failed: %v", err)
	}

	p1363, err := vdc.ES256DERToP1363(der)
	if err != nil {
		t.Fatalf("ES256DERToP1363() failed: %v", err)
	}
	if len(p1363) != 64 {
		t.Fatalf("P1363 length = %d, want 64", len(p1363))
	}

	derRoundTrip, err := vdc.ES256P1363ToDER(p1363)
	if err != nil {
		t.Fatalf("ES256P1363ToDER() failed: %v", err)
	}
	if !bytes.Equal(der, derRoundTrip) {
		t.Fatalf("DER round-trip mismatch:\n got: %x\nwant: %x", derRoundTrip, der)
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], derRoundTrip) {
		t.Fatal("ecdsa.VerifyASN1 failed on round-tripped DER signature")
	}

	jws, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("SignJWS() failed: %v", err)
	}
	parsed, err := vdc.VerifyJWS(&priv.PublicKey, jws, vdc.JWSVerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyJWS() failed: %v", err)
	}
	if parsed.Header.Alg != vdc.AlgES256 {
		t.Fatalf("Alg = %q, want %q", parsed.Header.Alg, vdc.AlgES256)
	}
}

func TestEdDSASignVerify(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey() failed: %v", err)
	}

	jwk, err := vdc.JWKFromPublicKey(pub)
	if err != nil {
		t.Fatalf("JWKFromPublicKey() failed: %v", err)
	}
	tp1, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint() failed: %v", err)
	}
	reloaded, err := jwk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey() failed: %v", err)
	}
	jwk2, err := vdc.JWKFromPublicKey(reloaded)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(reloaded) failed: %v", err)
	}
	if !jwk.Equal(jwk2) {
		t.Fatalf("JWK equality failed for thumbprint %q", tp1)
	}

	payload := []byte(`{"mandate_id":"mnd_ed_1","amount_minor":5000}`)
	tok, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: "ap2+jwt"}, payload)
	if err != nil {
		t.Fatalf("SignJWS(EdDSA) failed: %v", err)
	}
	parsed, err := vdc.VerifyJWS(pub, tok, vdc.JWSVerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyJWS(EdDSA) failed: %v", err)
	}
	if parsed.Header.Alg != vdc.AlgEdDSA {
		t.Fatalf("Alg = %q, want %q", parsed.Header.Alg, vdc.AlgEdDSA)
	}

	// Detached JWS round-trip.
	detached, err := vdc.SignDetachedJWS(priv, vdc.JWSHeader{Alg: vdc.AlgEdDSA}, payload)
	if err != nil {
		t.Fatalf("SignDetachedJWS() failed: %v", err)
	}
	if _, err := vdc.VerifyDetachedJWS(pub, detached, payload, vdc.JWSVerifyOptions{}); err != nil {
		t.Fatalf("VerifyDetachedJWS() failed: %v", err)
	}
}

func TestSDJWTSelectiveDisclosureAndKBHash(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(issuer) failed: %v", err)
	}
	_, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(holder) failed: %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(holderPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(holder) failed: %v", err)
	}

	now := time.Unix(1750000000, 0)
	sdJWT, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
		"mandate_id":       "mnd_sd_1",
		"iat":              now.Unix(),
		"exp":              now.Add(10 * time.Minute).Unix(),
		"payer_id":         "payer_secret_1",
		"shipping_address": "123 Market St",
		"constraints":      map[string]any{"currency": "USD", "max_minor": 10000},
	}, vdc.IssueOptions{
		CNF:                 holderJWK,
		SelectivelyDisclose: []string{"payer_id", "shipping_address", "constraints"},
	})
	if err != nil {
		t.Fatalf("IssueSDJWT() failed: %v", err)
	}

	// Select only "constraints" and "payer_id", withholding "shipping_address".
	presented, err := vdc.SelectDisclosures(sdJWT, "constraints", "payer_id")
	if err != nil {
		t.Fatalf("SelectDisclosures() failed: %v", err)
	}
	withKB, err := vdc.AttachKeyBinding(presented, holderPriv, vdc.KeyBindingOptions{
		Audience: "merchant.example.com",
		Nonce:    "nonce-xyz",
		IssuedAt: now.Unix(),
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding() failed: %v", err)
	}

	parsed, err := vdc.ParseAndVerifySDJWT(withKB, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
		RequiredClaims:    []string{"constraints", "payer_id"},
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "nonce-xyz",
	})
	if err != nil {
		t.Fatalf("ParseAndVerifySDJWT() failed: %v", err)
	}
	if !parsed.HasKeyBinding || parsed.KBHeader.Typ != vdc.KeyBindingJWTTyp {
		t.Fatalf("expected kb+jwt typ %q, got %+v", vdc.KeyBindingJWTTyp, parsed.KBHeader)
	}
	if parsed.UnresolvedDigests != 1 {
		t.Fatalf("UnresolvedDigests = %d, want 1 (withheld shipping_address)", parsed.UnresolvedDigests)
	}
	if _, hasShipping := parsed.Claims["shipping_address"]; hasShipping {
		t.Fatal("withheld disclosure shipping_address should not be in reconstructed claims")
	}
	if parsed.Claims["payer_id"] != "payer_secret_1" {
		t.Fatalf("payer_id = %v, want payer_secret_1", parsed.Claims["payer_id"])
	}

	// Stripping a required disclosure must break sd_hash or required claim resolution.
	withoutRequired, err := vdc.SelectDisclosures(sdJWT, "payer_id")
	if err != nil {
		t.Fatalf("SelectDisclosures() failed: %v", err)
	}
	withoutRequiredKB, err := vdc.AttachKeyBinding(withoutRequired, holderPriv, vdc.KeyBindingOptions{IssuedAt: now.Unix()})
	if err != nil {
		t.Fatalf("AttachKeyBinding() failed: %v", err)
	}
	_, err = vdc.ParseAndVerifySDJWT(withoutRequiredKB, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
		RequiredClaims:    []string{"constraints"},
	})
	if !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("expected ErrDisclosureTampered for stripped required disclosure, got %v", err)
	}

	// Tampering sd_hash inside KB-JWT by altering a character before '~kb'.
	parts := strings.Split(withKB, "~")
	tamperedToken := parts[0] + "~" + parts[len(parts)-1]
	_, err = vdc.ParseAndVerifySDJWT(tamperedToken, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
	})
	if !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("expected ErrDisclosureTampered for sd_hash mismatch, got %v", err)
	}
}

func TestRejectAlgNoneAndUnknownCrit(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() failed: %v", err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey() failed: %v", err)
	}

	encode := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}

	// 1. alg: "none"
	algNoneTok := encode(map[string]any{"alg": "none", "typ": "JWT"}) + "." + encode(map[string]any{"ok": true}) + ".AAAA"
	_, err = vdc.VerifyJWS(&priv.PublicKey, algNoneTok, vdc.JWSVerifyOptions{})
	if !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("alg=none: got %v, want ErrAlgDisallowed", err)
	}

	// 2. Unknown crit header
	critHdr := encode(map[string]any{"alg": "ES256", "crit": []string{"x-custom"}, "x-custom": true})
	critPay := encode(map[string]any{"ok": true})
	digest := sha256.Sum256([]byte(critHdr + "." + critPay))
	der, _ := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	p1363, _ := vdc.ES256DERToP1363(der)
	critTok := critHdr + "." + critPay + "." + base64.RawURLEncoding.EncodeToString(p1363)
	_, err = vdc.VerifyJWS(&priv.PublicKey, critTok, vdc.JWSVerifyOptions{})
	if !errors.Is(err, vdc.ErrCritUnsupported) {
		t.Fatalf("unknown crit: got %v, want ErrCritUnsupported", err)
	}

	// 3. Mismatched key/algorithm pair (EdDSA token verified with ECDSA key)
	edTok, err := vdc.SignJWS(edPriv, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("SignJWS(EdDSA) failed: %v", err)
	}
	_, err = vdc.VerifyJWS(&priv.PublicKey, edTok, vdc.JWSVerifyOptions{})
	if !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("mismatched key/alg: got %v, want ErrAlgDisallowed", err)
	}
}

func TestSDJWTMalformedDisclosuresAndKBErrors(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(issuer) failed: %v", err)
	}
	_, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(holder) failed: %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(holderPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(holder) failed: %v", err)
	}

	makeMalformedToken := func(t *testing.T, rawDisclosure string) string {
		t.Helper()
		encDisc := base64.RawURLEncoding.EncodeToString([]byte(rawDisclosure))
		digest := vdc.DigestToken(encDisc)
		payloadBytes, err := json.Marshal(map[string]any{
			"mandate_id": "mnd_bad_disc",
			"_sd_alg":    vdc.HashAlgSHA256,
			"_sd":        []string{digest},
		})
		if err != nil {
			t.Fatalf("json.Marshal() failed: %v", err)
		}
		issuerJWS, err := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payloadBytes)
		if err != nil {
			t.Fatalf("SignJWS() failed: %v", err)
		}
		return issuerJWS + "~" + encDisc + "~"
	}

	for _, tc := range []struct {
		name          string
		rawDisclosure string
	}{
		{
			name:          "TrailingGarbageBytes",
			rawDisclosure: `["salt","claim","val"]trailing`,
		},
		{
			name:          "DuplicateObjectKeysInDisclosedValue",
			rawDisclosure: `["salt","claim",{"a":1,"a":2}]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tok := makeMalformedToken(t, tc.rawDisclosure)
			_, err := vdc.ParseAndVerifySDJWT(tok, vdc.VerifySDJWTOptions{
				IssuerKey: &issuerPriv.PublicKey,
			})
			if !errors.Is(err, vdc.ErrDisclosureTampered) {
				t.Fatalf("ParseAndVerifySDJWT(%s): got %v, want ErrDisclosureTampered", tc.name, err)
			}
			_, err = vdc.SelectDisclosures(tok, "claim")
			if !errors.Is(err, vdc.ErrDisclosureTampered) {
				t.Fatalf("SelectDisclosures(%s): got %v, want ErrDisclosureTampered", tc.name, err)
			}
		})
	}

	// Verify KB-JWT alg/crit error propagation via errors.Is in ParseAndVerifySDJWT.
	now := time.Unix(1750000000, 0)
	sdJWT, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
		"mandate_id": "mnd_kb_err",
		"iat":        now.Unix(),
	}, vdc.IssueOptions{CNF: holderJWK})
	if err != nil {
		t.Fatalf("IssueSDJWT() failed: %v", err)
	}
	withKB, err := vdc.AttachKeyBinding(sdJWT, holderPriv, vdc.KeyBindingOptions{IssuedAt: now.Unix()})
	if err != nil {
		t.Fatalf("AttachKeyBinding() failed: %v", err)
	}
	_, err = vdc.ParseAndVerifySDJWT(withKB, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		AllowedAlgs:       []string{vdc.AlgES256}, // disallows holder's EdDSA KB-JWT
		RequireKeyBinding: true,
	})
	if !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("disallowed KB-JWT alg: got %v, want ErrAlgDisallowed", err)
	}

	critKBHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","crit":["x-ext"],"typ":"kb+jwt","x-ext":1}`))
	critKBPay := base64.RawURLEncoding.EncodeToString([]byte(`{"iat":1750000000,"sd_hash":"` + vdc.DigestToken(sdJWT) + `"}`))
	critKBSig := ed25519.Sign(holderPriv, []byte(critKBHdr+"."+critKBPay))
	critKBTok := sdJWT + critKBHdr + "." + critKBPay + "." + base64.RawURLEncoding.EncodeToString(critKBSig)
	_, err = vdc.ParseAndVerifySDJWT(critKBTok, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
	})
	if !errors.Is(err, vdc.ErrCritUnsupported) {
		t.Fatalf("unsupported KB-JWT crit: got %v, want ErrCritUnsupported", err)
	}

	// Reject string NumericDate exp and stale kb+jwt iat.
	strExpTok, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
		"mandate_id": "mnd_str_exp",
		"exp":        "9999999999",
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(str exp): %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(strExpTok, vdc.VerifySDJWTOptions{
		IssuerKey: &issuerPriv.PublicKey,
		Now:       now,
	}); !errors.Is(err, vdc.ErrExpired) {
		t.Fatalf("string exp claim: got %v, want ErrExpired", err)
	}

	if _, err := vdc.ParseAndVerifySDJWT(withKB, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now.Add(10 * time.Minute),
		RequireKeyBinding: true,
	}); !errors.Is(err, vdc.ErrExpired) {
		t.Fatalf("stale kb+jwt iat: got %v, want ErrExpired", err)
	}
}

func BenchmarkSignVerifyJWS(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(P256): %v", err)
	}
	payload := []byte(`{"mandate_id":"mnd_bench","total":{"amount_minor":4200,"currency":"USD"}}`)
	hdr := vdc.JWSHeader{Typ: "dc+sd-jwt", Kid: "bench-es256"}

	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignJWS(priv, hdr, payload)
		if err != nil {
			b.Fatalf("SignJWS: %v", err)
		}
		if _, err := vdc.VerifyJWS(&priv.PublicKey, tok, vdc.JWSVerifyOptions{ExpectedTyp: "dc+sd-jwt"}); err != nil {
			b.Fatalf("VerifyJWS: %v", err)
		}
	}
}

func BenchmarkIssueVerifySDJWT(b *testing.B) {
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(issuer): %v", err)
	}
	_, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(holder): %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(holderPriv.Public())
	if err != nil {
		b.Fatalf("JWKFromPublicKey: %v", err)
	}
	now := time.Unix(1750000000, 0)
	claims := map[string]any{
		"mandate_id":  "mnd_bench_sd",
		"constraints": map[string]any{"max_amount": map[string]any{"amount_minor": 25000, "currency": "USD"}},
		"iat":         now.Unix(),
		"exp":         now.Add(1 * time.Hour).Unix(),
	}
	sdJWT, err := vdc.IssueSDJWT(issuerPriv, claims, vdc.IssueOptions{
		CNF:                 holderJWK,
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		b.Fatalf("IssueSDJWT: %v", err)
	}
	withKB, err := vdc.AttachKeyBinding(sdJWT, holderPriv, vdc.KeyBindingOptions{
		Audience: "merchant.example.com",
		Nonce:    "bench-nonce",
		IssuedAt: now.Unix(),
	})
	if err != nil {
		b.Fatalf("AttachKeyBinding: %v", err)
	}
	opts := vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now.Add(30 * time.Second),
		RequireKeyBinding: true,
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "bench-nonce",
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.ParseAndVerifySDJWT(withKB, opts); err != nil {
			b.Fatalf("ParseAndVerifySDJWT: %v", err)
		}
	}
}

type countingSigner struct {
	inner    crypto.Signer
	pubCalls atomic.Int64
}

func (c *countingSigner) Public() crypto.PublicKey {
	c.pubCalls.Add(1)
	return c.inner.Public()
}

func (c *countingSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return c.inner.Sign(rng, digest, opts)
}

func TestNewCachedPublicKeySigner(t *testing.T) {
	t.Parallel()

	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	p521Priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P521): %v", err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	for _, tc := range []struct {
		name    string
		signer  crypto.Signer
		wantAlg string
	}{
		{name: "P256", signer: p256Priv, wantAlg: vdc.AlgES256},
		{name: "P384", signer: p384Priv, wantAlg: vdc.AlgES384},
		{name: "P521", signer: p521Priv, wantAlg: vdc.AlgES512},
		{name: "Ed25519", signer: edPriv, wantAlg: vdc.AlgEdDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cs := &countingSigner{inner: tc.signer}
			cached, err := vdc.NewCachedPublicKeySigner(cs)
			if err != nil {
				t.Fatalf("NewCachedPublicKeySigner() failed: %v", err)
			}
			if got := cs.pubCalls.Load(); got != 1 {
				t.Fatalf("Public() calls after init = %d, want 1", got)
			}
			if cached.Algorithm() != tc.wantAlg {
				t.Fatalf("Algorithm() = %q, want %q", cached.Algorithm(), tc.wantAlg)
			}
			jwk := cached.JWK()
			if jwk == nil {
				t.Fatal("JWK() returned nil")
			}
			jwk.Kid = "mutated-local-copy"
			if cached.JWK().Kid != "" {
				t.Fatal("JWK() did not return a defensive copy")
			}

			for i := range 10 {
				tok, err := vdc.SignJWS(cached, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"n":`+string(rune('0'+i))+`}`))
				if err != nil {
					t.Fatalf("SignJWS(%d) failed: %v", i, err)
				}
				if _, err := vdc.VerifyJWS(cached.Public(), tok, vdc.JWSVerifyOptions{ExpectedTyp: "JWT"}); err != nil {
					t.Fatalf("VerifyJWS(%d) failed: %v", i, err)
				}
			}
			if got := cs.pubCalls.Load(); got != 1 {
				t.Fatalf("Public() calls after 10 signatures = %d, want 1", got)
			}

			// Wrapping a CachedPublicKeySigner is idempotent and does not re-call inner.Public().
			wrappedAgain, err := vdc.NewCachedPublicKeySigner(cached)
			if err != nil {
				t.Fatalf("re-wrapping CachedPublicKeySigner failed: %v", err)
			}
			if wrappedAgain != cached || cs.pubCalls.Load() != 1 {
				t.Fatalf("re-wrap unexpected state: same=%v calls=%d", wrappedAgain == cached, cs.pubCalls.Load())
			}
		})
	}

	// P-224 must fail eagerly at NewCachedPublicKeySigner construction.
	p224Priv, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P224): %v", err)
	}
	if _, err := vdc.NewCachedPublicKeySigner(p224Priv); !errors.Is(err, vdc.ErrAlgDisallowed) || !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("P-224 signer error = %v, want ErrAlgDisallowed + ErrInvalidJWK", err)
	}

	// Nil and typed-nil signers must return ErrSignatureInvalid without panicking.
	if _, err := vdc.NewCachedPublicKeySigner(nil); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("nil signer error = %v, want ErrSignatureInvalid", err)
	}
	var typedNil *vdc.CachedPublicKeySigner
	if _, err := vdc.NewCachedPublicKeySigner(typedNil); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("typed-nil signer error = %v, want ErrSignatureInvalid", err)
	}
	if typedNil.Public() != nil || typedNil.Algorithm() != "" || typedNil.JWK() != nil {
		t.Fatal("nil CachedPublicKeySigner getters should return zero values")
	}
	if _, err := typedNil.Sign(rand.Reader, make([]byte, 32), nil); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("nil CachedPublicKeySigner.Sign() error = %v, want ErrSignatureInvalid", err)
	}
}

func TestIssueTypedMandatesAndVerifyAutonomous(t *testing.T) {
	t.Parallel()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userSigner, err := vdc.NewCachedPublicKeySigner(userPriv)
	if err != nil {
		t.Fatalf("NewCachedPublicKeySigner(user): %v", err)
	}
	userJWK := userSigner.JWK()

	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(agent): %v", err)
	}
	agentSigner, err := vdc.NewCachedPublicKeySigner(agentPriv)
	if err != nil {
		t.Fatalf("NewCachedPublicKeySigner(agent): %v", err)
	}
	agentJWK := agentSigner.JWK()

	now := time.Unix(1750000000, 0)
	iat := now.Unix()
	nbf := now.Unix()
	exp := now.Add(30 * time.Minute).Unix()
	merchantID := "merchant.example.com"
	checkoutPayload := []byte(`{"id":"chk_typed_1","line_items":[{"sku":"SKU-1","quantity":1,"unit_price":{"amount_minor":14900,"currency":"USD"}}],"total":{"amount_minor":14900,"currency":"USD"}}`)
	checkoutHash, err := jcs.DigestSHA256Base64URL(checkoutPayload)
	if err != nil {
		t.Fatalf("DigestSHA256Base64URL(): %v", err)
	}

	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("mnd_oc_typed").
		Issuer("did:web:user.example").
		Subject("agent:assistant").
		MaxAmount(mandate.Money{AmountMinor: 20000, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedSKUs("SKU-1").
		IssuedAt(iat).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate Build(): %v", err)
	}

	// Missing HolderSigner in KeyBindingOptions must wrap ErrMissingKeyBinding.
	if _, err := vdc.IssueOpenCheckoutMandate(userSigner, oc, vdc.MandateIssueOptions{
		CNF: agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience: merchantID,
			Nonce:    "nonce-typed",
			IssuedAt: iat,
		},
	}); !errors.Is(err, vdc.ErrMissingKeyBinding) {
		t.Fatalf("nil HolderSigner error = %v, want ErrMissingKeyBinding", err)
	}

	// Nil mandate must fail validation cleanly.
	if _, err := vdc.IssueOpenCheckoutMandate(userSigner, nil, vdc.MandateIssueOptions{}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("nil OpenCheckoutMandate error = %v, want ErrInvalidMandate", err)
	}

	openChkVDC, err := vdc.IssueOpenCheckoutMandate(userSigner, oc, vdc.MandateIssueOptions{
		IncludeJWK:          true,
		Audience:            merchantID,
		SelectivelyDisclose: []string{"constraints"},
		CNF:                 agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     merchantID,
			Nonce:        "nonce-typed",
			IssuedAt:     iat,
			HolderSigner: agentSigner,
		},
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandate() failed: %v", err)
	}

	parsedOC, err := vdc.ParseAndVerifySDJWT(openChkVDC, vdc.VerifySDJWTOptions{
		IssuerKey:         userSigner.Public(),
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  merchantID,
		ExpectedNonce:     "nonce-typed",
	})
	if err != nil {
		t.Fatalf("ParseAndVerifySDJWT(openChk) failed: %v", err)
	}
	if parsedOC.Header.JWK == nil || !parsedOC.Header.JWK.Equal(userJWK) {
		t.Fatalf("openChk Header.JWK = %+v, want %+v", parsedOC.Header.JWK, userJWK)
	}
	if parsedOC.Claims["jti"] != "mnd_oc_typed" ||
		parsedOC.Claims["iss"] != "did:web:user.example" ||
		parsedOC.Claims["sub"] != "agent:assistant" ||
		parsedOC.Claims["aud"] != merchantID {
		t.Fatalf("unexpected openChk registered claims: %+v", parsedOC.Claims)
	}
	if !parsedOC.CNF.Equal(agentJWK) {
		t.Fatalf("openChk cnf = %+v, want %+v", parsedOC.CNF, agentJWK)
	}

	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_typed").
		Issuer("did:web:user.example").
		Subject("agent:assistant").
		PayerID("payer_typed").
		MaxAmount(mandate.Money{AmountMinor: 20000, Currency: "USD"}).
		AllowedMerchants(merchantID).
		AllowedInstruments("card_1").
		IssuedAt(iat).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate Build(): %v", err)
	}
	openPayVDC, err := vdc.IssueOpenPaymentMandate(userSigner, op, vdc.MandateIssueOptions{
		IncludeJWK:          true,
		JTI:                 "jti_op_custom",
		Issuer:              "https://wallet.example",
		Subject:             "agent:override",
		Audience:            merchantID,
		SelectivelyDisclose: []string{"constraints", "payer_id"},
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     merchantID,
			Nonce:        "nonce-typed",
			IssuedAt:     iat,
			HolderSigner: agentSigner,
		},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandate() failed: %v", err)
	}
	parsedOP, err := vdc.ParseAndVerifySDJWT(openPayVDC, vdc.VerifySDJWTOptions{
		IssuerKey:         userSigner.Public(),
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  merchantID,
		ExpectedNonce:     "nonce-typed",
	})
	if err != nil {
		t.Fatalf("ParseAndVerifySDJWT(openPay) failed: %v", err)
	}
	if parsedOP.Claims["jti"] != "jti_op_custom" ||
		parsedOP.Claims["iss"] != "https://wallet.example" ||
		parsedOP.Claims["sub"] != "agent:override" ||
		!parsedOP.CNF.Equal(agentJWK) {
		t.Fatalf("unexpected openPay overrides: claims=%+v cnf=%+v", parsedOP.Claims, parsedOP.CNF)
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_typed").
		CheckoutID("chk_typed_1").
		MerchantID(merchantID).
		CheckoutHash(checkoutHash).
		OpenCheckoutMandateHash(vdc.DigestToken(openChkVDC)).
		Total(mandate.Money{AmountMinor: 14900, Currency: "USD"}).
		AddLineItem(mandate.LineItem{
			SKU:       "SKU-1",
			Quantity:  1,
			UnitPrice: mandate.Money{AmountMinor: 14900, Currency: "USD"},
		}).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedCheckoutMandate Build(): %v", err)
	}
	closedChkVDC, err := vdc.IssueClosedCheckoutMandate(agentSigner, cc, vdc.MandateIssueOptions{
		IncludeJWK: true,
	})
	if err != nil {
		t.Fatalf("IssueClosedCheckoutMandate() failed: %v", err)
	}
	parsedCC, err := vdc.ParseAndVerifySDJWT(closedChkVDC, vdc.VerifySDJWTOptions{
		IssuerKey: agentSigner.Public(),
		Now:       now,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifySDJWT(closedChk) failed: %v", err)
	}
	if _, hasIAT := parsedCC.Claims["iat"]; hasIAT {
		t.Fatal("iat should be omitted when IssuedAt == 0")
	}
	if _, hasNBF := parsedCC.Claims["nbf"]; hasNBF {
		t.Fatal("nbf should be omitted when NotBefore == 0")
	}
	if _, hasISS := parsedCC.Claims["iss"]; hasISS {
		t.Fatal("iss should be omitted on closed mandate when opts.Issuer is empty")
	}
	if _, hasSUB := parsedCC.Claims["sub"]; hasSUB {
		t.Fatal("sub should be omitted on closed mandate when opts.Subject is empty")
	}
	if _, hasAUD := parsedCC.Claims["aud"]; hasAUD {
		t.Fatal("aud should be omitted when opts.Audience is empty")
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_typed").
		MerchantID(merchantID).
		CheckoutMandateHash(vdc.DigestToken(closedChkVDC)).
		OpenPaymentMandateHash(vdc.DigestToken(openPayVDC)).
		Amount(mandate.Money{AmountMinor: 14900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card", Last4: "4242"}).
		IssuedAt(iat).
		NotBefore(nbf).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("ClosedPaymentMandate Build(): %v", err)
	}
	closedPayVDC, err := vdc.IssueClosedPaymentMandate(agentSigner, cp, vdc.MandateIssueOptions{
		IncludeJWK: true,
	})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate() failed: %v", err)
	}

	summary, err := verify.VerifyAutonomous(verify.AutonomousInput{
		OpenCheckoutVDC:    openChkVDC,
		OpenPaymentVDC:     openPayVDC,
		ClosedCheckoutVDC:  closedChkVDC,
		ClosedPaymentVDC:   closedPayVDC,
		CheckoutPayload:    checkoutPayload,
		UserPublicKey:      userJWK,
		AgentPublicKey:     agentJWK,
		ExpectedMerchantID: merchantID,
		ExpectedAudience:   merchantID,
		ExpectedNonce:      "nonce-typed",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(30 * time.Second) },
	})
	if err != nil {
		t.Fatalf("VerifyAutonomous() failed: %v", err)
	}
	if summary.ClosedCheckoutMandateID != "mnd_cc_typed" || summary.OpenPaymentJTI != "jti_op_custom" {
		t.Fatalf("unexpected VerifiedSummary: %+v", summary)
	}

	// Nil/invalid mandate inputs for the other 3 Issue*Mandate helpers.
	if _, err := vdc.IssueOpenPaymentMandate(userSigner, nil, vdc.MandateIssueOptions{}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("nil OpenPaymentMandate = %v, want ErrInvalidMandate", err)
	}
	if _, err := vdc.IssueClosedCheckoutMandate(agentSigner, nil, vdc.MandateIssueOptions{}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("nil ClosedCheckoutMandate = %v, want ErrInvalidMandate", err)
	}
	if _, err := vdc.IssueClosedPaymentMandate(agentSigner, nil, vdc.MandateIssueOptions{}); !errors.Is(err, mandate.ErrInvalidMandate) {
		t.Fatalf("nil ClosedPaymentMandate = %v, want ErrInvalidMandate", err)
	}
}

func TestJWKAndJWSErrorPaths(t *testing.T) {
	t.Parallel()

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	if _, err := vdc.JWKFromPublicKey((*ecdsa.PublicKey)(nil)); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("nil *ecdsa.PublicKey: %v", err)
	}
	if _, err := vdc.JWKFromPublicKey(ed25519.PublicKey([]byte{1, 2, 3})); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("short ed25519 key: %v", err)
	}
	if _, err := vdc.JWKFromPublicKey("not-a-key"); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("unsupported key type: %v", err)
	}

	var nilJWK *vdc.JWK
	if _, err := nilJWK.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("nilJWK.PublicKey: %v", err)
	}
	if _, err := nilJWK.Algorithm(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("nilJWK.Algorithm: %v", err)
	}
	if nilJWK.Equal(&vdc.JWK{}) {
		t.Fatal("nilJWK.Equal should be false")
	}

	p256JWK, _ := vdc.JWKFromPublicKey(&p256.PublicKey)
	edJWK, _ := vdc.JWKFromPublicKey(edPub)
	if p256JWK.Equal(edJWK) {
		t.Fatal("P-256 JWK should not equal Ed25519 JWK")
	}
	otherEd := *edJWK
	otherEd.X = "AAAA"
	if edJWK.Equal(&otherEd) {
		t.Fatal("different Ed25519 X should not be equal")
	}
	badOKP := *edJWK
	badOKP.Y = "unexpected"
	if _, err := badOKP.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("OKP with Y should fail: %v", err)
	}
	badCoords := &vdc.JWK{Kty: "EC", Crv: "P-256", X: "bad=b64", Y: p256JWK.Y}
	if _, err := badCoords.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("bad P-256 X: %v", err)
	}
	badY := &vdc.JWK{Kty: "EC", Crv: "P-256", X: p256JWK.X, Y: "short"}
	if _, err := badY.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("bad P-256 Y: %v", err)
	}
	unsupportedJWK := &vdc.JWK{Kty: "RSA", Crv: "RS256", X: "abc"}
	if _, err := unsupportedJWK.Algorithm(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("unsupported Algorithm: %v", err)
	}
	if _, err := unsupportedJWK.Thumbprint(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("unsupported Thumbprint: %v", err)
	}

	// JWS / Detached JWS / DER error branches.
	if _, err := vdc.SignJWS(nil, vdc.JWSHeader{}, []byte(`{}`)); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("SignJWS(nil): %v", err)
	}
	if _, err := vdc.SignDetachedJWS(nil, vdc.JWSHeader{}, []byte(`{}`)); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("SignDetachedJWS(nil): %v", err)
	}
	if _, err := vdc.VerifyJWS(&p256.PublicKey, "only.two", vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("2-part JWS: %v", err)
	}
	if _, err := vdc.VerifyJWS(&p256.PublicKey, ".e30.sig", vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("empty hdr JWS: %v", err)
	}
	if _, err := vdc.VerifyDetachedJWS(&p256.PublicKey, "hdr.nonempty.sig", []byte("x"), vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("nonempty detached payload: %v", err)
	}
	if _, err := vdc.VerifyDetachedJWS(&p256.PublicKey, "..sig", []byte("x"), vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("empty detached header: %v", err)
	}
	tok, _ := vdc.SignJWS(p256, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"a":1}`))
	if _, err := vdc.VerifyJWS(nil, tok, vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("nil pub without AllowEmbeddedJWK: %v", err)
	}
	if _, err := vdc.ES256DERToP1363([]byte{0x01, 0x02}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("bad DER: %v", err)
	}
	if _, err := vdc.ES256P1363ToDER([]byte{1, 2, 3}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("bad P1363 length: %v", err)
	}
	if _, err := vdc.ES256P1363ToDER(make([]byte, 64)); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("all-zero P1363: %v", err)
	}
}

func TestSDJWTRejectsSelectivelyDisclosedTimeAndValidityClaims(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(issuer): %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(&issuerPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(): %v", err)
	}

	// 1. IssueSDJWT must reject selective disclosure of validity/issuer/cnf claims (RFC 9901 Section 9.8).
	for _, claimName := range []string{"exp", "nbf", "iat", "iss", "cnf", "_sd", "_sd_alg", "...", ""} {
		t.Run("IssueRejects_"+claimName, func(t *testing.T) {
			t.Parallel()
			_, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
				"sub": "user-sd-test",
				"exp": int64(1000),
				"nbf": int64(9000),
				"iat": int64(500),
				"iss": "https://issuer.example",
			}, vdc.IssueOptions{
				CNF:                 holderJWK,
				SelectivelyDisclose: []string{claimName},
			})
			if !errors.Is(err, vdc.ErrDisclosureTampered) {
				t.Fatalf("IssueSDJWT(SelectivelyDisclose=[%q]): got %v, want ErrDisclosureTampered", claimName, err)
			}
		})
	}

	// Helper to craft an externally issued SD-JWT bypassing IssueSDJWT checks.
	craftExternalSDJWT := func(t *testing.T, baseClaims, disclosedClaims map[string]any, includeDisclosures bool) string {
		t.Helper()
		payload := make(map[string]any, len(baseClaims)+2)
		for k, v := range baseClaims {
			payload[k] = v
		}
		var disclosures []string
		var digests []string
		for k, v := range disclosedClaims {
			discRaw, err := json.Marshal([]any{"salt-" + k, k, v})
			if err != nil {
				t.Fatalf("marshal disclosure %q: %v", k, err)
			}
			encDisc := base64.RawURLEncoding.EncodeToString(discRaw)
			disclosures = append(disclosures, encDisc)
			digests = append(digests, vdc.DigestToken(encDisc))
		}
		payload["_sd_alg"] = vdc.HashAlgSHA256
		payload["_sd"] = digests
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		issuerJWS, err := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, rawPayload)
		if err != nil {
			t.Fatalf("SignJWS(): %v", err)
		}
		if !includeDisclosures {
			return issuerJWS + "~"
		}
		return issuerJWS + "~" + strings.Join(disclosures, "~") + "~"
	}

	now := time.Unix(2000, 0).UTC()

	// 2. Verifier must reject externally crafted SD-JWTs with selectively disclosed time/validity claims.
	for _, tc := range []struct {
		name      string
		disclosed map[string]any
	}{
		{
			name:      "DisclosedExpiredExp",
			disclosed: map[string]any{"exp": int64(1000)},
		},
		{
			name:      "DisclosedFutureNBF",
			disclosed: map[string]any{"nbf": int64(9000)},
		},
		{
			name:      "DisclosedExpiredExpAndFutureNBF",
			disclosed: map[string]any{"exp": int64(1000), "nbf": int64(9000)},
		},
		{
			name:      "DisclosedValidExp",
			disclosed: map[string]any{"exp": int64(5000)},
		},
		{
			name:      "DisclosedIAT",
			disclosed: map[string]any{"iat": int64(1500)},
		},
		{
			name:      "DisclosedISS",
			disclosed: map[string]any{"iss": "https://issuer.example"},
		},
		{
			name:      "DisclosedCNF",
			disclosed: map[string]any{"cnf": map[string]any{"jwk": holderJWK}},
		},
	} {
		t.Run("VerifyRejects_"+tc.name, func(t *testing.T) {
			t.Parallel()
			tok := craftExternalSDJWT(t, map[string]any{"sub": "user-sd-test"}, tc.disclosed, true)
			if _, err := vdc.ParseAndVerifySDJWT(tok, vdc.VerifySDJWTOptions{
				IssuerKey: &issuerPriv.PublicKey,
				Now:       now,
			}); !errors.Is(err, vdc.ErrDisclosureTampered) {
				t.Fatalf("ParseAndVerifySDJWT(%s): got %v, want ErrDisclosureTampered", tc.name, err)
			}
			if _, err := vdc.SelectDisclosures(tok, "sub"); !errors.Is(err, vdc.ErrDisclosureTampered) {
				t.Fatalf("SelectDisclosures(%s): got %v, want ErrDisclosureTampered", tc.name, err)
			}
		})
	}

	// 3. Stripping a selectively disclosed exp cannot bypass RequireExpiration.
	strippedExpTok := craftExternalSDJWT(t, map[string]any{"sub": "user-sd-test"}, map[string]any{"exp": int64(1000)}, false)
	if _, err := vdc.ParseAndVerifySDJWT(strippedExpTok, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireExpiration: true,
	}); !errors.Is(err, vdc.ErrExpired) {
		t.Fatalf("ParseAndVerifySDJWT(stripped exp, RequireExpiration=true): got %v, want ErrExpired", err)
	}
}

func TestSDJWTExpectedAudienceAndNonceWithoutKB(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(issuer): %v", err)
	}
	_, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(holder): %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(holderPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(holder): %v", err)
	}
	now := time.Unix(1750000000, 0).UTC()

	issue := func(t *testing.T, claims map[string]any, opts vdc.IssueOptions) string {
		t.Helper()
		tok, err := vdc.IssueSDJWT(issuerPriv, claims, opts)
		if err != nil {
			t.Fatalf("IssueSDJWT(): %v", err)
		}
		return tok
	}

	const (
		merchantA = "https://merchant-a.example"
		merchantB = "https://merchant-b.example"
		nonceOK   = "expected-nonce-123"
	)

	// 1. Mismatched string aud without kb+jwt must fail closed.
	audATok := issue(t, map[string]any{"mandate_id": "mnd_aud_a", "aud": merchantA}, vdc.IssueOptions{})
	if _, err := vdc.ParseAndVerifySDJWT(audATok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantB,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("mismatched string aud without kb+jwt: got %v, want ErrSignatureInvalid", err)
	}

	// 2. Matching string aud without kb+jwt succeeds when ExpectedNonce is empty.
	if _, err := vdc.ParseAndVerifySDJWT(audATok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantA,
	}); err != nil {
		t.Fatalf("matching string aud without kb+jwt failed: %v", err)
	}

	// 3. RFC 7519 string-array aud: matching succeeds, non-matching fails.
	audArrTok := issue(t, map[string]any{
		"mandate_id": "mnd_aud_arr",
		"aud":        []string{merchantA, merchantB},
	}, vdc.IssueOptions{})
	if _, err := vdc.ParseAndVerifySDJWT(audArrTok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantB,
	}); err != nil {
		t.Fatalf("matching array aud without kb+jwt failed: %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(audArrTok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant-c.example",
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("mismatched array aud without kb+jwt: got %v, want ErrSignatureInvalid", err)
	}

	// 4. Malformed aud claim types (non-string array entry, empty array, numeric aud) must fail closed.
	for _, tc := range []struct {
		name string
		aud  any
	}{
		{name: "NonStringArrayEntry", aud: []any{merchantA, 42}},
		{name: "EmptyArray", aud: []any{}},
		{name: "NumericAud", aud: 12345},
	} {
		tok := issue(t, map[string]any{"mandate_id": "mnd_bad_aud", "aud": tc.aud}, vdc.IssueOptions{})
		if _, err := vdc.ParseAndVerifySDJWT(tok, vdc.VerifySDJWTOptions{
			IssuerKey:        &issuerPriv.PublicKey,
			Now:              now,
			ExpectedAudience: merchantA,
		}); !errors.Is(err, vdc.ErrSignatureInvalid) {
			t.Fatalf("malformed aud (%s): got %v, want ErrSignatureInvalid", tc.name, err)
		}
	}

	// 5. Missing aud when ExpectedAudience is set and no kb+jwt must fail closed.
	noAudTok := issue(t, map[string]any{"mandate_id": "mnd_no_aud"}, vdc.IssueOptions{})
	if _, err := vdc.ParseAndVerifySDJWT(noAudTok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantA,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("missing aud without kb+jwt: got %v, want ErrSignatureInvalid", err)
	}

	// 6. ExpectedNonce without kb+jwt: missing or mismatched issuer nonce fails, matching issuer nonce succeeds.
	if _, err := vdc.ParseAndVerifySDJWT(audATok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantA,
		ExpectedNonce:    nonceOK,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("missing nonce without kb+jwt: got %v, want ErrSignatureInvalid", err)
	}
	badNonceTok := issue(t, map[string]any{
		"mandate_id": "mnd_bad_nonce",
		"aud":        merchantA,
		"nonce":      "wrong-nonce",
	}, vdc.IssueOptions{})
	if _, err := vdc.ParseAndVerifySDJWT(badNonceTok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantA,
		ExpectedNonce:    nonceOK,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("mismatched issuer nonce without kb+jwt: got %v, want ErrSignatureInvalid", err)
	}
	goodNonceTok := issue(t, map[string]any{
		"mandate_id": "mnd_good_nonce",
		"aud":        merchantA,
		"nonce":      nonceOK,
	}, vdc.IssueOptions{})
	if _, err := vdc.ParseAndVerifySDJWT(goodNonceTok, vdc.VerifySDJWTOptions{
		IssuerKey:        &issuerPriv.PublicKey,
		Now:              now,
		ExpectedAudience: merchantA,
		ExpectedNonce:    nonceOK,
	}); err != nil {
		t.Fatalf("matching issuer aud+nonce without kb+jwt failed: %v", err)
	}

	// 7. Mismatched issuer aud is rejected even when kb+jwt carries a matching aud.
	issuerAudMismatchSD := issue(t, map[string]any{
		"mandate_id": "mnd_kb_issuer_aud_mismatch",
		"aud":        merchantA,
	}, vdc.IssueOptions{CNF: holderJWK})
	issuerAudMismatchKB, err := vdc.AttachKeyBinding(issuerAudMismatchSD, holderPriv, vdc.KeyBindingOptions{
		Audience: merchantB,
		Nonce:    nonceOK,
		IssuedAt: now.Unix(),
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding(): %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(issuerAudMismatchKB, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  merchantB,
		ExpectedNonce:     nonceOK,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("mismatched issuer aud with matching kb+jwt aud: got %v, want ErrSignatureInvalid", err)
	}

	// 8. Missing issuer aud with matching kb+jwt aud+nonce remains valid (Open mandate pattern).
	noIssuerAudSD := issue(t, map[string]any{
		"mandate_id": "mnd_kb_no_issuer_aud",
	}, vdc.IssueOptions{CNF: holderJWK})
	noIssuerAudKB, err := vdc.AttachKeyBinding(noIssuerAudSD, holderPriv, vdc.KeyBindingOptions{
		Audience: merchantB,
		Nonce:    nonceOK,
		IssuedAt: now.Unix(),
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding(noIssuerAud): %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(noIssuerAudKB, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  merchantB,
		ExpectedNonce:     nonceOK,
	}); err != nil {
		t.Fatalf("missing issuer aud with matching kb+jwt failed: %v", err)
	}
}
