package vdc_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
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
