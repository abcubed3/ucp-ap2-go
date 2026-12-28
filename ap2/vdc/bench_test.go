package vdc_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

var benchJWSPayload = []byte(`{"iss":"https://issuer.example","sub":"agent-01","aud":"https://merchant.example","iat":1780000000,"exp":1780003600,"checkout_hash":"abc123def456","amount_minor":12990,"currency":"USD"}`)

func mustBenchKeys(b *testing.B) (*ecdsa.PrivateKey, *vdc.CachedPublicKeySigner, ed25519.PrivateKey, *vdc.CachedPublicKeySigner) {
	b.Helper()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(P256): %v", err)
	}
	ecCached, err := vdc.NewCachedPublicKeySigner(ecPriv)
	if err != nil {
		b.Fatalf("NewCachedPublicKeySigner(P256): %v", err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	edCached, err := vdc.NewCachedPublicKeySigner(edPriv)
	if err != nil {
		b.Fatalf("NewCachedPublicKeySigner(Ed25519): %v", err)
	}
	return ecPriv, ecCached, edPriv, edCached
}

func BenchmarkSignJWS_ES256(b *testing.B) {
	ecPriv, _, _, _ := mustBenchKeys(b)
	hdr := vdc.JWSHeader{Typ: "JWT", Kid: "k1"}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignJWS(ecPriv, hdr, benchJWSPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkSignJWS_ES256Cached(b *testing.B) {
	_, ecCached, _, _ := mustBenchKeys(b)
	hdr := vdc.JWSHeader{Typ: "JWT", Kid: "k1"}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignJWS(ecCached, hdr, benchJWSPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkSignJWS_EdDSA(b *testing.B) {
	_, _, edPriv, _ := mustBenchKeys(b)
	hdr := vdc.JWSHeader{Typ: "JWT", Kid: "k1"}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignJWS(edPriv, hdr, benchJWSPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkSignJWS_EdDSACached(b *testing.B) {
	_, _, _, edCached := mustBenchKeys(b)
	hdr := vdc.JWSHeader{Typ: "JWT", Kid: "k1"}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignJWS(edCached, hdr, benchJWSPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkSignDetachedJWS_ES256(b *testing.B) {
	_, ecCached, _, _ := mustBenchKeys(b)
	hdr := vdc.JWSHeader{Typ: "JWT", Kid: "k1"}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignDetachedJWS(ecCached, hdr, benchJWSPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkSignDetachedJWS_EdDSA(b *testing.B) {
	_, _, _, edCached := mustBenchKeys(b)
	hdr := vdc.JWSHeader{Typ: "JWT", Kid: "k1"}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := vdc.SignDetachedJWS(edCached, hdr, benchJWSPayload)
		if err != nil {
			b.Fatal(err)
		}
		if len(tok) == 0 {
			b.Fatal("empty token")
		}
	}
}

func BenchmarkVerifyJWS_ES256(b *testing.B) {
	ecPriv, ecCached, _, _ := mustBenchKeys(b)
	tok, err := vdc.SignJWS(ecCached, vdc.JWSHeader{Typ: "JWT", Kid: "k1"}, benchJWSPayload)
	if err != nil {
		b.Fatal(err)
	}
	opts := vdc.JWSVerifyOptions{ExpectedTyp: "JWT"}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyJWS(&ecPriv.PublicKey, tok, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyJWS_EdDSA(b *testing.B) {
	_, _, edPriv, edCached := mustBenchKeys(b)
	tok, err := vdc.SignJWS(edCached, vdc.JWSHeader{Typ: "JWT", Kid: "k1"}, benchJWSPayload)
	if err != nil {
		b.Fatal(err)
	}
	pub := edPriv.Public()
	opts := vdc.JWSVerifyOptions{ExpectedTyp: "JWT"}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyJWS(pub, tok, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyDetachedJWS_ES256(b *testing.B) {
	ecPriv, ecCached, _, _ := mustBenchKeys(b)
	tok, err := vdc.SignDetachedJWS(ecCached, vdc.JWSHeader{Typ: "JWT", Kid: "k1"}, benchJWSPayload)
	if err != nil {
		b.Fatal(err)
	}
	opts := vdc.JWSVerifyOptions{ExpectedTyp: "JWT"}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyDetachedJWS(&ecPriv.PublicKey, tok, benchJWSPayload, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyDetachedJWS_EdDSA(b *testing.B) {
	_, _, edPriv, edCached := mustBenchKeys(b)
	tok, err := vdc.SignDetachedJWS(edCached, vdc.JWSHeader{Typ: "JWT", Kid: "k1"}, benchJWSPayload)
	if err != nil {
		b.Fatal(err)
	}
	pub := edPriv.Public()
	opts := vdc.JWSVerifyOptions{ExpectedTyp: "JWT"}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyDetachedJWS(pub, tok, benchJWSPayload, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWKFromPublicKey_ES256(b *testing.B) {
	ecPriv, _, _, _ := mustBenchKeys(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.JWKFromPublicKey(&ecPriv.PublicKey); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWKFromPublicKey_EdDSA(b *testing.B) {
	_, _, edPriv, _ := mustBenchKeys(b)
	pub := edPriv.Public()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.JWKFromPublicKey(pub); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWKPublicKey_ES256(b *testing.B) {
	ecPriv, _, _, _ := mustBenchKeys(b)
	jwk, err := vdc.JWKFromPublicKey(&ecPriv.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := jwk.PublicKey(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWKPublicKey_EdDSA(b *testing.B) {
	_, _, edPriv, _ := mustBenchKeys(b)
	jwk, err := vdc.JWKFromPublicKey(edPriv.Public())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := jwk.PublicKey(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWKThumbprint_ES256(b *testing.B) {
	ecPriv, _, _, _ := mustBenchKeys(b)
	jwk, err := vdc.JWKFromPublicKey(&ecPriv.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := jwk.Thumbprint(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWKThumbprint_EdDSA(b *testing.B) {
	_, _, edPriv, _ := mustBenchKeys(b)
	jwk, err := vdc.JWKFromPublicKey(edPriv.Public())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := jwk.Thumbprint(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkECDSAP1363ToDER_P256(b *testing.B) {
	ecPriv, _, _, _ := mustBenchKeys(b)
	var digest [32]byte
	der, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		b.Fatal(err)
	}
	p1363, err := vdc.ECDSADERToP1363(der, 32)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.ECDSAP1363ToDER(p1363, 32); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkECDSADERToP1363_P256(b *testing.B) {
	ecPriv, _, _, _ := mustBenchKeys(b)
	var digest [32]byte
	der, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.ECDSADERToP1363(der, 32); err != nil {
			b.Fatal(err)
		}
	}
}

func benchSDJWTClaims(now time.Time, cnf *vdc.JWK) map[string]any {
	return map[string]any{
		"iss": "https://user.example",
		"iat": now.Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
		"vct": "mandate.checkout.open.1",
		"cnf": map[string]any{"jwk": cnf},
		"allowed_merchants": []any{
			map[string]any{"id": "m1", "name": "Store 1", "website": "https://store1.example"},
			map[string]any{"id": "m2", "name": "Store 2", "website": "https://store2.example"},
			map[string]any{"id": "m3", "name": "Store 3", "website": "https://store3.example"},
		},
		"items": []any{
			map[string]any{"id": "sku-1", "qty": 2, "price": 4999},
			map[string]any{"id": "sku-2", "qty": 1, "price": 2999},
		},
	}
}

func benchSDJWTSpec() *vdc.DisclosureSpec {
	return &vdc.DisclosureSpec{
		Children: map[string]*vdc.DisclosureSpec{
			"allowed_merchants": {DiscloseAll: true},
			"items":             {DiscloseAll: true},
		},
	}
}

func BenchmarkIssueSDJWT_ES256(b *testing.B) {
	_, ecCached, edPriv, _ := mustBenchKeys(b)
	holderJWK, err := vdc.JWKFromPublicKey(edPriv.Public())
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	claims := benchSDJWTClaims(now, holderJWK)
	opts := vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DecoyCount:     2,
		DisclosureSpec: benchSDJWTSpec(),
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.IssueSDJWT(ecCached, claims, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkIssueSDJWT_EdDSA(b *testing.B) {
	ecPriv, _, _, edCached := mustBenchKeys(b)
	holderJWK, err := vdc.JWKFromPublicKey(&ecPriv.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	claims := benchSDJWTClaims(now, holderJWK)
	opts := vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DecoyCount:     2,
		DisclosureSpec: benchSDJWTSpec(),
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.IssueSDJWT(edCached, claims, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseAndVerifySDJWT_ES256(b *testing.B) {
	ecPriv, ecCached, edPriv, edCached := mustBenchKeys(b)
	holderJWK, err := vdc.JWKFromPublicKey(edPriv.Public())
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	sdJWT, err := vdc.IssueSDJWT(ecCached, benchSDJWTClaims(now, holderJWK), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DecoyCount:     2,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	tok, err := vdc.AttachKeyBinding(sdJWT, edCached, vdc.KeyBindingOptions{
		Audience: "https://merchant.example",
		Nonce:    "bench-nonce-1",
		IssuedAt: now.Unix(),
	})
	if err != nil {
		b.Fatal(err)
	}
	opts := vdc.VerifySDJWTOptions{
		IssuerKey:         &ecPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  "https://merchant.example",
		ExpectedNonce:     "bench-nonce-1",
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.ParseAndVerifySDJWT(tok, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseAndVerifySDJWT_EdDSA(b *testing.B) {
	ecPriv, ecCached, edPriv, edCached := mustBenchKeys(b)
	holderJWK, err := vdc.JWKFromPublicKey(&ecPriv.PublicKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	sdJWT, err := vdc.IssueSDJWT(edCached, benchSDJWTClaims(now, holderJWK), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DecoyCount:     2,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	tok, err := vdc.AttachKeyBinding(sdJWT, ecCached, vdc.KeyBindingOptions{
		Audience: "https://merchant.example",
		Nonce:    "bench-nonce-2",
		IssuedAt: now.Unix(),
	})
	if err != nil {
		b.Fatal(err)
	}
	opts := vdc.VerifySDJWTOptions{
		IssuerKey:         edPriv.Public(),
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  "https://merchant.example",
		ExpectedNonce:     "bench-nonce-2",
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.ParseAndVerifySDJWT(tok, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkResolveDisclosures(b *testing.B) {
	_, ecCached, edPriv, _ := mustBenchKeys(b)
	holderJWK, _ := vdc.JWKFromPublicKey(edPriv.Public())
	now := time.Unix(1780000000, 0)
	sdJWT, err := vdc.IssueSDJWT(ecCached, benchSDJWTClaims(now, holderJWK), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DecoyCount:     4,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	parts := strings.Split(sdJWT, "~")
	rawDisclosures := parts[1 : len(parts)-1]
	jwtParts := strings.Split(parts[0], ".")
	rawClaims, err := base64.RawURLEncoding.DecodeString(jwtParts[1])
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		var claims map[string]any
		if err := json.Unmarshal(rawClaims, &claims); err != nil {
			b.Fatal(err)
		}
		if _, _, err := vdc.ResolveDisclosures(claims, rawDisclosures); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSelectDisclosuresTree(b *testing.B) {
	_, ecCached, edPriv, _ := mustBenchKeys(b)
	holderJWK, _ := vdc.JWKFromPublicKey(edPriv.Public())
	now := time.Unix(1780000000, 0)
	sdJWT, err := vdc.IssueSDJWT(ecCached, benchSDJWTClaims(now, holderJWK), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	pred := func(node vdc.DisclosureNode) bool {
		return !node.IsArray || node.Index == 0
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.SelectDisclosuresTree(sdJWT, pred); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDelegateHop_ES256(b *testing.B) {
	_, rootCached, _, agentCached := mustBenchKeys(b)
	agentJWK := agentCached.JWK()
	now := time.Unix(1780000000, 0)
	rootSD, err := vdc.IssueSDJWT(rootCached, benchSDJWTClaims(now, agentJWK), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	dp := []map[string]any{
		{
			"vct":           "mandate.checkout.1",
			"checkout_jwt":  "hdr.pay.sig",
			"checkout_hash": "hash123",
			"iat":           now.Unix(),
			"exp":           now.Add(10 * time.Minute).Unix(),
		},
	}
	opts := vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "bench-nonce-hop",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
		SDAlg:    vdc.HashAlgSHA256,
		DelegatePayloadSpec: &vdc.DisclosureSpec{
			SDKeys: []string{"checkout_jwt"},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.DelegateHop(rootSD, agentCached, dp, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyChain_1Hop_ES256(b *testing.B) {
	ecPriv, ecCached, edPriv, edCached := mustBenchKeys(b)
	now := time.Unix(1780000000, 0)
	sdJWT, err := vdc.IssueSDJWT(ecCached, benchSDJWTClaims(now, edCached.JWK()), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	tok, err := vdc.AttachKeyBinding(sdJWT, edPriv, vdc.KeyBindingOptions{
		Audience: "https://merchant.example",
		Nonce:    "bench-1hop",
		IssuedAt: now.Unix(),
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	opts := vdc.VerifyChainOptions{
		RootKey:          &ecPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "bench-1hop",
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyChain(ctx, tok, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyChain_2Hop_ES256(b *testing.B) {
	rootPriv, rootCached, _, agentCached := mustBenchKeys(b)
	now := time.Unix(1780000000, 0)
	rootSD, err := vdc.IssueSDJWT(rootCached, benchSDJWTClaims(now, agentCached.JWK()), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	chain2, err := vdc.DelegateHop(rootSD, agentCached, []map[string]any{
		{
			"vct":           "mandate.checkout.1",
			"checkout_jwt":  "hdr.pay.sig",
			"checkout_hash": "hash123",
			"iat":           now.Unix(),
			"exp":           now.Add(10 * time.Minute).Unix(),
		},
	}, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "bench-2hop",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
		SDAlg:    vdc.HashAlgSHA256,
		DelegatePayloadSpec: &vdc.DisclosureSpec{
			SDKeys: []string{"checkout_jwt"},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	opts := vdc.VerifyChainOptions{
		RootKey:          &rootPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "bench-2hop",
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyChain(ctx, chain2, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyChain_3Hop_Mixed(b *testing.B) {
	rootPriv, rootCached, _, agentCached := mustBenchKeys(b)
	subPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	subCached, err := vdc.NewCachedPublicKeySigner(subPriv)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1780000000, 0)
	hop0, err := vdc.IssueSDJWT(rootCached, benchSDJWTClaims(now, agentCached.JWK()), vdc.IssueOptions{
		SDAlg:          vdc.HashAlgSHA256,
		DisclosureSpec: benchSDJWTSpec(),
	})
	if err != nil {
		b.Fatal(err)
	}
	hop1, err := vdc.DelegateHop(hop0, agentCached, []map[string]any{
		{
			"vct": "mandate.checkout.open.1",
			"cnf": map[string]any{"jwk": subCached.JWK()},
			"iat": now.Unix(),
			"exp": now.Add(30 * time.Minute).Unix(),
			"allowed_merchants": []any{
				map[string]any{"id": "m1", "name": "Store 1"},
				map[string]any{"id": "m2", "name": "Store 2"},
			},
		},
	}, vdc.DelegateHopOptions{
		Audience: "agent://sub",
		Nonce:    "bench-hop1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
		SDAlg:    vdc.HashAlgSHA256,
		DelegatePayloadSpec: &vdc.DisclosureSpec{
			Children: map[string]*vdc.DisclosureSpec{
				"allowed_merchants": {DiscloseAll: true},
			},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	hop2, err := vdc.DelegateHop(hop1, subCached, []map[string]any{
		{
			"vct":           "mandate.checkout.1",
			"checkout_jwt":  "hdr.pay.sig",
			"checkout_hash": "hash123",
			"iat":           now.Unix(),
			"exp":           now.Add(10 * time.Minute).Unix(),
		},
	}, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "bench-hop2",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
		SDAlg:    vdc.HashAlgSHA256,
		DelegatePayloadSpec: &vdc.DisclosureSpec{
			SDKeys: []string{"checkout_jwt"},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	opts := vdc.VerifyChainOptions{
		RootKey:          &rootPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "bench-hop2",
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyChain(ctx, hop2, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyCheckoutJWT_ES256(b *testing.B) {
	ecPriv, ecCached, _, _ := mustBenchKeys(b)
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(ecCached, map[string]any{
		"id":       "chk_1",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 19900}},
	}, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		b.Fatal(err)
	}
	cfg := vdc.CheckoutJWTConfig{}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyCheckoutJWT(&ecPriv.PublicKey, chkJWT, chkHash, vdc.HashAlgSHA256, cfg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyCheckoutJWT_EdDSA(b *testing.B) {
	_, _, edPriv, edCached := mustBenchKeys(b)
	cfg := vdc.CheckoutJWTConfig{KeyID: "merch-ed", AllowEdDSACheckoutJWT: true}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(edCached, map[string]any{
		"id":       "chk_1",
		"nonce":    "k9f2p8x1q4z7m3v6w0b5r8t2y",
		"currency": "USD",
		"totals":   []map[string]any{{"type": "total", "amount": 19900}},
	}, cfg)
	if err != nil {
		b.Fatal(err)
	}
	pub := edPriv.Public()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := vdc.VerifyCheckoutJWT(pub, chkJWT, chkHash, vdc.HashAlgSHA256, cfg); err != nil {
			b.Fatal(err)
		}
	}
}
