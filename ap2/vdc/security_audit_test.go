package vdc_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	"ap2.abcubed3.dev/vdc"
)

func TestJWKKeyOpsAndX5CLimit(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tests := []struct {
		name    string
		keyOps  []string
		wantErr bool
	}{
		{name: "empty", keyOps: nil, wantErr: false},
		{name: "verify_only", keyOps: []string{"verify"}, wantErr: false},
		{name: "sign_and_verify", keyOps: []string{"sign", "verify"}, wantErr: false},
		{name: "encrypt_rejected", keyOps: []string{"encrypt"}, wantErr: true},
		{name: "sign_without_verify_rejected", keyOps: []string{"sign"}, wantErr: true},
		{name: "duplicate_verify_rejected", keyOps: []string{"verify", "verify"}, wantErr: true},
		{name: "unknown_op_rejected", keyOps: []string{"verify", "deriveBits"}, wantErr: true},
		{name: "empty_op_rejected", keyOps: []string{"verify", ""}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			jwk, err := vdc.JWKFromPublicKey(&priv.PublicKey)
			if err != nil {
				t.Fatalf("JWKFromPublicKey: %v", err)
			}
			jwk.KeyOps = tc.keyOps
			_, err = jwk.PublicKey()
			if tc.wantErr && !errors.Is(err, vdc.ErrInvalidJWK) {
				t.Fatalf("KeyOps=%v: got %v, want ErrInvalidJWK", tc.keyOps, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("KeyOps=%v: unexpected error %v", tc.keyOps, err)
			}
		})
	}

	// Excessively long x5c chain must be rejected before parsing certificates.
	tooMany := make([]string, 17)
	for i := range tooMany {
		tooMany[i] = "AA=="
	}
	if _, err := vdc.ValidateX5CChain(tooMany, nil, time.Now()); !errors.Is(err, vdc.ErrUntrustedX5C) {
		t.Fatalf("expected ErrUntrustedX5C for oversized x5c chain, got %v", err)
	}
	jwkWithTooMany, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	jwkWithTooMany.X5C = tooMany
	if _, err := jwkWithTooMany.PublicKey(); !errors.Is(err, vdc.ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for oversized x5c chain, got %v", err)
	}
}

func TestJWSCritHardening(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	payload := []byte(`{"ok":true}`)

	// 1. Standard JOSE header parameter in crit must be rejected even if in SupportedCrit.
	tokStd, err := vdc.SignJWS(priv, vdc.JWSHeader{
		Typ:  "JWT",
		Crit: []string{"typ"},
	}, payload)
	if err != nil {
		t.Fatalf("SignJWS(std crit): %v", err)
	}
	if _, err := vdc.VerifyJWS(&priv.PublicKey, tokStd, vdc.JWSVerifyOptions{
		SupportedCrit: []string{"typ"},
	}); !errors.Is(err, vdc.ErrCritUnsupported) {
		t.Fatalf("standard header in crit: got %v, want ErrCritUnsupported", err)
	}

	// 2. Duplicate entries in crit must be rejected even if supported.
	dupHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","crit":["x-ext","x-ext"],"x-ext":1}`))
	encPay := base64.RawURLEncoding.EncodeToString(payload)
	sig, err := signES256Direct(priv, dupHdr+"."+encPay)
	if err != nil {
		t.Fatalf("signES256Direct: %v", err)
	}
	dupTok := dupHdr + "." + encPay + "." + sig
	if _, err := vdc.VerifyJWS(&priv.PublicKey, dupTok, vdc.JWSVerifyOptions{
		SupportedCrit: []string{"x-ext"},
	}); !errors.Is(err, vdc.ErrCritUnsupported) {
		t.Fatalf("duplicate crit: got %v, want ErrCritUnsupported", err)
	}

	// 3. Valid custom crit extension still succeeds when in SupportedCrit and present in header.
	okHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","crit":["x-ext"],"x-ext":1}`))
	okSig, err := signES256Direct(priv, okHdr+"."+encPay)
	if err != nil {
		t.Fatalf("signES256Direct: %v", err)
	}
	if _, err := vdc.VerifyJWS(&priv.PublicKey, okHdr+"."+encPay+"."+okSig, vdc.JWSVerifyOptions{
		SupportedCrit: []string{"x-ext"},
	}); err != nil {
		t.Fatalf("valid custom crit failed: %v", err)
	}
}

func signES256Direct(priv *ecdsa.PrivateKey, signingInput string) (string, error) {
	h := sha256.Sum256([]byte(signingInput))
	der, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
	if err != nil {
		return "", err
	}
	p1363, err := vdc.ES256DERToP1363(der)
	if err != nil {
		return "", err
	}
	n := elliptic.P256().Params().N
	halfN := new(big.Int).Rsh(n, 1)
	s := new(big.Int).SetBytes(p1363[32:])
	if s.Cmp(halfN) > 0 {
		new(big.Int).Sub(n, s).FillBytes(p1363[32:])
	}
	return base64.RawURLEncoding.EncodeToString(p1363), nil
}

func TestVerifyCheckoutJWTRejectsDuplicateKeysForEdDSA(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dupPayload := []byte(`{"nonce":"short","nonce":"k9f2p8x1q4z7m3v6w0b5r8t2y"}`)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString(dupPayload)
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(hdr+"."+pay)))
	tok := hdr + "." + pay + "." + sig

	if _, err := vdc.VerifyCheckoutJWT(priv.Public(), tok, "", vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{
		AllowEdDSACheckoutJWT: true,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid for duplicate keys in EdDSA checkout_jwt, got %v", err)
	}
}

func TestKBJWTTimeOverflowRejected(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(issuer): %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(holder): %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(&holderPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	now := time.Unix(1780000000, 0)

	sdJWT, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
		"iss": "https://issuer.example",
		"iat": now.Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
		"cnf": map[string]any{"jwk": holderJWK},
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT: %v", err)
	}

	// Craft kb+jwt with iat = math.MinInt64, which previously overflowed nowUnix-iat to negative.
	tok, err := vdc.AttachKeyBinding(sdJWT, holderPriv, vdc.KeyBindingOptions{
		Audience: "https://merchant.example",
		Nonce:    "n-overflow",
		IssuedAt: math.MinInt64,
	})
	if err != nil {
		t.Fatalf("AttachKeyBinding: %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(tok, vdc.VerifySDJWTOptions{
		IssuerKey:         &issuerPriv.PublicKey,
		Now:               now,
		RequireKeyBinding: true,
		ExpectedAudience:  "https://merchant.example",
		ExpectedNonce:     "n-overflow",
	}); !errors.Is(err, vdc.ErrExpired) {
		t.Fatalf("iat=MinInt64: got %v, want ErrExpired", err)
	}

	// Also verify exp=math.MinInt64 is rejected as expired (not overflowed).
	expSD, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
		"iss": "https://issuer.example",
		"iat": 1,
		"exp": math.MinInt64,
	}, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(exp MinInt64): %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(expSD, vdc.VerifySDJWTOptions{
		IssuerKey: &issuerPriv.PublicKey,
		Now:       now,
		ClockSkew: 30 * time.Second,
	}); !errors.Is(err, vdc.ErrExpired) {
		t.Fatalf("exp=MinInt64: got %v, want ErrExpired", err)
	}
}

func TestCMWalletRawDigestRejectsObjectDisclosure(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1780000000, 0)

	// 3-element object disclosure must NOT be accepted as a raw digest in delegate_payload array.
	discRaw, err := json.Marshal([]any{"salt-object-disc-1234", "vct", "mandate.checkout.1"})
	if err != nil {
		t.Fatalf("Marshal disclosure: %v", err)
	}
	enc := base64.RawURLEncoding.EncodeToString(discRaw)
	digest, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, enc)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"iat":              now.Unix(),
		"delegate_payload": []string{digest},
	})
	if err != nil {
		t.Fatalf("Marshal payload: %v", err)
	}
	jws, err := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payload)
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	tok := jws + "~" + enc + "~"

	if _, err := vdc.ParseAndVerifySDJWT(tok, vdc.VerifySDJWTOptions{
		IssuerKey: &issuerPriv.PublicKey,
		Now:       now,
	}); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("ResolveDisclosures with object disclosure in delegate_payload: got %v, want ErrDisclosureTampered", err)
	}
	if _, err := vdc.SelectDisclosuresTree(tok, func(vdc.DisclosureNode) bool { return true }); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("SelectDisclosuresTree with object disclosure in delegate_payload: got %v, want ErrDisclosureTampered", err)
	}
}

func TestSelectDisclosuresTreeHardening(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Duplicate keys in payload rejected.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"vc+sd-jwt"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"iat":1,"iat":2}`))
	sig, err := signES256Direct(issuerPriv, hdr+"."+pay)
	if err != nil {
		t.Fatalf("signES256Direct: %v", err)
	}
	if _, err := vdc.SelectDisclosuresTree(hdr+"."+pay+"."+sig+"~", func(vdc.DisclosureNode) bool { return true }); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("SelectDisclosuresTree duplicate payload key: got %v, want ErrDisclosureTampered", err)
	}

	// Excessively many disclosures rejected.
	var sb strings.Builder
	sb.WriteString(hdr + "." + pay + "." + sig + "~")
	for range vdc.MaxDisclosures + 1 {
		sb.WriteString("d~")
	}
	if _, err := vdc.SelectDisclosuresTree(sb.String(), func(vdc.DisclosureNode) bool { return true }); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("SelectDisclosuresTree excessive disclosures: got %v, want ErrDisclosureTampered", err)
	}
}

func TestSelectMinimalMandateDisclosuresMissingMerchantID(t *testing.T) {
	t.Parallel()

	now := time.Unix(1780000000, 0)
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	// Simulate an external SD-JWT containing a merchant entry with missing id and empty name;
	// filtering by MerchantID must NOT match it via empty-name fallback.
	tok, err := vdc.IssueSDJWT(userPriv, map[string]any{
		"iss": "https://user.example",
		"iat": now.Unix(),
		"exp": now.Add(1 * time.Hour).Unix(),
		"cnf": map[string]any{"jwk": agentJWK},
		"constraints": []any{
			map[string]any{
				"type": "checkout.allowed_merchants",
				"allowed": []any{
					map[string]any{"id": "", "name": "", "website": "https://anon.example"},
					map[string]any{"id": "merch_real", "name": "Real Store", "website": "https://real.example"},
				},
			},
		},
	}, vdc.IssueOptions{
		DisclosureSpec: &vdc.DisclosureSpec{
			Children: map[string]*vdc.DisclosureSpec{
				"constraints": {
					ArrayChildren: map[int]*vdc.DisclosureSpec{
						0: {
							Children: map[string]*vdc.DisclosureSpec{
								"allowed": {DiscloseAll: true},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("IssueSDJWT: %v", err)
	}
	filtered, err := vdc.SelectMinimalMandateDisclosures(tok, 0, vdc.MandateDisclosureFilter{
		MerchantID: "merch_real",
	})
	if err != nil {
		t.Fatalf("SelectMinimalMandateDisclosures: %v", err)
	}
	verified, err := vdc.VerifyChain(t.Context(), filtered, vdc.VerifyChainOptions{
		RootKey:                      &userPriv.PublicKey,
		Now:                          now,
		AllowMissingExpectedAudNonce: true,
	})
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	constraints := verified.Hops[0].Claims["constraints"].([]any)
	revealed := constraints[0].(map[string]any)["allowed"].([]any)
	if len(revealed) != 1 || revealed[0].(map[string]any)["id"] != "merch_real" {
		t.Fatalf("expected only merch_real, got %#v", revealed)
	}
}

func TestECDSALowSSigningAndVerification(t *testing.T) {
	t.Parallel()

	curves := []struct {
		name     string
		alg      string
		curve    elliptic.Curve
		coordLen int
	}{
		{name: "ES256", alg: vdc.AlgES256, curve: elliptic.P256(), coordLen: 32},
		{name: "ES384", alg: vdc.AlgES384, curve: elliptic.P384(), coordLen: 48},
		{name: "ES512", alg: vdc.AlgES512, curve: elliptic.P521(), coordLen: 66},
	}

	payload := []byte(`{"sub":"low-s-test"}`)
	for _, tc := range curves {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", tc.name, err)
			}
			order := tc.curve.Params().N
			halfN := new(big.Int).Rsh(order, 1)

			// 1. Repeatedly sign compact and detached JWS; every signature must have 1 <= R < N and 1 <= S <= N/2.
			var sampleCompact, sampleDetached string
			for i := range 32 {
				tok, err := vdc.SignJWS(priv, vdc.JWSHeader{Typ: "JWT"}, payload)
				if err != nil {
					t.Fatalf("SignJWS(%s #%d): %v", tc.name, i, err)
				}
				assertLowSJWSSegment(t, tok, tc.coordLen, order, halfN)
				if _, err := vdc.VerifyJWS(&priv.PublicKey, tok, vdc.JWSVerifyOptions{}); err != nil {
					t.Fatalf("VerifyJWS(%s #%d): %v", tc.name, i, err)
				}
				if i == 0 {
					sampleCompact = tok
				}

				det, err := vdc.SignDetachedJWS(priv, vdc.JWSHeader{Typ: "JWT"}, payload)
				if err != nil {
					t.Fatalf("SignDetachedJWS(%s #%d): %v", tc.name, i, err)
				}
				assertLowSJWSSegment(t, det, tc.coordLen, order, halfN)
				if _, err := vdc.VerifyDetachedJWS(&priv.PublicKey, det, payload, vdc.JWSVerifyOptions{}); err != nil {
					t.Fatalf("VerifyDetachedJWS(%s #%d): %v", tc.name, i, err)
				}
				if i == 0 {
					sampleDetached = det
				}
			}

			// 2. Flip S -> N - S (high-S malleation) and confirm strict verification rejects it.
			highSCompact := malleateJWSHighS(t, sampleCompact, tc.coordLen, order)
			if _, err := vdc.VerifyJWS(&priv.PublicKey, highSCompact, vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
				t.Fatalf("VerifyJWS(high-S %s): got %v, want ErrSignatureInvalid", tc.name, err)
			}
			if _, err := vdc.VerifyJWS(&priv.PublicKey, highSCompact, vdc.JWSVerifyOptions{AllowHighSECDSA: true}); err != nil {
				t.Fatalf("VerifyJWS(high-S %s, AllowHighSECDSA=true): %v", tc.name, err)
			}

			highSDetached := malleateJWSHighS(t, sampleDetached, tc.coordLen, order)
			if _, err := vdc.VerifyDetachedJWS(&priv.PublicKey, highSDetached, payload, vdc.JWSVerifyOptions{}); !errors.Is(err, vdc.ErrSignatureInvalid) {
				t.Fatalf("VerifyDetachedJWS(high-S %s): got %v, want ErrSignatureInvalid", tc.name, err)
			}
			if _, err := vdc.VerifyDetachedJWS(&priv.PublicKey, highSDetached, payload, vdc.JWSVerifyOptions{AllowHighSECDSA: true}); err != nil {
				t.Fatalf("VerifyDetachedJWS(high-S %s, AllowHighSECDSA=true): %v", tc.name, err)
			}

			// 3. CanonicalizeCompactJWS maps high-S back to the exact canonical low-S JWS.
			canonFromHigh, err := vdc.CanonicalizeCompactJWS(highSCompact)
			if err != nil {
				t.Fatalf("CanonicalizeCompactJWS(high-S %s): %v", tc.name, err)
			}
			if canonFromHigh != sampleCompact {
				t.Fatalf("CanonicalizeCompactJWS(%s) mismatch:\n got: %s\nwant: %s", tc.name, canonFromHigh, sampleCompact)
			}
			canonFromLow, err := vdc.CanonicalizeCompactJWS(sampleCompact)
			if err != nil || canonFromLow != sampleCompact {
				t.Fatalf("CanonicalizeCompactJWS(low-S %s): err=%v same=%v", tc.name, err, canonFromLow == sampleCompact)
			}

			// 4. Out-of-range scalars (R == 0, S == 0, R == N, S == N) fail closed even with AllowHighSECDSA.
			parts := strings.Split(sampleCompact, ".")
			origSig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("DecodeString: %v", err)
			}
			orderBytes := make([]byte, tc.coordLen)
			order.FillBytes(orderBytes)
			badSigs := map[string][]byte{
				"R_zero":  append(make([]byte, tc.coordLen), origSig[tc.coordLen:]...),
				"S_zero":  append(append([]byte(nil), origSig[:tc.coordLen]...), make([]byte, tc.coordLen)...),
				"R_eq_N":  append(append([]byte(nil), orderBytes...), origSig[tc.coordLen:]...),
				"S_eq_N":  append(append([]byte(nil), origSig[:tc.coordLen]...), orderBytes...),
			}
			for label, rawSig := range badSigs {
				badTok := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(rawSig)
				if _, err := vdc.VerifyJWS(&priv.PublicKey, badTok, vdc.JWSVerifyOptions{AllowHighSECDSA: true}); !errors.Is(err, vdc.ErrSignatureInvalid) {
					t.Fatalf("VerifyJWS(%s %s): got %v, want ErrSignatureInvalid", tc.name, label, err)
				}
			}
		})
	}

	// 5. EdDSA signing, verification, and CanonicalizeCompactJWS remain unchanged.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edTok, err := vdc.SignJWS(edPriv, vdc.JWSHeader{Typ: "JWT"}, payload)
	if err != nil {
		t.Fatalf("SignJWS(EdDSA): %v", err)
	}
	if _, err := vdc.VerifyJWS(edPub, edTok, vdc.JWSVerifyOptions{}); err != nil {
		t.Fatalf("VerifyJWS(EdDSA): %v", err)
	}
	canonEd, err := vdc.CanonicalizeCompactJWS(edTok)
	if err != nil || canonEd != edTok {
		t.Fatalf("CanonicalizeCompactJWS(EdDSA): err=%v unchanged=%v", err, canonEd == edTok)
	}
}

func assertLowSJWSSegment(t *testing.T, jws string, coordLen int, order, halfN *big.Int) {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWS parts, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("DecodeString(sig): %v", err)
	}
	if len(sig) != 2*coordLen {
		t.Fatalf("sig len = %d, want %d", len(sig), 2*coordLen)
	}
	r := new(big.Int).SetBytes(sig[:coordLen])
	s := new(big.Int).SetBytes(sig[coordLen:])
	if r.Sign() <= 0 || r.Cmp(order) >= 0 {
		t.Fatalf("R out of range [1, N-1]")
	}
	if s.Sign() <= 0 || s.Cmp(halfN) > 0 {
		t.Fatalf("S not in canonical low-S range [1, N/2]")
	}
}

func malleateJWSHighS(t *testing.T, jws string, coordLen int, order *big.Int) string {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWS parts, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("DecodeString(sig): %v", err)
	}
	s := new(big.Int).SetBytes(sig[coordLen:])
	highS := new(big.Int).Sub(order, s)
	out := make([]byte, len(sig))
	copy(out[:coordLen], sig[:coordLen])
	highS.FillBytes(out[coordLen:])
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(out)
}
