package vdc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ap2.abcubed3.dev/vdc"
)

func TestSDAlgVariantsAndDecoys(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(issuer): %v", err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(holder): %v", err)
	}
	holderJWK, err := vdc.JWKFromPublicKey(&holderPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}

	now := time.Unix(1750000000, 0).UTC()
	for _, alg := range []string{vdc.HashAlgSHA256, vdc.HashAlgSHA384, vdc.HashAlgSHA512} {
		t.Run(alg, func(t *testing.T) {
			t.Parallel()

			opts := vdc.NewIssueOptions(
				vdc.WithSDAlg(alg),
				vdc.WithDecoyCount(3),
				vdc.WithSelectivelyDisclose("email", "tier"),
			)
			opts.CNF = holderJWK

			sdJWT, err := vdc.IssueSDJWT(issuerPriv, map[string]any{
				"iss":   "https://issuer.example",
				"sub":   "user-1",
				"iat":   now.Unix(),
				"exp":   now.Add(10 * time.Minute).Unix(),
				"email": "buyer@example.com",
				"tier":  "gold",
			}, opts)
			if err != nil {
				t.Fatalf("IssueSDJWT(%s): %v", alg, err)
			}

			// Expect 2 real disclosures + trailing ~, plus 3 decoy digests in _sd (5 total).
			parts := strings.Split(sdJWT, "~")
			if len(parts) != 4 {
				t.Fatalf("segments = %d, want 4", len(parts))
			}

			presented, err := vdc.AttachKeyBinding(sdJWT, holderPriv, vdc.KeyBindingOptions{
				Audience: "https://merchant.example",
				Nonce:    "nonce-" + alg,
				IssuedAt: now.Unix(),
			})
			if err != nil {
				t.Fatalf("AttachKeyBinding(%s): %v", alg, err)
			}

			parsed, err := vdc.ParseAndVerifySDJWT(presented, vdc.VerifySDJWTOptions{
				IssuerKey:         &issuerPriv.PublicKey,
				Now:               now,
				RequireKeyBinding: true,
				ExpectedAudience:  "https://merchant.example",
				ExpectedNonce:     "nonce-" + alg,
				StrictSaltEntropy: true,
			})
			if err != nil {
				t.Fatalf("ParseAndVerifySDJWT(%s): %v", alg, err)
			}
			if parsed.SDAlg != alg {
				t.Fatalf("SDAlg = %q, want %q", parsed.SDAlg, alg)
			}
			if parsed.UnresolvedDigests != 3 {
				t.Fatalf("UnresolvedDigests = %d, want 3 decoys", parsed.UnresolvedDigests)
			}
			if parsed.Claims["email"] != "buyer@example.com" || parsed.Claims["tier"] != "gold" {
				t.Fatalf("disclosed claims missing: %+v", parsed.Claims)
			}
			if _, hasSD := parsed.Claims["_sd"]; hasSD {
				t.Fatal("_sd must be stripped from reconstructed claims")
			}
			if _, hasAlg := parsed.Claims["_sd_alg"]; hasAlg {
				t.Fatal("_sd_alg must be stripped from reconstructed claims")
			}
		})
	}

	// Unknown _sd_alg fails issuance and parsing.
	if _, err := vdc.IssueSDJWT(issuerPriv, map[string]any{"a": "b"}, vdc.NewIssueOptions(vdc.WithSDAlg("sha-1"), vdc.WithSelectivelyDisclose("a"))); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("expected ErrDisclosureTampered for sha-1, got %v", err)
	}
	badAlgJWT, err := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, []byte(`{"_sd_alg":"md5","_sd":[]}`))
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if _, err := vdc.ParseAndVerifySDJWT(badAlgJWT+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now}); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("expected ErrDisclosureTampered for md5 _sd_alg, got %v", err)
	}
}

func TestArrayAndNestedSelectiveDisclosureAndTreeSelect(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1750000000, 0).UTC()

	spec := &vdc.DisclosureSpec{
		Children: map[string]*vdc.DisclosureSpec{
			"delegate_payload": {
				DiscloseAll: true,
				AllArrayChildren: &vdc.DisclosureSpec{
					SDKeys: []string{"checkout_jwt"},
					Children: map[string]*vdc.DisclosureSpec{
						"allowed_merchants": {
							DiscloseAll: true,
						},
					},
				},
			},
		},
	}

	claims := map[string]any{
		"iss": "https://user.example",
		"iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
		"delegate_payload": []any{
			map[string]any{
				"vct":          "mandate.checkout.1",
				"checkout_jwt": "hdr.pay.sig",
				"allowed_merchants": []any{
					map[string]any{"id": "merch_a", "name": "Merchant A"},
					map[string]any{"id": "merch_b", "name": "Merchant B"},
				},
			},
		},
	}

	token, err := vdc.IssueSDJWT(issuerPriv, claims, vdc.NewIssueOptions(
		vdc.WithSDAlg(vdc.HashAlgSHA384),
		vdc.WithDisclosureSpec(spec),
	))
	if err != nil {
		t.Fatalf("IssueSDJWT(nested): %v", err)
	}

	// Verify full reconstruction.
	parsed, err := vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
		IssuerKey: &issuerPriv.PublicKey,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifySDJWT(full): %v", err)
	}
	dp, ok := parsed.Claims["delegate_payload"].([]any)
	if !ok || len(dp) != 1 {
		t.Fatalf("delegate_payload = %#v, want len 1", parsed.Claims["delegate_payload"])
	}
	entry := dp[0].(map[string]any)
	if entry["checkout_jwt"] != "hdr.pay.sig" {
		t.Fatalf("nested checkout_jwt = %v, want hdr.pay.sig", entry["checkout_jwt"])
	}
	merchants := entry["allowed_merchants"].([]any)
	if len(merchants) != 2 {
		t.Fatalf("allowed_merchants len = %d, want 2", len(merchants))
	}

	// Filter with SelectDisclosuresTree: keep delegate_payload[0], checkout_jwt, and ONLY Merchant A (index 0).
	filtered, err := vdc.SelectDisclosuresTree(token, func(node vdc.DisclosureNode) bool {
		if slices.Equal(node.Path, []string{"delegate_payload", "0", "allowed_merchants"}) && node.IsArray {
			return node.Index == 0
		}
		return true
	})
	if err != nil {
		t.Fatalf("SelectDisclosuresTree: %v", err)
	}

	parsedFiltered, err := vdc.ParseAndVerifySDJWT(filtered, vdc.VerifySDJWTOptions{
		IssuerKey: &issuerPriv.PublicKey,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifySDJWT(filtered): %v", err)
	}
	if parsedFiltered.UnresolvedDigests != 1 {
		t.Fatalf("UnresolvedDigests = %d, want 1 redacted merchant", parsedFiltered.UnresolvedDigests)
	}
	filteredMerchants := parsedFiltered.Claims["delegate_payload"].([]any)[0].(map[string]any)["allowed_merchants"].([]any)
	if len(filteredMerchants) != 1 || filteredMerchants[0].(map[string]any)["id"] != "merch_a" {
		t.Fatalf("unexpected filtered merchants: %#v", filteredMerchants)
	}

	// Dropping parent delegate_payload[0] must drop all its child disclosures too (no orphan unreferenced disclosures).
	droppedParent, err := vdc.SelectDisclosuresTree(token, func(node vdc.DisclosureNode) bool {
		return !slices.Equal(node.Path, []string{"delegate_payload"}) || !node.IsArray
	})
	if err != nil {
		t.Fatalf("SelectDisclosuresTree(drop parent): %v", err)
	}
	if strings.Count(droppedParent, "~") != 1 {
		t.Fatalf("expected 0 disclosures after dropping parent, got %q", droppedParent)
	}
	if _, err := vdc.ParseAndVerifySDJWT(droppedParent, vdc.VerifySDJWTOptions{
		IssuerKey: &issuerPriv.PublicKey,
		Now:       now,
	}); err != nil {
		t.Fatalf("ParseAndVerifySDJWT(drop parent): %v", err)
	}
}

func TestResolveDisclosuresRejectsTamperedInputs(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1750000000, 0).UTC()

	encodeDisc := func(v any) (string, string) {
		b, _ := json.Marshal(v)
		enc := base64.RawURLEncoding.EncodeToString(b)
		d, _ := vdc.DigestByAlg(vdc.HashAlgSHA256, []byte(enc))
		return enc, d
	}

	t.Run("DuplicateDigestInTree", func(t *testing.T) {
		t.Parallel()
		enc, d := encodeDisc([]any{"salt-1234", "foo", "bar"})
		payload, _ := json.Marshal(map[string]any{
			"iat": now.Unix(),
			"_sd": []string{d},
			"nested": map[string]any{
				"_sd": []string{d},
			},
		})
		jws, _ := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payload)
		if _, err := vdc.ParseAndVerifySDJWT(jws+"~"+enc+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now}); !errors.Is(err, vdc.ErrDisclosureTampered) {
			t.Fatalf("got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("UnreferencedDisclosure", func(t *testing.T) {
		t.Parallel()
		enc, _ := encodeDisc([]any{"salt-1234", "foo", "bar"})
		payload, _ := json.Marshal(map[string]any{"iat": now.Unix()})
		jws, _ := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payload)
		if _, err := vdc.ParseAndVerifySDJWT(jws+"~"+enc+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now}); !errors.Is(err, vdc.ErrDisclosureTampered) {
			t.Fatalf("got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("ReservedClaimNameInsideNestedObject", func(t *testing.T) {
		t.Parallel()
		for _, reserved := range []string{"_sd", "...", "_sd_alg"} {
			enc, d := encodeDisc([]any{"salt-1234", reserved, "evil"})
			payload, _ := json.Marshal(map[string]any{
				"iat": now.Unix(),
				"nested": map[string]any{
					"_sd": []string{d},
				},
			})
			jws, _ := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payload)
			if _, err := vdc.ParseAndVerifySDJWT(jws+"~"+enc+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now}); !errors.Is(err, vdc.ErrDisclosureTampered) {
				t.Fatalf("reserved %q: got %v, want ErrDisclosureTampered", reserved, err)
			}
		}
	})

	t.Run("InvalidSaltEntropy", func(t *testing.T) {
		t.Parallel()
		encShort, dShort := encodeDisc([]any{"a", "foo", "bar"})
		payload, _ := json.Marshal(map[string]any{"iat": now.Unix(), "_sd": []string{dShort}})
		jws, _ := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payload)
		if _, err := vdc.ParseAndVerifySDJWT(jws+"~"+encShort+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now}); !errors.Is(err, vdc.ErrDisclosureTampered) {
			t.Fatalf("short salt: got %v, want ErrDisclosureTampered", err)
		}

		encMed, dMed := encodeDisc([]any{"short-salt", "foo", "bar"})
		payloadMed, _ := json.Marshal(map[string]any{"iat": now.Unix(), "_sd": []string{dMed}})
		jwsMed, _ := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payloadMed)
		if _, err := vdc.ParseAndVerifySDJWT(jwsMed+"~"+encMed+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now, StrictSaltEntropy: true}); !errors.Is(err, vdc.ErrDisclosureTampered) {
			t.Fatalf("strict salt entropy: got %v, want ErrDisclosureTampered", err)
		}
	})

	t.Run("CMWalletRawDigestInDelegatePayload", func(t *testing.T) {
		t.Parallel()
		enc, d := encodeDisc([]any{"salt-cmwallet-1234", map[string]any{"vct": "mandate.checkout.1"}})
		payload, _ := json.Marshal(map[string]any{
			"iat":              now.Unix(),
			"delegate_payload": []string{d},
		})
		jws, _ := vdc.SignJWS(issuerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp}, payload)
		parsed, err := vdc.ParseAndVerifySDJWT(jws+"~"+enc+"~", vdc.VerifySDJWTOptions{IssuerKey: &issuerPriv.PublicKey, Now: now})
		if err != nil {
			t.Fatalf("CMWallet raw digest failed: %v", err)
		}
		dp := parsed.Claims["delegate_payload"].([]any)
		if dp[0].(map[string]any)["vct"] != "mandate.checkout.1" {
			t.Fatalf("unexpected delegate_payload: %#v", dp)
		}
	})
}

func TestIssueSDJWTNormalizationPreNormalizedAndTypedStructs(t *testing.T) {
	t.Parallel()

	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1700000000, 0)

	type address struct {
		Street string `json:"street"`
		City   string `json:"city"`
	}
	type item struct {
		SKU   string `json:"sku"`
		Price int64  `json:"price"`
	}
	type payloadStruct struct {
		IAT     int64   `json:"iat"`
		EXP     int64   `json:"exp"`
		Address address `json:"address"`
		Items   []item  `json:"items"`
	}

	rawObj := payloadStruct{
		IAT:     now.Unix(),
		EXP:     now.Add(time.Hour).Unix(),
		Address: address{Street: "123 Main St", City: "Metropolis"},
		Items: []item{
			{SKU: "sku-1", Price: 1500},
			{SKU: "sku-2", Price: 2500},
		},
	}

	spec := &vdc.DisclosureSpec{
		Children: map[string]*vdc.DisclosureSpec{
			"address": {SDKeys: []string{"street"}},
			"items":   {DiscloseAll: true},
		},
	}

	preNorm, err := vdc.ClaimsMap(rawObj)
	if err != nil {
		t.Fatalf("ClaimsMap: %v", err)
	}

	rawClaims := map[string]any{
		"iat":     rawObj.IAT,
		"exp":     rawObj.EXP,
		"address": rawObj.Address,
		"items":   rawObj.Items,
	}

	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{name: "pre_normalized_claims_map", claims: preNorm},
		{name: "raw_typed_structs_and_slices", claims: rawClaims},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tok, err := vdc.IssueSDJWT(issuerPriv, tc.claims, vdc.IssueOptions{
				DisclosureSpec: spec,
			})
			if err != nil {
				t.Fatalf("IssueSDJWT(%s): %v", tc.name, err)
			}
			parsed, err := vdc.ParseAndVerifySDJWT(tok, vdc.VerifySDJWTOptions{
				IssuerKey: &issuerPriv.PublicKey,
				Now:       now,
			})
			if err != nil {
				t.Fatalf("ParseAndVerifySDJWT(%s): %v", tc.name, err)
			}
			addrMap, ok := parsed.Claims["address"].(map[string]any)
			if !ok || addrMap["street"] != "123 Main St" || addrMap["city"] != "Metropolis" {
				t.Fatalf("%s: unexpected address claims: %#v", tc.name, parsed.Claims["address"])
			}
			itemsArr, ok := parsed.Claims["items"].([]any)
			if !ok || len(itemsArr) != 2 {
				t.Fatalf("%s: unexpected items claims: %#v", tc.name, parsed.Claims["items"])
			}
			if itemsArr[0].(map[string]any)["sku"] != "sku-1" || itemsArr[1].(map[string]any)["sku"] != "sku-2" {
				t.Fatalf("%s: unexpected item entries: %#v", tc.name, itemsArr)
			}
		})
	}
}

