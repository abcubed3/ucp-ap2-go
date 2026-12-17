package vdc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func FuzzParseVDC(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("GenerateKey() failed: %v", err)
	}
	pubJWK, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		f.Fatalf("JWKFromPublicKey() failed: %v", err)
	}

	validSD, err := vdc.IssueSDJWT(priv, map[string]any{
		"mandate_id": "mnd_fuzz_1",
		"iat":        int64(1750000000),
		"exp":        int64(1750003600),
		"payer_id":   "payer_1",
	}, vdc.IssueOptions{
		CNF:                 pubJWK,
		SelectivelyDisclose: []string{"payer_id"},
	})
	if err != nil {
		f.Fatalf("IssueSDJWT() failed: %v", err)
	}
	validKB, err := vdc.AttachKeyBinding(validSD, priv, vdc.KeyBindingOptions{IssuedAt: 1750000000})
	if err != nil {
		f.Fatalf("AttachKeyBinding() failed: %v", err)
	}

	// Nested _sd tree, 2-element array disclosures, decoys, sha-384, and dSD-JWT ~~ chain seeds.
	nestedSD, err := vdc.IssueSDJWT(priv, map[string]any{
		"vct": "mandate.checkout.open.1",
		"iat": int64(1750000000),
		"exp": int64(1750003600),
		"cnf": map[string]any{"jwk": pubJWK},
		"constraints": []any{
			map[string]any{
				"type":    "checkout.allowed_merchants",
				"allowed": []any{map[string]any{"id": "m_1", "name": "Store"}},
			},
		},
	}, vdc.IssueOptions{
		SDAlg:      vdc.HashAlgSHA384,
		DecoyCount: 2,
		DisclosureSpec: &vdc.DisclosureSpec{
			Children: map[string]*vdc.DisclosureSpec{
				"constraints": {
					ArrayChildren: map[int]*vdc.DisclosureSpec{
						0: {Children: map[string]*vdc.DisclosureSpec{"allowed": {DiscloseAll: true}}},
					},
				},
			},
		},
	})
	if err == nil {
		f.Add(nestedSD)
		if chained, cErr := vdc.DelegateHop(nestedSD, priv, []map[string]any{
			{"vct": "mandate.checkout.1", "checkout_hash": "abc", "iat": int64(1750000000), "exp": int64(1750003600)},
		}, vdc.DelegateHopOptions{
			Audience: "https://merchant.example",
			Nonce:    "n_1",
			IssuedAt: 1750000000,
			HashMode: vdc.HashModeSDHash,
		}); cErr == nil {
			f.Add(chained)
			// Excessive ~~ hops trigger bounded MaxDelegationHops without panic/OOM.
			f.Add(chained + strings.Repeat("~~a.b.c~", 20))
		}
	}

	f.Add(validKB)
	f.Add(validSD)
	f.Add("eyJhbGciOiJub25lIn0.e30.AAAA~")
	f.Add("a.b.c~~d.e.f~g.h.i")
	f.Add("a.b.c~~")
	f.Add("")

	f.Fuzz(func(t *testing.T, token string) {
		now := time.Unix(1750000100, 0)
		_, _ = vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
			IssuerKey:        &priv.PublicKey,
			AllowEmbeddedJWK: true,
			Now:              now,
		})
		_, _ = vdc.VerifyChain(t.Context(), token, vdc.VerifyChainOptions{
			RootKey:                      &priv.PublicKey,
			AllowEmbeddedJWK:             true,
			AllowMissingExpectedAudNonce: true,
			Now:                          now,
		})
	})
}
