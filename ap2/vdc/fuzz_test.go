package vdc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

	f.Add(validKB)
	f.Add(validSD)
	f.Add("eyJhbGciOiJub25lIn0.e30.AAAA~")
	f.Add("a.b.c~~")
	f.Add("")

	f.Fuzz(func(_ *testing.T, token string) {
		_, _ = vdc.ParseAndVerifySDJWT(token, vdc.VerifySDJWTOptions{
			IssuerKey:        &priv.PublicKey,
			AllowEmbeddedJWK: true,
			Now:              time.Unix(1750000100, 0),
		})
	})
}
