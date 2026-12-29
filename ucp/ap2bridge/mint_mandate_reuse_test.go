package ap2bridge_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/ap2bridge"
)

func TestMintUCPCheckoutMandateReusedCanonicalParity(t *testing.T) {
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte(`{"id":"chk_mint_parity_123456","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","quantity":1,"item":{"id":"sku_1","title":"Espresso","price":2500}}],"totals":[{"type":"total","amount":2500}]}`)
	signed, _, err := ap2bridge.SignCheckoutRaw(merchPriv, raw, ap2bridge.WithKeyID("merch-1"))
	if err != nil {
		t.Fatalf("SignCheckoutRaw: %v", err)
	}

	wantJWT, wantHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(signed, vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}

	now := time.Unix(1767000000, 0).UTC()
	ctx := t.Context()

	mintedAuto, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       signed,
		MerchantPublicKey: &merchPriv.PublicKey,
		HolderSigner:      holderPriv,
		IssuerKeyID:       "issuer-1",
		HolderKeyID:       "holder-1",
		Audience:          "https://merchant.example",
		Nonce:             "nonce-parity-123456",
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Unix() + 900,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate(auto): %v", err)
	}

	mintedExplicit, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       signed,
		MerchantPublicKey: &merchPriv.PublicKey,
		HolderSigner:      holderPriv,
		IssuerKeyID:       "issuer-1",
		HolderKeyID:       "holder-1",
		CheckoutJWT:       wantJWT,
		Audience:          "https://merchant.example",
		Nonce:             "nonce-parity-123456",
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Unix() + 900,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate(explicit): %v", err)
	}

	parsedAuto, err := vdc.ParseUnverifiedSDJWT(mintedAuto)
	if err != nil {
		t.Fatalf("ParseUnverifiedSDJWT(auto): %v", err)
	}
	parsedExplicit, err := vdc.ParseUnverifiedSDJWT(mintedExplicit)
	if err != nil {
		t.Fatalf("ParseUnverifiedSDJWT(explicit): %v", err)
	}

	claimsAuto := parsedAuto.Claims
	claimsExplicit := parsedExplicit.Claims

	if gotJWT, _ := claimsAuto["checkout_jwt"].(string); gotJWT != wantJWT {
		t.Fatalf("checkout_jwt = %q, want %q", gotJWT, wantJWT)
	}
	if gotHash, _ := claimsAuto["checkout_hash"].(string); gotHash != wantHash {
		t.Fatalf("checkout_hash = %q, want %q", gotHash, wantHash)
	}
	if claimsAuto["checkout_jwt"] != claimsExplicit["checkout_jwt"] {
		t.Fatalf("auto vs explicit checkout_jwt mismatch")
	}
	if claimsAuto["checkout_hash"] != claimsExplicit["checkout_hash"] {
		t.Fatalf("auto vs explicit checkout_hash mismatch")
	}

	t.Run("missing_ap2_block", func(t *testing.T) {
		_, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
			RawCheckout:       raw,
			MerchantPublicKey: &merchPriv.PublicKey,
			HolderSigner:      holderPriv,
		})
		if !errors.Is(err, ap2bridge.ErrMissingAP2Block) {
			t.Fatalf("missing ap2 err = %v, want ErrMissingAP2Block", err)
		}
	})

	t.Run("invalid_signature", func(t *testing.T) {
		_, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
			RawCheckout:       signed,
			MerchantPublicKey: &otherPriv.PublicKey,
			HolderSigner:      holderPriv,
		})
		if !errors.Is(err, ap2bridge.ErrMerchantAuthorizationInvalid) {
			t.Fatalf("wrong key err = %v, want ErrMerchantAuthorizationInvalid", err)
		}
	})
}
