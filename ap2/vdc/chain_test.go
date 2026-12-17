package vdc_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestDSDJWTChains_OneTwoThreeHopsAndRedaction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	certChain := buildTestCertChain(t, now)

	userPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}

	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}

	subAgentPriv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(subAgent): %v", err)
	}
	subAgentJWK, err := vdc.JWKFromPublicKey(&subAgentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(subAgent): %v", err)
	}

	t.Run("OneHopDirectSDJWTPlusKB", func(t *testing.T) {
		t.Parallel()

		sdJWT, err := vdc.IssueSDJWT(certChain.leafKey, map[string]any{
			"iss":          "https://user.example",
			"iat":          now.Unix(),
			"exp":          now.Add(15 * time.Minute).Unix(),
			"vct":          "mandate.checkout.1",
			"checkout_jwt": "hdr.pay.sig",
		}, vdc.IssueOptions{
			Type:                "vc+sd-jwt",
			CNF:                 userJWK,
			SelectivelyDisclose: []string{"checkout_jwt"},
		})
		if err != nil {
			t.Fatalf("IssueSDJWT: %v", err)
		}
		tok, err := vdc.AttachKeyBinding(sdJWT, userPriv, vdc.KeyBindingOptions{
			Audience: "https://merchant.example",
			Nonce:    "nonce-direct-1",
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("AttachKeyBinding: %v", err)
		}

		chain, err := vdc.VerifyChain(t.Context(), tok, vdc.VerifyChainOptions{
			RootKey:          &certChain.leafKey.PublicKey,
			Now:              now,
			ExpectedAudience: "https://merchant.example",
			ExpectedNonce:    "nonce-direct-1",
		})
		if err != nil {
			t.Fatalf("VerifyChain(1-hop): %v", err)
		}
		if len(chain.Hops) != 1 {
			t.Fatalf("Hops = %d, want 1", len(chain.Hops))
		}
		leafJWT, err := vdc.ClosedMandateJWT(tok)
		if err != nil || leafJWT != strings.Split(tok, "~")[0] {
			t.Fatalf("ClosedMandateJWT = (%q, %v)", leafJWT, err)
		}
	})

	t.Run("TwoHopUserToAgent_SDHash", func(t *testing.T) {
		t.Parallel()

		rootSD, err := vdc.IssueSDJWT(userPriv, map[string]any{
			"iss": "https://user.example",
			"iat": now.Unix(),
			"exp": now.Add(15 * time.Minute).Unix(),
			"vct": "mandate.checkout.open.1",
			"cnf": map[string]any{"jwk": agentJWK},
			"allowed_merchants": []any{
				map[string]any{"id": "m1", "name": "Store 1"},
				map[string]any{"id": "m2", "name": "Store 2"},
			},
		}, vdc.IssueOptions{
			SDAlg: vdc.HashAlgSHA384,
			DisclosureSpec: &vdc.DisclosureSpec{
				Children: map[string]*vdc.DisclosureSpec{
					"allowed_merchants": {DiscloseAll: true},
				},
			},
		})
		if err != nil {
			t.Fatalf("IssueSDJWT(root): %v", err)
		}

		chain2, err := vdc.DelegateHop(rootSD, agentPriv, []map[string]any{
			{
				"vct":           "mandate.checkout.1",
				"checkout_jwt":  "chk.jwt.sig",
				"checkout_hash": "hash123",
				"iat":           now.Unix(),
				"exp":           now.Add(10 * time.Minute).Unix(),
			},
		}, vdc.DelegateHopOptions{
			Audience: "https://merchant.example",
			Nonce:    "nonce-2hop",
			IssuedAt: now.Unix(),
			HashMode: vdc.HashModeSDHash,
			SDAlg:    vdc.HashAlgSHA384,
			DelegatePayloadSpec: &vdc.DisclosureSpec{
				SDKeys: []string{"checkout_jwt"},
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop: %v", err)
		}

		parsed, err := vdc.VerifyChain(t.Context(), chain2, vdc.VerifyChainOptions{
			RootKey:          &userPriv.PublicKey,
			Now:              now,
			ExpectedAudience: "https://merchant.example",
			ExpectedNonce:    "nonce-2hop",
		})
		if err != nil {
			t.Fatalf("VerifyChain(2-hop): %v", err)
		}
		if len(parsed.Hops) != 2 || parsed.HashMode != vdc.HashModeSDHash {
			t.Fatalf("unexpected chain summary: hops=%d mode=%q", len(parsed.Hops), parsed.HashMode)
		}
		if parsed.TerminalHop.Header.Typ != vdc.TypKBSDJWT {
			t.Fatalf("terminal typ = %q, want %q", parsed.TerminalHop.Header.Typ, vdc.TypKBSDJWT)
		}
		if len(parsed.TerminalHop.DelegateItems) != 1 || parsed.TerminalHop.DelegateItems[0]["checkout_jwt"] != "chk.jwt.sig" {
			t.Fatalf("unexpected terminal delegate items: %#v", parsed.TerminalHop.DelegateItems)
		}

		// Redacting an upstream disclosure when downstream bound with sd_hash MUST fail.
		prunedSDHash, err := vdc.PresentChain(chain2, 0, func(node vdc.DisclosureNode) bool {
			return node.Index == 0
		})
		if err != nil {
			t.Fatalf("PresentChain: %v", err)
		}
		if _, err := vdc.VerifyChain(t.Context(), prunedSDHash, vdc.VerifyChainOptions{
			RootKey:          &userPriv.PublicKey,
			Now:              now,
			ExpectedAudience: "https://merchant.example",
			ExpectedNonce:    "nonce-2hop",
		}); !errors.Is(err, vdc.ErrDisclosureTampered) {
			t.Fatalf("expected ErrDisclosureTampered after sd_hash redaction, got %v", err)
		}
	})

	t.Run("ThreeHopX5CToUserToAgent_IssuerJWTHashRedaction", func(t *testing.T) {
		t.Parallel()

		// Hop 0: DPC Issuer (with x5c header) delegates card credential to User Holder.
		rootClaims := map[string]any{
			"iss":            "https://dpc-issuer.example",
			"vct":            "com.emvco.dpc",
			"iat":            now.Unix(),
			"exp":            now.Add(1 * time.Hour).Unix(),
			"card_last_four": "4242",
			"card_network":   "VISA",
			"cnf":            map[string]any{"jwk": userJWK},
		}
		// Sign Hop 0 with x5c in protected header via manual Issue + or direct header:
		// IssueSDJWT supports Kid/IncludeJWK; test X5COrKidKeyProvider via custom JWS or header.
		// Wait: let's also verify x5c in Hop 0 by crafting Hop 0 header with x5c!
		rawPayload, _ := json.Marshal(rootClaims)
		rootJWT, err := vdc.SignJWS(certChain.leafKey, vdc.JWSHeader{
			Typ: "dc+sd-jwt",
			X5C: vdc.EncodeX5C([]*x509.Certificate{certChain.leafCert, certChain.interCert}),
		}, rawPayload)
		if err != nil {
			t.Fatalf("SignJWS(hop0 x5c): %v", err)
		}
		hop0 := rootJWT + "~"

		// Hop 1: User Holder delegates Open Checkout Mandate to Shopping Agent (with multiple merchants).
		hop1Chain, err := vdc.DelegateHop(hop0, userPriv, []map[string]any{
			{
				"vct": "mandate.checkout.open.1",
				"cnf": map[string]any{"jwk": subAgentJWK},
				"iat": now.Unix(),
				"exp": now.Add(30 * time.Minute).Unix(),
				"allowed_merchants": []any{
					map[string]any{"id": "m_keep", "name": "Keep Merchant"},
					map[string]any{"id": "m_secret", "name": "Secret Merchant"},
				},
			},
		}, vdc.DelegateHopOptions{
			Audience: "agent://shopping-agent",
			Nonce:    "nonce-hop1",
			IssuedAt: now.Unix(),
			HashMode: vdc.HashModeIssuerJWTHash,
			SDAlg:    vdc.HashAlgSHA512,
			DelegatePayloadSpec: &vdc.DisclosureSpec{
				Children: map[string]*vdc.DisclosureSpec{
					"allowed_merchants": {DiscloseAll: true},
				},
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop(1): %v", err)
		}

		// Hop 2: Sub-Agent executes terminal Closed Checkout Mandate using issuer_jwt_hash!
		hop2Chain, err := vdc.DelegateHop(hop1Chain, subAgentPriv, []map[string]any{
			{
				"vct":           "mandate.checkout.1",
				"checkout_jwt":  "merch.checkout.jws",
				"checkout_hash": "chk-hash-99",
				"iat":           now.Unix(),
				"exp":           now.Add(10 * time.Minute).Unix(),
			},
		}, vdc.DelegateHopOptions{
			Audience: "https://merchant.example",
			Nonce:    "nonce-hop2",
			IssuedAt: now.Unix(),
			HashMode: vdc.HashModeIssuerJWTHash,
			SDAlg:    vdc.HashAlgSHA512,
			DelegatePayloadSpec: &vdc.DisclosureSpec{
				SDKeys: []string{"checkout_jwt"},
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop(2): %v", err)
		}

		// Redact Secret Merchant (index 1) from Hop 1 WITHOUT re-signing Hop 2!
		redactedChain, err := vdc.PresentChain(hop2Chain, 1, func(node vdc.DisclosureNode) bool {
			if slices.Equal(node.Path, []string{"delegate_payload", "0", "allowed_merchants"}) && node.IsArray {
				return node.Index == 0
			}
			return true
		})
		if err != nil {
			t.Fatalf("PresentChain(hop1): %v", err)
		}

		keyProvider := vdc.NewX5COrKidKeyProvider(certChain.pool, nil, vdc.WithDNSName("wallet.example.com"))
		parsed, err := vdc.VerifyChain(t.Context(), redactedChain, vdc.VerifyChainOptions{
			RootKeyProvider:  keyProvider,
			Now:              now,
			ExpectedAudience: "https://merchant.example",
			ExpectedNonce:    "nonce-hop2",
		})
		if err != nil {
			t.Fatalf("VerifyChain(3-hop redacted): %v", err)
		}
		if len(parsed.Hops) != 3 {
			t.Fatalf("Hops = %d, want 3", len(parsed.Hops))
		}
		if parsed.HashMode != vdc.HashModeIssuerJWTHash {
			t.Fatalf("HashMode = %q, want %q", parsed.HashMode, vdc.HashModeIssuerJWTHash)
		}
		hop1Merchants := parsed.Hops[1].DelegateItems[0]["allowed_merchants"].([]any)
		if len(hop1Merchants) != 1 || hop1Merchants[0].(map[string]any)["id"] != "m_keep" {
			t.Fatalf("expected only m_keep after redaction, got %#v", hop1Merchants)
		}

		// Verify ClosedMandateJWT extracts Hop 2's header.payload.sig (not Hop 0 or Hop 1).
		leafJWT, err := vdc.ClosedMandateJWT(redactedChain)
		if err != nil {
			t.Fatalf("ClosedMandateJWT: %v", err)
		}
		if leafJWT != parsed.TerminalHop.IssuerJWT {
			t.Fatalf("ClosedMandateJWT mismatch:\n got: %s\nwant: %s", leafJWT, parsed.TerminalHop.IssuerJWT)
		}
	})
}

func TestDSDJWTChainNegativeCases(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderJWK, _ := vdc.JWKFromPublicKey(&holderPriv.PublicKey)

	rootSD, _ := vdc.IssueSDJWT(rootPriv, map[string]any{
		"iss": "https://user.example",
		"iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
		"cnf": map[string]any{"jwk": holderJWK},
	}, vdc.IssueOptions{})

	// 1. Missing ExpectedAudience / ExpectedNonce fails closed.
	validChain, err := vdc.DelegateHop(rootSD, holderPriv, []map[string]any{
		{"vct": "mandate.checkout.1", "iat": now.Unix()},
	}, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n-1",
		IssuedAt: now.Unix(),
	})
	if err != nil {
		t.Fatalf("DelegateHop: %v", err)
	}
	if _, err := vdc.VerifyChain(t.Context(), validChain, vdc.VerifyChainOptions{
		RootKey: &rootPriv.PublicKey,
		Now:     now,
	}); !errors.Is(err, vdc.ErrMissingAudienceOrNonce) {
		t.Fatalf("expected ErrMissingAudienceOrNonce, got %v", err)
	}

	// 2. Terminal hop carrying cnf must be rejected even if typ was manually forced to kb+sd-jwt.
	rootParts := strings.Split(rootSD, "~")
	sdHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, rootSD)
	issHash, _ := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, rootParts[0])

	badTerminalPayload, _ := json.Marshal(map[string]any{
		"iat":     now.Unix(),
		"aud":     "https://merchant.example",
		"nonce":   "n-1",
		"sd_hash": sdHash,
		"cnf":     map[string]any{"jwk": holderJWK},
	})
	rootNoTilde := strings.TrimSuffix(rootSD, "~")
	badTerminalJWT, _ := vdc.SignJWS(holderPriv, vdc.JWSHeader{Typ: vdc.TypKBSDJWT}, badTerminalPayload)
	if _, err := vdc.VerifyChain(t.Context(), rootNoTilde+"~~"+badTerminalJWT+"~", vdc.VerifyChainOptions{
		RootKey:          &rootPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n-1",
	}); !errors.Is(err, vdc.ErrCNFKeyMismatch) {
		t.Fatalf("expected ErrCNFKeyMismatch for cnf on terminal hop, got %v", err)
	}

	// 3. Hop carrying BOTH sd_hash and issuer_jwt_hash must be rejected.
	bothHashPayload, _ := json.Marshal(map[string]any{
		"iat":             now.Unix(),
		"aud":             "https://merchant.example",
		"nonce":           "n-1",
		"sd_hash":         sdHash,
		"issuer_jwt_hash": issHash,
	})
	bothHashJWT, _ := vdc.SignJWS(holderPriv, vdc.JWSHeader{Typ: vdc.TypKBSDJWT}, bothHashPayload)
	if _, err := vdc.VerifyChain(t.Context(), rootNoTilde+"~~"+bothHashJWT+"~", vdc.VerifyChainOptions{
		RootKey:          &rootPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n-1",
	}); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("expected ErrDisclosureTampered for mixed sd_hash + issuer_jwt_hash, got %v", err)
	}

	// 4. Hop carrying NEITHER sd_hash nor issuer_jwt_hash must be rejected.
	neitherPayload, _ := json.Marshal(map[string]any{
		"iat":   now.Unix(),
		"aud":   "https://merchant.example",
		"nonce": "n-1",
	})
	neitherJWT, _ := vdc.SignJWS(holderPriv, vdc.JWSHeader{Typ: vdc.TypKBSDJWT}, neitherPayload)
	if _, err := vdc.VerifyChain(t.Context(), rootNoTilde+"~~"+neitherJWT+"~", vdc.VerifyChainOptions{
		RootKey:          &rootPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n-1",
	}); !errors.Is(err, vdc.ErrDisclosureTampered) {
		t.Fatalf("expected ErrDisclosureTampered for missing binding hash, got %v", err)
	}

	// 5. Trailing kb+jwt on a KB-SD-JWT hop must be rejected.
	if _, err := vdc.VerifyChain(t.Context(), validChain+"a.b.c", vdc.VerifyChainOptions{
		RootKey:          &rootPriv.PublicKey,
		Now:              now,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n-1",
	}); !errors.Is(err, vdc.ErrInvalidChain) {
		t.Fatalf("expected ErrInvalidChain for trailing kb+jwt on KB-SD-JWT, got %v", err)
	}

	// 6. ClosedMandateJWT rejects malformed chains.
	for _, bad := range []string{"", "no-tilde", rootSD + "~~", "~~" + rootSD, "badjwt~"} {
		if _, err := vdc.ClosedMandateJWT(bad); !errors.Is(err, vdc.ErrInvalidChain) {
			t.Fatalf("ClosedMandateJWT(%q): got %v, want ErrInvalidChain", bad, err)
		}
	}
}
