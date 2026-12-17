package delegation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/delegation"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func TestTrustedAgentProviderDelegationAndHandoff(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	providerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_tp", Name: "Trusted Merchant"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_tp",
				AcceptableItems: []mandate.Item{{ID: "sku_tp", Title: "Plan Item", Price: 3000}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}

	del, err := delegation.IssueAgentProviderDelegation(providerPriv, delegation.AgentProviderIssueRequest{
		Issuer:       "https://trusted-agent-provider.example",
		Subject:      "user_123",
		KeyID:        "tp-key-1",
		OpenCheckout: oc,
	})
	if err != nil {
		t.Fatalf("IssueAgentProviderDelegation: %v", err)
	}

	reg := delegation.NewStaticProviderKeyRegistry()
	if err := reg.RegisterKey("https://trusted-agent-provider.example", "tp-key-1", &providerPriv.PublicKey); err != nil {
		t.Fatalf("RegisterKey: %v", err)
	}

	// Present downstream ClosedCheckout -> verify both via VerifyAgentProviderDelegation and VerifyCheckoutMandateChain.
	chkPayload := map[string]any{
		"id":       "chk_tp_1",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_tp", "name": "Trusted Merchant"},
		"totals":   []map[string]any{{"type": "total", "amount": 3000}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_tp", "title": "Plan Item", "price": 3000}, "quantity": 1},
		},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, chkPayload, vdc.CheckoutJWTConfig{KeyID: "m1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	closedChk, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	chkChain, err := vdc.DelegateMandate(del.CheckoutMandateToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n_tp",
		IssuedAt: now.Unix(),
	}, closedChk)
	if err != nil {
		t.Fatalf("DelegateMandate: %v", err)
	}

	if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), chkChain, delegation.AgentProviderVerifyOptions{
		TrustedProviders: reg,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n_tp",
		Now:              now,
	}); err != nil {
		t.Fatalf("VerifyAgentProviderDelegation: %v", err)
	}

	chkRes, err := verify.VerifyCheckoutMandateChain(t.Context(), chkChain, verify.ChainVerifyOptions{
		RootKey:                      &providerPriv.PublicKey,
		MerchantPublicKey:            &merchPriv.PublicKey,
		ExpectedAudience:             "https://merchant.example",
		ExpectedNonce:                "n_tp",
		Clock:                        fixedClock,
		AllowMissingExpectedAudNonce: true,
	})
	if err != nil {
		t.Fatalf("VerifyCheckoutMandateChain: %v", err)
	}
	if chkRes.ClosedMandate.CheckoutHash != chkHash {
		t.Fatalf("checkout hash mismatch")
	}

	// Untrusted issuer fails closed.
	emptyReg := delegation.NewStaticProviderKeyRegistry()
	if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), chkChain, delegation.AgentProviderVerifyOptions{
		TrustedProviders:             emptyReg,
		AllowMissingExpectedAudNonce: true,
		Now:                          now,
	}); !errors.Is(err, delegation.ErrUntrustedProvider) {
		t.Fatalf("expected ErrUntrustedProvider, got %v", err)
	}
}
