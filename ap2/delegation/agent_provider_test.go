package delegation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"ap2.abcubed3.dev/delegation"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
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

func buildAgentProviderTestPKI(t *testing.T, now time.Time, dnsName string, serial int64) (*ecdsa.PrivateKey, []string, *x509.CertPool) {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(root): %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "AP Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(root): %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("ParseCertificate(root): %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(leaf): %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial + 1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate(leaf): %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return leafKey, vdc.EncodeX5C([]*x509.Certificate{leafCert}), pool
}

func TestStaticProviderKeyRegistryX5CRotationAndConcurrency(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	const issuer = "https://x5c-provider.example"
	const dnsName = "x5c-provider.example"

	leafKey1, x5c1, pool1 := buildAgentProviderTestPKI(t, now, dnsName, 1)
	leafKey2, x5c2, pool2 := buildAgentProviderTestPKI(t, now, dnsName, 10)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Store"}},
		}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 1500}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}

	del1, err := delegation.IssueAgentProviderDelegation(leafKey1, delegation.AgentProviderIssueRequest{
		Issuer:       issuer,
		Subject:      "user_1",
		X5C:          x5c1,
		OpenCheckout: oc,
	})
	if err != nil {
		t.Fatalf("IssueAgentProviderDelegation #1: %v", err)
	}
	del2, err := delegation.IssueAgentProviderDelegation(leafKey2, delegation.AgentProviderIssueRequest{
		Issuer:       issuer,
		Subject:      "user_1",
		X5C:          x5c2,
		OpenCheckout: oc,
	})
	if err != nil {
		t.Fatalf("IssueAgentProviderDelegation #2: %v", err)
	}

	reg := delegation.NewStaticProviderKeyRegistry()
	if err := reg.RegisterX5CRoots(issuer, pool1); err != nil {
		t.Fatalf("RegisterX5CRoots(pool1): %v", err)
	}

	verifyOpts := delegation.AgentProviderVerifyOptions{
		TrustedProviders:             reg,
		AllowMissingExpectedAudNonce: true,
		Now:                          now,
	}

	// Verify with pool1 (warms cached provider).
	for i := range 3 {
		if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), del1.CheckoutMandateToken, verifyOpts); err != nil {
			t.Fatalf("VerifyAgentProviderDelegation(pool1) #%d: %v", i, err)
		}
	}

	// Rotate roots to pool2: cached provider must be replaced so old chain fails immediately.
	if err := reg.RegisterX5CRoots(issuer, pool2); err != nil {
		t.Fatalf("RegisterX5CRoots(pool2): %v", err)
	}
	if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), del1.CheckoutMandateToken, verifyOpts); !errors.Is(err, delegation.ErrUntrustedProvider) {
		t.Fatalf("old chain after root rotation: got %v, want ErrUntrustedProvider", err)
	}
	if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), del2.CheckoutMandateToken, verifyOpts); err != nil {
		t.Fatalf("new chain after root rotation: %v", err)
	}

	// Exercise concurrent ResolveProviderKey and RegisterX5CRoots under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = delegation.VerifyAgentProviderDelegation(t.Context(), del2.CheckoutMandateToken, verifyOpts)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 20 {
			if i%2 == 0 {
				_ = reg.RegisterX5CRoots(issuer, pool2)
			} else {
				_ = reg.RegisterX5CRoots(issuer, pool1)
			}
		}
		_ = reg.RegisterX5CRoots(issuer, pool2)
	}()
	wg.Wait()
}

func TestVerifyAgentProviderDelegationRejectsDuplicateJSONKeys(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	providerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuer = "https://dup-key-provider.example"

	reg := delegation.NewStaticProviderKeyRegistry()
	if err := reg.RegisterKey(issuer, "k1", &providerPriv.PublicKey); err != nil {
		t.Fatalf("RegisterKey: %v", err)
	}

	// Sign a compact JWS whose payload contains duplicate "iss" keys.
	// extractUnverifiedRootIssuer skips JCS, but ParseAndVerifySDJWT must still reject it.
	dupPayload := []byte(`{"iss":"https://evil.example","iss":"` + issuer + `","exp":` + big.NewInt(now.Add(time.Hour).Unix()).String() + `}`)
	jwsTok, err := vdc.SignJWS(providerPriv, vdc.JWSHeader{Typ: vdc.DefaultSDJWTTyp, Kid: "k1"}, dupPayload)
	if err != nil {
		t.Fatalf("SignJWS: %v", err)
	}
	if !strings.Contains(string(dupPayload), issuer) {
		t.Fatal("sanity check failed")
	}
	parts := strings.Split(jwsTok, ".")
	if _, err := base64.RawURLEncoding.Strict().DecodeString(parts[1]); err != nil {
		t.Fatalf("payload decode sanity: %v", err)
	}
	sdTok := jwsTok + "~"

	if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), sdTok, delegation.AgentProviderVerifyOptions{
		TrustedProviders:             reg,
		AllowMissingExpectedAudNonce: true,
		Now:                          now,
	}); !errors.Is(err, vdc.ErrSignatureInvalid) {
		t.Fatalf("duplicate JSON keys in root payload: got %v, want ErrSignatureInvalid", err)
	}
}
