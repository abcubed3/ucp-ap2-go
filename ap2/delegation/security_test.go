package delegation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/delegation"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func TestDPCVerifySecurityRegressions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	dpcLeafPriv, dpcX5C, dpcRootPool := createTestDPCIssuerPKI(t, now)
	walletPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherAgentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	walletJWK, _ := vdc.JWKFromPublicKey(&walletPriv.PublicKey)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	otherAgentJWK, _ := vdc.JWKFromPublicKey(&otherAgentPriv.PublicKey)
	dpcProv := vdc.NewX5COrKidKeyProvider(dpcRootPool, nil, vdc.WithDNSName("dpc-issuer.example"))

	dpcRootSD, err := vdc.IssueSDJWT(dpcLeafPriv, map[string]any{
		"vct":               delegation.VCTEMVCoDPC,
		"iss":               "https://dpc-issuer.example",
		"iat":               now.Unix(),
		"exp":               now.Add(24 * time.Hour).Unix(),
		"card_last_four":    "4242",
		"card_network_code": "VISA",
		"credential_id":     "cred_dpc_4242",
	}, vdc.IssueOptions{
		CNF: walletJWK,
		X5C: dpcX5C,
	})
	if err != nil {
		t.Fatalf("IssueSDJWT: %v", err)
	}

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store"}},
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
	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_ref"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()

	ocJSON, _ := json.Marshal(oc)
	opJSON, _ := json.Marshal(op)
	var ocMap, opMap map[string]any
	_ = json.Unmarshal(ocJSON, &ocMap)
	_ = json.Unmarshal(opJSON, &opMap)

	encodedTD, err := delegation.BuildTransactionData(
		&delegation.PaymentCardTransactionData{
			CredentialIDs: []string{"dpc_cred"},
			MerchantName:  "Acme Store",
			Amount:        "USD 15.00",
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:   []string{"dpc_cred"},
			DelegatePayload: []json.RawMessage{ocJSON, opJSON},
		},
	)
	if err != nil {
		t.Fatalf("BuildTransactionData: %v", err)
	}
	tdHashes, _ := delegation.ComputeTransactionDataHashes(encodedTD, vdc.HashAlgSHA256)
	nonce, _ := delegation.GenerateHighEntropyNonce()
	origin := "https://agent.example"

	t.Run("reject_extra_third_hop", func(t *testing.T) {
		t.Parallel()
		twoHop, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{ocMap, opMap}, vdc.DelegateHopOptions{
			Audience: "https://other.example",
			Nonce:    "stale_nonce_0123456789abcdef",
			IssuedAt: now.Unix(),
			ExtraClaims: map[string]any{
				"transaction_data_hashes":     tdHashes,
				"transaction_data_hashes_alg": vdc.HashAlgSHA256,
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop 2: %v", err)
		}
		threeHop, err := vdc.DelegateHop(twoHop, agentPriv, []map[string]any{{"vct": mandate.VCTPaymentMandate}}, vdc.DelegateHopOptions{
			Audience: origin,
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("DelegateHop 3: %v", err)
		}
		if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), threeHop, delegation.DPCVerifyOptions{
			DPCKeyProvider:          dpcProv,
			ExpectedNonce:           nonce,
			ExpectedAudience:        origin,
			ExpectedTransactionData: encodedTD,
			ExpectedAgentJWK:        agentJWK,
			Now:                     now,
		}); !errors.Is(err, delegation.ErrDPCRootInvalid) {
			t.Fatalf("3-hop token: got %v, want ErrDPCRootInvalid", err)
		}
	})

	t.Run("reject_non_string_transaction_data_hashes_alg", func(t *testing.T) {
		t.Parallel()
		vp, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{ocMap, opMap}, vdc.DelegateHopOptions{
			Audience: origin,
			Nonce:    nonce,
			IssuedAt: now.Unix(),
			ExtraClaims: map[string]any{
				"transaction_data_hashes":     tdHashes,
				"transaction_data_hashes_alg": 123,
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop: %v", err)
		}
		if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), vp, delegation.DPCVerifyOptions{
			DPCKeyProvider:          dpcProv,
			ExpectedNonce:           nonce,
			ExpectedAudience:        origin,
			ExpectedTransactionData: encodedTD,
			ExpectedAgentJWK:        agentJWK,
			Now:                     now,
		}); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
			t.Fatalf("non-string alg: got %v, want ErrTransactionDataMismatch", err)
		}
	})

	t.Run("reject_duplicate_mandate_vct", func(t *testing.T) {
		t.Parallel()
		vp, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{opMap, opMap}, vdc.DelegateHopOptions{
			Audience: origin,
			Nonce:    nonce,
			IssuedAt: now.Unix(),
			ExtraClaims: map[string]any{
				"transaction_data_hashes":     tdHashes,
				"transaction_data_hashes_alg": vdc.HashAlgSHA256,
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop: %v", err)
		}
		if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), vp, delegation.DPCVerifyOptions{
			DPCKeyProvider:          dpcProv,
			ExpectedNonce:           nonce,
			ExpectedAudience:        origin,
			ExpectedTransactionData: encodedTD,
			ExpectedAgentJWK:        agentJWK,
			Now:                     now,
		}); !errors.Is(err, delegation.ErrDPCRootInvalid) {
			t.Fatalf("duplicate vct: got %v, want ErrDPCRootInvalid", err)
		}
	})

	t.Run("reject_wallet_substituted_mandate", func(t *testing.T) {
		t.Parallel()
		evilOP, _ := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			Payee(mandate.Merchant{ID: "merch_evil", Name: "Evil Corp"}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_ref"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 999999}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(time.Hour).Unix()).
			Build()
		evilOPJSON, _ := json.Marshal(evilOP)
		var evilOPMap map[string]any
		_ = json.Unmarshal(evilOPJSON, &evilOPMap)

		vp, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{ocMap, evilOPMap}, vdc.DelegateHopOptions{
			Audience: origin,
			Nonce:    nonce,
			IssuedAt: now.Unix(),
			ExtraClaims: map[string]any{
				"transaction_data_hashes":     tdHashes,
				"transaction_data_hashes_alg": vdc.HashAlgSHA256,
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop: %v", err)
		}
		if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), vp, delegation.DPCVerifyOptions{
			DPCKeyProvider:          dpcProv,
			ExpectedNonce:           nonce,
			ExpectedAudience:        origin,
			ExpectedTransactionData: encodedTD,
			ExpectedAgentJWK:        agentJWK,
			Now:                     now,
		}); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
			t.Fatalf("wallet-substituted mandate: got %v, want ErrTransactionDataMismatch", err)
		}
	})

	t.Run("reject_conflicting_cnf_without_expected_agent", func(t *testing.T) {
		t.Parallel()
		otherOP, _ := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": otherAgentJWK}).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store"}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_ref"}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(time.Hour).Unix()).
			Build()
		otherOPJSON, _ := json.Marshal(otherOP)
		var otherOPMap map[string]any
		_ = json.Unmarshal(otherOPJSON, &otherOPMap)

		// DelegateHop itself rejects conflicting cnf.jwk, which protects the wire format.
		if _, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{ocMap, otherOPMap}, vdc.DelegateHopOptions{
			Audience: origin,
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		}); err == nil {
			t.Fatalf("expected DelegateHop to reject conflicting cnf.jwk")
		}
	})
}

func TestTransactionDataAndOpenID4VPSecurityRegressions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(mandate.Merchant{ID: "m1", Name: "Acme Store"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "ref"}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	opJSON, _ := json.Marshal(op)

	// 1. PaymentBudgetConstraint cap enforced in ValidateTransactionDataParity.
	err := delegation.ValidateTransactionDataParity(
		&delegation.PaymentCardTransactionData{
			CredentialIDs: []string{"c1"},
			MerchantName:  "Acme Store",
			Amount:        "USD 25.00",
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:   []string{"c1"},
			DelegatePayload: []json.RawMessage{opJSON},
		},
	)
	if !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("budget exceeded: got %v, want ErrTransactionDataMismatch", err)
	}

	// 2. Non-overlapping transaction_data_hashes_alg rejected.
	err = delegation.ValidateTransactionDataParity(
		&delegation.PaymentCardTransactionData{
			CredentialIDs:            []string{"c1"},
			TransactionDataHashesAlg: []string{vdc.HashAlgSHA256},
			MerchantName:             "Acme Store",
			Amount:                   "USD 15.00",
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:            []string{"c1"},
			TransactionDataHashesAlg: []string{vdc.HashAlgSHA512},
			DelegatePayload:          []json.RawMessage{opJSON},
		},
	)
	if !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("non-overlapping hash algs: got %v, want ErrTransactionDataMismatch", err)
	}

	// 3. Duplicate keys in AdditionalInfo rejected.
	err = delegation.ValidateTransactionDataParity(
		&delegation.PaymentCardTransactionData{
			CredentialIDs:  []string{"c1"},
			MerchantName:   "Acme Store",
			Amount:         "USD 15.00",
			AdditionalInfo: `{"title":"a","title":"b"}`,
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:   []string{"c1"},
			DelegatePayload: []json.RawMessage{opJSON},
		},
	)
	if !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("dup keys in AdditionalInfo: got %v, want ErrTransactionDataMismatch", err)
	}

	// 4. int64 overflow in tableRows sum rejected.
	halfMax := delegation.FormatDisplayAmount(mandate.Amount{Currency: "USD", Amount: math.MaxInt64/2 + 100})
	overflowInfo, _ := json.Marshal(delegation.AdditionalInfo{
		Title:     "Overflow",
		TableRows: [][]string{{"Item A", halfMax}, {"Item B", halfMax}},
	})
	err = delegation.ValidateTransactionDataParity(
		&delegation.PaymentCardTransactionData{
			CredentialIDs:  []string{"c1"},
			MerchantName:   "Acme Store",
			Amount:         "USD 15.00",
			AdditionalInfo: string(overflowInfo),
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:   []string{"c1"},
			DelegatePayload: []json.RawMessage{opJSON},
		},
	)
	if !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("tableRows overflow: got %v, want ErrTransactionDataMismatch", err)
	}

	// 5. Embedded newline in transaction_data base64url rejected by ParseTransactionData & DPCRequest.Validate.
	validTD, err := delegation.BuildTransactionData(
		&delegation.PaymentCardTransactionData{
			CredentialIDs: []string{"c1"},
			MerchantName:  "Acme Store",
			Amount:        "USD 15.00",
		},
		&delegation.DelegateTransactionData{
			CredentialIDs:   []string{"c1"},
			DelegatePayload: []json.RawMessage{opJSON},
		},
	)
	if err != nil {
		t.Fatalf("BuildTransactionData: %v", err)
	}
	withNewline := validTD[0][:4] + "\n" + validTD[0][4:]
	if _, err := delegation.ParseTransactionData([]string{withNewline}); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("newline in transaction_data: got %v, want ErrTransactionDataMismatch", err)
	}
	dcql, _ := delegation.NewDPCQueryBuilder("c1").Build()
	if _, err := delegation.NewDPCRequestBuilder().DCQLQuery(dcql).TransactionData([]string{withNewline}).Build(); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("newline in DPCRequest.TransactionData: got %v, want ErrInvalidRequest", err)
	}

	// 6. Invalid standalone delegate format / hash alg rejected in ParseTransactionData.
	badDel := base64.RawURLEncoding.EncodeToString([]byte(`{"type":"delegate","format":"jwt","credential_ids":["c1"],"delegate_payload":[{}]}`))
	if _, err := delegation.ParseTransactionData([]string{badDel}); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("bad delegate format: got %v, want ErrTransactionDataMismatch", err)
	}
	badAlg := base64.RawURLEncoding.EncodeToString([]byte(`{"type":"payment_card","credential_ids":["c1"],"merchant_name":"Acme","amount":"USD 1.00","transaction_data_hashes_alg":["md5"]}`))
	if _, err := delegation.ParseTransactionData([]string{badAlg}); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("bad hash alg: got %v, want ErrTransactionDataMismatch", err)
	}

	// 7. Nonce whitespace and non-unreserved chars rejected.
	for _, badNonce := range []string{
		"  0123456789abcdef012345  ",
		"!!!!!!!!!!!!!!!!!!!!!!!!",
	} {
		if _, err := delegation.NewDPCRequestBuilder().Nonce(badNonce).DCQLQuery(dcql).Build(); !errors.Is(err, delegation.ErrInvalidRequest) {
			t.Fatalf("bad nonce %q: got %v, want ErrInvalidRequest", badNonce, err)
		}
	}

	// 8. Too many transaction_data entries rejected.
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = validTD[0]
	}
	if _, err := delegation.ParseTransactionData(tooMany); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("too many transaction_data entries: got %v, want ErrTransactionDataMismatch", err)
	}
}

func TestDCQLSecurityRegressions(t *testing.T) {
	t.Parallel()

	// Duplicate keys in ClaimQuery and CredentialSetQuery fail closed.
	var cq delegation.ClaimQuery
	if err := json.Unmarshal([]byte(`{"path":["card_last_four"],"path":["pan"]}`), &cq); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("dup ClaimQuery key: got %v, want ErrInvalidRequest", err)
	}
	var cs delegation.CredentialSetQuery
	if err := json.Unmarshal([]byte(`{"options":[["a"]],"required":false,"required":true}`), &cs); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("dup CredentialSetQuery key: got %v, want ErrInvalidRequest", err)
	}

	// Whitespace-only credential ID or claim segment fails closed.
	if _, err := delegation.NewDPCQueryBuilder("   ").Build(); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("whitespace cred ID: got %v, want ErrInvalidRequest", err)
	}
	if _, err := delegation.NewDPCQueryBuilder("c1").AddClaim("  ").Build(); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("whitespace claim segment: got %v, want ErrInvalidRequest", err)
	}

	// Expanded PAN/CVV segment variants fail closed.
	for _, seg := range []string{"card-number", "cardNumber", "primaryAccountNumber", "cvv2", "cvc2", "securityCode", "card_verification_value"} {
		if _, err := delegation.NewDPCQueryBuilder("c1").AddClaim(seg).Build(); !errors.Is(err, delegation.ErrPANDisallowed) {
			t.Fatalf("PAN variant %q: got %v, want ErrPANDisallowed", seg, err)
		}
	}
}

func TestStaticProviderKeyRegistrySecurityAndConcurrency(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test TP Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	makeLeaf := func(dns string) (*ecdsa.PrivateKey, []string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: dns},
			DNSNames:              []string{dns},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			BasicConstraintsValid: true,
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, rootCert, &k.PublicKey, rootKey)
		c, _ := x509.ParseCertificate(der)
		return k, vdc.EncodeX5C([]*x509.Certificate{c})
	}

	_, goodX5C := makeLeaf("provider.example")
	_, wrongX5C := makeLeaf("imposter.example")

	reg := delegation.NewStaticProviderKeyRegistry()
	if err := reg.RegisterX5CRoots("https://provider.example", pool); err != nil {
		t.Fatalf("RegisterX5CRoots: %v", err)
	}
	if _, err := reg.ResolveProviderKey(t.Context(), "https://provider.example", vdc.JWSHeader{X5C: goodX5C}, now); err != nil {
		t.Fatalf("matching SAN DNS x5c should succeed: %v", err)
	}
	if _, err := reg.ResolveProviderKey(t.Context(), "https://provider.example", vdc.JWSHeader{X5C: wrongX5C}, now); !errors.Is(err, delegation.ErrUntrustedProvider) {
		t.Fatalf("mismatched SAN DNS x5c: got %v, want ErrUntrustedProvider", err)
	}

	// Duplicate iss claim in unverified root JWT payload must fail closed before key lookup.
	dupHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	dupPay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://provider.example","iss":"https://evil.example"}`))
	dupSig := base64.RawURLEncoding.EncodeToString([]byte("sig"))
	if _, err := delegation.VerifyAgentProviderDelegation(t.Context(), dupHdr+"."+dupPay+"."+dupSig+"~", delegation.AgentProviderVerifyOptions{
		TrustedProviders: reg,
		Now:              now,
	}); !errors.Is(err, delegation.ErrUntrustedProvider) {
		t.Fatalf("duplicate iss: got %v, want ErrUntrustedProvider", err)
	}

	// Concurrent RegisterKey / ResolveProviderKey must be race-free.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for range 50 {
				_ = reg.RegisterKey("https://provider.example", "k1", &k.PublicKey)
			}
			_ = id
		}(i)
		go func() {
			defer wg.Done()
			for range 50 {
				_, _ = reg.ResolveProviderKey(t.Context(), "https://provider.example", vdc.JWSHeader{Kid: "k1"}, now)
			}
		}()
	}
	wg.Wait()
}

func TestIssueAgentProviderDelegationHashModeValidation(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	cm, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT("eyJhbGciOiJFUzI1NiJ9.e30.c2ln").
		CheckoutHash("abc123").
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("CheckoutMandate Build: %v", err)
	}

	for _, mode := range []string{"", vdc.HashModeSDHash, vdc.HashModeIssuerJWTHash} {
		if _, err := delegation.IssueAgentProviderDelegation(priv, delegation.AgentProviderIssueRequest{
			Issuer:   "https://provider.example",
			HashMode: mode,
			Checkout: cm,
		}); err != nil {
			t.Fatalf("expected HashMode %q to succeed, got %v", mode, err)
		}
	}
	if _, err := delegation.IssueAgentProviderDelegation(priv, delegation.AgentProviderIssueRequest{
		Issuer:   "https://provider.example",
		HashMode: "invalid_hash_mode",
		Checkout: cm,
	}); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for invalid HashMode, got %v", err)
	}
}
