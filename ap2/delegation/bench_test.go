package delegation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"ap2.abcubed3.dev/delegation"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
)

func benchDPCPKI(b *testing.B, now time.Time) (*ecdsa.PrivateKey, []string, *x509.CertPool) {
	b.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Bench DPC Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		b.Fatalf("root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		b.Fatalf("parse root cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "dpc-issuer.example"},
		DNSNames:              []string{"dpc-issuer.example"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		b.Fatalf("leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		b.Fatalf("parse leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return leafKey, vdc.EncodeX5C([]*x509.Certificate{leafCert}), pool
}

func BenchmarkDCQLBuildAndValidate(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		q, err := delegation.NewDPCQueryBuilder("dpc_1").
			AddClaimPath(
				delegation.ClaimPathString("addresses"),
				delegation.ClaimPathIndex(0),
				delegation.ClaimPathString("street_address"),
			).
			AddClaimPath(
				delegation.ClaimPathString("nationalities"),
				delegation.ClaimPathWildcard(),
			).
			AddCredentialSet(true, []string{"dpc_1"}).
			Build()
		if err != nil {
			b.Fatalf("Build: %v", err)
		}
		if err := q.Validate(); err != nil {
			b.Fatalf("Validate: %v", err)
		}
	}
}

func BenchmarkDCQLJSONRoundTrip(b *testing.B) {
	q, err := delegation.NewDPCQueryBuilder("dpc_1").
		AddClaimPath(
			delegation.ClaimPathString("addresses"),
			delegation.ClaimPathIndex(0),
			delegation.ClaimPathString("street_address"),
		).
		AddCredentialSet(false, []string{"dpc_1"}).
		Build()
	if err != nil {
		b.Fatalf("Build: %v", err)
	}
	raw, err := json.Marshal(q)
	if err != nil {
		b.Fatalf("Marshal: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		var out delegation.DCQLQuery
		if err := json.Unmarshal(raw, &out); err != nil {
			b.Fatalf("Unmarshal: %v", err)
		}
		if err := out.Validate(); err != nil {
			b.Fatalf("Validate: %v", err)
		}
	}
}

func BenchmarkDPCRequestBuildAndMarshal(b *testing.B) {
	dcql, err := delegation.NewDPCQueryBuilder("dpc_1").Build()
	if err != nil {
		b.Fatalf("DCQL build: %v", err)
	}
	nonce, err := delegation.GenerateHighEntropyNonce()
	if err != nil {
		b.Fatalf("GenerateHighEntropyNonce: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		req, err := delegation.NewDPCRequestBuilder().
			Nonce(nonce).
			DCQLQuery(dcql).
			Build()
		if err != nil {
			b.Fatalf("Build: %v", err)
		}
		if _, err := json.Marshal(req); err != nil {
			b.Fatalf("Marshal: %v", err)
		}
	}
}

func BenchmarkBuildAndParseTransactionData(b *testing.B) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("agent key: %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("agent JWK: %v", err)
	}
	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}},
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
		b.Fatalf("oc build: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_ref"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		b.Fatalf("op build: %v", err)
	}
	ocJSON, _ := json.Marshal(oc)
	opJSON, _ := json.Marshal(op)
	infoJSON, _ := json.Marshal(delegation.AdditionalInfo{
		Title:       "Confirm purchase",
		TableHeader: []string{"Name", "Qty", "Price", "Total"},
		TableRows:   [][]string{{"Widget", "1", "15.00", "15.00"}},
		Footer:      "USD 15.00",
	})
	cardTD := &delegation.PaymentCardTransactionData{
		CredentialIDs:  []string{"dpc_cred"},
		MerchantName:   "Acme Store",
		Amount:         "USD 15.00",
		AdditionalInfo: string(infoJSON),
	}
	delTD := &delegation.DelegateTransactionData{
		CredentialIDs:   []string{"dpc_cred"},
		DelegatePayload: []json.RawMessage{ocJSON, opJSON},
	}

	b.Run("Build", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := delegation.BuildTransactionData(cardTD, delTD); err != nil {
				b.Fatalf("BuildTransactionData: %v", err)
			}
		}
	})

	encodedTD, err := delegation.BuildTransactionData(cardTD, delTD)
	if err != nil {
		b.Fatalf("BuildTransactionData setup: %v", err)
	}
	b.Run("Parse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := delegation.ParseTransactionData(encodedTD); err != nil {
				b.Fatalf("ParseTransactionData: %v", err)
			}
		}
	})

	b.Run("ComputeHashes", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := delegation.ComputeTransactionDataHashes(encodedTD, vdc.HashAlgSHA256); err != nil {
				b.Fatalf("ComputeTransactionDataHashes: %v", err)
			}
		}
	})
}

func BenchmarkDisplayAmountFormatAndParse(b *testing.B) {
	amt := mandate.Amount{Currency: "USD", Amount: 123456}
	b.Run("Format", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = delegation.FormatDisplayAmount(amt)
		}
	})
	b.Run("Parse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := delegation.ParseDisplayAmount("USD 1234.56"); err != nil {
				b.Fatalf("ParseDisplayAmount: %v", err)
			}
		}
	})
}

func BenchmarkVerifyDPCDelegationResponse(b *testing.B) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	dpcLeafPriv, dpcX5C, dpcRootPool := benchDPCPKI(b, now)
	walletPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	walletJWK, _ := vdc.JWKFromPublicKey(&walletPriv.PublicKey)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}},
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
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_ref"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()

	ocJSON, _ := json.Marshal(oc)
	opJSON, _ := json.Marshal(op)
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
		b.Fatalf("BuildTransactionData: %v", err)
	}
	tdHashes, _ := delegation.ComputeTransactionDataHashes(encodedTD, vdc.HashAlgSHA256)

	dpcRootSD, err := vdc.IssueSDJWT(dpcLeafPriv, map[string]any{
		"vct":               delegation.VCTEMVCoDPC,
		"iss":               "https://dpc-issuer.example",
		"iat":               now.Unix(),
		"exp":               now.Add(24 * time.Hour).Unix(),
		"card_last_four":    "4242",
		"card_network_code": "VISA",
		"credential_id":     "cred_dpc_4242",
	}, vdc.IssueOptions{
		CNF:                 walletJWK,
		X5C:                 dpcX5C,
		SelectivelyDisclose: []string{"card_last_four"},
	})
	if err != nil {
		b.Fatalf("IssueSDJWT: %v", err)
	}

	var ocMap, opMap map[string]any
	_ = json.Unmarshal(ocJSON, &ocMap)
	_ = json.Unmarshal(opJSON, &opMap)
	nonce, _ := delegation.GenerateHighEntropyNonce()
	origin := "https://agent.example"
	vpToken, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{ocMap, opMap}, vdc.DelegateHopOptions{
		Audience: origin,
		Nonce:    nonce,
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
		ExtraClaims: map[string]any{
			"transaction_data_hashes":     tdHashes,
			"transaction_data_hashes_alg": vdc.HashAlgSHA256,
		},
	})
	if err != nil {
		b.Fatalf("DelegateHop: %v", err)
	}

	dpcProv := vdc.NewX5COrKidKeyProvider(dpcRootPool, nil, vdc.WithDNSName("dpc-issuer.example"))
	ctx := b.Context()
	opts := delegation.DPCVerifyOptions{
		DPCKeyProvider:          dpcProv,
		ExpectedNonce:           nonce,
		ExpectedAudience:        origin,
		ExpectedTransactionData: encodedTD,
		ExpectedAgentJWK:        agentJWK,
		Now:                     now,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := delegation.VerifyDPCDelegationResponse(ctx, vpToken, opts); err != nil {
			b.Fatalf("VerifyDPCDelegationResponse: %v", err)
		}
	}
}

func BenchmarkVerifyAgentProviderDelegation(b *testing.B) {
	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	providerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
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
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	del, err := delegation.IssueAgentProviderDelegation(providerPriv, delegation.AgentProviderIssueRequest{
		Issuer:       "https://trusted-agent-provider.example",
		Subject:      "user_123",
		KeyID:        "tp-key-1",
		OpenCheckout: oc,
	})
	if err != nil {
		b.Fatalf("IssueAgentProviderDelegation: %v", err)
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_tp_1",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_tp", "name": "Trusted Merchant"},
		"totals":   []map[string]any{{"type": "total", "amount": 3000}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_tp", "title": "Plan Item", "price": 3000}, "quantity": 1},
		},
	}, vdc.CheckoutJWTConfig{KeyID: "m1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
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
		b.Fatalf("DelegateMandate: %v", err)
	}

	reg := delegation.NewStaticProviderKeyRegistry()
	_ = reg.RegisterKey("https://trusted-agent-provider.example", "tp-key-1", &providerPriv.PublicKey)
	ctx := b.Context()
	opts := delegation.AgentProviderVerifyOptions{
		TrustedProviders: reg,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n_tp",
		Now:              now,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := delegation.VerifyAgentProviderDelegation(ctx, chkChain, opts); err != nil {
			b.Fatalf("VerifyAgentProviderDelegation: %v", err)
		}
	}
}

func BenchmarkVerifyAgentProviderDelegationX5C(b *testing.B) {
	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	providerPriv, providerX5C, providerRootPool := benchDPCPKI(b, now)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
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
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	del, err := delegation.IssueAgentProviderDelegation(providerPriv, delegation.AgentProviderIssueRequest{
		Issuer:       "https://dpc-issuer.example",
		Subject:      "user_123",
		X5C:          providerX5C,
		OpenCheckout: oc,
	})
	if err != nil {
		b.Fatalf("IssueAgentProviderDelegation: %v", err)
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, map[string]any{
		"id":       "chk_tp_x5c_1",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_tp", "name": "Trusted Merchant"},
		"totals":   []map[string]any{{"type": "total", "amount": 3000}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_tp", "title": "Plan Item", "price": 3000}, "quantity": 1},
		},
	}, vdc.CheckoutJWTConfig{KeyID: "m1"})
	if err != nil {
		b.Fatalf("SignCheckoutJWT: %v", err)
	}
	closedChk, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	chkChain, err := vdc.DelegateMandate(del.CheckoutMandateToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n_tp_x5c",
		IssuedAt: now.Unix(),
	}, closedChk)
	if err != nil {
		b.Fatalf("DelegateMandate: %v", err)
	}

	reg := delegation.NewStaticProviderKeyRegistry()
	if err := reg.RegisterX5CRoots("https://dpc-issuer.example", providerRootPool); err != nil {
		b.Fatalf("RegisterX5CRoots: %v", err)
	}
	ctx := b.Context()
	opts := delegation.AgentProviderVerifyOptions{
		TrustedProviders: reg,
		ExpectedAudience: "https://merchant.example",
		ExpectedNonce:    "n_tp_x5c",
		Now:              now,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := delegation.VerifyAgentProviderDelegation(ctx, chkChain, opts); err != nil {
			b.Fatalf("VerifyAgentProviderDelegation(x5c): %v", err)
		}
	}
}
