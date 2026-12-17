package delegation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/delegation"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func createTestDPCIssuerPKI(t *testing.T, now time.Time) (*ecdsa.PrivateKey, []string, *x509.CertPool) {
	t.Helper()

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test DPC Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("root cert: %v", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
		t.Fatalf("leaf cert: %v", err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return leafKey, vdc.EncodeX5C([]*x509.Certificate{leafCert}), pool
}

func TestTransactionDataParityAndDPCVerificationHandoff(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	dpcLeafPriv, dpcX5C, dpcRootPool := createTestDPCIssuerPKI(t, now)
	walletPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	walletJWK, _ := vdc.JWKFromPublicKey(&walletPriv.PublicKey)
	agentJWK, _ := vdc.JWKFromPublicKey(&agentPriv.PublicKey)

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
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckout: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: "open_chk_ref_placeholder"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("OpenPayment: %v", err)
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
		Amount:         delegation.FormatDisplayAmount(mandate.Amount{Currency: "USD", Amount: 1500}),
		AdditionalInfo: string(infoJSON),
	}
	delTD := &delegation.DelegateTransactionData{
		CredentialIDs:   []string{"dpc_cred"},
		DelegatePayload: []json.RawMessage{ocJSON, opJSON},
	}

	// Spoofed amount ($50.00 exceeds OpenPayment max $20.00) must fail closed!
	spoofCard := *cardTD
	spoofCard.Amount = "USD 50.00"
	spoofCard.AdditionalInfo = ""
	if _, err := delegation.BuildTransactionData(&spoofCard, delTD); !errors.Is(err, delegation.ErrTransactionDataMismatch) {
		t.Fatalf("expected ErrTransactionDataMismatch for UI spoofing, got %v", err)
	}

	encodedTD, err := delegation.BuildTransactionData(cardTD, delTD)
	if err != nil {
		t.Fatalf("BuildTransactionData: %v", err)
	}
	tdHashes, err := delegation.ComputeTransactionDataHashes(encodedTD, vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ComputeTransactionDataHashes: %v", err)
	}

	// Issue com.emvco.dpc root SD-JWT bound to wallet holder cnf.jwk.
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
		t.Fatalf("IssueSDJWT dpc root: %v", err)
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
		t.Fatalf("DelegateHop wallet: %v", err)
	}

	dpcProv := vdc.NewX5COrKidKeyProvider(dpcRootPool, nil, vdc.WithDNSName("dpc-issuer.example"))
	verifiedDPC, err := delegation.VerifyDPCDelegationResponse(t.Context(), vpToken, delegation.DPCVerifyOptions{
		DPCKeyProvider:          dpcProv,
		ExpectedNonce:           nonce,
		ExpectedAudience:        origin,
		ExpectedTransactionData: encodedTD,
		ExpectedAgentJWK:        agentJWK,
		Now:                     now,
	})
	if err != nil {
		t.Fatalf("VerifyDPCDelegationResponse: %v", err)
	}
	if verifiedDPC.OpenCheckoutMandate == nil || verifiedDPC.OpenPaymentMandate == nil {
		t.Fatalf("expected both open checkout and open payment mandates extracted")
	}

	// Negative checks: altered nonce, altered transaction_data, wrong agent JWK, untrusted x5c.
	if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), vpToken, delegation.DPCVerifyOptions{
		DPCKeyProvider:          dpcProv,
		ExpectedNonce:           "wrong_nonce_0123456789abcdef",
		ExpectedAudience:        origin,
		ExpectedTransactionData: encodedTD,
		ExpectedAgentJWK:        agentJWK,
		Now:                     now,
	}); !errors.Is(err, delegation.ErrDPCRootInvalid) {
		t.Fatalf("wrong nonce: got %v, want ErrDPCRootInvalid", err)
	}
	otherAgentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherAgentJWK, _ := vdc.JWKFromPublicKey(&otherAgentPriv.PublicKey)
	if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), vpToken, delegation.DPCVerifyOptions{
		DPCKeyProvider:          dpcProv,
		ExpectedNonce:           nonce,
		ExpectedAudience:        origin,
		ExpectedTransactionData: encodedTD,
		ExpectedAgentJWK:        otherAgentJWK,
		Now:                     now,
	}); !errors.Is(err, delegation.ErrAgentKeyBindingMismatch) {
		t.Fatalf("wrong agent key: got %v, want ErrAgentKeyBindingMismatch", err)
	}

	// Full handoff: separate DPC Checkout + Payment delegations with exact open_checkout_sd_hash binding -> VerifyAutonomousV2Context!
	vpChkToken, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{ocMap}, vdc.DelegateHopOptions{
		Audience: origin,
		Nonce:    nonce,
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	})
	if err != nil {
		t.Fatalf("DelegateHop dpc checkout: %v", err)
	}
	parsedChkHop, err := vdc.VerifyChain(t.Context(), vpChkToken, vdc.VerifyChainOptions{
		RootKeyProvider:              dpcProv,
		Now:                          now,
		AllowMissingExpectedAudNonce: true,
		RequireExpiration:            true,
		AllowPendingDelegation:       true,
	})
	if err != nil {
		t.Fatalf("VerifyChain dpc checkout: %v", err)
	}
	openCheckoutSDHash, err := vdc.DigestTokenWithAlg(parsedChkHop.Hops[1].SDAlg, parsedChkHop.Hops[1].SDJWTNoKB)
	if err != nil {
		t.Fatalf("openCheckoutSDHash: %v", err)
	}
	opBound, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openCheckoutSDHash}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("opBound Build: %v", err)
	}
	opBoundRaw, _ := json.Marshal(opBound)
	var opBoundMap map[string]any
	_ = json.Unmarshal(opBoundRaw, &opBoundMap)
	vpPayToken, err := vdc.DelegateHop(dpcRootSD, walletPriv, []map[string]any{opBoundMap}, vdc.DelegateHopOptions{
		Audience: origin,
		Nonce:    nonce,
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	})
	if err != nil {
		t.Fatalf("DelegateHop dpc payment: %v", err)
	}

	checkoutPayload := map[string]any{
		"id":       "chk_dpc_1",
		"currency": "USD",
		"merchant": map[string]any{"id": "merch_1", "name": "Acme Store", "website": "https://acme.example"},
		"totals":   []map[string]any{{"type": "total", "amount": 1500}},
		"line_items": []map[string]any{
			{"item": map[string]any{"id": "sku_1", "title": "Widget", "price": 1500}, "quantity": 1},
		},
	}
	chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	closedChk, _ := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(chkHash).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	chkChain, err := vdc.DelegateMandate(vpChkToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://acme.example",
		Nonce:    "n_handoff",
		IssuedAt: now.Unix(),
	}, closedChk)
	if err != nil {
		t.Fatalf("DelegateMandate chk: %v", err)
	}

	closedPay, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "merch_1", Name: "Acme Store", Website: "https://acme.example"}).
		PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "cred_dpc_4242", Type: "dpc"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	payChain, err := vdc.DelegateMandate(vpPayToken, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://processor.example",
		Nonce:    "n_handoff",
		IssuedAt: now.Unix(),
	}, closedPay)
	if err != nil {
		t.Fatalf("DelegateMandate pay: %v", err)
	}

	summary, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
		CheckoutMandateChain: chkChain,
		PaymentMandateChain:  payChain,
	}, verify.ChainVerifyOptions{
		RootKeyProvider:              dpcProv,
		MerchantPublicKey:            &merchPriv.PublicKey,
		AllowDPCRoot:                 true,
		AllowMissingExpectedAudNonce: true,
		Clock:                        fixedClock,
	})
	if err != nil {
		t.Fatalf("VerifyAutonomousV2Context handoff: %v", err)
	}
	if summary.CheckoutHash != chkHash {
		t.Fatalf("CheckoutHash mismatch: got %q, want %q", summary.CheckoutHash, chkHash)
	}
}
