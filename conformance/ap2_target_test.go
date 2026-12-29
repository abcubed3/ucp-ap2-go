package conformance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
)

func generateAndVerifyAP2Fixtures(ctx context.Context, outDir string) error {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(15 * time.Minute).Unix()
	notBeforeStr := now.Add(-time.Minute).Format(time.RFC3339)
	notAfterStr := now.Add(30 * time.Minute).Format(time.RFC3339)

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	subAgentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		return err
	}
	userJWK.Kid = "user-k1"
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		return err
	}
	agentJWK.Kid = "agent-k1"
	subAgentJWK, err := vdc.JWKFromPublicKey(&subAgentPriv.PublicKey)
	if err != nil {
		return err
	}
	subAgentJWK.Kid = "subagent-k1"
	merchantJWK, err := vdc.JWKFromPublicKey(&merchantPriv.PublicKey)
	if err != nil {
		return err
	}
	merchantJWK.Kid = "merchant-k1"
	procJWK, err := vdc.JWKFromPublicKey(&procPriv.PublicKey)
	if err != nil {
		return err
	}
	procJWK.Kid = "proc-k1"

	merchantID := "merchant.example.com"
	merchantInfo := mandate.Merchant{ID: merchantID, Name: "Conformance Shop"}
	pispInfo := mandate.PISP{LegalName: "PISP One LLC", BrandName: "PISP One", DomainName: "pisp.example.com"}
	instInfo := mandate.PaymentInstrument{ID: "card_visa_4242", Type: "credit"}
	amountMoney := mandate.Amount{Amount: 5000, Currency: "USD"}

	checkoutPayload := []byte(`{"id":"chk_conf_1","merchant":{"id":"merchant.example.com","name":"Conformance Shop"},"line_items":[{"id":"li_1","item":{"id":"sku_coffee","title":"Single Origin Beans","price":2500},"quantity":2,"totals":[{"type":"subtotal","amount":5000},{"type":"total","amount":5000}]}],"status":"ready_for_complete","currency":"USD","totals":[{"type":"subtotal","amount":5000},{"type":"total","amount":5000}],"links":[{"type":"privacy_policy","url":"https://merchant.example.com/privacy"},{"type":"terms_of_service","url":"https://merchant.example.com/tos"}]}`)
	checkoutJWT, checkoutHash, err := vdc.SignCheckoutJWT(merchantPriv, json.RawMessage(checkoutPayload), vdc.CheckoutJWTConfig{KeyID: "merchant-k1"})
	if err != nil {
		return fmt.Errorf("SignCheckoutJWT: %w", err)
	}

	// UCP+AP2 combined vector: Go signs checkout JSON producing ap2.merchant_authorization detached JWS.
	signedCheckoutJSON, merchantAuthJWS, err := ap2bridge.SignCheckoutRaw(
		merchantPriv,
		checkoutPayload,
		ap2bridge.WithKeyID("merchant-k1"),
	)
	if err != nil {
		return fmt.Errorf("ap2bridge.SignCheckoutRaw: %w", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&merchantPriv.PublicKey, signedCheckoutJSON); err != nil {
		return fmt.Errorf("ap2bridge.VerifyMerchantAuthorizationRaw: %w", err)
	}

	// 1. Direct (1-hop) Checkout & Payment mandates
	dirChkM, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	dirChkVDC, err := vdc.IssueDirectCheckoutMandate(userPriv, dirChkM, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		CNF:   userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     merchantID,
			Nonce:        "conf-nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: userPriv,
		},
	})
	if err != nil {
		return err
	}
	dirPayM, err := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(merchantInfo).
		PISP(pispInfo).
		PaymentAmount(amountMoney).
		PaymentInstrument(instInfo).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	dirPayVDC, err := vdc.IssueDirectPaymentMandate(userPriv, dirPayM, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		CNF:   userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     merchantID,
			Nonce:        "conf-nonce-1",
			IssuedAt:     now.Unix(),
			HolderSigner: userPriv,
		},
	})
	if err != nil {
		return err
	}

	// 2. Autonomous 2-hop dSD-JWT (sd_hash) Checkout & Payment chains
	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{Allowed: []mandate.Merchant{merchantInfo}}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{
			ID:              "req_coffee",
			AcceptableItems: []mandate.Item{{ID: "sku_coffee", Title: "Single Origin Beans"}, {ID: "sku_tea", Title: "Loose Leaf Tea"}},
			Quantity:        2,
		}}}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	openChkVDC, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		KeyID:               "user-k1",
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		return err
	}
	openChkJWTHash := vdc.DigestToken(openChkVDC)

	autoChkChain, err := vdc.DelegateMandate(openChkVDC, agentPriv, vdc.DelegateHopOptions{
		KeyID:               "agent-k1",
		Audience:            merchantID,
		Nonce:               "conf-nonce-1",
		IssuedAt:            now.Unix(),
		HashMode:            vdc.HashModeSDHash,
		DelegatePayloadSpec: vdc.CheckoutMandateDisclosureSpec(),
	}, dirChkM)
	if err != nil {
		return err
	}

	minAmt := int64(100)
	maxOcc := int64(3)
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		Payee(merchantInfo).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{merchantInfo}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{instInfo}}).
		AddConstraint(mandate.PaymentAllowedPISPsConstraint{Allowed: []mandate.PISP{pispInfo}}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minAmt, Max: 10000}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkJWTHash}).
		AddConstraint(mandate.PaymentAgentRecurrenceConstraint{Frequency: "ON_DEMAND", MaxOccurrences: &maxOcc}).
		AddConstraint(mandate.PaymentBudgetConstraint{Currency: "USD", Max: 15000}).
		AddConstraint(mandate.PaymentExecutionDateConstraint{NotBefore: notBeforeStr, NotAfter: notAfterStr}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	openPayVDC, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		KeyID:               "user-k1",
		SelectivelyDisclose: []string{"constraints"},
	})
	if err != nil {
		return err
	}
	autoPayChain, err := vdc.DelegateMandate(openPayVDC, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-k1",
		Audience: merchantID,
		Nonce:    "conf-nonce-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeSDHash,
	}, dirPayM)
	if err != nil {
		return err
	}

	// 3. Autonomous 3-hop dSD-JWT (issuer_jwt_hash mode) Payment chain
	op3Root, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkJWTHash}).
		RiskData(map[string]any{"score": 10}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	op3RootTok, err := vdc.IssueOpenPaymentMandateV2(userPriv, op3Root, vdc.MandateIssueOptions{
		KeyID:               "user-k1",
		SelectivelyDisclose: []string{"constraints", "risk_data"},
	})
	if err != nil {
		return err
	}
	op3Mid, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": subAgentJWK}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 8000}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkJWTHash}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return err
	}
	midChain, err := vdc.DelegateMandate(op3RootTok, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-k1",
		Audience: "subagent.example",
		Nonce:    "mid-nonce-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, op3Mid)
	if err != nil {
		return err
	}
	threeHopPayChain, err := vdc.DelegateMandate(midChain, subAgentPriv, vdc.DelegateHopOptions{
		KeyID:    "subagent-k1",
		Audience: merchantID,
		Nonce:    "conf-nonce-1",
		IssuedAt: now.Unix(),
		HashMode: vdc.HashModeIssuerJWTHash,
	}, dirPayM)
	if err != nil {
		return err
	}

	verifyOpts := verify.ChainVerifyOptions{
		RootKey:                  &userPriv.PublicKey,
		MerchantPublicKey:        &merchantPriv.PublicKey,
		CheckoutPayload:          checkoutPayload,
		ExpectedCheckoutDigest:   checkoutHash,
		ExpectedOpenCheckoutHash: openChkJWTHash,
		ExpectedAudience:         merchantID,
		ExpectedNonce:            "conf-nonce-1",
		Clock:                    func() time.Time { return now.Add(time.Minute) },
	}
	if _, err := verify.VerifyDirectV2Context(ctx, verify.DirectV2Input{
		CheckoutMandateToken: dirChkVDC,
		PaymentMandateToken:  dirPayVDC,
	}, verifyOpts); err != nil {
		return fmt.Errorf("VerifyDirectV2Context: %w", err)
	}
	res, err := verify.VerifyAutonomousV2Context(ctx, verify.AutonomousV2Input{
		CheckoutMandateChain: autoChkChain,
		PaymentMandateChain:  autoPayChain,
	}, verifyOpts)
	if err != nil || res == nil {
		return fmt.Errorf("VerifyAutonomousV2Context: %w", err)
	}
	if _, err := verify.VerifyPaymentMandateChain(ctx, threeHopPayChain, verifyOpts); err != nil {
		return fmt.Errorf("VerifyPaymentMandateChain(3-hop): %w", err)
	}

	// 4. Signed Success & Rejection Receipts bound to leaf ClosedMandateJWT hashes
	chkRef, err := receipt.MandateReference(autoChkChain)
	if err != nil {
		return err
	}
	payRef, err := receipt.MandateReference(autoPayChain)
	if err != nil {
		return err
	}
	chkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       merchantID,
		IAT:       now.Unix(),
		Reference: chkRef,
		OrderID:   "ord_conf_1",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}
	payRcpt, err := receipt.SignPaymentReceipt(merchantPriv, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "pisp.example.com",
		IAT:                   now.Unix(),
		Reference:             payRef,
		PaymentID:             "pay_conf_1",
		PSPConfirmationID:     "psp_conf_1",
		NetworkConfirmationID: "net_conf_1",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}
	rejChkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		Status:           receipt.StatusError,
		ISS:              merchantID,
		IAT:              now.Unix(),
		Reference:        chkRef,
		Error:            receipt.ErrCodeUnresolvedConstraint,
		ErrorDescription: "Checkout violated budget constraint.",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		return err
	}

	bundle := map[string]any{
		"direct_checkout_vdc":            dirChkVDC,
		"direct_payment_vdc":             dirPayVDC,
		"autonomous_checkout_chain":      autoChkChain,
		"autonomous_payment_chain":       autoPayChain,
		"three_hop_payment_chain":        threeHopPayChain,
		"checkout_jwt":                   checkoutJWT,
		"checkout_payload":               string(checkoutPayload),
		"expected_checkout_hash":         checkoutHash,
		"expected_audience":              merchantID,
		"expected_nonce":                 "conf-nonce-1",
		"checkout_receipt":               chkRcpt,
		"payment_receipt":                payRcpt,
		"rejection_checkout_receipt":     rejChkRcpt,
		"ucp_ap2_checkout":               string(signedCheckoutJSON),
		"ucp_ap2_merchant_authorization": merchantAuthJWS,
		"user_jwk":                       userJWK,
		"agent_jwk":                      agentJWK,
		"subagent_jwk":                   subAgentJWK,
		"merchant_jwk":                   merchantJWK,
		"processor_jwk":                  procJWK,
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "bundle.json"), raw, 0o644) // #nosec G306
}

func verifyPythonAP2Fixtures(inDir string, logf func(string, ...any)) error {
	raw, err := os.ReadFile(filepath.Join(inDir, "py_bundle.json")) // #nosec G304 -- internal temp path
	if err != nil {
		return fmt.Errorf("read py_bundle.json: %w", err)
	}
	var pyBundle struct {
		DirectCheckoutVDC             string   `json:"direct_checkout_vdc"`
		DirectPaymentVDC              string   `json:"direct_payment_vdc"`
		AutonomousCheckoutChain       string   `json:"autonomous_checkout_chain"`
		AutonomousPaymentChain        string   `json:"autonomous_payment_chain"`
		ThreeHopPaymentChain          string   `json:"three_hop_payment_chain"`
		CheckoutJWT                   string   `json:"checkout_jwt"`
		CheckoutPayload               string   `json:"checkout_payload"`
		ExpectedCheckoutHash          string   `json:"expected_checkout_hash"`
		CheckoutReceipt               string   `json:"checkout_receipt"`
		PaymentReceipt                string   `json:"payment_receipt"`
		RejectionCheckoutReceipt      string   `json:"rejection_checkout_receipt"`
		NegTamperedCheckoutJWT        string   `json:"neg_tampered_checkout_jwt"`
		NegUnresolvedPaymentChain     string   `json:"neg_unresolved_payment_chain"`
		NegPresetMismatchPaymentChain string   `json:"neg_preset_mismatch_payment_chain"`
		NegWrongRefReceipt            string   `json:"neg_wrong_ref_receipt"`
		UserJWK                       *vdc.JWK `json:"user_jwk"`
		AgentJWK                      *vdc.JWK `json:"agent_jwk"`
		MerchantJWK                   *vdc.JWK `json:"merchant_jwk"`
		ProcessorJWK                  *vdc.JWK `json:"processor_jwk"`
		ExpectedMerchantID            string   `json:"expected_merchant_id"`
		ExpectedAudience              string   `json:"expected_audience"`
		ExpectedNonce                 string   `json:"expected_nonce"`
		IssuedAt                      int64    `json:"issued_at"`
	}
	if err := json.Unmarshal(raw, &pyBundle); err != nil {
		return fmt.Errorf("decode py_bundle.json: %w", err)
	}
	userPub, err := pyBundle.UserJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("user JWK: %w", err)
	}
	merchantPub, err := pyBundle.MerchantJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("merchant JWK: %w", err)
	}
	procPub, err := pyBundle.ProcessorJWK.PublicKey()
	if err != nil {
		return fmt.Errorf("processor JWK: %w", err)
	}

	verifyTime := time.Unix(pyBundle.IssuedAt, 0).Add(5 * time.Second)
	chainOpts := verify.ChainVerifyOptions{
		RootKey:                      userPub,
		MerchantPublicKey:            merchantPub,
		CheckoutPayload:              []byte(pyBundle.CheckoutPayload),
		ExpectedCheckoutDigest:       pyBundle.ExpectedCheckoutHash,
		ExpectedAudience:             pyBundle.ExpectedAudience,
		ExpectedNonce:                pyBundle.ExpectedNonce,
		AllowMissingExpectedAudNonce: true,
		AllowHighSECDSA:              true, // upstream Python jwcrypto emits RFC 7515 ECDSA signatures without low-S normalization
		Clock:                        func() time.Time { return verifyTime },
	}

	// 1. Direct (1-hop from MandateClient.create, no cnf/kb+jwt) Python -> Go
	directOpts := chainOpts
	directOpts.ExpectedAudience = ""
	directOpts.ExpectedNonce = ""
	if _, err := verify.VerifyDirectV2Context(context.Background(), verify.DirectV2Input{
		CheckoutMandateToken: pyBundle.DirectCheckoutVDC,
		PaymentMandateToken:  pyBundle.DirectPaymentVDC,
	}, directOpts); err != nil {
		return fmt.Errorf("VerifyDirectV2Context(py->go): %w", err)
	}

	// 2. Autonomous 2-hop (sd_hash) Python -> Go
	autoSummary, err := verify.VerifyAutonomousV2Context(context.Background(), verify.AutonomousV2Input{
		CheckoutMandateChain: pyBundle.AutonomousCheckoutChain,
		PaymentMandateChain:  pyBundle.AutonomousPaymentChain,
	}, chainOpts)
	if err != nil {
		return fmt.Errorf("VerifyAutonomousV2Context(py->go): %w", err)
	}

	// 3. Autonomous 3-hop (issuer_jwt_hash with pruned disclosure) Python -> Go
	pyAutoChk, err := verify.VerifyCheckoutMandateChain(context.Background(), pyBundle.AutonomousCheckoutChain, chainOpts)
	if err != nil {
		return fmt.Errorf("VerifyCheckoutMandateChain(py->go): %w", err)
	}
	chainOpts.ExpectedOpenCheckoutHash = pyAutoChk.OpenCheckoutSDHash
	if _, err := verify.VerifyPaymentMandateChain(context.Background(), pyBundle.ThreeHopPaymentChain, chainOpts); err != nil {
		return fmt.Errorf("VerifyPaymentMandateChain(py->go 3-hop): %w", err)
	}

	// 4. Success & Rejection Receipts Python -> Go
	// Upstream Python computes receipt reference over the raw ClosedMandateJWT
	// without low-S ECDSA signature canonicalization.
	chkRef, err := vdc.DigestTokenWithAlg(autoSummary.Checkout.SDAlg, autoSummary.Checkout.ParsedChain.TerminalHop.IssuerJWT)
	if err != nil {
		return err
	}
	payRef, err := vdc.DigestTokenWithAlg(autoSummary.Payment.SDAlg, autoSummary.Payment.ParsedChain.TerminalHop.IssuerJWT)
	if err != nil {
		return err
	}
	if _, err := receipt.VerifyCheckoutReceiptWithOptions(merchantPub, pyBundle.CheckoutReceipt, receipt.VerifyOptions{
		ExpectedReference: chkRef,
		AllowHighSECDSA:   true,
	}); err != nil {
		return fmt.Errorf("VerifyCheckoutReceipt(py->go): %w", err)
	}
	if _, err := receipt.VerifyPaymentReceiptWithOptions(procPub, pyBundle.PaymentReceipt, receipt.VerifyOptions{
		ExpectedReference: payRef,
		AllowHighSECDSA:   true,
	}); err != nil {
		return fmt.Errorf("VerifyPaymentReceipt(py->go): %w", err)
	}
	rej, err := receipt.VerifyCheckoutReceiptWithOptions(merchantPub, pyBundle.RejectionCheckoutReceipt, receipt.VerifyOptions{
		ExpectedReference: chkRef,
		AllowHighSECDSA:   true,
	})
	if err != nil || rej.Status != receipt.StatusError || rej.Error != receipt.ErrCodeUnresolvedConstraint {
		return fmt.Errorf("VerifyCheckoutReceipt(py->go rejection) = (%+v, %w)", rej, err)
	}

	// 5. Negative Python -> Go counter-example checks
	if _, err := vdc.VerifyCheckoutJWT(merchantPub, pyBundle.NegTamperedCheckoutJWT, pyBundle.ExpectedCheckoutHash, vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{AllowHighSECDSA: true}); err == nil {
		return errors.New("expected error on tampered checkout_jwt against expected hash, got nil")
	}
	if _, err := verify.VerifyPaymentMandateChain(context.Background(), pyBundle.NegUnresolvedPaymentChain, chainOpts); !errors.Is(err, verify.ErrUnresolvedConstraint) {
		return fmt.Errorf("expected ErrUnresolvedConstraint on py negative vector, got: %w", err)
	}
	if _, err := verify.VerifyPaymentMandateChain(context.Background(), pyBundle.NegPresetMismatchPaymentChain, chainOpts); !errors.Is(err, verify.ErrPresetClaimMismatch) {
		return fmt.Errorf("expected ErrPresetClaimMismatch on py negative vector, got: %w", err)
	}
	if _, err := receipt.VerifyCheckoutReceiptWithOptions(merchantPub, pyBundle.NegWrongRefReceipt, receipt.VerifyOptions{
		ExpectedReference: chkRef,
		AllowHighSECDSA:   true,
	}); !errors.Is(err, receipt.ErrMandateHashMismatch) {
		return fmt.Errorf("expected ErrMandateHashMismatch on py negative receipt, got: %w", err)
	}

	if logf != nil {
		logf("PASS [AP2 Py->Go]: verified Python MandateClient/ReceiptClient Direct, 2-hop, 3-hop issuer_jwt_hash, receipts, and negative sentinels")
	}
	return nil
}

func runLocalPythonAP2(ctx context.Context, fixturesDir, pythonBin, scriptPath, schemaRoot string, logf func(string, ...any)) error {
	if err := generateAndVerifyAP2Fixtures(ctx, fixturesDir); err != nil {
		return fmt.Errorf("AP2 fixture generation/Go verification failed: %w", err)
	}
	cmd := exec.CommandContext(ctx, pythonBin, scriptPath) // #nosec G204 -- explicit test env AP2_LOCAL_PYTHON
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"AP2_FIXTURES_DIR="+fixturesDir,
		"AP2_FIXTURES_FILE="+filepath.Join(fixturesDir, "bundle.json"),
		"AP2_PY_OUT_FILE="+filepath.Join(fixturesDir, "py_bundle.json"),
		"AP2_SCHEMA_ROOT="+schemaRoot,
	)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("AP2 local python verification failed: %w", err)
	}
	return verifyPythonAP2Fixtures(fixturesDir, logf)
}
