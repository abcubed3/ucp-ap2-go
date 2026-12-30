package ap2_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ap2.abcubed3.dev/a2a"
	"ap2.abcubed3.dev/delegation"
	"ap2.abcubed3.dev/jcs"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
)

type jcsVectorFile struct {
	Spec    string `json:"spec"`
	Vectors []struct {
		Name               string `json:"name"`
		Input              string `json:"input"`
		ExcludeTopLevelKey string `json:"exclude_top_level_key"`
		ExpectedCanonical  string `json:"expected_canonical"`
		ExpectedSHA256B64  string `json:"expected_sha256_b64url"`
		ExpectedError      string `json:"expected_error"`
	} `json:"vectors"`
}

func TestConformanceJCSVectors(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "jcs_vectors.json"))
	if err != nil {
		t.Fatalf("ReadFile(jcs_vectors.json) failed: %v", err)
	}
	var vf jcsVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("Unmarshal(jcs_vectors.json) failed: %v", err)
	}
	if len(vf.Vectors) == 0 {
		t.Fatal("jcs_vectors.json contains no vectors")
	}

	for _, tc := range vf.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			var (
				canon  []byte
				digest string
				err    error
			)
			if tc.ExcludeTopLevelKey != "" {
				canon, err = jcs.CanonicalizeExcluding([]byte(tc.Input), tc.ExcludeTopLevelKey)
				if err == nil {
					digest, err = jcs.DigestSHA256Base64URLExcluding([]byte(tc.Input), tc.ExcludeTopLevelKey)
				}
			} else {
				canon, err = jcs.Canonicalize([]byte(tc.Input))
				if err == nil {
					digest, err = jcs.DigestSHA256Base64URL([]byte(tc.Input))
				}
			}

			if tc.ExpectedError != "" {
				var wantErr error
				switch tc.ExpectedError {
				case "duplicate_key":
					wantErr = jcs.ErrDuplicateKey
				case "invalid_json":
					wantErr = jcs.ErrInvalidJSON
				case "invalid_number":
					wantErr = jcs.ErrInvalidNumber
				default:
					t.Fatalf("unknown expected_error %q", tc.ExpectedError)
				}
				if !errors.Is(err, wantErr) {
					t.Fatalf("got error %v, want %v", err, wantErr)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(canon) != tc.ExpectedCanonical {
				t.Fatalf("canonical mismatch:\n got:  %s\n want: %s", canon, tc.ExpectedCanonical)
			}
			if digest != tc.ExpectedSHA256B64 {
				t.Fatalf("sha256_b64url = %q, want %q", digest, tc.ExpectedSHA256B64)
			}
		})
	}
}

type sdjwtMandateVectorFile struct {
	Spec    string `json:"spec"`
	NowUnix int64  `json:"now_unix"`
	Direct  struct {
		UserJWK              *vdc.JWK        `json:"user_jwk"`
		MerchantJWK          *vdc.JWK        `json:"merchant_jwk"`
		ProcessorJWK         *vdc.JWK        `json:"processor_jwk"`
		MerchantID           string          `json:"merchant_id"`
		ExpectedAudience     string          `json:"expected_audience"`
		ExpectedNonce        string          `json:"expected_nonce"`
		CheckoutPayload      json.RawMessage `json:"checkout_payload"`
		CheckoutDigest       string          `json:"checkout_digest"`
		ExpectedTotal        mandate.Amount  `json:"expected_total"`
		CheckoutMandateToken string          `json:"checkout_mandate_token"`
		PaymentMandateToken  string          `json:"payment_mandate_token"`
		CheckoutReceipt      string          `json:"checkout_receipt"`
		PaymentReceipt       string          `json:"payment_receipt"`
	} `json:"direct_es256"`
	Autonomous struct {
		UserJWK              *vdc.JWK        `json:"user_jwk"`
		AgentJWK             *vdc.JWK        `json:"agent_jwk"`
		MerchantJWK          *vdc.JWK        `json:"merchant_jwk"`
		ProcessorJWK         *vdc.JWK        `json:"processor_jwk"`
		MerchantID           string          `json:"merchant_id"`
		ExpectedAudience     string          `json:"expected_audience"`
		ExpectedNonce        string          `json:"expected_nonce"`
		CheckoutPayload      json.RawMessage `json:"checkout_payload"`
		CheckoutDigest       string          `json:"checkout_digest"`
		ExpectedTotal        mandate.Amount  `json:"expected_total"`
		CheckoutMandateChain string          `json:"checkout_mandate_chain"`
		PaymentMandateChain  string          `json:"payment_mandate_chain"`
		CheckoutReceipt      string          `json:"checkout_receipt"`
		PaymentReceipt       string          `json:"payment_receipt"`
	} `json:"autonomous_es256_eddsa"`
}

func TestConformanceSDJWTMandateVectors(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "sdjwt_mandate_vectors.json"))
	if err != nil {
		t.Fatalf("ReadFile(sdjwt_mandate_vectors.json) failed: %v", err)
	}
	var vf sdjwtMandateVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("Unmarshal(sdjwt_mandate_vectors.json) failed: %v", err)
	}

	now := time.Unix(vf.NowUnix, 0)

	t.Run("DirectES256", func(t *testing.T) {
		t.Parallel()
		d := vf.Direct
		userPub, err := d.UserJWK.PublicKey()
		if err != nil {
			t.Fatalf("UserJWK.PublicKey(): %v", err)
		}
		merchantPub, err := d.MerchantJWK.PublicKey()
		if err != nil {
			t.Fatalf("MerchantJWK.PublicKey(): %v", err)
		}

		opts := verify.ChainVerifyOptions{
			RootKey:           userPub,
			MerchantPublicKey: merchantPub,
			CheckoutPayload:   d.CheckoutPayload,
			ExpectedTotal:     &d.ExpectedTotal,
			ExpectedAudience:  d.ExpectedAudience,
			ExpectedNonce:     d.ExpectedNonce,
			Clock:             func() time.Time { return now },
			AllowHighSECDSA:   true, // static RFC 7515 fixture contains high-S ES256 signatures
		}

		summary, err := verify.VerifyDirectContext(t.Context(), verify.DirectV2Input{
			CheckoutMandateToken: d.CheckoutMandateToken,
			PaymentMandateToken:  d.PaymentMandateToken,
		}, opts)
		if err != nil {
			t.Fatalf("VerifyDirectContext(payload) failed: %v", err)
		}
		if summary.CheckoutHash != d.CheckoutDigest || summary.Payment.ClosedMandate.PaymentAmount != d.ExpectedTotal {
			t.Fatalf("unexpected direct summary: %+v", summary)
		}

		chkRcpt, err := receipt.VerifyCheckoutReceiptWithOptions(merchantPub, d.CheckoutReceipt, receipt.VerifyOptions{
			ExpectedReference: summary.ClosedCheckoutReference,
			AllowHighSECDSA:   true,
		})
		if err != nil {
			t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
		}
		if chkRcpt.Status != receipt.StatusSuccess {
			t.Fatalf("checkout receipt status = %q, want %q", chkRcpt.Status, receipt.StatusSuccess)
		}

		processorPub, err := d.ProcessorJWK.PublicKey()
		if err != nil {
			t.Fatalf("ProcessorJWK.PublicKey(): %v", err)
		}
		rawPayRef, err := vdc.DigestTokenWithAlg(summary.Payment.SDAlg, summary.Payment.ParsedChain.TerminalHop.IssuerJWT)
		if err != nil {
			t.Fatalf("DigestTokenWithAlg(raw payment leaf): %v", err)
		}
		payRcpt, err := receipt.VerifyPaymentReceiptWithOptions(processorPub, d.PaymentReceipt, receipt.VerifyOptions{
			ExpectedReference: rawPayRef,
			AllowHighSECDSA:   true,
		})
		if err != nil {
			t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
		}
		if payRcpt.Status != receipt.StatusSuccess {
			t.Fatalf("payment receipt status = %q, want %q", payRcpt.Status, receipt.StatusSuccess)
		}
	})

	t.Run("AutonomousES256EdDSA", func(t *testing.T) {
		t.Parallel()
		a := vf.Autonomous
		userPub, err := a.UserJWK.PublicKey()
		if err != nil {
			t.Fatalf("UserJWK.PublicKey(): %v", err)
		}
		merchantPub, err := a.MerchantJWK.PublicKey()
		if err != nil {
			t.Fatalf("MerchantJWK.PublicKey(): %v", err)
		}

		opts := verify.ChainVerifyOptions{
			RootKey:           userPub,
			MerchantPublicKey: merchantPub,
			CheckoutPayload:   a.CheckoutPayload,
			ExpectedTotal:     &a.ExpectedTotal,
			ExpectedAudience:  a.ExpectedAudience,
			ExpectedNonce:     a.ExpectedNonce,
			Clock:             func() time.Time { return now },
			AllowHighSECDSA:   true, // static RFC 7515 fixture contains high-S ES256 signatures
		}

		summary, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousV2Input{
			CheckoutMandateChain: a.CheckoutMandateChain,
			PaymentMandateChain:  a.PaymentMandateChain,
		}, opts)
		if err != nil {
			t.Fatalf("VerifyAutonomousContext(payload) failed: %v", err)
		}
		if summary.CheckoutHash != a.CheckoutDigest || summary.Payment.ClosedMandate.PaymentAmount != a.ExpectedTotal {
			t.Fatalf("unexpected autonomous summary: %+v", summary)
		}

		if _, err := receipt.VerifyCheckoutReceiptWithOptions(merchantPub, a.CheckoutReceipt, receipt.VerifyOptions{
			ExpectedReference: summary.ClosedCheckoutReference,
			AllowHighSECDSA:   true,
		}); err != nil {
			t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
		}

		processorPub, err := a.ProcessorJWK.PublicKey()
		if err != nil {
			t.Fatalf("ProcessorJWK.PublicKey(): %v", err)
		}
		payRcpt, err := receipt.VerifyPaymentReceiptWithOptions(processorPub, a.PaymentReceipt, receipt.VerifyOptions{
			ExpectedReference: summary.ClosedPaymentReference,
			AllowHighSECDSA:   true,
		})
		if err != nil {
			t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
		}
		if payRcpt.Status != receipt.StatusSuccess {
			t.Fatalf("payment receipt status = %q, want %q", payRcpt.Status, receipt.StatusSuccess)
		}
	})
}

type upstreamV02VectorFile struct {
	UpstreamAP2Repo               string   `json:"upstream_ap2_repo"`
	UpstreamAP2Ref                string   `json:"upstream_ap2_ref"`
	UpstreamAP2Commit             string   `json:"upstream_ap2_commit"`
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

func TestConformanceVectors(t *testing.T) {
	t.Parallel()

	t.Run("upstream_ap2_v02", func(t *testing.T) {
		t.Parallel()

		raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "ap2_v02_upstream_vectors.json"))
		if err != nil {
			t.Fatalf("ReadFile(ap2_v02_upstream_vectors.json): %v", err)
		}
		var vf upstreamV02VectorFile
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("Unmarshal(ap2_v02_upstream_vectors.json): %v", err)
		}
		if vf.UpstreamAP2Commit != "b4587ac1d055888a73b4b21750973cffba961793" {
			t.Fatalf("unexpected upstream_ap2_commit %q", vf.UpstreamAP2Commit)
		}

		userPub, err := vf.UserJWK.PublicKey()
		if err != nil {
			t.Fatalf("UserJWK.PublicKey: %v", err)
		}
		merchPub, err := vf.MerchantJWK.PublicKey()
		if err != nil {
			t.Fatalf("MerchantJWK.PublicKey: %v", err)
		}
		procPub, err := vf.ProcessorJWK.PublicKey()
		if err != nil {
			t.Fatalf("ProcessorJWK.PublicKey: %v", err)
		}
		fixedClock := func() time.Time { return time.Unix(vf.IssuedAt+5, 0).UTC() }

		// Direct 1-hop (`mandate.checkout.1`, `mandate.payment.1`, unsigned KB).
		directSummary, err := verify.VerifyDirectContext(t.Context(), verify.DirectV2Input{
			CheckoutMandateToken: vf.DirectCheckoutVDC,
			PaymentMandateToken:  vf.DirectPaymentVDC,
		}, verify.ChainVerifyOptions{
			RootKey:                      userPub,
			MerchantPublicKey:            merchPub,
			CheckoutPayload:              []byte(vf.CheckoutPayload),
			ExpectedCheckoutDigest:       vf.ExpectedCheckoutHash,
			AllowMissingExpectedAudNonce: true,
			AllowHighSECDSA:              true, // upstream RFC 7515 fixture contains high-S ES256 signatures
			Clock:                        fixedClock,
		})
		if err != nil {
			t.Fatalf("VerifyDirectContext(upstream): %v", err)
		}
		if directSummary.CheckoutHash != vf.ExpectedCheckoutHash {
			t.Fatalf("Direct CheckoutHash = %q, want %q", directSummary.CheckoutHash, vf.ExpectedCheckoutHash)
		}

		// Autonomous 2-hop `sd_hash` with all 8 payment.* constraints + Dinic line items.
		autoOpts := verify.ChainVerifyOptions{
			RootKey:                      userPub,
			MerchantPublicKey:            merchPub,
			CheckoutPayload:              []byte(vf.CheckoutPayload),
			ExpectedCheckoutDigest:       vf.ExpectedCheckoutHash,
			ExpectedAudience:             vf.ExpectedAudience,
			ExpectedNonce:                vf.ExpectedNonce,
			AllowMissingExpectedAudNonce: true,
			AllowHighSECDSA:              true, // upstream RFC 7515 fixture contains high-S ES256 signatures
			Clock:                        fixedClock,
			Usage: &verify.MandateUsageContext{
				PastSpend: 2000,
				TotalUses: 1,
				Now:       fixedClock(),
			},
		}
		autoSummary, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
			CheckoutMandateChain: vf.AutonomousCheckoutChain,
			PaymentMandateChain:  vf.AutonomousPaymentChain,
		}, autoOpts)
		if err != nil {
			t.Fatalf("VerifyAutonomousV2Context(upstream 2-hop): %v", err)
		}

		// 3-hop `issuer_jwt_hash` payment chain (with mid-hop disclosure pruning) paired with Autonomous checkout.
		threeHopSummary, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
			CheckoutMandateChain: vf.AutonomousCheckoutChain,
			PaymentMandateChain:  vf.ThreeHopPaymentChain,
		}, autoOpts)
		if err != nil {
			t.Fatalf("VerifyAutonomousV2Context(upstream 3-hop issuer_jwt_hash): %v", err)
		}
		if threeHopSummary.CheckoutHash != vf.ExpectedCheckoutHash {
			t.Fatalf("3-hop CheckoutHash = %q, want %q", threeHopSummary.CheckoutHash, vf.ExpectedCheckoutHash)
		}

		// 5-step VerifyDispute over upstream autonomous bundle + receipts.
		disputeEv, err := verify.VerifyDispute(t.Context(), verify.DisputeBundle{
			CheckoutMandateToken: vf.AutonomousCheckoutChain,
			CheckoutReceiptJWT:   vf.CheckoutReceipt,
			PaymentMandateToken:  vf.AutonomousPaymentChain,
			PaymentReceiptJWT:    vf.PaymentReceipt,
		}, verify.DisputeVerifyOptions{
			ChainOptions:       autoOpts,
			MerchantReceiptKey: merchPub,
			ProcessorKey:       procPub,
		})
		if err != nil {
			t.Fatalf("VerifyDispute(upstream): %v", err)
		}
		if disputeEv.CheckoutReceipt.Status != receipt.StatusSuccess || disputeEv.PaymentReceipt.Status != receipt.StatusSuccess {
			t.Fatalf("unexpected dispute receipt statuses: chk=%q pay=%q", disputeEv.CheckoutReceipt.Status, disputeEv.PaymentReceipt.Status)
		}

		// Rejection CheckoutReceipt (Status: "Error", Error: "unresolved_constraint").
		rawChkRef, err := vdc.DigestTokenWithAlg(autoSummary.Checkout.SDAlg, autoSummary.Checkout.ParsedChain.TerminalHop.IssuerJWT)
		if err != nil {
			t.Fatalf("DigestTokenWithAlg(raw checkout leaf): %v", err)
		}
		rejRcpt, err := receipt.VerifyCheckoutReceiptWithOptions(merchPub, vf.RejectionCheckoutReceipt, receipt.VerifyOptions{
			ExpectedReference: rawChkRef,
			AllowHighSECDSA:   true,
		})
		if err != nil {
			t.Fatalf("VerifyCheckoutReceipt(rejection): %v", err)
		}
		if rejRcpt.Status != receipt.StatusError || rejRcpt.Error != "unresolved_constraint" {
			t.Fatalf("rejection receipt = %+v, want Status=Error Error=unresolved_constraint", rejRcpt)
		}

		// Negative vectors.
		if _, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
			CheckoutMandateChain: vf.AutonomousCheckoutChain,
			PaymentMandateChain:  vf.NegUnresolvedPaymentChain,
		}, autoOpts); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("neg_unresolved_payment_chain: got %v, want ErrUnresolvedConstraint", err)
		}

		if _, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
			CheckoutMandateChain: vf.AutonomousCheckoutChain,
			PaymentMandateChain:  vf.NegPresetMismatchPaymentChain,
		}, autoOpts); !errors.Is(err, verify.ErrPresetClaimMismatch) {
			t.Fatalf("neg_preset_mismatch_payment_chain: got %v, want ErrPresetClaimMismatch", err)
		}

		if _, err := vdc.VerifyCheckoutJWT(merchPub, vf.NegTamperedCheckoutJWT, vf.ExpectedCheckoutHash, vdc.HashAlgSHA256, vdc.CheckoutJWTConfig{
			AllowedAlgs:     []string{"ES256"},
			AllowHighSECDSA: true,
		}); !errors.Is(err, vdc.ErrCheckoutJWTMismatch) {
			t.Fatalf("neg_tampered_checkout_jwt: got %v, want vdc.ErrCheckoutJWTMismatch", err)
		}

		if _, err := receipt.VerifyCheckoutReceiptWithOptions(merchPub, vf.NegWrongRefReceipt, receipt.VerifyOptions{
			ExpectedReference: autoSummary.ClosedCheckoutReference,
			AllowHighSECDSA:   true,
		}); !errors.Is(err, receipt.ErrMandateHashMismatch) {
			t.Fatalf("neg_wrong_ref_receipt: got %v, want ErrMandateHashMismatch", err)
		}
	})

	t.Run("sd_alg_and_signing_alg_matrix", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		fixedClock := func() time.Time { return now }

		type algCase struct {
			name    string
			alg     string
			sdAlg   string
			hashMod string
			genKey  func() crypto.Signer
		}
		ecGen := func(curve elliptic.Curve) func() crypto.Signer {
			return func() crypto.Signer {
				k, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatalf("GenerateKey: %v", err)
				}
				return k
			}
		}
		edGen := func() crypto.Signer {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("ed25519.GenerateKey: %v", err)
			}
			return priv
		}

		cases := []algCase{
			{name: "ES256_sha256_sd_hash", alg: "ES256", sdAlg: vdc.HashAlgSHA256, hashMod: vdc.HashModeSDHash, genKey: ecGen(elliptic.P256())},
			{name: "ES384_sha384_sd_hash", alg: "ES384", sdAlg: vdc.HashAlgSHA384, hashMod: vdc.HashModeSDHash, genKey: ecGen(elliptic.P384())},
			{name: "ES512_sha512_issuer_jwt_hash", alg: "ES512", sdAlg: vdc.HashAlgSHA512, hashMod: vdc.HashModeIssuerJWTHash, genKey: ecGen(elliptic.P521())},
			{name: "EdDSA_sha256_sd_hash", alg: "EdDSA", sdAlg: vdc.HashAlgSHA256, hashMod: vdc.HashModeSDHash, genKey: edGen},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				userSigner := tc.genKey()
				agentSigner := tc.genKey()
				merchSigner := ecGen(elliptic.P256())()
				agentJWK, err := vdc.JWKFromPublicKey(agentSigner.Public())
				if err != nil {
					t.Fatalf("agent JWK: %v", err)
				}

				oc, err := mandate.NewOpenCheckoutMandateV2Builder().
					CNF(map[string]any{"jwk": agentJWK}).
					AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{
						Allowed: []mandate.Merchant{
							{ID: "merch_1", Name: "Vector Merchant", Website: "https://merchant.example"},
							{ID: "merch_2", Name: "Hidden Redacted Merchant", Website: "https://other.example"},
						},
					}).
					AddConstraint(mandate.CheckoutLineItemsConstraint{
						Items: []mandate.LineItemRequirements{
							{
								ID: "req_1",
								AcceptableItems: []mandate.Item{
									{ID: "sku_1", Title: "Coffee", Price: 1200},
									{ID: "sku_2", Title: "Unused Tea", Price: 800},
								},
								Quantity: 1,
							},
						},
					}).
					IssuedAt(now.Unix()).
					ExpiresAt(now.Add(time.Hour).Unix()).
					Build()
				if err != nil {
					t.Fatalf("OpenCheckout: %v", err)
				}
				openChkSD, err := vdc.IssueOpenCheckoutMandateV2(userSigner, oc, vdc.MandateIssueOptions{
					KeyID: "user-1",
					SDAlg: tc.sdAlg,
					DisclosureSpec: &vdc.DisclosureSpec{
						Children: map[string]*vdc.DisclosureSpec{
							"constraints": {
								ArrayChildren: map[int]*vdc.DisclosureSpec{
									0: {Children: map[string]*vdc.DisclosureSpec{"allowed": {SDArrayIndices: []int{0}}}},
									1: {Children: map[string]*vdc.DisclosureSpec{"items": {ArrayChildren: map[int]*vdc.DisclosureSpec{0: {Children: map[string]*vdc.DisclosureSpec{"acceptable_items": {SDArrayIndices: []int{0}}}}}}}},
								},
							},
						},
					},
				})
				if err != nil {
					t.Fatalf("IssueOpenCheckoutMandate: %v", err)
				}

				checkoutPayload := map[string]any{
					"id":       "chk_mat_" + tc.name,
					"currency": "USD",
					"merchant": map[string]any{"id": "merch_1", "name": "Vector Merchant", "website": "https://merchant.example"},
					"totals":   []map[string]any{{"type": "total", "amount": 1200}},
					"line_items": []map[string]any{
						{"item": map[string]any{"id": "sku_1", "title": "Coffee", "price": 1200}, "quantity": 1},
					},
				}
				chkJWT, _, err := vdc.SignCheckoutJWT(merchSigner, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
				if err != nil {
					t.Fatalf("SignCheckoutJWT: %v", err)
				}
				chkHash, err := vdc.DigestTokenWithAlg(tc.sdAlg, chkJWT)
				if err != nil {
					t.Fatalf("DigestTokenWithAlg(checkout_jwt): %v", err)
				}
				closedChk, err := mandate.NewCheckoutMandateBuilder().
					CheckoutJWT(chkJWT).
					CheckoutHash(chkHash).
					IssuedAt(now.Unix()).
					ExpiresAt(now.Add(15 * time.Minute).Unix()).
					Build()
				if err != nil {
					t.Fatalf("ClosedCheckout: %v", err)
				}
				chkChain, err := vdc.DelegateMandate(openChkSD, agentSigner, vdc.DelegateHopOptions{
					Audience: "https://merchant.example",
					Nonce:    "n-mat-1",
					IssuedAt: now.Unix(),
					HashMode: tc.hashMod,
					SDAlg:    tc.sdAlg,
					// Exercise nested checkout_jwt _sd disclosure inside ClosedCheckoutMandate.
					DelegatePayloadSpec: &vdc.DisclosureSpec{
						SDKeys: []string{"checkout_jwt"},
					},
				}, closedChk)
				if err != nil {
					t.Fatalf("DelegateMandate chk: %v", err)
				}

				parsedChk, err := vdc.VerifyChain(t.Context(), chkChain, vdc.VerifyChainOptions{
					RootKey:           userSigner.Public(),
					Now:               now,
					AllowedAlgs:       []string{tc.alg},
					ExpectedAudience:  "https://merchant.example",
					ExpectedNonce:     "n-mat-1",
					RequireExpiration: true,
				})
				if err != nil {
					t.Fatalf("VerifyChain: %v", err)
				}
				openChkHash, err := vdc.DigestTokenWithAlg(parsedChk.Hops[0].SDAlg, parsedChk.Hops[0].SDJWTNoKB)
				if err != nil {
					t.Fatalf("DigestTokenWithAlg: %v", err)
				}

				minPay := int64(100)
				op, err := mandate.NewOpenPaymentMandateV2Builder().
					CNF(map[string]any{"jwk": agentJWK}).
					Payee(mandate.Merchant{ID: "merch_1", Name: "Vector Merchant", Website: "https://merchant.example"}).
					AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkHash}).
					AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Min: &minPay, Max: 5000}).
					IssuedAt(now.Unix()).
					ExpiresAt(now.Add(time.Hour).Unix()).
					Build()
				if err != nil {
					t.Fatalf("OpenPayment: %v", err)
				}
				openPaySD, err := vdc.IssueOpenPaymentMandateV2(userSigner, op, vdc.MandateIssueOptions{
					KeyID: "user-1",
					SDAlg: tc.sdAlg,
				})
				if err != nil {
					t.Fatalf("IssueOpenPaymentMandate: %v", err)
				}
				closedPay, err := mandate.NewPaymentMandateBuilder().
					TransactionID(chkHash).
					Payee(mandate.Merchant{ID: "merch_1", Name: "Vector Merchant", Website: "https://merchant.example"}).
					PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1200}).
					PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
					IssuedAt(now.Unix()).
					ExpiresAt(now.Add(15 * time.Minute).Unix()).
					Build()
				if err != nil {
					t.Fatalf("ClosedPayment: %v", err)
				}
				payChain, err := vdc.DelegateMandate(openPaySD, agentSigner, vdc.DelegateHopOptions{
					Audience: "https://merchant.example",
					Nonce:    "n-mat-1",
					IssuedAt: now.Unix(),
					HashMode: tc.hashMod,
					SDAlg:    tc.sdAlg,
				}, closedPay)
				if err != nil {
					t.Fatalf("DelegateMandate pay: %v", err)
				}

				if _, err := verify.VerifyAutonomousV2Context(t.Context(), verify.AutonomousV2Input{
					CheckoutMandateChain: chkChain,
					PaymentMandateChain:  payChain,
				}, verify.ChainVerifyOptions{
					RootKey:           userSigner.Public(),
					MerchantPublicKey: merchSigner.Public(),
					AllowedAlgs:       []string{tc.alg, "ES256"},
					ExpectedAudience:  "https://merchant.example",
					ExpectedNonce:     "n-mat-1",
					Clock:             fixedClock,
				}); err != nil {
					t.Fatalf("VerifyAutonomousV2Context(%s): %v", tc.name, err)
				}
			})
		}
	})

	t.Run("dinic_budget_float_dpc_a2a_dispute_and_missing_binding", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
		fixedClock := func() time.Time { return now }

		// 1. Dinic max-flow pass & contention-fail.
		reqs := []mandate.LineItemRequirements{
			{ID: "r1", AcceptableItems: []mandate.Item{{ID: "A", Price: 100}}, Quantity: 2},
			{ID: "r2", AcceptableItems: []mandate.Item{{ID: "A", Price: 100}, {ID: "B", Price: 100}}, Quantity: 2},
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "A", Title: "A", Price: 100, Quantity: 2},
			{ID: "B", Title: "B", Price: 100, Quantity: 2},
		}, reqs); err != nil {
			t.Fatalf("Dinic pass expected nil, got %v", err)
		}
		if err := verify.EvaluateLineItemsMaxFlow([]verify.CartLineItem{
			{ID: "B", Title: "B", Price: 100, Quantity: 3},
		}, reqs); !errors.Is(err, verify.ErrUnresolvedConstraint) {
			t.Fatalf("Dinic contention expected ErrUnresolvedConstraint, got %v", err)
		}

		// 2. payment.budget.max exact whole-float JSON vs non-zero fractional rejection.
		var okOP mandate.OpenPaymentMandate
		if err := json.Unmarshal([]byte(`{
			"vct":"mandate.payment.open.1",
			"constraints":[{"type":"payment.budget","max":15000.0,"currency":"USD"}]
		}`), &okOP); err != nil {
			t.Fatalf("Unmarshal whole float budget 15000.0: %v", err)
		}
		var badOP mandate.OpenPaymentMandate
		if err := json.Unmarshal([]byte(`{
			"vct":"mandate.payment.open.1",
			"constraints":[{"type":"payment.budget","max":15000.5,"currency":"USD"}]
		}`), &badOP); err == nil {
			t.Fatal("expected fractional budget 15000.5 to fail unmarshal")
		}

		// 3. OpenID4VP com.emvco.dpc x5c root-of-trust -> A2A v1 DataPart -> 5-step VerifyDispute -> ErrMissingCheckoutBinding.
		rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rootCertDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Conformance DPC Root"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Conformance DPC Root"},
		}, &rootKey.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate root: %v", err)
		}
		rootCert, _ := x509.ParseCertificate(rootCertDER)
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafCertDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "dpc.conformance.example"},
			DNSNames:              []string{"dpc.conformance.example"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			BasicConstraintsValid: true,
		}, rootCert, &leafKey.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate leaf: %v", err)
		}
		leafCert, _ := x509.ParseCertificate(leafCertDER)
		rootPool := x509.NewCertPool()
		rootPool.AddCert(rootCert)
		dpcProv := vdc.NewX5COrKidKeyProvider(rootPool, nil, vdc.WithDNSName("dpc.conformance.example"))

		walletKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		agentKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		merchKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		procKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		walletJWK, _ := vdc.JWKFromPublicKey(&walletKey.PublicKey)
		agentJWK, _ := vdc.JWKFromPublicKey(&agentKey.PublicKey)

		dpcRootSD, err := vdc.IssueSDJWT(leafKey, map[string]any{
			"vct":               delegation.VCTEMVCoDPC,
			"iss":               "https://dpc.conformance.example",
			"iat":               now.Unix(),
			"exp":               now.Add(24 * time.Hour).Unix(),
			"card_last_four":    "4242",
			"card_network_code": "VISA",
			"credential_id":     "cred_dpc_4242",
		}, vdc.IssueOptions{
			CNF: walletJWK,
			X5C: vdc.EncodeX5C([]*x509.Certificate{leafCert}),
		})
		if err != nil {
			t.Fatalf("IssueSDJWT dpc: %v", err)
		}

		oc, err := mandate.NewOpenCheckoutMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			AddConstraint(mandate.CheckoutAllowedMerchantsConstraint{Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Conf Merchant", Website: "https://merchant.example"}}}).
			AddConstraint(mandate.CheckoutLineItemsConstraint{Items: []mandate.LineItemRequirements{{
				ID:              "req_1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Conf Item", Price: 1500}},
				Quantity:        1,
			}}}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(time.Hour).Unix()).
			Build()
		if err != nil {
			t.Fatalf("OpenCheckout Build: %v", err)
		}
		ocMap, err := vdc.ClaimsMap(oc)
		if err != nil {
			t.Fatalf("ClaimsMap(oc): %v", err)
		}
		nonce, _ := delegation.GenerateHighEntropyNonce()
		vpChkToken, err := vdc.DelegateHop(dpcRootSD, walletKey, []map[string]any{ocMap}, vdc.DelegateHopOptions{
			Audience: "https://agent.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("DelegateHop dpc chk: %v", err)
		}
		td, err := delegation.BuildTransactionData(
			&delegation.PaymentCardTransactionData{CredentialIDs: []string{"dpc"}, MerchantName: "Conf Merchant", Amount: "USD 15.00"},
			&delegation.DelegateTransactionData{CredentialIDs: []string{"dpc"}, DelegatePayload: []json.RawMessage{mustMarshalRaw(t, oc)}},
		)
		if err != nil {
			t.Fatalf("BuildTransactionData: %v", err)
		}
		tdHashes, _ := delegation.ComputeTransactionDataHashes(td, vdc.HashAlgSHA256)
		vpCheck, err := vdc.DelegateHop(dpcRootSD, walletKey, []map[string]any{ocMap}, vdc.DelegateHopOptions{
			Audience: "https://agent.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
			ExtraClaims: map[string]any{
				"transaction_data_hashes":     tdHashes,
				"transaction_data_hashes_alg": vdc.HashAlgSHA256,
			},
		})
		if err != nil {
			t.Fatalf("DelegateHop td check: %v", err)
		}
		if _, err := delegation.VerifyDPCDelegationResponse(t.Context(), vpCheck, delegation.DPCVerifyOptions{
			DPCKeyProvider:          dpcProv,
			ExpectedNonce:           nonce,
			ExpectedAudience:        "https://agent.example",
			ExpectedTransactionData: td,
			ExpectedAgentJWK:        agentJWK,
			Now:                     now,
		}); err != nil {
			t.Fatalf("VerifyDPCDelegationResponse: %v", err)
		}

		parsedChkHop, err := vdc.VerifyChain(t.Context(), vpChkToken, vdc.VerifyChainOptions{
			RootKeyProvider:              dpcProv,
			Now:                          now,
			AllowMissingExpectedAudNonce: true,
			RequireExpiration:            true,
			AllowPendingDelegation:       true,
		})
		if err != nil {
			t.Fatalf("VerifyChain pending chk: %v", err)
		}
		openChkSDHash, _ := vdc.DigestTokenWithAlg(parsedChkHop.Hops[1].SDAlg, parsedChkHop.Hops[1].SDJWTNoKB)
		op, _ := mandate.NewOpenPaymentMandateV2Builder().
			CNF(map[string]any{"jwk": agentJWK}).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Conf Merchant"}).
			AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
			AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 2000}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(time.Hour).Unix()).
			Build()
		opMap, _ := vdc.ClaimsMap(op)
		vpPayToken, err := vdc.DelegateHop(dpcRootSD, walletKey, []map[string]any{opMap}, vdc.DelegateHopOptions{
			Audience: "https://agent.example",
			Nonce:    nonce,
			IssuedAt: now.Unix(),
		})
		if err != nil {
			t.Fatalf("DelegateHop dpc pay: %v", err)
		}

		checkoutPayload := map[string]any{
			"id":       "chk_dispute_1",
			"currency": "USD",
			"merchant": map[string]any{"id": "merch_1", "name": "Conf Merchant", "website": "https://merchant.example"},
			"totals":   []map[string]any{{"type": "total", "amount": 1500}},
			"line_items": []map[string]any{
				{"item": map[string]any{"id": "sku_1", "title": "Conf Item", "price": 1500}, "quantity": 1},
			},
		}
		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchKey, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		closedChk, _ := mandate.NewCheckoutMandateBuilder().CheckoutJWT(chkJWT).CheckoutHash(chkHash).IssuedAt(now.Unix()).ExpiresAt(now.Add(15 * time.Minute).Unix()).Build()
		chkChain, _ := vdc.DelegateMandate(vpChkToken, agentKey, vdc.DelegateHopOptions{Audience: "https://merchant.example", Nonce: "n-dispute", IssuedAt: now.Unix()}, closedChk)

		closedPay, _ := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Conf Merchant"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 1500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "cred_dpc_4242", Type: "dpc"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		payChain, _ := vdc.DelegateMandate(vpPayToken, agentKey, vdc.DelegateHopOptions{Audience: "https://processor.example", Nonce: "n-dispute", IssuedAt: now.Unix()}, closedPay)

		chkSum, err := verify.VerifyCheckoutMandateChain(t.Context(), chkChain, verify.ChainVerifyOptions{
			RootKeyProvider:              dpcProv,
			MerchantPublicKey:            &merchKey.PublicKey,
			AllowDPCRoot:                 true,
			AllowMissingExpectedAudNonce: true,
			Clock:                        fixedClock,
		})
		if err != nil {
			t.Fatalf("VerifyCheckoutMandateChain: %v", err)
		}
		paySum, err := verify.VerifyPaymentMandateChain(t.Context(), payChain, verify.ChainVerifyOptions{
			RootKeyProvider:              dpcProv,
			ExpectedOpenCheckoutHash:     chkSum.OpenCheckoutSDHash,
			AllowDPCRoot:                 true,
			AllowMissingExpectedAudNonce: true,
			Clock:                        fixedClock,
		})
		if err != nil {
			t.Fatalf("VerifyPaymentMandateChain: %v", err)
		}

		chkRcpt, err := receipt.SignCheckoutReceipt(merchKey, receipt.CheckoutReceipt{
			Status:    receipt.StatusSuccess,
			ISS:       "merch_1",
			IAT:       now.Unix(),
			Reference: chkSum.ClosedCheckoutReference,
			OrderID:   "ord_dispute_1",
		}, receipt.WithKeyID("merch-1"))
		if err != nil {
			t.Fatalf("SignCheckoutReceipt: %v", err)
		}
		payRcpt, err := receipt.SignPaymentReceipt(procKey, receipt.PaymentReceipt{
			Status:                receipt.StatusSuccess,
			ISS:                   "proc_1",
			IAT:                   now.Unix(),
			Reference:             paySum.ClosedPaymentReference,
			PaymentID:             "pay_dispute_1",
			PSPConfirmationID:     "psp_dispute_1",
			NetworkConfirmationID: "net_dispute_1",
		}, receipt.WithKeyID("proc-1"))
		if err != nil {
			t.Fatalf("SignPaymentReceipt: %v", err)
		}

		// A2A v1 DataPart round-trip.
		mParts, err := a2a.EncodeV1MandateDataParts(a2a.V1Mandates{
			CheckoutMandateSDJWT: chkChain,
			PaymentMandateSDJWT:  payChain,
		})
		if err != nil {
			t.Fatalf("EncodeV1MandateDataParts: %v", err)
		}
		gotMandates, err := a2a.ExtractMandatesFromDataParts(mParts)
		if err != nil || gotMandates.CheckoutMandateSDJWT != chkChain || gotMandates.PaymentMandateSDJWT != payChain {
			t.Fatalf("ExtractMandatesFromDataParts mismatch: got %+v, err=%v", gotMandates, err)
		}
		rParts, err := a2a.EncodeV1ReceiptDataParts(a2a.V1Receipts{
			CheckoutReceipt: chkRcpt,
			PaymentReceipt:  payRcpt,
		})
		if err != nil {
			t.Fatalf("EncodeV1ReceiptDataParts: %v", err)
		}
		gotReceipts, err := a2a.ExtractReceiptsFromDataParts(rParts)
		if err != nil || gotReceipts.CheckoutReceipt != chkRcpt || gotReceipts.PaymentReceipt != payRcpt {
			t.Fatalf("ExtractReceiptsFromDataParts mismatch: got %+v, err=%v", gotReceipts, err)
		}

		// 5-step VerifyDispute audit.
		if _, err := verify.VerifyDispute(t.Context(), verify.DisputeBundle{
			CheckoutMandateToken: gotMandates.CheckoutMandateSDJWT,
			CheckoutReceiptJWT:   gotReceipts.CheckoutReceipt,
			PaymentMandateToken:  gotMandates.PaymentMandateSDJWT,
			PaymentReceiptJWT:    gotReceipts.PaymentReceipt,
		}, verify.DisputeVerifyOptions{
			ChainOptions: verify.ChainVerifyOptions{
				RootKeyProvider:              dpcProv,
				MerchantPublicKey:            &merchKey.PublicKey,
				AllowDPCRoot:                 true,
				AllowMissingExpectedAudNonce: true,
				Clock:                        fixedClock,
			},
			MerchantReceiptKey: &merchKey.PublicKey,
			ProcessorKey:       &procKey.PublicKey,
		}); err != nil {
			t.Fatalf("VerifyDispute(DPC+A2A): %v", err)
		}

		// Verify ErrMissingCheckoutBinding when neither MerchantPublicKey nor CheckoutPayload is provided and AllowMissingCheckoutPayload=false.
		if _, err := verify.VerifyCheckoutMandateChain(t.Context(), chkChain, verify.ChainVerifyOptions{
			RootKeyProvider:              dpcProv,
			AllowDPCRoot:                 true,
			AllowMissingExpectedAudNonce: true,
			Clock:                        fixedClock,
		}); !errors.Is(err, verify.ErrMissingCheckoutBinding) {
			t.Fatalf("expected ErrMissingCheckoutBinding when checkout verification material omitted, got %v", err)
		}
	})
}

func mustMarshalRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return b
}
