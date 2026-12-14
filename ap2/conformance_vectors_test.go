package ap2_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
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
		UserJWK           *vdc.JWK        `json:"user_jwk"`
		MerchantJWK       *vdc.JWK        `json:"merchant_jwk"`
		ProcessorJWK      *vdc.JWK        `json:"processor_jwk"`
		MerchantID        string          `json:"merchant_id"`
		CheckoutPayload   json.RawMessage `json:"checkout_payload"`
		CheckoutDigest    string          `json:"checkout_digest"`
		ExpectedTotal     mandate.Money   `json:"expected_total"`
		ClosedCheckoutVDC string          `json:"closed_checkout_vdc"`
		ClosedPaymentVDC  string          `json:"closed_payment_vdc"`
		CheckoutReceipt   string          `json:"checkout_receipt"`
		PaymentReceipt    string          `json:"payment_receipt"`
	} `json:"direct_es256"`
	Autonomous struct {
		UserJWK            *vdc.JWK        `json:"user_jwk"`
		AgentJWK           *vdc.JWK        `json:"agent_jwk"`
		AgentCNFThumbprint string          `json:"agent_cnf_thumbprint"`
		MerchantJWK        *vdc.JWK        `json:"merchant_jwk"`
		ProcessorJWK       *vdc.JWK        `json:"processor_jwk"`
		MerchantID         string          `json:"merchant_id"`
		ExpectedAudience   string          `json:"expected_audience"`
		ExpectedNonce      string          `json:"expected_nonce"`
		CheckoutPayload    json.RawMessage `json:"checkout_payload"`
		CheckoutDigest     string          `json:"checkout_digest"`
		ExpectedTotal      mandate.Money   `json:"expected_total"`
		OpenCheckoutVDC    string          `json:"open_checkout_vdc"`
		OpenPaymentVDC     string          `json:"open_payment_vdc"`
		ClosedCheckoutVDC  string          `json:"closed_checkout_vdc"`
		ClosedPaymentVDC   string          `json:"closed_payment_vdc"`
		CheckoutReceipt    string          `json:"checkout_receipt"`
		PaymentReceipt     string          `json:"payment_receipt"`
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
	opts := verify.VerifyOptions{Clock: func() time.Time { return now }}

	t.Run("DirectES256", func(t *testing.T) {
		t.Parallel()
		d := vf.Direct

		summary, err := verify.VerifyDirectContext(t.Context(), verify.DirectInput{
			ClosedCheckoutVDC:  d.ClosedCheckoutVDC,
			ClosedPaymentVDC:   d.ClosedPaymentVDC,
			CheckoutPayload:    d.CheckoutPayload,
			UserPublicKey:      d.UserJWK,
			ExpectedMerchantID: d.MerchantID,
		}, opts)
		if err != nil {
			t.Fatalf("VerifyDirectContext(payload) failed: %v", err)
		}
		if summary.CheckoutHash != d.CheckoutDigest || summary.Total != d.ExpectedTotal {
			t.Fatalf("unexpected direct summary: %+v", summary)
		}

		// Fast-path verification without CheckoutPayload.
		fastSummary, err := verify.VerifyDirectContext(t.Context(), verify.DirectInput{
			ClosedCheckoutVDC:      d.ClosedCheckoutVDC,
			ClosedPaymentVDC:       d.ClosedPaymentVDC,
			ExpectedCheckoutDigest: d.CheckoutDigest,
			ExpectedTotal:          &d.ExpectedTotal,
			UserPublicKey:          d.UserJWK,
			ExpectedMerchantID:     d.MerchantID,
		}, opts)
		if err != nil {
			t.Fatalf("VerifyDirectContext(fast-path) failed: %v", err)
		}
		if fastSummary.CheckoutMandateHash != summary.CheckoutMandateHash {
			t.Fatalf("fast-path hash mismatch: %q != %q", fastSummary.CheckoutMandateHash, summary.CheckoutMandateHash)
		}

		merchantPub, err := d.MerchantJWK.PublicKey()
		if err != nil {
			t.Fatalf("MerchantJWK.PublicKey(): %v", err)
		}
		chkRcpt, err := receipt.VerifyCheckoutReceipt(merchantPub, d.CheckoutReceipt, summary.CheckoutMandateHash)
		if err != nil {
			t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
		}
		if chkRcpt.Total != d.ExpectedTotal {
			t.Fatalf("checkout receipt total = %+v, want %+v", chkRcpt.Total, d.ExpectedTotal)
		}

		processorPub, err := d.ProcessorJWK.PublicKey()
		if err != nil {
			t.Fatalf("ProcessorJWK.PublicKey(): %v", err)
		}
		payRcpt, err := receipt.VerifyPaymentReceipt(
			processorPub,
			d.PaymentReceipt,
			summary.PaymentMandateHash,
			receipt.DigestReceipt(d.CheckoutReceipt),
		)
		if err != nil {
			t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
		}
		if payRcpt.Status != receipt.StatusCaptured || payRcpt.Amount != d.ExpectedTotal {
			t.Fatalf("unexpected payment receipt: %+v", payRcpt)
		}
	})

	t.Run("AutonomousES256EdDSA", func(t *testing.T) {
		t.Parallel()
		a := vf.Autonomous

		summary, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
			OpenCheckoutVDC:    a.OpenCheckoutVDC,
			OpenPaymentVDC:     a.OpenPaymentVDC,
			ClosedCheckoutVDC:  a.ClosedCheckoutVDC,
			ClosedPaymentVDC:   a.ClosedPaymentVDC,
			CheckoutPayload:    a.CheckoutPayload,
			UserPublicKey:      a.UserJWK,
			AgentPublicKey:     a.AgentJWK,
			ExpectedMerchantID: a.MerchantID,
			ExpectedAudience:   a.ExpectedAudience,
			ExpectedNonce:      a.ExpectedNonce,
		}, opts)
		if err != nil {
			t.Fatalf("VerifyAutonomousContext(payload) failed: %v", err)
		}
		if summary.AgentKeyThumbprint != a.AgentCNFThumbprint {
			t.Fatalf("AgentKeyThumbprint = %q, want %q", summary.AgentKeyThumbprint, a.AgentCNFThumbprint)
		}

		// Fast-path verification without CheckoutPayload.
		fastSummary, err := verify.VerifyAutonomousContext(t.Context(), verify.AutonomousInput{
			OpenCheckoutVDC:        a.OpenCheckoutVDC,
			OpenPaymentVDC:         a.OpenPaymentVDC,
			ClosedCheckoutVDC:      a.ClosedCheckoutVDC,
			ClosedPaymentVDC:       a.ClosedPaymentVDC,
			ExpectedCheckoutDigest: a.CheckoutDigest,
			ExpectedTotal:          &a.ExpectedTotal,
			ExpectedSKUs:           []string{"SKU-HP-1"},
			UserPublicKey:          a.UserJWK,
			ExpectedMerchantID:     a.MerchantID,
			ExpectedAudience:       a.ExpectedAudience,
			ExpectedNonce:          a.ExpectedNonce,
		}, opts)
		if err != nil {
			t.Fatalf("VerifyAutonomousContext(fast-path) failed: %v", err)
		}
		if fastSummary.CheckoutHash != a.CheckoutDigest || fastSummary.Total != a.ExpectedTotal {
			t.Fatalf("unexpected fast-path summary: %+v", fastSummary)
		}

		// Confirm selective disclosure + kb+jwt claims on OpenCheckoutVDC.
		userPub, err := a.UserJWK.PublicKey()
		if err != nil {
			t.Fatalf("UserJWK.PublicKey(): %v", err)
		}
		parsedOC, err := vdc.ParseAndVerifySDJWT(a.OpenCheckoutVDC, vdc.VerifySDJWTOptions{
			IssuerKey:         userPub,
			Now:               now,
			RequireKeyBinding: true,
			RequiredClaims:    []string{"constraints"},
			ExpectedAudience:  a.ExpectedAudience,
			ExpectedNonce:     a.ExpectedNonce,
		})
		if err != nil {
			t.Fatalf("ParseAndVerifySDJWT(OpenCheckoutVDC) failed: %v", err)
		}
		if _, ok := parsedOC.DisclosedClaims["constraints"]; !ok {
			t.Fatal("expected constraints in DisclosedClaims")
		}

		merchantPub, err := a.MerchantJWK.PublicKey()
		if err != nil {
			t.Fatalf("MerchantJWK.PublicKey(): %v", err)
		}
		if _, err := receipt.VerifyCheckoutReceipt(merchantPub, a.CheckoutReceipt, summary.CheckoutMandateHash); err != nil {
			t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
		}

		processorPub, err := a.ProcessorJWK.PublicKey()
		if err != nil {
			t.Fatalf("ProcessorJWK.PublicKey(): %v", err)
		}
		payRcpt, err := receipt.VerifyPaymentReceipt(
			processorPub,
			a.PaymentReceipt,
			summary.PaymentMandateHash,
			receipt.DigestReceipt(a.CheckoutReceipt),
		)
		if err != nil {
			t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
		}
		if payRcpt.Status != receipt.StatusSettled {
			t.Fatalf("payment receipt status = %q, want %q", payRcpt.Status, receipt.StatusSettled)
		}
	})
}
