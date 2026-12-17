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

		chkRcpt, err := receipt.VerifyCheckoutReceipt(merchantPub, d.CheckoutReceipt, summary.ClosedCheckoutReference)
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
		payRcpt, err := receipt.VerifyPaymentReceipt(processorPub, d.PaymentReceipt, summary.ClosedPaymentReference)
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

		if _, err := receipt.VerifyCheckoutReceipt(merchantPub, a.CheckoutReceipt, summary.ClosedCheckoutReference); err != nil {
			t.Fatalf("VerifyCheckoutReceipt() failed: %v", err)
		}

		processorPub, err := a.ProcessorJWK.PublicKey()
		if err != nil {
			t.Fatalf("ProcessorJWK.PublicKey(): %v", err)
		}
		payRcpt, err := receipt.VerifyPaymentReceipt(processorPub, a.PaymentReceipt, summary.ClosedPaymentReference)
		if err != nil {
			t.Fatalf("VerifyPaymentReceipt() failed: %v", err)
		}
		if payRcpt.Status != receipt.StatusSuccess {
			t.Fatalf("payment receipt status = %q, want %q", payRcpt.Status, receipt.StatusSuccess)
		}
	})
}
