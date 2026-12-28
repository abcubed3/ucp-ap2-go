package receipt_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func benchMandateChain(b *testing.B) string {
	b.Helper()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("user key: %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("agent key: %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		b.Fatalf("agent JWK: %v", err)
	}
	ocm, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "r1",
				AcceptableItems: []mandate.Item{{ID: "sku_1", Title: "Widget", Price: 100}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(time.Hour).Unix()).
		Build()
	if err != nil {
		b.Fatalf("open checkout: %v", err)
	}
	ocTok, err := vdc.IssueOpenCheckoutMandateV2(userPriv, ocm, vdc.MandateIssueOptions{})
	if err != nil {
		b.Fatalf("issue open checkout: %v", err)
	}
	cm, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT("eyJhbGciOiJFUzI1NiJ9.e30.c2ln").
		CheckoutHash("chk_hash").
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		b.Fatalf("checkout mandate: %v", err)
	}
	chain, err := vdc.DelegateMandate(ocTok, agentPriv, vdc.DelegateHopOptions{
		Audience: "https://merchant.example",
		Nonce:    "n-bench",
		IssuedAt: now.Unix(),
		SDAlg:    vdc.HashAlgSHA256,
	}, cm)
	if err != nil {
		b.Fatalf("delegate mandate: %v", err)
	}
	return chain
}

func BenchmarkMandateReference(b *testing.B) {
	chain := benchMandateChain(b)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := receipt.MandateReference(chain); err != nil {
			b.Fatalf("MandateReference: %v", err)
		}
	}
}

func BenchmarkCheckoutReceiptSignAndVerify(b *testing.B) {
	chain := benchMandateChain(b)
	ref, err := receipt.MandateReference(chain)
	if err != nil {
		b.Fatalf("MandateReference: %v", err)
	}
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	rec := receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       "https://merchant.example",
		IAT:       1750000100,
		Reference: ref,
		OrderID:   "ord_bench_1",
	}

	b.Run("Sign_ES256", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.SignCheckoutReceipt(ecPriv, rec, receipt.WithKeyID("m1")); err != nil {
				b.Fatalf("SignCheckoutReceipt: %v", err)
			}
		}
	})
	ecTok, _ := receipt.SignCheckoutReceipt(ecPriv, rec, receipt.WithKeyID("m1"))
	b.Run("Verify_ES256", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.VerifyCheckoutReceipt(&ecPriv.PublicKey, ecTok, ref); err != nil {
				b.Fatalf("VerifyCheckoutReceipt: %v", err)
			}
		}
	})

	b.Run("Sign_EdDSA", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.SignCheckoutReceipt(edPriv, rec, receipt.WithKeyID("m1")); err != nil {
				b.Fatalf("SignCheckoutReceipt: %v", err)
			}
		}
	})
	edTok, _ := receipt.SignCheckoutReceipt(edPriv, rec, receipt.WithKeyID("m1"))
	b.Run("Verify_EdDSA", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.VerifyCheckoutReceipt(edPub, edTok, ref); err != nil {
				b.Fatalf("VerifyCheckoutReceipt: %v", err)
			}
		}
	})
}

func BenchmarkPaymentReceiptSignAndVerify(b *testing.B) {
	chain := benchMandateChain(b)
	ref, err := receipt.MandateReference(chain)
	if err != nil {
		b.Fatalf("MandateReference: %v", err)
	}
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	rec := receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   "https://processor.example",
		IAT:                   1750000105,
		Reference:             ref,
		PaymentID:             "pay_bench_1",
		PSPConfirmationID:     "psp_bench_1",
		NetworkConfirmationID: "net_bench_1",
	}

	b.Run("Sign_ES256", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.SignPaymentReceipt(ecPriv, rec, receipt.WithKeyID("p1")); err != nil {
				b.Fatalf("SignPaymentReceipt: %v", err)
			}
		}
	})
	ecTok, _ := receipt.SignPaymentReceipt(ecPriv, rec, receipt.WithKeyID("p1"))
	b.Run("Verify_ES256", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.VerifyPaymentReceipt(&ecPriv.PublicKey, ecTok, ref); err != nil {
				b.Fatalf("VerifyPaymentReceipt: %v", err)
			}
		}
	})

	b.Run("Sign_EdDSA", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.SignPaymentReceipt(edPriv, rec, receipt.WithKeyID("p1")); err != nil {
				b.Fatalf("SignPaymentReceipt: %v", err)
			}
		}
	})
	edTok, _ := receipt.SignPaymentReceipt(edPriv, rec, receipt.WithKeyID("p1"))
	b.Run("Verify_EdDSA", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receipt.VerifyPaymentReceipt(edPub, edTok, ref); err != nil {
				b.Fatalf("VerifyPaymentReceipt: %v", err)
			}
		}
	})
}

func BenchmarkIssueAndVerifyRejectionReceipt(b *testing.B) {
	chain := benchMandateChain(b)
	ref, err := receipt.MandateReference(chain)
	if err != nil {
		b.Fatalf("MandateReference: %v", err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		tok, err := receipt.IssueCheckoutRejectionReceipt(
			edPriv,
			"https://merchant.example",
			receipt.ErrCodeUnresolvedConstraint,
			"total exceeds mandate cap",
			chain,
			receipt.WithIssuedAt(1750000100),
		)
		if err != nil {
			b.Fatalf("IssueCheckoutRejectionReceipt: %v", err)
		}
		if _, err := receipt.VerifyCheckoutReceipt(edPub, tok, ref); err != nil {
			b.Fatalf("VerifyCheckoutReceipt: %v", err)
		}
	}
}
