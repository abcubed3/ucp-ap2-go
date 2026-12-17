package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
)

func ExampleVerifyDirectContext() {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x61 + byte(i)
	}
	userPriv := ed25519.NewKeyFromSeed(seed[:])
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Println("merchant key error:", err)
		return
	}

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_direct_1","currency":"USD","totals":[{"type":"total","amount":4900}]}`)
	checkoutJWT, checkoutHash, err := vdc.SignCheckoutJWT(merchantPriv, checkoutPayload, vdc.CheckoutJWTConfig{KeyID: "merch-k1"})
	if err != nil {
		fmt.Println("checkout_jwt error:", err)
		return
	}

	cc, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(checkoutJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		fmt.Println("checkout mandate error:", err)
		return
	}
	directChk, err := vdc.IssueDirectCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "n_direct_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		fmt.Println("issue checkout error:", err)
		return
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "Merchant"}).
		PaymentAmount(mandate.Amount{Amount: 4900, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		fmt.Println("payment mandate error:", err)
		return
	}
	directPay, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "n_direct_1",
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		fmt.Println("issue payment error:", err)
		return
	}

	summary, err := verify.VerifyDirectContext(context.Background(), verify.DirectV2Input{
		CheckoutMandateToken: directChk,
		PaymentMandateToken:  directPay,
	}, verify.ChainVerifyOptions{
		RootKey:           userPriv.Public(),
		MerchantPublicKey: &merchantPriv.PublicKey,
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "n_direct_1",
		ExpectedTotal:     &mandate.Amount{Amount: 4900, Currency: "USD"},
		Clock:             func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		fmt.Println("verify error:", err)
		return
	}

	fmt.Printf("mode=%s amount=%d %s\n", summary.Mode, summary.Payment.ClosedMandate.PaymentAmount.Amount, summary.Payment.ClosedMandate.PaymentAmount.Currency)
	// Output:
	// mode=direct amount=4900 USD
}
