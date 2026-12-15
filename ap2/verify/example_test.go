package verify_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/jcs"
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
	userJWK, err := vdc.JWKFromPublicKey(userPriv.Public())
	if err != nil {
		fmt.Println("jwk error:", err)
		return
	}

	now := time.Unix(1750000000, 0)
	exp := now.Add(30 * time.Minute).Unix()
	checkoutPayload := []byte(`{"id":"chk_direct_1","total":{"amount_minor":4900,"currency":"USD"}}`)
	checkoutHash, err := jcs.DigestSHA256Base64URL(checkoutPayload)
	if err != nil {
		fmt.Println("hash error:", err)
		return
	}

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_direct").
		CheckoutID("chk_direct_1").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		Total(mandate.Money{AmountMinor: 4900, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		fmt.Println("closed checkout error:", err)
		return
	}
	closedChkVDC, err := vdc.IssueClosedCheckoutMandate(userPriv, cc, vdc.MandateIssueOptions{})
	if err != nil {
		fmt.Println("issue checkout error:", err)
		return
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_direct").
		MerchantID("merchant.example.com").
		CheckoutMandateHash(vdc.DigestToken(closedChkVDC)).
		Amount(mandate.Money{AmountMinor: 4900, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(exp).
		Build()
	if err != nil {
		fmt.Println("closed payment error:", err)
		return
	}
	closedPayVDC, err := vdc.IssueClosedPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{})
	if err != nil {
		fmt.Println("issue payment error:", err)
		return
	}

	summary, err := verify.VerifyDirectContext(context.Background(), verify.DirectInput{
		ClosedCheckoutVDC:      closedChkVDC,
		ClosedPaymentVDC:       closedPayVDC,
		ExpectedCheckoutDigest: checkoutHash,
		ExpectedTotal:          &mandate.Money{AmountMinor: 4900, Currency: "USD"},
		UserPublicKey:          userJWK,
		ExpectedMerchantID:     "merchant.example.com",
	}, verify.VerifyOptions{
		Clock: func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		fmt.Println("verify error:", err)
		return
	}

	fmt.Printf("mode=%s total=%d %s\n", summary.Mode, summary.Total.AmountMinor, summary.Total.Currency)
	// Output:
	// mode=direct total=4900 USD
}
