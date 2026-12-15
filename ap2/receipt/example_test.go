package receipt_test

import (
	"crypto/ed25519"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
)

func ExampleSignCheckoutReceipt() {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x41 + byte(i)
	}
	merchantPriv := ed25519.NewKeyFromSeed(seed[:])

	const mandateHash = "example_checkout_mandate_digest"
	token, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		ReceiptID:           "rcpt_chk_example",
		OrderID:             "ord_example_1",
		MerchantID:          "merchant.example.com",
		CheckoutMandateHash: mandateHash,
		Total:               mandate.Money{AmountMinor: 4999, Currency: "USD"},
		IssuedAt:            1750000000,
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		fmt.Println("sign error:", err)
		return
	}

	verified, err := receipt.VerifyCheckoutReceipt(merchantPriv.Public(), token, mandateHash)
	if err != nil {
		fmt.Println("verify error:", err)
		return
	}

	fmt.Printf("order=%s total=%d %s\n", verified.OrderID, verified.Total.AmountMinor, verified.Total.Currency)
	// Output:
	// order=ord_example_1 total=4999 USD
}
