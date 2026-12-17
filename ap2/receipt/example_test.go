package receipt_test

import (
	"crypto/ed25519"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
)

func ExampleSignCheckoutReceipt() {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x41 + byte(i)
	}
	merchantPriv := ed25519.NewKeyFromSeed(seed[:])

	const mandateRef = "example_checkout_mandate_digest"
	token, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       "merchant.example.com",
		IAT:       1750000000,
		Reference: mandateRef,
		OrderID:   "ord_example_1",
	}, receipt.WithKeyID("merchant-k1"))
	if err != nil {
		fmt.Println("sign error:", err)
		return
	}

	verified, err := receipt.VerifyCheckoutReceipt(merchantPriv.Public(), token, mandateRef)
	if err != nil {
		fmt.Println("verify error:", err)
		return
	}

	fmt.Printf("status=%s order=%s\n", verified.Status, verified.OrderID)
	// Output:
	// status=Success order=ord_example_1
}
