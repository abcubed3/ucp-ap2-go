package a2a_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/a2a"
)

func ExampleEmbedMandateBundle() {
	part, err := a2a.EmbedMandateBundle(a2a.MandateBundle{
		Mode:                  "direct",
		ClosedCheckoutMandate: "eyJhbGciOiJFZERTQSJ9.checkout.sig~",
		ClosedPaymentMandate:  "eyJhbGciOiJFZERTQSJ9.payment.sig~",
		CheckoutPayload:       []byte(`{"id":"chk_1"}`),
	})
	if err != nil {
		fmt.Println("embed error:", err)
		return
	}

	extracted, err := a2a.ExtractMandateBundle(part)
	if err != nil {
		fmt.Println("extract error:", err)
		return
	}

	fmt.Printf("type=%s mode=%s payload=%s\n", part.Type, extracted.Mode, string(extracted.CheckoutPayload))
	// Output:
	// type=data mode=direct payload={"id":"chk_1"}
}
