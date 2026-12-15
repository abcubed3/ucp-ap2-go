package mandate_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
)

func ExampleNewOpenPaymentMandateBuilder() {
	m, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("mnd_op_example").
		Issuer("did:web:buyer.example").
		Subject("agent:shopper").
		MaxAmount(mandate.Money{AmountMinor: 25000, Currency: "USD"}).
		AllowedMerchants("merchant.example.com").
		AllowedInstruments("card_visa_4242").
		IssuedAt(1750000000).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		fmt.Println("build error:", err)
		return
	}

	fmt.Printf("id=%s max=%d %s merchants=%v\n", m.MandateID, m.Constraints.MaxAmount.AmountMinor, m.Constraints.MaxAmount.Currency, m.Constraints.AllowedMerchants)
	// Output:
	// id=mnd_op_example max=25000 USD merchants=[merchant.example.com]
}
