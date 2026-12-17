package mandate_test

import (
	"crypto/ed25519"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func ExampleNewOpenPaymentMandateV2Builder() {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x11 + byte(i)
	}
	agentJWK, err := vdc.JWKFromPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		fmt.Println("jwk error:", err)
		return
	}

	m, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{
			ConditionalTransactionID: "open_checkout_sd_hash_example",
		}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{
			Currency: "USD",
			Max:      25000,
		}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{
			Allowed: []mandate.Merchant{{ID: "merch_1", Name: "Merchant Example"}},
		}).
		IssuedAt(1750000000).
		ExpiresAt(1750003600).
		Build()
	if err != nil {
		fmt.Println("build error:", err)
		return
	}

	fmt.Printf("vct=%s constraints=%d\n", m.VCT, len(m.TypedConstraints))
	// Output:
	// vct=mandate.payment.open.1 constraints=3
}
