package ap2bridge_test

import (
	"crypto/ed25519"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
)

func ExampleSignCheckoutRaw() {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x71 + byte(i)
	}
	merchantPriv := ed25519.NewKeyFromSeed(seed[:])

	rawCheckout := []byte(`{"id":"chk_raw_1","status":"ready_for_complete","currency":"USD","totals":[{"type":"total","amount":2500}]}`)
	signed, _, err := ap2bridge.SignCheckoutRaw(merchantPriv, rawCheckout, ap2bridge.WithKeyID("merchant-k1"))
	if err != nil {
		fmt.Println("sign error:", err)
		return
	}

	parsed, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchantPriv.Public(), signed)
	if err != nil {
		fmt.Println("verify error:", err)
		return
	}

	fmt.Printf("alg=%s kid=%s\n", parsed.Header.Alg, parsed.Header.Kid)
	// Output:
	// alg=EdDSA kid=merchant-k1
}
