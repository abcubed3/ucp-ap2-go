package vdc_test

import (
	"crypto/ed25519"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
)

func ExampleSignDetachedJWS() {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0x51 + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])

	payload := []byte(`{"id":"chk_1","total":{"amount_minor":2500,"currency":"USD"}}`)
	detached, err := vdc.SignDetachedJWS(priv, vdc.JWSHeader{
		Alg: vdc.AlgEdDSA,
		Kid: "merchant-k1",
	}, payload)
	if err != nil {
		fmt.Println("sign error:", err)
		return
	}

	parsed, err := vdc.VerifyDetachedJWS(priv.Public(), detached, payload, vdc.JWSVerifyOptions{})
	if err != nil {
		fmt.Println("verify error:", err)
		return
	}

	fmt.Printf("alg=%s kid=%s\n", parsed.Header.Alg, parsed.Header.Kid)
	// Output:
	// alg=EdDSA kid=merchant-k1
}
