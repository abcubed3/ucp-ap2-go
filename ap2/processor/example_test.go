package processor_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"ap2.abcubed3.dev/processor"
)

func ExampleNew() {
	mppPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mpp, _ := processor.New(processor.Config{
		Issuer: "https://mpp.example",
		Signer: mppPriv,
	})
	fmt.Println(mpp.PublicKey() != nil)
	// Output:
	// true
}
