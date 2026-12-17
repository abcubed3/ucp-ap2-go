package processor_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/processor"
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
