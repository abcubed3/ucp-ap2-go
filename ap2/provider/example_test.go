package provider_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/provider"
)

func ExampleNewCredentialProvider() {
	cpPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cp, _ := provider.NewCredentialProvider(provider.CredentialProviderConfig{
		Issuer: "https://cp.example",
		Signer: cpPriv,
	})
	fmt.Println(cp.PublicKey() != nil, cp.Store().HasReference("nonexistent"))
	// Output:
	// true false
}
