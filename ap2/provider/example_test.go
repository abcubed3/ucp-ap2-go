package provider_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"ap2.abcubed3.dev/provider"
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
