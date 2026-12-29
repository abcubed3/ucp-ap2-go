package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"time"

	"ap2.abcubed3.dev/agent"
)

func ExampleNewMandateSigner() {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := agent.NewMandateSigner(agent.MandateSignerConfig{Signer: priv})
	active, _ := signer.Store().ListActive(context.Background(), time.Now().UTC())
	fmt.Println(signer.PublicKey() != nil, len(active))
	// Output:
	// true 0
}
