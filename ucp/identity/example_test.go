package identity_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
)

func ExampleBuildAuthorizationURL() {
	meta := &identity.AuthorizationServerMetadata{
		Issuer:                        "https://auth.merchant.example",
		AuthorizationEndpoint:         "https://auth.merchant.example/oauth/authorize",
		CodeChallengeMethodsSupported: []string{identity.CodeChallengeMethodS256},
	}
	challenge, _ := identity.PKCEChallengeS256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	u, err := identity.BuildAuthorizationURL(meta, identity.AuthorizationRequest{
		ClientID:      "agent-client-1",
		RedirectURI:   "https://agent.example/callback",
		Scopes:        []string{identity.ScopeCheckoutManage},
		State:         "state-1",
		CodeChallenge: challenge,
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(u)
	// Output:
	// https://auth.merchant.example/oauth/authorize?client_id=agent-client-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fagent.example%2Fcallback&response_type=code&scope=dev.ucp.shopping.checkout%3Amanage&state=state-1
}
