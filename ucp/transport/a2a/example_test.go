package a2a_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

func ExampleBuildAgentCard() {
	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout",
				}},
			},
		},
	}

	card, err := a2a.BuildAgentCard(profile, a2a.AgentCardOptions{
		Name:     "Example UCP Merchant",
		Endpoint: "https://merchant.example/a2a",
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout:   true,
			transport.OpUpdateCheckout:   true,
			transport.OpCompleteCheckout: true,
		},
	})
	if err != nil {
		panic(err)
	}

	ext, _ := card.SupportsUCPExtension(schema.SpecVersion)
	fmt.Println(card.Name)
	fmt.Println(ext.URI)
	fmt.Println(card.Skills[0].ID)
	// Output:
	// Example UCP Merchant
	// https://ucp.dev/2026-08-25/specification/reference
	// dev.ucp.shopping.checkout
}
