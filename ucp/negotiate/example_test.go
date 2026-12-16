package negotiate_test

import (
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func ExampleIntersect() {
	merchant := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/ap2-mandate", Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
	}
	agent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/ap2-mandate", Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
	}

	session, err := negotiate.Intersect(merchant, agent)
	if err != nil {
		fmt.Println("intersect error:", err)
		return
	}

	fmt.Printf("version=%s ap2_locked=%v active=%v\n", session.Version, session.AP2Locked, session.ActiveNames())
	// Output:
	// version=2026-08-25 ap2_locked=true active=[dev.ucp.common.payment.ap2_mandate dev.ucp.shopping.checkout]
}
