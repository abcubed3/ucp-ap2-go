package negotiate

import (
	"errors"
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func makeProfile(caps ...discovery.Capability) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: caps,
		},
	}
}

func TestServerSelectsIntersection(t *testing.T) {
	merchant := makeProfile(
		discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.CapabilityCartID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.CapabilityCatalogID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.DiscountExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
	)
	agent := makeProfile(
		discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.DiscountExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
		discovery.Capability{Name: "com.agent.unsupported", Version: schema.SpecVersion},
	)

	sess, err := Intersect(merchant, agent)
	if err != nil {
		t.Fatalf("Intersect() unexpected err = %v", err)
	}
	want := []string{schema.CapabilityCheckoutID, schema.DiscountExtensionID}
	if !slices.Equal(sess.ActiveNames(), want) {
		t.Fatalf("ActiveNames() = %v, want %v", sess.ActiveNames(), want)
	}
	if sess.HasCapability(schema.CapabilityCartID) {
		t.Fatal("cart capability should not be active when agent lacks it")
	}
	if sess.HasCapability("com.agent.unsupported") {
		t.Fatal("agent-only capability should not be active when merchant lacks it")
	}
}

func TestMultiParentExtensionDAGAndCycleRejection(t *testing.T) {
	const loyaltyDiscountExt = "dev.ucp.shopping.loyalty_discount"

	merchant := makeProfile(
		discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.LoyaltyExtensionID, Version: schema.SpecVersion},
		discovery.Capability{
			Name:    schema.DiscountExtensionID,
			Version: schema.SpecVersion,
			Extends: []string{schema.CapabilityCheckoutID},
		},
		discovery.Capability{
			Name:    loyaltyDiscountExt,
			Version: schema.SpecVersion,
			Extends: []string{schema.CapabilityCheckoutID, schema.LoyaltyExtensionID},
		},
	)

	t.Run("all parents active activates multi-parent extension", func(t *testing.T) {
		agent := makeProfile(
			discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
			discovery.Capability{Name: schema.LoyaltyExtensionID, Version: schema.SpecVersion},
			discovery.Capability{Name: schema.DiscountExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
			discovery.Capability{Name: loyaltyDiscountExt, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID, schema.LoyaltyExtensionID}},
		)
		sess, err := Intersect(merchant, agent)
		if err != nil {
			t.Fatalf("Intersect() err = %v", err)
		}
		if !sess.HasCapability(loyaltyDiscountExt) {
			t.Fatalf("expected multi-parent extension %s to be active", loyaltyDiscountExt)
		}
	})

	t.Run("missing one parent deactivates multi-parent extension transitively", func(t *testing.T) {
		agent := makeProfile(
			discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
			discovery.Capability{Name: schema.DiscountExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
			discovery.Capability{Name: loyaltyDiscountExt, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID, schema.LoyaltyExtensionID}},
		)
		sess, err := Intersect(merchant, agent)
		if err != nil {
			t.Fatalf("Intersect() err = %v", err)
		}
		if sess.HasCapability(loyaltyDiscountExt) {
			t.Fatalf("multi-parent extension %s should be deactivated when loyalty parent is absent", loyaltyDiscountExt)
		}
		if !sess.HasCapability(schema.DiscountExtensionID) {
			t.Fatalf("discount extension with satisfied parent should remain active")
		}
	})

	t.Run("cyclic extends graph rejected", func(t *testing.T) {
		cyclicMerchant := makeProfile(
			discovery.Capability{Name: "dev.ucp.ext.a", Version: schema.SpecVersion, Extends: []string{"dev.ucp.ext.b"}},
			discovery.Capability{Name: "dev.ucp.ext.b", Version: schema.SpecVersion, Extends: []string{"dev.ucp.ext.a"}},
		)
		agent := makeProfile(
			discovery.Capability{Name: "dev.ucp.ext.a", Version: schema.SpecVersion},
			discovery.Capability{Name: "dev.ucp.ext.b", Version: schema.SpecVersion},
		)
		if _, err := Intersect(cyclicMerchant, agent); !errors.Is(err, ErrExtensionCycle) {
			t.Fatalf("Intersect(cyclic) err = %v, want ErrExtensionCycle", err)
		}
	})
}

func TestAP2SessionSecurityLock(t *testing.T) {
	merchant := makeProfile(
		discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion},
	)
	agentWithAP2 := makeProfile(
		discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
		discovery.Capability{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion},
	)
	agentWithoutAP2 := makeProfile(
		discovery.Capability{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
	)

	prev, err := Intersect(merchant, agentWithAP2)
	if err != nil {
		t.Fatalf("Intersect(with AP2) err = %v", err)
	}
	if !prev.AP2Locked {
		t.Fatal("expected prev.AP2Locked = true")
	}

	nextValid, err := Intersect(merchant, agentWithAP2)
	if err != nil {
		t.Fatalf("Intersect(next valid) err = %v", err)
	}
	if err := EnforceSessionLock(prev, nextValid); err != nil {
		t.Fatalf("EnforceSessionLock(valid) err = %v", err)
	}

	nextDowngraded, err := Intersect(merchant, agentWithoutAP2)
	if err != nil {
		t.Fatalf("Intersect(downgraded) err = %v", err)
	}
	if err := EnforceSessionLock(prev, nextDowngraded); !errors.Is(err, ErrAP2SessionLockViolation) {
		t.Fatalf("EnforceSessionLock(downgrade) err = %v, want ErrAP2SessionLockViolation", err)
	}
}
