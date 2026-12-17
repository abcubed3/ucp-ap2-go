package negotiate_test

import (
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestA2ASkillMapping(t *testing.T) {
	desc, ok := negotiate.SkillForCapability(schema.CapabilityCheckoutID)
	if !ok || desc.ID != schema.CapabilityCheckoutID || !slices.Contains(desc.Operations, "complete_checkout") {
		t.Fatalf("SkillForCapability(checkout) = (%+v, %v)", desc, ok)
	}
	if _, ok := negotiate.SkillForCapability("com.unknown.cap"); ok {
		t.Fatal("expected unknown capability to return ok=false")
	}

	merchant := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.CapabilityCartID:     {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/spec/ap2",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			},
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC",
			Crv: "P-256",
			Kid: "k1",
			Use: "sig",
			X:   "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y:   "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}
	sess, err := negotiate.Intersect(merchant, merchant)
	if err != nil {
		t.Fatalf("Intersect: %v", err)
	}
	skills := sess.A2ASkills()
	var ids []string
	for _, s := range skills {
		ids = append(ids, s.ID)
	}
	want := []string{
		schema.AP2MandateExtensionID,
		schema.CapabilityCartID,
		schema.CapabilityCheckoutID,
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("A2ASkills IDs = %v, want %v", ids, want)
	}
}
