package negotiate

import (
	"fmt"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func BenchmarkIntersectProfiles_DeepDAG(b *testing.B) {
	const depth = 64
	mCaps := make(map[string][]discovery.CapabilityEntry, depth)
	aCaps := make(map[string][]discovery.CapabilityEntry, depth)
	for i := range depth {
		name := fmt.Sprintf("dev.ucp.ext_%03d", i)
		var extends []string
		if i > 0 {
			extends = []string{fmt.Sprintf("dev.ucp.ext_%03d", i-1)}
		} else {
			extends = []string{"dev.ucp.missing_root"}
		}
		mCaps[name] = []discovery.CapabilityEntry{{Version: schema.SpecVersion, Extends: extends}}
		aCaps[name] = []discovery.CapabilityEntry{{Version: schema.SpecVersion, Extends: extends}}
	}
	m := &discovery.Profile{}
	m.UCP.Version = schema.SpecVersion
	m.UCP.Capabilities = mCaps
	a := &discovery.Profile{}
	a.UCP.Version = schema.SpecVersion
	a.UCP.Capabilities = aCaps
	b.ReportAllocs()
	for b.Loop() {
		if _, err := IntersectContext(b.Context(), m, a); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDetectCycles(b *testing.B) {
	caps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
		schema.DiscountExtensionID:  {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
		schema.LoyaltyExtensionID:   {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := detectCycles(caps); err != nil {
			b.Fatal(err)
		}
	}
}
