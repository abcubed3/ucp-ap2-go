//go:build ucpdraft

package negotiate

import (
	"cmp"
	"slices"
	"strings"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
)

// LodgingCapabilities is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingCapabilities returns standard UCP Draft lodging capability and
// extension entries suitable for merchant or agent profiles:
//   - dev.ucp.lodging
//   - dev.ucp.lodging.booking (extends dev.ucp.shopping.checkout, dev.ucp.lodging)
//   - dev.ucp.lodging.policy.cancellation (extends dev.ucp.lodging.booking, when includeCancellationPolicy is true)
func LodgingCapabilities(version string, includeCancellationPolicy bool) map[string][]discovery.CapabilityEntry {
	ver := cmp.Or(strings.TrimSpace(version), schema.SpecVersion)
	caps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityLodgingID: {{
			Version: ver,
			Spec:    "https://ucp.dev/draft/specification/lodging",
			Schema:  "https://ucp.dev/draft/schemas/lodging.schema.json",
		}},
		schema.LodgingBookingExtensionID: {{
			Version: ver,
			Spec:    "https://ucp.dev/draft/specification/lodging-booking",
			Schema:  "https://ucp.dev/draft/schemas/lodging.booking.schema.json",
			Extends: []string{schema.CapabilityCheckoutID, schema.CapabilityLodgingID},
		}},
	}
	if includeCancellationPolicy {
		caps[schema.LodgingCancellationExtensionID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/draft/specification/lodging-cancellation-policy",
			Schema:  "https://ucp.dev/draft/schemas/lodging.policy.cancellation.schema.json",
			Extends: []string{schema.LodgingBookingExtensionID},
		}}
	}
	return caps
}

// HasLodging is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// HasLodging reports whether dev.ucp.lodging is active in s.
func (s *NegotiatedSession) HasLodging() bool {
	return s.HasCapability(schema.CapabilityLodgingID)
}

// HasLodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// HasLodgingBooking reports whether dev.ucp.lodging.booking is active in s.
func (s *NegotiatedSession) HasLodgingBooking() bool {
	return s.HasCapability(schema.LodgingBookingExtensionID)
}

// HasLodgingCancellationPolicy is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// HasLodgingCancellationPolicy reports whether dev.ucp.lodging.policy.cancellation
// is active in s.
func (s *NegotiatedSession) HasLodgingCancellationPolicy() bool {
	return s.HasCapability(schema.LodgingCancellationExtensionID)
}

// RequiredDisclosureExtensions is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// RequiredDisclosureExtensions returns the sorted active extension identifiers
// in s that require pre-checkout disclosure presentation according to
// [schema.DisclosureIndex] (for example dev.ucp.lodging.policy.cancellation).
func (s *NegotiatedSession) RequiredDisclosureExtensions() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, name := range s.ActiveNames() {
		if schema.RequiresDisclosure(name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
