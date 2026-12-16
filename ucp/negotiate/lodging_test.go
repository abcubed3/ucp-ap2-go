package negotiate_test

import (
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestLodgingCapabilityNegotiationAndDAGPruning(t *testing.T) {
	ctx := t.Context()

	merchant := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   schema.SpecVersion,
					Transport: "rest",
					Spec:      "https://ucp.dev/2026-08-25/specification/overview",
					Endpoint:  "https://hotel.example.com/ucp",
				}},
				schema.ServiceLodgingID: {{
					Version:   schema.SpecVersion,
					Transport: "rest",
					Spec:      "https://ucp.dev/draft/specification/lodging",
					Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
					Endpoint:  "https://hotel.example.com/ucp/lodging",
				}},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}
	for k, v := range negotiate.LodgingCapabilities(schema.SpecVersion, true) {
		merchant.UCP.Capabilities[k] = v
	}

	// Agent supporting full lodging + cancellation policy.
	agentFull := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
	}
	for k, v := range negotiate.LodgingCapabilities(schema.SpecVersion, true) {
		agentFull.UCP.Capabilities[k] = v
	}

	sess, err := negotiate.IntersectMultiContext(ctx, []*discovery.Profile{merchant}, agentFull)
	if err != nil {
		t.Fatalf("IntersectMultiContext(full lodging) error: %v", err)
	}
	if !sess.HasLodging() || !sess.HasLodgingBooking() || !sess.HasLodgingCancellationPolicy() {
		t.Fatalf("expected all lodging capabilities active, got caps=%v exts=%v", sess.ActiveCapabilities, sess.ActiveExtensions)
	}
	if got := sess.RequiredDisclosureExtensions(); !slices.Equal(got, []string{schema.LodgingCancellationExtensionID}) {
		t.Fatalf("RequiredDisclosureExtensions() = %v, want [%s]", got, schema.LodgingCancellationExtensionID)
	}

	// Agent declaring cancellation policy WITHOUT parent dev.ucp.lodging.booking must have cancellation pruned by DAG check.
	agentMissingParent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:           {{Version: schema.SpecVersion}},
				schema.CapabilityLodgingID:            {{Version: schema.SpecVersion}},
				schema.LodgingCancellationExtensionID: {{Version: schema.SpecVersion, Extends: []string{schema.LodgingBookingExtensionID}}},
			},
		},
	}
	prunedSess, err := negotiate.IntersectMultiContext(ctx, []*discovery.Profile{merchant}, agentMissingParent)
	if err != nil {
		t.Fatalf("IntersectMultiContext(missing parent) error: %v", err)
	}
	if !prunedSess.HasLodging() {
		t.Fatal("expected root dev.ucp.lodging to remain active")
	}
	if prunedSess.HasLodgingBooking() || prunedSess.HasLodgingCancellationPolicy() {
		t.Fatalf("expected dev.ucp.lodging.policy.cancellation pruned when parent booking absent; got exts=%v", prunedSess.ActiveExtensions)
	}
	if got := prunedSess.RequiredDisclosureExtensions(); len(got) != 0 {
		t.Fatalf("expected no required disclosure extensions after pruning, got %v", got)
	}
}
