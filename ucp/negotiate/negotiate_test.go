package negotiate

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
)

func makeProfile(caps map[string][]discovery.CapabilityEntry) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			Capabilities:    caps,
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}
}

func TestServerSelectsIntersection(t *testing.T) {
	merchant := makeProfile(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
		schema.CapabilityCartID:     {{Version: schema.SpecVersion}},
		schema.CapabilityCatalogID:  {{Version: schema.SpecVersion}},
		schema.DiscountExtensionID:  {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
	})
	agent := makeProfile(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID:   {{Version: schema.SpecVersion}},
		schema.DiscountExtensionID:    {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
		"com.agent.unsupported":       {{Version: schema.SpecVersion}},
	})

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

	merchant := makeProfile(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
		schema.LoyaltyExtensionID:   {{Version: schema.SpecVersion}},
		schema.DiscountExtensionID:  {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
		loyaltyDiscountExt:        {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID, schema.LoyaltyExtensionID}}},
	})

	t.Run("all parents active activates multi-parent extension", func(t *testing.T) {
		agent := makeProfile(map[string][]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			schema.LoyaltyExtensionID:   {{Version: schema.SpecVersion}},
			schema.DiscountExtensionID:  {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
			loyaltyDiscountExt:        {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID, schema.LoyaltyExtensionID}}},
		})
		sess, err := Intersect(merchant, agent)
		if err != nil {
			t.Fatalf("Intersect() err = %v", err)
		}
		if !sess.HasCapability(loyaltyDiscountExt) {
			t.Fatalf("expected multi-parent extension %s to be active", loyaltyDiscountExt)
		}
	})

	t.Run("missing one parent deactivates multi-parent extension transitively", func(t *testing.T) {
		agent := makeProfile(map[string][]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			schema.DiscountExtensionID:  {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
			loyaltyDiscountExt:        {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID, schema.LoyaltyExtensionID}}},
		})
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
		cyclicMerchant := makeProfile(map[string][]discovery.CapabilityEntry{
			"dev.ucp.ext.a": {{Version: schema.SpecVersion, Extends: []string{"dev.ucp.ext.b"}}},
			"dev.ucp.ext.b": {{Version: schema.SpecVersion, Extends: []string{"dev.ucp.ext.a"}}},
		})
		agent := makeProfile(map[string][]discovery.CapabilityEntry{
			"dev.ucp.ext.a": {{Version: schema.SpecVersion}},
			"dev.ucp.ext.b": {{Version: schema.SpecVersion}},
		})
		if _, err := Intersect(cyclicMerchant, agent); !errors.Is(err, ErrExtensionCycle) {
			t.Fatalf("Intersect(cyclic) err = %v, want ErrExtensionCycle", err)
		}
	})
}

func TestAP2SessionSecurityLock(t *testing.T) {
	merchant := makeProfile(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion}},
		schema.AP2MandateExtensionID: {{Version: schema.SpecVersion}},
	})
	agentWithAP2 := makeProfile(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion}},
		schema.AP2MandateExtensionID: {{Version: schema.SpecVersion}},
	})
	agentWithoutAP2 := makeProfile(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
	})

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

type negCtxKey struct{}

type negSpanHookSpy struct {
	telemetry.NopHook
	events  []telemetry.NegotiateEvent
	started bool
}

func (s *negSpanHookSpy) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(telemetry.NegotiateEvent)) {
	s.started = true
	return context.WithValue(ctx, negCtxKey{}, "neg-span"), func(ev telemetry.NegotiateEvent) {
		s.events = append(s.events, ev)
	}
}

func (s *negSpanHookSpy) StartDiscovery(ctx context.Context, _ string) (context.Context, func(telemetry.DiscoveryEvent)) {
	return ctx, func(telemetry.DiscoveryEvent) {}
}

func (s *negSpanHookSpy) StartTransportCall(ctx context.Context, _, _, _ string) (context.Context, func(telemetry.TransportEvent)) {
	return ctx, func(telemetry.TransportEvent) {}
}

func (s *negSpanHookSpy) StartWebhook(ctx context.Context, _, _ string) (context.Context, func(telemetry.WebhookEvent)) {
	return ctx, func(telemetry.WebhookEvent) {}
}

func (s *negSpanHookSpy) StartAP2Bridge(ctx context.Context, _, _ string) (context.Context, func(telemetry.AP2BridgeEvent)) {
	return ctx, func(telemetry.AP2BridgeEvent) {}
}

func TestIntersectMultiContextCapabilityKeyAndExtends(t *testing.T) {
	const vNew = "2026-11-15"
	const vOld = "2026-08-25"

	srvNew := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  vNew,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: vNew}},
				// Extension shares version vNew and falls back across versions if parent is vOld.
				schema.DiscountExtensionID: {{Version: vNew, Extends: []string{schema.CapabilityCheckoutID}}},
				schema.LoyaltyExtensionID:  {{Version: vOld, Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{
				"com.example.card": {{ID: "card", Version: vNew}},
			},
		},
	}
	srvOld := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  vOld,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: vOld}},
				schema.DiscountExtensionID:  {{Version: vOld, Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}

	// Agent declares both vNew and vOld entries for the same capability name;
	// CapabilityKey{Name, Version} must prevent map key collisions.
	agentMulti := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  vOld,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: vNew}, {Version: vOld}},
				schema.DiscountExtensionID: {
					{Version: vNew, Extends: []string{schema.CapabilityCheckoutID}},
					{Version: vOld, Extends: []string{schema.CapabilityCheckoutID}},
				},
				schema.LoyaltyExtensionID: {{Version: vOld, Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}

	hook := &negSpanHookSpy{}

	// 1. Default selection uses agent.UCP.Version ("2026-08-25").
	sessOld, err := IntersectMultiContext(
		t.Context(),
		[]*discovery.Profile{srvNew, srvOld},
		agentMulti,
		WithTelemetryHook(hook),
		WithMerchantURL("https://user:pass@merchant.example"),
		WithAgentProfileURL("https://agent.example/profile"),
	)
	if err != nil {
		t.Fatalf("IntersectMultiContext(vOld): %v", err)
	}
	if sessOld.Version != vOld {
		t.Fatalf("sessOld.Version = %q, want %q", sessOld.Version, vOld)
	}
	if !sessOld.HasCapability(schema.DiscountExtensionID) || sessOld.CapabilityMap[schema.DiscountExtensionID].Version != vOld {
		t.Fatalf("expected vOld discount capability in CapabilityMap: %+v", sessOld.CapabilityMap)
	}
	if !hook.started || len(hook.events) != 1 || hook.events[0].SpecVersion != vOld || hook.events[0].MerchantURL != "https://merchant.example" {
		t.Fatalf("unexpected StartNegotiate telemetry: started=%v events=%+v", hook.started, hook.events)
	}

	// 2. WithRequestedVersion overrides agent.UCP.Version to select vNew ("2026-11-15").
	sessNew, err := IntersectMultiContext(
		t.Context(),
		[]*discovery.Profile{srvNew, srvOld},
		agentMulti,
		WithRequestedVersion(vNew),
		WithTelemetryHook(hook),
	)
	if err != nil {
		t.Fatalf("IntersectMultiContext(WithRequestedVersion vNew): %v", err)
	}
	if sessNew.Version != vNew {
		t.Fatalf("sessNew.Version = %q, want %q", sessNew.Version, vNew)
	}
	if !sessNew.HasCapability(schema.DiscountExtensionID) || sessNew.CapabilityMap[schema.DiscountExtensionID].Version != vNew {
		t.Fatalf("expected vNew discount capability in CapabilityMap: %+v", sessNew.CapabilityMap)
	}
	// Loyalty (vOld) extends Checkout (active at vNew) via cross-version parent fallback.
	if !sessNew.HasCapability(schema.LoyaltyExtensionID) {
		t.Fatalf("expected loyalty extension via cross-version parent resolution: %+v", sessNew.Capabilities)
	}
	ucpMeta := sessNew.ToUCPMeta("sess_meta_1")
	if ucpMeta == nil || ucpMeta.SessionID != "sess_meta_1" || len(ucpMeta.Capabilities[schema.DiscountExtensionID]) != 1 || len(ucpMeta.PaymentHandlers["com.example.card"]) != 1 {
		t.Fatalf("unexpected ToUCPMeta output: %+v", ucpMeta)
	}

	// 3. Unsupported requested version fails with ErrVersionMismatch.
	if _, err := IntersectMultiContext(
		t.Context(),
		[]*discovery.Profile{srvNew, srvOld},
		agentMulti,
		WithRequestedVersion("2025-01-01"),
	); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("IntersectMultiContext(unsupported) err = %v, want ErrVersionMismatch", err)
	}
}

func TestEnforceSessionLockStrict(t *testing.T) {
	ap2Sess := &NegotiatedSession{
		Version:       schema.SpecVersion,
		AP2Locked:     true,
		CapabilityMap: map[string]discovery.CapabilityEntry{schema.AP2MandateExtensionID: {Version: schema.SpecVersion}},
	}
	noAP2Sess := &NegotiatedSession{
		Version:       schema.SpecVersion,
		AP2Locked:     false,
		CapabilityMap: map[string]discovery.CapabilityEntry{schema.CapabilityCheckoutID: {Version: schema.SpecVersion}},
	}

	// Unknown prior state with AP2-capable current session must fail closed with ErrAP2SessionStateUnknown.
	if err := EnforceSessionLockStrict(nil, false, ap2Sess); !errors.Is(err, ErrAP2SessionStateUnknown) {
		t.Fatalf("EnforceSessionLockStrict(nil, false, ap2) err = %v, want ErrAP2SessionStateUnknown", err)
	}
	// Unknown prior state without AP2 capabilities is allowed.
	if err := EnforceSessionLockStrict(nil, false, noAP2Sess); err != nil {
		t.Fatalf("EnforceSessionLockStrict(nil, false, noAP2) err = %v", err)
	}
	// Known prior AP2-locked state rejects downgrade with ErrAP2SessionLockViolation.
	if err := EnforceSessionLockStrict(ap2Sess, true, noAP2Sess); !errors.Is(err, ErrAP2SessionLockViolation) {
		t.Fatalf("EnforceSessionLockStrict(ap2, true, noAP2) err = %v, want ErrAP2SessionLockViolation", err)
	}
	// Known prior AP2-locked state allows continuing with AP2.
	if err := EnforceSessionLockStrict(ap2Sess, true, ap2Sess); err != nil {
		t.Fatalf("EnforceSessionLockStrict(ap2, true, ap2) err = %v", err)
	}
}
