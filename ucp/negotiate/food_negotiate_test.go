package negotiate

import (
	"slices"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestIntersectMultiContextFoodVerticalAndDAGPruning(t *testing.T) {
	const draftVer = "draft"

	merchantStable := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   schema.SpecVersion,
					Transport: "rest",
					Spec:      "https://ucp.dev/2026-08-25/specification/overview",
					Endpoint:  "https://merchant.example/ucp",
				}},
				schema.FoodServiceID: {{
					Version:   draftVer,
					Transport: "rest",
					Spec:      "https://ucp.dev/draft/specification/food",
					Endpoint:  "https://merchant.example/food",
				}},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:       {{Version: schema.SpecVersion}},
				schema.CapabilityFoodCheckoutID:   {{Version: draftVer}},
				schema.FoodFulfillmentExtensionID: {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
				schema.FoodTipExtensionID:         {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}

	merchantDraft := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: draftVer,
			Services: map[string][]discovery.ServiceBinding{
				schema.FoodServiceID: {{
					Version:   draftVer,
					Transport: "rest",
					Spec:      "https://ucp.dev/draft/specification/food",
					Endpoint:  "https://merchant.example/food",
				}},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityFoodCheckoutID:   {{Version: draftVer}},
				schema.FoodFulfillmentExtensionID: {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
				schema.FoodTipExtensionID:         {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}

	t.Run("negotiates dev.ucp.food service and extensions on mixed 2026-08-25 profile", func(t *testing.T) {
		agent := &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:  schema.SpecVersion,
				Services: map[string][]discovery.ServiceBinding{},
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityFoodCheckoutID:   {{Version: draftVer}},
					schema.FoodFulfillmentExtensionID: {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
					schema.FoodTipExtensionID:         {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
		}

		sess, err := IntersectMultiContext(t.Context(), []*discovery.Profile{merchantStable, merchantDraft}, agent)
		if err != nil {
			t.Fatalf("IntersectMultiContext(mixed): %v", err)
		}
		if !sess.HasService(schema.FoodServiceID) {
			t.Fatalf("expected HasService(%s) = true, ActiveServices=%v", schema.FoodServiceID, sess.ActiveServices)
		}
		if sess.HasService("dev.ucp.shopping") {
			t.Fatalf("shopping service should not be active when agent only negotiated food capabilities")
		}
		wantExt := []string{schema.FoodFulfillmentExtensionID, schema.FoodTipExtensionID}
		if !slices.Equal(sess.ActiveExtensions, wantExt) {
			t.Fatalf("ActiveExtensions = %v, want %v", sess.ActiveExtensions, wantExt)
		}
	})

	t.Run("selects draft server profile via WithRequestedVersion", func(t *testing.T) {
		agentDraft := &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:  draftVer,
				Services: map[string][]discovery.ServiceBinding{},
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityFoodCheckoutID: {{Version: draftVer}},
					schema.FoodTipExtensionID:       {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
		}

		sess, err := IntersectMultiContext(
			t.Context(),
			[]*discovery.Profile{merchantStable, merchantDraft},
			agentDraft,
			WithRequestedVersion(draftVer),
		)
		if err != nil {
			t.Fatalf("IntersectMultiContext(draft): %v", err)
		}
		if sess.Version != draftVer {
			t.Fatalf("Version = %q, want %q", sess.Version, draftVer)
		}
		if !sess.HasService(schema.FoodServiceID) || !sess.HasCapability(schema.FoodTipExtensionID) {
			t.Fatalf("expected food service and tip extension active: %+v", sess)
		}
	})

	t.Run("prunes food.fulfillment and food.tip when food.checkout parent is absent", func(t *testing.T) {
		agentNoParent := &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:  draftVer,
				Services: map[string][]discovery.ServiceBinding{},
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.FoodFulfillmentExtensionID: {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
					schema.FoodTipExtensionID:         {{Version: draftVer, Extends: []string{schema.CapabilityFoodCheckoutID}}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
		}

		sess, err := IntersectMultiContext(t.Context(), []*discovery.Profile{merchantDraft}, agentNoParent)
		if err != nil {
			t.Fatalf("IntersectMultiContext(no parent): %v", err)
		}
		if len(sess.Capabilities) != 0 {
			t.Fatalf("expected food extensions to be pruned without parent, got %+v", sess.Capabilities)
		}
		if sess.HasService(schema.FoodServiceID) {
			t.Fatalf("expected food service inactive when all food capabilities were pruned")
		}
	})
}
