package transport

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func TestBuildMerchantProfileFoodServiceAndAuthorities(t *testing.T) {
	t.Parallel()

	// 1. Default WithProfileFoodCapabilities registers checkout, fulfillment, tip + dev.ucp.food service.
	prof, err := BuildMerchantProfile(
		"https://bistro.example",
		schema.SpecVersion,
		Handlers{Checkout: &checkoutOnlySvc{}},
		WithProfileRESTEndpoint("https://bistro.example/ucp"),
		WithProfileMCPEndpoint("https://bistro.example/mcp"),
		WithProfileFoodCapabilities(),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(food): %v", err)
	}
	if err := discovery.VerifyProfileAuthorities(prof); err != nil {
		t.Fatalf("VerifyProfileAuthorities(food): %v", err)
	}
	if len(prof.UCP.Services[DefaultFoodService]) != 2 {
		t.Fatalf("food bindings = %+v, want 2 (rest + mcp)", prof.UCP.Services[DefaultFoodService])
	}
	for _, capID := range []string{
		schema.CapabilityFoodCheckoutID,
		schema.FoodFulfillmentExtensionID,
		schema.FoodTipExtensionID,
	} {
		if len(prof.UCP.Capabilities[capID]) == 0 {
			t.Fatalf("missing food capability %s", capID)
		}
	}

	// 2. Separate food REST/MCP/A2A endpoints override shared endpoints cleanly.
	profSplit, err := BuildMerchantProfile(
		"https://bistro.example",
		schema.SpecVersion,
		Handlers{Checkout: &checkoutOnlySvc{}},
		WithProfileRESTEndpoint("https://shop.bistro.example/ucp"),
		WithProfileFoodRESTEndpoint("https://food.bistro.example/ucp"),
		WithProfileFoodMCPEndpoint("https://food.bistro.example/mcp"),
		WithProfileFoodA2AEndpoint("https://food.bistro.example/a2a"),
		WithProfileFoodCapabilities(schema.CapabilityFoodCheckoutID, schema.FoodTipExtensionID),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(food split): %v", err)
	}
	foodDisc, err := DiscoverFoodServiceBindings(profSplit)
	if err != nil {
		t.Fatalf("DiscoverFoodServiceBindings: %v", err)
	}
	if foodDisc[TransportREST].Endpoint != "https://food.bistro.example/ucp" ||
		foodDisc[TransportMCP].Endpoint != "https://food.bistro.example/mcp" ||
		foodDisc[TransportA2A].Endpoint != "https://food.bistro.example/a2a" {
		t.Fatalf("unexpected split food bindings: %+v", foodDisc)
	}

	// 3. Passing dev.ucp.food.* via WithProfileExtensions alone also registers dev.ucp.food service.
	profExtOnly, err := BuildMerchantProfile(
		"https://bistro.example",
		schema.SpecVersion,
		Handlers{Checkout: &checkoutOnlySvc{}},
		WithProfileRESTEndpoint("https://bistro.example/ucp"),
		WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.CapabilityFoodCheckoutID: {{
				Version: spec.BuiltinVersionDraft,
				Spec:    "https://ucp.dev/draft/specification/food/checkout",
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(food extension): %v", err)
	}
	if len(profExtOnly.UCP.Services[DefaultFoodService]) != 1 {
		t.Fatalf("expected dev.ucp.food service for food extension, got %+v", profExtOnly.UCP.Services)
	}

	// 4. Profile omitting dev.ucp.food falls back to dev.ucp.shopping.
	fallbackProf := discovery.CloneProfile(prof)
	delete(fallbackProf.UCP.Services, DefaultFoodService)
	fb, err := DiscoverFoodServiceBindings(fallbackProf)
	if err != nil {
		t.Fatalf("DiscoverFoodServiceBindings(fallback): %v", err)
	}
	if fb[TransportREST].Endpoint != "https://bistro.example/ucp" {
		t.Fatalf("fallback REST endpoint = %q", fb[TransportREST].Endpoint)
	}
}

type foodEnvelopeHandlerFunc func(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error)

func (f foodEnvelopeHandlerFunc) HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error) {
	return f(ctx, env)
}

func TestEnvelopeEngineFoodCheckoutSplicingTipIntegrityAndPIIScrubbing(t *testing.T) {
	t.Parallel()

	draftProfile, err := BuildMerchantProfile(
		"https://bistro.example",
		spec.BuiltinVersionDraft,
		Handlers{},
		WithProfileRESTEndpoint("https://bistro.example/food"),
		WithProfileFoodCapabilities(),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(draft): %v", err)
	}
	agentProfile := discovery.CloneProfile(draftProfile)

	agentResolver := func(context.Context, string) (*discovery.Profile, error) {
		return agentProfile, nil
	}

	t.Run("valid food checkout preserves raw JSON bytes and validates against opt-in draft registry", func(t *testing.T) {
		rawResp := []byte(`{
			"id": "chk_food_env_1",
			"status": "ready_for_complete",
			"currency": "USD",
			"line_items": [{"id": "li_1", "item": {"id": "taco_1", "title": "Al Pastor", "price": 1200}, "quantity": 2}],
			"totals": [
				{"type": "subtotal", "amount": 2400},
				{"type": "fee", "amount": 250},
				{"type": "tip", "amount": 480},
				{"type": "total", "amount": 3130}
			],
			"dev.ucp.food.checkout": {"establishment_id": "taqueria_7", "order_mode": "asap"},
			"dev.ucp.food.fulfillment": {"type": "delivery", "handoff_preference": "leave_at_door", "delivery_fee": 250, "currency": "USD"},
			"dev.ucp.food.tip": {"mode": "preset", "selected_preset_id": "p20", "amount": 480, "percentage_bps": 2000, "currency": "USD", "presets": [{"id": "p20", "label": "20%", "amount": 480}]},
			"com.bistro.ticket": {"precision": 2.000, "seq": 9}
		}`)

		engine := NewEnvelopeEngine(
			foodEnvelopeHandlerFunc(func(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
				return &RawCallResult{StatusCode: http.StatusCreated, RawBody: rawResp}, nil
			}),
			WithMerchantProfile(draftProfile),
			WithAgentProfileResolver(agentResolver),
			WithSpecRegistry(spec.NewRegistry(spec.WithIncludeDraft(true))),
			WithWireValidationMode(WireValidationStrict),
		)

		reqBody := []byte(`{
			"currency": "USD",
			"dev.ucp.food.checkout": {"establishment_id": "taqueria_7", "order_mode": "asap"},
			"dev.ucp.food.fulfillment": {"type": "delivery", "handoff_preference": "leave_at_door"},
			"dev.ucp.food.tip": {"mode": "custom", "amount": 480, "custom_amount": 480, "currency": "USD"}
		}`)
		res, err := engine.HandleEnvelope(t.Context(), &OperationEnvelope{
			Operation:   OpCreateCheckout,
			SpecVersion: spec.BuiltinVersionDraft,
			Meta: RequestMeta{
				Transport:       TransportREST,
				AgentProfileURL: "https://agent.example/profile",
				AgentVersion:    spec.BuiltinVersionDraft,
			},
			RawRequest: reqBody,
		})
		if err != nil {
			t.Fatalf("HandleEnvelope(valid food checkout): %v", err)
		}
		top, err := schema.ParseTopLevelEnvelope(res.RawBody)
		if err != nil {
			t.Fatalf("ParseTopLevelEnvelope: %v", err)
		}
		if got := string(top["com.bistro.ticket"]); got != `{"precision": 2.000, "seq": 9}` {
			t.Fatalf("custom merchant bytes altered during splicing: %s", got)
		}
		if _, hasUCP := top["ucp"]; !hasUCP {
			t.Fatal("expected EnvelopeEngine to splice ucp envelope metadata")
		}
	})

	t.Run("mismatched food tip total in checkout response fails closed", func(t *testing.T) {
		badResp := []byte(`{
			"id": "chk_food_bad_tip",
			"status": "ready_for_complete",
			"currency": "USD",
			"line_items": [],
			"totals": [{"type": "subtotal", "amount": 2000}, {"type": "tip", "amount": 100}, {"type": "total", "amount": 2100}],
			"dev.ucp.food.tip": {"mode": "custom", "amount": 500, "custom_amount": 500, "currency": "USD"}
		}`)
		engine := NewEnvelopeEngine(
			foodEnvelopeHandlerFunc(func(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
				return &RawCallResult{StatusCode: http.StatusCreated, RawBody: badResp}, nil
			}),
			WithMerchantProfile(draftProfile),
			WithAgentProfileResolver(agentResolver),
			WithSpecRegistry(spec.NewRegistry(spec.WithIncludeDraft(true))),
		)
		_, err := engine.HandleEnvelope(t.Context(), &OperationEnvelope{
			Operation:   OpCreateCheckout,
			SpecVersion: spec.BuiltinVersionDraft,
			Meta: RequestMeta{
				Transport:       TransportREST,
				AgentProfileURL: "https://agent.example/profile",
				AgentVersion:    spec.BuiltinVersionDraft,
			},
			RawRequest: []byte(`{"currency":"USD"}`),
		})
		if !errors.Is(err, schema.ErrFoodTipMismatch) {
			t.Fatalf("HandleEnvelope(mismatched food tip) err = %v, want ErrFoodTipMismatch", err)
		}
	})

	t.Run("SanitizeMessage scrubs gate codes and phone numbers from delivery notes without over-redacting", func(t *testing.T) {
		sensitive := "Delivery failed for note: Gate code #4821, door pin: 9087*, buzzer #1234, call 555-867-5309 or ada@example.com"
		cleaned := SanitizeMessage(sensitive)
		for _, secret := range []string{"4821", "9087", "1234", "555-867-5309", "ada@example.com"} {
			if strings.Contains(cleaned, secret) {
				t.Fatalf("SanitizeMessage leaked %q in %q", secret, cleaned)
			}
		}

		benign := "Leave at door; gate is unlocked and ring bell once."
		if got := SanitizeMessage(benign); got != benign {
			t.Fatalf("SanitizeMessage over-redacted benign delivery note:\ngot:  %q\nwant: %q", got, benign)
		}

		recErr := NewRecoverableError(&schema.RecoverableError{
			Code:     "delivery_note_invalid",
			Severity: "recoverable",
			Message:  "Cannot accept delivery note: entry code 7742 and phone (415) 555-0199",
		})
		if strings.Contains(recErr.Error(), "7742") || strings.Contains(recErr.Error(), "555-0199") {
			t.Fatalf("RecoverableError.Error() leaked sensitive delivery details: %q", recErr.Error())
		}
	})
}
