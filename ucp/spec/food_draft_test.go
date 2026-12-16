package spec_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func TestDraftFoodRegistryOptInAndLockIntegrity(t *testing.T) {
	// DefaultRegistry must strictly exclude "draft" to preserve 2026-08-25 stability.
	def := spec.DefaultRegistry()
	if !slices.Equal(def.SupportedVersions(), []string{spec.BuiltinVersion20260825}) {
		t.Fatalf("DefaultRegistry().SupportedVersions() = %v, want [%s]", def.SupportedVersions(), spec.BuiltinVersion20260825)
	}
	if err := def.ValidateWirePayload(spec.BuiltinVersionDraft, "food.tip", []byte(`{"mode":"none"}`)); err == nil {
		t.Fatal("DefaultRegistry() unexpectedly accepted draft version without opt-in")
	}

	// NewRegistry() remains empty; NewRegistry(WithIncludeDraft(false)) loads stable only.
	if got := spec.NewRegistry().SupportedVersions(); len(got) != 0 {
		t.Fatalf("NewRegistry().SupportedVersions() = %v, want empty", got)
	}
	if got := spec.NewRegistry(spec.WithIncludeDraft(false)).SupportedVersions(); !slices.Equal(got, []string{spec.BuiltinVersion20260825}) {
		t.Fatalf("NewRegistry(WithIncludeDraft(false)).SupportedVersions() = %v, want [%s]", got, spec.BuiltinVersion20260825)
	}

	// NewRegistry(WithIncludeDraft(true)) loads both 2026-08-25 and draft.
	draftReg := spec.NewRegistry(spec.WithIncludeDraft(true))
	wantVersions := []string{spec.BuiltinVersion20260825, spec.BuiltinVersionDraft}
	if !slices.Equal(draftReg.SupportedVersions(), wantVersions) {
		t.Fatalf("NewRegistry(WithIncludeDraft(true)).SupportedVersions() = %v, want %v", draftReg.SupportedVersions(), wantVersions)
	}

	// Verify on-disk draft/lock.json SHA-256 digests and tamper rejection.
	lockPath := filepath.Join("draft", "lock.json")
	lockBytes, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", lockPath, err)
	}
	var parsed struct {
		Spec    string `json:"spec"`
		Version string `json:"version"`
		Files   map[string]struct {
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(lockBytes, &parsed); err != nil {
		t.Fatalf("Unmarshal(%s): %v", lockPath, err)
	}
	if parsed.Spec != "UCP" || parsed.Version != spec.BuiltinVersionDraft {
		t.Fatalf("unexpected draft lock metadata: %+v", parsed)
	}
	if len(parsed.Files) < 4 {
		t.Fatalf("expected >= 4 locked food draft schemas, got %d", len(parsed.Files))
	}

	for rel, entry := range parsed.Files {
		raw, err := os.ReadFile(filepath.Join("draft", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("ReadFile(draft/%s): %v", rel, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			t.Fatalf("SHA-256 mismatch for draft/%s: got %s, want %s", rel, got, entry.SHA256)
		}
	}

	// LoadEmbeddedBundle(draft) succeeds and detects tampered lockfile checksums.
	bundle, err := spec.LoadEmbeddedBundle(spec.BuiltinVersionDraft)
	if err != nil {
		t.Fatalf("LoadEmbeddedBundle(draft): %v", err)
	}
	tampered := bundle
	tampered.LockJSON = []byte(strings.Replace(string(bundle.LockJSON), parsed.Files["schemas/food.tip.schema.json"].SHA256, strings.Repeat("0", 64), 1))
	custom := spec.NewRegistry()
	if err := custom.Register(tampered); err == nil {
		t.Fatal("expected Register with tampered draft SHA-256 to fail")
	}
	if err := custom.Register(bundle); err != nil {
		t.Fatalf("Register(valid draft bundle): %v", err)
	}
	if _, err := spec.LoadEmbeddedBundle("../2026-08-25"); err == nil {
		t.Fatal("expected LoadEmbeddedBundle to reject traversal path")
	}
}

func TestDraftFoodSchemasAndOperationComposition(t *testing.T) {
	reg := spec.NewRegistry(spec.WithIncludeDraft(true))
	const ver = spec.BuiltinVersionDraft

	stemCases := []struct {
		stem    string
		valid   string
		invalid string
	}{
		{
			stem: "food",
			valid: `{
				"establishment_id": "rest_42",
				"cuisine_types": ["italian", "pizza"],
				"accepting_orders": true,
				"estimated_prep_minutes": 20,
				"menu_item": {
					"item_id": "pizza_margherita",
					"dietary_tags": ["vegetarian"],
					"allergens": ["milk", "wheat"],
					"spice_level": "mild",
					"prep_time_minutes": 15,
					"nutrition": {"calories": 780, "serving_size": "1 pie"},
					"modifier_groups": [{
						"id": "grp_toppings",
						"title": "Extra Toppings",
						"min_selections": 0,
						"max_selections": 3,
						"options": [{"id": "opt_basil", "title": "Fresh Basil", "price_delta": 150, "currency": "USD", "max_quantity": 2, "available": true}]
					}]
				}
			}`,
			invalid: `{"menu_item":{"dietary_tags":["unknown_diet"]}}`,
		},
		{
			stem: "food.checkout",
			valid: `{
				"establishment_id": "rest_42",
				"establishment_name": "Pizzeria Roma",
				"order_mode": "scheduled",
				"scheduled_at": "2026-11-15T19:30:00Z",
				"estimated_prep_minutes": 25,
				"kitchen_instructions": "Extra crispy crust",
				"utensils_requested": false,
				"napkins_requested": true,
				"allergen_notes": "Severe peanut allergy",
				"item_customizations": [{
					"line_item_id": "li_1",
					"modifiers": [{"group_id": "grp_toppings", "option_id": "opt_basil", "quantity": 2, "unit_price_delta": 150, "total_price_delta": 300, "currency": "USD"}],
					"special_instructions": "Light sauce"
				}]
			}`,
			invalid: `{"order_mode":"teleport","scheduled_at":"not-a-timestamp"}`,
		},
		{
			stem: "food.fulfillment",
			valid: `{
				"type": "delivery",
				"schedule_mode": "asap",
				"estimated_delivery_at": "2026-11-15T19:45:00Z",
				"handoff_preference": "leave_at_door",
				"delivery_instructions": "Leave on porch chair",
				"dropoff_location": {"latitude": 37.7749, "longitude": -122.4194},
				"contactless": true,
				"delivery_fee": 399,
				"currency": "USD"
			}`,
			invalid: `{"type":"drone_swarm","dropoff_location":{"latitude":120.0,"longitude":0}}`,
		},
		{
			stem: "food.tip",
			valid: `{
				"mode": "preset",
				"selected_preset_id": "tip_18",
				"amount": 450,
				"percentage_bps": 1800,
				"currency": "USD",
				"recipient": "courier",
				"timing": "pre_checkout",
				"taxable": false,
				"editable_post_checkout": true,
				"post_checkout_window_minutes": 60,
				"presets": [
					{"id": "tip_15", "label": "15%", "percentage_bps": 1500, "amount": 375},
					{"id": "tip_18", "label": "18%", "percentage_bps": 1800, "amount": 450, "default": true}
				]
			}`,
			invalid: `{"mode":"custom","amount":-100,"percentage_bps":15000}`,
		},
	}

	for _, tc := range stemCases {
		t.Run("stem_"+tc.stem, func(t *testing.T) {
			if err := reg.ValidateWirePayload(ver, tc.stem, []byte(tc.valid)); err != nil {
				t.Fatalf("ValidateWirePayload(%q, valid) unexpected error: %v", tc.stem, err)
			}
			if err := reg.ValidateWirePayload(ver, tc.stem, []byte(tc.invalid)); err == nil {
				t.Fatalf("ValidateWirePayload(%q, invalid) expected error, got nil", tc.stem)
			}
		})
	}

	activeExts := []string{
		"dev.ucp.food.checkout",
		"dev.ucp.food.fulfillment",
		"dev.ucp.food.tip",
	}

	validCreateReq := []byte(`{
		"currency": "USD",
		"dev.ucp.food.checkout": {
			"establishment_id": "rest_42",
			"order_mode": "asap",
			"utensils_requested": false
		},
		"dev.ucp.food.fulfillment": {
			"type": "delivery",
			"handoff_preference": "leave_at_door",
			"delivery_fee": 299,
			"currency": "USD"
		},
		"dev.ucp.food.tip": {
			"mode": "custom",
			"amount": 500,
			"custom_amount": 500,
			"currency": "USD",
			"recipient": "courier"
		}
	}`)
	if err := reg.ValidateSessionOperationRequest(ver, "create_checkout", activeExts, validCreateReq); err != nil {
		t.Fatalf("ValidateSessionOperationRequest(draft create_checkout, valid) error: %v", err)
	}

	invalidTipCreateReq := []byte(`{
		"currency": "USD",
		"dev.ucp.food.tip": {
			"mode": "custom",
			"amount": -50,
			"currency": "USD"
		}
	}`)
	if err := reg.ValidateSessionOperationRequest(ver, "create_checkout", activeExts, invalidTipCreateReq); err == nil {
		t.Fatal("expected negative food tip amount to fail draft session request validation")
	}

	validResp := []byte(`{
		"id": "chk_food_1",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [{"id": "li_1", "item": {"id": "pizza_1", "title": "Margherita", "price": 1800}, "quantity": 1}],
		"totals": [
			{"type": "subtotal", "amount": 1800},
			{"type": "fee", "display_text": "Delivery fee", "amount": 299},
			{"type": "tip", "display_text": "Courier tip", "amount": 500},
			{"type": "total", "amount": 2599}
		],
		"dev.ucp.food.checkout": {"establishment_id": "rest_42", "order_mode": "asap"},
		"dev.ucp.food.fulfillment": {"type": "delivery", "handoff_preference": "leave_at_door"},
		"dev.ucp.food.tip": {"mode": "custom", "amount": 500, "custom_amount": 500, "currency": "USD"}
	}`)
	if err := reg.ValidateSessionOperationResponse(ver, "create_checkout", activeExts, validResp); err != nil {
		t.Fatalf("ValidateSessionOperationResponse(draft create_checkout, valid) error: %v", err)
	}
	if err := reg.ValidateOperationResponse(ver, "get_checkout", validResp); err != nil {
		t.Fatalf("ValidateOperationResponse(draft get_checkout, valid) error: %v", err)
	}
}
