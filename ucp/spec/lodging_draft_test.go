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

func TestDraftLodgingRegistryOptInAndLockIntegrity(t *testing.T) {
	// DefaultRegistry and WithIncludeDraft(false) must exclude "draft".
	if got := spec.DefaultRegistry().SupportedVersions(); !slices.Equal(got, []string{spec.BuiltinVersion20260825}) {
		t.Fatalf("DefaultRegistry().SupportedVersions() = %v, want [%s]", got, spec.BuiltinVersion20260825)
	}
	stableOnly := spec.NewRegistry(spec.WithIncludeDraft(false))
	if got := stableOnly.SupportedVersions(); !slices.Equal(got, []string{spec.BuiltinVersion20260825}) {
		t.Fatalf("NewRegistry(WithIncludeDraft(false)).SupportedVersions() = %v, want [%s]", got, spec.BuiltinVersion20260825)
	}
	if err := stableOnly.ValidateWirePayload(spec.BuiltinVersionDraft, "lodging", []byte(`{"id":"p1","name":"Hotel"}`)); err == nil {
		t.Fatal("expected draft validation to fail when WithIncludeDraft(false)")
	}

	// Empty NewRegistry() stays backward compatible.
	if got := spec.NewRegistry().SupportedVersions(); len(got) != 0 {
		t.Fatalf("NewRegistry().SupportedVersions() = %v, want empty", got)
	}

	// Opt-in WithIncludeDraft(true) loads both 2026-08-25 and draft.
	draftReg := spec.NewRegistry(spec.WithIncludeDraft(true))
	wantVersions := []string{spec.BuiltinVersion20260825, spec.BuiltinVersionDraft}
	if got := draftReg.SupportedVersions(); !slices.Equal(got, wantVersions) {
		t.Fatalf("NewRegistry(WithIncludeDraft(true)).SupportedVersions() = %v, want %v", got, wantVersions)
	}

	// Verify on-disk draft/lock.json digests match and tampered checksum is rejected.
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

	schemas := make(map[string][]byte, len(parsed.Files))
	for rel, entry := range parsed.Files {
		raw, err := os.ReadFile(filepath.Join("draft", rel))
		if err != nil {
			t.Fatalf("ReadFile(draft/%s): %v", rel, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			t.Fatalf("SHA-256 mismatch for draft/%s: got %s, want %s", rel, got, entry.SHA256)
		}
		stem := strings.TrimSuffix(filepath.Base(rel), ".schema.json")
		schemas[stem] = raw
	}

	tampered := strings.Replace(
		string(lockBytes),
		parsed.Files["schemas/lodging.policy.cancellation.schema.json"].SHA256,
		strings.Repeat("0", 64),
		1,
	)
	if err := spec.NewRegistry().Register(spec.Bundle{
		Version:  spec.BuiltinVersionDraft,
		LockJSON: []byte(tampered),
		Schemas:  schemas,
	}); err == nil {
		t.Fatal("expected Register with tampered draft lock.json SHA-256 to fail")
	}
}

func TestDraftLodgingSchemaVectors(t *testing.T) {
	reg := spec.NewRegistry(spec.WithIncludeDraft(true))

	validCases := []struct {
		name      string
		schemaRef string
		payload   string
	}{
		{
			name:      "lodging_property",
			schemaRef: "lodging",
			payload: `{
				"id": "prop_grand_01",
				"name": "Grand Harbor Hotel",
				"property_type": "hotel",
				"address": {"street_address": "100 Pier Way", "locality": "Seattle", "region": "WA", "postal_code": "98101", "country": "US"},
				"timezone": "America/Los_Angeles",
				"check_in_time": "15:00",
				"check_out_time": "11:00",
				"property_url": "https://hotel.example.com/grand-harbor"
			}`,
		},
		{
			name:      "lodging_booking_full",
			schemaRef: "lodging.booking",
			payload: `{
				"stay": {"check_in": "2026-10-10", "check_out": "2026-10-13", "check_in_time": "15:00", "check_out_time": "11:00", "timezone": "America/Los_Angeles", "nights": 3},
				"occupancy": {"adults": 2, "children": 1, "children_ages": [7], "rooms": 1},
				"property": {"id": "prop_grand_01", "name": "Grand Harbor Hotel", "property_type": "hotel"},
				"rooms": [{"id": "king_dlx", "name": "Deluxe King", "rate_plan_id": "flex_bfast", "board_basis": "breakfast_included", "applies_to": "$.line_items[0]"}],
				"rate_breakdown": {
					"currency": "USD",
					"nightly_rate": 25000,
					"nightly_rates": [
						{"date": "2026-10-10", "amount": 25000},
						{"date": "2026-10-11", "amount": 25000},
						{"date": "2026-10-12", "amount": 28000}
					],
					"room_subtotal": 78000,
					"taxes_amount": 9360,
					"fees_amount": 4500,
					"total_amount": 91860,
					"fees": [
						{"type": "occupancy_tax", "label": "City Occupancy Tax", "amount": 9360, "currency": "USD", "collected_at": "booking", "included_in_total": true},
						{"type": "resort_fee", "label": "Destination Fee", "amount": 4500, "currency": "USD", "collected_at": "property", "per_night": false, "included_in_total": true}
					]
				},
				"applies_to": "$.line_items[0]"
			}`,
		},
		{
			name:      "cancellation_refundable",
			schemaRef: "lodging.policy.cancellation",
			payload: `{
				"presentation": "disclosure",
				"applies_to": "$.line_items[0]",
				"refundability": "refundable",
				"free_cancellation_until": "2026-10-08T15:00:00-07:00",
				"currency": "USD",
				"penalties": [
					{"deadline": "2026-10-08T15:00:00-07:00", "penalty_nights": 1, "penalty_amount": 25000, "description": "One night charged within 48h of check-in"}
				],
				"summary": "Free cancellation until Oct 8, 2026 at 3:00 PM local time.",
				"policy_url": "https://hotel.example.com/policies/cancellation"
			}`,
		},
		{
			name:      "cancellation_partially_refundable",
			schemaRef: "lodging.policy.cancellation",
			payload: `{
				"presentation": "disclosure",
				"applies_to": "$.line_items[0]",
				"refundability": "partially_refundable",
				"currency": "USD",
				"penalties": [
					{"deadline": "2026-10-01T00:00:00-07:00", "penalty_percentage_bps": 2500, "description": "25% deposit retained"},
					{"deadline": "2026-10-09T15:00:00-07:00", "penalty_percentage_bps": 10000, "description": "100% charged within 24h"}
				]
			}`,
		},
		{
			name:      "cancellation_non_refundable",
			schemaRef: "lodging.policy.cancellation",
			payload: `{
				"presentation": "disclosure",
				"applies_to": "$.line_items[1]",
				"refundability": "non_refundable",
				"currency": "USD",
				"penalties": [
					{"penalty_percentage_bps": 10000, "no_show": true, "description": "Non-refundable prepaid rate"}
				]
			}`,
		},
		{
			name:      "cancellation_multi_room_array",
			schemaRef: "lodging.policy.cancellation",
			payload: `[
				{"presentation": "disclosure", "applies_to": "$.line_items[0]", "refundability": "refundable", "free_cancellation_until": "2026-10-08T15:00:00-07:00"},
				{"presentation": "disclosure", "applies_to": "$.line_items[1]", "refundability": "non_refundable", "penalties": [{"penalty_percentage_bps": 10000}]}
			]`,
		},
	}

	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := reg.ValidateWirePayload(spec.BuiltinVersionDraft, tc.schemaRef, []byte(tc.payload)); err != nil {
				t.Fatalf("ValidateWirePayload(draft, %q) unexpected error: %v", tc.schemaRef, err)
			}
		})
	}

	invalidCases := []struct {
		name      string
		schemaRef string
		payload   string
	}{
		{
			name:      "refundability_boolean_false_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"refundability": false}`,
		},
		{
			name:      "refundability_boolean_true_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"refundability": true}`,
		},
		{
			name:      "refundability_unknown_enum_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"refundability": "flexible"}`,
		},
		{
			name:      "refundability_missing_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"presentation": "disclosure"}`,
		},
		{
			name:      "cancellation_presentation_inline_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"presentation": "inline", "refundability": "refundable"}`,
		},
		{
			name:      "cancellation_negative_penalty_amount_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"refundability": "partially_refundable", "penalties": [{"penalty_amount": -100}]}`,
		},
		{
			name:      "cancellation_bps_over_10000_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `{"refundability": "partially_refundable", "penalties": [{"penalty_percentage_bps": 10001}]}`,
		},
		{
			name:      "cancellation_empty_array_rejected",
			schemaRef: "lodging.policy.cancellation",
			payload:   `[]`,
		},
		{
			name:      "booking_zero_adults_rejected",
			schemaRef: "lodging.booking",
			payload:   `{"stay": {"check_in": "2026-10-10", "check_out": "2026-10-12"}, "occupancy": {"adults": 0}}`,
		},
		{
			name:      "booking_float_fee_rejected",
			schemaRef: "lodging.booking",
			payload:   `{"stay": {"check_in": "2026-10-10", "check_out": "2026-10-12"}, "occupancy": {"adults": 1}, "rate_breakdown": {"currency": "USD", "fees": [{"type": "resort_fee", "amount": 25.5}]}}`,
		},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if err := reg.ValidateWirePayload(spec.BuiltinVersionDraft, tc.schemaRef, []byte(tc.payload)); err == nil {
				t.Fatalf("ValidateWirePayload(draft, %q) expected error, got nil", tc.schemaRef)
			}
		})
	}
}

func TestSessionOperationDraftLodgingExtensionValidation(t *testing.T) {
	draftReg := spec.NewRegistry(spec.WithIncludeDraft(true))
	exts := []string{"dev.ucp.lodging.booking", "dev.ucp.lodging.policy.cancellation"}

	validCheckout := []byte(`{
		"id": "chk_hotel_1",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [
			{"id": "li_room_1", "item": {"id": "king_dlx", "title": "Deluxe King Room", "price": 50000}, "quantity": 1, "totals": [{"type": "subtotal", "amount": 50000}]}
		],
		"totals": [{"type": "total", "amount": 55000}],
		"dev.ucp.lodging.booking": {
			"stay": {"check_in": "2026-11-01", "check_out": "2026-11-03", "nights": 2},
			"occupancy": {"adults": 2, "rooms": 1}
		},
		"dev.ucp.lodging.policy.cancellation": {
			"presentation": "disclosure",
			"applies_to": "$.line_items[0]",
			"refundability": "refundable",
			"free_cancellation_until": "2026-10-30T15:00:00-04:00"
		}
	}`)
	if err := draftReg.ValidateSessionOperationResponse(spec.BuiltinVersion20260825, "create_checkout", exts, validCheckout); err != nil {
		t.Fatalf("ValidateSessionOperationResponse(valid lodging checkout) error: %v", err)
	}

	badRefundabilityCheckout := strings.Replace(string(validCheckout), `"refundable"`, `"bogus_state"`, 1)
	if err := draftReg.ValidateSessionOperationResponse(spec.BuiltinVersion20260825, "create_checkout", exts, []byte(badRefundabilityCheckout)); err == nil {
		t.Fatal("expected ValidateSessionOperationResponse with invalid draft refundability to fail")
	}

	// DefaultRegistry ignores draft extensions and remains unaffected for stable 2026-08-25 validation.
	if err := spec.DefaultRegistry().ValidateSessionOperationResponse(spec.BuiltinVersion20260825, "create_checkout", exts, []byte(badRefundabilityCheckout)); err != nil {
		t.Fatalf("DefaultRegistry should keep draft schemas opt-in only, got unexpected error: %v", err)
	}
}
