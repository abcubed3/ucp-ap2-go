//go:build ucpdraft

package schema_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"ucp.abcubed3.dev/schema"
)

func TestLodgingStayPeriodAndOccupancyValidation(t *testing.T) {
	t.Run("valid_stay_including_dst_transition", func(t *testing.T) {
		// 2026-11-01 is US fall-back DST day; calendar span 2026-10-31..2026-11-02 is strictly 2 nights.
		stay := &schema.StayPeriod{
			CheckIn:      "2026-10-31",
			CheckOut:     "2026-11-02",
			CheckInTime:  "15:00",
			CheckOutTime: "11:00",
			Timezone:     "America/New_York",
			Nights:       2,
		}
		if err := schema.ValidateStayPeriod(stay); err != nil {
			t.Fatalf("ValidateStayPeriod(DST valid) unexpected error: %v", err)
		}
	})

	invalidStays := []struct {
		name string
		stay *schema.StayPeriod
	}{
		{
			name: "check_out_equals_check_in",
			stay: &schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-10"},
		},
		{
			name: "check_out_before_check_in",
			stay: &schema.StayPeriod{CheckIn: "2026-10-12", CheckOut: "2026-10-10"},
		},
		{
			name: "mismatched_nights",
			stay: &schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-13", Nights: 2},
		},
		{
			name: "negative_nights",
			stay: &schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-13", Nights: -1},
		},
		{
			name: "invalid_timezone",
			stay: &schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-12", Timezone: "Mars/Olympus_Mons"},
		},
		{
			name: "invalid_check_in_date_format",
			stay: &schema.StayPeriod{CheckIn: "10/10/2026", CheckOut: "2026-10-12"},
		},
		{
			name: "invalid_check_in_time",
			stay: &schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-12", CheckInTime: "25:00"},
		},
	}
	for _, tc := range invalidStays {
		t.Run("invalid_stay_"+tc.name, func(t *testing.T) {
			err := schema.ValidateStayPeriod(tc.stay)
			if !errors.Is(err, schema.ErrInvalidStayDates) {
				t.Fatalf("ValidateStayPeriod(%s) = %v, want ErrInvalidStayDates", tc.name, err)
			}
		})
	}

	invalidOccupancies := []struct {
		name string
		occ  *schema.GuestOccupancy
	}{
		{name: "zero_adults", occ: &schema.GuestOccupancy{Adults: 0}},
		{name: "negative_adults", occ: &schema.GuestOccupancy{Adults: -2}},
		{name: "negative_children", occ: &schema.GuestOccupancy{Adults: 2, Children: -1}},
		{name: "negative_rooms", occ: &schema.GuestOccupancy{Adults: 2, Rooms: -1}},
		{name: "negative_child_age", occ: &schema.GuestOccupancy{Adults: 2, Children: 1, ChildrenAges: []int64{-1}}},
		{name: "child_age_over_17", occ: &schema.GuestOccupancy{Adults: 2, Children: 1, ChildrenAges: []int64{18}}},
		{name: "children_ages_count_mismatch", occ: &schema.GuestOccupancy{Adults: 2, Children: 2, ChildrenAges: []int64{5}}},
	}
	for _, tc := range invalidOccupancies {
		t.Run("invalid_occ_"+tc.name, func(t *testing.T) {
			err := schema.ValidateGuestOccupancy(tc.occ)
			if !errors.Is(err, schema.ErrInvalidOccupancy) {
				t.Fatalf("ValidateGuestOccupancy(%s) = %v, want ErrInvalidOccupancy", tc.name, err)
			}
		})
	}
}

func TestLodgingBookingURLAndRateBreakdownValidation(t *testing.T) {
	validBooking := &schema.LodgingBooking{
		Stay: schema.StayPeriod{
			CheckIn:  "2026-10-10",
			CheckOut: "2026-10-12",
			Nights:   2,
		},
		Occupancy: schema.GuestOccupancy{Adults: 2, Children: 1, ChildrenAges: []int64{6}, Rooms: 1},
		Property: &schema.LodgingProperty{
			ID:          "prop_1",
			Name:        "Harbor Inn",
			PropertyURL: "https://inn.example.com/harbor",
		},
		RateBreakdown: &schema.RateBreakdown{
			Currency: "USD",
			NightlyRates: []schema.LodgingNightlyRate{
				{Date: "2026-10-10", Amount: 20000},
				{Date: "2026-10-11", Amount: 22000},
			},
			RoomSubtotal: 42000,
			TaxesAmount:  5040,
			FeesAmount:   3500,
			TotalAmount:  50540,
			Fees: []schema.LodgingFee{
				{Type: "occupancy_tax", Amount: 5040, Currency: "USD", CollectedAt: "booking"},
				{Type: "resort_fee", Amount: 3500, Currency: "USD", CollectedAt: "property"},
			},
		},
		AppliesTo: "$.line_items[0]",
	}
	if err := schema.ValidateLodgingBooking(validBooking); err != nil {
		t.Fatalf("ValidateLodgingBooking(valid) unexpected error: %v", err)
	}

	// Reject insecure http:// and userinfo in PropertyURL.
	badHTTP := *validBooking
	propHTTP := *validBooking.Property
	propHTTP.PropertyURL = "http://inn.example.com/harbor"
	badHTTP.Property = &propHTTP
	if err := schema.ValidateLodgingBooking(&badHTTP); !errors.Is(err, schema.ErrInvalidPolicyURL) {
		t.Fatalf("expected ErrInvalidPolicyURL for http property_url, got %v", err)
	}

	badUserinfo := *validBooking
	propUI := *validBooking.Property
	propUI.PropertyURL = "https://user:secret@inn.example.com/harbor"
	badUserinfo.Property = &propUI
	if err := schema.ValidateLodgingBooking(&badUserinfo); !errors.Is(err, schema.ErrInvalidPolicyURL) {
		t.Fatalf("expected ErrInvalidPolicyURL for userinfo property_url, got %v", err)
	}

	// Reject negative fee amount.
	badFee := *validBooking
	rb := *validBooking.RateBreakdown
	rb.Fees = []schema.LodgingFee{{Type: "cleaning_fee", Amount: -500}}
	badFee.RateBreakdown = &rb
	if err := schema.ValidateLodgingBooking(&badFee); !errors.Is(err, schema.ErrInvalidLodgingAmount) {
		t.Fatalf("expected ErrInvalidLodgingAmount for negative fee, got %v", err)
	}

	// Reject nightly rate outside stay range.
	badNightDate := *validBooking
	rbDate := *validBooking.RateBreakdown
	rbDate.NightlyRates = []schema.LodgingNightlyRate{
		{Date: "2026-10-10", Amount: 20000},
		{Date: "2026-10-12", Amount: 22000}, // check_out day is exclusive
	}
	badNightDate.RateBreakdown = &rbDate
	if err := schema.ValidateLodgingBooking(&badNightDate); !errors.Is(err, schema.ErrInvalidStayDates) {
		t.Fatalf("expected ErrInvalidStayDates for nightly rate on check_out date, got %v", err)
	}
}

func TestCancellationPolicyTriStateAndTimezoneDeadlines(t *testing.T) {
	// Boolean JSON values must NEVER collapse into Refundability.
	var fromBool schema.LodgingCancellationPolicy
	if err := json.Unmarshal([]byte(`{"refundability": false}`), &fromBool); err == nil {
		t.Fatal("expected unmarshaling boolean refundability=false into LodgingCancellationPolicy to fail")
	}
	if err := json.Unmarshal([]byte(`{"refundability": true}`), &fromBool); err == nil {
		t.Fatal("expected unmarshaling boolean refundability=true into LodgingCancellationPolicy to fail")
	}

	// Empty/missing and unrecognized strings must fail strictly with ErrInvalidRefundability.
	for _, badVal := range []schema.Refundability{"", "unknown", "flexible", "true", "false"} {
		err := schema.ValidateCancellationPolicy(&schema.LodgingCancellationPolicy{
			Refundability: badVal,
		}, nil)
		if !errors.Is(err, schema.ErrInvalidRefundability) {
			t.Fatalf("ValidateCancellationPolicy(refundability=%q) = %v, want ErrInvalidRefundability", badVal, err)
		}
	}

	// Valid tri-state values with monotonic deadlines.
	stayNY := &schema.StayPeriod{
		CheckIn:     "2026-10-10",
		CheckOut:    "2026-10-13",
		CheckInTime: "15:00",
		Timezone:    "America/New_York",
	}

	validRefundable := &schema.LodgingCancellationPolicy{
		Presentation:          schema.MessagePresentationDisclosure,
		AppliesTo:             "$.line_items[0]",
		Refundability:         schema.RefundabilityRefundable,
		FreeCancellationUntil: "2026-10-08T15:00:00-04:00",
		Currency:              "USD",
		PolicyURL:             "https://hotel.example.com/cancellation",
		Penalties: []schema.CancellationPenaltyRule{
			{Deadline: "2026-10-08T15:00:00-04:00", PenaltyNights: int64Ptr(1), PenaltyAmount: int64Ptr(25000)},
			{Deadline: "2026-10-10T14:59:00-04:00", PenaltyPercentageBps: int64Ptr(10000)},
			{Deadline: "2026-10-10T23:59:00-04:00", NoShow: true, PenaltyPercentageBps: int64Ptr(10000)},
		},
	}
	if err := schema.ValidateCancellationPolicy(validRefundable, stayNY); err != nil {
		t.Fatalf("ValidateCancellationPolicy(valid NY refundable) unexpected error: %v", err)
	}

	// Deadline 1 minute after NY 15:00 check-in (19:01Z) must fail when !NoShow.
	afterCheckInNY := &schema.LodgingCancellationPolicy{
		Refundability: schema.RefundabilityPartiallyRefundable,
		Penalties: []schema.CancellationPenaltyRule{
			{Deadline: "2026-10-10T15:01:00-04:00", PenaltyAmount: int64Ptr(10000)},
		},
	}
	if err := schema.ValidateCancellationPolicy(afterCheckInNY, stayNY); !errors.Is(err, schema.ErrInvalidCancellationPenalty) {
		t.Fatalf("expected deadline after NY check-in time to fail with ErrInvalidCancellationPenalty, got %v", err)
	}

	// Timezone-offset check without StayPeriod.Timezone:
	// 2026-10-09T23:00:00-05:00 is 2026-10-10T04:00:00Z in UTC, which is BEFORE
	// 2026-10-10 local check-in and MUST be accepted (no naive UTC midnight bug).
	stayNoTZ := &schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-12"}
	westOffsetBefore := &schema.LodgingCancellationPolicy{
		Refundability:         schema.RefundabilityRefundable,
		FreeCancellationUntil: "2026-10-09T23:00:00-05:00",
	}
	if err := schema.ValidateCancellationPolicy(westOffsetBefore, stayNoTZ); err != nil {
		t.Fatalf("expected 2026-10-09T23:00:00-05:00 before 2026-10-10 check-in to pass, got %v", err)
	}

	// 2026-10-11T01:00:00+09:00 is 2026-10-10T16:00:00Z in UTC, which is AFTER
	// 2026-10-10 local check-in in +09:00 and MUST be rejected.
	eastOffsetAfter := &schema.LodgingCancellationPolicy{
		Refundability: schema.RefundabilityPartiallyRefundable,
		Penalties: []schema.CancellationPenaltyRule{
			{Deadline: "2026-10-11T01:00:00+09:00", PenaltyAmount: int64Ptr(5000)},
		},
	}
	if err := schema.ValidateCancellationPolicy(eastOffsetAfter, stayNoTZ); !errors.Is(err, schema.ErrInvalidCancellationPenalty) {
		t.Fatalf("expected 2026-10-11T01:00:00+09:00 after 2026-10-10 check-in to fail, got %v", err)
	}

	// Out-of-order penalty deadlines must fail.
	outOfOrder := &schema.LodgingCancellationPolicy{
		Refundability: schema.RefundabilityPartiallyRefundable,
		Penalties: []schema.CancellationPenaltyRule{
			{Deadline: "2026-10-09T12:00:00Z", PenaltyAmount: int64Ptr(10000)},
			{Deadline: "2026-10-08T12:00:00Z", PenaltyAmount: int64Ptr(20000)},
		},
	}
	if err := schema.ValidateCancellationPolicy(outOfOrder, stayNoTZ); !errors.Is(err, schema.ErrInvalidCancellationPenalty) {
		t.Fatalf("expected out-of-order penalty deadlines to fail, got %v", err)
	}

	// Duplicate identical penalty deadlines must also fail strict monotonicity.
	duplicateDeadline := &schema.LodgingCancellationPolicy{
		Refundability: schema.RefundabilityPartiallyRefundable,
		Penalties: []schema.CancellationPenaltyRule{
			{Deadline: "2026-10-08T12:00:00Z", PenaltyAmount: int64Ptr(10000)},
			{Deadline: "2026-10-08T12:00:00Z", PenaltyAmount: int64Ptr(20000)},
		},
	}
	if err := schema.ValidateCancellationPolicy(duplicateDeadline, stayNoTZ); !errors.Is(err, schema.ErrInvalidCancellationPenalty) {
		t.Fatalf("expected duplicate penalty deadlines to fail, got %v", err)
	}

	// non_refundable must not set free_cancellation_until.
	contradictory := &schema.LodgingCancellationPolicy{
		Refundability:         schema.RefundabilityNonRefundable,
		FreeCancellationUntil: "2026-10-08T12:00:00Z",
	}
	if err := schema.ValidateCancellationPolicy(contradictory, stayNoTZ); !errors.Is(err, schema.ErrInvalidCancellationPenalty) {
		t.Fatalf("expected contradictory free_cancellation_until on non_refundable policy to fail, got %v", err)
	}

	// Negative minor-unit penalty amount and non-HTTPS policy URL must fail.
	negPenalty := &schema.LodgingCancellationPolicy{
		Refundability: schema.RefundabilityPartiallyRefundable,
		Penalties:     []schema.CancellationPenaltyRule{{PenaltyAmount: int64Ptr(-1)}},
	}
	if err := schema.ValidateCancellationPolicy(negPenalty, nil); !errors.Is(err, schema.ErrInvalidLodgingAmount) {
		t.Fatalf("expected ErrInvalidLodgingAmount for negative penalty_amount, got %v", err)
	}

	insecurePolicyURL := &schema.LodgingCancellationPolicy{
		Refundability: schema.RefundabilityNonRefundable,
		PolicyURL:     "http://hotel.example.com/terms",
	}
	if err := schema.ValidateCancellationPolicy(insecurePolicyURL, nil); !errors.Is(err, schema.ErrInvalidPolicyURL) {
		t.Fatalf("expected ErrInvalidPolicyURL for http policy_url, got %v", err)
	}
}

func TestExtractDisclosuresAndDisclosureIndex(t *testing.T) {
	// Verify schema-generated SchemaPresentation and DisclosureIndex.
	if got := (schema.LodgingCancellationPolicy{}).SchemaPresentation(); got != schema.MessagePresentationDisclosure {
		t.Fatalf("SchemaPresentation() = %q, want %q", got, schema.MessagePresentationDisclosure)
	}
	if !schema.RequiresDisclosure(schema.LodgingCancellationExtensionID) {
		t.Fatalf("RequiresDisclosure(%q) = false, want true", schema.LodgingCancellationExtensionID)
	}
	idx := schema.DisclosureIndex()
	if len(idx) == 0 || idx[0].ExtensionID != schema.LodgingCancellationExtensionID {
		t.Fatalf("DisclosureIndex() = %+v, want %s entry", idx, schema.LodgingCancellationExtensionID)
	}

	checkout := &schema.Checkout{
		ID:       "chk_split_rooms",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{ID: "li_room_flex", Item: schema.ItemRef{ID: "king_flex", Title: "Flexible King", Price: 30000}, Quantity: 1, Totals: []schema.Total{{Type: "subtotal", Amount: 30000}}},
			{ID: "li_room_prepaid", Item: schema.ItemRef{ID: "queen_prepaid", Title: "Prepaid Queen", Price: 20000}, Quantity: 1, Totals: []schema.Total{{Type: "subtotal", Amount: 20000}}},
		},
		Totals: []schema.Total{{Type: "total", Amount: 50000}},
		Messages: []schema.CheckoutMessage{
			{
				Type:         "info",
				Code:         "resort_fee_disclosure",
				Presentation: schema.MessagePresentationDisclosure,
				Message:      "$35/night destination fee collected at property.",
				Path:         "$.line_items[0]",
			},
			{
				Type:         "info",
				Code:         "inline_tip",
				Presentation: schema.MessagePresentationInline,
				Message:      "Check-in starts at 3 PM.",
			},
		},
	}

	policies := []schema.LodgingCancellationPolicy{
		{
			Presentation:          schema.MessagePresentationDisclosure,
			AppliesTo:             "$.line_items[0]",
			Refundability:         schema.RefundabilityRefundable,
			FreeCancellationUntil: "2026-10-08T15:00:00-04:00",
			Currency:              "USD",
			Penalties: []schema.CancellationPenaltyRule{
				{Deadline: "2026-10-08T15:00:00-04:00", PenaltyAmount: int64Ptr(15000)},
			},
			PolicyURL: "https://hotel.example.com/flex-terms",
		},
		{
			Presentation:  schema.MessagePresentationDisclosure,
			AppliesTo:     "$.line_items[1]",
			Refundability: schema.RefundabilityNonRefundable,
			Penalties: []schema.CancellationPenaltyRule{
				{PenaltyPercentageBps: int64Ptr(10000), NoShow: true},
			},
			Summary: "Prepaid rate is strictly non-refundable.",
		},
	}
	if err := checkout.SetLodgingCancellationPolicies(policies); err != nil {
		t.Fatalf("SetLodgingCancellationPolicies: %v", err)
	}
	if err := schema.ValidateCheckoutLodging(checkout); err != nil {
		t.Fatalf("ValidateCheckoutLodging: %v", err)
	}

	disclosures, err := schema.ExtractDisclosures(checkout)
	if err != nil {
		t.Fatalf("ExtractDisclosures: %v", err)
	}
	// Expect 1 disclosure message + 2 per-line-item cancellation policies (inline message excluded).
	if len(disclosures) != 3 {
		t.Fatalf("len(disclosures) = %d, want 3: %+v", len(disclosures), disclosures)
	}

	if disclosures[0].Source != "messages" || disclosures[0].LineItemID != "li_room_flex" || disclosures[0].AppliesTo != "$.line_items[0]" {
		t.Fatalf("unexpected message disclosure: %+v", disclosures[0])
	}
	if disclosures[1].Source != schema.LodgingCancellationExtensionID ||
		disclosures[1].AppliesTo != "$.line_items[0]" ||
		disclosures[1].LineItemID != "li_room_flex" ||
		disclosures[1].Cancellation == nil ||
		disclosures[1].Cancellation.Refundability != schema.RefundabilityRefundable {
		t.Fatalf("unexpected first cancellation disclosure: %+v", disclosures[1])
	}
	if !strings.Contains(disclosures[1].Summary, "15000 USD") {
		t.Fatalf("expected auto-formatted minor-unit penalty in summary, got %q", disclosures[1].Summary)
	}
	if disclosures[2].Source != schema.LodgingCancellationExtensionID ||
		disclosures[2].AppliesTo != "$.line_items[1]" ||
		disclosures[2].LineItemID != "li_room_prepaid" ||
		disclosures[2].Cancellation == nil ||
		disclosures[2].Cancellation.Refundability != schema.RefundabilityNonRefundable {
		t.Fatalf("unexpected second cancellation disclosure: %+v", disclosures[2])
	}

	// Per-LineItem attached cancellation policy defaults AppliesTo to $.line_items[i].
	perItemCheckout := &schema.Checkout{
		ID:       "chk_per_item",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{
			{
				ID:       "li_suite",
				Item:     schema.ItemRef{ID: "suite_1", Title: "Ocean Suite", Price: 80000},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "subtotal", Amount: 80000}},
				Extensions: map[string]json.RawMessage{
					schema.LodgingCancellationExtensionID: json.RawMessage(`{"refundability":"partially_refundable","penalties":[{"penalty_percentage_bps":5000}]}`),
				},
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 80000}},
	}
	liDisclosures, err := schema.ExtractDisclosures(perItemCheckout)
	if err != nil {
		t.Fatalf("ExtractDisclosures(per-item): %v", err)
	}
	if len(liDisclosures) != 1 || liDisclosures[0].AppliesTo != "$.line_items[0]" || liDisclosures[0].LineItemID != "li_suite" {
		t.Fatalf("unexpected per-item disclosure: %+v", liDisclosures)
	}
}

func TestLodgingCheckoutExtensionHelpersPreserveWireJSON(t *testing.T) {
	rawWire := []byte(`{"id":"chk_wire_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[],"com.hotel.custom":{"raw":  12345}}`)
	var chk schema.Checkout
	if err := json.Unmarshal(rawWire, &chk); err != nil {
		t.Fatalf("Unmarshal checkout: %v", err)
	}

	booking := &schema.LodgingBooking{
		Stay:      schema.StayPeriod{CheckIn: "2026-10-10", CheckOut: "2026-10-12", Nights: 2},
		Occupancy: schema.GuestOccupancy{Adults: 2, Rooms: 1},
	}
	if err := chk.SetLodgingBooking(booking); err != nil {
		t.Fatalf("SetLodgingBooking: %v", err)
	}
	policy := &schema.LodgingCancellationPolicy{
		Presentation:  schema.MessagePresentationDisclosure,
		Refundability: schema.RefundabilityRefundable,
	}
	if err := chk.SetLodgingCancellationPolicy(policy); err != nil {
		t.Fatalf("SetLodgingCancellationPolicy: %v", err)
	}

	// Untouched custom vendor field must remain byte-for-byte intact in WireJSON().
	wireAfter := chk.WireJSON()
	if !bytes.Contains(wireAfter, []byte(`"com.hotel.custom":{"raw":  12345}`)) {
		t.Fatalf("SetLodging* altered untouched wireJSON bytes: %s", wireAfter)
	}
	if !bytes.Contains(wireAfter, []byte(schema.LodgingBookingExtensionID)) || !bytes.Contains(wireAfter, []byte(schema.LodgingCancellationExtensionID)) {
		t.Fatalf("SetLodging* did not splice lodging extensions into wireJSON: %s", wireAfter)
	}

	// Reading back must not mutate WireJSON().
	gotBooking, ok, err := chk.LodgingBooking()
	if err != nil || !ok || gotBooking.Stay.CheckIn != "2026-10-10" {
		t.Fatalf("LodgingBooking() = %+v, %v, %v", gotBooking, ok, err)
	}
	gotPolicy, ok, err := chk.LodgingCancellationPolicy()
	if err != nil || !ok || gotPolicy.Refundability != schema.RefundabilityRefundable {
		t.Fatalf("LodgingCancellationPolicy() = %+v, %v, %v", gotPolicy, ok, err)
	}
	if !bytes.Equal(chk.WireJSON(), wireAfter) {
		t.Fatal("reading lodging extensions unexpectedly mutated WireJSON()")
	}
}
