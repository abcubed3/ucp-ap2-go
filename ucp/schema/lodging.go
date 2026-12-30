//go:build ucpdraft

package schema

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// Standard UCP Draft Lodging vertical service and capability identifiers.
const (
	ServiceLodgingID               = "dev.ucp.lodging"
	CapabilityLodgingID            = "dev.ucp.lodging"
	LodgingBookingExtensionID      = "dev.ucp.lodging.booking"
	LodgingCancellationExtensionID = "dev.ucp.lodging.policy.cancellation"
)

// EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// Sentinel errors returned by lodging booking and cancellation policy validation.
var (
	ErrInvalidStayDates           = errors.New("schema: invalid lodging stay dates")
	ErrInvalidOccupancy           = errors.New("schema: invalid lodging guest occupancy")
	ErrInvalidRefundability       = errors.New("schema: invalid or missing refundability")
	ErrInvalidCancellationPenalty = errors.New("schema: invalid cancellation penalty rule")
	ErrInvalidPolicyURL           = errors.New("schema: invalid lodging policy URL")
	ErrInvalidLodgingAmount       = errors.New("schema: invalid lodging minor-unit amount")
)

// DisclosureExtensionInfo is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DisclosureExtensionInfo describes a UCP extension whose schema declares
// pre-checkout disclosure presentation semantics (x-ucp-presentation: "disclosure").
type DisclosureExtensionInfo struct {
	ExtensionID  string
	SchemaName   string
	Presentation string
}

var disclosureIndexEntries = []DisclosureExtensionInfo{
	{
		ExtensionID:  LodgingCancellationExtensionID,
		SchemaName:   "LodgingCancellationPolicy",
		Presentation: LodgingCancellationPolicy{}.SchemaPresentation(),
	},
}

// DisclosureIndex is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DisclosureIndex returns a copy of the registered UCP extensions whose schemas
// require pre-checkout buyer/agent disclosure (presentation: "disclosure").
func DisclosureIndex() []DisclosureExtensionInfo {
	return slices.Clone(disclosureIndexEntries)
}

// RequiresDisclosure is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// RequiresDisclosure reports whether extensionID is registered in
// [DisclosureIndex] with presentation "disclosure".
func RequiresDisclosure(extensionID string) bool {
	for _, entry := range disclosureIndexEntries {
		if entry.ExtensionID == extensionID && entry.Presentation == MessagePresentationDisclosure {
			return true
		}
	}
	return false
}

// CheckoutDisclosure is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// CheckoutDisclosure represents a pre-checkout disclosure extracted from a
// [Checkout], sourced either from Checkout.Messages (presentation="disclosure")
// or from disclosure-annotated extensions (such as dev.ucp.lodging.policy.cancellation).
type CheckoutDisclosure struct {
	Source       string                     `json:"source"`
	Presentation string                     `json:"presentation"`
	AppliesTo    string                     `json:"applies_to,omitzero"`
	LineItemID   string                     `json:"line_item_id,omitzero"`
	Code         string                     `json:"code,omitzero"`
	Summary      string                     `json:"summary,omitzero"`
	PolicyURL    string                     `json:"policy_url,omitzero"`
	Cancellation *LodgingCancellationPolicy `json:"cancellation,omitzero"`
	Raw          json.RawMessage            `json:"raw,omitzero"`
}

// LodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingBooking returns the typed dev.ucp.lodging.booking extension block
// attached to c without modifying c.WireJSON().
func (c *Checkout) LodgingBooking() (*LodgingBooking, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return decodeLodgingBooking(c.Extensions)
}

// SetLodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingBooking attaches or removes the typed dev.ucp.lodging.booking
// extension on c. When c already has recorded wireJSON, the top-level
// extension key is spliced via [SpliceTopLevelFields] so untouched wire bytes
// are preserved byte-for-byte.
func (c *Checkout) SetLodgingBooking(booking *LodgingBooking) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	if err := EncodeExtension(&c.Extensions, LodgingBookingExtensionID, booking); err != nil {
		return err
	}
	return spliceCheckoutWireExtension(c, LodgingBookingExtensionID, c.Extensions[LodgingBookingExtensionID], booking == nil)
}

// LodgingCancellationPolicy is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingCancellationPolicy returns the single typed dev.ucp.lodging.policy.cancellation
// extension attached to c. If multiple policies are attached (e.g., per-room
// array or multiple line-item policies), it returns an error directing callers
// to [Checkout.LodgingCancellationPolicies].
func (c *Checkout) LodgingCancellationPolicy() (*LodgingCancellationPolicy, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	policies, ok, err := c.LodgingCancellationPolicies()
	if err != nil || !ok {
		return nil, ok, err
	}
	if len(policies) > 1 {
		return nil, true, fmt.Errorf("%s: found %d policies; use LodgingCancellationPolicies", LodgingCancellationExtensionID, len(policies))
	}
	cp := policies[0]
	return &cp, true, nil
}

// LodgingCancellationPolicies is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingCancellationPolicies returns all typed dev.ucp.lodging.policy.cancellation
// policies attached to c, reading both Checkout.Extensions (single object or
// JSON array) and per-LineItem extensions (defaulting AppliesTo to
// "$.line_items[i]" when omitted) without modifying c.WireJSON().
func (c *Checkout) LodgingCancellationPolicies() ([]LodgingCancellationPolicy, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	var out []LodgingCancellationPolicy
	topPolicies, hasTop, err := decodeLodgingCancellationPolicies(c.Extensions)
	if err != nil {
		return nil, hasTop, err
	}
	out = append(out, topPolicies...)

	for i := range c.LineItems {
		liPolicies, hasLI, liErr := decodeLodgingCancellationPolicies(c.LineItems[i].Extensions)
		if liErr != nil {
			return nil, true, fmt.Errorf("line_items[%d]: %w", i, liErr)
		}
		if !hasLI {
			continue
		}
		defaultTarget := fmt.Sprintf("$.line_items[%d]", i)
		for j := range liPolicies {
			if liPolicies[j].AppliesTo == "" {
				liPolicies[j].AppliesTo = defaultTarget
			}
			out = append(out, liPolicies[j])
		}
	}
	if len(out) == 0 {
		return nil, false, nil
	}
	return out, true, nil
}

// SetLodgingCancellationPolicy is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingCancellationPolicy attaches or removes a single
// dev.ucp.lodging.policy.cancellation policy on c while preserving untouched
// bytes in c.WireJSON() when present.
func (c *Checkout) SetLodgingCancellationPolicy(policy *LodgingCancellationPolicy) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	if err := EncodeExtension(&c.Extensions, LodgingCancellationExtensionID, policy); err != nil {
		return err
	}
	return spliceCheckoutWireExtension(c, LodgingCancellationExtensionID, c.Extensions[LodgingCancellationExtensionID], policy == nil)
}

// SetLodgingCancellationPolicies is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingCancellationPolicies attaches or removes a list of per-room /
// per-line-item dev.ucp.lodging.policy.cancellation policies on c while
// preserving untouched bytes in c.WireJSON() when present.
func (c *Checkout) SetLodgingCancellationPolicies(policies []LodgingCancellationPolicy) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	if len(policies) == 0 {
		return c.SetLodgingCancellationPolicy(nil)
	}
	if len(policies) == 1 {
		p := policies[0]
		return c.SetLodgingCancellationPolicy(&p)
	}
	if err := EncodeExtension(&c.Extensions, LodgingCancellationExtensionID, policies); err != nil {
		return err
	}
	return spliceCheckoutWireExtension(c, LodgingCancellationExtensionID, c.Extensions[LodgingCancellationExtensionID], false)
}

// LodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingBooking returns the typed dev.ucp.lodging.booking extension on r.
func (r *CreateCheckoutRequest) LodgingBooking() (*LodgingBooking, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeLodgingBooking(r.Extensions)
}

// SetLodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingBooking attaches or removes dev.ucp.lodging.booking on r.
func (r *CreateCheckoutRequest) SetLodgingBooking(booking *LodgingBooking) error {
	if r == nil {
		return errors.New("schema: nil create checkout request")
	}
	return EncodeExtension(&r.Extensions, LodgingBookingExtensionID, booking)
}

// LodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingBooking returns the typed dev.ucp.lodging.booking extension on r.
func (r *UpdateCheckoutRequest) LodgingBooking() (*LodgingBooking, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeLodgingBooking(r.Extensions)
}

// SetLodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingBooking attaches or removes dev.ucp.lodging.booking on r.
func (r *UpdateCheckoutRequest) SetLodgingBooking(booking *LodgingBooking) error {
	if r == nil {
		return errors.New("schema: nil update checkout request")
	}
	return EncodeExtension(&r.Extensions, LodgingBookingExtensionID, booking)
}

// LodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingBooking returns the typed dev.ucp.lodging.booking extension on o.
func (o *Order) LodgingBooking() (*LodgingBooking, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return decodeLodgingBooking(o.Extensions)
}

// SetLodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingBooking attaches or removes dev.ucp.lodging.booking on o.
func (o *Order) SetLodgingBooking(booking *LodgingBooking) error {
	if o == nil {
		return errors.New("schema: nil order")
	}
	return EncodeExtension(&o.Extensions, LodgingBookingExtensionID, booking)
}

// LodgingCancellationPolicies is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// LodgingCancellationPolicies returns all dev.ucp.lodging.policy.cancellation
// policies attached to o.
func (o *Order) LodgingCancellationPolicies() ([]LodgingCancellationPolicy, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return decodeLodgingCancellationPolicies(o.Extensions)
}

// SetLodgingCancellationPolicy is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingCancellationPolicy attaches or removes a single
// dev.ucp.lodging.policy.cancellation policy on o.
func (o *Order) SetLodgingCancellationPolicy(policy *LodgingCancellationPolicy) error {
	if o == nil {
		return errors.New("schema: nil order")
	}
	return EncodeExtension(&o.Extensions, LodgingCancellationExtensionID, policy)
}

// SetLodgingCancellationPolicies is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetLodgingCancellationPolicies attaches or removes a list of
// dev.ucp.lodging.policy.cancellation policies on o.
func (o *Order) SetLodgingCancellationPolicies(policies []LodgingCancellationPolicy) error {
	if o == nil {
		return errors.New("schema: nil order")
	}
	if len(policies) == 0 {
		return o.SetLodgingCancellationPolicy(nil)
	}
	if len(policies) == 1 {
		p := policies[0]
		return o.SetLodgingCancellationPolicy(&p)
	}
	return EncodeExtension(&o.Extensions, LodgingCancellationExtensionID, policies)
}

func spliceCheckoutWireExtension(c *Checkout, key string, val json.RawMessage, remove bool) error {
	if len(c.wireJSON) == 0 {
		return nil
	}
	var updated []byte
	var err error
	if remove {
		updated, err = SpliceTopLevelFields(c.wireJSON, nil, key)
	} else {
		updated, err = SpliceTopLevelFields(c.wireJSON, map[string]json.RawMessage{key: val})
	}
	if err != nil {
		return err
	}
	c.SetWireJSON(updated)
	return nil
}

func decodeLodgingBooking(ext map[string]json.RawMessage) (*LodgingBooking, bool, error) {
	var booking LodgingBooking
	ok, err := DecodeExtension(ext, LodgingBookingExtensionID, &booking)
	if !ok || err != nil {
		return nil, ok, err
	}
	return &booking, true, nil
}

func decodeLodgingCancellationPolicies(ext map[string]json.RawMessage) ([]LodgingCancellationPolicy, bool, error) {
	raw, ok := ext[LodgingCancellationExtensionID]
	if !ok {
		return nil, false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false, nil
	}
	switch trimmed[0] {
	case '{':
		var p LodgingCancellationPolicy
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, true, fmt.Errorf("decoding extension %q: %w", LodgingCancellationExtensionID, err)
		}
		return []LodgingCancellationPolicy{p}, true, nil
	case '[':
		var list []LodgingCancellationPolicy
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, true, fmt.Errorf("decoding extension %q: %w", LodgingCancellationExtensionID, err)
		}
		if len(list) == 0 {
			return nil, true, fmt.Errorf("%s: cancellation policy array must not be empty", LodgingCancellationExtensionID)
		}
		return list, true, nil
	default:
		return nil, true, fmt.Errorf("%s: expected JSON object or array", LodgingCancellationExtensionID)
	}
}

// ValidateStayPeriod is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateStayPeriod enforces calendar stay date ordering (check_out > check_in),
// optional night count consistency (DST-safe), local time formatting, and IANA
// timezone validity.
func ValidateStayPeriod(stay *StayPeriod) error {
	if stay == nil {
		return fmt.Errorf("%w: nil stay period", ErrInvalidStayDates)
	}
	if err := stay.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStayDates, err)
	}
	checkIn, err := parseCalendarDate(stay.CheckIn)
	if err != nil {
		return fmt.Errorf("%w: check_in: %w", ErrInvalidStayDates, err)
	}
	checkOut, err := parseCalendarDate(stay.CheckOut)
	if err != nil {
		return fmt.Errorf("%w: check_out: %w", ErrInvalidStayDates, err)
	}
	if !checkOut.After(checkIn) {
		return fmt.Errorf("%w: check_out (%s) must be after check_in (%s)", ErrInvalidStayDates, stay.CheckOut, stay.CheckIn)
	}
	expectedNights := (checkOut.Unix() - checkIn.Unix()) / 86400
	if stay.Nights < 0 {
		return fmt.Errorf("%w: nights must be positive", ErrInvalidStayDates)
	}
	if stay.Nights > 0 && stay.Nights != expectedNights {
		return fmt.Errorf("%w: nights (%d) does not match check_in..check_out span (%d)", ErrInvalidStayDates, stay.Nights, expectedNights)
	}
	if stay.Timezone != "" {
		if _, err := time.LoadLocation(stay.Timezone); err != nil {
			return fmt.Errorf("%w: invalid timezone %q: %w", ErrInvalidStayDates, stay.Timezone, err)
		}
	}
	return nil
}

// ValidateGuestOccupancy is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateGuestOccupancy enforces positive adult count, non-negative child and
// room counts, bounded child ages (0..17), and consistency between children
// count and children_ages length when both are supplied.
func ValidateGuestOccupancy(occ *GuestOccupancy) error {
	if occ == nil {
		return fmt.Errorf("%w: nil guest occupancy", ErrInvalidOccupancy)
	}
	if err := occ.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidOccupancy, err)
	}
	if occ.Adults < 1 {
		return fmt.Errorf("%w: adults must be >= 1", ErrInvalidOccupancy)
	}
	if occ.Children < 0 {
		return fmt.Errorf("%w: children must be >= 0", ErrInvalidOccupancy)
	}
	if occ.Rooms < 0 {
		return fmt.Errorf("%w: rooms must be >= 1", ErrInvalidOccupancy)
	}
	if occ.Children == 0 && len(occ.ChildrenAges) > 0 {
		return fmt.Errorf("%w: children_ages provided when children is 0", ErrInvalidOccupancy)
	}
	if occ.Children > 0 && len(occ.ChildrenAges) > 0 && int64(len(occ.ChildrenAges)) != occ.Children {
		return fmt.Errorf("%w: children_ages length (%d) does not match children (%d)", ErrInvalidOccupancy, len(occ.ChildrenAges), occ.Children)
	}
	return nil
}

// ValidateLodgingBooking is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateLodgingBooking validates stay dates, occupancy, property URLs (HTTPS
// without userinfo), and minor-unit integer rate/fee breakdowns.
func ValidateLodgingBooking(booking *LodgingBooking) error {
	if booking == nil {
		return fmt.Errorf("%w: nil lodging booking", ErrInvalidStayDates)
	}
	if err := ValidateStayPeriod(&booking.Stay); err != nil {
		return err
	}
	if err := ValidateGuestOccupancy(&booking.Occupancy); err != nil {
		return err
	}
	if booking.RateBreakdown != nil {
		if err := validateRateBreakdown(booking.RateBreakdown, &booking.Stay); err != nil {
			return err
		}
	}
	if booking.Property != nil {
		if booking.Property.Timezone != "" {
			if _, err := time.LoadLocation(booking.Property.Timezone); err != nil {
				return fmt.Errorf("%w: property timezone %q: %w", ErrInvalidStayDates, booking.Property.Timezone, err)
			}
		}
		if booking.Property.PropertyURL != "" {
			if err := validateSafeLodgingHTTPSURL("property.property_url", booking.Property.PropertyURL); err != nil {
				return err
			}
		}
		for i, link := range booking.Property.Links {
			if err := validateSafeLodgingHTTPSURL(fmt.Sprintf("property.links[%d].url", i), link.URL); err != nil {
				return err
			}
		}
	}
	if err := booking.Validate(); err != nil {
		return err
	}
	return nil
}

func validateRateBreakdown(rb *RateBreakdown, stay *StayPeriod) error {
	if rb.NightlyRate < 0 || rb.RoomSubtotal < 0 || rb.TaxesAmount < 0 || rb.FeesAmount < 0 || rb.TotalAmount < 0 {
		return fmt.Errorf("%w: rate breakdown amounts must be non-negative", ErrInvalidLodgingAmount)
	}
	for i, fee := range rb.Fees {
		if fee.Amount < 0 {
			return fmt.Errorf("%w: fees[%d].amount must be non-negative", ErrInvalidLodgingAmount, i)
		}
	}
	if len(rb.NightlyRates) > 0 {
		var checkIn, checkOut time.Time
		hasStay := false
		if stay != nil && stay.CheckIn != "" && stay.CheckOut != "" {
			var err1, err2 error
			checkIn, err1 = parseCalendarDate(stay.CheckIn)
			checkOut, err2 = parseCalendarDate(stay.CheckOut)
			hasStay = err1 == nil && err2 == nil
		}
		var prevDate time.Time
		for i, nr := range rb.NightlyRates {
			if nr.Amount < 0 {
				return fmt.Errorf("%w: nightly_rates[%d].amount must be non-negative", ErrInvalidLodgingAmount, i)
			}
			d, err := parseCalendarDate(nr.Date)
			if err != nil {
				return fmt.Errorf("%w: nightly_rates[%d].date: %w", ErrInvalidStayDates, i, err)
			}
			if i > 0 && !d.After(prevDate) {
				return fmt.Errorf("%w: nightly_rates[%d].date (%s) must be strictly after previous date", ErrInvalidStayDates, i, nr.Date)
			}
			if hasStay && (d.Before(checkIn) || !d.Before(checkOut)) {
				return fmt.Errorf("%w: nightly_rates[%d].date (%s) outside stay [%s, %s)", ErrInvalidStayDates, i, nr.Date, stay.CheckIn, stay.CheckOut)
			}
			prevDate = d
		}
	}
	return nil
}

// ValidateCancellationPolicy is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateCancellationPolicy strictly validates tri-state [Refundability]
// (rejecting missing/unknown values rather than collapsing to false),
// presentation disclosure rules, HTTPS policy URLs, non-negative minor-unit
// penalties, strictly monotonic chronological penalty deadlines, and
// timezone-aware deadline bounds against stay.CheckIn (when stay is non-nil).
func ValidateCancellationPolicy(policy *LodgingCancellationPolicy, stay *StayPeriod) error {
	if policy == nil {
		return fmt.Errorf("%w: nil cancellation policy", ErrInvalidRefundability)
	}
	if policy.Refundability == "" {
		return fmt.Errorf("%w: refundability is required (got empty/unknown)", ErrInvalidRefundability)
	}
	if !policy.Refundability.Valid() {
		return fmt.Errorf("%w: unrecognized value %q (must be refundable, partially_refundable, or non_refundable)", ErrInvalidRefundability, string(policy.Refundability))
	}
	if policy.Presentation != "" && policy.Presentation != MessagePresentationDisclosure {
		return fmt.Errorf("%w: presentation must be %q, got %q", ErrInvalidCancellationPenalty, MessagePresentationDisclosure, policy.Presentation)
	}
	if policy.AppliesTo != "" {
		if err := ValidateJSONPath(policy.AppliesTo); err != nil {
			return fmt.Errorf("%w: applies_to: %w", ErrInvalidCancellationPenalty, err)
		}
	}
	if policy.PolicyURL != "" {
		if err := validateSafeLodgingHTTPSURL("policy_url", policy.PolicyURL); err != nil {
			return err
		}
	}
	for i, rule := range policy.Penalties {
		if rule.PenaltyAmount != nil && *rule.PenaltyAmount < 0 {
			return fmt.Errorf("%w: %w: penalties[%d].penalty_amount must be non-negative", ErrInvalidCancellationPenalty, ErrInvalidLodgingAmount, i)
		}
		if rule.PenaltyNights != nil && *rule.PenaltyNights < 0 {
			return fmt.Errorf("%w: penalties[%d].penalty_nights must be non-negative", ErrInvalidCancellationPenalty, i)
		}
		if rule.PenaltyPercentageBps != nil && (*rule.PenaltyPercentageBps < 0 || *rule.PenaltyPercentageBps > 10000) {
			return fmt.Errorf("%w: penalties[%d].penalty_percentage_bps must be in [0, 10000]", ErrInvalidCancellationPenalty, i)
		}
	}
	if err := policy.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCancellationPenalty, err)
	}

	var stayBound *checkInBoundary
	if stay != nil && stay.CheckIn != "" {
		var err error
		stayBound, err = buildCheckInBoundary(stay)
		if err != nil {
			return err
		}
	}

	var freeUntil time.Time
	hasFreeUntil := false
	if policy.FreeCancellationUntil != "" {
		if policy.Refundability == RefundabilityNonRefundable {
			return fmt.Errorf("%w: non_refundable policy must not set free_cancellation_until", ErrInvalidCancellationPenalty)
		}
		ts, err := time.Parse(time.RFC3339, policy.FreeCancellationUntil)
		if err != nil {
			return fmt.Errorf("%w: free_cancellation_until: %w", ErrInvalidCancellationPenalty, err)
		}
		if stayBound != nil && stayBound.isAfterCheckIn(ts) {
			return fmt.Errorf("%w: free_cancellation_until (%s) is after check-in (%s)", ErrInvalidCancellationPenalty, policy.FreeCancellationUntil, stay.CheckIn)
		}
		freeUntil = ts
		hasFreeUntil = true
	}

	var prevDeadline time.Time
	hasPrevDeadline := false
	for i, rule := range policy.Penalties {
		if rule.Deadline == "" {
			continue
		}
		dl, err := time.Parse(time.RFC3339, rule.Deadline)
		if err != nil {
			return fmt.Errorf("%w: penalties[%d].deadline: %w", ErrInvalidCancellationPenalty, i, err)
		}
		if hasPrevDeadline && !dl.After(prevDeadline) {
			return fmt.Errorf("%w: penalties[%d].deadline (%s) must be strictly after previous deadline (%s)", ErrInvalidCancellationPenalty, i, rule.Deadline, prevDeadline.Format(time.RFC3339))
		}
		if hasFreeUntil && dl.Before(freeUntil) {
			return fmt.Errorf("%w: penalties[%d].deadline (%s) precedes free_cancellation_until (%s)", ErrInvalidCancellationPenalty, i, rule.Deadline, policy.FreeCancellationUntil)
		}
		if stayBound != nil && !rule.NoShow && stayBound.isAfterCheckIn(dl) {
			return fmt.Errorf("%w: penalties[%d].deadline (%s) is after check-in (%s)", ErrInvalidCancellationPenalty, i, rule.Deadline, stay.CheckIn)
		}
		prevDeadline = dl
		hasPrevDeadline = true
	}
	return nil
}

// ValidateCheckoutLodging is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateCheckoutLodging validates any lodging booking and cancellation policy
// extensions attached to checkout, including stay/deadline cross-checks and
// line-item JSONPath target bounds.
func ValidateCheckoutLodging(checkout *Checkout) error {
	if checkout == nil {
		return errors.New("schema: nil checkout")
	}
	booking, hasBooking, err := checkout.LodgingBooking()
	if err != nil {
		return err
	}
	var stay *StayPeriod
	if hasBooking {
		if err := ValidateLodgingBooking(booking); err != nil {
			return err
		}
		stay = &booking.Stay
		if idx, isLineItem := ResolveLineItemIndex(booking.AppliesTo); isLineItem && idx >= len(checkout.LineItems) {
			return fmt.Errorf("%w: lodging booking applies_to %q references out-of-range line item", ErrInvalidStayDates, booking.AppliesTo)
		}
	}

	policies, hasPolicies, err := checkout.LodgingCancellationPolicies()
	if err != nil {
		return err
	}
	if hasPolicies {
		for i := range policies {
			if err := ValidateCancellationPolicy(&policies[i], stay); err != nil {
				return fmt.Errorf("cancellation_policy[%d]: %w", i, err)
			}
			if idx, isLineItem := ResolveLineItemIndex(policies[i].AppliesTo); isLineItem && idx >= len(checkout.LineItems) {
				return fmt.Errorf("%w: cancellation_policy[%d].applies_to %q references out-of-range line item", ErrInvalidCancellationPenalty, i, policies[i].AppliesTo)
			}
		}
	}
	return nil
}

// ExtractDisclosures is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ExtractDisclosures extracts all active pre-checkout disclosures from checkout
// so agent UX and AP2 mandate confirmation flows can surface human-readable,
// itemized refund deadlines and penalty amounts before user consent/signing.
//
// Sources inspected in deterministic order:
//  1. Checkout.Messages with presentation == "disclosure".
//  2. dev.ucp.lodging.policy.cancellation on Checkout.Extensions (single object
//     or array) and on Checkout.LineItems[i].Extensions.
//  3. Any other Checkout.Extensions or LineItems[i].Extensions object/array
//     explicitly declaring "presentation": "disclosure".
func ExtractDisclosures(checkout *Checkout) ([]CheckoutDisclosure, error) {
	if checkout == nil {
		return nil, nil
	}

	var out []CheckoutDisclosure

	// 1. Checkout.Messages marked as presentation: "disclosure".
	for _, msg := range checkout.Messages {
		if msg.Presentation != MessagePresentationDisclosure {
			continue
		}
		raw, err := json.Marshal(msg)
		if err != nil {
			return nil, fmt.Errorf("schema: marshaling disclosure message: %w", err)
		}
		appliesTo := cmp.Or(msg.Path, "$")
		policyURL := msg.ContinueURL
		if policyURL != "" {
			if err := validateSafeLodgingHTTPSURL("messages[].continue_url", policyURL); err != nil {
				policyURL = ""
			}
		}
		out = append(out, CheckoutDisclosure{
			Source:       "messages",
			Presentation: MessagePresentationDisclosure,
			AppliesTo:    appliesTo,
			LineItemID:   resolveLineItemID(checkout, appliesTo),
			Code:         msg.Code,
			Summary:      msg.Message,
			PolicyURL:    policyURL,
			Raw:          raw,
		})
	}

	// 2. Lodging cancellation policy disclosures (top-level and per-line-item).
	policies, hasPolicies, err := checkout.LodgingCancellationPolicies()
	if err != nil {
		return nil, err
	}
	if hasPolicies {
		for i := range policies {
			p := policies[i]
			if err := p.Refundability.Validate(); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalidRefundability, err)
			}
			raw, err := json.Marshal(p)
			if err != nil {
				return nil, fmt.Errorf("schema: marshaling cancellation policy disclosure: %w", err)
			}
			appliesTo := cmp.Or(p.AppliesTo, "$")
			summary := cmp.Or(strings.TrimSpace(p.Summary), FormatCancellationDisclosureSummary(&p, checkout.Currency))
			pCopy := p
			out = append(out, CheckoutDisclosure{
				Source:       LodgingCancellationExtensionID,
				Presentation: MessagePresentationDisclosure,
				AppliesTo:    appliesTo,
				LineItemID:   resolveLineItemID(checkout, appliesTo),
				Code:         string(p.Refundability),
				Summary:      summary,
				PolicyURL:    p.PolicyURL,
				Cancellation: &pCopy,
				Raw:          raw,
			})
		}
	}

	// 3. Generic presentation:"disclosure" extensions on Checkout and LineItems.
	out = append(out, extractGenericDisclosureExtensions(checkout, checkout.Extensions, "$")...)
	for i := range checkout.LineItems {
		defaultTarget := fmt.Sprintf("$.line_items[%d]", i)
		out = append(out, extractGenericDisclosureExtensions(checkout, checkout.LineItems[i].Extensions, defaultTarget)...)
	}

	return out, nil
}

func extractGenericDisclosureExtensions(checkout *Checkout, ext map[string]json.RawMessage, defaultAppliesTo string) []CheckoutDisclosure {
	if len(ext) == 0 {
		return nil
	}
	keys := make([]string, 0, len(ext))
	for k := range ext {
		if k == LodgingCancellationExtensionID {
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var out []CheckoutDisclosure
	for _, k := range keys {
		trimmed := bytes.TrimSpace(ext[k])
		if len(trimmed) == 0 {
			continue
		}
		switch trimmed[0] {
		case '{':
			if d, ok := parseGenericDisclosureObject(checkout, k, trimmed, defaultAppliesTo); ok {
				out = append(out, d)
			}
		case '[':
			var elems []json.RawMessage
			if err := json.Unmarshal(trimmed, &elems); err != nil {
				continue
			}
			for _, elem := range elems {
				if d, ok := parseGenericDisclosureObject(checkout, k, bytes.TrimSpace(elem), defaultAppliesTo); ok {
					out = append(out, d)
				}
			}
		}
	}
	return out
}

func parseGenericDisclosureObject(checkout *Checkout, extKey string, raw []byte, defaultAppliesTo string) (CheckoutDisclosure, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return CheckoutDisclosure{}, false
	}
	var env struct {
		Presentation string `json:"presentation"`
		AppliesTo    string `json:"applies_to"`
		Code         string `json:"code"`
		Summary      string `json:"summary"`
		Message      string `json:"message"`
		PolicyURL    string `json:"policy_url"`
		ContinueURL  string `json:"continue_url"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return CheckoutDisclosure{}, false
	}
	if env.Presentation != MessagePresentationDisclosure {
		return CheckoutDisclosure{}, false
	}
	appliesTo := cmp.Or(env.AppliesTo, defaultAppliesTo)
	policyURL := cmp.Or(env.PolicyURL, env.ContinueURL)
	if policyURL != "" {
		if err := validateSafeLodgingHTTPSURL(extKey+".policy_url", policyURL); err != nil {
			policyURL = ""
		}
	}
	return CheckoutDisclosure{
		Source:       extKey,
		Presentation: MessagePresentationDisclosure,
		AppliesTo:    appliesTo,
		LineItemID:   resolveLineItemID(checkout, appliesTo),
		Code:         env.Code,
		Summary:      cmp.Or(env.Summary, env.Message),
		PolicyURL:    policyURL,
		Raw:          bytes.Clone(raw),
	}, true
}

// FormatCancellationDisclosureSummary is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FormatCancellationDisclosureSummary builds a concise, deterministic,
// human-readable disclosure string from policy using integer minor-unit
// formatting (never floats).
func FormatCancellationDisclosureSummary(policy *LodgingCancellationPolicy, defaultCurrency string) string {
	if policy == nil {
		return ""
	}
	var parts []string
	switch policy.Refundability {
	case RefundabilityRefundable:
		parts = append(parts, "Refundable")
	case RefundabilityPartiallyRefundable:
		parts = append(parts, "Partially refundable")
	case RefundabilityNonRefundable:
		parts = append(parts, "Non-refundable")
	default:
		parts = append(parts, "Unknown refundability")
	}
	if policy.FreeCancellationUntil != "" {
		parts = append(parts, "free cancellation until "+policy.FreeCancellationUntil)
	}
	for _, rule := range policy.Penalties {
		var rParts []string
		if rule.NoShow {
			rParts = append(rParts, "no-show")
		}
		if rule.Deadline != "" {
			rParts = append(rParts, "after "+rule.Deadline)
		}
		cur := cmp.Or(rule.Currency, policy.Currency, defaultCurrency)
		if rule.PenaltyAmount != nil {
			if cur != "" {
				rParts = append(rParts, fmt.Sprintf("penalty %d %s (minor units)", *rule.PenaltyAmount, cur))
			} else {
				rParts = append(rParts, fmt.Sprintf("penalty %d (minor units)", *rule.PenaltyAmount))
			}
		}
		if rule.PenaltyNights != nil {
			rParts = append(rParts, fmt.Sprintf("%d night(s)", *rule.PenaltyNights))
		}
		if rule.PenaltyPercentageBps != nil {
			whole := *rule.PenaltyPercentageBps / 100
			frac := *rule.PenaltyPercentageBps % 100
			if frac == 0 {
				rParts = append(rParts, fmt.Sprintf("%d%%", whole))
			} else {
				rParts = append(rParts, fmt.Sprintf("%d.%02d%%", whole, frac))
			}
		}
		if rule.Description != "" && len(rParts) == 0 {
			rParts = append(rParts, rule.Description)
		}
		if len(rParts) > 0 {
			parts = append(parts, strings.Join(rParts, " "))
		}
	}
	return strings.Join(parts, "; ")
}

// ResolveLineItemIndex is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ResolveLineItemIndex parses an RFC 9535 JSONPath expression targeting a
// direct checkout line item (such as "$.line_items[0]" or
// "$['line_items'][2]") and returns its non-negative array index.
func ResolveLineItemIndex(appliesTo string) (int, bool) {
	s := strings.TrimSpace(appliesTo)
	if !strings.HasPrefix(s, "$") {
		return 0, false
	}
	rest := strings.TrimSpace(s[1:])
	switch {
	case strings.HasPrefix(rest, "."):
		rest = strings.TrimSpace(rest[1:])
		if !strings.HasPrefix(rest, "line_items") {
			return 0, false
		}
		rest = strings.TrimSpace(rest[len("line_items"):])
		if !strings.HasPrefix(rest, "[") {
			return 0, false
		}
		rest = rest[1:]
	case strings.HasPrefix(rest, "["):
		inner := strings.TrimSpace(rest[1:])
		switch {
		case strings.HasPrefix(inner, "'line_items'"):
			inner = strings.TrimSpace(inner[len("'line_items'"):])
		case strings.HasPrefix(inner, `"line_items"`):
			inner = strings.TrimSpace(inner[len(`"line_items"`):])
		default:
			return 0, false
		}
		if !strings.HasPrefix(inner, "]") {
			return 0, false
		}
		rest = strings.TrimSpace(inner[1:])
		if !strings.HasPrefix(rest, "[") {
			return 0, false
		}
		rest = rest[1:]
	default:
		return 0, false
	}
	idxRaw, after, ok := strings.Cut(rest, "]")
	if !ok {
		return 0, false
	}
	idxStr := strings.TrimSpace(idxRaw)
	if idxStr == "" {
		return 0, false
	}
	after = strings.TrimSpace(after)
	if after != "" && !strings.HasPrefix(after, ".") && !strings.HasPrefix(after, "[") {
		return 0, false
	}
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 {
		return 0, false
	}
	return idx, true
}

func resolveLineItemID(checkout *Checkout, appliesTo string) string {
	if checkout == nil || appliesTo == "" {
		return ""
	}
	idx, ok := ResolveLineItemIndex(appliesTo)
	if !ok || idx < 0 || idx >= len(checkout.LineItems) {
		return ""
	}
	return checkout.LineItems[idx].ID
}

type checkInBoundary struct {
	hasTZ        bool
	instant      time.Time
	year         int
	month        time.Month
	day          int
	hour         int
	minute       int
	second       int
	hasCheckInTm bool
}

func buildCheckInBoundary(stay *StayPeriod) (*checkInBoundary, error) {
	checkInDate, err := parseCalendarDate(stay.CheckIn)
	if err != nil {
		return nil, fmt.Errorf("%w: check_in: %w", ErrInvalidStayDates, err)
	}
	y, m, d := checkInDate.Date()
	hour, minute, sec := 23, 59, 59
	hasTime := false
	if stay.CheckInTime != "" {
		h, minVal, err := parseClockHHMM(stay.CheckInTime)
		if err != nil {
			return nil, fmt.Errorf("%w: check_in_time: %w", ErrInvalidStayDates, err)
		}
		hour, minute, sec = h, minVal, 0
		hasTime = true
	}

	b := &checkInBoundary{
		year:         y,
		month:        m,
		day:          d,
		hour:         hour,
		minute:       minute,
		second:       sec,
		hasCheckInTm: hasTime,
	}
	if stay.Timezone != "" {
		loc, err := time.LoadLocation(stay.Timezone)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid timezone %q: %w", ErrInvalidStayDates, stay.Timezone, err)
		}
		b.hasTZ = true
		if hasTime {
			b.instant = time.Date(y, m, d, hour, minute, sec, 0, loc)
		} else {
			b.instant = time.Date(y, m, d+1, 0, 0, 0, 0, loc).Add(-time.Nanosecond)
		}
	}
	return b, nil
}

// isAfterCheckIn compares an RFC 3339 deadline against the property check-in
// boundary without naively assuming UTC equals property local midnight:
//   - When StayPeriod.Timezone is known, both instants are compared in that IANA zone.
//   - When StayPeriod.Timezone is omitted, the deadline's own RFC 3339 timezone
//     offset is treated as the property local wall clock so e.g. 2026-10-09T23:00-05:00
//     (2026-10-10T04:00Z) is correctly recognized as BEFORE 2026-10-10 check-in,
//     while 2026-10-11T01:00+09:00 (2026-10-10T16:00Z) is rejected as AFTER 2026-10-10.
func (b *checkInBoundary) isAfterCheckIn(deadline time.Time) bool {
	if b.hasTZ {
		return deadline.After(b.instant)
	}
	localLoc := deadline.Location()
	var localBound time.Time
	if b.hasCheckInTm {
		localBound = time.Date(b.year, b.month, b.day, b.hour, b.minute, b.second, 0, localLoc)
	} else {
		localBound = time.Date(b.year, b.month, b.day+1, 0, 0, 0, 0, localLoc).Add(-time.Nanosecond)
	}
	return deadline.After(localBound)
}

func parseCalendarDate(raw string) (time.Time, error) {
	if len(raw) != 10 {
		return time.Time{}, fmt.Errorf("expected YYYY-MM-DD date, got %q", raw)
	}
	t, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, err
	}
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC), nil
}

func parseClockHHMM(raw string) (int, int, error) {
	if len(raw) != 5 || raw[2] != ':' {
		return 0, 0, fmt.Errorf("expected HH:MM, got %q", raw)
	}
	h, err := strconv.Atoi(raw[:2])
	if err != nil || h < 0 || h > 23 {
		return 0, 0, fmt.Errorf("invalid hour in %q", raw)
	}
	m, err := strconv.Atoi(raw[3:])
	if err != nil || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("invalid minute in %q", raw)
	}
	return h, m, nil
}

func validateSafeLodgingHTTPSURL(field, raw string) error {
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%w: %s must not contain whitespace or control characters", ErrInvalidPolicyURL, field)
	}
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return fmt.Errorf("%w: %s must not contain control characters", ErrInvalidPolicyURL, field)
		}
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Hostname() == "" {
		return fmt.Errorf("%w: %s must be a valid absolute HTTPS URL", ErrInvalidPolicyURL, field)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: %s must use https scheme", ErrInvalidPolicyURL, field)
	}
	if u.User != nil {
		return fmt.Errorf("%w: %s must not contain userinfo", ErrInvalidPolicyURL, field)
	}
	return nil
}

func validateKnownLodgingExtensions(ext map[string]json.RawMessage) error {
	var errs []error
	if rawBooking, ok := ext[LodgingBookingExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawBooking)
		if len(trimmed) > 0 {
			if trimmed[0] != '{' {
				errs = append(errs, fmt.Errorf("%s: expected JSON object", LodgingBookingExtensionID))
			} else {
				var lb LodgingBooking
				if err := json.Unmarshal(trimmed, &lb); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", LodgingBookingExtensionID, err))
				} else if err := ValidateLodgingBooking(&lb); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", LodgingBookingExtensionID, err))
				}
			}
		}
	}
	if rawCancel, ok := ext[LodgingCancellationExtensionID]; ok {
		trimmed := bytes.TrimSpace(rawCancel)
		if len(trimmed) > 0 {
			policies, _, err := decodeLodgingCancellationPolicies(map[string]json.RawMessage{
				LodgingCancellationExtensionID: trimmed,
			})
			if err != nil {
				errs = append(errs, err)
			} else {
				var stay *StayPeriod
				if b, hasB, bErr := decodeLodgingBooking(ext); bErr == nil && hasB {
					stay = &b.Stay
				}
				for i := range policies {
					if err := ValidateCancellationPolicy(&policies[i], stay); err != nil {
						errs = append(errs, fmt.Errorf("%s[%d]: %w", LodgingCancellationExtensionID, i, err))
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

