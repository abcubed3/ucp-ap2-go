package schema

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// RewardCurrency represents a loyalty program reward currency in UCP 2026-08-25.
type RewardCurrency struct {
	Name          string `json:"name"`
	Code          string `json:"code"`
	DecimalPlaces int    `json:"decimal_places,omitzero"`
}

// Validate checks schema constraints on [RewardCurrency].
func (c *RewardCurrency) Validate() error {
	if c == nil {
		return errors.New("RewardCurrency: nil value")
	}
	var errs []error
	if c.Name == "" {
		errs = append(errs, errors.New("name: required"))
	}
	if c.Code == "" {
		errs = append(errs, errors.New("code: required"))
	}
	if c.DecimalPlaces < 0 {
		errs = append(errs, errors.New("decimal_places: minimum is 0"))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// EarningBreakdown models a single line in a loyalty [EarningForecast].
type EarningBreakdown struct {
	ID          string `json:"id"`
	Amount      int64  `json:"amount"`
	Description string `json:"description"`
	BenefitID   string `json:"benefit_id,omitzero"`
}

// Validate checks schema constraints on [EarningBreakdown].
func (b *EarningBreakdown) Validate() error {
	if b == nil {
		return errors.New("EarningBreakdown: nil value")
	}
	var errs []error
	if b.ID == "" {
		errs = append(errs, errors.New("id: required"))
	}
	if b.Amount < 0 {
		errs = append(errs, errors.New("amount: minimum is 0"))
	}
	if b.Description == "" {
		errs = append(errs, errors.New("description: required"))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// EarningForecast previews rewards earned if the transaction completes.
type EarningForecast struct {
	Amount    int64              `json:"amount"`
	Breakdown []EarningBreakdown `json:"breakdown,omitzero"`
}

// Validate checks schema constraints on [EarningForecast].
func (f *EarningForecast) Validate() error {
	if f == nil {
		return errors.New("EarningForecast: nil value")
	}
	var errs []error
	if f.Amount < 0 {
		errs = append(errs, errors.New("amount: minimum is 0"))
	}
	for i := range f.Breakdown {
		if err := f.Breakdown[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("breakdown[%d]: %w", i, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// MembershipReward describes a quantifiable loyalty reward type and forecast.
type MembershipReward struct {
	Currency        RewardCurrency   `json:"currency"`
	EarningForecast *EarningForecast `json:"earning_forecast,omitzero"`
}

// Validate checks schema constraints on [MembershipReward].
func (r *MembershipReward) Validate() error {
	if r == nil {
		return errors.New("MembershipReward: nil value")
	}
	var errs []error
	if err := r.Currency.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("currency: %w", err))
	}
	if r.EarningForecast != nil {
		if err := r.EarningForecast.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("earning_forecast: %w", err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// MembershipTierBenefit describes a single benefit attached to a [MembershipTier].
type MembershipTierBenefit struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

// Validate checks schema constraints on [MembershipTierBenefit].
func (b *MembershipTierBenefit) Validate() error {
	if b == nil {
		return errors.New("MembershipTierBenefit: nil value")
	}
	var errs []error
	if b.ID == "" {
		errs = append(errs, errors.New("id: required"))
	}
	if b.Description == "" {
		errs = append(errs, errors.New("description: required"))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// MembershipTier represents a loyalty tier rank and its benefits.
type MembershipTier struct {
	ID       string                  `json:"id"`
	Name     string                  `json:"name"`
	Benefits []MembershipTierBenefit `json:"benefits,omitzero"`
}

// Validate checks schema constraints on [MembershipTier].
func (t *MembershipTier) Validate() error {
	if t == nil {
		return errors.New("MembershipTier: nil value")
	}
	var errs []error
	if t.ID == "" {
		errs = append(errs, errors.New("id: required"))
	}
	if t.Name == "" {
		errs = append(errs, errors.New("name: required"))
	}
	for i := range t.Benefits {
		if err := t.Benefits[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("benefits[%d]: %w", i, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// LoyaltyMembership models a canonical UCP 2026-08-25 loyalty membership entry
// keyed by a reverse-DNS eligibility claim identifier.
type LoyaltyMembership struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	DisplayID   string             `json:"display_id,omitzero"`
	Tiers       []MembershipTier   `json:"tiers,omitzero"`
	Rewards     []MembershipReward `json:"rewards,omitzero"`
	Provisional bool               `json:"provisional"`
}

// Validate checks schema constraints on [LoyaltyMembership].
func (m *LoyaltyMembership) Validate() error {
	if m == nil {
		return errors.New("LoyaltyMembership: nil value")
	}
	var errs []error
	if m.ID == "" {
		errs = append(errs, errors.New("id: required"))
	}
	if m.Name == "" {
		errs = append(errs, errors.New("name: required"))
	}
	for i := range m.Tiers {
		if err := m.Tiers[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("tiers[%d]: %w", i, err))
		}
	}
	for i := range m.Rewards {
		if err := m.Rewards[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("rewards[%d]: %w", i, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (v *LoyaltyExtension) hasLegacyFields() bool {
	return v.Account != nil || len(v.Programs) > 0 || len(v.Redemptions) > 0 || v.PointsEarned != 0
}

func (v *LoyaltyExtension) isMembershipsMapMode() bool {
	if v.hasLegacyFields() || len(v.Extensions) == 0 {
		return false
	}
	for k := range v.Extensions {
		if IsValidReverseDomainName(k) {
			return true
		}
	}
	return false
}

// MarshalJSON implements json.Marshaler for [LoyaltyExtension].
func (v LoyaltyExtension) MarshalJSON() ([]byte, error) {
	if v.isMembershipsMapMode() {
		return marshalSortedRawMap(v.Extensions)
	}
	type alias LoyaltyExtension
	return marshalWithExtensions(alias(v), v.Extensions, loyaltyExtensionKnownKeys)
}

// UnmarshalJSON implements json.Unmarshaler for [LoyaltyExtension].
func (v *LoyaltyExtension) UnmarshalJSON(data []byte) error {
	var a loyaltyExtensionUnmarshal
	ok, err := unmarshalWithExtensions(data, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = LoyaltyExtension(a.loyaltyExtensionAlias)
	v.Extensions = a.Extensions
	return nil
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom for [LoyaltyExtension].
func (v *LoyaltyExtension) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var a loyaltyExtensionUnmarshal
	ok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)
	if err != nil || !ok {
		return err
	}
	*v = LoyaltyExtension(a.loyaltyExtensionAlias)
	v.Extensions = a.Extensions
	return nil
}

// Memberships decodes canonical UCP 2026-08-25 reverse-DNS keyed
// [LoyaltyMembership] entries stored directly on v.
func (v *LoyaltyExtension) Memberships() (map[string]LoyaltyMembership, bool, error) {
	if v == nil || len(v.Extensions) == 0 {
		return nil, false, nil
	}
	var out map[string]LoyaltyMembership
	for _, k := range slices.Sorted(maps.Keys(v.Extensions)) {
		if !IsValidReverseDomainName(k) {
			continue
		}
		var m LoyaltyMembership
		if err := jsonv2.Unmarshal(v.Extensions[k], &m, unmarshalV2Options); err != nil {
			return nil, true, fmt.Errorf("loyalty[%q]: %w", k, err)
		}
		if out == nil {
			out = make(map[string]LoyaltyMembership, len(v.Extensions))
		}
		out[k] = m
	}
	if len(out) == 0 {
		return nil, false, nil
	}
	return out, true, nil
}

// SetMemberships replaces v with a canonical UCP 2026-08-25 reverse-DNS map of
// [LoyaltyMembership] entries.
func (v *LoyaltyExtension) SetMemberships(memberships map[string]LoyaltyMembership) error {
	if v == nil {
		return errors.New("LoyaltyExtension: nil receiver")
	}
	if len(memberships) == 0 {
		for k := range v.Extensions {
			if IsValidReverseDomainName(k) {
				delete(v.Extensions, k)
			}
		}
		if len(v.Extensions) == 0 {
			v.Extensions = nil
		}
		return nil
	}
	ext := make(map[string]json.RawMessage, len(memberships))
	for _, k := range slices.Sorted(maps.Keys(memberships)) {
		if !IsValidReverseDomainName(k) {
			return fmt.Errorf("loyalty: invalid reverse-DNS key %q", k)
		}
		m := memberships[k]
		if err := m.Validate(); err != nil {
			return fmt.Errorf("loyalty[%q]: %w", k, err)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return fmt.Errorf("loyalty[%q]: %w", k, err)
		}
		ext[k] = raw
	}
	v.Account = nil
	v.Programs = nil
	v.Redemptions = nil
	v.PointsEarned = 0
	v.Extensions = ext
	return nil
}

// Validate checks schema constraints on [LoyaltyExtension] for both canonical
// reverse-DNS membership maps and legacy structured loyalty blocks.
func (v *LoyaltyExtension) Validate() error {
	if v == nil {
		return errors.New("LoyaltyExtension: nil value")
	}
	if v.isMembershipsMapMode() {
		var errs []error
		for _, k := range slices.Sorted(maps.Keys(v.Extensions)) {
			if !IsValidReverseDomainName(k) {
				errs = append(errs, fmt.Errorf("loyalty: invalid reverse-DNS key %q", k))
				continue
			}
			var m LoyaltyMembership
			if err := jsonv2.Unmarshal(v.Extensions[k], &m, unmarshalV2Options); err != nil {
				errs = append(errs, fmt.Errorf("loyalty[%q]: %w", k, err))
				continue
			}
			if err := m.Validate(); err != nil {
				errs = append(errs, fmt.Errorf("loyalty[%q]: %w", k, err))
			}
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		return nil
	}

	var errs []error
	if v.Account != nil {
		if err := v.Account.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("account: %w", err))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(v.Programs)) {
		entry := v.Programs[k]
		if err := entry.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("programs[%q]: %w", k, err))
		}
	}
	for i := range v.Redemptions {
		if err := v.Redemptions[i].Validate(); err != nil {
			errs = append(errs, fmt.Errorf("redemptions[%d]: %w", i, err))
		}
	}
	if v.PointsEarned < 0 {
		errs = append(errs, errors.New("points_earned: minimum is 0"))
	}
	if err := validateKnownExtensions(v.Extensions); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}
