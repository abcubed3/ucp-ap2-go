//go:build ucpdraft

package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

// EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// Draft UCP Food vertical service, capability, and extension identifiers.
const (
	FoodServiceID              = "dev.ucp.food"
	CapabilityFoodCheckoutID   = "dev.ucp.food.checkout"
	FoodCheckoutExtensionID    = "dev.ucp.food.checkout"
	FoodFulfillmentExtensionID = "dev.ucp.food.fulfillment"
	FoodTipExtensionID         = "dev.ucp.food.tip"
	FoodMenuExtensionID        = "dev.ucp.food.menu"
)

// EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// Food-related UCP Total.Type identifiers.
const (
	TotalTypeFee = "fee"
	TotalTypeTip = "tip"
)

const (
	foodShortKey            = "food"
	foodCheckoutShortKey    = "food_checkout"
	foodFulfillmentShortKey = "food_fulfillment"
	foodTipShortKey         = "food_tip"
	foodMenuShortKey        = "food_menu"
)

// EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
var (
	// ErrFoodTipMismatch indicates that dev.ucp.food.tip amounts disagree with
	// Checkout.Totals ("tip" line) or with selected preset/custom values.
	ErrFoodTipMismatch = errors.New("schema: food tip total mismatch")
	// ErrFoodTipInvalid indicates a semantically invalid dev.ucp.food.tip payload
	// (such as out-of-bounds tip amount, unknown preset ID, or invalid basis points).
	ErrFoodTipInvalid = errors.New("schema: invalid food tip extension")
)

func decodeFoodExtension[T any](ext map[string]json.RawMessage, primaryKey, shortKey string) (*T, bool, error) {
	if len(ext) == 0 {
		return nil, false, nil
	}
	var out T
	ok, err := DecodeExtension(ext, primaryKey, &out)
	if ok || err != nil {
		if err != nil {
			return nil, true, err
		}
		return &out, true, nil
	}
	if shortKey != "" {
		ok, err = DecodeExtension(ext, shortKey, &out)
		if ok || err != nil {
			if err != nil {
				return nil, true, err
			}
			return &out, true, nil
		}
	}
	return nil, false, nil
}

func encodeFoodExtension(ext *map[string]json.RawMessage, primaryKey, shortKey string, val any) error {
	if val == nil {
		if *ext != nil {
			delete(*ext, primaryKey)
			if shortKey != "" {
				delete(*ext, shortKey)
			}
		}
		return nil
	}
	if err := EncodeExtension(ext, primaryKey, val); err != nil {
		return err
	}
	if shortKey != "" && *ext != nil {
		delete(*ext, shortKey)
	}
	return nil
}

// GetFoodTip is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// GetFoodTip decodes the dev.ucp.food.tip extension from c.Extensions.
func GetFoodTip(c *Checkout) (*FoodTipExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodTipExtension](c.Extensions, FoodTipExtensionID, foodTipShortKey)
}

// SetFoodTip is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodTip encodes tip onto c.Extensions under dev.ucp.food.tip (or removes it when nil).
func SetFoodTip(c *Checkout, tip *FoodTipExtension) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	if tip == nil {
		return encodeFoodExtension(&c.Extensions, FoodTipExtensionID, foodTipShortKey, nil)
	}
	return encodeFoodExtension(&c.Extensions, FoodTipExtensionID, foodTipShortKey, tip)
}

// GetFoodFulfillment is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// GetFoodFulfillment decodes the dev.ucp.food.fulfillment extension from c.Extensions.
func GetFoodFulfillment(c *Checkout) (*FoodFulfillmentExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodFulfillmentExtension](c.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey)
}

// SetFoodFulfillment is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodFulfillment encodes f onto c.Extensions under dev.ucp.food.fulfillment (or removes it when nil).
func SetFoodFulfillment(c *Checkout, f *FoodFulfillmentExtension) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	if f == nil {
		return encodeFoodExtension(&c.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, nil)
	}
	return encodeFoodExtension(&c.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, f)
}

// GetFoodCheckout is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// GetFoodCheckout decodes the dev.ucp.food.checkout extension from c.Extensions.
func GetFoodCheckout(c *Checkout) (*FoodCheckoutExtension, bool, error) {
	if c == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodCheckoutExtension](c.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey)
}

// SetFoodCheckout is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodCheckout encodes fc onto c.Extensions under dev.ucp.food.checkout (or removes it when nil).
func SetFoodCheckout(c *Checkout, fc *FoodCheckoutExtension) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	if fc == nil {
		return encodeFoodExtension(&c.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, nil)
	}
	return encodeFoodExtension(&c.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, fc)
}

// GetFoodMenuItem is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// GetFoodMenuItem decodes dietary, allergen, and modifier metadata from item.Extensions.
func GetFoodMenuItem(item *CatalogItem) (*FoodMenuItemMetadata, bool, error) {
	if item == nil {
		return nil, false, nil
	}
	if meta, ok, err := decodeFoodExtension[FoodMenuItemMetadata](item.Extensions, FoodMenuExtensionID, foodMenuShortKey); ok || err != nil {
		return meta, ok, err
	}
	foodExt, ok, err := decodeFoodExtension[FoodExtension](item.Extensions, FoodServiceID, foodShortKey)
	if !ok || err != nil || foodExt == nil || foodExt.MenuItem == nil {
		return nil, false, err
	}
	return foodExt.MenuItem, true, nil
}

// SetFoodMenuItem is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodMenuItem attaches dietary, allergen, and modifier metadata onto item.Extensions.
func SetFoodMenuItem(item *CatalogItem, meta *FoodMenuItemMetadata) error {
	if item == nil {
		return errors.New("schema: nil catalog item")
	}
	if meta == nil {
		return encodeFoodExtension(&item.Extensions, FoodMenuExtensionID, foodMenuShortKey, nil)
	}
	return encodeFoodExtension(&item.Extensions, FoodMenuExtensionID, foodMenuShortKey, meta)
}

// GetFoodLineItemCustomization is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// GetFoodLineItemCustomization decodes food item customizations and modifiers from li.Extensions.
func GetFoodLineItemCustomization(li *LineItem) (*FoodLineItemCustomization, bool, error) {
	if li == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodLineItemCustomization](li.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey)
}

// SetFoodLineItemCustomization is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodLineItemCustomization attaches food item customizations and modifiers onto li.Extensions.
func SetFoodLineItemCustomization(li *LineItem, cust *FoodLineItemCustomization) error {
	if li == nil {
		return errors.New("schema: nil line item")
	}
	if cust == nil {
		return encodeFoodExtension(&li.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, nil)
	}
	return encodeFoodExtension(&li.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, cust)
}

// FoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodTipExtension returns the typed dev.ucp.food.tip extension block if present.
func (c *Checkout) FoodTipExtension() (*FoodTipExtension, bool, error) {
	return GetFoodTip(c)
}

// SetFoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodTipExtension attaches a typed dev.ucp.food.tip extension block.
func (c *Checkout) SetFoodTipExtension(tip *FoodTipExtension) error {
	return SetFoodTip(c, tip)
}

// FoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodFulfillmentExtension returns the typed dev.ucp.food.fulfillment extension block if present.
func (c *Checkout) FoodFulfillmentExtension() (*FoodFulfillmentExtension, bool, error) {
	return GetFoodFulfillment(c)
}

// SetFoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodFulfillmentExtension attaches a typed dev.ucp.food.fulfillment extension block.
func (c *Checkout) SetFoodFulfillmentExtension(f *FoodFulfillmentExtension) error {
	return SetFoodFulfillment(c, f)
}

// FoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodCheckoutExtension returns the typed dev.ucp.food.checkout extension block if present.
func (c *Checkout) FoodCheckoutExtension() (*FoodCheckoutExtension, bool, error) {
	return GetFoodCheckout(c)
}

// SetFoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodCheckoutExtension attaches a typed dev.ucp.food.checkout extension block.
func (c *Checkout) SetFoodCheckoutExtension(fc *FoodCheckoutExtension) error {
	return SetFoodCheckout(c, fc)
}

// FoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodTipExtension returns the typed dev.ucp.food.tip extension block if present.
func (r *CreateCheckoutRequest) FoodTipExtension() (*FoodTipExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodTipExtension](r.Extensions, FoodTipExtensionID, foodTipShortKey)
}

// SetFoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodTipExtension attaches a typed dev.ucp.food.tip extension block.
func (r *CreateCheckoutRequest) SetFoodTipExtension(tip *FoodTipExtension) error {
	if r == nil {
		return errors.New("schema: nil create checkout request")
	}
	if tip == nil {
		return encodeFoodExtension(&r.Extensions, FoodTipExtensionID, foodTipShortKey, nil)
	}
	return encodeFoodExtension(&r.Extensions, FoodTipExtensionID, foodTipShortKey, tip)
}

// FoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodFulfillmentExtension returns the typed dev.ucp.food.fulfillment extension block if present.
func (r *CreateCheckoutRequest) FoodFulfillmentExtension() (*FoodFulfillmentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodFulfillmentExtension](r.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey)
}

// SetFoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodFulfillmentExtension attaches a typed dev.ucp.food.fulfillment extension block.
func (r *CreateCheckoutRequest) SetFoodFulfillmentExtension(f *FoodFulfillmentExtension) error {
	if r == nil {
		return errors.New("schema: nil create checkout request")
	}
	if f == nil {
		return encodeFoodExtension(&r.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, nil)
	}
	return encodeFoodExtension(&r.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, f)
}

// FoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodCheckoutExtension returns the typed dev.ucp.food.checkout extension block if present.
func (r *CreateCheckoutRequest) FoodCheckoutExtension() (*FoodCheckoutExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodCheckoutExtension](r.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey)
}

// SetFoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodCheckoutExtension attaches a typed dev.ucp.food.checkout extension block.
func (r *CreateCheckoutRequest) SetFoodCheckoutExtension(fc *FoodCheckoutExtension) error {
	if r == nil {
		return errors.New("schema: nil create checkout request")
	}
	if fc == nil {
		return encodeFoodExtension(&r.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, nil)
	}
	return encodeFoodExtension(&r.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, fc)
}

// FoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodTipExtension returns the typed dev.ucp.food.tip extension block if present.
func (r *UpdateCheckoutRequest) FoodTipExtension() (*FoodTipExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodTipExtension](r.Extensions, FoodTipExtensionID, foodTipShortKey)
}

// SetFoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodTipExtension attaches a typed dev.ucp.food.tip extension block.
func (r *UpdateCheckoutRequest) SetFoodTipExtension(tip *FoodTipExtension) error {
	if r == nil {
		return errors.New("schema: nil update checkout request")
	}
	if tip == nil {
		return encodeFoodExtension(&r.Extensions, FoodTipExtensionID, foodTipShortKey, nil)
	}
	return encodeFoodExtension(&r.Extensions, FoodTipExtensionID, foodTipShortKey, tip)
}

// FoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodFulfillmentExtension returns the typed dev.ucp.food.fulfillment extension block if present.
func (r *UpdateCheckoutRequest) FoodFulfillmentExtension() (*FoodFulfillmentExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodFulfillmentExtension](r.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey)
}

// SetFoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodFulfillmentExtension attaches a typed dev.ucp.food.fulfillment extension block.
func (r *UpdateCheckoutRequest) SetFoodFulfillmentExtension(f *FoodFulfillmentExtension) error {
	if r == nil {
		return errors.New("schema: nil update checkout request")
	}
	if f == nil {
		return encodeFoodExtension(&r.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, nil)
	}
	return encodeFoodExtension(&r.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, f)
}

// FoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodCheckoutExtension returns the typed dev.ucp.food.checkout extension block if present.
func (r *UpdateCheckoutRequest) FoodCheckoutExtension() (*FoodCheckoutExtension, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodCheckoutExtension](r.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey)
}

// SetFoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodCheckoutExtension attaches a typed dev.ucp.food.checkout extension block.
func (r *UpdateCheckoutRequest) SetFoodCheckoutExtension(fc *FoodCheckoutExtension) error {
	if r == nil {
		return errors.New("schema: nil update checkout request")
	}
	if fc == nil {
		return encodeFoodExtension(&r.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, nil)
	}
	return encodeFoodExtension(&r.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, fc)
}

// FoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodTipExtension returns the typed dev.ucp.food.tip extension block if present on Order.
func (o *Order) FoodTipExtension() (*FoodTipExtension, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodTipExtension](o.Extensions, FoodTipExtensionID, foodTipShortKey)
}

// SetFoodTipExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodTipExtension attaches a typed dev.ucp.food.tip extension block onto Order.
func (o *Order) SetFoodTipExtension(tip *FoodTipExtension) error {
	if o == nil {
		return errors.New("schema: nil order")
	}
	if tip == nil {
		return encodeFoodExtension(&o.Extensions, FoodTipExtensionID, foodTipShortKey, nil)
	}
	return encodeFoodExtension(&o.Extensions, FoodTipExtensionID, foodTipShortKey, tip)
}

// FoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodFulfillmentExtension returns the typed dev.ucp.food.fulfillment extension block if present on Order.
func (o *Order) FoodFulfillmentExtension() (*FoodFulfillmentExtension, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodFulfillmentExtension](o.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey)
}

// SetFoodFulfillmentExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodFulfillmentExtension attaches a typed dev.ucp.food.fulfillment extension block onto Order.
func (o *Order) SetFoodFulfillmentExtension(f *FoodFulfillmentExtension) error {
	if o == nil {
		return errors.New("schema: nil order")
	}
	if f == nil {
		return encodeFoodExtension(&o.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, nil)
	}
	return encodeFoodExtension(&o.Extensions, FoodFulfillmentExtensionID, foodFulfillmentShortKey, f)
}

// FoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodCheckoutExtension returns the typed dev.ucp.food.checkout extension block if present on Order.
func (o *Order) FoodCheckoutExtension() (*FoodCheckoutExtension, bool, error) {
	if o == nil {
		return nil, false, nil
	}
	return decodeFoodExtension[FoodCheckoutExtension](o.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey)
}

// SetFoodCheckoutExtension is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodCheckoutExtension attaches a typed dev.ucp.food.checkout extension block onto Order.
func (o *Order) SetFoodCheckoutExtension(fc *FoodCheckoutExtension) error {
	if o == nil {
		return errors.New("schema: nil order")
	}
	if fc == nil {
		return encodeFoodExtension(&o.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, nil)
	}
	return encodeFoodExtension(&o.Extensions, FoodCheckoutExtensionID, foodCheckoutShortKey, fc)
}

// FoodMenuItem is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodMenuItem returns dietary, allergen, and modifier metadata from CatalogItem.
func (c *CatalogItem) FoodMenuItem() (*FoodMenuItemMetadata, bool, error) {
	return GetFoodMenuItem(c)
}

// SetFoodMenuItem is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodMenuItem attaches dietary, allergen, and modifier metadata onto CatalogItem.
func (c *CatalogItem) SetFoodMenuItem(meta *FoodMenuItemMetadata) error {
	return SetFoodMenuItem(c, meta)
}

// FoodCustomization is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// FoodCustomization returns food item customizations from LineItem.
func (li *LineItem) FoodCustomization() (*FoodLineItemCustomization, bool, error) {
	return GetFoodLineItemCustomization(li)
}

// SetFoodCustomization is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// SetFoodCustomization attaches food item customizations onto LineItem.
func (li *LineItem) SetFoodCustomization(cust *FoodLineItemCustomization) error {
	return SetFoodLineItemCustomization(li, cust)
}

// CalculateFoodTipBps is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// CalculateFoodTipBps computes a minor-unit tip amount from a minor-unit
// baseAmount and integer basis points (0..10000, where 1500 = 15.00%) using
// exact integer half-up rounding without floating-point arithmetic.
func CalculateFoodTipBps(baseAmount, percentageBps int64) (int64, error) {
	if baseAmount < 0 {
		return 0, fmt.Errorf("%w: base amount %d must be non-negative", ErrFoodTipInvalid, baseAmount)
	}
	if percentageBps < 0 || percentageBps > 10000 {
		return 0, fmt.Errorf("%w: percentage_bps %d must be between 0 and 10000", ErrFoodTipInvalid, percentageBps)
	}
	if baseAmount == 0 || percentageBps == 0 {
		return 0, nil
	}
	if baseAmount > (math.MaxInt64-5000)/percentageBps {
		return 0, fmt.Errorf("%w: tip calculation overflow", ErrFoodTipInvalid)
	}
	return (baseAmount*percentageBps + 5000) / 10000, nil
}

// ResolveFoodTipAmount is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ResolveFoodTipAmount validates tip and returns its canonical minor-unit tip
// amount, enforcing consistency across mode, selected_preset_id, presets,
// amount, custom_amount, and min_amount/max_amount bounds.
func ResolveFoodTipAmount(tip *FoodTipExtension) (amount int64, present bool, err error) {
	if tip == nil {
		return 0, false, nil
	}
	if err := tip.Validate(); err != nil {
		return 0, false, fmt.Errorf("%w: %w", ErrFoodTipInvalid, err)
	}
	if tip.MinAmount != nil && tip.MaxAmount != nil && *tip.MinAmount > *tip.MaxAmount {
		return 0, false, fmt.Errorf("%w: min_amount %d exceeds max_amount %d", ErrFoodTipInvalid, *tip.MinAmount, *tip.MaxAmount)
	}

	switch tip.Mode {
	case "none":
		if tip.Amount != nil && *tip.Amount != 0 {
			return 0, false, fmt.Errorf("%w: mode \"none\" requires zero amount, got %d", ErrFoodTipMismatch, *tip.Amount)
		}
		if tip.CustomAmount != nil && *tip.CustomAmount != 0 {
			return 0, false, fmt.Errorf("%w: mode \"none\" requires zero custom_amount, got %d", ErrFoodTipMismatch, *tip.CustomAmount)
		}
		if tip.SelectedPresetID != "" {
			return 0, false, fmt.Errorf("%w: mode \"none\" cannot select preset %q", ErrFoodTipInvalid, tip.SelectedPresetID)
		}
		return 0, true, nil

	case "preset":
		if tip.SelectedPresetID == "" {
			if tip.Amount != nil {
				amount = *tip.Amount
				present = true
			}
		} else {
			preset, found := findFoodTipPreset(tip.Presets, tip.SelectedPresetID)
			if !found {
				if len(tip.Presets) > 0 {
					return 0, false, fmt.Errorf("%w: selected_preset_id %q not found in presets", ErrFoodTipInvalid, tip.SelectedPresetID)
				}
				if tip.Amount == nil {
					return 0, false, fmt.Errorf("%w: selected_preset_id %q requires presets or explicit amount", ErrFoodTipInvalid, tip.SelectedPresetID)
				}
				amount = *tip.Amount
				present = true
			} else {
				if tip.Amount != nil && *tip.Amount != preset.Amount {
					return 0, false, fmt.Errorf("%w: amount %d does not match preset %q amount %d", ErrFoodTipMismatch, *tip.Amount, preset.ID, preset.Amount)
				}
				amount = preset.Amount
				present = true
			}
		}

	case "custom":
		if tip.CustomAmount != nil && tip.Amount != nil && *tip.CustomAmount != *tip.Amount {
			return 0, false, fmt.Errorf("%w: amount %d does not match custom_amount %d", ErrFoodTipMismatch, *tip.Amount, *tip.CustomAmount)
		}
		switch {
		case tip.CustomAmount != nil:
			amount = *tip.CustomAmount
			present = true
		case tip.Amount != nil:
			amount = *tip.Amount
			present = true
		default:
			return 0, false, fmt.Errorf("%w: mode \"custom\" requires custom_amount or amount", ErrFoodTipInvalid)
		}

	default:
		if tip.SelectedPresetID != "" {
			preset, found := findFoodTipPreset(tip.Presets, tip.SelectedPresetID)
			if found {
				if tip.Amount != nil && *tip.Amount != preset.Amount {
					return 0, false, fmt.Errorf("%w: amount %d does not match preset %q amount %d", ErrFoodTipMismatch, *tip.Amount, preset.ID, preset.Amount)
				}
				amount = preset.Amount
				present = true
			} else if len(tip.Presets) > 0 {
				return 0, false, fmt.Errorf("%w: selected_preset_id %q not found in presets", ErrFoodTipInvalid, tip.SelectedPresetID)
			}
		}
		if tip.CustomAmount != nil {
			if tip.Amount != nil && *tip.CustomAmount != *tip.Amount {
				return 0, false, fmt.Errorf("%w: amount %d does not match custom_amount %d", ErrFoodTipMismatch, *tip.Amount, *tip.CustomAmount)
			}
			if present && amount != *tip.CustomAmount {
				return 0, false, fmt.Errorf("%w: custom_amount %d does not match preset amount %d", ErrFoodTipMismatch, *tip.CustomAmount, amount)
			}
			amount = *tip.CustomAmount
			present = true
		} else if !present && tip.Amount != nil {
			amount = *tip.Amount
			present = true
		}
	}

	if present {
		if amount < 0 {
			return 0, false, fmt.Errorf("%w: tip amount %d must be non-negative", ErrFoodTipInvalid, amount)
		}
		if tip.MinAmount != nil && amount < *tip.MinAmount {
			return 0, false, fmt.Errorf("%w: tip amount %d is below min_amount %d", ErrFoodTipInvalid, amount, *tip.MinAmount)
		}
		if tip.MaxAmount != nil && amount > *tip.MaxAmount {
			return 0, false, fmt.Errorf("%w: tip amount %d exceeds max_amount %d", ErrFoodTipInvalid, amount, *tip.MaxAmount)
		}
	}
	return amount, present, nil
}

func findFoodTipPreset(presets []FoodTipPreset, id string) (FoodTipPreset, bool) {
	for _, p := range presets {
		if p.ID == id {
			return p, true
		}
	}
	return FoodTipPreset{}, false
}

// ValidateFoodTipTotals is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateFoodTipTotals verifies that checkout totals ("tip" line) stay
// consistent with the dev.ucp.food.tip minor-unit amount and currency.
func ValidateFoodTipTotals(totals []Total, currency string, tip *FoodTipExtension) error {
	var tipRowAmount int64
	tipRowCount := 0
	var totalAmount int64
	hasTotal := false

	totalRowCount := 0
	for _, t := range totals {
		switch t.Type {
		case TotalTypeTip:
			if t.Amount < 0 {
				return fmt.Errorf("%w: negative tip total amount %d", ErrFoodTipInvalid, t.Amount)
			}
			tipRowCount++
			tipRowAmount = t.Amount
		case "total":
			if t.Amount < 0 {
				return fmt.Errorf("%w: negative total amount %d", ErrFoodTipInvalid, t.Amount)
			}
			totalRowCount++
			totalAmount = t.Amount
			hasTotal = true
		}
	}
	if totalRowCount > 1 {
		return fmt.Errorf("%w: multiple total lines (%d) are not permitted", ErrFoodTipMismatch, totalRowCount)
	}
	if tipRowCount > 1 {
		return fmt.Errorf("%w: multiple tip total lines (%d) are not permitted", ErrFoodTipMismatch, tipRowCount)
	}
	hasTipRow := tipRowCount == 1

	if tip == nil {
		return nil
	}

	if tip.Currency != "" && currency != "" && tip.Currency != currency {
		return fmt.Errorf("%w: tip currency %q does not match checkout currency %q", ErrFoodTipMismatch, tip.Currency, currency)
	}

	resolvedTip, hasResolvedTip, err := ResolveFoodTipAmount(tip)
	if err != nil {
		return err
	}

	if hasResolvedTip {
		if hasTipRow && tipRowAmount != resolvedTip {
			return fmt.Errorf("%w: totals[type=%q] amount %d does not match dev.ucp.food.tip amount %d", ErrFoodTipMismatch, TotalTypeTip, tipRowAmount, resolvedTip)
		}
		if resolvedTip > 0 && !hasTipRow && tip.Timing != "post_checkout" {
			return fmt.Errorf("%w: dev.ucp.food.tip amount %d is missing matching totals[type=%q] line", ErrFoodTipMismatch, resolvedTip, TotalTypeTip)
		}
	}
	if hasTotal && hasTipRow && totalAmount >= 0 && tipRowAmount > totalAmount {
		return fmt.Errorf("%w: totals[type=%q] amount %d exceeds checkout total %d", ErrFoodTipMismatch, TotalTypeTip, tipRowAmount, totalAmount)
	}
	return nil
}

// ValidateFoodCheckoutTotals is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateFoodCheckoutTotals verifies that c.Totals ("tip" line) stays
// consistent with any dev.ucp.food.tip extension attached to c.
func ValidateFoodCheckoutTotals(c *Checkout) error {
	if c == nil {
		return errors.New("schema: nil checkout")
	}
	tip, ok, err := GetFoodTip(c)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFoodTipInvalid, err)
	}
	if !ok {
		return ValidateFoodTipTotals(c.Totals, c.Currency, nil)
	}
	return ValidateFoodTipTotals(c.Totals, c.Currency, tip)
}

// ValidateFoodCheckoutRaw is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateFoodCheckoutRaw validates tip total consistency directly on raw
// checkout JSON bytes without modifying untouched fields. It is a fast no-op
// for non-food checkouts that carry neither a food tip extension nor a tip total.
func ValidateFoodCheckoutRaw(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	if !bytes.Contains(trimmed, []byte(`\u`)) &&
		!bytes.Contains(trimmed, []byte(FoodTipExtensionID)) &&
		!bytes.Contains(trimmed, []byte(foodTipShortKey)) &&
		!bytes.Contains(trimmed, []byte(`"`+TotalTypeTip+`"`)) {
		return nil
	}

	env, err := ParseEnvelope(trimmed)
	if err != nil {
		return fmt.Errorf("%w: parsing checkout envelope: %w", ErrFoodTipInvalid, err)
	}
	return ValidateFoodCheckoutEnvelope(env)
}

type foodEnvelopeGetter interface {
	Get(key string) (json.RawMessage, bool)
}

// ValidateFoodCheckoutEnvelope is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateFoodCheckoutEnvelope validates tip total consistency on an already
// parsed top-level checkout envelope without re-parsing raw JSON bytes or
// scanning the entire body.
func ValidateFoodCheckoutEnvelope(env *ParsedEnvelope) error {
	if env == nil {
		return nil
	}
	return validateFoodCheckoutEnvelopeGetter(env)
}

// ValidateFoodCheckoutTopLevelEnvelope is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ValidateFoodCheckoutTopLevelEnvelope validates tip total consistency on an
// already parsed [TopLevelEnvelope] without re-parsing raw JSON bytes or
// scanning the entire body.
func ValidateFoodCheckoutTopLevelEnvelope(env *TopLevelEnvelope) error {
	if env == nil {
		return nil
	}
	return validateFoodCheckoutEnvelopeGetter(env)
}

func validateFoodCheckoutEnvelopeGetter(env foodEnvelopeGetter) error {
	rawPrimary, hasPrimaryKey := env.Get(FoodTipExtensionID)
	rawShort, hasShortKey := env.Get(foodTipShortKey)
	rawTotals, hasTotalsKey := env.Get("totals")

	// Fast path for non-food checkouts: top-level keys in ParsedEnvelope and
	// TopLevelEnvelope are already JSON-unescaped, so we only need to check
	// totals for a tip total or a \u escape sequence inside totals.
	if !hasPrimaryKey && !hasShortKey {
		if !hasTotalsKey || len(rawTotals) == 0 || bytes.Equal(rawTotals, []byte("null")) {
			return nil
		}
		if !bytes.Contains(rawTotals, []byte(`"`+TotalTypeTip+`"`)) && !bytes.Contains(rawTotals, []byte(`\u`)) {
			return nil
		}
	}

	var tip *FoodTipExtension
	var hasPrimary, hasShort bool
	if hasPrimaryKey && len(rawPrimary) > 0 && !bytes.Equal(rawPrimary, []byte("null")) {
		var parsed FoodTipExtension
		if err := json.Unmarshal(rawPrimary, &parsed); err != nil {
			return fmt.Errorf("%w: decoding %s: %w", ErrFoodTipInvalid, FoodTipExtensionID, err)
		}
		tip = &parsed
		hasPrimary = true
	}
	if hasShortKey && len(rawShort) > 0 && !bytes.Equal(rawShort, []byte("null")) {
		var parsed FoodTipExtension
		if err := json.Unmarshal(rawShort, &parsed); err != nil {
			return fmt.Errorf("%w: decoding %s: %w", ErrFoodTipInvalid, foodTipShortKey, err)
		}
		if hasPrimary {
			amtPrimary, okPrimary, errPrimary := ResolveFoodTipAmount(tip)
			if errPrimary != nil {
				return errPrimary
			}
			amtShort, okShort, errShort := ResolveFoodTipAmount(&parsed)
			if errShort != nil {
				return errShort
			}
			if okPrimary && okShort && amtPrimary != amtShort {
				return fmt.Errorf("%w: conflicting %s (%d) and %s (%d) tip amounts", ErrFoodTipMismatch, FoodTipExtensionID, amtPrimary, foodTipShortKey, amtShort)
			}
		} else {
			tip = &parsed
		}
		hasShort = true
	}

	var totals []Total
	if hasTotalsKey && len(rawTotals) > 0 && !bytes.Equal(rawTotals, []byte("null")) {
		if err := json.Unmarshal(rawTotals, &totals); err != nil {
			if hasPrimary || hasShort {
				return fmt.Errorf("%w: decoding totals: %w", ErrFoodTipInvalid, err)
			}
			return nil
		}
	}

	var currency string
	if rawCurr, ok := env.Get("currency"); ok && len(rawCurr) > 0 && !bytes.Equal(rawCurr, []byte("null")) {
		if err := json.Unmarshal(rawCurr, &currency); err != nil {
			return fmt.Errorf("%w: decoding currency: %w", ErrFoodTipInvalid, err)
		}
	}

	return ValidateFoodTipTotals(totals, currency, tip)
}

func validateKnownFoodExtensions(ext map[string]json.RawMessage) error {
	if len(ext) == 0 {
		return nil
	}
	var errs []error
	checkObj := func(key string, dst interface{ Validate() error }) {
		raw, ok := ext[key]
		if !ok {
			return
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return
		}
		if trimmed[0] != '{' {
			errs = append(errs, fmt.Errorf("%s: expected JSON object", key))
			return
		}
		if err := json.Unmarshal(trimmed, dst); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
			return
		}
		if err := dst.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
	}

	checkObj(FoodServiceID, &FoodExtension{})
	checkObj(foodShortKey, &FoodExtension{})
	checkObj(FoodCheckoutExtensionID, &FoodCheckoutExtension{})
	checkObj(foodCheckoutShortKey, &FoodCheckoutExtension{})
	checkObj(FoodFulfillmentExtensionID, &FoodFulfillmentExtension{})
	checkObj(foodFulfillmentShortKey, &FoodFulfillmentExtension{})
	checkObj(FoodTipExtensionID, &FoodTipExtension{})
	checkObj(foodTipShortKey, &FoodTipExtension{})
	checkObj(FoodMenuExtensionID, &FoodMenuItemMetadata{})
	checkObj(foodMenuShortKey, &FoodMenuItemMetadata{})
	return errors.Join(errs...)
}
