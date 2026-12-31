//go:build ucpdraft

package ap2bridge

import (
	"bytes"
	"encoding/json"
	"fmt"

	"ucp.abcubed3.dev/schema"
)

// ExtractCheckoutDisclosuresRaw is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// ExtractCheckoutDisclosuresRaw parses rawCheckout and extracts all active
// pre-checkout disclosures (including dev.ucp.lodging.policy.cancellation
// entries targeted via applies_to) so callers can surface itemized refund
// deadlines and penalty amounts to the buyer before AP2 mandate signing.
func ExtractCheckoutDisclosuresRaw(rawCheckout []byte) ([]schema.CheckoutDisclosure, error) {
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}
	var chk schema.Checkout
	if err := json.Unmarshal(rawCheckout, &chk); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	return schema.ExtractDisclosures(&chk)
}

// PreserveLodgingExtensionsOnOrder is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// PreserveLodgingExtensionsOnOrder copies validated dev.ucp.lodging.booking and
// dev.ucp.lodging.policy.cancellation extensions from checkout onto order when
// not already present on order, preserving disclosure terms on confirmation
// orders alongside AP2 receipts.
func PreserveLodgingExtensionsOnOrder(checkout *schema.Checkout, order *schema.Order) error {
	if checkout == nil || order == nil {
		return nil
	}
	if booking, ok, err := checkout.LodgingBooking(); err != nil {
		return err
	} else if ok {
		if err := schema.ValidateLodgingBooking(booking); err != nil {
			return err
		}
		if _, exists, _ := order.LodgingBooking(); !exists {
			if err := order.SetLodgingBooking(booking); err != nil {
				return err
			}
		}
	}
	if policies, ok, err := checkout.LodgingCancellationPolicies(); err != nil {
		return err
	} else if ok {
		var stay *schema.StayPeriod
		if booking, hasB, bErr := checkout.LodgingBooking(); bErr == nil && hasB {
			stay = &booking.Stay
		}
		for i := range policies {
			if err := schema.ValidateCancellationPolicy(&policies[i], stay); err != nil {
				return err
			}
		}
		if _, exists, _ := order.LodgingCancellationPolicies(); !exists {
			if err := order.SetLodgingCancellationPolicies(policies); err != nil {
				return err
			}
		}
	}
	return nil
}

// PreserveLodgingExtensionsOnOrderRaw is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// PreserveLodgingExtensionsOnOrderRaw splices top-level dev.ucp.lodging.booking
// and dev.ucp.lodging.policy.cancellation extension payloads from rawCheckout
// onto its nested "order" JSON object when absent, preserving untouched JSON
// bytes byte-for-byte.
func PreserveLodgingExtensionsOnOrderRaw(rawCheckout []byte) ([]byte, error) {
	if len(bytes.TrimSpace(rawCheckout)) == 0 {
		return nil, fmt.Errorf("%w: empty checkout JSON", ErrInvalidCheckoutJSON)
	}
	top, err := schema.ParseTopLevelEnvelope(rawCheckout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCheckoutJSON, err)
	}
	rawOrder, hasOrder := top["order"]
	if !hasOrder || !isObjectJSON(rawOrder) {
		return bytes.Clone(rawCheckout), nil
	}

	orderTop, err := schema.ParseTopLevelEnvelope(rawOrder)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding order object: %w", ErrInvalidCheckoutJSON, err)
	}
	orderUpdates := make(map[string]json.RawMessage)
	for _, key := range []string{schema.LodgingBookingExtensionID, schema.LodgingCancellationExtensionID} {
		val, presentOnCheckout := top[key]
		if !presentOnCheckout || len(bytes.TrimSpace(val)) == 0 || bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			continue
		}
		if existing, presentOnOrder := orderTop[key]; !presentOnOrder || len(bytes.TrimSpace(existing)) == 0 || bytes.Equal(bytes.TrimSpace(existing), []byte("null")) {
			orderUpdates[key] = val
		}
	}
	if len(orderUpdates) == 0 {
		return bytes.Clone(rawCheckout), nil
	}
	updatedOrder, err := schema.SpliceTopLevelFields(rawOrder, orderUpdates)
	if err != nil {
		return nil, fmt.Errorf("splicing lodging extensions onto order: %w", err)
	}
	updatedCheckout, err := schema.SpliceTopLevelFields(rawCheckout, map[string]json.RawMessage{
		"order": updatedOrder,
	})
	if err != nil {
		return nil, fmt.Errorf("splicing updated order onto checkout: %w", err)
	}
	return updatedCheckout, nil
}

func validateFoodCheckoutTopLevelEnvelope(env *schema.TopLevelEnvelope) error {
	return schema.ValidateFoodCheckoutTopLevelEnvelope(env)
}
