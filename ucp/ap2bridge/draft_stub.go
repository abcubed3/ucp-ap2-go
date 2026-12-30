//go:build !ucpdraft

package ap2bridge

import "ucp.abcubed3.dev/schema"

func validateFoodCheckoutEnvelope(_ *schema.ParsedEnvelope) error {
	return nil
}
