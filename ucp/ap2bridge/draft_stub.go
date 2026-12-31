//go:build !ucpdraft

package ap2bridge

import "ucp.abcubed3.dev/schema"

func validateFoodCheckoutTopLevelEnvelope(_ *schema.TopLevelEnvelope) error {
	return nil
}
