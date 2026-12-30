//go:build !ucpdraft

package schema

import "encoding/json"

func validateKnownFoodExtensions(_ map[string]json.RawMessage) error {
	return nil
}

func validateKnownLodgingExtensions(_ map[string]json.RawMessage) error {
	return nil
}
