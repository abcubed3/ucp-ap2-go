//go:build !ucpdraft

package transport

import (
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
)

type draftProfileBuildConfig struct{}

func applyDraftProfileLodgingCaps(cfg *profileBuildConfig, _ string, _ map[string][]discovery.CapabilityEntry) {
	_ = cfg.draftProfileBuildConfig
}

func applyDraftProfileFood(_ *profileBuildConfig, _ discovery.URLValidationOptions, _ map[string][]discovery.CapabilityEntry, _ map[string][]discovery.ServiceBinding) error {
	return nil
}

func applyDraftProfileLodging(_ *profileBuildConfig, _ string, _ discovery.URLValidationOptions, _ map[string][]discovery.CapabilityEntry, _ map[string][]discovery.ServiceBinding) error {
	return nil
}

func validateFoodCheckoutEnvelope(_ *schema.ParsedEnvelope) error {
	return nil
}

func isDraftBadRequestError(_ error) bool {
	return false
}

func isDraftUnprocessableError(_ error) bool {
	return false
}

func checkoutOperationCapabilities() []string {
	return []string{schema.CapabilityCheckoutID}
}
