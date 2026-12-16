package negotiate

import (
	"slices"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// A2ASkillDescriptor describes a canonical A2A skill derived from a UCP
// capability identifier.
type A2ASkillDescriptor struct {
	ID          string
	Name        string
	Description string
	Tags        []string
	Operations  []string
}

var standardA2ASkills = map[string]A2ASkillDescriptor{
	schema.CapabilityCheckoutID: {
		ID:          schema.CapabilityCheckoutID,
		Name:        "UCP Checkout",
		Description: "Create, inspect, update, complete, and cancel UCP checkout sessions.",
		Tags:        []string{"ucp", "commerce", "checkout"},
		Operations:  []string{"create_checkout", "get_checkout", "update_checkout", "complete_checkout", "cancel_checkout"},
	},
	schema.CapabilityCartID: {
		ID:          schema.CapabilityCartID,
		Name:        "UCP Cart",
		Description: "Create, inspect, update, and cancel UCP shopping carts.",
		Tags:        []string{"ucp", "commerce", "cart"},
		Operations:  []string{"create_cart", "get_cart", "update_cart", "cancel_cart"},
	},
	schema.CapabilityCatalogID: {
		ID:          schema.CapabilityCatalogID,
		Name:        "UCP Catalog",
		Description: "Search and look up products in the merchant catalog.",
		Tags:        []string{"ucp", "commerce", "catalog"},
		Operations:  []string{"search_catalog", "lookup_catalog", "get_product", "lookup_catalog_item"},
	},
	schema.CapabilityCatalogSearchID: {
		ID:          schema.CapabilityCatalogSearchID,
		Name:        "UCP Catalog Search",
		Description: "Search products in the merchant catalog.",
		Tags:        []string{"ucp", "commerce", "catalog", "search"},
		Operations:  []string{"search_catalog"},
	},
	schema.CapabilityCatalogLookupID: {
		ID:          schema.CapabilityCatalogLookupID,
		Name:        "UCP Catalog Lookup",
		Description: "Look up products and product details by identifier.",
		Tags:        []string{"ucp", "commerce", "catalog", "lookup"},
		Operations:  []string{"lookup_catalog", "get_product"},
	},
	schema.CapabilityLocationID: {
		ID:          schema.CapabilityLocationID,
		Name:        "UCP Locations",
		Description: "Search and look up merchant store and fulfillment locations.",
		Tags:        []string{"ucp", "common", "location"},
		Operations:  []string{"search_locations", "lookup_location", "lookup_locations"},
	},
	schema.CapabilityLocationSearchID: {
		ID:          schema.CapabilityLocationSearchID,
		Name:        "UCP Location Search",
		Description: "Search merchant store and fulfillment locations.",
		Tags:        []string{"ucp", "common", "location", "search"},
		Operations:  []string{"search_locations"},
	},
	schema.CapabilityLocationLookupID: {
		ID:          schema.CapabilityLocationLookupID,
		Name:        "UCP Location Lookup",
		Description: "Look up merchant store and fulfillment locations by identifier.",
		Tags:        []string{"ucp", "common", "location", "lookup"},
		Operations:  []string{"lookup_location", "lookup_locations"},
	},
	schema.CapabilityAskID: {
		ID:          schema.CapabilityAskID,
		Name:        "UCP Ask",
		Description: "Answer read-only product, store, and policy questions.",
		Tags:        []string{"ucp", "common", "ask"},
		Operations:  []string{"ask"},
	},
	schema.CapabilityOrderID: {
		ID:          schema.CapabilityOrderID,
		Name:        "UCP Orders",
		Description: "Inspect, update, and cancel confirmed UCP orders.",
		Tags:        []string{"ucp", "commerce", "order"},
		Operations:  []string{"get_order", "update_order", "cancel_order"},
	},
	schema.AP2MandateExtensionID: {
		ID:          schema.AP2MandateExtensionID,
		Name:        "AP2 Mandates",
		Description: "Verify cryptographic AP2 v0.2 checkout and payment mandates and issue signed receipts.",
		Tags:        []string{"ucp", "ap2", "mandate", "payments"},
		Operations:  []string{"complete_checkout"},
	},
}

// SkillForCapability returns the canonical [A2ASkillDescriptor] for a standard
// UCP capability or extension identifier.
func SkillForCapability(capabilityID string) (A2ASkillDescriptor, bool) {
	desc, ok := standardA2ASkills[capabilityID]
	if !ok {
		return A2ASkillDescriptor{}, false
	}
	desc.Tags = slices.Clone(desc.Tags)
	desc.Operations = slices.Clone(desc.Operations)
	return desc, true
}

// SkillsForCapabilities returns deterministic, sorted [A2ASkillDescriptor]
// values for all recognized UCP capability identifiers in capabilityIDs.
func SkillsForCapabilities(capabilityIDs []string) []A2ASkillDescriptor {
	if len(capabilityIDs) == 0 {
		return nil
	}
	unique := make([]string, 0, len(capabilityIDs))
	seen := make(map[string]struct{}, len(capabilityIDs))
	for _, id := range capabilityIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		if _, ok := standardA2ASkills[id]; !ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	slices.Sort(unique)
	out := make([]A2ASkillDescriptor, 0, len(unique))
	for _, id := range unique {
		if desc, ok := SkillForCapability(id); ok {
			out = append(out, desc)
		}
	}
	return out
}

// A2ASkills returns deterministic, sorted [A2ASkillDescriptor] values for all
// active capabilities and extensions in s.
func (s *NegotiatedSession) A2ASkills() []A2ASkillDescriptor {
	if s == nil {
		return nil
	}
	return SkillsForCapabilities(s.ActiveNames())
}
