//go:build ucpdraft

package transport

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
)

// DefaultFoodService is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DefaultFoodService is the UCP draft food vertical service key hosting
// food capabilities (dev.ucp.food.checkout, dev.ucp.food.fulfillment,
// dev.ucp.food.tip).
const DefaultFoodService = schema.FoodServiceID

// DefaultLodgingService is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DefaultLodgingService is the UCP Draft lodging vertical service key hosting
// dev.ucp.lodging.* capabilities.
const DefaultLodgingService = schema.ServiceLodgingID

type draftProfileBuildConfig struct {
	foodRESTEndpoint    string
	foodMCPEndpoint     string
	foodA2AEndpoint     string
	foodCapabilities    []string
	foodVersion         string
	lodgingRESTEndpoint string
	lodgingMCPEndpoint  string
	lodgingA2AEndpoint  string
	lodgingEnabled      bool
	lodgingCancellation bool
}

// WithProfileFoodRESTEndpoint is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileFoodRESTEndpoint declares the REST transport endpoint for the
// dev.ucp.food draft service on the built profile. When omitted and dev.ucp.food
// capabilities are declared, it defaults to [WithProfileRESTEndpoint].
func WithProfileFoodRESTEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodRESTEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodMCPEndpoint is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileFoodMCPEndpoint declares the MCP transport endpoint for the
// dev.ucp.food draft service on the built profile. When omitted and dev.ucp.food
// capabilities are declared, it defaults to [WithProfileMCPEndpoint].
func WithProfileFoodMCPEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodMCPEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodA2AEndpoint is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileFoodA2AEndpoint declares the A2A transport endpoint for the
// dev.ucp.food draft service on the built profile. When omitted and dev.ucp.food
// capabilities are declared, it defaults to [WithProfileA2AEndpoint].
func WithProfileFoodA2AEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodA2AEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileFoodCapabilities is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileFoodCapabilities opts in to advertising draft dev.ucp.food.*
// capabilities (such as [schema.CapabilityFoodCheckoutID],
// [schema.FoodFulfillmentExtensionID], and [schema.FoodTipExtensionID]) and
// registers the dev.ucp.food service bindings on the built profile.
// When called with no arguments, it registers checkout, fulfillment, and tip.
func WithProfileFoodCapabilities(caps ...string) ProfileOption {
	return func(c *profileBuildConfig) {
		if len(caps) == 0 {
			c.foodCapabilities = append(c.foodCapabilities,
				schema.CapabilityFoodCheckoutID,
				schema.FoodFulfillmentExtensionID,
				schema.FoodTipExtensionID,
			)
			return
		}
		for _, capID := range caps {
			if trimmed := strings.TrimSpace(capID); trimmed != "" {
				c.foodCapabilities = append(c.foodCapabilities, trimmed)
			}
		}
	}
}

// WithProfileFoodVersion is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileFoodVersion overrides the version label advertised on draft
// dev.ucp.food service bindings and capabilities (defaults to "draft").
func WithProfileFoodVersion(version string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.foodVersion = strings.TrimSpace(version)
	}
}

// WithProfileLodgingCapabilities is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileLodgingCapabilities advertises UCP Draft lodging vertical
// capabilities (dev.ucp.lodging, dev.ucp.lodging.booking, and optionally
// dev.ucp.lodging.policy.cancellation) and registers [DefaultLodgingService]
// bindings on the built profile.
func WithProfileLodgingCapabilities(includeCancellationPolicy bool) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingEnabled = true
		c.lodgingCancellation = includeCancellationPolicy
	}
}

// WithProfileLodgingRESTEndpoint is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileLodgingRESTEndpoint declares the REST transport endpoint for the
// dev.ucp.lodging service on the built profile. When omitted, lodging
// capabilities default to the endpoint configured by [WithProfileRESTEndpoint].
func WithProfileLodgingRESTEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingRESTEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileLodgingMCPEndpoint is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileLodgingMCPEndpoint declares the MCP transport endpoint for the
// dev.ucp.lodging service on the built profile. When omitted, lodging
// capabilities default to the endpoint configured by [WithProfileMCPEndpoint].
func WithProfileLodgingMCPEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingMCPEndpoint = strings.TrimSpace(endpoint)
	}
}

// WithProfileLodgingA2AEndpoint is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// WithProfileLodgingA2AEndpoint declares the A2A transport endpoint for the
// dev.ucp.lodging service on the built profile. When omitted, lodging
// capabilities default to the endpoint configured by [WithProfileA2AEndpoint].
func WithProfileLodgingA2AEndpoint(endpoint string) ProfileOption {
	return func(c *profileBuildConfig) {
		c.lodgingA2AEndpoint = strings.TrimSpace(endpoint)
	}
}

// DiscoverFoodServiceBindings is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DiscoverFoodServiceBindings extracts and validates transport bindings for
// [DefaultFoodService] from profile, falling back to [DefaultShoppingService]
// when a profile advertises dev.ucp.food.* extensions over the shopping service.
func DiscoverFoodServiceBindings(profile *discovery.Profile) (ServiceBindings, error) {
	return DiscoverFoodServiceBindingsWithOptions(profile, discovery.URLValidationOptions{})
}

// DiscoverFoodServiceBindingsWithOptions is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DiscoverFoodServiceBindingsWithOptions extracts and validates transport
// bindings for [DefaultFoodService] from profile using opts, falling back to
// [DefaultShoppingService] when a profile omits [DefaultFoodService].
func DiscoverFoodServiceBindingsWithOptions(profile *discovery.Profile, opts discovery.URLValidationOptions) (ServiceBindings, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil discovery profile", ErrInvalidRequest)
	}
	if len(profile.UCP.Services[DefaultFoodService]) > 0 {
		return DiscoverServiceBindingsWithOptions(profile, DefaultFoodService, opts)
	}
	return DiscoverServiceBindingsWithOptions(profile, DefaultShoppingService, opts)
}

// DiscoverLodgingServiceBindings is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DiscoverLodgingServiceBindings extracts and validates transport bindings for
// [DefaultLodgingService] from profile, falling back to [DefaultShoppingService]
// when a profile advertises lodging capabilities without a separate service entry.
func DiscoverLodgingServiceBindings(profile *discovery.Profile) (ServiceBindings, error) {
	return DiscoverLodgingServiceBindingsWithOptions(profile, discovery.URLValidationOptions{})
}

// DiscoverLodgingServiceBindingsWithOptions is EXPERIMENTAL (UCP draft-verticals-2026-11; requires -tags ucpdraft; signatures may change without a major version bump).
// DiscoverLodgingServiceBindingsWithOptions extracts and validates transport
// bindings for [DefaultLodgingService] from profile using opts, falling back to
// [DefaultShoppingService] when a profile omits [DefaultLodgingService].
func DiscoverLodgingServiceBindingsWithOptions(profile *discovery.Profile, opts discovery.URLValidationOptions) (ServiceBindings, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil discovery profile", ErrInvalidRequest)
	}
	if len(profile.UCP.Services[DefaultLodgingService]) > 0 {
		return DiscoverServiceBindingsWithOptions(profile, DefaultLodgingService, opts)
	}
	return DiscoverServiceBindingsWithOptions(profile, DefaultShoppingService, opts)
}

func applyDraftProfileLodgingCaps(cfg *profileBuildConfig, ver string, caps map[string][]discovery.CapabilityEntry) {
	if cfg.lodgingEnabled {
		lodgingCaps := negotiate.LodgingCapabilities(ver, cfg.lodgingCancellation)
		for _, name := range slices.Sorted(maps.Keys(lodgingCaps)) {
			caps[name] = append(caps[name], lodgingCaps[name]...)
		}
	}
}

func applyDraftProfileFood(cfg *profileBuildConfig, urlOpts discovery.URLValidationOptions, caps map[string][]discovery.CapabilityEntry, services map[string][]discovery.ServiceBinding) error {
	foodVer := cmp.Or(cfg.foodVersion, detectFoodCapabilityVersion(caps), "draft")
	for _, capID := range cfg.foodCapabilities {
		if len(caps[capID]) > 0 {
			continue
		}
		entry := buildFoodCapabilityEntry(capID, foodVer)
		caps[capID] = []discovery.CapabilityEntry{entry}
	}

	if hasFoodServiceCapability(caps) || cfg.foodRESTEndpoint != "" || cfg.foodMCPEndpoint != "" || cfg.foodA2AEndpoint != "" {
		var foodBindings []discovery.ServiceBinding
		foodREST := cmp.Or(cfg.foodRESTEndpoint, cfg.restEndpoint)
		if foodREST != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(foodREST, urlOpts)
			if err != nil {
				return fmt.Errorf("transport: invalid food REST endpoint %q: %w", foodREST, err)
			}
			foodBindings = append(foodBindings, discovery.ServiceBinding{
				Version:   foodVer,
				Spec:      "https://ucp.dev/" + foodVer + "/specification/food",
				Transport: string(TransportREST),
				Schema:    "https://ucp.dev/" + foodVer + "/services/food/rest.openapi.json",
				Endpoint:  u.String(),
			})
		}
		foodMCP := cmp.Or(cfg.foodMCPEndpoint, cfg.mcpEndpoint)
		if foodMCP != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(foodMCP, urlOpts)
			if err != nil {
				return fmt.Errorf("transport: invalid food MCP endpoint %q: %w", foodMCP, err)
			}
			foodBindings = append(foodBindings, discovery.ServiceBinding{
				Version:   foodVer,
				Spec:      "https://ucp.dev/" + foodVer + "/specification/food",
				Transport: string(TransportMCP),
				Schema:    "https://ucp.dev/" + foodVer + "/services/food/mcp.openrpc.json",
				Endpoint:  u.String(),
			})
		}
		foodA2A := cmp.Or(cfg.foodA2AEndpoint, cfg.a2aEndpoint)
		if foodA2A != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(foodA2A, urlOpts)
			if err != nil {
				return fmt.Errorf("transport: invalid food A2A endpoint %q: %w", foodA2A, err)
			}
			foodBindings = append(foodBindings, discovery.ServiceBinding{
				Version:   foodVer,
				Spec:      "https://ucp.dev/" + foodVer + "/specification/food",
				Transport: string(TransportA2A),
				Schema:    "https://ucp.dev/" + foodVer + "/services/food/a2a.agent.json",
				Endpoint:  u.String(),
			})
		}
		if len(foodBindings) > 0 {
			services[DefaultFoodService] = foodBindings
		}
	}
	return nil
}

func applyDraftProfileLodging(cfg *profileBuildConfig, ver string, urlOpts discovery.URLValidationOptions, caps map[string][]discovery.CapabilityEntry, services map[string][]discovery.ServiceBinding) error {
	if hasLodgingServiceCapability(caps) || cfg.lodgingRESTEndpoint != "" || cfg.lodgingMCPEndpoint != "" || cfg.lodgingA2AEndpoint != "" {
		var lodgingBindings []discovery.ServiceBinding
		lodgingREST := cmp.Or(cfg.lodgingRESTEndpoint, cfg.restEndpoint)
		if lodgingREST != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(lodgingREST, urlOpts)
			if err != nil {
				return fmt.Errorf("transport: invalid lodging REST endpoint %q: %w", lodgingREST, err)
			}
			lodgingBindings = append(lodgingBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/draft/specification/lodging",
				Transport: string(TransportREST),
				Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
				Endpoint:  u.String(),
			})
		}
		lodgingMCP := cmp.Or(cfg.lodgingMCPEndpoint, cfg.mcpEndpoint)
		if lodgingMCP != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(lodgingMCP, urlOpts)
			if err != nil {
				return fmt.Errorf("transport: invalid lodging MCP endpoint %q: %w", lodgingMCP, err)
			}
			lodgingBindings = append(lodgingBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/draft/specification/lodging",
				Transport: string(TransportMCP),
				Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
				Endpoint:  u.String(),
			})
		}
		lodgingA2A := cmp.Or(cfg.lodgingA2AEndpoint, cfg.a2aEndpoint)
		if lodgingA2A != "" {
			u, err := discovery.ValidateEndpointURLWithOptions(lodgingA2A, urlOpts)
			if err != nil {
				return fmt.Errorf("transport: invalid lodging A2A endpoint %q: %w", lodgingA2A, err)
			}
			lodgingBindings = append(lodgingBindings, discovery.ServiceBinding{
				Version:   ver,
				Spec:      "https://ucp.dev/draft/specification/lodging",
				Transport: string(TransportA2A),
				Schema:    "https://ucp.dev/draft/schemas/lodging.schema.json",
				Endpoint:  u.String(),
			})
		}
		if len(lodgingBindings) > 0 {
			services[DefaultLodgingService] = lodgingBindings
		}
	}
	return nil
}

func hasFoodServiceCapability(caps map[string][]discovery.CapabilityEntry) bool {
	for name, entries := range caps {
		if len(entries) == 0 {
			continue
		}
		if name == DefaultFoodService || strings.HasPrefix(name, DefaultFoodService+".") {
			return true
		}
	}
	return false
}

func detectFoodCapabilityVersion(caps map[string][]discovery.CapabilityEntry) string {
	for _, name := range slices.Sorted(maps.Keys(caps)) {
		if name != DefaultFoodService && !strings.HasPrefix(name, DefaultFoodService+".") {
			continue
		}
		for _, entry := range caps[name] {
			if strings.TrimSpace(entry.Version) != "" {
				return strings.TrimSpace(entry.Version)
			}
		}
	}
	return ""
}

func buildFoodCapabilityEntry(capID, version string) discovery.CapabilityEntry {
	switch capID {
	case schema.CapabilityFoodCheckoutID:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food/checkout",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.checkout.schema.json",
		}
	case schema.FoodFulfillmentExtensionID:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food/fulfillment",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.fulfillment.schema.json",
			Extends: []string{schema.CapabilityFoodCheckoutID},
		}
	case schema.FoodTipExtensionID:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food/tip",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.tip.schema.json",
			Extends: []string{schema.CapabilityFoodCheckoutID},
		}
	default:
		return discovery.CapabilityEntry{
			Version: version,
			Spec:    "https://ucp.dev/" + version + "/specification/food",
			Schema:  "https://ucp.dev/" + version + "/schemas/food.schema.json",
		}
	}
}

func hasLodgingServiceCapability(caps map[string][]discovery.CapabilityEntry) bool {
	for name, entries := range caps {
		if len(entries) == 0 {
			continue
		}
		if name == DefaultLodgingService || strings.HasPrefix(name, DefaultLodgingService+".") {
			return true
		}
	}
	return false
}

func validateFoodCheckoutEnvelope(env *schema.ParsedEnvelope) error {
	return schema.ValidateFoodCheckoutEnvelope(env)
}

func isDraftBadRequestError(err error) bool {
	return errors.Is(err, schema.ErrInvalidStayDates) ||
		errors.Is(err, schema.ErrInvalidOccupancy) ||
		errors.Is(err, schema.ErrInvalidRefundability) ||
		errors.Is(err, schema.ErrInvalidCancellationPenalty) ||
		errors.Is(err, schema.ErrInvalidPolicyURL) ||
		errors.Is(err, schema.ErrInvalidLodgingAmount)
}

func isDraftUnprocessableError(err error) bool {
	return errors.Is(err, schema.ErrFoodTipMismatch) ||
		errors.Is(err, schema.ErrFoodTipInvalid)
}

func checkoutOperationCapabilities() []string {
	return []string{schema.CapabilityCheckoutID, schema.CapabilityFoodCheckoutID}
}
