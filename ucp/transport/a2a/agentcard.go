package a2a

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// AgentInterface declares a supported A2A protocol binding and endpoint URL.
type AgentInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding,omitzero"`
	ProtocolVersion string `json:"protocolVersion,omitzero"`
}

// AgentProvider describes the organization operating the merchant A2A agent.
type AgentProvider struct {
	Organization string `json:"organization"`
	URL          string `json:"url,omitzero"`
}

// AgentExtension declares an A2A extension (such as UCP or AP2) supported by the agent.
type AgentExtension struct {
	URI         string         `json:"uri"`
	Description string         `json:"description,omitzero"`
	Required    bool           `json:"required,omitzero"`
	Params      map[string]any `json:"params,omitzero"`
}

// AgentCapabilities describes A2A protocol features and extensions supported by the agent.
type AgentCapabilities struct {
	Streaming              bool             `json:"streaming,omitzero"`
	PushNotifications      bool             `json:"pushNotifications,omitzero"`
	StateTransitionHistory bool             `json:"stateTransitionHistory,omitzero"`
	Extensions             []AgentExtension `json:"extensions,omitzero"`
}

// AgentSkill describes a discrete UCP commerce skill advertised on an [AgentCard].
type AgentSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitzero"`
	Tags        []string `json:"tags,omitzero"`
	Examples    []string `json:"examples,omitzero"`
	InputModes  []string `json:"inputModes,omitzero"`
	OutputModes []string `json:"outputModes,omitzero"`
}

// AgentCard describes a merchant A2A agent served at /.well-known/agent-card.json.
type AgentCard struct {
	Name                string            `json:"name"`
	Description         string            `json:"description,omitzero"`
	URL                 string            `json:"url,omitzero"`
	Version             string            `json:"version"`
	ProtocolVersion     string            `json:"protocolVersion,omitzero"`
	Provider            *AgentProvider    `json:"provider,omitzero"`
	DocumentationURL    string            `json:"documentationUrl,omitzero"`
	SupportedInterfaces []AgentInterface  `json:"supportedInterfaces,omitzero"`
	Capabilities        AgentCapabilities `json:"capabilities,omitzero"`
	Extensions          []AgentExtension  `json:"extensions,omitzero"`
	DefaultInputModes   []string          `json:"defaultInputModes,omitzero"`
	DefaultOutputModes  []string          `json:"defaultOutputModes,omitzero"`
	Skills              []AgentSkill      `json:"skills,omitzero"`
}

// AgentCardOptions configures [BuildAgentCard].
type AgentCardOptions struct {
	Name                  string
	Description           string
	Endpoint              string
	GRPCEndpoint          string
	EnableStreaming       bool
	Version               string
	UCPVersion            string
	ExtensionURI          string
	Provider              *AgentProvider
	DocumentationURL      string
	SupportedOperations   map[string]bool
	Handlers              *transport.Handlers
	IncludeAP2Extension   bool
	AllowInsecureLoopback bool
}

// Clone returns a deep copy of c safe for independent mutation.
func (c *AgentCard) Clone() *AgentCard {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Provider != nil {
		p := *c.Provider
		cp.Provider = &p
	}
	cp.SupportedInterfaces = slices.Clone(c.SupportedInterfaces)
	cp.DefaultInputModes = slices.Clone(c.DefaultInputModes)
	cp.DefaultOutputModes = slices.Clone(c.DefaultOutputModes)
	if len(c.Capabilities.Extensions) > 0 {
		cp.Capabilities.Extensions = cloneExtensions(c.Capabilities.Extensions)
	}
	if len(c.Extensions) > 0 {
		cp.Extensions = cloneExtensions(c.Extensions)
	}
	if len(c.Skills) > 0 {
		cp.Skills = make([]AgentSkill, len(c.Skills))
		for i, sk := range c.Skills {
			sk.Tags = slices.Clone(sk.Tags)
			sk.Examples = slices.Clone(sk.Examples)
			sk.InputModes = slices.Clone(sk.InputModes)
			sk.OutputModes = slices.Clone(sk.OutputModes)
			cp.Skills[i] = sk
		}
	}
	return &cp
}

func cloneExtensions(exts []AgentExtension) []AgentExtension {
	out := make([]AgentExtension, len(exts))
	for i, ext := range exts {
		if ext.Params != nil {
			raw, err := json.Marshal(ext.Params)
			if err == nil {
				var paramsCopy map[string]any
				if err := json.Unmarshal(raw, &paramsCopy); err == nil {
					ext.Params = paramsCopy
				}
			}
		}
		out[i] = ext
	}
	return out
}

// Validate verifies that c contains required metadata and strict HTTPS URLs
// without userinfo or query/fragment components on its JSON-RPC endpoints.
func (c *AgentCard) Validate() error {
	return c.ValidateWithOptions(discovery.URLValidationOptions{})
}

// ValidateWithOptions verifies c under the URL scheme policy configured in opts.
func (c *AgentCard) ValidateWithOptions(opts discovery.URLValidationOptions) error {
	if c == nil {
		return fmt.Errorf("%w: nil agent card", ErrInvalidAgentCard)
	}
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidAgentCard)
	}
	if strings.TrimSpace(c.Version) == "" {
		return fmt.Errorf("%w: version is required", ErrInvalidAgentCard)
	}
	if _, err := c.ResolveEndpoint(opts); err != nil {
		return err
	}
	if c.URL != "" {
		if _, err := discovery.ValidateEndpointURLWithOptions(c.URL, opts); err != nil {
			return fmt.Errorf("%w: url: %w", ErrInvalidAgentCard, err)
		}
	}
	for i, iface := range c.SupportedInterfaces {
		if _, err := discovery.ValidateEndpointURLWithOptions(iface.URL, opts); err != nil {
			return fmt.Errorf("%w: supportedInterfaces[%d].url: %w", ErrInvalidAgentCard, i, err)
		}
	}
	if c.Provider != nil && c.Provider.URL != "" {
		if _, err := discovery.ValidateURLWithOptions(c.Provider.URL, opts); err != nil {
			return fmt.Errorf("%w: provider.url: %w", ErrInvalidAgentCard, err)
		}
	}
	if c.DocumentationURL != "" {
		if _, err := discovery.ValidateURLWithOptions(c.DocumentationURL, opts); err != nil {
			return fmt.Errorf("%w: documentationUrl: %w", ErrInvalidAgentCard, err)
		}
	}
	for _, ext := range c.AllExtensions() {
		if strings.TrimSpace(ext.URI) == "" {
			return fmt.Errorf("%w: extension uri is required", ErrInvalidAgentCard)
		}
		if _, err := discovery.ValidateHTTPSURL(ext.URI); err != nil {
			return fmt.Errorf("%w: extension uri %q: %w", ErrInvalidAgentCard, ext.URI, err)
		}
	}
	return nil
}

// ResolveEndpoint selects and validates the A2A JSON-RPC endpoint URL from c's
// supportedInterfaces (preferring protocolBinding "JSONRPC") or top-level url.
func (c *AgentCard) ResolveEndpoint(opts discovery.URLValidationOptions) (string, error) {
	if c == nil {
		return "", fmt.Errorf("%w: nil agent card", ErrInvalidAgentCard)
	}
	var candidate string
	for _, iface := range c.SupportedInterfaces {
		if iface.URL == "" {
			continue
		}
		if strings.EqualFold(iface.ProtocolBinding, "JSONRPC") || iface.ProtocolBinding == "" {
			candidate = iface.URL
			break
		}
		if candidate == "" {
			candidate = iface.URL
		}
	}
	if candidate == "" {
		candidate = c.URL
	}
	if strings.TrimSpace(candidate) == "" {
		return "", fmt.Errorf("%w: missing JSON-RPC endpoint URL", ErrInvalidAgentCard)
	}
	u, err := discovery.ValidateEndpointURLWithOptions(candidate, opts)
	if err != nil {
		return "", fmt.Errorf("%w: invalid endpoint %q: %w", ErrInvalidAgentCard, candidate, err)
	}
	return u.String(), nil
}

// SupportsProtocolBinding reports whether c advertises a supported interface
// matching binding (case-insensitive) with a non-empty URL.
func (c *AgentCard) SupportsProtocolBinding(binding string) bool {
	if c == nil {
		return false
	}
	target := strings.TrimSpace(binding)
	if target == "" {
		return false
	}
	for _, iface := range c.SupportedInterfaces {
		if iface.URL != "" && strings.EqualFold(strings.TrimSpace(iface.ProtocolBinding), target) {
			return true
		}
	}
	return false
}

// ResolveEndpointForBinding selects and validates the endpoint URL for the first
// entry in c's supportedInterfaces matching binding (case-insensitive).
// Returns ("", false, nil) when no matching interface is present.
func (c *AgentCard) ResolveEndpointForBinding(binding string, opts discovery.URLValidationOptions) (string, bool, error) {
	if c == nil {
		return "", false, fmt.Errorf("%w: nil agent card", ErrInvalidAgentCard)
	}
	target := strings.TrimSpace(binding)
	if target == "" {
		return "", false, nil
	}
	for _, iface := range c.SupportedInterfaces {
		if iface.URL == "" || !strings.EqualFold(strings.TrimSpace(iface.ProtocolBinding), target) {
			continue
		}
		u, err := discovery.ValidateEndpointURLWithOptions(iface.URL, opts)
		if err != nil {
			return "", true, fmt.Errorf("%w: invalid %s endpoint %q: %w", ErrInvalidAgentCard, target, discovery.ScrubURLForTelemetry(iface.URL), err)
		}
		return u.String(), true, nil
	}
	return "", false, nil
}

// AllExtensions returns extensions declared in both capabilities.extensions and
// top-level extensions, deduplicated by URI in declaration order.
func (c *AgentCard) AllExtensions() []AgentExtension {
	if c == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(c.Capabilities.Extensions)+len(c.Extensions))
	var out []AgentExtension
	for _, ext := range c.Capabilities.Extensions {
		if _, dup := seen[ext.URI]; !dup {
			seen[ext.URI] = struct{}{}
			out = append(out, ext)
		}
	}
	for _, ext := range c.Extensions {
		if _, dup := seen[ext.URI]; !dup {
			seen[ext.URI] = struct{}{}
			out = append(out, ext)
		}
	}
	return out
}

// SupportsUCPExtension reports whether c advertises a UCP A2A extension URI
// matching version (or any https://ucp.dev/... extension URI when version is empty).
func (c *AgentCard) SupportsUCPExtension(version string) (AgentExtension, bool) {
	if c == nil {
		return AgentExtension{}, false
	}
	target := ""
	if strings.TrimSpace(version) != "" {
		target = ExtensionURIForVersion(version)
	}
	for _, ext := range c.AllExtensions() {
		if target != "" {
			if ext.URI == target {
				return ext, true
			}
			continue
		}
		if strings.HasPrefix(ext.URI, "https://ucp.dev/") {
			return ext, true
		}
	}
	return AgentExtension{}, false
}

// SupportsAP2Extension reports whether c advertises the AP2 v0.2 A2A extension URI.
func (c *AgentCard) SupportsAP2Extension() bool {
	if c == nil {
		return false
	}
	for _, ext := range c.AllExtensions() {
		if ext.URI == AP2ExtensionURI {
			return true
		}
	}
	return false
}

// BuildAgentCard generates a compliant A2A [AgentCard] advertising the UCP
// extension URI and skills derived from profile and opts.SupportedOperations
// (or opts.Handlers when provided).
func BuildAgentCard(profile *schema.Profile, opts AgentCardOptions) (*AgentCard, error) {
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: opts.AllowInsecureLoopback}
	ucpVersion := strings.TrimSpace(opts.UCPVersion)
	if ucpVersion == "" && profile != nil {
		ucpVersion = strings.TrimSpace(profile.UCP.Version)
	}
	ucpVersion = cmp.Or(ucpVersion, schema.SpecVersion)

	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" && profile != nil {
		for _, svc := range []string{transport.DefaultShoppingService, transport.DefaultCommonService} {
			for _, b := range profile.UCP.Services[svc] {
				if b.Transport == string(transport.TransportA2A) && b.Endpoint != "" && !isAgentCardURL(b.Endpoint) {
					endpoint = b.Endpoint
					break
				}
			}
			if endpoint != "" {
				break
			}
		}
	}
	if endpoint == "" {
		return nil, fmt.Errorf("%w: endpoint is required", ErrInvalidAgentCard)
	}
	u, err := discovery.ValidateEndpointURLWithOptions(endpoint, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid endpoint %q: %w", ErrInvalidAgentCard, discovery.ScrubURLForTelemetry(endpoint), err)
	}
	endpoint = u.String()

	supportedOps := opts.SupportedOperations
	if supportedOps == nil && opts.Handlers != nil {
		supportedOps = supportedOperationsFromHandlers(*opts.Handlers)
	}

	capIDs, capParams, ap2Active := deriveCapabilitiesForAgentCard(profile, ucpVersion, supportedOps)
	if opts.IncludeAP2Extension {
		ap2Active = true
	}

	extURI := cmp.Or(strings.TrimSpace(opts.ExtensionURI), ExtensionURIForVersion(ucpVersion))
	ucpExt := AgentExtension{
		URI:         extURI,
		Description: fmt.Sprintf("Business agent supporting Universal Commerce Protocol (UCP %s)", ucpVersion),
		Required:    false,
	}
	if len(capParams) > 0 {
		ucpExt.Params = map[string]any{
			"capabilities": capParams,
		}
	}

	exts := []AgentExtension{ucpExt}
	if ap2Active {
		exts = append(exts, AgentExtension{
			URI:         AP2ExtensionURI,
			Description: "Agent Payments Protocol (AP2 v0.2) cryptographic mandates and receipts",
		})
	}

	skillDescs := negotiate.SkillsForCapabilities(capIDs)
	skills := make([]AgentSkill, 0, len(skillDescs))
	for _, sd := range skillDescs {
		skills = append(skills, AgentSkill{
			ID:          sd.ID,
			Name:        sd.Name,
			Description: sd.Description,
			Tags:        sd.Tags,
			InputModes:  []string{"application/json"},
			OutputModes: []string{"application/json"},
		})
	}

	supportedInterfaces := []AgentInterface{
		{
			URL:             endpoint,
			ProtocolBinding: ProtocolBindingJSONRPC,
			ProtocolVersion: ProtocolVersion,
		},
	}
	hasGRPC := false
	if grpcEndpoint := strings.TrimSpace(opts.GRPCEndpoint); grpcEndpoint != "" {
		grpcU, err := discovery.ValidateEndpointURLWithOptions(grpcEndpoint, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid grpc endpoint %q: %w", ErrInvalidAgentCard, discovery.ScrubURLForTelemetry(grpcEndpoint), err)
		}
		supportedInterfaces = append(supportedInterfaces, AgentInterface{
			URL:             grpcU.String(),
			ProtocolBinding: ProtocolBindingGRPC,
			ProtocolVersion: ProtocolVersion,
		})
		hasGRPC = true
	}

	card := &AgentCard{
		Name:            cmp.Or(strings.TrimSpace(opts.Name), "UCP Merchant Agent"),
		Description:     cmp.Or(strings.TrimSpace(opts.Description), "Business agent supporting Universal Commerce Protocol (UCP)"),
		URL:             endpoint,
		Version:         cmp.Or(strings.TrimSpace(opts.Version), "1.0.0"),
		ProtocolVersion: ProtocolVersion,
		Provider:        opts.Provider,
		DocumentationURL: func() string {
			return strings.TrimSpace(opts.DocumentationURL)
		}(),
		SupportedInterfaces: supportedInterfaces,
		Capabilities: AgentCapabilities{
			Streaming:  opts.EnableStreaming || hasGRPC,
			Extensions: exts,
		},
		DefaultInputModes:  []string{"application/json"},
		DefaultOutputModes: []string{"application/json"},
		Skills:             skills,
	}
	if err := card.ValidateWithOptions(urlOpts); err != nil {
		return nil, err
	}
	return card, nil
}

// FetchAgentCard retrieves and validates an A2A [AgentCard] from cardURL using
// fetcher's SSRF-hardened, redirect-blocked HTTP transport. When fetcher is nil,
// a default SSRF-hardened [discovery.Fetcher] is used.
func FetchAgentCard(ctx context.Context, fetcher *discovery.Fetcher, cardURL string) (*AgentCard, error) {
	if fetcher == nil {
		fetcher = discovery.NewFetcher()
	}
	body, err := fetcher.FetchDocument(ctx, cardURL)
	if err != nil {
		return nil, err
	}
	var card AgentCard
	if err := json.Unmarshal(body, &card); err != nil {
		return nil, fmt.Errorf("%w: decoding JSON: %w", ErrInvalidAgentCard, err)
	}
	if err := card.ValidateWithOptions(fetcher.URLValidationOptions()); err != nil {
		return nil, err
	}
	return &card, nil
}

// AgentCardHandler returns an [http.Handler] serving card on GET/HEAD at
// /.well-known/agent-card.json with Cache-Control, nosniff, and ETag 304 support.
func AgentCardHandler(card *AgentCard) http.Handler {
	encoded, err := json.Marshal(card)
	if err != nil {
		encoded = []byte("{}")
	}
	sum := sha256.Sum256(encoded)
	etag := fmt.Sprintf(`"agent-card-%s"`, hex.EncodeToString(sum[:12]))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", etag)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(encoded) // #nosec G705 -- pre-encoded application/json agent card with nosniff header
		}
	})
}

func etagMatches(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	for tag := range strings.SplitSeq(ifNoneMatch, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "*" || tag == etag || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

func isAgentCardURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasSuffix(lower, "/agent-card.json") || strings.HasSuffix(lower, ".json")
}

func supportedOperationsFromHandlers(h transport.Handlers) map[string]bool {
	return transport.NewServiceWrapperFromHandlers(h, transport.WithWireValidationMode(transport.WireValidationDisabled)).SupportedOperations()
}

func deriveCapabilitiesForAgentCard(
	profile *schema.Profile,
	ucpVersion string,
	supportedOps map[string]bool,
) (capIDs []string, capParams map[string][]map[string]string, ap2Active bool) {
	capSet := make(map[string]struct{})
	versionsByCap := make(map[string][]string)

	addCap := func(id, ver string) {
		if id == "" {
			return
		}
		ver = cmp.Or(strings.TrimSpace(ver), ucpVersion)
		capSet[id] = struct{}{}
		if !slices.Contains(versionsByCap[id], ver) {
			versionsByCap[id] = append(versionsByCap[id], ver)
		}
	}

	if profile != nil {
		for _, name := range slices.Sorted(maps.Keys(profile.UCP.Capabilities)) {
			entries := profile.UCP.Capabilities[name]
			if len(entries) == 0 {
				continue
			}
			if supportedOps != nil && !capabilitySupportedByOps(name, supportedOps) {
				continue
			}
			if name == schema.AP2MandateExtensionID {
				ap2Active = true
			}
			for _, ent := range entries {
				addCap(name, ent.Version)
			}
		}
	}

	if supportedOps != nil {
		for _, capID := range capabilitiesImpliedByOps(supportedOps) {
			if profile != nil && len(profile.UCP.Capabilities) > 0 {
				if _, ok := capSet[capID]; !ok {
					continue
				}
			}
			addCap(capID, ucpVersion)
		}
		if profile == nil {
			for _, capID := range capabilitiesImpliedByOps(supportedOps) {
				addCap(capID, ucpVersion)
			}
		}
	}

	if len(capSet) == 0 {
		return nil, nil, ap2Active
	}
	capIDs = slices.Sorted(maps.Keys(capSet))
	capParams = make(map[string][]map[string]string, len(capIDs))
	for _, id := range capIDs {
		for _, ver := range versionsByCap[id] {
			capParams[id] = append(capParams[id], map[string]string{"version": ver})
		}
	}
	return capIDs, capParams, ap2Active
}

func capabilitiesImpliedByOps(ops map[string]bool) []string {
	var out []string
	if ops[transport.OpCreateCheckout] || ops[transport.OpGetCheckout] || ops[transport.OpUpdateCheckout] || ops[transport.OpCompleteCheckout] || ops[transport.OpCancelCheckout] {
		out = append(out, schema.CapabilityCheckoutID)
	}
	if ops[transport.OpCreateCart] || ops[transport.OpGetCart] || ops[transport.OpUpdateCart] || ops[transport.OpCancelCart] {
		out = append(out, schema.CapabilityCartID)
	}
	if ops[transport.OpSearchCatalog] {
		out = append(out, schema.CapabilityCatalogSearchID)
	}
	if ops[transport.OpLookupCatalog] || ops[transport.OpGetProduct] {
		out = append(out, schema.CapabilityCatalogLookupID)
	}
	if ops[transport.OpLookupCatalogItem] {
		out = append(out, schema.CapabilityCatalogID)
	}
	if ops[transport.OpSearchLocations] || ops[transport.OpLookupLocation] || ops[transport.OpLookupLocations] {
		out = append(out, schema.CapabilityLocationID)
	}
	if ops[transport.OpAsk] {
		out = append(out, schema.CapabilityAskID)
	}
	if ops[transport.OpGetOrder] || ops[transport.OpUpdateOrder] || ops[transport.OpCancelOrder] {
		out = append(out, schema.CapabilityOrderID)
	}
	return out
}

func capabilitySupportedByOps(capID string, ops map[string]bool) bool {
	switch capID {
	case schema.CapabilityCheckoutID, schema.AP2MandateExtensionID, schema.DiscountExtensionID, schema.LoyaltyExtensionID:
		return ops[transport.OpCreateCheckout] || ops[transport.OpGetCheckout] || ops[transport.OpUpdateCheckout] || ops[transport.OpCompleteCheckout] || ops[transport.OpCancelCheckout]
	case schema.CapabilityCartID:
		return ops[transport.OpCreateCart] || ops[transport.OpGetCart] || ops[transport.OpUpdateCart] || ops[transport.OpCancelCart]
	case schema.CapabilityCatalogID:
		return ops[transport.OpSearchCatalog] || ops[transport.OpLookupCatalogItem] || ops[transport.OpLookupCatalog] || ops[transport.OpGetProduct]
	case schema.CapabilityCatalogSearchID:
		return ops[transport.OpSearchCatalog]
	case schema.CapabilityCatalogLookupID:
		return ops[transport.OpLookupCatalog] || ops[transport.OpGetProduct]
	case schema.CapabilityLocationID:
		return ops[transport.OpSearchLocations] || ops[transport.OpLookupLocation] || ops[transport.OpLookupLocations]
	case schema.CapabilityLocationSearchID:
		return ops[transport.OpSearchLocations]
	case schema.CapabilityLocationLookupID:
		return ops[transport.OpLookupLocation] || ops[transport.OpLookupLocations]
	case schema.CapabilityAskID:
		return ops[transport.OpAsk]
	case schema.CapabilityOrderID:
		return ops[transport.OpGetOrder] || ops[transport.OpUpdateOrder] || ops[transport.OpCancelOrder]
	default:
		return true
	}
}
