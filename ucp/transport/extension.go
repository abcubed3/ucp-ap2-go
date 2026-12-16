package transport

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// DefaultShoppingService is the standard UCP 2026-08-25 shopping service key.
const DefaultShoppingService = "dev.ucp.shopping"

// DefaultCommonService is the standard UCP 2026-08-25 common service key
// hosting cross-vertical capabilities (location, ask, identity_linking).
const DefaultCommonService = "dev.ucp.common"

// DefaultFoodService is the UCP draft food vertical service key hosting
// food capabilities (dev.ucp.food.checkout, dev.ucp.food.fulfillment,
// dev.ucp.food.tip).
const DefaultFoodService = schema.FoodServiceID

// TransportKind identifies a UCP transport binding protocol.
type TransportKind string //nolint:revive // Exported name specified by UCP SDK API.

const (
	// TransportREST identifies the UCP HTTP/JSON REST transport.
	TransportREST TransportKind = "rest"
	// TransportMCP identifies the MCP 2025-06-18 Streamable HTTP JSON-RPC transport.
	TransportMCP TransportKind = "mcp"
	// TransportA2A identifies the Agent2Agent (A2A) transport binding.
	TransportA2A TransportKind = "a2a"
	// TransportEmbedded identifies the Embedded Checkout WebView/iframe handoff binding.
	TransportEmbedded TransportKind = "embedded"
)

// ServiceBindings maps discovered transport kinds to their validated bindings.
type ServiceBindings = map[TransportKind]*schema.ServiceBinding

// EmbeddedHandoffDescriptor captures validated browser/WebView handoff metadata
// for UCP embedded checkout escalations.
type EmbeddedHandoffDescriptor struct {
	ContinueURL    string   `json:"continue_url"`
	AllowedOrigins []string `json:"allowed_origins,omitzero"`
	SessionID      string   `json:"session_id,omitzero"`
}

// Validate verifies that ContinueURL is a valid HTTPS URL without userinfo and
// that all AllowedOrigins entries are well-formed.
func (d *EmbeddedHandoffDescriptor) Validate() error {
	return d.ValidateWithOptions(discovery.URLValidationOptions{})
}

// ValidateWithOptions verifies ContinueURL and AllowedOrigins using the scheme
// policy configured in opts without permitting userinfo.
func (d *EmbeddedHandoffDescriptor) ValidateWithOptions(opts discovery.URLValidationOptions) error {
	if d == nil {
		return fmt.Errorf("%w: nil EmbeddedHandoffDescriptor", ErrInvalidContinueURL)
	}
	if _, err := ValidateContinueURLWithOptions(d.ContinueURL, opts); err != nil {
		return err
	}
	for i, origin := range d.AllowedOrigins {
		if strings.TrimSpace(origin) == "" {
			return fmt.Errorf("%w: allowed_origins[%d] is empty", ErrInvalidRequest, i)
		}
		if strings.Contains(origin, "://") {
			if _, err := discovery.ValidateURLWithOptions(origin, opts); err != nil {
				return fmt.Errorf("%w: allowed_origins[%d]: %w", ErrInvalidRequest, i, err)
			}
		}
	}
	return nil
}

// TransportAdapter connects a discovered [schema.ServiceBinding] to a UCP [CommerceClient].
type TransportAdapter interface { //nolint:revive // Exported name specified by UCP SDK API.
	Kind() TransportKind
	Bind(ctx context.Context, service string, binding *schema.ServiceBinding, profile *discovery.Profile) (CommerceClient, error)
}

// A2ATransportAdapter adapts a discovered UCP A2A service binding into a [CommerceClient].
type A2ATransportAdapter interface {
	Bind(ctx context.Context, service string, binding *schema.ServiceBinding, profile *discovery.Profile) (CommerceClient, error)
}

// A2ATransportAdapterFunc adapts a function into an [A2ATransportAdapter].
type A2ATransportAdapterFunc func(ctx context.Context, service string, binding *schema.ServiceBinding, profile *discovery.Profile) (CommerceClient, error)

// Bind implements [A2ATransportAdapter].
func (f A2ATransportAdapterFunc) Bind(ctx context.Context, service string, binding *schema.ServiceBinding, profile *discovery.Profile) (CommerceClient, error) {
	return f(ctx, service, binding, profile)
}

// EmbeddedCheckoutAdapter builds a validated [EmbeddedHandoffDescriptor] from
// a discovered UCP embedded transport binding and optional checkout state.
type EmbeddedCheckoutAdapter interface {
	PrepareHandoff(ctx context.Context, service string, binding *schema.ServiceBinding, checkout *schema.Checkout) (*EmbeddedHandoffDescriptor, error)
}

// EmbeddedCheckoutAdapterFunc adapts a function into an [EmbeddedCheckoutAdapter].
type EmbeddedCheckoutAdapterFunc func(ctx context.Context, service string, binding *schema.ServiceBinding, checkout *schema.Checkout) (*EmbeddedHandoffDescriptor, error)

// PrepareHandoff implements [EmbeddedCheckoutAdapter].
func (f EmbeddedCheckoutAdapterFunc) PrepareHandoff(ctx context.Context, service string, binding *schema.ServiceBinding, checkout *schema.Checkout) (*EmbeddedHandoffDescriptor, error) {
	return f(ctx, service, binding, checkout)
}

// TransportRegistry registers custom transport adapters (including A2A and
// Embedded Checkout extensions) and resolves them against discovered
// /.well-known/ucp service bindings. The zero value is ready to use.
type TransportRegistry struct { //nolint:revive // Exported name specified by UCP SDK API.
	mu               sync.RWMutex
	adapters         map[TransportKind]map[string]TransportAdapter
	a2aAdapters      map[string]A2ATransportAdapter
	embeddedAdapters map[string]EmbeddedCheckoutAdapter
}

// NewTransportRegistry constructs an empty [*TransportRegistry].
func NewTransportRegistry() *TransportRegistry {
	return &TransportRegistry{}
}

// Register registers a generic [TransportAdapter] for service (empty string acts
// as a wildcard default for all services).
func (r *TransportRegistry) Register(service string, adapter TransportAdapter) error {
	if adapter == nil {
		return fmt.Errorf("%w: nil transport adapter", ErrInvalidRequest)
	}
	kind := adapter.Kind()
	if kind == "" {
		return fmt.Errorf("%w: empty transport kind", ErrInvalidRequest)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.adapters == nil {
		r.adapters = make(map[TransportKind]map[string]TransportAdapter)
	}
	bySvc, ok := r.adapters[kind]
	if !ok {
		bySvc = make(map[string]TransportAdapter)
		r.adapters[kind] = bySvc
	}
	bySvc[service] = adapter
	return nil
}

// RegisterA2A registers a custom [A2ATransportAdapter] for service (empty string
// acts as a wildcard fallback).
func (r *TransportRegistry) RegisterA2A(service string, adapter A2ATransportAdapter) error {
	if adapter == nil {
		return fmt.Errorf("%w: nil A2A transport adapter", ErrInvalidRequest)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.a2aAdapters == nil {
		r.a2aAdapters = make(map[string]A2ATransportAdapter)
	}
	r.a2aAdapters[service] = adapter
	return nil
}

// RegisterEmbedded registers a custom [EmbeddedCheckoutAdapter] for service
// (empty string acts as a wildcard fallback).
func (r *TransportRegistry) RegisterEmbedded(service string, adapter EmbeddedCheckoutAdapter) error {
	if adapter == nil {
		return fmt.Errorf("%w: nil embedded checkout adapter", ErrInvalidRequest)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.embeddedAdapters == nil {
		r.embeddedAdapters = make(map[string]EmbeddedCheckoutAdapter)
	}
	r.embeddedAdapters[service] = adapter
	return nil
}

// DiscoverServiceBindings extracts and validates all declared transport
// bindings for service (defaulting to [DefaultShoppingService]) from profile.
func DiscoverServiceBindings(profile *discovery.Profile, service string) (ServiceBindings, error) {
	return DiscoverServiceBindingsWithOptions(profile, service, discovery.URLValidationOptions{})
}

// DiscoverServiceBindingsWithOptions extracts and validates all declared
// transport bindings for serviceName (defaulting to [DefaultShoppingService])
// from profile using opts for endpoint and continue_url validation.
func DiscoverServiceBindingsWithOptions(profile *discovery.Profile, serviceName string, opts discovery.URLValidationOptions) (ServiceBindings, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil discovery profile", ErrInvalidRequest)
	}
	svcName := serviceName
	if svcName == "" {
		svcName = DefaultShoppingService
	}
	rawBindings, ok := profile.UCP.Services[svcName]
	if !ok || len(rawBindings) == 0 {
		return nil, fmt.Errorf("%w: service %q not declared in profile", ErrUnsupportedTransport, svcName)
	}

	out := make(ServiceBindings)
	for i := range rawBindings {
		b := &rawBindings[i]
		kind := TransportKind(b.Transport)
		switch kind {
		case TransportREST, TransportMCP, TransportA2A, TransportEmbedded:
		default:
			return nil, fmt.Errorf("%w: service %q has unsupported transport %q", ErrUnsupportedTransport, svcName, b.Transport)
		}
		if err := validateBindingWithOptions(svcName, kind, b, opts); err != nil {
			return nil, err
		}
		if b.Spec == "" && b.Schema == "" {
			return nil, fmt.Errorf("%w: service %q (%s) must declare spec or schema authority URL", discovery.ErrAuthorityMismatch, svcName, kind)
		}
		if existing, exists := out[kind]; !exists || (existing.Version != profile.UCP.Version && b.Version == profile.UCP.Version) {
			out[kind] = cloneBinding(b)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: service %q declares no transport bindings", ErrUnsupportedTransport, svcName)
	}
	return out, nil
}

// DiscoverCommonServiceBindings extracts and validates transport bindings for
// [DefaultCommonService] from profile, falling back to [DefaultShoppingService]
// only when a legacy profile omits [DefaultCommonService].
func DiscoverCommonServiceBindings(profile *discovery.Profile) (ServiceBindings, error) {
	return DiscoverCommonServiceBindingsWithOptions(profile, discovery.URLValidationOptions{})
}

// DiscoverCommonServiceBindingsWithOptions extracts and validates transport
// bindings for [DefaultCommonService] from profile using opts, falling back to
// [DefaultShoppingService] only when a legacy profile omits [DefaultCommonService].
func DiscoverCommonServiceBindingsWithOptions(profile *discovery.Profile, opts discovery.URLValidationOptions) (ServiceBindings, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: nil discovery profile", ErrInvalidRequest)
	}
	if len(profile.UCP.Services[DefaultCommonService]) > 0 {
		return DiscoverServiceBindingsWithOptions(profile, DefaultCommonService, opts)
	}
	return DiscoverServiceBindingsWithOptions(profile, DefaultShoppingService, opts)
}

// DiscoverFoodServiceBindings extracts and validates transport bindings for
// [DefaultFoodService] from profile, falling back to [DefaultShoppingService]
// when a profile advertises dev.ucp.food.* extensions over the shopping service.
func DiscoverFoodServiceBindings(profile *discovery.Profile) (ServiceBindings, error) {
	return DiscoverFoodServiceBindingsWithOptions(profile, discovery.URLValidationOptions{})
}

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

// SupportedTransports lists the transport kinds declared on profile for service
// in deterministic priority order (rest, mcp, a2a, embedded).
func SupportedTransports(profile *discovery.Profile, service string) []TransportKind {
	bindings, err := DiscoverServiceBindings(profile, service)
	if err != nil {
		return nil
	}
	order := []TransportKind{TransportREST, TransportMCP, TransportA2A, TransportEmbedded}
	var out []TransportKind
	for _, kind := range order {
		if _, ok := bindings[kind]; ok {
			out = append(out, kind)
		}
	}
	return out
}

// ResolveAdapter looks up a generic [TransportAdapter] registered for kind and service.
func (r *TransportRegistry) ResolveAdapter(kind TransportKind, service string) (TransportAdapter, bool) {
	if r == nil {
		return nil, false
	}
	svc := service
	if svc == "" {
		svc = DefaultShoppingService
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	bySvc := r.adapters[kind]
	if len(bySvc) == 0 {
		return nil, false
	}
	if a, ok := bySvc[svc]; ok {
		return a, true
	}
	a, ok := bySvc[""]
	return a, ok
}

// Bind resolves a generic registered [TransportAdapter] for kind against the
// service binding discovered in profile.
func (r *TransportRegistry) Bind(ctx context.Context, kind TransportKind, profile *discovery.Profile, service string) (CommerceClient, *schema.ServiceBinding, error) {
	svc := service
	if svc == "" {
		svc = DefaultShoppingService
	}
	bindings, err := DiscoverServiceBindings(profile, svc)
	if err != nil {
		return nil, nil, err
	}
	binding, ok := bindings[kind]
	if !ok {
		return nil, nil, fmt.Errorf("%w: service %q has no %s binding", ErrUnsupportedTransport, svc, kind)
	}
	adapter, ok := r.ResolveAdapter(kind, svc)
	if !ok {
		return nil, nil, fmt.Errorf("%w: no adapter registered for %s (%s)", ErrUnsupportedTransport, kind, svc)
	}
	client, err := adapter.Bind(ctx, svc, binding, profile)
	if err != nil {
		return nil, nil, err
	}
	return client, binding, nil
}

// ResolveA2A resolves the profile's A2A service binding and invokes the
// registered [A2ATransportAdapter] to construct a [CommerceClient].
func (r *TransportRegistry) ResolveA2A(ctx context.Context, profile *discovery.Profile, service string) (CommerceClient, *schema.ServiceBinding, error) {
	return r.ResolveA2AWithOptions(ctx, profile, service, discovery.URLValidationOptions{})
}

// ResolveA2AWithOptions resolves the profile's A2A service binding under opts
// and invokes the registered [A2ATransportAdapter] to construct a [CommerceClient].
func (r *TransportRegistry) ResolveA2AWithOptions(ctx context.Context, profile *discovery.Profile, service string, opts discovery.URLValidationOptions) (CommerceClient, *schema.ServiceBinding, error) {
	if r == nil {
		return nil, nil, fmt.Errorf("%w: nil transport registry", ErrUnsupportedTransport)
	}
	svc := service
	if svc == "" {
		svc = DefaultShoppingService
	}
	bindings, err := DiscoverServiceBindingsWithOptions(profile, svc, opts)
	if err != nil {
		return nil, nil, err
	}
	binding, ok := bindings[TransportA2A]
	if !ok {
		return nil, nil, fmt.Errorf("%w: service %q does not declare an a2a binding", ErrUnsupportedTransport, svc)
	}

	r.mu.RLock()
	adapter, found := r.a2aAdapters[svc]
	if !found {
		adapter, found = r.a2aAdapters[""]
	}
	r.mu.RUnlock()
	if !found {
		if gen, ok := r.ResolveAdapter(TransportA2A, svc); ok {
			client, err := gen.Bind(ctx, svc, binding, profile)
			if err != nil {
				return nil, nil, err
			}
			return client, binding, nil
		}
		return nil, nil, fmt.Errorf("%w: no A2A adapter registered for %q", ErrUnsupportedTransport, svc)
	}
	client, err := adapter.Bind(ctx, svc, binding, profile)
	if err != nil {
		return nil, nil, err
	}
	return client, binding, nil
}

// ResolveEmbedded resolves the profile's embedded service binding and delegates
// to a registered [EmbeddedCheckoutAdapter] (or builds a validated default
// [EmbeddedHandoffDescriptor] from binding and checkout when no custom adapter
// is registered).
func (r *TransportRegistry) ResolveEmbedded(ctx context.Context, profile *discovery.Profile, service string, checkout *schema.Checkout) (*EmbeddedHandoffDescriptor, error) {
	svc := service
	if svc == "" {
		svc = DefaultShoppingService
	}
	bindings, err := DiscoverServiceBindings(profile, svc)
	if err != nil {
		return nil, err
	}
	binding, ok := bindings[TransportEmbedded]
	if !ok {
		return nil, fmt.Errorf("%w: service %q does not declare an embedded binding", ErrUnsupportedTransport, svc)
	}

	var adapter EmbeddedCheckoutAdapter
	if r != nil {
		r.mu.RLock()
		var found bool
		adapter, found = r.embeddedAdapters[svc]
		if !found {
			adapter = r.embeddedAdapters[""]
		}
		r.mu.RUnlock()
	}

	var desc *EmbeddedHandoffDescriptor
	if adapter != nil {
		desc, err = adapter.PrepareHandoff(ctx, svc, binding, checkout)
		if err != nil {
			return nil, err
		}
	} else {
		desc, err = defaultEmbeddedHandoff(binding, checkout)
		if err != nil {
			return nil, err
		}
	}
	if err := desc.Validate(); err != nil {
		return nil, err
	}
	return desc, nil
}

func defaultEmbeddedHandoff(binding *schema.ServiceBinding, checkout *schema.Checkout) (*EmbeddedHandoffDescriptor, error) {
	continueURL := ""
	var sessionID string
	if checkout != nil {
		continueURL = checkout.ContinueURL
		if checkout.UCP != nil && checkout.UCP.SessionID != "" {
			sessionID = checkout.UCP.SessionID
		} else {
			sessionID = checkout.ID
		}
	}
	if continueURL == "" && binding != nil {
		continueURL = binding.ContinueURL
		if continueURL == "" {
			continueURL = binding.Endpoint
		}
	}
	var origins []string
	if binding != nil {
		origins = slices.Clone(binding.AllowedOrigins)
	}
	return &EmbeddedHandoffDescriptor{
		ContinueURL:    continueURL,
		AllowedOrigins: origins,
		SessionID:      sessionID,
	}, nil
}

func validateBindingWithOptions(service string, kind TransportKind, b *schema.ServiceBinding, opts discovery.URLValidationOptions) error {
	if err := b.Validate(); err != nil {
		return fmt.Errorf("service %q (%s): %w", service, kind, err)
	}
	if b.Spec != "" {
		if err := discovery.VerifyAuthority(service, b.Spec); err != nil {
			return fmt.Errorf("service %q (%s) spec: %w", service, kind, err)
		}
	}
	if b.Schema != "" {
		if err := discovery.VerifyAuthority(service, b.Schema); err != nil {
			return fmt.Errorf("service %q (%s) schema: %w", service, kind, err)
		}
	}
	if b.Endpoint != "" {
		if _, err := discovery.ValidateEndpointURLWithOptions(b.Endpoint, opts); err != nil {
			return fmt.Errorf("service %q (%s) endpoint: %w", service, kind, err)
		}
	}
	if b.ContinueURL != "" {
		if _, err := ValidateContinueURLWithOptions(b.ContinueURL, opts); err != nil {
			return fmt.Errorf("service %q (%s) continue_url: %w", service, kind, err)
		}
	}
	return nil
}

// ValidateContinueURL verifies that raw is an HTTPS URL without userinfo.
func ValidateContinueURL(raw string) (*url.URL, error) {
	return ValidateContinueURLWithOptions(raw, discovery.URLValidationOptions{})
}

// ValidateContinueURLWithOptions verifies that raw is a valid continue_url
// without userinfo under the scheme policy configured in opts.
func ValidateContinueURLWithOptions(raw string, opts discovery.URLValidationOptions) (*url.URL, error) {
	u, err := discovery.ValidateContinueURLWithOptions(raw, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidContinueURL, err)
	}
	return u, nil
}

func cloneBinding(b *schema.ServiceBinding) *schema.ServiceBinding {
	if b == nil {
		return nil
	}
	cp := *b
	cp.AllowedOrigins = slices.Clone(b.AllowedOrigins)
	cp.Config = bytes.Clone(b.Config)
	return &cp
}
