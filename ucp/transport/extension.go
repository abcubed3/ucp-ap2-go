package transport

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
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

// DefaultLodgingService is the UCP Draft lodging vertical service key hosting
// dev.ucp.lodging.* capabilities.
const DefaultLodgingService = schema.ServiceLodgingID

// TransportKind identifies a UCP transport binding protocol.
type TransportKind string //nolint:revive // Exported name specified by UCP SDK API.

const (
	// TransportREST identifies the UCP HTTP/JSON REST transport.
	TransportREST TransportKind = "rest"
	// TransportMCP identifies the MCP 2025-06-18 Streamable HTTP JSON-RPC transport.
	TransportMCP TransportKind = "mcp"
	// TransportA2A identifies the Agent2Agent (A2A) transport binding.
	TransportA2A TransportKind = "a2a"
	// TransportConnect identifies the UCP ConnectRPC transport binding.
	TransportConnect TransportKind = "connect"
	// TransportGRPC identifies the UCP gRPC transport binding.
	TransportGRPC TransportKind = "grpc"
	// TransportEmbedded identifies the Embedded Checkout WebView/iframe handoff binding.
	TransportEmbedded TransportKind = "embedded"
)

// ServiceBindings maps discovered transport kinds to their validated bindings.
type ServiceBindings = map[TransportKind]*schema.ServiceBinding

// EmbeddedHandoffDescriptor captures validated browser/WebView handoff metadata
// for UCP embedded checkout escalations (ECP).
type EmbeddedHandoffDescriptor struct {
	ContinueURL    string         `json:"continue_url"`
	AllowedOrigins []string       `json:"allowed_origins,omitzero"`
	SessionID      string         `json:"session_id,omitzero"`
	ECVersion      string         `json:"ec_version,omitzero"`
	Delegate       []string       `json:"ec_delegate,omitzero"`
	DelegateConfig map[string]any `json:"delegate_config,omitzero"`
}

// WithECPParams returns a shallow-cloned copy of d populated with the given
// ECP version, delegated capability scopes, and optional delegate config.
func (d *EmbeddedHandoffDescriptor) WithECPParams(ecVersion string, delegate []string, delegateConfig map[string]any) *EmbeddedHandoffDescriptor {
	var cp EmbeddedHandoffDescriptor
	if d != nil {
		cp = *d
		cp.AllowedOrigins = slices.Clone(d.AllowedOrigins)
	}
	if strings.TrimSpace(ecVersion) != "" {
		cp.ECVersion = strings.TrimSpace(ecVersion)
	}
	if len(delegate) > 0 {
		cp.Delegate = normalizeDelegateList(delegate)
	} else if d != nil {
		cp.Delegate = slices.Clone(d.Delegate)
	}
	if len(delegateConfig) > 0 {
		cp.DelegateConfig = cloneAnyMap(delegateConfig)
	} else if d != nil {
		cp.DelegateConfig = cloneAnyMap(d.DelegateConfig)
	}
	return &cp
}

// Validate verifies that ContinueURL is a valid HTTPS URL without userinfo and
// that all AllowedOrigins entries are strict, well-formed HTTPS origins.
func (d *EmbeddedHandoffDescriptor) Validate() error {
	return d.ValidateWithOptions(discovery.URLValidationOptions{})
}

// ValidateWithOptions verifies ContinueURL, AllowedOrigins, and ECP delegation
// fields using the scheme policy configured in opts without permitting userinfo,
// wildcards, null origins, or path/query/fragment suffixes on origins.
func (d *EmbeddedHandoffDescriptor) ValidateWithOptions(opts discovery.URLValidationOptions) error {
	if d == nil {
		return fmt.Errorf("%w: nil EmbeddedHandoffDescriptor", ErrInvalidContinueURL)
	}
	if _, err := ValidateContinueURLWithOptions(d.ContinueURL, opts); err != nil {
		return err
	}
	for i, origin := range d.AllowedOrigins {
		if err := validateOriginStrict(origin, opts); err != nil {
			return fmt.Errorf("%w: allowed_origins[%d]: %w", ErrInvalidRequest, i, err)
		}
	}
	for i, scope := range d.Delegate {
		trimmed := strings.TrimSpace(scope)
		if trimmed == "" || strings.ContainsAny(trimmed, ", \t\r\n") {
			return fmt.Errorf("%w: ec_delegate[%d] is empty or contains invalid characters", ErrInvalidRequest, i)
		}
	}
	return nil
}

// BuildContinueURL constructs a validated ECP continue_url with ec_version,
// ec_delegate, and config.delegate query parameters safely merged alongside any
// existing merchant query parameters.
func (d *EmbeddedHandoffDescriptor) BuildContinueURL() (string, error) {
	return d.BuildContinueURLWithOptions(discovery.URLValidationOptions{})
}

// BuildContinueURLWithOptions constructs a validated ECP continue_url under
// opts with ec_version, ec_delegate, and config.delegate safely merged without
// double-encoding or clobbering unrelated merchant query parameters.
func (d *EmbeddedHandoffDescriptor) BuildContinueURLWithOptions(opts discovery.URLValidationOptions) (string, error) {
	if err := d.ValidateWithOptions(opts); err != nil {
		return "", err
	}
	u, err := ValidateContinueURLWithOptions(d.ContinueURL, opts)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if ver := strings.TrimSpace(d.ECVersion); ver != "" {
		q.Set("ec_version", ver)
	}
	if delegates := normalizeDelegateList(d.Delegate); len(delegates) > 0 {
		q.Set("ec_delegate", strings.Join(delegates, ","))
	}
	if len(d.DelegateConfig) > 0 {
		rawCfg, mErr := json.Marshal(d.DelegateConfig)
		if mErr != nil {
			return "", fmt.Errorf("%w: encoding delegate_config: %w", ErrInvalidRequest, mErr)
		}
		q.Set("config.delegate", base64.RawURLEncoding.EncodeToString(rawCfg))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ParseHandoffURL validates rawURL as a strict HTTPS continue_url and extracts
// ECP ec_version, ec_delegate, and config.delegate / config parameters while
// preserving all unrelated merchant query parameters on the returned
// [EmbeddedHandoffDescriptor.ContinueURL].
func ParseHandoffURL(rawURL string) (*EmbeddedHandoffDescriptor, error) {
	return ParseHandoffURLWithOptions(rawURL, discovery.URLValidationOptions{})
}

// ParseHandoffURLWithOptions validates rawURL under opts and extracts ECP query
// parameters into an [EmbeddedHandoffDescriptor].
func ParseHandoffURLWithOptions(rawURL string, opts discovery.URLValidationOptions) (*EmbeddedHandoffDescriptor, error) {
	u, err := ValidateContinueURLWithOptions(rawURL, opts)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	desc := &EmbeddedHandoffDescriptor{
		ECVersion: strings.TrimSpace(q.Get("ec_version")),
	}

	if rawDelegates, ok := q["ec_delegate"]; ok {
		var scopes []string
		for _, entry := range rawDelegates {
			for part := range strings.SplitSeq(entry, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					continue
				}
				if strings.ContainsAny(trimmed, " \t\r\n") {
					return nil, fmt.Errorf("%w: invalid ec_delegate value %q", ErrInvalidRequest, trimmed)
				}
				scopes = append(scopes, trimmed)
			}
		}
		desc.Delegate = normalizeDelegateList(scopes)
	}

	usedTopConfig := false
	if rawCfg := strings.TrimSpace(q.Get("config.delegate")); rawCfg != "" {
		cfgMap, decErr := decodeDelegateConfigParam(rawCfg)
		if decErr != nil {
			return nil, fmt.Errorf("%w: config.delegate: %w", ErrInvalidRequest, decErr)
		}
		desc.DelegateConfig = cfgMap
	} else if rawTopCfg := strings.TrimSpace(q.Get("config")); rawTopCfg != "" {
		cfgMap, decErr := decodeDelegateConfigParam(rawTopCfg)
		if decErr != nil {
			return nil, fmt.Errorf("%w: config: %w", ErrInvalidRequest, decErr)
		}
		usedTopConfig = true
		if nested, ok := cfgMap["delegate"].(map[string]any); ok {
			desc.DelegateConfig = nested
		} else {
			desc.DelegateConfig = cfgMap
		}
	}

	// Strip only ECP-owned query parameters while preserving merchant params.
	q.Del("ec_version")
	q.Del("ec_delegate")
	q.Del("config.delegate")
	if usedTopConfig {
		q.Del("config")
	}
	u.RawQuery = q.Encode()
	desc.ContinueURL = u.String()
	if err := desc.ValidateWithOptions(opts); err != nil {
		return nil, err
	}
	return desc, nil
}

func decodeDelegateConfigParam(raw string) (map[string]any, error) {
	var data []byte
	if strings.HasPrefix(raw, "{") {
		data = []byte(raw)
	} else {
		var err error
		data, err = base64.RawURLEncoding.Strict().DecodeString(raw)
		if err != nil {
			data, err = base64.URLEncoding.Strict().DecodeString(raw)
			if err != nil {
				return nil, fmt.Errorf("must be JSON object or base64url-encoded JSON object: %w", err)
			}
		}
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("expected JSON object")
	}
	var out map[string]any
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("expected non-null JSON object")
	}
	return out, nil
}

func validateOriginStrict(origin string, opts discovery.URLValidationOptions) error {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" || trimmed != origin {
		return fmt.Errorf("origin is empty or contains surrounding whitespace")
	}
	if strings.EqualFold(trimmed, "null") || trimmed == "*" || strings.Contains(trimmed, "*") {
		return fmt.Errorf("wildcard or null origin %q is disallowed", origin)
	}
	if !strings.Contains(trimmed, "://") {
		return fmt.Errorf("origin %q must include scheme (https://)", origin)
	}
	if strings.ContainsAny(trimmed, "?#") {
		return fmt.Errorf("origin %q must not contain query or fragment", origin)
	}
	u, err := discovery.ValidateURLWithOptions(trimmed, opts)
	if err != nil {
		return err
	}
	if u.Path != "" || u.RawPath != "" || strings.HasSuffix(trimmed, "/") {
		return fmt.Errorf("origin %q must not contain a path or trailing slash", origin)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("origin %q must not contain query or fragment", origin)
	}
	if port := u.Port(); port != "" {
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return fmt.Errorf("origin %q has invalid port %q", origin, port)
		}
	}
	return nil
}

func normalizeDelegateList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneAnyMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = cloneAnyValue(v)
	}
	return cp
}

func cloneAnyValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		if tv == nil {
			return nil
		}
		cp := make([]any, len(tv))
		for i, elem := range tv {
			cp[i] = cloneAnyValue(elem)
		}
		return cp
	case json.RawMessage:
		return slices.Clone(tv)
	case []byte:
		return slices.Clone(tv)
	default:
		return v
	}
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
		case TransportREST, TransportMCP, TransportA2A, TransportConnect, TransportGRPC, TransportEmbedded:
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

// DiscoverLodgingServiceBindings extracts and validates transport bindings for
// [DefaultLodgingService] from profile, falling back to [DefaultShoppingService]
// when a profile advertises lodging capabilities without a separate service entry.
func DiscoverLodgingServiceBindings(profile *discovery.Profile) (ServiceBindings, error) {
	return DiscoverLodgingServiceBindingsWithOptions(profile, discovery.URLValidationOptions{})
}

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

// SupportedTransports lists the transport kinds declared on profile for service
// in deterministic priority order (rest, mcp, a2a, connect, grpc, embedded).
func SupportedTransports(profile *discovery.Profile, service string) []TransportKind {
	bindings, err := DiscoverServiceBindings(profile, service)
	if err != nil {
		return nil
	}
	order := []TransportKind{TransportREST, TransportMCP, TransportA2A, TransportConnect, TransportGRPC, TransportEmbedded}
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
	return r.BindWithOptions(ctx, kind, profile, service, discovery.URLValidationOptions{})
}

// BindWithOptions resolves a generic registered [TransportAdapter] for kind
// against the service binding discovered in profile using opts for endpoint
// validation.
func (r *TransportRegistry) BindWithOptions(ctx context.Context, kind TransportKind, profile *discovery.Profile, service string, opts discovery.URLValidationOptions) (CommerceClient, *schema.ServiceBinding, error) {
	svc := service
	if svc == "" {
		svc = DefaultShoppingService
	}
	bindings, err := DiscoverServiceBindingsWithOptions(profile, svc, opts)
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
	return r.ResolveEmbeddedWithOptions(ctx, profile, service, checkout, discovery.URLValidationOptions{})
}

// ResolveEmbeddedWithOptions resolves the profile's embedded service binding
// under opts and delegates to a registered [EmbeddedCheckoutAdapter] or builds
// a validated default [EmbeddedHandoffDescriptor].
func (r *TransportRegistry) ResolveEmbeddedWithOptions(ctx context.Context, profile *discovery.Profile, service string, checkout *schema.Checkout, opts discovery.URLValidationOptions) (*EmbeddedHandoffDescriptor, error) {
	svc := service
	if svc == "" {
		svc = DefaultShoppingService
	}
	bindings, err := DiscoverServiceBindingsWithOptions(profile, svc, opts)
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
		desc, err = defaultEmbeddedHandoff(profile, binding, checkout)
		if err != nil {
			return nil, err
		}
	}
	if err := desc.ValidateWithOptions(opts); err != nil {
		return nil, err
	}
	return desc, nil
}

func defaultEmbeddedHandoff(profile *discovery.Profile, binding *schema.ServiceBinding, checkout *schema.Checkout) (*EmbeddedHandoffDescriptor, error) {
	continueURL := ""
	var sessionID string
	var checkoutVer string
	if checkout != nil {
		continueURL = checkout.ContinueURL
		if checkout.UCP != nil {
			checkoutVer = checkout.UCP.Version
			if checkout.UCP.SessionID != "" {
				sessionID = checkout.UCP.SessionID
			} else {
				sessionID = checkout.ID
			}
		} else {
			sessionID = checkout.ID
		}
	}
	var (
		origins        []string
		ecVersion      string
		delegate       []string
		delegateConfig map[string]any
		bindingVer     string
	)
	if binding != nil {
		if continueURL == "" {
			continueURL = cmp.Or(binding.ContinueURL, binding.Endpoint)
		}
		origins = slices.Clone(binding.AllowedOrigins)
		bindingVer = binding.Version
		if len(bytes.TrimSpace(binding.Config)) > 0 {
			cfg, err := schema.ParseEmbeddedBindingConfig(*binding)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
			}
			ecVersion = cfg.ECVersion
			delegate = slices.Clone(cfg.Delegate)
			delegateConfig = cloneAnyMap(cfg.DelegateConfig)
		}
	}
	var profileVer string
	if profile != nil {
		profileVer = profile.UCP.Version
	}
	ecVersion = cmp.Or(strings.TrimSpace(ecVersion), strings.TrimSpace(checkoutVer), strings.TrimSpace(bindingVer), strings.TrimSpace(profileVer))
	return &EmbeddedHandoffDescriptor{
		ContinueURL:    continueURL,
		AllowedOrigins: origins,
		SessionID:      sessionID,
		ECVersion:      ecVersion,
		Delegate:       delegate,
		DelegateConfig: delegateConfig,
	}, nil
}

func validateBindingWithOptions(service string, kind TransportKind, b *schema.ServiceBinding, opts discovery.URLValidationOptions) error {
	if b == nil {
		return fmt.Errorf("service %q (%s): nil binding", service, kind)
	}
	cp := *b
	if cp.Transport == string(TransportConnect) || cp.Transport == string(TransportGRPC) {
		cp.Transport = string(TransportREST)
	}
	if err := cp.Validate(); err != nil {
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
	for i, origin := range b.AllowedOrigins {
		if err := validateOriginStrict(origin, opts); err != nil {
			return fmt.Errorf("%w: service %q (%s) allowed_origins[%d]: %w", ErrInvalidRequest, service, kind, i, err)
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
