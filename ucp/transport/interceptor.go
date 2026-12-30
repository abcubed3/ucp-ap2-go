package transport

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/schema/legacy"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/telemetry"
)

const (
	defaultMaxIdempotencyEntries = 1024
	defaultMaxSessions           = 4096
)

// CallResult captures the outcome of a server-side transport operation,
// including negotiated UCP metadata, continue_url/embedded handoff descriptors,
// recoverable declines, and exact serialized wire bytes.
type CallResult[T any] struct {
	Value       *T
	Negotiated  *schema.UCPMeta
	ContinueURL string
	Embedded    *EmbeddedHandoffDescriptor
	Recoverable *schema.RecoverableError
	RawBody     json.RawMessage
}

// RequestMeta describes transport-agnostic protocol metadata extracted from an
// inbound REST or MCP request.
type RequestMeta struct {
	Transport          TransportKind
	Operation          string
	ResourceID         string
	RequestID          string
	AgentProfileHeader string
	AgentProfileURL    string
	AgentVersion       string
	IdempotencyKey     string
	BearerToken        string
	VerifiedIdentity   *identity.LinkedIdentity
	RawRequest         json.RawMessage
	Headers            http.Header
}

// AgentProfileResolver resolves an agent's /.well-known/ucp profile by URL.
type AgentProfileResolver func(ctx context.Context, profileURL string) (*discovery.Profile, error)

// WireValidationMode controls how [EnvelopeEngine] validates raw inbound
// requests and outbound responses against the configured [*spec.Registry].
type WireValidationMode int

const (
	// WireValidationStrict validates both inbound requests and outbound responses
	// against the negotiated UCP specification version and rejects invalid payloads
	// (default).
	WireValidationStrict WireValidationMode = iota
	// WireValidationRequestOnly validates inbound requests and skips outbound
	// response validation.
	WireValidationRequestOnly
	// WireValidationWarnOnly validates both inbound requests and outbound
	// responses, emitting [telemetry.WireValidationWarningEvent] notifications
	// and invoking any configured [WireValidationWarningHandler] without
	// rejecting non-conforming payloads.
	WireValidationWarnOnly
	// WireValidationDisabled disables both request and response schema validation.
	WireValidationDisabled
)

type wrapperConfig struct {
	serverProfiles               []*discovery.Profile
	merchantProfileResolver      MerchantProfileResolver
	checkoutStateResolver        CheckoutStateResolver
	merchantURL                  string
	fetcher                      *discovery.Fetcher
	agentResolver                AgentProfileResolver
	requireAgent                 bool
	allowedOrigins               []string
	hook                         telemetry.Hook
	logger                       *slog.Logger
	debugLogging                 bool
	clock                        func() time.Time
	maxIdemEntries               int
	maxSessions                  int
	defaultSessionTTL            time.Duration
	sessionTTLSkew               time.Duration
	idempotencyLeaseTTL          time.Duration
	idempotencyRecordTTL         time.Duration
	checkoutSessionStore         CheckoutSessionStore
	idempotencyStore             IdempotencyStore
	specRegistry                 *spec.Registry
	specRegistrySet              bool
	wireValidationMode           WireValidationMode
	wireValidationWarnFn         WireValidationWarningHandler
	codecRegistry                *schema.CodecRegistry
	allowCodecFallback           bool
	allowInsecureLoopback        bool
	tokenVerifier                identity.TokenVerifier
	requireIdentityAll           bool
	requireIdentityOps           map[string]bool
	operationScopes              map[string][]string
	strictCapabilityMatching     bool
	trustForwardedIdentity       bool
	allowExplicitCardCredentials bool
}

func defaultWrapperConfig() wrapperConfig {
	return wrapperConfig{
		requireAgent:         true,
		hook:                 telemetry.Nop(),
		clock:                time.Now,
		maxIdemEntries:       defaultMaxIdempotencyEntries,
		maxSessions:          defaultMaxSessions,
		defaultSessionTTL:    DefaultSessionTTL,
		idempotencyLeaseTTL:  defaultIdempotencyLeaseTTL,
		idempotencyRecordTTL: defaultIdempotencyRecordTTL,
	}
}

func (c *wrapperConfig) normalize() {
	if c.clock == nil {
		c.clock = time.Now
	}
	if c.hook == nil {
		c.hook = telemetry.Nop()
	} else {
		c.hook = telemetry.Safe(c.hook)
	}
	if c.logger != nil || c.debugLogging {
		c.hook = telemetry.NewMultiHook(
			c.hook,
			telemetry.NewSlogHook(c.logger, telemetry.WithSlogDebug(c.debugLogging)),
		)
	}
	if c.codecRegistry == nil {
		c.codecRegistry = schema.DefaultCodecRegistry()
	}
	if c.fetcher == nil && c.agentResolver == nil {
		fetcherOpts := []discovery.Option{
			discovery.WithAllowInsecureLoopback(c.allowInsecureLoopback),
			discovery.WithCodecRegistry(c.codecRegistry),
		}
		if c.specRegistry != nil {
			fetcherOpts = append(fetcherOpts, discovery.WithSpecRegistry(c.specRegistry))
		}
		c.fetcher = discovery.NewFetcher(fetcherOpts...)
	}
	if c.defaultSessionTTL <= 0 {
		c.defaultSessionTTL = DefaultSessionTTL
	}
	if c.idempotencyLeaseTTL <= 0 {
		c.idempotencyLeaseTTL = defaultIdempotencyLeaseTTL
	}
	if c.idempotencyRecordTTL <= 0 {
		c.idempotencyRecordTTL = defaultIdempotencyRecordTTL
	}
	if c.checkoutSessionStore == nil {
		c.checkoutSessionStore = NewMemoryCheckoutSessionStore(c.maxSessions, c.defaultSessionTTL, c.clock)
	}
	if c.idempotencyStore == nil {
		c.idempotencyStore = NewMemoryIdempotencyStore(c.maxIdemEntries, c.clock)
	}
	if !c.specRegistrySet && c.specRegistry == nil && c.wireValidationMode != WireValidationDisabled {
		c.specRegistry = spec.DefaultRegistry()
	}
	if len(c.allowedOrigins) == 0 && len(c.serverProfiles) > 0 && c.serverProfiles[0] != nil {
		for _, b := range c.serverProfiles[0].UCP.Services[DefaultShoppingService] {
			if b.Transport == string(TransportEmbedded) && len(b.AllowedOrigins) > 0 {
				c.allowedOrigins = slices.Clone(b.AllowedOrigins)
				break
			}
		}
	}
}

// WrapperOption configures an [EnvelopeEngine] or [ServiceWrapper].
type WrapperOption func(*wrapperConfig)

// WithMerchantProfile sets the merchant's discovery profile used for
// capability intersection and AP2 session lock enforcement.
func WithMerchantProfile(profile *discovery.Profile) WrapperOption {
	return func(c *wrapperConfig) {
		if profile != nil {
			c.serverProfiles = []*discovery.Profile{discovery.CloneProfile(profile)}
		}
	}
}

// WithServerProfiles configures ordered multi-version server discovery profiles
// (most preferred version first) for [negotiate.IntersectMultiContext].
func WithServerProfiles(profiles ...*discovery.Profile) WrapperOption {
	return func(c *wrapperConfig) {
		for _, p := range profiles {
			if p != nil {
				c.serverProfiles = append(c.serverProfiles, discovery.CloneProfile(p))
			}
		}
	}
}

// WithMerchantProfileResolver dynamically resolves server profiles and
// merchant ID per inbound request.
func WithMerchantProfileResolver(resolver MerchantProfileResolver) WrapperOption {
	return func(c *wrapperConfig) { c.merchantProfileResolver = resolver }
}

// WithCheckoutStateResolver configures an authoritative fallback lookup invoked
// on [CheckoutSessionStore] cache misses before failing closed with
// [ErrAP2SessionStateUnknown].
func WithCheckoutStateResolver(resolver CheckoutStateResolver) WrapperOption {
	return func(c *wrapperConfig) { c.checkoutStateResolver = resolver }
}

// WithMerchantURL sets the merchant URL attached to telemetry events and
// fallback [SessionKey.MerchantID] derivation.
func WithMerchantURL(u string) WrapperOption {
	return func(c *wrapperConfig) { c.merchantURL = u }
}

// WithProfileFetcher sets the [*discovery.Fetcher] used to resolve UCP-Agent profile URLs.
func WithProfileFetcher(f *discovery.Fetcher) WrapperOption {
	return func(c *wrapperConfig) { c.fetcher = f }
}

// WithAgentProfileResolver overrides UCP-Agent profile resolution (useful for
// in-memory registries or custom resolution policies).
func WithAgentProfileResolver(r AgentProfileResolver) WrapperOption {
	return func(c *wrapperConfig) { c.agentResolver = r }
}

// WithRequireUCPAgent configures whether requests lacking a UCP-Agent profile
// reference are rejected (defaults to true).
func WithRequireUCPAgent(required bool) WrapperOption {
	return func(c *wrapperConfig) { c.requireAgent = required }
}

// WithAllowedOrigins configures default allowed postMessage origins attached to
// [EmbeddedHandoffDescriptor] values generated from checkout continue_url responses.
func WithAllowedOrigins(origins []string) WrapperOption {
	return func(c *wrapperConfig) { c.allowedOrigins = slices.Clone(origins) }
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive negotiation and server transport events.
func WithTelemetryHook(hook telemetry.Hook) WrapperOption {
	return func(c *wrapperConfig) { c.hook = telemetry.Safe(hook) }
}

// WithLogger enables structured [log/slog] diagnostics on the wrapper via
// [telemetry.SlogHook]. When combined with [WithTelemetryHook], both hooks
// receive every event via [telemetry.MultiHook].
func WithLogger(logger *slog.Logger) WrapperOption {
	return func(c *wrapperConfig) { c.logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics on the wrapper.
// When no explicit logger is configured via [WithLogger], [slog.Default] is used.
func WithDebugLogging(enabled bool) WrapperOption {
	return func(c *wrapperConfig) { c.debugLogging = enabled }
}

// WithClock overrides the clock used for telemetry duration measurement and store TTLs.
func WithClock(clock func() time.Time) WrapperOption {
	return func(c *wrapperConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithMaxIdempotencyEntries bounds the default in-memory idempotency replay cache.
func WithMaxIdempotencyEntries(n int) WrapperOption {
	return func(c *wrapperConfig) {
		if n > 0 {
			c.maxIdemEntries = n
		}
	}
}

// WithMaxSessions bounds the default in-memory checkout session LRU cache (default 4096).
func WithMaxSessions(n int) WrapperOption {
	return func(c *wrapperConfig) {
		if n > 0 {
			c.maxSessions = n
		}
	}
}

// WithCheckoutSessionStore injects a custom [CheckoutSessionStore] implementation.
func WithCheckoutSessionStore(store CheckoutSessionStore) WrapperOption {
	return func(c *wrapperConfig) { c.checkoutSessionStore = store }
}

// WithIdempotencyStore injects a custom [IdempotencyStore] implementation.
func WithIdempotencyStore(store IdempotencyStore) WrapperOption {
	return func(c *wrapperConfig) { c.idempotencyStore = store }
}

// WithSpecRegistry configures a versioned [*spec.Registry] for validating raw
// wire payloads against the negotiated UCP specification version. Passing nil
// explicitly disables default wire schema validation.
func WithSpecRegistry(reg *spec.Registry) WrapperOption {
	return func(c *wrapperConfig) {
		c.specRegistry = reg
		c.specRegistrySet = true
	}
}

// WithWireValidationMode configures how [EnvelopeEngine] enforces wire schema
// validation for inbound requests and outbound responses. Defaults to
// [WireValidationStrict].
func WithWireValidationMode(mode WireValidationMode) WrapperOption {
	return func(c *wrapperConfig) { c.wireValidationMode = mode }
}

// WireValidationWarningHandler receives non-fatal wire validation errors when
// [EnvelopeEngine] runs in [WireValidationWarnOnly] mode.
type WireValidationWarningHandler func(ctx context.Context, ev telemetry.WireValidationWarningEvent)

// WithWireValidationWarningHandler configures an optional callback invoked on
// non-fatal wire validation errors in [WireValidationWarnOnly] mode.
func WithWireValidationWarningHandler(fn WireValidationWarningHandler) WrapperOption {
	return func(c *wrapperConfig) { c.wireValidationWarnFn = fn }
}

// WithCodecRegistry configures a [*schema.CodecRegistry] for translating wire
// payloads to and from canonical [schema] Go structs across UCP versions.
func WithCodecRegistry(reg *schema.CodecRegistry) WrapperOption {
	return func(c *wrapperConfig) { c.codecRegistry = reg }
}

// WithLegacyCodecs registers the built-in down-level UCP "2026-04-08",
// "2026-01-23", and "2026-01-11" [schema.VersionCodec] adapters onto the
// wrapper's codec registry (cloning [schema.DefaultCodecRegistry] if none was
// configured so shared global state is never mutated).
func WithLegacyCodecs() WrapperOption {
	return func(c *wrapperConfig) {
		var reg *schema.CodecRegistry
		if c.codecRegistry != nil {
			reg = c.codecRegistry.Clone()
		} else {
			reg = schema.DefaultCodecRegistry().Clone()
		}
		legacy.Register(reg)
		c.codecRegistry = reg
	}
}

// WithAllowCodecFallback enables explicit fallback to the canonical
// [schema.SpecVersion] codec when a negotiated UCP version has no registered
// [schema.VersionCodec]. Defaults to false (fail closed with [ErrUnsupportedCodec]).
func WithAllowCodecFallback(allow bool) WrapperOption {
	return func(c *wrapperConfig) { c.allowCodecFallback = allow }
}

// WithAllowInsecureLoopback permits plain HTTP loopback UCP-Agent and
// continue_url values on localhost, 127.0.0.1, and [::1] for local development.
func WithAllowInsecureLoopback(allow bool) WrapperOption {
	return func(c *wrapperConfig) { c.allowInsecureLoopback = allow }
}

// WithTokenVerifier configures an [identity.TokenVerifier] used by
// [EnvelopeEngine] to authenticate inbound OAuth 2.0 Bearer access tokens and
// populate [CallContext.Identity].
func WithTokenVerifier(v identity.TokenVerifier) WrapperOption {
	return func(c *wrapperConfig) { c.tokenVerifier = v }
}

// WithRequireLinkedIdentity enforces OAuth 2.0 Bearer authentication on inbound
// operations. Passing no ops requires linked identity for all operations;
// passing one or more operation names (for example, [OpCreateCheckout],
// [OpCompleteCheckout]) requires linked identity only for those operations.
func WithRequireLinkedIdentity(ops ...string) WrapperOption {
	return func(c *wrapperConfig) {
		if len(ops) == 0 {
			c.requireIdentityAll = true
			return
		}
		if c.requireIdentityOps == nil {
			c.requireIdentityOps = make(map[string]bool, len(ops))
		}
		for _, op := range ops {
			if op != "" {
				c.requireIdentityOps[op] = true
			}
		}
	}
}

// WithOperationScopes overrides the OAuth 2.0 scopes required for op when an
// inbound request presents a verified linked identity.
func WithOperationScopes(op string, scopes ...string) WrapperOption {
	return func(c *wrapperConfig) {
		if op == "" {
			return
		}
		if c.operationScopes == nil {
			c.operationScopes = make(map[string][]string)
		}
		c.operationScopes[op] = slices.Clone(scopes)
	}
}

// WithStrictCapabilityMatching disables backward-compatible parent capability
// matching (for example, accepting dev.ucp.shopping.catalog in place of
// dev.ucp.shopping.catalog.search or dev.ucp.shopping.catalog.lookup).
func WithStrictCapabilityMatching(strict bool) WrapperOption {
	return func(c *wrapperConfig) { c.strictCapabilityMatching = strict }
}

// WithTrustForwardedIdentity controls whether [EnvelopeEngine] accepts a
// pre-verified [*identity.LinkedIdentity] supplied via
// [RequestMeta.VerifiedIdentity] or [identity.FromContext] when no Bearer token
// is present. Defaults to false (fail closed). Enable only behind a trusted
// gateway or authenticated internal mesh.
func WithTrustForwardedIdentity(trust bool) WrapperOption {
	return func(c *wrapperConfig) { c.trustForwardedIdentity = trust }
}

// WithAllowExplicitCardCredentials opts in to accepting explicit UCP
// CardCredential objects (`{"type":"card", ...}`) on checkout completion
// requests without triggering raw-PAN rejection in [EnvelopeEngine].
// Defaults to false (fail closed). Enable only for PCI-scoped card
// handlers or UCP conformance testing.
func WithAllowExplicitCardCredentials(allow bool) WrapperOption {
	return func(c *wrapperConfig) { c.allowExplicitCardCredentials = allow }
}

// ServiceWrapper adapts typed [Handlers] / [MerchantService] implementations or
// raw [EnvelopeHandler] backends onto [EnvelopeEngine].
type ServiceWrapper struct {
	svc        MerchantService
	handlers   Handlers
	envHandler EnvelopeHandler
	isEnvelope bool
	engine     *EnvelopeEngine
}

// NewServiceWrapper constructs a [*ServiceWrapper] guarding svc.
func NewServiceWrapper(svc MerchantService, opts ...WrapperOption) *ServiceWrapper {
	var h Handlers
	if svc != nil {
		h = Handlers{
			Catalog:       svc,
			CatalogSearch: svc,
			Location:      svc,
			Cart:          svc,
			Checkout:      svc,
		}
		if lookupSvc, ok := svc.(CatalogLookupService); ok {
			h.CatalogLookup = lookupSvc
		}
		if askSvc, ok := svc.(AskService); ok {
			h.Ask = askSvc
		}
		if ordSvc, ok := svc.(OrderService); ok {
			h.Order = ordSvc
		}
	}
	w := NewServiceWrapperFromHandlers(h, opts...)
	w.svc = svc
	return w
}

// NewServiceWrapperFromHandlers constructs a [*ServiceWrapper] exposing only
// the non-nil capability handlers in h.
func NewServiceWrapperFromHandlers(h Handlers, opts ...WrapperOption) *ServiceWrapper {
	w := &ServiceWrapper{
		handlers: h,
	}
	adapter := &typedEnvelopeAdapter{
		handlers: h,
	}
	engine := NewEnvelopeEngine(adapter, opts...)
	adapter.codecRegistry = engine.cfg.codecRegistry
	adapter.allowCodecFallback = engine.cfg.allowCodecFallback
	adapter.allowInsecureLoopback = engine.cfg.allowInsecureLoopback
	if h.Catalog == nil && h.CatalogSearch == nil && h.CatalogLookup == nil && h.Location == nil && h.Ask == nil && h.Cart == nil && h.Checkout == nil && h.Order == nil {
		engine.handler = nil
	}
	w.engine = engine
	return w
}

// NewEnvelopeWrapper constructs a [*ServiceWrapper] backed directly by a raw [EnvelopeHandler].
func NewEnvelopeWrapper(h EnvelopeHandler, opts ...WrapperOption) *ServiceWrapper {
	return &ServiceWrapper{
		envHandler: h,
		isEnvelope: true,
		engine:     NewEnvelopeEngine(h, opts...),
	}
}

// Engine returns the underlying [*EnvelopeEngine].
func (w *ServiceWrapper) Engine() *EnvelopeEngine {
	if w == nil {
		return nil
	}
	return w.engine
}

// Service returns the underlying [MerchantService], or nil when constructed
// from partial [Handlers] or an [EnvelopeHandler].
func (w *ServiceWrapper) Service() MerchantService {
	if w == nil {
		return nil
	}
	return w.svc
}

// TelemetryHook returns the configured safe [telemetry.Hook].
func (w *ServiceWrapper) TelemetryHook() telemetry.Hook {
	if w == nil || w.engine == nil || w.engine.cfg.hook == nil {
		return telemetry.Nop()
	}
	return w.engine.cfg.hook
}

// Clock returns the configured clock function.
func (w *ServiceWrapper) Clock() func() time.Time {
	if w == nil || w.engine == nil || w.engine.cfg.clock == nil {
		return time.Now
	}
	return w.engine.cfg.clock
}

// AllowInsecureLoopback reports whether plain HTTP loopback URLs are permitted.
func (w *ServiceWrapper) AllowInsecureLoopback() bool {
	if w == nil || w.engine == nil {
		return false
	}
	return w.engine.cfg.allowInsecureLoopback
}

// CheckoutSessionStore returns the configured [CheckoutSessionStore], or nil if
// the wrapper is nil or uninitialized.
func (w *ServiceWrapper) CheckoutSessionStore() CheckoutSessionStore {
	if w == nil || w.engine == nil {
		return nil
	}
	return w.engine.cfg.checkoutSessionStore
}

// CodecRegistry returns the configured [*schema.CodecRegistry], or nil if the
// wrapper is nil or uninitialized.
func (w *ServiceWrapper) CodecRegistry() *schema.CodecRegistry {
	if w == nil || w.engine == nil {
		return nil
	}
	return w.engine.cfg.codecRegistry
}

// AP2Enabled reports whether any configured server profile declares the AP2
// mandate extension capability.
func (w *ServiceWrapper) AP2Enabled() bool {
	if w == nil || w.engine == nil {
		return false
	}
	for _, p := range w.engine.cfg.serverProfiles {
		if p == nil {
			continue
		}
		if len(p.UCP.Capabilities[schema.AP2MandateExtensionID]) > 0 {
			return true
		}
	}
	return false
}

// SupportedOperations returns the set of UCP operation identifiers implemented
// by this wrapper's configured handlers.
func (w *ServiceWrapper) SupportedOperations() map[string]bool {
	ops := make(map[string]bool, 20)
	if w == nil {
		return ops
	}
	if w.isEnvelope {
		if w.envHandler == nil {
			return ops
		}
		for _, op := range allStandardOperations() {
			ops[op] = true
		}
		return ops
	}
	if w.handlers.catalogSearchService() != nil {
		ops[OpSearchCatalog] = true
	}
	if w.handlers.catalogLookupService() != nil {
		ops[OpLookupCatalog] = true
		ops[OpGetProduct] = true
	}
	if w.handlers.Catalog != nil {
		ops[OpLookupCatalogItem] = true
	}
	if w.handlers.Location != nil {
		ops[OpSearchLocations] = true
		ops[OpLookupLocation] = true
		ops[OpLookupLocations] = true
	}
	if w.handlers.Ask != nil {
		ops[OpAsk] = true
	}
	if w.handlers.Cart != nil {
		ops[OpCreateCart] = true
		ops[OpGetCart] = true
		ops[OpUpdateCart] = true
		ops[OpCancelCart] = true
	}
	if w.handlers.Checkout != nil {
		ops[OpCreateCheckout] = true
		ops[OpGetCheckout] = true
		ops[OpUpdateCheckout] = true
		ops[OpCompleteCheckout] = true
		ops[OpCancelCheckout] = true
	}
	if w.handlers.Order != nil {
		ops[OpGetOrder] = true
		ops[OpUpdateOrder] = true
		ops[OpCancelOrder] = true
	}
	return ops
}

func allStandardOperations() []string {
	return []string{
		OpSearchCatalog,
		OpLookupCatalog,
		OpGetProduct,
		OpLookupCatalogItem,
		OpSearchLocations,
		OpLookupLocation,
		OpLookupLocations,
		OpAsk,
		OpCreateCart,
		OpGetCart,
		OpUpdateCart,
		OpCancelCart,
		OpCreateCheckout,
		OpGetCheckout,
		OpUpdateCheckout,
		OpCompleteCheckout,
		OpCancelCheckout,
		OpGetOrder,
		OpUpdateOrder,
		OpCancelOrder,
	}
}

// HandleEnvelope delegates env to the underlying [EnvelopeEngine].
func (w *ServiceWrapper) HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error) {
	if w == nil || w.engine == nil {
		return nil, fmt.Errorf("%w: nil service wrapper", ErrInvalidRequest)
	}
	return w.engine.HandleEnvelope(ctx, env)
}

// ResolveAgentProfile resolves and validates the agent profile declared in meta.
func (w *ServiceWrapper) ResolveAgentProfile(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, error) {
	url, prof, _, err := w.ResolveAgentProfileWithVersion(ctx, meta)
	return url, prof, err
}

// ResolveAgentProfileWithVersion resolves and validates the agent profile and
// optional UCP-Agent version hint declared in meta.
func (w *ServiceWrapper) ResolveAgentProfileWithVersion(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, string, error) {
	if w == nil || w.engine == nil {
		return "", nil, "", fmt.Errorf("%w: nil service wrapper", ErrInvalidRequest)
	}
	return w.engine.resolveAgentProfile(ctx, meta)
}

// RefreshAgentProfile forces a cooldown-bounded refresh of agentURL using the
// wrapper's configured discovery fetcher (for key rotation on unrecognized kid).
// Returns (nil, false, nil) when no fetcher is configured.
func (w *ServiceWrapper) RefreshAgentProfile(ctx context.Context, agentURL string) (*discovery.Profile, bool, error) {
	if w == nil || w.engine == nil {
		return nil, false, nil
	}
	return w.engine.RefreshAgentProfile(ctx, agentURL)
}

// SearchCatalog wraps [CatalogService.SearchCatalog].
func (w *ServiceWrapper) SearchCatalog(ctx context.Context, meta RequestMeta, req *schema.CatalogSearchRequest) (*CallResult[schema.CatalogSearchResponse], error) {
	if req == nil {
		req = &schema.CatalogSearchRequest{}
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.CatalogSearchResponse](ctx, w, meta, OpSearchCatalog, "", req)
}

// SearchCatalogPage wraps [CatalogService.SearchCatalog] as an alias matching [CatalogClient.SearchCatalogPage].
func (w *ServiceWrapper) SearchCatalogPage(ctx context.Context, meta RequestMeta, req *schema.CatalogSearchRequest) (*CallResult[schema.CatalogSearchResponse], error) {
	return w.SearchCatalog(ctx, meta, req)
}

// LookupCatalog wraps [CatalogLookupService.LookupCatalog].
func (w *ServiceWrapper) LookupCatalog(ctx context.Context, meta RequestMeta, req *schema.CatalogLookupRequest) (*CallResult[schema.CatalogLookupResponse], error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.CatalogLookupResponse](ctx, w, meta, OpLookupCatalog, "", req)
}

// GetProduct wraps [CatalogLookupService.GetProduct].
func (w *ServiceWrapper) GetProduct(ctx context.Context, meta RequestMeta, req *schema.GetProductRequest) (*CallResult[schema.CatalogItem], error) {
	if req == nil || req.ID == "" {
		return nil, fmt.Errorf("%w: product id is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.CatalogItem](ctx, w, meta, OpGetProduct, req.ID, req)
}

// LookupCatalogItem wraps [CatalogService.LookupCatalogItem].
func (w *ServiceWrapper) LookupCatalogItem(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.CatalogItem], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: catalog item id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.CatalogItem](ctx, w, meta, OpLookupCatalogItem, id, nil)
}

// SearchLocations wraps [LocationService.SearchLocations].
func (w *ServiceWrapper) SearchLocations(ctx context.Context, meta RequestMeta, req *schema.LocationSearchRequest) (*CallResult[schema.LocationSearchResponse], error) {
	if req == nil {
		req = &schema.LocationSearchRequest{}
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.LocationSearchResponse](ctx, w, meta, OpSearchLocations, "", req)
}

// LookupLocation wraps [LocationService.LookupLocation].
func (w *ServiceWrapper) LookupLocation(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Location], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: location id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Location](ctx, w, meta, OpLookupLocation, id, nil)
}

// LookupLocations wraps [LocationService.LookupLocations].
func (w *ServiceWrapper) LookupLocations(ctx context.Context, meta RequestMeta, req *schema.LocationLookupRequest) (*CallResult[schema.LocationLookupResponse], error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.LocationLookupResponse](ctx, w, meta, OpLookupLocations, "", req)
}

// Ask wraps [AskService.Ask].
func (w *ServiceWrapper) Ask(ctx context.Context, meta RequestMeta, req *schema.AskRequest) (*CallResult[schema.AskResponse], error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.AskResponse](ctx, w, meta, OpAsk, "", req)
}

// CreateCart wraps [CartService.CreateCart].
func (w *ServiceWrapper) CreateCart(ctx context.Context, meta RequestMeta, req *schema.CreateCartRequest) (*CallResult[schema.Cart], error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.Cart](ctx, w, meta, OpCreateCart, "", req)
}

// GetCart wraps [CartService.GetCart].
func (w *ServiceWrapper) GetCart(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Cart], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Cart](ctx, w, meta, OpGetCart, id, nil)
}

// UpdateCart wraps [CartService.UpdateCart].
func (w *ServiceWrapper) UpdateCart(ctx context.Context, meta RequestMeta, id string, req *schema.UpdateCartRequest) (*CallResult[schema.Cart], error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: cart id and request body are required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.Cart](ctx, w, meta, OpUpdateCart, id, req)
}

// CancelCart wraps [CartService.CancelCart].
func (w *ServiceWrapper) CancelCart(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Cart], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Cart](ctx, w, meta, OpCancelCart, id, nil)
}

// CreateCheckout wraps [CheckoutService.CreateCheckout].
func (w *ServiceWrapper) CreateCheckout(ctx context.Context, meta RequestMeta, req *schema.CreateCheckoutRequest) (*CallResult[schema.Checkout], error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.Checkout](ctx, w, meta, OpCreateCheckout, "", req)
}

// GetCheckout wraps [CheckoutService.GetCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) GetCheckout(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Checkout], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Checkout](ctx, w, meta, OpGetCheckout, id, nil)
}

// UpdateCheckout wraps [CheckoutService.UpdateCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) UpdateCheckout(ctx context.Context, meta RequestMeta, id string, req *schema.UpdateCheckoutRequest) (*CallResult[schema.Checkout], error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: checkout id and request body are required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.Checkout](ctx, w, meta, OpUpdateCheckout, id, req)
}

// CompleteCheckout wraps [CheckoutService.CompleteCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) CompleteCheckout(ctx context.Context, meta RequestMeta, id string, req *schema.CompleteCheckoutRequest) (*CallResult[schema.Checkout], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return invokeTyped[schema.Checkout](ctx, w, meta, OpCompleteCheckout, id, req)
}

// CancelCheckout wraps [CheckoutService.CancelCheckout] with AP2 session lock checks.
func (w *ServiceWrapper) CancelCheckout(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Checkout], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Checkout](ctx, w, meta, OpCancelCheckout, id, nil)
}

// GetOrder wraps [OrderService.GetOrder].
func (w *ServiceWrapper) GetOrder(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Order], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Order](ctx, w, meta, OpGetOrder, id, nil)
}

// UpdateOrder wraps [OrderService.UpdateOrder].
func (w *ServiceWrapper) UpdateOrder(ctx context.Context, meta RequestMeta, id string, req *schema.Order) (*CallResult[schema.Order], error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: order id and request body are required", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if req.ID != id {
		return nil, fmt.Errorf("%w: order id %q does not match path id %q", ErrInvalidRequest, req.ID, id)
	}
	return invokeTyped[schema.Order](ctx, w, meta, OpUpdateOrder, id, req)
}

// CancelOrder wraps [OrderService.CancelOrder].
func (w *ServiceWrapper) CancelOrder(ctx context.Context, meta RequestMeta, id string) (*CallResult[schema.Order], error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", ErrInvalidRequest)
	}
	return invokeTyped[schema.Order](ctx, w, meta, OpCancelOrder, id, nil)
}

type typedCallCarrierKey struct{}

type typedCallCarrier struct {
	req any
	val any
}

func invokeTyped[T any](ctx context.Context, w *ServiceWrapper, meta RequestMeta, op, resID string, req any) (*CallResult[T], error) {
	if w == nil || w.engine == nil {
		return nil, fmt.Errorf("%w: nil service wrapper", ErrInvalidRequest)
	}
	meta.Operation = op
	meta.ResourceID = cmp.Or(resID, meta.ResourceID)

	rawReq := meta.RawRequest
	if len(rawReq) == 0 && req != nil {
		encoded, err := json.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("%w: marshaling %s request: %w", ErrInvalidRequest, op, err)
		}
		rawReq = encoded
		meta.RawRequest = encoded
	}

	env := &OperationEnvelope{
		Operation:  op,
		ResourceID: meta.ResourceID,
		Meta:       meta,
		RawRequest: rawReq,
	}

	carrier := &typedCallCarrier{req: req}
	callCtx := context.WithValue(ctx, typedCallCarrierKey{}, carrier)

	res, err := w.engine.HandleEnvelope(callCtx, env)
	if err != nil {
		return nil, err
	}
	return callResultFromRaw[T](res, carrier.val, env.Session, w.engine.cfg.allowedOrigins)
}

func callResultFromRaw[T any](res *RawCallResult, typedVal any, session *negotiate.NegotiatedSession, allowedOrigins []string) (*CallResult[T], error) {
	var ucpMeta *schema.UCPMeta
	if session != nil {
		ucpMeta = session.ToUCPMeta("")
	}
	out := &CallResult[T]{
		Negotiated:  ucpMeta,
		Recoverable: res.Recoverable,
		RawBody:     slices.Clone(res.RawBody),
	}
	if res.Recoverable != nil {
		out.ContinueURL = res.Recoverable.ContinueURL
		if res.Recoverable.ContinueURL != "" {
			sid := ""
			ecVer := ""
			if ucpMeta != nil {
				sid = ucpMeta.SessionID
				ecVer = ucpMeta.Version
			}
			out.Embedded = &EmbeddedHandoffDescriptor{
				ContinueURL:    res.Recoverable.ContinueURL,
				AllowedOrigins: slices.Clone(allowedOrigins),
				SessionID:      sid,
				ECVersion:      ecVer,
			}
		}
		return out, nil
	}

	var valPtr *T
	if v, ok := typedVal.(*T); ok && v != nil {
		valPtr = v
	} else if len(res.RawBody) > 0 {
		var decoded T
		if err := json.Unmarshal(res.RawBody, &decoded); err != nil {
			return nil, fmt.Errorf("%w: decoding %T response: %w", ErrInvalidRequest, decoded, err)
		}
		valPtr = &decoded
	}
	out.Value = valPtr

	if chk, ok := any(valPtr).(*schema.Checkout); ok && chk != nil {
		if chk.UCP != nil {
			out.Negotiated = chk.UCP
		} else if session != nil {
			out.Negotiated = session.ToUCPMeta(chk.ID)
		}
		if chk.ContinueURL != "" {
			sid := chk.ID
			ecVer := ""
			if chk.UCP != nil {
				if chk.UCP.SessionID != "" {
					sid = chk.UCP.SessionID
				}
				ecVer = chk.UCP.Version
			} else if session != nil {
				ecVer = session.Version
			}
			out.ContinueURL = chk.ContinueURL
			out.Embedded = &EmbeddedHandoffDescriptor{
				ContinueURL:    chk.ContinueURL,
				AllowedOrigins: slices.Clone(allowedOrigins),
				SessionID:      sid,
				ECVersion:      ecVer,
			}
		}
	} else if cart, ok := any(valPtr).(*schema.Cart); ok && cart != nil && cart.UCP != nil {
		out.Negotiated = cart.UCP
	} else if ord, ok := any(valPtr).(*schema.Order); ok && ord != nil && ord.UCP != nil {
		out.Negotiated = ord.UCP
	} else if catResp, ok := any(valPtr).(*schema.CatalogSearchResponse); ok && catResp != nil && catResp.UCP != nil {
		out.Negotiated = catResp.UCP
	} else if lookupResp, ok := any(valPtr).(*schema.CatalogLookupResponse); ok && lookupResp != nil && lookupResp.UCP != nil {
		out.Negotiated = lookupResp.UCP
	} else if locResp, ok := any(valPtr).(*schema.LocationSearchResponse); ok && locResp != nil && locResp.UCP != nil {
		out.Negotiated = locResp.UCP
	} else if locLookupResp, ok := any(valPtr).(*schema.LocationLookupResponse); ok && locLookupResp != nil && locLookupResp.UCP != nil {
		out.Negotiated = locLookupResp.UCP
	} else if askResp, ok := any(valPtr).(*schema.AskResponse); ok && askResp != nil && askResp.UCP != nil {
		out.Negotiated = askResp.UCP
	}

	return out, nil
}

type typedEnvelopeAdapter struct {
	handlers              Handlers
	codecRegistry         *schema.CodecRegistry
	allowCodecFallback    bool
	allowInsecureLoopback bool
}

func (a *typedEnvelopeAdapter) codecFor(version string) (schema.VersionCodec, error) {
	ver := strings.TrimSpace(version)
	if ver == "" {
		ver = schema.SpecVersion
	}
	if a.codecRegistry != nil {
		if c, ok := a.codecRegistry.Codec(ver); ok {
			return c, nil
		}
	}
	if a.allowCodecFallback {
		if a.codecRegistry != nil {
			if c, ok := a.codecRegistry.Codec(schema.SpecVersion); ok {
				return c, nil
			}
		}
		if c, ok := schema.DefaultCodecRegistry().Codec(schema.SpecVersion); ok {
			return c, nil
		}
	}
	return nil, fmt.Errorf("%w: no VersionCodec registered for UCP version %q", ErrUnsupportedCodec, ver)
}

func decodeTypedRequest[R any](
	codec schema.VersionCodec,
	op string,
	raw []byte,
	carrier *typedCallCarrier,
	canonCarrier *canonicalPayloadCarrier,
	required bool,
) (*R, error) {
	if carrier != nil {
		if r, ok := carrier.req.(*R); ok && r != nil {
			return r, nil
		}
	}
	if required && len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	var dst R
	if len(bytes.TrimSpace(raw)) > 0 {
		if canonCarrier != nil && len(canonCarrier.reqCanonical) > 0 &&
			(codec == nil || codec.Version() == canonCarrier.specVersion) {
			if err := json.Unmarshal(canonCarrier.reqCanonical, &dst); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
			}
		} else if codec != nil {
			if err := codec.DecodeRequest(op, raw, &dst); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
			}
		} else if err := json.Unmarshal(raw, &dst); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
	}
	return &dst, nil
}

func encodeTypedResponse(codec schema.VersionCodec, op string, val any, canonCarrier *canonicalPayloadCarrier) ([]byte, error) {
	if codec != nil {
		if canonCarrier != nil && codec.Version() != schema.SpecVersion && val != nil {
			if rc, ok := codec.(schema.RawVersionCodec); ok {
				var canonicalRaw []byte
				switch v := val.(type) {
				case json.RawMessage:
					canonicalRaw = v
				case []byte:
					canonicalRaw = v
				default:
					var err error
					canonicalRaw, err = json.Marshal(val)
					if err != nil {
						return nil, err
					}
				}
				canonCarrier.respCanonical = canonicalRaw
				canonCarrier.respUCP = extractResponseUCPMeta(val)
				return rc.DownconvertResponseJSON(op, canonicalRaw)
			}
		}
		return codec.EncodeResponse(op, val)
	}
	return json.Marshal(val)
}

func extractResponseUCPMeta(val any) *schema.UCPMeta {
	switch v := val.(type) {
	case *schema.Checkout:
		if v != nil {
			return v.UCP
		}
	case *schema.AskResponse:
		if v != nil {
			return v.UCP
		}
	case *schema.Cart:
		if v != nil {
			return v.UCP
		}
	case *schema.Order:
		if v != nil {
			return v.UCP
		}
	case *schema.CatalogSearchResponse:
		if v != nil {
			return v.UCP
		}
	case *schema.CatalogLookupResponse:
		if v != nil {
			return v.UCP
		}
	case *schema.LocationSearchResponse:
		if v != nil {
			return v.UCP
		}
	case *schema.LocationLookupResponse:
		if v != nil {
			return v.UCP
		}
	}
	return nil
}

func sameBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 || &a[0] == &b[0] {
		return true
	}
	return bytes.Equal(a, b)
}

func (a *typedEnvelopeAdapter) HandleEnvelope(ctx context.Context, env *OperationEnvelope) (*RawCallResult, error) {
	carrier, _ := ctx.Value(typedCallCarrierKey{}).(*typedCallCarrier)
	canonCarrier, _ := ctx.Value(canonicalPayloadCarrierKey{}).(*canonicalPayloadCarrier)
	codec, err := a.codecFor(env.SpecVersion)
	if err != nil {
		return nil, err
	}
	session := env.Session
	op := env.Operation

	switch op {
	case OpSearchCatalog:
		searchSvc := a.handlers.catalogSearchService()
		if searchSvc == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.CatalogSearchRequest](codec, op, env.RawRequest, carrier, canonCarrier, false)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		resp, err := searchSvc.SearchCatalog(ctx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpLookupCatalog:
		lookupSvc := a.handlers.catalogLookupService()
		if lookupSvc == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.CatalogLookupRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		resp, err := lookupSvc.LookupCatalog(ctx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpGetProduct:
		lookupSvc := a.handlers.catalogLookupService()
		if lookupSvc == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.GetProductRequest](codec, op, env.RawRequest, carrier, canonCarrier, false)
		if err != nil {
			return nil, err
		}
		if req.ID == "" {
			req.ID = env.ResourceID
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		resp, err := lookupSvc.GetProduct(ctx, req)
		if err != nil {
			return nil, err
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpLookupCatalogItem:
		if a.handlers.Catalog == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: catalog item id is required", ErrInvalidRequest)
		}
		resp, err := a.handlers.Catalog.LookupCatalogItem(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpSearchLocations:
		if a.handlers.Location == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.LocationSearchRequest](codec, op, env.RawRequest, carrier, canonCarrier, false)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		resp, err := a.handlers.Location.SearchLocations(ctx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpLookupLocation:
		if a.handlers.Location == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: location id is required", ErrInvalidRequest)
		}
		resp, err := a.handlers.Location.LookupLocation(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpLookupLocations:
		if a.handlers.Location == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.LocationLookupRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		resp, err := a.handlers.Location.LookupLocations(ctx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpAsk:
		if a.handlers.Ask == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.AskRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		resp, err := a.handlers.Ask.Ask(ctx, req)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.UCP == nil && session != nil {
			resp.UCP = session.ToUCPMeta("")
		}
		return marshalTypedResult(codec, op, resp, carrier, canonCarrier)

	case OpCreateCart:
		if a.handlers.Cart == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.CreateCartRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		cart, err := a.handlers.Cart.CreateCart(ctx, req)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return marshalTypedResult(codec, op, cart, carrier, canonCarrier)

	case OpGetCart:
		if a.handlers.Cart == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
		}
		cart, err := a.handlers.Cart.GetCart(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return marshalTypedResult(codec, op, cart, carrier, canonCarrier)

	case OpUpdateCart:
		if a.handlers.Cart == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
		}
		req, err := decodeTypedRequest[schema.UpdateCartRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		cart, err := a.handlers.Cart.UpdateCart(ctx, env.ResourceID, req)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return marshalTypedResult(codec, op, cart, carrier, canonCarrier)

	case OpCancelCart:
		if a.handlers.Cart == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: cart id is required", ErrInvalidRequest)
		}
		cart, err := a.handlers.Cart.CancelCart(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		if cart != nil && cart.UCP == nil && session != nil {
			cart.UCP = session.ToUCPMeta(cart.ID)
		}
		return marshalTypedResult(codec, op, cart, carrier, canonCarrier)

	case OpCreateCheckout:
		if a.handlers.Checkout == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		req, err := decodeTypedRequest[schema.CreateCheckoutRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		chk, err := a.handlers.Checkout.CreateCheckout(ctx, req)
		if err != nil {
			return nil, err
		}
		return a.finalizeCheckout(ctx, codec, op, chk, session, carrier, canonCarrier)

	case OpGetCheckout:
		if a.handlers.Checkout == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
		}
		chk, err := a.handlers.Checkout.GetCheckout(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		return a.finalizeCheckout(ctx, codec, op, chk, session, carrier, canonCarrier)

	case OpUpdateCheckout:
		if a.handlers.Checkout == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
		}
		req, err := decodeTypedRequest[schema.UpdateCheckoutRequest](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		chk, err := a.handlers.Checkout.UpdateCheckout(ctx, env.ResourceID, req)
		if err != nil {
			return nil, err
		}
		return a.finalizeCheckout(ctx, codec, op, chk, session, carrier, canonCarrier)

	case OpCompleteCheckout:
		if a.handlers.Checkout == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
		}
		req, err := decodeTypedRequest[schema.CompleteCheckoutRequest](codec, op, env.RawRequest, carrier, canonCarrier, false)
		if err != nil {
			return nil, err
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		chk, err := a.handlers.Checkout.CompleteCheckout(ctx, env.ResourceID, req)
		if err != nil {
			return nil, err
		}
		return a.finalizeCheckout(ctx, codec, op, chk, session, carrier, canonCarrier)

	case OpCancelCheckout:
		if a.handlers.Checkout == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: checkout id is required", ErrInvalidRequest)
		}
		chk, err := a.handlers.Checkout.CancelCheckout(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		return a.finalizeCheckout(ctx, codec, op, chk, session, carrier, canonCarrier)

	case OpGetOrder:
		if a.handlers.Order == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: order id is required", ErrInvalidRequest)
		}
		ord, err := a.handlers.Order.GetOrder(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		if ord != nil && ord.UCP == nil && session != nil {
			ord.UCP = session.ToUCPMeta(ord.ID)
		}
		return marshalTypedResult(codec, op, ord, carrier, canonCarrier)

	case OpUpdateOrder:
		if a.handlers.Order == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: order id is required", ErrInvalidRequest)
		}
		req, err := decodeTypedRequest[schema.Order](codec, op, env.RawRequest, carrier, canonCarrier, true)
		if err != nil {
			return nil, NewStatusError(http.StatusUnprocessableEntity, "invalid_request", err.Error(), ErrUnprocessable)
		}
		if err := req.Validate(); err != nil {
			return nil, NewStatusError(http.StatusUnprocessableEntity, "invalid_request", err.Error(), ErrUnprocessable)
		}
		if req.ID != env.ResourceID {
			return nil, fmt.Errorf("%w: order id %q does not match path id %q", ErrInvalidRequest, req.ID, env.ResourceID)
		}
		ord, err := a.handlers.Order.UpdateOrder(ctx, env.ResourceID, req)
		if err != nil {
			return nil, err
		}
		if ord != nil && ord.UCP == nil && session != nil {
			ord.UCP = session.ToUCPMeta(ord.ID)
		}
		return marshalTypedResult(codec, op, ord, carrier, canonCarrier)

	case OpCancelOrder:
		if a.handlers.Order == nil {
			return nil, fmt.Errorf("%w: operation %s not supported", ErrUnsupportedCapability, op)
		}
		if env.ResourceID == "" {
			return nil, fmt.Errorf("%w: order id is required", ErrInvalidRequest)
		}
		ord, err := a.handlers.Order.CancelOrder(ctx, env.ResourceID)
		if err != nil {
			return nil, err
		}
		if ord != nil && ord.UCP == nil && session != nil {
			ord.UCP = session.ToUCPMeta(ord.ID)
		}
		return marshalTypedResult(codec, op, ord, carrier, canonCarrier)

	default:
		return nil, fmt.Errorf("%w: unknown operation %q", ErrInvalidRequest, op)
	}
}

func marshalTypedResult(
	codec schema.VersionCodec,
	op string,
	val any,
	carrier *typedCallCarrier,
	canonCarrier *canonicalPayloadCarrier,
) (*RawCallResult, error) {
	raw, err := encodeTypedResponse(codec, op, val, canonCarrier)
	if err != nil {
		return nil, fmt.Errorf("transport: marshaling %s response: %w", op, err)
	}
	if carrier != nil {
		carrier.val = val
	}
	return &RawCallResult{
		RawBody: raw,
	}, nil
}

func (a *typedEnvelopeAdapter) finalizeCheckout(
	ctx context.Context,
	codec schema.VersionCodec,
	op string,
	chk *schema.Checkout,
	session *negotiate.NegotiatedSession,
	carrier *typedCallCarrier,
	canonCarrier *canonicalPayloadCarrier,
) (*RawCallResult, error) {
	if chk == nil {
		return nil, fmt.Errorf("%w: nil checkout returned by service", ErrInvalidRequest)
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: a.allowInsecureLoopback}
	if err := validateCheckoutContinueURLsWithOptions(chk, urlOpts); err != nil {
		return nil, err
	}
	if chk.UCP == nil && session != nil {
		chk.UCP = session.ToUCPMeta(chk.ID)
	}
	raw, err := encodeTypedResponse(codec, op, chk, canonCarrier)
	if err != nil {
		return nil, fmt.Errorf("transport: marshaling checkout response: %w", err)
	}
	// Non-canonical codecs (e.g. legacy down-conversion) change the wire bytes
	// after the CheckoutService returned. Give the service (such as an
	// ap2bridge-wrapped service) a chance to re-bind signatures and session
	// digests to the exact bytes that will be served.
	if codec != nil && codec.Version() != schema.SpecVersion {
		if fin, ok := a.handlers.Checkout.(CheckoutWireFinalizer); ok {
			final, fErr := fin.FinalizeCheckoutWire(ctx, op, codec.Version(), chk, raw, session)
			if fErr != nil {
				return nil, fErr
			}
			if len(final) > 0 {
				if canonCarrier != nil && !sameBytes(final, raw) {
					canonCarrier.respWireMutated = true
				}
				raw = final
			}
		}
	}
	chk.SetWireJSON(raw)
	if carrier != nil {
		carrier.val = chk
	}
	return &RawCallResult{
		RawBody: raw,
	}, nil
}

func requiredCapabilitiesForOperation(op string) []string {
	switch op {
	case OpSearchCatalog:
		return []string{schema.CapabilityCatalogSearchID}
	case OpLookupCatalog, OpGetProduct, OpLookupCatalogItem:
		return []string{schema.CapabilityCatalogLookupID}
	case OpSearchLocations:
		return []string{schema.CapabilityLocationSearchID, schema.CapabilityLocationID}
	case OpLookupLocation, OpLookupLocations:
		return []string{schema.CapabilityLocationLookupID, schema.CapabilityLocationID}
	case OpAsk:
		return []string{schema.CapabilityAskID}
	case OpCreateCart, OpGetCart, OpUpdateCart, OpCancelCart:
		return []string{schema.CapabilityCartID}
	case OpCreateCheckout, OpGetCheckout, OpUpdateCheckout, OpCompleteCheckout, OpCancelCheckout:
		return []string{schema.CapabilityCheckoutID, schema.CapabilityFoodCheckoutID}
	case OpGetOrder, OpUpdateOrder, OpCancelOrder:
		return []string{schema.CapabilityOrderID}
	default:
		return nil
	}
}

func validateCheckoutContinueURLs(chk *schema.Checkout) error {
	return validateCheckoutContinueURLsWithOptions(chk, discovery.URLValidationOptions{})
}

func validateCheckoutContinueURLsWithOptions(chk *schema.Checkout, opts discovery.URLValidationOptions) error {
	if chk.ContinueURL != "" {
		if _, err := ValidateContinueURLWithOptions(chk.ContinueURL, opts); err != nil {
			return err
		}
	}
	for i := range chk.Messages {
		if chk.Messages[i].ContinueURL != "" {
			if _, err := ValidateContinueURLWithOptions(chk.Messages[i].ContinueURL, opts); err != nil {
				return fmt.Errorf("messages[%d].continue_url: %w", i, err)
			}
		}
	}
	for _, actionType := range slices.Sorted(maps.Keys(chk.Actions)) {
		acts := chk.Actions[actionType]
		for i := range acts {
			if acts[i].Config.URL != "" {
				if _, err := ValidateContinueURLWithOptions(acts[i].Config.URL, opts); err != nil {
					return fmt.Errorf("actions[%q][%d].config.url: %w", actionType, i, err)
				}
			}
		}
	}
	return nil
}
