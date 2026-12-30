// Package ucpcheck provides an in-process conformant UCP 2026-08-25 mock
// merchant server (serving /.well-known/ucp, REST, and MCP bindings) and a
// reusable transport conformance test suite.
package ucpcheck

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/permalink"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/webhooks"
)

const (
	// DefaultBaseURL is the default HTTPS base URL advertised in /.well-known/ucp.
	DefaultBaseURL = "https://merchant.example"

	// DefaultLoyaltyProgramID is the seeded loyalty program identifier.
	DefaultLoyaltyProgramID = "prog_gold"
	// DefaultLoyaltyReverseDomainID is the seeded reverse-domain loyalty program identifier.
	DefaultLoyaltyReverseDomainID = "com.merchant.rewards"
	// DefaultLoyaltyMemberID is the seeded loyalty member identifier.
	DefaultLoyaltyMemberID = "mem_42"

	// TokenDeclineRecoverable triggers a PII-free recoverable decline response.
	TokenDeclineRecoverable = "tok_decline_recoverable" // #nosec G101 -- conformance test payment token trigger
	// TokenDeclineWithPII triggers a recoverable decline containing PII that ServiceWrapper must scrub.
	TokenDeclineWithPII = "tok_decline_pii" // #nosec G101 -- conformance test payment token trigger
	// Token3DSDeviceData triggers a vendor-agnostic 3DS2 device_data_collection action followed by three_ds_challenge.
	Token3DSDeviceData = "tok_3ds_ddc" // #nosec G101 -- conformance test payment token trigger
	// Token3DSChallenge triggers a vendor-agnostic 3DS2 three_ds_challenge actions[] escalation flow.
	Token3DSChallenge = "tok_3ds_challenge" // #nosec G101 -- conformance test payment token trigger
	// TokenRequiresEscalation triggers a checkout requires_escalation state with continue_url.
	TokenRequiresEscalation = "tok_requires_escalation" // #nosec G101 -- conformance test payment token trigger
	// InstrumentEmbedded selects the embedded checkout handoff flow on Create/UpdateCheckout.
	InstrumentEmbedded = "inst_embedded" // #nosec G101 -- conformance test payment instrument trigger
	// DefaultAccessToken is the pre-seeded Bearer access token accepted by the
	// built-in ucpcheck identity-linking verifier when WithIdentityLinking is enabled.
	DefaultAccessToken = "ucpcheck_tok_buyer_01" // #nosec G101 -- conformance test bearer token trigger
)

// IdentityLinkingOptions configures optional OAuth 2.0 Identity Linking
// conformance mode on [Server].
type IdentityLinkingOptions struct {
	// Metadata overrides the RFC 8414 metadata served at
	// GET /.well-known/oauth-authorization-server. Empty fields are defaulted
	// against the server's BaseURL.
	Metadata identity.AuthorizationServerMetadata
	// TokenVerifier verifies inbound Bearer access tokens. When nil, Server
	// installs a built-in in-memory mock verifier pre-seeded with
	// [DefaultAccessToken] and manageable via [Server.RegisterAccessToken].
	TokenVerifier identity.TokenVerifier
	// RequireLinkedIdentity requires a valid Bearer access token on all
	// operations when RequireIdentityOps is empty, or on RequireIdentityOps.
	RequireLinkedIdentity bool
	RequireIdentityOps    []string
	// Providers advertises trusted identity providers in the profile's
	// dev.ucp.common.identity_linking capability config.providers field.
	Providers []schema.TrustedIdentityProvider
}

// Option configures a [Server].
type Option func(*serverOptions)

type serverOptions struct {
	baseURL               string
	hook                  telemetry.Hook
	fetcher               *discovery.Fetcher
	agentResolver         transport.AgentProfileResolver
	signingKeyID          string
	signingKey            *ecdsa.PrivateKey
	signer                crypto.Signer
	signerSet             bool
	supportedVersions     []string
	capabilities          []string
	capabilitiesSet       bool
	handlers              *transport.Handlers
	ap2Enabled            bool
	ap2Config             ap2bridge.CheckoutMiddlewareConfig
	requireSignatures     bool
	requireUCPAgent       bool
	allowInsecureLoopback bool
	clock                 func() time.Time
	identityEnabled       bool
	identityOpts          IdentityLinkingOptions
	permalinkEnabled      bool
	simulationSecret      string
	webhookHTTPClient     *http.Client
}

// WithBaseURL overrides the merchant base URL advertised in /.well-known/ucp
// and embedded continue_url handoffs.
func WithBaseURL(baseURL string) Option {
	return func(o *serverOptions) { o.baseURL = strings.TrimSuffix(baseURL, "/") }
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive negotiation and transport events.
func WithTelemetryHook(hook telemetry.Hook) Option {
	return func(o *serverOptions) { o.hook = hook }
}

// WithProfileFetcher sets the [*discovery.Fetcher] used to resolve UCP-Agent profiles.
func WithProfileFetcher(f *discovery.Fetcher) Option {
	return func(o *serverOptions) { o.fetcher = f }
}

// WithAgentProfileResolver overrides UCP-Agent profile resolution.
func WithAgentProfileResolver(r transport.AgentProfileResolver) Option {
	return func(o *serverOptions) { o.agentResolver = r }
}

// WithSigningKey sets the P-256 signing key advertised in keys.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) Option {
	return func(o *serverOptions) {
		o.signingKeyID = keyID
		o.signingKey = priv
		o.signer = nil
		o.signerSet = false
	}
}

// WithSigner sets a P-256 [crypto.Signer] (such as KMS or HSM) and keyID
// advertised in keys, validating and caching its *ecdsa.PublicKey via
// [signing.ValidateP256Signer].
func WithSigner(keyID string, signer crypto.Signer) Option {
	return func(o *serverOptions) {
		o.signingKeyID = keyID
		o.signer = signer
		o.signerSet = true
		o.signingKey = nil
	}
}

// WithSupportedVersions configures the ordered UCP specification versions
// advertised and negotiated by the server (most preferred or primary first).
func WithSupportedVersions(versions ...string) Option {
	return func(o *serverOptions) {
		for _, v := range versions {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" && !slices.Contains(o.supportedVersions, trimmed) {
				o.supportedVersions = append(o.supportedVersions, trimmed)
			}
		}
	}
}

// WithCapabilities restricts the server to the listed UCP capability IDs
// (for example, [schema.CapabilityCheckoutID] or [schema.CapabilityCatalogID])
// so /.well-known/ucp, REST routes, and MCP tools/list reflect a partial-capability server.
func WithCapabilities(capabilityIDs ...string) Option {
	return func(o *serverOptions) {
		o.capabilitiesSet = true
		o.capabilities = append([]string(nil), capabilityIDs...)
	}
}

// WithHandlers overrides the capability-scoped [transport.Handlers] mounted on
// REST and MCP endpoints, advertising only implemented capabilities in /.well-known/ucp.
func WithHandlers(h transport.Handlers) Option {
	return func(o *serverOptions) {
		cp := h
		o.handlers = &cp
	}
}

// WithAP2 enables or disables optional AP2 mandate completion middleware via [ap2bridge.WrapCheckoutService].
func WithAP2(enabled bool) Option {
	return func(o *serverOptions) { o.ap2Enabled = enabled }
}

// WithAP2Config enables and configures optional AP2 mandate completion middleware
// via [ap2bridge.WrapCheckoutService].
func WithAP2Config(cfg ap2bridge.CheckoutMiddlewareConfig) Option {
	return func(o *serverOptions) {
		o.ap2Enabled = true
		o.ap2Config = cfg
	}
}

// WithRequireSignatures enforces RFC 9421 request signature verification on REST and MCP handlers.
func WithRequireSignatures(required bool) Option {
	return func(o *serverOptions) { o.requireSignatures = required }
}

// WithRequireUCPAgent configures whether UCP-Agent resolution is required (default true).
func WithRequireUCPAgent(required bool) Option {
	return func(o *serverOptions) { o.requireUCPAgent = required }
}

// WithAllowInsecureLoopback permits plain HTTP loopback URLs on localhost, 127.0.0.1, and [::1].
func WithAllowInsecureLoopback(allow bool) Option {
	return func(o *serverOptions) { o.allowInsecureLoopback = allow }
}

// WithClock overrides the clock used for timestamps and telemetry.
func WithClock(clock func() time.Time) Option {
	return func(o *serverOptions) {
		if clock != nil {
			o.clock = clock
		}
	}
}

// WithIdentityLinking enables optional OAuth 2.0 Identity Linking conformance
// mode on [Server], advertising dev.ucp.common.identity_linking in
// /.well-known/ucp, serving GET /.well-known/oauth-authorization-server, and
// verifying Bearer access tokens on REST and MCP endpoints.
func WithIdentityLinking(opts IdentityLinkingOptions) Option {
	return func(o *serverOptions) {
		o.identityEnabled = true
		o.identityOpts = opts
	}
}

// WithPermalink enables the dev.ucp.shopping.permalink capability on [Server],
// advertising config.endpoint at <baseURL>/permalink and serving a GET/HEAD-only
// storefront redirect handler at /permalink.
func WithPermalink(enabled bool) Option {
	return func(o *serverOptions) {
		o.permalinkEnabled = enabled
	}
}

// Server hosts a seeded in-process UCP merchant exposing /.well-known/ucp,
// REST (/ucp/...), and MCP Streamable HTTP (/mcp) handlers sharing a single
// [transport.ServiceWrapper].
type Server struct {
	baseURL      string
	versions     []string
	profile      *discovery.Profile
	profiles     []*discovery.Profile
	signingKeyID string
	signingKey   *ecdsa.PrivateKey
	signer       crypto.Signer
	pubKey       *ecdsa.PublicKey
	merchant     *Merchant
	wrapper      *transport.ServiceWrapper
	restHandler  http.Handler
	mcpHandler   http.Handler
	a2aHandler   http.Handler
	oauthMeta    *identity.AuthorizationServerMetadata
	mockVerifier *memoryTokenVerifier
	mux          *http.ServeMux
}

// NewServer constructs a conformant in-process mock UCP merchant [Server].
func NewServer(opts ...Option) (*Server, error) {
	cfg := serverOptions{
		baseURL:         DefaultBaseURL,
		hook:            telemetry.Nop(),
		requireUCPAgent: true,
		clock:           time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowInsecureLoopback}
	u, err := discovery.ValidateEndpointURLWithOptions(cfg.baseURL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("ucpcheck: invalid baseURL %q: %w", cfg.baseURL, err)
	}
	cfg.baseURL = u.String()

	var rawSigner crypto.Signer
	switch {
	case cfg.signerSet:
		rawSigner = cfg.signer
	case cfg.signingKey != nil:
		rawSigner = cfg.signingKey
	default:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("ucpcheck: generating merchant signing key: %w", err)
		}
		cfg.signingKey = priv
		rawSigner = priv
	}
	cachedSigner, err := signing.ValidateP256Signer(rawSigner)
	if err != nil {
		return nil, fmt.Errorf("ucpcheck: invalid merchant signer: %w", err)
	}
	pubKey := cachedSigner.PublicKey()
	if cfg.signingKey == nil {
		if ecPriv, ok := rawSigner.(*ecdsa.PrivateKey); ok {
			cfg.signingKey = ecPriv
		}
	}
	if cfg.signingKeyID == "" {
		cfg.signingKeyID = "ucpcheck-merchant-k1"
	}

	jwk, err := signing.ECDSAPublicKeyToJWK(cfg.signingKeyID, pubKey)
	if err != nil {
		return nil, err
	}

	versions := slices.Clone(cfg.supportedVersions)
	if len(versions) == 0 {
		versions = []string{schema.SpecVersion}
	}

	merchant := NewMerchant(cfg.baseURL, cfg.clock)
	handlers := transport.Handlers{
		Catalog:       merchant,
		CatalogSearch: merchant,
		CatalogLookup: merchant,
		Location:      merchant,
		Ask:           merchant,
		Cart:          merchant,
		Checkout:      merchant,
		Order:         merchant,
	}
	if cfg.handlers != nil {
		handlers = *cfg.handlers
	} else if cfg.capabilitiesSet {
		handlers = filterHandlersByCapabilities(merchant, cfg.capabilities)
	}

	var sharedSessionStore transport.CheckoutSessionStore
	if cfg.ap2Enabled && handlers.Checkout != nil {
		ap2Cfg := cfg.ap2Config
		if ap2Cfg.MerchantSigner == nil {
			ap2Cfg.MerchantSigner = cachedSigner
		}
		if ap2Cfg.MerchantKeyID == "" {
			ap2Cfg.MerchantKeyID = cfg.signingKeyID
		}
		if ap2Cfg.ExpectedMerchantID == "" {
			ap2Cfg.ExpectedMerchantID = cfg.baseURL
		}
		if ap2Cfg.Telemetry == nil {
			ap2Cfg.Telemetry = cfg.hook
		}
		if ap2Cfg.VerifyOptions.Clock == nil {
			ap2Cfg.VerifyOptions.Clock = cfg.clock
		}
		if ap2Cfg.CheckoutSessionStore == nil {
			ap2Cfg.CheckoutSessionStore = transport.NewMemoryCheckoutSessionStore(0, 0, cfg.clock)
		}
		sharedSessionStore = ap2Cfg.CheckoutSessionStore
		wrappedCheckout, err := ap2bridge.WrapCheckoutService(handlers.Checkout, ap2Cfg)
		if err != nil {
			return nil, fmt.Errorf("ucpcheck: wiring ap2bridge checkout middleware: %w", err)
		}
		handlers.Checkout = wrappedCheckout
	}

	var sim *conformanceSimulation
	if cfg.simulationSecret != "" {
		merchant.allowExplicitCardCredential = true
		senderOpts := []webhooks.SenderOption{
			webhooks.WithSigner(cfg.signingKeyID, cachedSigner),
			webhooks.WithMerchantProfileURL(cfg.baseURL + "/.well-known/ucp"),
			webhooks.WithAllowInsecureLoopback(cfg.allowInsecureLoopback),
			webhooks.WithClock(cfg.clock),
			webhooks.WithTelemetryHook(cfg.hook),
		}
		if cfg.webhookHTTPClient != nil {
			senderOpts = append(senderOpts, webhooks.WithHTTPClient(cfg.webhookHTTPClient))
		}
		sender, err := webhooks.NewSender(senderOpts...)
		if err != nil {
			return nil, fmt.Errorf("ucpcheck: wiring conformance webhook sender: %w", err)
		}
		sim = newConformanceSimulation(cfg.simulationSecret, merchant, sender, cfg.allowInsecureLoopback)
		if handlers.Checkout != nil {
			handlers.Checkout = &simulationCheckoutService{
				next: handlers.Checkout,
				sim:  sim,
			}
		}
	}

	var (
		oauthMeta     *identity.AuthorizationServerMetadata
		mockVerifier  *memoryTokenVerifier
		tokenVerifier identity.TokenVerifier
		idCapConfig   json.RawMessage
	)
	if cfg.identityEnabled {
		meta := defaultOAuthMetadata(cfg.baseURL, cfg.identityOpts.Metadata)
		oauthMeta = &meta
		if cfg.identityOpts.TokenVerifier != nil {
			tokenVerifier = cfg.identityOpts.TokenVerifier
		} else {
			mockVerifier = newMemoryTokenVerifier(cfg.baseURL, cfg.clock)
			tokenVerifier = mockVerifier
		}
		capCfg := schema.IdentityLinkingConfig{
			AuthorizationServer: meta.Issuer,
			Providers:           slices.Clone(cfg.identityOpts.Providers),
			ScopesSupported:     slices.Clone(meta.ScopesSupported),
		}
		encodedCfg, mErr := json.Marshal(capCfg)
		if mErr != nil {
			return nil, fmt.Errorf("ucpcheck: encoding identity_linking capability config: %w", mErr)
		}
		idCapConfig = encodedCfg
	}

	permalinkEnabled := cfg.permalinkEnabled || (cfg.capabilitiesSet && slices.Contains(cfg.capabilities, schema.CapabilityPermalinkID))
	var permalinkCapConfig json.RawMessage
	if permalinkEnabled {
		rawCfg, mErr := json.Marshal(permalink.Config{Endpoint: cfg.baseURL + "/permalink"})
		if mErr != nil {
			return nil, fmt.Errorf("ucpcheck: encoding permalink capability config: %w", mErr)
		}
		permalinkCapConfig = rawCfg
	}

	profiles := make([]*discovery.Profile, 0, len(versions))
	for _, ver := range versions {
		profile := buildMerchantProfileForVersion(cfg.baseURL, ver, jwk, handlers, cfg.capabilitiesSet, cfg.capabilities, cfg.identityEnabled, idCapConfig, permalinkEnabled, permalinkCapConfig)
		if err := discovery.VerifyProfileAuthoritiesWithOptions(profile, urlOpts); err != nil {
			return nil, fmt.Errorf("ucpcheck: internal profile authority check failed: %w", err)
		}
		profiles = append(profiles, profile)
	}
	primaryProfile := profiles[0]

	wrapperOpts := []transport.WrapperOption{
		transport.WithServerProfiles(profiles...),
		transport.WithMerchantURL(cfg.baseURL),
		transport.WithTelemetryHook(cfg.hook),
		transport.WithClock(cfg.clock),
		transport.WithRequireUCPAgent(cfg.requireUCPAgent),
		transport.WithAllowedOrigins([]string{"https://agent.example"}),
		transport.WithAllowInsecureLoopback(cfg.allowInsecureLoopback),
	}
	if sharedSessionStore != nil {
		wrapperOpts = append(wrapperOpts, transport.WithCheckoutSessionStore(sharedSessionStore))
	}
	if cfg.fetcher != nil {
		wrapperOpts = append(wrapperOpts, transport.WithProfileFetcher(cfg.fetcher))
	}
	if cfg.agentResolver != nil {
		wrapperOpts = append(wrapperOpts, transport.WithAgentProfileResolver(cfg.agentResolver))
	}
	if cfg.identityEnabled {
		wrapperOpts = append(wrapperOpts, transport.WithTokenVerifier(tokenVerifier))
		if cfg.identityOpts.RequireLinkedIdentity || len(cfg.identityOpts.RequireIdentityOps) > 0 {
			wrapperOpts = append(wrapperOpts, transport.WithRequireLinkedIdentity(cfg.identityOpts.RequireIdentityOps...))
		}
	}
	if cfg.simulationSecret != "" {
		wrapperOpts = append(wrapperOpts, transport.WithAllowExplicitCardCredentials(true))
	}
	supportedSpecVersions := spec.DefaultRegistry().SupportedVersions()
	for _, ver := range versions {
		if !slices.Contains(supportedSpecVersions, ver) {
			wrapperOpts = append(wrapperOpts,
				transport.WithWireValidationMode(transport.WireValidationDisabled),
				transport.WithAllowCodecFallback(true),
			)
			break
		}
	}

	wrapper := transport.NewServiceWrapperFromHandlers(handlers, wrapperOpts...)
	restHandler := rest.NewHandlerFromWrapper(
		wrapper,
		rest.WithBasePath("/ucp"),
		rest.WithRequireSignatures(cfg.requireSignatures),
	)
	mcpHandler := mcp.NewHandlerFromWrapper(
		wrapper,
		mcp.WithRequireSignatures(cfg.requireSignatures),
		mcp.WithRequireSession(true),
	)
	a2aHandler := a2a.NewHandlerFromWrapper(
		wrapper,
		a2a.WithBasePath("/a2a"),
		a2a.WithRequireSignatures(cfg.requireSignatures),
		a2a.WithAgentCardProfile(primaryProfile, a2a.AgentCardOptions{
			Name:                  "ucpcheck Reference Merchant",
			Endpoint:              cfg.baseURL + "/a2a",
			AllowInsecureLoopback: cfg.allowInsecureLoopback,
		}),
	)

	discoveryHandler, err := wrapper.DiscoveryHandler()
	if err != nil {
		return nil, fmt.Errorf("ucpcheck: creating discovery handler: %w", err)
	}

	s := &Server{
		baseURL:      cfg.baseURL,
		versions:     versions,
		profile:      primaryProfile,
		profiles:     profiles,
		signingKeyID: cfg.signingKeyID,
		signingKey:   cfg.signingKey,
		signer:       cachedSigner,
		pubKey:       pubKey,
		merchant:     merchant,
		wrapper:      wrapper,
		restHandler:  restHandler,
		mcpHandler:   mcpHandler,
		a2aHandler:   a2aHandler,
		oauthMeta:    oauthMeta,
		mockVerifier: mockVerifier,
		mux:          http.NewServeMux(),
	}
	s.mux.Handle(discovery.WellKnownPath, discoveryHandler)
	s.mux.Handle(a2a.WellKnownAgentCardPath, a2aHandler)
	if oauthMeta != nil {
		s.mux.Handle(identity.WellKnownOAuthPath, identity.NewMetadataHandler(*oauthMeta))
	}
	if permalinkEnabled {
		permalinkHandler := permalink.NewRedirectHandler(
			func(_ context.Context, intent *permalink.PermalinkIntent) (string, error) {
				q := url.Values{}
				for _, it := range intent.Items {
					q.Add("item", fmt.Sprintf("%s:%d", it.Item.ID, it.Quantity))
				}
				for _, code := range intent.DiscountCodes {
					q.Add("discount", code)
				}
				if intent.LocationID != "" {
					q.Set("location_id", intent.LocationID)
				}
				target := cfg.baseURL + "/storefront/cart"
				if encoded := q.Encode(); encoded != "" {
					target += "?" + encoded
				}
				return target, nil
			},
			permalink.WithAllowedRedirectOrigins(cfg.baseURL),
			permalink.WithAllowInsecureLoopback(cfg.allowInsecureLoopback),
		)
		s.mux.Handle("/permalink", permalinkHandler)
	}
	s.mux.Handle("/ucp/", restHandler)
	s.mux.Handle("/mcp", mcpHandler)
	s.mux.Handle("/a2a", a2aHandler)
	if sim != nil {
		s.mux.HandleFunc("POST /testing/simulate-shipping/{id}", sim.handleSimulateShipping)
	}
	return s, nil
}

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Merchant returns the seeded in-memory [Merchant] backing s.
func (s *Server) Merchant() *Merchant { return s.merchant }

// Wrapper returns the shared [*transport.ServiceWrapper].
func (s *Server) Wrapper() *transport.ServiceWrapper { return s.wrapper }

// RESTHandler returns the mounted REST [http.Handler].
func (s *Server) RESTHandler() http.Handler { return s.restHandler }

// MCPHandler returns the mounted MCP [http.Handler].
func (s *Server) MCPHandler() http.Handler { return s.mcpHandler }

// A2AHandler returns the mounted A2A JSON-RPC and Agent Card [http.Handler].
func (s *Server) A2AHandler() http.Handler { return s.a2aHandler }

// Profile returns a deep copy of the advertised merchant discovery profile.
func (s *Server) Profile() *discovery.Profile { return discovery.CloneProfile(s.profile) }

// Profiles returns deep copies of all versioned merchant discovery profiles.
func (s *Server) Profiles() []*discovery.Profile {
	out := make([]*discovery.Profile, len(s.profiles))
	for i, p := range s.profiles {
		out[i] = discovery.CloneProfile(p)
	}
	return out
}

// SupportedVersions returns a copy of the UCP specification versions configured on s.
func (s *Server) SupportedVersions() []string { return slices.Clone(s.versions) }

// RESTEndpoint returns the merchant's REST base URL.
func (s *Server) RESTEndpoint() string { return s.baseURL + "/ucp" }

// MCPEndpoint returns the merchant's MCP endpoint URL.
func (s *Server) MCPEndpoint() string { return s.baseURL + "/mcp" }

// A2AEndpoint returns the merchant's A2A JSON-RPC endpoint URL.
func (s *Server) A2AEndpoint() string { return s.baseURL + "/a2a" }

// AgentCardURL returns the merchant's /.well-known/agent-card.json discovery URL.
func (s *Server) AgentCardURL() string { return s.baseURL + a2a.WellKnownAgentCardPath }

// PermalinkEndpoint returns the merchant's dev.ucp.shopping.permalink endpoint URL.
func (s *Server) PermalinkEndpoint() string { return s.baseURL + "/permalink" }

// EmbeddedContinueURL returns the merchant's embedded checkout continue_url base.
func (s *Server) EmbeddedContinueURL() string { return s.baseURL + "/embedded/checkout" }

// SigningKeyID returns the merchant's advertised signing key ID.
func (s *Server) SigningKeyID() string { return s.signingKeyID }

// SigningKey returns the merchant's P-256 private signing key, or nil when
// configured with an external [crypto.Signer] via [WithSigner].
func (s *Server) SigningKey() *ecdsa.PrivateKey { return s.signingKey }

// SigningPublicKey returns the cached P-256 public verification key.
func (s *Server) SigningPublicKey() *ecdsa.PublicKey { return s.pubKey }

// Signer returns the validated P-256 [crypto.Signer] configured on s.
func (s *Server) Signer() crypto.Signer { return s.signer }

// OAuthMetadata returns a copy of the RFC 8414 metadata served by s when
// [WithIdentityLinking] is enabled, or nil otherwise.
func (s *Server) OAuthMetadata() *identity.AuthorizationServerMetadata {
	if s == nil || s.oauthMeta == nil {
		return nil
	}
	return s.oauthMeta.Clone()
}

// RegisterAccessToken registers a mock Bearer access token on s's built-in
// identity verifier (no-op when a custom TokenVerifier was supplied).
func (s *Server) RegisterAccessToken(token string, id *identity.LinkedIdentity) {
	if s == nil || s.mockVerifier == nil {
		return
	}
	s.mockVerifier.register(token, id)
}

// RevokeAccessToken removes a mock Bearer access token from s's built-in
// identity verifier (no-op when a custom TokenVerifier was supplied).
func (s *Server) RevokeAccessToken(token string) {
	if s == nil || s.mockVerifier == nil {
		return
	}
	s.mockVerifier.revoke(token)
}

func filterHandlersByCapabilities(merchant *Merchant, caps []string) transport.Handlers {
	var h transport.Handlers
	if slices.Contains(caps, schema.CapabilityCatalogID) {
		h.Catalog = merchant
		h.CatalogSearch = merchant
		h.CatalogLookup = merchant
	}
	if slices.Contains(caps, schema.CapabilityCatalogSearchID) {
		h.CatalogSearch = merchant
	}
	if slices.Contains(caps, schema.CapabilityCatalogLookupID) {
		h.CatalogLookup = merchant
	}
	if slices.Contains(caps, schema.CapabilityLocationID) ||
		slices.Contains(caps, schema.CapabilityLocationSearchID) ||
		slices.Contains(caps, schema.CapabilityLocationLookupID) {
		h.Location = merchant
	}
	if slices.Contains(caps, schema.CapabilityAskID) {
		h.Ask = merchant
	}
	if slices.Contains(caps, schema.CapabilityCartID) {
		h.Cart = merchant
	}
	if slices.Contains(caps, schema.CapabilityCheckoutID) {
		h.Checkout = merchant
	}
	if slices.Contains(caps, schema.CapabilityOrderID) {
		h.Order = merchant
	}
	return h
}

func buildMerchantProfileForVersion(
	baseURL string,
	version string,
	jwk discovery.SigningKey,
	handlers transport.Handlers,
	capabilitiesSet bool,
	requestedCaps []string,
	identityEnabled bool,
	identityCapConfig json.RawMessage,
	permalinkEnabled bool,
	permalinkCapConfig json.RawMessage,
) *discovery.Profile {
	ver := cmp.Or(strings.TrimSpace(version), schema.SpecVersion)
	type namedCap struct {
		name  string
		entry discovery.CapabilityEntry
	}
	locEntry := discovery.CapabilityEntry{
		Version: ver,
		Spec:    "https://ucp.dev/" + ver + "/specification/location",
		Schema:  "https://ucp.dev/" + ver + "/schemas/location.schema.json",
	}
	allCaps := []namedCap{
		{
			name: schema.CapabilityCheckoutID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/checkout",
				Schema:  "https://ucp.dev/" + ver + "/schemas/checkout.schema.json",
			},
		},
		{
			name: schema.CapabilityCartID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/cart",
				Schema:  "https://ucp.dev/" + ver + "/schemas/cart.schema.json",
			},
		},
		{
			name: schema.CapabilityCatalogID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
				Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
			},
		},
		{
			name: schema.CapabilityCatalogSearchID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
				Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
			},
		},
		{
			name: schema.CapabilityCatalogLookupID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/catalog",
				Schema:  "https://ucp.dev/" + ver + "/schemas/catalog.schema.json",
			},
		},
		{
			name:  schema.CapabilityLocationID,
			entry: locEntry,
		},
		{
			name:  schema.CapabilityLocationSearchID,
			entry: locEntry,
		},
		{
			name:  schema.CapabilityLocationLookupID,
			entry: locEntry,
		},
		{
			name: schema.CapabilityAskID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/ask",
				Schema:  "https://ucp.dev/" + ver + "/schemas/ask.schema.json",
			},
		},
		{
			name: schema.CapabilityOrderID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/order",
				Schema:  "https://ucp.dev/" + ver + "/schemas/order.schema.json",
			},
		},
		{
			name: schema.DiscountExtensionID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/discount",
				Schema:  "https://ucp.dev/" + ver + "/schemas/discount.schema.json",
				Extends: []string{schema.CapabilityCheckoutID},
			},
		},
		{
			name: schema.FulfillmentExtensionID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/fulfillment",
				Schema:  "https://ucp.dev/" + ver + "/schemas/fulfillment.schema.json",
				Extends: []string{
					schema.CapabilityCheckoutID,
					schema.CapabilityCatalogSearchID,
					schema.CapabilityCatalogLookupID,
				},
				Config: json.RawMessage(`{"multi_destination":[{"method":"shipping"}],"method_combinations":[["shipping"],["pickup"],["shipping","pickup"],["digital"]]}`),
			},
		},
		{
			name: schema.BuyerConsentExtensionID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/buyer-consent",
				Schema:  "https://ucp.dev/" + ver + "/schemas/buyer_consent.schema.json",
				Extends: []string{schema.CapabilityCartID, schema.CapabilityCheckoutID},
			},
		},
		{
			name: schema.LoyaltyExtensionID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/loyalty",
				Schema:  "https://ucp.dev/" + ver + "/schemas/loyalty.schema.json",
				Extends: []string{schema.CapabilityCheckoutID},
			},
		},
		{
			name: schema.PaymentAuthenticationExtensionID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/payment-authentication",
				Schema:  "https://ucp.dev/" + ver + "/schemas/payment_authentication.schema.json",
				Extends: []string{schema.CapabilityCheckoutID},
			},
		},
		{
			name: schema.AP2MandateExtensionID,
			entry: discovery.CapabilityEntry{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/ap2-mandate",
				Extends: []string{schema.CapabilityCheckoutID},
				Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
			},
		},
	}

	hasCatalogLookup := handlers.CatalogLookup != nil
	if !hasCatalogLookup && handlers.Catalog != nil {
		_, hasCatalogLookup = handlers.Catalog.(transport.CatalogLookupService)
	}
	caps := make(map[string][]discovery.CapabilityEntry, len(allCaps))
	for _, c := range allCaps {
		include := false
		switch c.name {
		case schema.CapabilityCatalogID:
			include = handlers.Catalog != nil
		case schema.CapabilityCatalogSearchID:
			include = handlers.CatalogSearch != nil || handlers.Catalog != nil
		case schema.CapabilityCatalogLookupID:
			include = hasCatalogLookup
		case schema.CapabilityLocationID:
			if capabilitiesSet {
				include = handlers.Location != nil && slices.Contains(requestedCaps, schema.CapabilityLocationID)
			} else {
				include = handlers.Location != nil
			}
		case schema.CapabilityLocationSearchID:
			if capabilitiesSet {
				include = handlers.Location != nil && (slices.Contains(requestedCaps, schema.CapabilityLocationSearchID) || slices.Contains(requestedCaps, schema.CapabilityLocationID))
			} else {
				include = handlers.Location != nil
			}
		case schema.CapabilityLocationLookupID:
			if capabilitiesSet {
				include = handlers.Location != nil && (slices.Contains(requestedCaps, schema.CapabilityLocationLookupID) || slices.Contains(requestedCaps, schema.CapabilityLocationID))
			} else {
				include = handlers.Location != nil
			}
		case schema.CapabilityAskID:
			include = handlers.Ask != nil
		case schema.CapabilityCartID:
			include = handlers.Cart != nil
		case schema.CapabilityCheckoutID:
			include = handlers.Checkout != nil
		case schema.CapabilityOrderID:
			include = handlers.Order != nil
		default:
			// Checkout extensions
			if capabilitiesSet {
				include = handlers.Checkout != nil && slices.Contains(requestedCaps, c.name)
			} else {
				include = handlers.Checkout != nil
			}
		}
		if include {
			caps[c.name] = []discovery.CapabilityEntry{c.entry}
		}
	}
	if identityEnabled {
		caps[schema.CapabilityIdentityLinkingID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/identity-linking",
			Config:  identityCapConfig,
		}}
	}
	if permalinkEnabled {
		caps[schema.CapabilityPermalinkID] = []discovery.CapabilityEntry{{
			Version: ver,
			Spec:    "https://ucp.dev/" + ver + "/specification/permalink",
			Config:  permalinkCapConfig,
		}}
	}

	paymentHandlers := make(map[string][]discovery.PaymentHandlerEntry)
	var mapOrder map[string][]string
	if handlers.Checkout != nil {
		paymentHandlers[payment.HandlerGooglePay] = []discovery.PaymentHandlerEntry{
			{ID: "google_pay", Version: ver, Spec: "https://pay.google.com/ucp/handler"},
		}
		paymentHandlers["com.example.card"] = []discovery.PaymentHandlerEntry{
			{ID: "card", Version: ver, Spec: "https://example.com/ucp/card"},
		}
		paymentHandlers[schema.AP2MandateExtensionID] = []discovery.PaymentHandlerEntry{
			{ID: "ap2_mandate", Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/ap2-mandate"},
		}
		mapOrder = map[string][]string{
			"payment_handlers": {payment.HandlerGooglePay, "com.example.card", schema.AP2MandateExtensionID},
		}
	}

	services := map[string][]discovery.ServiceBinding{
		transport.DefaultShoppingService: {
			{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(transport.TransportREST),
				Schema:    "https://ucp.dev/" + ver + "/services/shopping/rest.openapi.json",
				Endpoint:  baseURL + "/ucp",
			},
			{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(transport.TransportMCP),
				Schema:    "https://ucp.dev/" + ver + "/services/shopping/mcp.openrpc.json",
				Endpoint:  baseURL + "/mcp",
			},
			{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(transport.TransportA2A),
				Schema:    "https://ucp.dev/" + ver + "/services/shopping/a2a.agent.json",
				Endpoint:  baseURL + "/a2a",
			},
			{
				Version:        ver,
				Spec:           "https://ucp.dev/" + ver + "/specification/overview",
				Transport:      string(transport.TransportEmbedded),
				Schema:         "https://ucp.dev/" + ver + "/services/shopping/embedded.json",
				ContinueURL:    baseURL + "/embedded/checkout",
				AllowedOrigins: []string{"https://agent.example"},
			},
		},
	}

	if handlers.Location != nil || handlers.Ask != nil || identityEnabled {
		services[transport.DefaultCommonService] = []discovery.ServiceBinding{
			{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(transport.TransportREST),
				Schema:    "https://ucp.dev/" + ver + "/services/common/rest.openapi.json",
				Endpoint:  baseURL + "/ucp",
			},
			{
				Version:   ver,
				Spec:      "https://ucp.dev/" + ver + "/specification/overview",
				Transport: string(transport.TransportMCP),
				Schema:    "https://ucp.dev/" + ver + "/services/common/mcp.openrpc.json",
				Endpoint:  baseURL + "/mcp",
			},
		}
	}

	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         ver,
			Services:        services,
			Capabilities:    caps,
			PaymentHandlers: paymentHandlers,
			MapOrder:        mapOrder,
		},
		Keys: []discovery.SigningKey{jwk},
	}
}

type promoRule struct {
	code        string
	title       string
	percentOff  int64
	fixedAmount int64
}

type orderOwner struct {
	identityIssuer  string
	identitySubject string
	agentProfileURL string
}

func (o orderOwner) isEmpty() bool {
	return o.identitySubject == "" && o.agentProfileURL == ""
}

// Merchant implements [transport.MerchantService] and [transport.OrderService]
// with seeded catalog, store locations, promo discounts, loyalty
// balances/redemptions, checkout flows, and caller-scoped order management.
type Merchant struct {
	baseURL string
	clock   func() time.Time

	mu                          sync.Mutex
	seq                         int64
	catalog                     []schema.CatalogItem
	locations                   []schema.Location
	promos                      map[string]promoRule
	loyalty                     map[string]int64
	carts                       map[string]schema.Cart
	cartCheckouts               map[string]string
	checkouts                   map[string]schema.Checkout
	orders                      map[string]schema.Order
	orderOwners                 map[string]orderOwner
	lastIdentity                *identity.LinkedIdentity
	allowExplicitCardCredential bool
}

var (
	_ transport.MerchantService = (*Merchant)(nil)
	_ transport.OrderService    = (*Merchant)(nil)
)

// LastIdentity returns a copy of the most recent verified [*identity.LinkedIdentity]
// received via [transport.CallContext.Identity], or nil if none was attached.
func (m *Merchant) LastIdentity() *identity.LinkedIdentity {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastIdentity.Clone()
}

func (m *Merchant) recordCallIdentity(ctx context.Context) {
	if call, ok := transport.CallFromContext(ctx); ok && call.Identity != nil {
		m.lastIdentity = call.Identity.Clone()
	}
}

func defaultOAuthMetadata(baseURL string, override identity.AuthorizationServerMetadata) identity.AuthorizationServerMetadata {
	meta := override
	meta.Issuer = cmp.Or(strings.TrimSpace(meta.Issuer), baseURL)
	meta.AuthorizationEndpoint = cmp.Or(strings.TrimSpace(meta.AuthorizationEndpoint), baseURL+"/oauth/authorize")
	meta.TokenEndpoint = cmp.Or(strings.TrimSpace(meta.TokenEndpoint), baseURL+"/oauth/token")
	meta.RevocationEndpoint = cmp.Or(strings.TrimSpace(meta.RevocationEndpoint), baseURL+"/oauth/revoke")
	meta.RegistrationEndpoint = cmp.Or(strings.TrimSpace(meta.RegistrationEndpoint), baseURL+"/oauth/register")
	meta.JWKSURI = cmp.Or(strings.TrimSpace(meta.JWKSURI), baseURL+"/.well-known/jwks.json")
	if len(meta.ScopesSupported) == 0 {
		meta.ScopesSupported = []string{
			identity.ScopeCheckoutManage,
			identity.ScopeOrderRead,
			identity.ScopeOrderManage,
			identity.ScopeAskRead,
		}
	}
	if len(meta.ResponseTypesSupported) == 0 {
		meta.ResponseTypesSupported = []string{"code"}
	}
	if len(meta.GrantTypesSupported) == 0 {
		meta.GrantTypesSupported = []string{
			identity.GrantTypeAuthorizationCode,
			identity.GrantTypeRefreshToken,
			identity.GrantTypeJWTBearer,
		}
	}
	if len(meta.TokenEndpointAuthMethodsSupported) == 0 {
		meta.TokenEndpointAuthMethodsSupported = []string{
			identity.AuthMethodClientSecretBasic,
			identity.AuthMethodPrivateKeyJWT,
		}
	}
	if len(meta.CodeChallengeMethodsSupported) == 0 {
		meta.CodeChallengeMethodsSupported = []string{identity.CodeChallengeMethodS256}
	}
	return meta
}

type memoryTokenVerifier struct {
	mu     sync.RWMutex
	clock  func() time.Time
	tokens map[string]*identity.LinkedIdentity
}

func newMemoryTokenVerifier(issuer string, clock func() time.Time) *memoryTokenVerifier {
	if clock == nil {
		clock = time.Now
	}
	v := &memoryTokenVerifier{
		clock:  clock,
		tokens: make(map[string]*identity.LinkedIdentity),
	}
	v.tokens[DefaultAccessToken] = &identity.LinkedIdentity{
		Subject:  "usr_ucpcheck_01",
		Issuer:   issuer,
		ClientID: "agent_ucpcheck",
		Scopes: []string{
			identity.ScopeCheckoutManage,
			identity.ScopeOrderRead,
			identity.ScopeOrderManage,
			identity.ScopeAskRead,
		},
	}
	return v
}

func (v *memoryTokenVerifier) register(token string, id *identity.LinkedIdentity) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if token == "" || id == nil {
		return
	}
	v.tokens[token] = id.Clone()
}

func (v *memoryTokenVerifier) revoke(token string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.tokens, token)
}

func (v *memoryTokenVerifier) VerifyAccessToken(_ context.Context, token string) (*identity.LinkedIdentity, error) {
	v.mu.RLock()
	id, ok := v.tokens[token]
	v.mu.RUnlock()
	if !ok || id == nil {
		return nil, fmt.Errorf("%w: unknown access token", identity.ErrInvalidToken)
	}
	if id.IsExpired(v.clock()) {
		return nil, fmt.Errorf("%w: access token expired", identity.ErrInvalidToken)
	}
	return id.Clone(), nil
}

var (
	_ transport.MerchantService      = (*Merchant)(nil)
	_ transport.CatalogSearchService = (*Merchant)(nil)
	_ transport.CatalogLookupService = (*Merchant)(nil)
	_ transport.AskService           = (*Merchant)(nil)
)

func int64Ptr(v int64) *int64 { return &v }

// NewMerchant initializes a seeded in-memory UCP merchant.
func NewMerchant(baseURL string, clock func() time.Time) *Merchant {
	if clock == nil {
		clock = time.Now
	}
	cleanBase := strings.TrimSuffix(baseURL, "/")
	mediaBase := cleanBase
	if mediaBase == "" {
		mediaBase = DefaultBaseURL
	}
	return &Merchant{
		baseURL: cleanBase,
		clock:   clock,
		catalog: []schema.CatalogItem{
			{
				ID:                "sku_espresso",
				SKU:               "COF-ESP-001",
				Title:             "Single Origin Espresso",
				Description:       "Whole-bean Ethiopian single origin roast.",
				Category:          "beverages",
				Price:             schema.Money{Amount: 1850, Currency: "USD"},
				InStock:           true,
				QuantityAvailable: 25,
				Availability: &schema.Availability{
					Available: true,
					Status:    "in_stock",
					Quantity:  int64Ptr(25),
				},
				ImageURL: mediaBase + "/media/espresso-hero.jpg",
				Media: []schema.MediaAsset{
					{
						Type:     "image",
						URL:      mediaBase + "/media/espresso-hero.jpg",
						AltText:  "Single Origin Espresso bag",
						MimeType: "image/jpeg",
						Width:    1200,
						Height:   900,
					},
					{
						Type:     "video",
						URL:      mediaBase + "/media/espresso-brew.mp4",
						AltText:  "Espresso extraction guide",
						MimeType: "video/mp4",
						Width:    1920,
						Height:   1080,
					},
				},
				Variants: []schema.ProductVariant{
					{
						ID:      "var_espresso_12oz",
						SKU:     "COF-ESP-001-12OZ",
						Title:   "12oz Whole Bean",
						Options: map[string]string{"size": "12oz", "grind": "whole_bean"},
						Price:   schema.Money{Amount: 1850, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(15),
						},
						Media: []schema.MediaAsset{
							{
								Type:     "image",
								URL:      mediaBase + "/media/espresso-12oz.jpg",
								AltText:  "12oz Espresso bag",
								MimeType: "image/jpeg",
								Width:    800,
								Height:   800,
							},
						},
						LocationIDs: []string{"loc_nyc", "loc_sf"},
					},
					{
						ID:      "var_espresso_24oz",
						SKU:     "COF-ESP-001-24OZ",
						Title:   "24oz Whole Bean",
						Options: map[string]string{"size": "24oz", "grind": "whole_bean"},
						Price:   schema.Money{Amount: 3400, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(10),
						},
						LocationIDs: []string{"loc_sf"},
					},
				},
				LocationIDs: []string{"loc_nyc", "loc_sf"},
				Loyalty: &schema.LoyaltyExtension{
					Programs: map[string]schema.LoyaltyProgramEntry{
						DefaultLoyaltyReverseDomainID: {
							Tier:         "gold",
							PointsToEarn: 18,
							MemberPrice:  &schema.Money{Amount: 1650, Currency: "USD"},
						},
					},
				},
			},
			{
				ID:                "sku_matcha",
				SKU:               "TEA-MAT-002",
				Title:             "Ceremonial Matcha Tin",
				Description:       "First-harvest Uji matcha powder (30g).",
				Category:          "beverages",
				Price:             schema.Money{Amount: 2400, Currency: "USD"},
				InStock:           true,
				QuantityAvailable: 15,
				Availability: &schema.Availability{
					Available: true,
					Status:    "in_stock",
					Quantity:  int64Ptr(15),
				},
				ImageURL: mediaBase + "/media/matcha-hero.jpg",
				Media: []schema.MediaAsset{
					{
						Type:     "image",
						URL:      mediaBase + "/media/matcha-hero.jpg",
						AltText:  "Ceremonial Matcha Tin",
						MimeType: "image/jpeg",
						Width:    1000,
						Height:   1000,
					},
				},
				Variants: []schema.ProductVariant{
					{
						ID:      "var_matcha_30g",
						SKU:     "TEA-MAT-002-30G",
						Title:   "30g Ceremonial Tin",
						Options: map[string]string{"size": "30g"},
						Price:   schema.Money{Amount: 2400, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(15),
						},
						LocationIDs: []string{"loc_nyc", "loc_la"},
					},
				},
				LocationIDs: []string{"loc_nyc", "loc_la"},
			},
			{
				ID:                "sku_mug",
				SKU:               "KIT-MUG-003",
				Title:             "Ceramic Pour-Over Mug",
				Description:       "Double-walled stoneware mug (12oz).",
				Category:          "kitchen",
				Price:             schema.Money{Amount: 3200, Currency: "USD"},
				InStock:           true,
				QuantityAvailable: 40,
				Availability: &schema.Availability{
					Available: true,
					Status:    "in_stock",
					Quantity:  int64Ptr(40),
				},
				ImageURL: mediaBase + "/media/mug-hero.jpg",
				Media: []schema.MediaAsset{
					{
						Type:     "image",
						URL:      mediaBase + "/media/mug-hero.jpg",
						AltText:  "Ceramic Pour-Over Mug",
						MimeType: "image/jpeg",
						Width:    1200,
						Height:   1200,
					},
					{
						Type:     "model_3d",
						URL:      mediaBase + "/media/mug.glb",
						AltText:  "3D stoneware mug preview",
						MimeType: "model/gltf-binary",
					},
				},
				Variants: []schema.ProductVariant{
					{
						ID:      "var_mug_12oz_matte",
						SKU:     "KIT-MUG-003-12OZ",
						Title:   "12oz Matte Black",
						Options: map[string]string{"size": "12oz", "color": "matte_black"},
						Price:   schema.Money{Amount: 3200, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(25),
						},
						LocationIDs: []string{"loc_nyc", "loc_sf", "loc_la"},
					},
					{
						ID:      "var_mug_16oz_cream",
						SKU:     "KIT-MUG-003-16OZ",
						Title:   "16oz Cream",
						Options: map[string]string{"size": "16oz", "color": "cream"},
						Price:   schema.Money{Amount: 3600, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(15),
						},
						LocationIDs: []string{"loc_nyc", "loc_la"},
					},
				},
				LocationIDs: []string{"loc_nyc", "loc_sf", "loc_la"},
			},
			{
				ID:                "sku_grinder",
				SKU:               "EQP-GRN-004",
				Title:             "Precision Burr Grinder",
				Description:       "Conical steel burr grinder with 40 settings.",
				Category:          "equipment",
				Price:             schema.Money{Amount: 12000, Currency: "USD"},
				InStock:           true,
				QuantityAvailable: 8,
				Availability: &schema.Availability{
					Available: true,
					Status:    "in_stock",
					Quantity:  int64Ptr(8),
				},
				Media: []schema.MediaAsset{
					{
						Type:     "image",
						URL:      mediaBase + "/media/grinder-hero.jpg",
						AltText:  "Precision Burr Grinder",
						MimeType: "image/jpeg",
						Width:    1000,
						Height:   1000,
					},
				},
				Variants: []schema.ProductVariant{
					{
						ID:    "var_grinder_std",
						SKU:   "EQP-GRN-004-STD",
						Title: "Standard Burr Grinder",
						Price: schema.Money{Amount: 12000, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(8),
						},
						LocationIDs: []string{"loc_sf"},
					},
				},
				LocationIDs: []string{"loc_sf"},
			},
			{
				ID:                "sku_filters",
				SKU:               "KIT-FLT-005",
				Title:             "Unbleached Paper Filters",
				Description:       "100-pack cone paper coffee filters.",
				Category:          "kitchen",
				Price:             schema.Money{Amount: 850, Currency: "USD"},
				InStock:           true,
				QuantityAvailable: 100,
				Availability: &schema.Availability{
					Available: true,
					Status:    "in_stock",
					Quantity:  int64Ptr(100),
				},
				Media: []schema.MediaAsset{
					{
						Type:     "image",
						URL:      mediaBase + "/media/filters-hero.jpg",
						AltText:  "Unbleached Paper Filters",
						MimeType: "image/jpeg",
						Width:    800,
						Height:   800,
					},
				},
				Variants: []schema.ProductVariant{
					{
						ID:    "var_filters_100pk",
						SKU:   "KIT-FLT-005-100PK",
						Title: "100-Pack Cone Filters",
						Price: schema.Money{Amount: 850, Currency: "USD"},
						Availability: schema.Availability{
							Available: true,
							Status:    "in_stock",
							Quantity:  int64Ptr(100),
						},
						LocationIDs: []string{"loc_nyc", "loc_sf", "loc_la", "loc_chi"},
					},
				},
				LocationIDs: []string{"loc_nyc", "loc_sf", "loc_la", "loc_chi"},
			},
		},
		locations: []schema.Location{
			{
				ID:   "loc_nyc",
				Name: "Manhattan SoHo Flagship",
				Address: schema.PostalAddress{
					StreetAddress: "100 Mercer St",
					Locality:      "New York",
					Region:        "NY",
					PostalCode:    "10012",
					Country:       "US",
				},
				GeoPoint:        &schema.GeoPoint{Latitude: 40.7233, Longitude: -74.0005},
				PickupEnabled:   true,
				DeliveryEnabled: true,
				Hours:           "Mon-Sun 08:00-20:00",
				OperatingHours: &schema.OperatingHours{
					Timezone: "America/New_York",
					WeeklySchedule: dailySchedule("08:00", "20:00",
						"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"),
					HolidayOverrides: []schema.HolidayOverride{
						{Date: "2026-12-25", Label: "Christmas Day", Closed: true},
					},
				},
				Amenities: []string{"wifi", "curbside_pickup", "tasting_bar", "wheelchair_accessible"},
			},
			{
				ID:   "loc_sf",
				Name: "San Francisco Mission Roastery",
				Address: schema.PostalAddress{
					StreetAddress: "742 Valencia St",
					Locality:      "San Francisco",
					Region:        "CA",
					PostalCode:    "94110",
					Country:       "US",
				},
				GeoPoint:        &schema.GeoPoint{Latitude: 37.7611, Longitude: -122.4216},
				PickupEnabled:   true,
				DeliveryEnabled: true,
				Hours:           "Mon-Sun 07:30-19:00",
				OperatingHours: &schema.OperatingHours{
					Timezone: "America/Los_Angeles",
					WeeklySchedule: dailySchedule("07:30", "19:00",
						"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"),
					HolidayOverrides: []schema.HolidayOverride{
						{Date: "2026-11-26", Label: "Thanksgiving", OpenTime: "08:00", CloseTime: "14:00"},
					},
				},
				Amenities: []string{"wifi", "roastery_tours", "wheelchair_accessible"},
			},
			{
				ID:   "loc_la",
				Name: "Los Angeles Arts District",
				Address: schema.PostalAddress{
					StreetAddress: "620 Mateo St",
					Locality:      "Los Angeles",
					Region:        "CA",
					PostalCode:    "90021",
					Country:       "US",
				},
				GeoPoint:        &schema.GeoPoint{Latitude: 34.0398, Longitude: -118.2325},
				PickupEnabled:   true,
				DeliveryEnabled: false,
				Hours:           "Tue-Sun 08:00-18:00",
				OperatingHours: &schema.OperatingHours{
					Timezone: "America/Los_Angeles",
					WeeklySchedule: append(
						[]schema.WeeklyScheduleEntry{{DayOfWeek: "monday", Closed: true}},
						dailySchedule("08:00", "18:00", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")...,
					),
				},
				Amenities: []string{"patio", "curbside_pickup"},
			},
			{
				ID:   "loc_chi",
				Name: "Chicago Fulton Market",
				Address: schema.PostalAddress{
					StreetAddress: "910 W Fulton Market",
					Locality:      "Chicago",
					Region:        "IL",
					PostalCode:    "60607",
					Country:       "US",
				},
				GeoPoint:        &schema.GeoPoint{Latitude: 41.8867, Longitude: -87.6502},
				PickupEnabled:   false,
				DeliveryEnabled: true,
				Hours:           "Mon-Sat 08:00-19:00",
				OperatingHours: &schema.OperatingHours{
					Timezone: "America/Chicago",
					WeeklySchedule: append(
						dailySchedule("08:00", "19:00", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"),
						schema.WeeklyScheduleEntry{DayOfWeek: "sunday", Closed: true},
					),
				},
				Amenities: []string{"wifi", "express_delivery"},
			},
		},
		promos: map[string]promoRule{
			"SAVE10":   {code: "SAVE10", title: "10% Off Order", percentOff: 10},
			"SAVE500":  {code: "SAVE500", title: "$5.00 Off Order", fixedAmount: 500},
			"COFFEE20": {code: "COFFEE20", title: "20% Coffee Club", percentOff: 20},
		},
		loyalty: map[string]int64{
			loyaltyKey(DefaultLoyaltyProgramID, DefaultLoyaltyMemberID):       5000,
			loyaltyKey(DefaultLoyaltyReverseDomainID, DefaultLoyaltyMemberID): 5000,
		},
		carts:         make(map[string]schema.Cart),
		cartCheckouts: make(map[string]string),
		checkouts:     make(map[string]schema.Checkout),
		orders:        make(map[string]schema.Order),
		orderOwners:   make(map[string]orderOwner),
	}
}

func loyaltyKey(programID, memberID string) string {
	return programID + ":" + memberID
}

func (m *Merchant) nextID(prefix string) string {
	m.seq++
	return fmt.Sprintf("%s_%d", prefix, m.seq)
}

// SearchCatalog implements [transport.MerchantService] and [transport.CatalogSearchService].
func (m *Merchant) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	if req.Query == "" && req.Category == "" && req.LocationID == "" &&
		(req.Context == nil || req.Context.LocationID == "") &&
		req.Limit == 0 && req.Cursor == "" && req.Pagination == nil &&
		len(req.Filters) == 0 && len(req.Extensions) == 0 {
		return nil, fmt.Errorf("%w: catalog search requires query, filters, or pagination", transport.ErrInvalidRequest)
	}

	var matched []schema.CatalogItem
	q := strings.ToLower(strings.TrimSpace(req.Query))
	cat := strings.ToLower(strings.TrimSpace(req.Category))
	locID := req.LocationID
	if locID == "" && req.Context != nil {
		locID = cmp.Or(req.Context.LocationID, req.Context.Location)
	}
	fulDestFilter, fulMethodFilter, _ := req.FulfillmentFilters()
	if locID == "" && fulDestFilter != nil && fulDestFilter.Location != "" {
		locID = fulDestFilter.Location
	}
	for _, it := range m.catalog {
		if q != "" && !strings.Contains(strings.ToLower(it.Title+" "+it.Description+" "+it.SKU), q) {
			continue
		}
		if cat != "" && strings.ToLower(it.Category) != cat {
			continue
		}
		if locID != "" && !slices.Contains(it.LocationIDs, locID) {
			continue
		}
		enriched := enrichCatalogItemFulfillment(cloneCatalogItem(it), locID)
		if !catalogItemMatchesFulfillmentMethods(enriched, fulMethodFilter) {
			continue
		}
		matched = append(matched, applyBuyerContextToItem(enriched, req.Context))
	}

	cursor := req.Cursor
	limit := int(req.Limit)
	if req.Pagination != nil {
		if req.Pagination.Cursor != "" {
			cursor = req.Pagination.Cursor
		}
		if req.Pagination.Limit > 0 {
			limit = int(req.Pagination.Limit)
		}
	}
	page, next := paginateSlice(matched, cursor, limit)
	if page == nil {
		page = []schema.CatalogItem{}
	}
	return &schema.CatalogSearchResponse{
		Items:      page,
		Products:   page,
		Pagination: &schema.CatalogPagination{HasNextPage: next != "", Cursor: next},
		NextCursor: next,
		Total:      int64(len(matched)),
	}, nil
}

// LookupCatalog implements [transport.CatalogLookupService], resolving batch
// product IDs, variant IDs, and SKUs with server-side deduplication and
// inputs correlation.
func (m *Merchant) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	if len(req.IDs) > 100 {
		return nil, transport.NewStatusError(http.StatusBadRequest, "request_too_large", "lookup request exceeds maximum of 100 ids", transport.ErrInvalidRequest)
	}

	entries := make([]schema.CatalogLookupEntry, 0, len(req.IDs))
	entryIdxByKey := make(map[string]int, len(req.IDs))
	products := make([]schema.CatalogItem, 0, len(req.IDs))
	prodIdxByID := make(map[string]int, len(req.IDs))
	prodVariantIdx := make(map[string]map[string]int, len(req.IDs))
	seenInputs := make(map[string]struct{}, len(req.IDs))
	var unmatched []string

	appendVariantInput := func(prodID string, v schema.ProductVariant, inputID string) {
		pIdx, exists := prodIdxByID[prodID]
		if !exists {
			return
		}
		vMap := prodVariantIdx[prodID]
		if vIdx, vExists := vMap[v.ID]; vExists {
			for _, existing := range products[pIdx].Variants[vIdx].Inputs {
				if existing.ID == inputID {
					return
				}
			}
			products[pIdx].Variants[vIdx].Inputs = append(products[pIdx].Variants[vIdx].Inputs, schema.CatalogLookupInputRef{ID: inputID})
			return
		}
		vCopy := applyBuyerContextToVariant(cloneProductVariant(v), req.Context)
		vCopy.Inputs = []schema.CatalogLookupInputRef{{ID: inputID}}
		vMap[v.ID] = len(products[pIdx].Variants)
		products[pIdx].Variants = append(products[pIdx].Variants, vCopy)
	}

	for _, rawID := range req.IDs {
		if _, dup := seenInputs[rawID]; dup {
			continue
		}
		seenInputs[rawID] = struct{}{}

		prod, variant, found := m.findCatalogMatchLocked(rawID)
		if !found {
			unmatched = append(unmatched, rawID)
			continue
		}

		if _, exists := prodIdxByID[prod.ID]; !exists {
			pCopy := applyBuyerContextToItem(cloneCatalogItem(prod), req.Context)
			pCopy.Variants = make([]schema.ProductVariant, 0)
			prodIdxByID[prod.ID] = len(products)
			prodVariantIdx[prod.ID] = make(map[string]int)
			products = append(products, pCopy)
		}
		if variant != nil {
			appendVariantInput(prod.ID, *variant, rawID)
		} else {
			for _, v := range prod.Variants {
				appendVariantInput(prod.ID, v, rawID)
			}
		}

		groupKey := "product:" + prod.ID
		if variant != nil {
			groupKey = "variant:" + prod.ID + ":" + variant.ID
		}
		if idx, exists := entryIdxByKey[groupKey]; exists {
			entries[idx].Inputs = append(entries[idx].Inputs, rawID)
			continue
		}

		itemCopy := applyBuyerContextToItem(cloneCatalogItem(prod), req.Context)
		entry := schema.CatalogLookupEntry{
			Product: &itemCopy,
			Inputs:  []string{rawID},
			Loyalty: cloneLoyaltyExtension(itemCopy.Loyalty),
		}
		if variant != nil {
			vCopy := applyBuyerContextToVariant(cloneProductVariant(*variant), req.Context)
			entry.Variant = &vCopy
		}
		entryIdxByKey[groupKey] = len(entries)
		entries = append(entries, entry)
	}

	return &schema.CatalogLookupResponse{
		Items:        entries,
		Products:     products,
		UnmatchedIDs: unmatched,
	}, nil
}

// GetProduct implements [transport.CatalogLookupService], returning product
// details with optional variant option filtering and provisional buyer context.
func (m *Merchant) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	prod, matchedVariant, found := m.findCatalogMatchLocked(req.ID)
	if !found {
		return nil, fmt.Errorf("%w: product %q", transport.ErrNotFound, req.ID)
	}

	item := cloneCatalogItem(prod)
	filters := req.Options
	if len(req.Selected) > 0 {
		merged := make(map[string]string, len(req.Options)+len(req.Selected))
		for k, v := range req.Options {
			merged[k] = v
		}
		for k, v := range req.Selected {
			merged[k] = v
		}
		filters = merged
	}
	if len(filters) > 0 && len(item.Variants) > 0 {
		filtered := make([]schema.ProductVariant, 0, len(item.Variants))
		for _, v := range item.Variants {
			if variantMatchesOptions(v, filters) {
				filtered = append(filtered, v)
			}
		}
		item.Variants = filtered
	}
	if matchedVariant != nil && len(item.Variants) > 1 {
		for i, v := range item.Variants {
			if v.ID == matchedVariant.ID && i > 0 {
				featured := item.Variants[i]
				copy(item.Variants[1:i+1], item.Variants[0:i])
				item.Variants[0] = featured
				break
			}
		}
	}
	if len(item.Variants) > 0 && len(item.Variants[0].Options) > 0 {
		sel := make(map[string]string, len(item.Variants[0].Options))
		for k, v := range item.Variants[0].Options {
			sel[k] = v
		}
		item.Selected = sel
	}
	item = enrichCatalogItemFulfillment(item, "")
	item = applyBuyerContextToItem(item, req.Context)
	return &item, nil
}

// LookupCatalogItem implements [transport.MerchantService].
func (m *Merchant) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)
	for i := range m.catalog {
		if m.catalog[i].ID == id {
			cp := cloneCatalogItem(m.catalog[i])
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("%w: catalog item %q", transport.ErrNotFound, id)
}

func (m *Merchant) findCatalogMatchLocked(id string) (schema.CatalogItem, *schema.ProductVariant, bool) {
	for i := range m.catalog {
		it := m.catalog[i]
		if it.ID == id || (it.SKU != "" && it.SKU == id) {
			return it, nil, true
		}
		for j := range it.Variants {
			v := it.Variants[j]
			if v.ID == id || (v.SKU != "" && v.SKU == id) {
				vCopy := v
				return it, &vCopy, true
			}
		}
	}
	return schema.CatalogItem{}, nil, false
}

func variantMatchesOptions(v schema.ProductVariant, filters map[string]string) bool {
	for k, want := range filters {
		got, ok := v.Options[k]
		if !ok || got != want {
			return false
		}
	}
	return true
}

func cloneCatalogItem(it schema.CatalogItem) schema.CatalogItem {
	cp := it
	if it.Availability != nil {
		av := cloneAvailability(*it.Availability)
		cp.Availability = &av
	}
	cp.Media = slices.Clone(it.Media)
	if len(it.Variants) > 0 {
		cp.Variants = make([]schema.ProductVariant, len(it.Variants))
		for i, v := range it.Variants {
			cp.Variants[i] = cloneProductVariant(v)
		}
	}
	cp.LocationIDs = slices.Clone(it.LocationIDs)
	cp.Actions = slices.Clone(it.Actions)
	cp.Loyalty = cloneLoyaltyExtension(it.Loyalty)
	cp.Extensions = schema.CloneExtensions(it.Extensions)
	return cp
}

func cloneLoyaltyExtension(l *schema.LoyaltyExtension) *schema.LoyaltyExtension {
	if l == nil {
		return nil
	}
	cp := *l
	if l.Account != nil {
		acc := *l.Account
		if l.Account.CurrencyValue != nil {
			cv := *l.Account.CurrencyValue
			acc.CurrencyValue = &cv
		}
		acc.Extensions = schema.CloneExtensions(l.Account.Extensions)
		cp.Account = &acc
	}
	if len(l.Programs) > 0 {
		cp.Programs = make(map[string]schema.LoyaltyProgramEntry, len(l.Programs))
		for k, v := range l.Programs {
			vCopy := v
			if v.CurrencyValue != nil {
				cv := *v.CurrencyValue
				vCopy.CurrencyValue = &cv
			}
			if v.MemberPrice != nil {
				mp := *v.MemberPrice
				vCopy.MemberPrice = &mp
			}
			vCopy.Extensions = schema.CloneExtensions(v.Extensions)
			cp.Programs[k] = vCopy
		}
	}
	cp.Redemptions = slices.Clone(l.Redemptions)
	cp.Extensions = schema.CloneExtensions(l.Extensions)
	return &cp
}

func cloneProductVariant(v schema.ProductVariant) schema.ProductVariant {
	cp := v
	if len(v.Options) > 0 {
		cp.Options = make(map[string]string, len(v.Options))
		for k, val := range v.Options {
			cp.Options[k] = val
		}
	}
	cp.Availability = cloneAvailability(v.Availability)
	cp.Media = slices.Clone(v.Media)
	cp.LocationIDs = slices.Clone(v.LocationIDs)
	cp.Inputs = slices.Clone(v.Inputs)
	cp.Extensions = schema.CloneExtensions(v.Extensions)
	return cp
}

func cloneAvailability(av schema.Availability) schema.Availability {
	cp := av
	if av.Quantity != nil {
		q := *av.Quantity
		cp.Quantity = &q
	}
	return cp
}

func convertProvisionalMoney(m schema.Money, targetCurrency string) schema.Money {
	if targetCurrency == "" || targetCurrency == m.Currency {
		return m
	}
	// Deterministic integer minor-unit provisional conversion for testing BuyerContext.
	var num, den int64
	switch targetCurrency {
	case "EUR":
		num, den = 92, 100
	case "GBP":
		num, den = 79, 100
	case "CAD":
		num, den = 136, 100
	default:
		return schema.Money{Amount: m.Amount, Currency: targetCurrency}
	}
	return schema.Money{
		Amount:   (m.Amount*num + den/2) / den,
		Currency: targetCurrency,
	}
}

func enrichCatalogItemFulfillment(it schema.CatalogItem, locationID string) schema.CatalogItem {
	defaultMethods := func(avail *schema.Availability, locIDs []string) *schema.CatalogFulfillment {
		loc := locationID
		if loc == "" && len(locIDs) > 0 {
			loc = locIDs[0]
		}
		methods := []schema.CatalogFulfillmentMethod{
			{
				Type:         "shipping",
				Description:  ptrRichDesc("Ships in 3-5 business days"),
				Availability: avail,
				Options: []schema.CatalogFulfillmentOption{
					{ID: "ship_std", Title: "Standard Ground", Description: ptrRichDesc("3-5 business days")},
				},
			},
		}
		if loc != "" {
			methods = append(methods, schema.CatalogFulfillmentMethod{
				Type:         "pickup",
				Description:  ptrRichDesc("Available for store pickup"),
				Availability: avail,
				Location:     loc,
				Options: []schema.CatalogFulfillmentOption{
					{ID: "pickup_store", Title: "Store Pickup", Description: ptrRichDesc("Ready in 2 hours")},
				},
			})
		}
		return &schema.CatalogFulfillment{Methods: methods}
	}
	if it.Fulfillment == nil {
		it.Fulfillment = defaultMethods(it.Availability, it.LocationIDs)
	}
	for i := range it.Variants {
		if it.Variants[i].Fulfillment == nil {
			avail := it.Variants[i].Availability
			it.Variants[i].Fulfillment = defaultMethods(&avail, it.Variants[i].LocationIDs)
		}
	}
	return it
}

func ptrRichDesc(s string) *schema.RichDescription {
	d := schema.NewPlainDescription(s)
	return &d
}

func catalogItemMatchesFulfillmentMethods(it schema.CatalogItem, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	if it.Fulfillment == nil {
		return false
	}
	for _, m := range it.Fulfillment.Methods {
		if slices.Contains(allowed, m.Type) {
			return true
		}
	}
	return false
}

func applyBuyerContextToItem(it schema.CatalogItem, buyerCtx *schema.BuyerContext) schema.CatalogItem {
	if buyerCtx == nil {
		return it
	}
	if buyerCtx.Currency != "" {
		it.Price = convertProvisionalMoney(it.Price, buyerCtx.Currency)
	}
	if buyerCtx.LocationID != "" && len(it.LocationIDs) > 0 && !slices.Contains(it.LocationIDs, buyerCtx.LocationID) {
		it.InStock = false
		it.QuantityAvailable = 0
		zero := int64(0)
		it.Availability = &schema.Availability{
			Available: false,
			Status:    "out_of_stock",
			Quantity:  &zero,
		}
	}
	for i := range it.Variants {
		it.Variants[i] = applyBuyerContextToVariant(it.Variants[i], buyerCtx)
	}
	return it
}

func applyBuyerContextToVariant(v schema.ProductVariant, buyerCtx *schema.BuyerContext) schema.ProductVariant {
	if buyerCtx == nil {
		return v
	}
	if buyerCtx.Currency != "" {
		v.Price = convertProvisionalMoney(v.Price, buyerCtx.Currency)
	}
	if buyerCtx.LocationID != "" && len(v.LocationIDs) > 0 && !slices.Contains(v.LocationIDs, buyerCtx.LocationID) {
		zero := int64(0)
		v.Availability = schema.Availability{
			Available: false,
			Status:    "out_of_stock",
			Quantity:  &zero,
		}
	}
	return v
}

// SearchLocations implements [transport.MerchantService].
func (m *Merchant) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	var matched []schema.Location
	q := strings.ToLower(strings.TrimSpace(req.Query))
	now := m.clock()
	for _, loc := range m.locations {
		if q != "" && !strings.Contains(strings.ToLower(loc.Name+" "+loc.Address.Locality), q) {
			continue
		}
		if req.PostalCode != "" && loc.Address.PostalCode != req.PostalCode {
			continue
		}
		if req.Country != "" && loc.Address.Country != req.Country {
			continue
		}
		if !hasAllAmenities(loc.Amenities, req.Amenities) {
			continue
		}
		if req.OpenNow && !isLocationOpenAt(loc.OperatingHours, now) {
			continue
		}
		if !m.locationHasAllItemsLocked(loc.ID, req.ItemIDs) {
			continue
		}
		cp := cloneLocation(loc)
		if req.Spatial != nil {
			ok, dist := matchSpatialRelation(&cp, req.Spatial)
			if !ok {
				continue
			}
			cp.DistanceMeters = dist
		} else if req.Latitude != nil && req.Longitude != nil && cp.GeoPoint != nil {
			d := haversineMeters(cp.GeoPoint.Latitude, cp.GeoPoint.Longitude, *req.Latitude, *req.Longitude)
			if req.RadiusMeters > 0 && d > req.RadiusMeters {
				continue
			}
			cp.DistanceMeters = &d
		}
		matched = append(matched, cp)
	}

	page, next := paginateSlice(matched, req.Cursor, int(req.Limit))
	if page == nil {
		page = []schema.Location{}
	}
	return &schema.LocationSearchResponse{
		Locations:  page,
		NextCursor: next,
	}, nil
}

// LookupLocation implements [transport.MerchantService].
func (m *Merchant) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)
	for i := range m.locations {
		if m.locations[i].ID == id {
			cp := cloneLocation(m.locations[i])
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("%w: location %q", transport.ErrNotFound, id)
}

// LookupLocations implements [transport.LocationService] batch lookup.
func (m *Merchant) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	locations := make([]schema.Location, 0, len(req.IDs))
	inputs := make([]schema.LocationLookupInput, 0, len(req.IDs))
	var unmatched []string
	added := make(map[string]bool, len(req.IDs))

	for _, id := range req.IDs {
		idx := -1
		for i := range m.locations {
			if m.locations[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 || !m.locationHasAllItemsLocked(id, req.ItemIDs) {
			inputs = append(inputs, schema.LocationLookupInput{ID: id, Matched: false})
			unmatched = append(unmatched, id)
			continue
		}
		cp := cloneLocation(m.locations[idx])
		if req.Spatial != nil {
			ok, dist := matchSpatialRelation(&cp, req.Spatial)
			if !ok {
				inputs = append(inputs, schema.LocationLookupInput{ID: id, Matched: false})
				unmatched = append(unmatched, id)
				continue
			}
			cp.DistanceMeters = dist
		}
		inputs = append(inputs, schema.LocationLookupInput{
			ID:         id,
			Matched:    true,
			LocationID: cp.ID,
		})
		if !added[cp.ID] {
			locations = append(locations, cp)
			added[cp.ID] = true
		}
	}

	return &schema.LocationLookupResponse{
		Locations:    locations,
		Inputs:       inputs,
		UnmatchedIDs: unmatched,
	}, nil
}

// Ask implements [transport.AskService] read-only Q&A with
// operation_not_performed mutation guards and dev.ucp.common.ask:read
// personalization checks.
func (m *Merchant) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	qLower := strings.ToLower(strings.TrimSpace(req.Query))
	if looksLikeMutationQuery(qLower) {
		return &schema.AskResponse{
			Answer: "This endpoint is read-only and did not execute any order, cart, or checkout mutation. Use the checkout or order APIs to make changes.",
			Messages: []schema.CheckoutMessage{
				transport.AskOperationNotPerformedMessage("ask is read-only; requested mutation was not performed"),
			},
			Personalized: false,
		}, nil
	}

	linked, canPersonalize := transport.AskCanPersonalize(ctx)
	if canPersonalize && (strings.Contains(qLower, "loyalty") || strings.Contains(qLower, "points") || strings.Contains(qLower, "my account") || strings.Contains(qLower, "my ")) {
		bal := m.loyalty[loyaltyKey(DefaultLoyaltyProgramID, DefaultLoyaltyMemberID)]
		return &schema.AskResponse{
			Answer: fmt.Sprintf("Account %s currently has %d loyalty points available in program %s.", linked.Subject, bal, DefaultLoyaltyProgramID),
			Citations: []schema.AskCitation{{
				Title:   "Loyalty Program Overview",
				URL:     m.baseURL + "/docs/loyalty",
				Snippet: "Earn and redeem points on eligible purchases.",
			}},
			Personalized: true,
		}, nil
	}

	if req.Context != nil && req.Context.LocationID != "" {
		for _, loc := range m.locations {
			if loc.ID == req.Context.LocationID {
				return &schema.AskResponse{
					Answer: fmt.Sprintf("%s (%s, %s) hours: %s.", loc.Name, loc.Address.Locality, loc.Address.Region, loc.Hours),
					Citations: []schema.AskCitation{{
						Title:   loc.Name,
						URL:     m.baseURL + "/locations/" + loc.ID,
						Snippet: loc.Hours,
					}},
					Personalized: false,
				}, nil
			}
		}
	}

	return &schema.AskResponse{
		Answer: "We offer specialty coffee, tea, and brewing equipment with pickup and delivery across our US locations.",
		Citations: []schema.AskCitation{{
			Title:   "Store Help Center",
			URL:     m.baseURL + "/help",
			Snippet: "Public store catalog, hours, and policies.",
		}},
		Personalized: false,
	}, nil
}

func dailySchedule(openTime, closeTime string, days ...string) []schema.WeeklyScheduleEntry {
	out := make([]schema.WeeklyScheduleEntry, 0, len(days))
	for _, day := range days {
		out = append(out, schema.WeeklyScheduleEntry{
			DayOfWeek: day,
			OpenTime:  openTime,
			CloseTime: closeTime,
		})
	}
	return out
}

func cloneLocation(loc schema.Location) schema.Location {
	cp := loc
	if loc.GeoPoint != nil {
		gp := *loc.GeoPoint
		cp.GeoPoint = &gp
	}
	if loc.OperatingHours != nil {
		oh := *loc.OperatingHours
		oh.WeeklySchedule = slices.Clone(loc.OperatingHours.WeeklySchedule)
		oh.HolidayOverrides = slices.Clone(loc.OperatingHours.HolidayOverrides)
		cp.OperatingHours = &oh
	}
	cp.Amenities = slices.Clone(loc.Amenities)
	if loc.DistanceMeters != nil {
		d := *loc.DistanceMeters
		cp.DistanceMeters = &d
	}
	cp.Extensions = schema.CloneExtensions(loc.Extensions)
	return cp
}

func (m *Merchant) locationHasAllItemsLocked(locationID string, itemIDs []string) bool {
	if len(itemIDs) == 0 {
		return true
	}
	for _, itemID := range itemIDs {
		found := false
		for _, it := range m.catalog {
			if it.ID == itemID && it.InStock && slices.Contains(it.LocationIDs, locationID) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func hasAllAmenities(have, want []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		matched := false
		for _, h := range have {
			if strings.EqualFold(h, w) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func isLocationOpenAt(oh *schema.OperatingHours, now time.Time) bool {
	if oh == nil {
		return true
	}
	local := now.UTC()
	if oh.Timezone != "" {
		if tz, err := time.LoadLocation(oh.Timezone); err == nil {
			local = now.In(tz)
		}
	}
	dateStr := local.Format("2006-01-02")
	hhmm := local.Format("15:04")
	for _, ov := range oh.HolidayOverrides {
		if ov.Date == dateStr {
			if ov.Closed {
				return false
			}
			return hhmm >= ov.OpenTime && hhmm < ov.CloseTime
		}
	}
	dayName := strings.ToLower(local.Weekday().String())
	for _, entry := range oh.WeeklySchedule {
		if entry.DayOfWeek == dayName {
			if entry.Closed {
				return false
			}
			return hhmm >= entry.OpenTime && hhmm < entry.CloseTime
		}
	}
	return false
}

func matchSpatialRelation(loc *schema.Location, rel *schema.SpatialRelation) (bool, *int64) {
	if rel == nil {
		return true, nil
	}
	switch rel.Type {
	case "distance":
		if rel.GeoPoint == nil || loc.GeoPoint == nil {
			return false, nil
		}
		d := haversineMeters(loc.GeoPoint.Latitude, loc.GeoPoint.Longitude, rel.GeoPoint.Latitude, rel.GeoPoint.Longitude)
		if rel.MaxDistanceMeters > 0 && d > rel.MaxDistanceMeters {
			return false, nil
		}
		return true, &d
	case "serves":
		if rel.PostalAddress != nil {
			if rel.PostalAddress.Country != "" && !strings.EqualFold(loc.Address.Country, rel.PostalAddress.Country) {
				return false, nil
			}
			if rel.PostalAddress.Region != "" && !strings.EqualFold(loc.Address.Region, rel.PostalAddress.Region) {
				return false, nil
			}
			if rel.PostalAddress.Locality != "" && !strings.EqualFold(loc.Address.Locality, rel.PostalAddress.Locality) {
				return false, nil
			}
			if rel.PostalAddress.PostalCode != "" && loc.Address.PostalCode != rel.PostalAddress.PostalCode {
				return false, nil
			}
		}
		if rel.GeoPoint != nil && loc.GeoPoint != nil && rel.MaxDistanceMeters > 0 {
			d := haversineMeters(loc.GeoPoint.Latitude, loc.GeoPoint.Longitude, rel.GeoPoint.Latitude, rel.GeoPoint.Longitude)
			if d > rel.MaxDistanceMeters {
				return false, nil
			}
			return true, &d
		}
		return loc.DeliveryEnabled || loc.PickupEnabled, nil
	default:
		return false, nil
	}
}

func haversineMeters(lat1, lon1, lat2, lon2 float64) int64 {
	const earthRadiusMeters = 6371000.0
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0
	rLat1 := lat1 * math.Pi / 180.0
	rLat2 := lat2 * math.Pi / 180.0
	a := math.Sin(dLat/2)*math.Sin(dLat/2) + math.Cos(rLat1)*math.Cos(rLat2)*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return int64(math.Round(earthRadiusMeters * c))
}

func looksLikeMutationQuery(qLower string) bool {
	mutationPhrases := []string{
		"cancel my order",
		"cancel order",
		"place order",
		"place an order",
		"charge my card",
		"refund my",
		"delete my cart",
		"complete checkout",
		"buy now",
		"update order",
	}
	for _, phrase := range mutationPhrases {
		if strings.Contains(qLower, phrase) {
			return true
		}
	}
	return false
}

// CreateCart implements [transport.MerchantService].
func (m *Merchant) CreateCart(_ context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	currency := cmp.Or(req.Currency, "USD")
	lineItems, subtotal, err := m.buildLineItems(currency, req.LineItems)
	if err != nil {
		return nil, err
	}
	buyer, err := normalizeBuyerConsent(req.Buyer, req.Extensions)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	discIn := req.Discounts
	if len(req.DiscountCodes) > 0 {
		if discIn == nil {
			discIn = &schema.DiscountsExtension{}
		}
		discIn.Codes = append(slices.Clone(discIn.Codes), req.DiscountCodes...)
	}
	discounts, discountAmt := m.applyDiscounts(discIn, subtotal, lineItems)
	loyIn, _, err := req.LoyaltyExtension()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	loyalty, loyaltyDiscount := m.applyLoyalty(loyIn, currency, subtotal-discountAmt)
	totals := computeTotals(subtotal, discountAmt+loyaltyDiscount, 0)

	cart := schema.Cart{
		ID:          m.nextID("cart"),
		Status:      "active",
		Currency:    currency,
		LineItems:   lineItems,
		Totals:      totals,
		Buyer:       buyer,
		LocationID:  req.LocationID,
		Discounts:   discounts,
		Loyalty:     loyalty,
		Context:     req.Context,
		Attribution: maps.Clone(req.Attribution),
		Policies:    m.defaultPolicies(),
		ExpiresAt:   m.clock().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	}
	m.carts[cart.ID] = cloneCartValue(cart)
	out := cloneCartValue(cart)
	return &out, nil
}

// GetCart implements [transport.MerchantService].
func (m *Merchant) GetCart(_ context.Context, id string) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, fmt.Errorf("%w: cart %q", transport.ErrNotFound, id)
	}
	out := cloneCartValue(c)
	return &out, nil
}

// UpdateCart implements [transport.MerchantService].
func (m *Merchant) UpdateCart(_ context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, fmt.Errorf("%w: cart %q", transport.ErrNotFound, id)
	}
	c = cloneCartValue(c)
	if c.Status != "active" {
		return nil, fmt.Errorf("%w: cart %q is %s", transport.ErrConflict, id, c.Status)
	}
	if len(req.LineItems) > 0 {
		items, _, err := m.buildLineItems(c.Currency, req.LineItems)
		if err != nil {
			return nil, err
		}
		c.LineItems = items
	}
	if req.LocationID != "" {
		c.LocationID = req.LocationID
	}
	if req.Context != nil {
		c.Context = req.Context
	}
	if len(req.Attribution) > 0 {
		c.Attribution = maps.Clone(req.Attribution)
	}
	if req.Buyer != nil || req.Extensions[schema.BuyerConsentExtensionID] != nil {
		buyer, err := normalizeBuyerConsent(req.Buyer, req.Extensions)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		c.Buyer = buyer
	}
	subtotal := sumLineItems(c.LineItems)
	discIn := c.Discounts
	if req.Discounts != nil {
		discIn = req.Discounts
	}
	if len(req.DiscountCodes) > 0 {
		if discIn == nil {
			discIn = &schema.DiscountsExtension{}
		}
		discIn.Codes = slices.Clone(req.DiscountCodes)
	}
	discounts, discountAmt := m.applyDiscounts(discIn, subtotal, c.LineItems)
	loyIn := c.Loyalty
	if reqLoy, ok, err := req.LoyaltyExtension(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok {
		loyIn = reqLoy
	}
	loyalty, loyaltyDiscount := m.applyLoyalty(loyIn, c.Currency, subtotal-discountAmt)
	c.Discounts = discounts
	c.Loyalty = loyalty
	c.Totals = computeTotals(subtotal, discountAmt+loyaltyDiscount, 0)
	m.carts[id] = cloneCartValue(c)
	out := cloneCartValue(c)
	return &out, nil
}

// CancelCart implements [transport.MerchantService].
func (m *Merchant) CancelCart(_ context.Context, id string) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, fmt.Errorf("%w: cart %q", transport.ErrNotFound, id)
	}
	c = cloneCartValue(c)
	c.Status = "canceled"
	m.carts[id] = cloneCartValue(c)
	out := cloneCartValue(c)
	return &out, nil
}

// CreateCheckout implements [transport.MerchantService].
func (m *Merchant) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	currency := cmp.Or(req.Currency, "USD")
	var lineItems []schema.LineItem
	var discIn *schema.DiscountsExtension
	var loyIn *schema.LoyaltyExtension
	var cartBuyer *schema.Buyer
	var cartContext *schema.BuyerContext
	var cartAttribution map[string]string

	if req.CartID != "" {
		cart, ok := m.carts[req.CartID]
		if !ok {
			return nil, fmt.Errorf("%w: cart %q", transport.ErrNotFound, req.CartID)
		}
		if cart.Status == "canceled" || cart.Status == "expired" {
			return nil, fmt.Errorf("%w: cart %q is %s", transport.ErrConflict, req.CartID, cart.Status)
		}
		if cart.Status == "converted" {
			if existingID, ok := m.cartCheckouts[req.CartID]; ok {
				if existing, found := m.checkouts[existingID]; found && existing.Status != "completed" && existing.Status != "canceled" {
					out := cloneCheckoutValue(existing)
					return &out, nil
				}
			}
		}
		cart = cloneCartValue(cart)
		currency = cmp.Or(cart.Currency, "USD")
		lineItems = cloneLineItems(cart.LineItems)
		discIn = cloneDiscountsExtension(cart.Discounts)
		loyIn = cloneLoyaltyExtension(cart.Loyalty)
		cartBuyer = cloneBuyer(cart.Buyer)
		cartContext = cart.Context
		cartAttribution = maps.Clone(cart.Attribution)
		cart.Status = "converted"
		m.carts[req.CartID] = cloneCartValue(cart)
	} else if len(req.LineItems) > 0 {
		built, _, err := m.buildLineItems(currency, req.LineItems)
		if err != nil {
			return nil, err
		}
		lineItems = built
	}
	if len(lineItems) == 0 {
		return nil, fmt.Errorf("%w: line_items or valid cart_id required", transport.ErrInvalidRequest)
	}
	if reqDisc, ok, err := req.DiscountsExtension(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok {
		discIn = reqDisc
	}
	if reqLoy, ok, err := req.LoyaltyExtension(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok {
		loyIn = reqLoy
	}
	buyerIn := req.Buyer
	if cartBuyer != nil {
		buyerIn = cartBuyer
	}
	buyer, err := normalizeBuyerConsent(buyerIn, req.Extensions)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	fulIn, _, err := req.FulfillmentExtension()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}

	fulfillment := m.normalizeFulfillment(fulIn, currency, lineItemIDs(lineItems))
	fulfillmentCost := selectedFulfillmentCost(fulfillment)
	subtotal := sumLineItems(lineItems)
	discounts, discountAmt := m.applyDiscounts(discIn, subtotal, lineItems)
	loyalty, loyaltyDiscount := m.applyLoyalty(loyIn, currency, subtotal-discountAmt)
	totals := computeTotals(subtotal, discountAmt+loyaltyDiscount, fulfillmentCost)

	payBlock := m.normalizePayment(req.Payment)
	if payBlock != nil && payBlock.Terms != nil {
		if _, err := payment.ResolvePaymentTerms(totals, payBlock.Terms, currency); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrUnprocessable, err)
		}
	}

	chkID := m.nextID("chk")
	var ucpMeta *schema.UCPMeta
	if call, ok := transport.CallFromContext(ctx); ok && call.Session != nil {
		ucpMeta = call.Session.ToUCPMeta(chkID)
	}

	chkContext := req.Context
	if chkContext == nil {
		chkContext = cartContext
	}
	chkAttribution := maps.Clone(req.Attribution)
	if len(chkAttribution) == 0 {
		chkAttribution = cartAttribution
	}

	chk := schema.Checkout{
		UCP:         ucpMeta,
		ID:          chkID,
		Status:      "ready_for_complete",
		Currency:    currency,
		LineItems:   lineItems,
		Totals:      totals,
		Buyer:       buyer,
		Fulfillment: fulfillment,
		Payment:     payBlock,
		Discounts:   discounts,
		Loyalty:     loyalty,
		Context:     chkContext,
		Attribution: chkAttribution,
		Policies:    m.defaultPolicies(),
		Links: []schema.Link{
			{Type: "privacy_policy", URL: m.baseURL + "/privacy", Title: "Privacy Policy"},
			{Type: "terms_of_service", URL: m.baseURL + "/terms", Title: "Terms of Service"},
		},
		ExpiresAt: m.clock().UTC().Add(30 * time.Minute).Format(time.RFC3339),
	}

	if chk.Payment != nil && chk.Payment.SelectedInstrumentID == InstrumentEmbedded {
		m.markRequiresEscalation(&chk)
	}

	m.checkouts[chk.ID] = cloneCheckoutValue(chk)
	if req.CartID != "" {
		m.cartCheckouts[req.CartID] = chk.ID
	}
	out := cloneCheckoutValue(chk)
	return &out, nil
}

// GetCheckout implements [transport.MerchantService].
func (m *Merchant) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)
	chk, ok := m.checkouts[id]
	if !ok {
		return nil, fmt.Errorf("%w: checkout %q", transport.ErrNotFound, id)
	}
	out := cloneCheckoutValue(chk)
	return &out, nil
}

// UpdateCheckout implements [transport.MerchantService].
func (m *Merchant) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)
	chk, ok := m.checkouts[id]
	if !ok {
		return nil, fmt.Errorf("%w: checkout %q", transport.ErrNotFound, id)
	}
	chk = cloneCheckoutValue(chk)
	if chk.Status == "completed" || chk.Status == "canceled" || chk.Status == "complete_in_progress" {
		return nil, fmt.Errorf("%w: checkout %q is %s", transport.ErrConflict, id, chk.Status)
	}

	if len(req.LineItems) > 0 {
		items, _, err := m.buildLineItems(chk.Currency, req.LineItems)
		if err != nil {
			return nil, err
		}
		chk.LineItems = items
	}
	if req.Buyer != nil || req.Extensions[schema.BuyerConsentExtensionID] != nil {
		buyerIn := req.Buyer
		if buyerIn == nil {
			buyerIn = chk.Buyer
		}
		buyer, err := normalizeBuyerConsent(buyerIn, req.Extensions)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		chk.Buyer = buyer
	}
	if req.Context != nil {
		chk.Context = req.Context
	}
	if len(req.Attribution) > 0 {
		chk.Attribution = maps.Clone(req.Attribution)
	}
	if reqFul, ok, err := req.FulfillmentExtension(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok {
		chk.Fulfillment = m.normalizeFulfillment(reqFul, chk.Currency, lineItemIDs(chk.LineItems))
	}
	if req.Payment != nil {
		chk.Payment = m.normalizePayment(req.Payment)
	}
	discIn := chk.Discounts
	if reqDisc, ok, err := req.DiscountsExtension(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok {
		discIn = reqDisc
	}
	loyIn := chk.Loyalty
	if reqLoy, ok, err := req.LoyaltyExtension(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	} else if ok {
		loyIn = reqLoy
	}

	fulfillmentCost := selectedFulfillmentCost(chk.Fulfillment)
	subtotal := sumLineItems(chk.LineItems)
	discounts, discountAmt := m.applyDiscounts(discIn, subtotal, chk.LineItems)
	loyalty, loyaltyDiscount := m.applyLoyalty(loyIn, chk.Currency, subtotal-discountAmt)
	chk.Discounts = discounts
	chk.Loyalty = loyalty
	chk.Totals = computeTotals(subtotal, discountAmt+loyaltyDiscount, fulfillmentCost)
	if chk.Payment != nil && chk.Payment.Terms != nil {
		if _, err := payment.ResolvePaymentTerms(chk.Totals, chk.Payment.Terms, chk.Currency); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrUnprocessable, err)
		}
	}

	if chk.Payment != nil && chk.Payment.SelectedInstrumentID == InstrumentEmbedded {
		m.markRequiresEscalation(&chk)
	} else {
		chk.Status = "ready_for_complete"
		chk.ContinueURL = ""
		chk.Actions = nil
		chk.Messages = nil
	}

	m.checkouts[id] = cloneCheckoutValue(chk)
	out := cloneCheckoutValue(chk)
	return &out, nil
}

// CompleteCheckout implements [transport.MerchantService].
func (m *Merchant) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	chk, ok := m.checkouts[id]
	if !ok {
		return nil, fmt.Errorf("%w: checkout %q", transport.ErrNotFound, id)
	}
	chk = cloneCheckoutValue(chk)
	if chk.Status == "completed" {
		out := cloneCheckoutValue(chk)
		return &out, nil
	}
	if chk.Status == "canceled" || chk.Status == "complete_in_progress" {
		return nil, fmt.Errorf("%w: checkout %q is %s", transport.ErrConflict, id, chk.Status)
	}
	if req != nil && (req.Buyer != nil || req.Extensions[schema.BuyerConsentExtensionID] != nil) {
		buyerIn := req.Buyer
		if buyerIn == nil {
			buyerIn = chk.Buyer
		}
		buyer, err := normalizeBuyerConsent(buyerIn, req.Extensions)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		chk.Buyer = buyer
	}

	instruments := payment.ExtractCompletionInstruments(req)
	for i := range instruments {
		if strings.TrimSpace(instruments[i].ID) == "" {
			if chk.Payment != nil && strings.TrimSpace(chk.Payment.SelectedInstrumentID) != "" {
				instruments[i].ID = chk.Payment.SelectedInstrumentID
			} else {
				instruments[i].ID = fmt.Sprintf("pi_%s_%d", chk.ID, i)
			}
		}
		if strings.TrimSpace(instruments[i].HandlerID) == "" {
			instruments[i].HandlerID = "mock_payment_handler"
		}
	}

	var terms *schema.PaymentTerms
	if chk.Payment != nil {
		terms = chk.Payment.Terms
	}
	termsRes, err := payment.ResolvePaymentTerms(chk.Totals, terms, chk.Currency)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrUnprocessable, err)
	}

	for i := range instruments {
		if payment.ContainsRawPAN(instruments[i].Token) {
			return nil, fmt.Errorf("%w: instruments[%d].token", payment.ErrRawPANDetected, i)
		}
		if len(instruments[i].Credential) > 0 {
			if m.allowExplicitCardCredential && isExplicitCardCredential(instruments[i].Credential) {
				continue
			}
			if err := payment.ValidateRawJSONNoPAN(instruments[i].Credential); err != nil {
				return nil, err
			}
		}
	}
	if len(instruments) > 1 || (len(instruments) == 1 && instruments[0].Amount != nil) {
		if err := payment.ValidateSplitInstruments(instruments, termsRes.AuthorizedAmount, chk.Currency, terms); err != nil {
			return nil, err
		}
	}

	var primaryToken string
	var primaryInstrumentID string
	if len(instruments) > 0 {
		primaryToken = instruments[0].Token
		if primaryToken == "" && len(instruments[0].Credential) > 0 {
			var credTok struct {
				Token string `json:"token"`
			}
			if json.Unmarshal(instruments[0].Credential, &credTok) == nil {
				primaryToken = credTok.Token
			}
		}
		primaryInstrumentID = instruments[0].ID
	}
	if primaryInstrumentID == "" {
		primaryInstrumentID = "pi_3ds_" + chk.ID
	}

	if len(instruments) > 0 {
		if chk.Payment == nil {
			chk.Payment = m.normalizePayment(nil)
		}
		sanitized := make([]schema.PaymentInstrument, len(instruments))
		for i, inst := range instruments {
			inst.Credential = nil
			inst.Token = ""
			sanitized[i] = inst
		}
		chk.Payment.Instruments = sanitized
		if chk.Payment.SelectedInstrumentID == "" {
			chk.Payment.SelectedInstrumentID = primaryInstrumentID
		}
	}

	switch primaryToken {
	case TokenDeclineRecoverable:
		return nil, &schema.RecoverableError{
			Code:      "payment_declined",
			Severity:  "recoverable",
			Message:   "Card authorization declined by issuer; retry with another instrument.",
			Path:      "$.payment_data",
			Retryable: true,
		}
	case TokenDeclineWithPII:
		return nil, &schema.RecoverableError{
			Code:      "payment_declined",
			Severity:  "recoverable",
			Message:   "Declined card 4111-1111-1111-1111 for alice@example.com phone 555-867-5309",
			Path:      "$.payment_data",
			Retryable: true,
		}
	case Token3DSDeviceData:
		if err := m.markRequires3DSDeviceData(&chk, primaryInstrumentID); err != nil {
			return nil, err
		}
		m.checkouts[id] = cloneCheckoutValue(chk)
		out := cloneCheckoutValue(chk)
		return &out, nil
	case Token3DSChallenge:
		if err := m.markRequires3DSChallenge(&chk, primaryInstrumentID); err != nil {
			return nil, err
		}
		m.checkouts[id] = cloneCheckoutValue(chk)
		out := cloneCheckoutValue(chk)
		return &out, nil
	case TokenRequiresEscalation:
		m.markRequiresEscalation(&chk)
		m.checkouts[id] = cloneCheckoutValue(chk)
		out := cloneCheckoutValue(chk)
		return &out, nil
	}

	m.finalizeCheckoutLocked(ctx, &chk)
	m.checkouts[id] = cloneCheckoutValue(chk)
	out := cloneCheckoutValue(chk)
	return &out, nil
}

// SimulateThreeDSAction resolves or advances an in-progress out-of-band 3DS2
// authentication flow on checkout id ("method_completed" -> challenge,
// "authenticated"/"attempted" -> completed order, "failed"/"rejected" -> incomplete).
func (m *Merchant) SimulateThreeDSAction(ctx context.Context, id, outcome string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.checkouts[id]
	if !ok {
		return nil, fmt.Errorf("%w: checkout %q", transport.ErrNotFound, id)
	}
	chk = cloneCheckoutValue(chk)
	if chk.Status != "complete_in_progress" {
		return nil, fmt.Errorf("%w: checkout %q is %s, expected complete_in_progress", transport.ErrConflict, id, chk.Status)
	}
	instID := "pi_3ds_" + chk.ID
	if chk.Payment != nil && len(chk.Payment.Instruments) > 0 && chk.Payment.Instruments[0].ID != "" {
		instID = chk.Payment.Instruments[0].ID
	}
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "method_completed":
		if err := m.markRequires3DSChallenge(&chk, instID); err != nil {
			return nil, err
		}
	case "authenticated", "attempted", "completed":
		m.finalizeCheckoutLocked(ctx, &chk)
	case "failed", "rejected":
		chk.Status = "incomplete"
		chk.ContinueURL = ""
		chk.Actions = nil
		chk.Messages = []schema.CheckoutMessage{{
			Type:         "error",
			Code:         "authentication_failed",
			Severity:     "recoverable",
			Presentation: schema.MessagePresentationInline,
			Message:      "3DS2 authentication failed or rejected by issuer.",
			Path:         "$.payment",
		}}
	default:
		return nil, fmt.Errorf("%w: unsupported 3DS action outcome %q", transport.ErrInvalidRequest, outcome)
	}
	m.checkouts[id] = cloneCheckoutValue(chk)
	out := cloneCheckoutValue(chk)
	return &out, nil
}

func (m *Merchant) finalizeCheckoutLocked(ctx context.Context, chk *schema.Checkout) {

	if chk.Loyalty != nil {
		finalTotal := findTotalAmount(chk.Totals, "total")
		earned := max(int64(0), finalTotal/100)
		chk.Loyalty.PointsEarned = earned
		if chk.Loyalty.Account != nil {
			key := loyaltyKey(chk.Loyalty.Account.ProgramID, chk.Loyalty.Account.MemberID)
			bal := m.loyalty[key]
			for _, r := range chk.Loyalty.Redemptions {
				if r.Status == "applied" && r.ProgramID == chk.Loyalty.Account.ProgramID && bal >= r.PointsToRedeem {
					bal -= r.PointsToRedeem
				}
			}
			chk.Loyalty.Account.PointsBalance = bal + earned
			chk.Loyalty.Account.CurrencyValue = &schema.Money{Amount: bal + earned, Currency: chk.Currency}
			m.loyalty[key] = bal + earned
		}
		for progID, entry := range chk.Loyalty.Programs {
			memberID := cmp.Or(entry.MemberID, DefaultLoyaltyMemberID)
			key := loyaltyKey(progID, memberID)
			bal := m.loyalty[key]
			for _, r := range chk.Loyalty.Redemptions {
				if r.Status == "applied" && r.ProgramID == progID && bal >= r.PointsToRedeem {
					bal -= r.PointsToRedeem
				}
			}
			entry.MemberID = memberID
			entry.PointsEarned = earned
			entry.PointsToEarn = 0
			entry.PointsBalance = bal + earned
			entry.CurrencyValue = &schema.Money{Amount: bal + earned, Currency: chk.Currency}
			chk.Loyalty.Programs[progID] = entry
			m.loyalty[key] = bal + earned
		}
	}

	nowStr := m.clock().UTC().Format(time.RFC3339)
	ordID := m.nextID("ord")
	var ucpMeta *schema.UCPMeta
	if call, ok := transport.CallFromContext(ctx); ok && call.Session != nil {
		ucpMeta = call.Session.ToUCPMeta(chk.ID)
	}
	if ucpMeta == nil {
		ucpMeta = chk.UCP
	}

	orderItems := schema.OrderLineItemsFromCheckout(chk.LineItems)
	orderFul := buildInitialOrderFulfillment(ordID, chk.Fulfillment, orderItems)
	ord := schema.Order{
		UCP:          ucpMeta,
		ID:           ordID,
		CheckoutID:   chk.ID,
		PermalinkURL: m.baseURL + "/orders/" + ordID,
		Status:       "confirmed",
		Currency:     chk.Currency,
		LineItems:    orderItems,
		Totals:       slices.Clone(chk.Totals),
		Fulfillment:  orderFul,
		Payment:      chk.Payment,
		Discounts:    chk.Discounts,
		Loyalty:      chk.Loyalty,
		Policies:     slices.Clone(chk.Policies),
		Attribution:  maps.Clone(chk.Attribution),
		CreatedAt:    nowStr,
		UpdatedAt:    nowStr,
	}
	m.orders[ordID] = cloneOrderValue(ord)
	m.orderOwners[ordID] = callerOrderOwner(ctx)

	chk.Status = "completed"
	chk.ContinueURL = ""
	chk.Actions = nil
	chk.Messages = nil
	chk.OrderID = ordID
	ordCopy := cloneOrderValue(ord)
	chk.Order = &ordCopy
}

// CancelCheckout implements [transport.MerchantService].
func (m *Merchant) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.checkouts[id]
	if !ok {
		return nil, fmt.Errorf("%w: checkout %q", transport.ErrNotFound, id)
	}
	if chk.Status == "completed" {
		return nil, transport.NewStatusError(http.StatusConflict, "checkout_completed", fmt.Sprintf("checkout %q is completed and cannot be canceled", id), transport.ErrConflict)
	}
	chk.Status = "canceled"
	chk.ContinueURL = ""
	chk.Actions = nil
	chk.Messages = nil
	m.checkouts[id] = cloneCheckoutValue(chk)
	out := cloneCheckoutValue(chk)
	return &out, nil
}

// GetOrder implements [transport.OrderService], enforcing caller ownership
// scoped to the authenticated linked buyer or agent profile URL.
func (m *Merchant) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	ord, ok := m.orders[id]
	if !ok {
		return nil, fmt.Errorf("%w: order %q", transport.ErrNotFound, id)
	}
	if err := m.authorizeOrderAccessLocked(ctx, id); err != nil {
		return nil, err
	}
	cp := cloneOrderValue(ord)
	return &cp, nil
}

// UpdateOrder implements [transport.OrderService], enforcing caller ownership
// and preserving append-only fulfillment events and adjustments.
func (m *Merchant) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: order update request is required", transport.ErrInvalidRequest)
	}
	if req.ID != "" && req.ID != id {
		return nil, fmt.Errorf("%w: order id %q does not match path id %q", transport.ErrInvalidRequest, req.ID, id)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	ord, ok := m.orders[id]
	if !ok {
		return nil, fmt.Errorf("%w: order %q", transport.ErrNotFound, id)
	}
	if err := m.authorizeOrderAccessLocked(ctx, id); err != nil {
		return nil, err
	}
	if ord.Status == "canceled" || ord.Status == "refunded" {
		return nil, fmt.Errorf("%w: order %q is %s", transport.ErrConflict, id, ord.Status)
	}

	if req.Status != "" {
		ord.Status = req.Status
	}
	if len(req.LineItems) > 0 {
		existingByID := make(map[string]int, len(ord.LineItems))
		for i, li := range ord.LineItems {
			existingByID[li.ID] = i
		}
		for _, in := range req.LineItems {
			if idx, exists := existingByID[in.ID]; exists {
				ord.LineItems[idx].Quantity = in.Quantity
				ord.LineItems[idx].Status = cmp.Or(in.Status, in.Quantity.FulfillmentStatus())
				if len(in.Totals) > 0 {
					ord.LineItems[idx].Totals = slices.Clone(in.Totals)
				}
			}
		}
	}
	if req.Fulfillment != nil {
		if ord.Fulfillment == nil {
			ord.Fulfillment = &schema.OrderFulfillment{}
		}
		if len(req.Fulfillment.Methods) > 0 {
			ord.Fulfillment.Methods = slices.Clone(req.Fulfillment.Methods)
		}
		if req.Fulfillment.SelectedOptionID != "" {
			ord.Fulfillment.SelectedOptionID = req.Fulfillment.SelectedOptionID
		}
		if len(req.Fulfillment.Options) > 0 {
			ord.Fulfillment.Options = slices.Clone(req.Fulfillment.Options)
		}
		if req.Fulfillment.Destination != nil {
			cpDest := *req.Fulfillment.Destination
			ord.Fulfillment.Destination = &cpDest
		}
		if req.Fulfillment.LocationID != "" {
			ord.Fulfillment.LocationID = req.Fulfillment.LocationID
		}
		if req.Fulfillment.Instructions != "" {
			ord.Fulfillment.Instructions = req.Fulfillment.Instructions
		}
		if len(req.Fulfillment.Expectations) > 0 {
			ord.Fulfillment.Expectations = slices.Clone(req.Fulfillment.Expectations)
		}
		if len(req.Fulfillment.Events) > 0 {
			seenEvents := make(map[string]struct{}, len(ord.Fulfillment.Events))
			for _, ev := range ord.Fulfillment.Events {
				seenEvents[ev.ID] = struct{}{}
			}
			for _, ev := range req.Fulfillment.Events {
				if _, dup := seenEvents[ev.ID]; dup {
					continue
				}
				seenEvents[ev.ID] = struct{}{}
				ord.Fulfillment.Events = append(ord.Fulfillment.Events, ev)
			}
			reconcileOrderFulfillmentCounts(&ord)
		}
	}
	if len(req.Adjustments) > 0 {
		seenAdj := make(map[string]struct{}, len(ord.Adjustments))
		for _, adj := range ord.Adjustments {
			seenAdj[adj.ID] = struct{}{}
		}
		for _, adj := range req.Adjustments {
			if _, dup := seenAdj[adj.ID]; dup {
				continue
			}
			seenAdj[adj.ID] = struct{}{}
			ord.Adjustments = append(ord.Adjustments, adj)
		}
	}
	if req.Discounts != nil {
		ord.Discounts = req.Discounts
	}
	if req.Loyalty != nil {
		ord.Loyalty = req.Loyalty
	}
	if allOrderLineItemsFulfilled(ord.LineItems) && ord.Status != "canceled" && ord.Status != "refunded" {
		ord.Status = "fulfilled"
	}
	ord.UpdatedAt = m.clock().UTC().Format(time.RFC3339)

	m.orders[id] = cloneOrderValue(ord)
	cp := cloneOrderValue(ord)
	return &cp, nil
}

// CancelOrder implements [transport.OrderService], enforcing caller ownership,
// updating line-item quantities, and recording cancellation event & adjustment.
func (m *Merchant) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordCallIdentity(ctx)

	ord, ok := m.orders[id]
	if !ok {
		return nil, fmt.Errorf("%w: order %q", transport.ErrNotFound, id)
	}
	if err := m.authorizeOrderAccessLocked(ctx, id); err != nil {
		return nil, err
	}
	if ord.Status == "fulfilled" || ord.Status == "refunded" {
		return nil, fmt.Errorf("%w: order %q is %s and cannot be canceled", transport.ErrConflict, id, ord.Status)
	}
	if ord.Status == "canceled" {
		cp := cloneOrderValue(ord)
		return &cp, nil
	}

	nowStr := m.clock().UTC().Format(time.RFC3339)
	var canceledRefs []schema.OrderLineItemRef
	for i := range ord.LineItems {
		remaining := ord.LineItems[i].Quantity.Total - ord.LineItems[i].Quantity.Fulfilled
		if remaining > 0 {
			canceledRefs = append(canceledRefs, schema.OrderLineItemRef{
				ID:       ord.LineItems[i].ID,
				Quantity: remaining,
			})
			ord.LineItems[i].Quantity.Total = ord.LineItems[i].Quantity.Fulfilled
			ord.LineItems[i].Status = ord.LineItems[i].Quantity.FulfillmentStatus()
		}
	}

	if ord.Fulfillment == nil {
		ord.Fulfillment = &schema.OrderFulfillment{}
	}
	ord.Fulfillment.Events = append(ord.Fulfillment.Events, schema.FulfillmentEvent{
		ID:          "fevt_" + id + "_cancel",
		OccurredAt:  nowStr,
		Type:        schema.FulfillmentEventCanceled,
		LineItems:   canceledRefs,
		Description: "Order canceled",
	})

	totalAmt := findTotalAmount(ord.Totals, "total")
	ord.Adjustments = append(ord.Adjustments, schema.OrderAdjustment{
		ID:          "adj_" + id + "_cancel",
		Type:        schema.OrderAdjustmentTypeCancellation,
		Status:      schema.OrderAdjustmentStatusCompleted,
		OccurredAt:  nowStr,
		Amount:      &schema.Money{Amount: max(int64(0), totalAmt), Currency: ord.Currency},
		LineItems:   canceledRefs,
		Description: "Order canceled",
	})
	ord.Status = "canceled"
	ord.UpdatedAt = nowStr

	m.orders[id] = cloneOrderValue(ord)
	cp := cloneOrderValue(ord)
	return &cp, nil
}

func callerOrderOwner(ctx context.Context) orderOwner {
	var out orderOwner
	if call, ok := transport.CallFromContext(ctx); ok {
		out.agentProfileURL = strings.TrimSpace(call.AgentProfileURL)
		if call.Identity != nil {
			out.identityIssuer = strings.TrimSpace(call.Identity.Issuer)
			out.identitySubject = strings.TrimSpace(call.Identity.Subject)
		}
	}
	if out.identitySubject == "" {
		if linked, ok := identity.FromContext(ctx); ok && linked != nil {
			out.identityIssuer = strings.TrimSpace(linked.Issuer)
			out.identitySubject = strings.TrimSpace(linked.Subject)
		}
	}
	return out
}

func (m *Merchant) authorizeOrderAccessLocked(ctx context.Context, orderID string) error {
	owner, exists := m.orderOwners[orderID]
	if !exists || owner.isEmpty() {
		return nil
	}
	caller := callerOrderOwner(ctx)
	if owner.identitySubject != "" {
		if caller.identitySubject == "" || caller.identitySubject != owner.identitySubject ||
			(owner.identityIssuer != "" && caller.identityIssuer != owner.identityIssuer) {
			return fmt.Errorf("%w: order %q belongs to another buyer", transport.ErrForbidden, orderID)
		}
		return nil
	}
	if owner.agentProfileURL != "" && caller.agentProfileURL != owner.agentProfileURL {
		return fmt.Errorf("%w: order %q belongs to another agent", transport.ErrForbidden, orderID)
	}
	return nil
}

func buildInitialOrderFulfillment(orderID string, f *schema.Fulfillment, items []schema.OrderLineItem) *schema.OrderFulfillment {
	of := schema.OrderFulfillmentFromFulfillment(f)
	if of == nil {
		of = &schema.OrderFulfillment{}
	}
	if len(items) == 0 {
		return of
	}
	refs := make([]schema.OrderLineItemRef, 0, len(items))
	for _, li := range items {
		if li.Quantity.Total > 0 {
			refs = append(refs, schema.OrderLineItemRef{
				ID:       li.ID,
				Quantity: li.Quantity.Total,
			})
		}
	}
	if len(refs) == 0 {
		return of
	}
	methodType := "shipping"
	if len(of.Methods) > 0 {
		methodType = of.Methods[0]
	} else if of.SelectedOptionID == "pickup_store" {
		methodType = "pickup"
	}
	desc := "Standard delivery"
	var smTitle string
	if f != nil {
		var smType string
		smType, smTitle = extractStructuredFulfillmentOption(f)
		if smType != "" {
			methodType = smType
		}
		if smTitle != "" {
			desc = smTitle
		}
	}
	if smTitle == "" {
		for _, opt := range of.Options {
			if opt.ID == of.SelectedOptionID && opt.Title != "" {
				desc = opt.Title
				if opt.EstimatedDelivery != "" {
					desc += " (" + opt.EstimatedDelivery + ")"
				}
				break
			}
		}
	}
	var dest *schema.PostalAddress
	if of.Destination != nil {
		cp := *of.Destination
		dest = &cp
	} else if f != nil {
		dest = extractStructuredFulfillmentDestination(f)
	}
	if dest == nil {
		dest = &schema.PostalAddress{
			StreetAddress: "100 Mercer St",
			Locality:      "New York",
			Region:        "NY",
			PostalCode:    "10012",
			Country:       "US",
		}
	}
	of.Expectations = []schema.FulfillmentExpectation{{
		ID:            "exp_" + orderID + "_1",
		LineItems:     refs,
		MethodType:    methodType,
		Destination:   dest,
		Description:   desc,
		FulfillableOn: "now",
	}}
	return of
}

func reconcileOrderFulfillmentCounts(ord *schema.Order) {
	if ord == nil || ord.Fulfillment == nil {
		return
	}
	fulfilledByID := make(map[string]int64, len(ord.LineItems))
	for _, ev := range ord.Fulfillment.Events {
		switch ev.Type {
		case schema.FulfillmentEventShipped, schema.FulfillmentEventDelivered, schema.FulfillmentEventPickedUp:
			for _, ref := range ev.LineItems {
				fulfilledByID[ref.ID] += ref.Quantity
			}
		}
	}
	for i := range ord.LineItems {
		li := &ord.LineItems[i]
		if count, ok := fulfilledByID[li.ID]; ok {
			capped := min(count, li.Quantity.Total)
			if capped > li.Quantity.Fulfilled {
				li.Quantity.Fulfilled = capped
			}
		}
		li.Status = li.Quantity.FulfillmentStatus()
	}
}

func allOrderLineItemsFulfilled(items []schema.OrderLineItem) bool {
	if len(items) == 0 {
		return false
	}
	hasActive := false
	for _, li := range items {
		if li.Quantity.Total <= 0 {
			continue
		}
		hasActive = true
		if li.Quantity.Fulfilled < li.Quantity.Total {
			return false
		}
	}
	return hasActive
}

func cloneMoneyPtr(m *schema.Money) *schema.Money {
	if m == nil {
		return nil
	}
	cp := *m
	return &cp
}

func cloneRawJSON(r json.RawMessage) json.RawMessage {
	if r == nil {
		return nil
	}
	return slices.Clone(r)
}

func cloneUCPMeta(meta *schema.UCPMeta) *schema.UCPMeta {
	if meta == nil {
		return nil
	}
	cp := *meta
	if meta.Services != nil {
		cp.Services = make(map[string][]schema.ServiceBinding, len(meta.Services))
		for k, s := range meta.Services {
			cloned := make([]schema.ServiceBinding, len(s))
			for i, b := range s {
				b.AllowedOrigins = slices.Clone(b.AllowedOrigins)
				b.Config = cloneRawJSON(b.Config)
				cloned[i] = b
			}
			cp.Services[k] = cloned
		}
	}
	if meta.Capabilities != nil {
		cp.Capabilities = make(map[string][]schema.CapabilityEntry, len(meta.Capabilities))
		for k, s := range meta.Capabilities {
			cloned := make([]schema.CapabilityEntry, len(s))
			for i, c := range s {
				c.Extends = slices.Clone(c.Extends)
				c.Config = cloneRawJSON(c.Config)
				c.Extensions = schema.CloneExtensions(c.Extensions)
				cloned[i] = c
			}
			cp.Capabilities[k] = cloned
		}
	}
	if meta.PaymentHandlers != nil {
		cp.PaymentHandlers = make(map[string][]schema.PaymentHandlerEntry, len(meta.PaymentHandlers))
		for k, s := range meta.PaymentHandlers {
			cloned := make([]schema.PaymentHandlerEntry, len(s))
			for i, h := range s {
				h.Config = cloneRawJSON(h.Config)
				cloned[i] = h
			}
			cp.PaymentHandlers[k] = cloned
		}
	}
	if meta.MapOrder != nil {
		cp.MapOrder = make(map[string][]string, len(meta.MapOrder))
		for k, s := range meta.MapOrder {
			cp.MapOrder[k] = slices.Clone(s)
		}
	}
	cp.Extensions = schema.CloneExtensions(meta.Extensions)
	return &cp
}

func cloneBuyer(b *schema.Buyer) *schema.Buyer {
	if b == nil {
		return nil
	}
	cp := *b
	if b.Consent != nil {
		c := *b.Consent
		c.Links = slices.Clone(b.Consent.Links)
		if b.Consent.Segments != nil {
			c.Segments = make(map[string]schema.ConsentSegmentState, len(b.Consent.Segments))
			for k, seg := range b.Consent.Segments {
				seg.Links = slices.Clone(seg.Links)
				seg.Extensions = schema.CloneExtensions(seg.Extensions)
				c.Segments[k] = seg
			}
		}
		if b.Consent.Entries != nil {
			c.Entries = make([]schema.ConsentEntry, len(b.Consent.Entries))
			for i, ent := range b.Consent.Entries {
				ent.Links = slices.Clone(ent.Links)
				if ent.Segments != nil {
					segs := make(map[string]schema.ConsentSegmentState, len(ent.Segments))
					for k, seg := range ent.Segments {
						seg.Links = slices.Clone(seg.Links)
						seg.Extensions = schema.CloneExtensions(seg.Extensions)
						segs[k] = seg
					}
					ent.Segments = segs
				}
				ent.Extensions = schema.CloneExtensions(ent.Extensions)
				c.Entries[i] = ent
			}
		}
		c.Extensions = schema.CloneExtensions(b.Consent.Extensions)
		cp.Consent = &c
	}
	return &cp
}

func cloneLineItems(items []schema.LineItem) []schema.LineItem {
	if items == nil {
		return nil
	}
	cp := make([]schema.LineItem, len(items))
	for i, it := range items {
		it.Item.Extensions = schema.CloneExtensions(it.Item.Extensions)
		it.Totals = slices.Clone(it.Totals)
		it.Extensions = schema.CloneExtensions(it.Extensions)
		cp[i] = it
	}
	return cp
}

func cloneOrderLineItems(items []schema.OrderLineItem) []schema.OrderLineItem {
	if items == nil {
		return nil
	}
	cp := make([]schema.OrderLineItem, len(items))
	for i, it := range items {
		it.Item.Extensions = schema.CloneExtensions(it.Item.Extensions)
		it.Totals = slices.Clone(it.Totals)
		it.Extensions = schema.CloneExtensions(it.Extensions)
		cp[i] = it
	}
	return cp
}

func cloneDiscountsExtension(d *schema.DiscountsExtension) *schema.DiscountsExtension {
	if d == nil {
		return nil
	}
	cp := *d
	cp.Codes = slices.Clone(d.Codes)
	if d.Applied != nil {
		cp.Applied = make([]schema.AppliedDiscount, len(d.Applied))
		for i, a := range d.Applied {
			a.Allocations = slices.Clone(a.Allocations)
			cp.Applied[i] = a
		}
	}
	cp.Extensions = schema.CloneExtensions(d.Extensions)
	return &cp
}

func clonePostalAddressPtr(a *schema.PostalAddress) *schema.PostalAddress {
	if a == nil {
		return nil
	}
	cp := *a
	return &cp
}

func cloneTimeWindowPtr(tw *schema.FulfillmentTimeWindow) *schema.FulfillmentTimeWindow {
	if tw == nil {
		return nil
	}
	cp := *tw
	return &cp
}

func cloneFulfillmentOptions(opts []schema.FulfillmentOption) []schema.FulfillmentOption {
	if opts == nil {
		return nil
	}
	cp := make([]schema.FulfillmentOption, len(opts))
	for i, o := range opts {
		o.TimeWindow = cloneTimeWindowPtr(o.TimeWindow)
		cp[i] = o
	}
	return cp
}

func cloneFulfillmentGroups(groups []schema.FulfillmentGroup) []schema.FulfillmentGroup {
	if groups == nil {
		return nil
	}
	cp := make([]schema.FulfillmentGroup, len(groups))
	for i, g := range groups {
		g.LineItemIDs = slices.Clone(g.LineItemIDs)
		g.Options = cloneFulfillmentOptions(g.Options)
		g.Destination = clonePostalAddressPtr(g.Destination)
		g.TimeWindow = cloneTimeWindowPtr(g.TimeWindow)
		g.Extensions = schema.CloneExtensions(g.Extensions)
		cp[i] = g
	}
	return cp
}

func cloneFulfillment(f *schema.Fulfillment) *schema.Fulfillment {
	if f == nil {
		return nil
	}
	cp := *f
	cp.Methods = slices.Clone(f.Methods)
	cp.Options = cloneFulfillmentOptions(f.Options)
	cp.Destination = clonePostalAddressPtr(f.Destination)
	cp.TimeWindow = cloneTimeWindowPtr(f.TimeWindow)
	cp.Groups = cloneFulfillmentGroups(f.Groups)
	if f.AvailableMethods != nil {
		av := make([]schema.FulfillmentAvailableMethod, len(f.AvailableMethods))
		for i, a := range f.AvailableMethods {
			a.LineItemIDs = slices.Clone(a.LineItemIDs)
			if a.FulfillableOn != nil {
				s := *a.FulfillableOn
				a.FulfillableOn = &s
			}
			a.Extensions = schema.CloneExtensions(a.Extensions)
			av[i] = a
		}
		cp.AvailableMethods = av
	}
	cp.Extensions = schema.CloneExtensions(f.Extensions)
	return &cp
}

func cloneBuyerContext(in *schema.BuyerContext) *schema.BuyerContext {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Eligibility = slices.Clone(in.Eligibility)
	if in.Payment != nil {
		pay := make([]schema.PaymentPreference, len(in.Payment))
		for i, p := range in.Payment {
			p.Types = slices.Clone(p.Types)
			p.Extensions = schema.CloneExtensions(p.Extensions)
			pay[i] = p
		}
		cp.Payment = pay
	}
	cp.Extensions = schema.CloneExtensions(in.Extensions)
	return &cp
}

func clonePolicies(in []schema.Policy) []schema.Policy {
	if in == nil {
		return nil
	}
	out := make([]schema.Policy, len(in))
	for i, p := range in {
		p.AppliesTo = slices.Clone(p.AppliesTo)
		p.Extensions = schema.CloneExtensions(p.Extensions)
		out[i] = p
	}
	return out
}

func cloneOrderFulfillment(f *schema.OrderFulfillment) *schema.OrderFulfillment {
	if f == nil {
		return nil
	}
	cp := *f
	cp.Methods = slices.Clone(f.Methods)
	cp.Options = cloneFulfillmentOptions(f.Options)
	cp.Destination = clonePostalAddressPtr(f.Destination)
	cp.TimeWindow = cloneTimeWindowPtr(f.TimeWindow)
	cp.Groups = cloneFulfillmentGroups(f.Groups)
	if f.Expectations != nil {
		cp.Expectations = make([]schema.FulfillmentExpectation, len(f.Expectations))
		for i, ex := range f.Expectations {
			ex.LineItems = slices.Clone(ex.LineItems)
			ex.Destination = clonePostalAddressPtr(ex.Destination)
			ex.Extensions = schema.CloneExtensions(ex.Extensions)
			cp.Expectations[i] = ex
		}
	}
	if f.Events != nil {
		cp.Events = make([]schema.FulfillmentEvent, len(f.Events))
		for i, ev := range f.Events {
			ev.LineItems = slices.Clone(ev.LineItems)
			ev.Extensions = schema.CloneExtensions(ev.Extensions)
			cp.Events[i] = ev
		}
	}
	cp.Extensions = schema.CloneExtensions(f.Extensions)
	return &cp
}

func clonePaymentBlock(p *schema.PaymentBlock) *schema.PaymentBlock {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Handlers != nil {
		cp.Handlers = make([]schema.PaymentHandlerRef, len(p.Handlers))
		for i, h := range p.Handlers {
			h.Config = cloneRawJSON(h.Config)
			cp.Handlers[i] = h
		}
	}
	if p.Instruments != nil {
		cp.Instruments = make([]schema.PaymentInstrument, len(p.Instruments))
		for i, inst := range p.Instruments {
			inst.Credential = cloneRawJSON(inst.Credential)
			inst.Amount = cloneMoneyPtr(inst.Amount)
			inst.Extensions = schema.CloneExtensions(inst.Extensions)
			cp.Instruments[i] = inst
		}
	}
	if p.Terms != nil {
		t := *p.Terms
		t.Deposit = cloneMoneyPtr(p.Terms.Deposit)
		t.DueNow = cloneMoneyPtr(p.Terms.DueNow)
		t.Installments = slices.Clone(p.Terms.Installments)
		t.Extensions = schema.CloneExtensions(p.Terms.Extensions)
		cp.Terms = &t
	}
	cp.Schedules = slices.Clone(p.Schedules)
	return &cp
}

func clonePaymentActions(actions map[string][]schema.PaymentAction) map[string][]schema.PaymentAction {
	if actions == nil {
		return nil
	}
	cp := make(map[string][]schema.PaymentAction, len(actions))
	for k, list := range actions {
		cloned := make([]schema.PaymentAction, len(list))
		for i, a := range list {
			a.Config.Extensions = schema.CloneExtensions(a.Config.Extensions)
			a.Extensions = schema.CloneExtensions(a.Extensions)
			cloned[i] = a
		}
		cp[k] = cloned
	}
	return cp
}

func cloneCartValue(c schema.Cart) schema.Cart {
	c.UCP = cloneUCPMeta(c.UCP)
	c.LineItems = cloneLineItems(c.LineItems)
	c.Totals = slices.Clone(c.Totals)
	c.Buyer = cloneBuyer(c.Buyer)
	c.Discounts = cloneDiscountsExtension(c.Discounts)
	c.Loyalty = cloneLoyaltyExtension(c.Loyalty)
	c.Context = cloneBuyerContext(c.Context)
	c.Attribution = maps.Clone(c.Attribution)
	c.Policies = clonePolicies(c.Policies)
	if c.Actions != nil {
		actions := make([]schema.Action, len(c.Actions))
		for i, a := range c.Actions {
			a.Config = cloneRawJSON(a.Config)
			a.Extensions = schema.CloneExtensions(a.Extensions)
			actions[i] = a
		}
		c.Actions = actions
	}
	c.Extensions = schema.CloneExtensions(c.Extensions)
	return c
}

func cloneCheckoutValue(chk schema.Checkout) schema.Checkout {
	chk.UCP = cloneUCPMeta(chk.UCP)
	chk.LineItems = cloneLineItems(chk.LineItems)
	chk.Totals = slices.Clone(chk.Totals)
	chk.Buyer = cloneBuyer(chk.Buyer)
	chk.Fulfillment = cloneFulfillment(chk.Fulfillment)
	chk.Payment = clonePaymentBlock(chk.Payment)
	chk.Discounts = cloneDiscountsExtension(chk.Discounts)
	chk.Loyalty = cloneLoyaltyExtension(chk.Loyalty)
	chk.Context = cloneBuyerContext(chk.Context)
	chk.Attribution = maps.Clone(chk.Attribution)
	chk.Policies = clonePolicies(chk.Policies)
	if chk.Order != nil {
		ord := cloneOrderValue(*chk.Order)
		chk.Order = &ord
	}
	chk.Messages = slices.Clone(chk.Messages)
	chk.Links = slices.Clone(chk.Links)
	chk.Actions = clonePaymentActions(chk.Actions)
	chk.Extensions = schema.CloneExtensions(chk.Extensions)
	chk.ClearWireJSON()
	return chk
}

func cloneOrderValue(ord schema.Order) schema.Order {
	ord.UCP = cloneUCPMeta(ord.UCP)
	ord.LineItems = cloneOrderLineItems(ord.LineItems)
	ord.Totals = slices.Clone(ord.Totals)
	ord.Fulfillment = cloneOrderFulfillment(ord.Fulfillment)
	if ord.Adjustments != nil {
		adjs := make([]schema.OrderAdjustment, len(ord.Adjustments))
		for i, a := range ord.Adjustments {
			a.Amount = cloneMoneyPtr(a.Amount)
			a.LineItems = slices.Clone(a.LineItems)
			a.Extensions = schema.CloneExtensions(a.Extensions)
			adjs[i] = a
		}
		ord.Adjustments = adjs
	}
	ord.Payment = clonePaymentBlock(ord.Payment)
	ord.Discounts = cloneDiscountsExtension(ord.Discounts)
	ord.Loyalty = cloneLoyaltyExtension(ord.Loyalty)
	ord.Attribution = maps.Clone(ord.Attribution)
	ord.Policies = clonePolicies(ord.Policies)
	ord.Extensions = schema.CloneExtensions(ord.Extensions)
	return ord
}

func (m *Merchant) markRequiresEscalation(chk *schema.Checkout) {
	chk.Status = "requires_escalation"
	chk.ContinueURL = m.baseURL + "/embedded/checkout?session=" + chk.ID
	path := "$.payment"
	if len(chk.LineItems) > 0 && (chk.Payment == nil || chk.Payment.SelectedInstrumentID != InstrumentEmbedded) {
		path = "$.line_items[0]"
	}
	chk.Messages = []schema.CheckoutMessage{{
		Type:         "info",
		Code:         "embedded_handoff_required",
		Severity:     "requires_buyer_review",
		Presentation: schema.MessagePresentationDisclosure,
		Message:      "Complete buyer confirmation in merchant embedded checkout.",
		Path:         path,
		ContinueURL:  chk.ContinueURL,
	}}
	chk.Actions = nil
}

func (m *Merchant) allowLoopbackURLs() bool {
	return strings.HasPrefix(strings.ToLower(m.baseURL), "http://")
}

func (m *Merchant) markRequires3DSDeviceData(chk *schema.Checkout, instID string) error {
	continueURL := m.baseURL + "/3ds/ddc?session=" + chk.ID
	act, err := payment.NewDeviceDataCollectionAction(
		"act_3ds_ddc_"+chk.ID,
		instID,
		continueURL,
		payment.WithAllowInsecureLoopback(m.allowLoopbackURLs()),
	)
	if err != nil {
		return err
	}
	chk.Status = "complete_in_progress"
	chk.ContinueURL = continueURL
	chk.Messages = []schema.CheckoutMessage{{
		Type:         "info",
		Code:         "device_data_collection_required",
		Severity:     "requires_buyer_input",
		Presentation: schema.MessagePresentationInline,
		Message:      "3DS2 device data collection required before completing payment.",
		Path:         "$.payment",
		ContinueURL:  continueURL,
	}}
	chk.Actions = map[string][]schema.PaymentAction{
		payment.ActionDeviceDataCollection: {act},
	}
	return nil
}

func (m *Merchant) markRequires3DSChallenge(chk *schema.Checkout, instID string) error {
	continueURL := m.baseURL + "/3ds/challenge?session=" + chk.ID
	act, err := payment.NewThreeDSChallengeAction(
		"act_3ds_"+chk.ID,
		instID,
		continueURL,
		payment.WithAllowInsecureLoopback(m.allowLoopbackURLs()),
	)
	if err != nil {
		return err
	}
	chk.Status = "complete_in_progress"
	chk.ContinueURL = continueURL
	chk.Messages = []schema.CheckoutMessage{{
		Type:         "info",
		Code:         "challenge_required",
		Severity:     "requires_buyer_review",
		Presentation: schema.MessagePresentationInline,
		Message:      "3DS2 challenge authentication required before completing checkout.",
		Path:         "$.payment",
		ContinueURL:  continueURL,
	}}
	chk.Actions = map[string][]schema.PaymentAction{
		payment.ActionThreeDSChallenge: {act},
	}
	return nil
}

func (m *Merchant) defaultPolicies() []schema.Policy {
	return []schema.Policy{
		{
			Type:        schema.PolicyTypeReturn,
			Description: schema.NewPlainDescription("30-day return policy for unused items."),
			URL:         m.baseURL + "/returns",
		},
	}
}

func normalizeBuyerConsent(buyer *schema.Buyer, ext map[string]json.RawMessage) (*schema.Buyer, error) {
	var extConsent *schema.BuyerConsentExtension
	if raw, ok := ext[schema.BuyerConsentExtensionID]; ok && len(raw) > 0 {
		var bc schema.BuyerConsentExtension
		if err := json.Unmarshal(raw, &bc); err != nil {
			return nil, fmt.Errorf("decoding %s: %w", schema.BuyerConsentExtensionID, err)
		}
		extConsent = &bc
	}
	if buyer == nil && extConsent == nil {
		return nil, nil
	}
	var cp schema.Buyer
	if buyer != nil {
		cp = *buyer
	}
	if cp.Consent == nil && extConsent != nil {
		cp.Consent = extConsent
	}
	if cp.Consent != nil {
		if err := cp.Consent.Validate(); err != nil {
			return nil, fmt.Errorf("buyer.consent: %w", err)
		}
		if purposes, ok, err := cp.Consent.Purposes(); err == nil && ok {
			updated := false
			for k, entry := range purposes {
				if entry.Description == "" {
					entry.Description = defaultConsentDescription(k)
					updated = true
				}
				for sk, seg := range entry.Segments {
					if seg.Description == "" {
						seg.Description = defaultConsentDescription(sk)
						entry.Segments[sk] = seg
						updated = true
					}
					if seg.Source == "" {
						seg.Source = entry.Source
						entry.Segments[sk] = seg
						updated = true
					}
				}
				purposes[k] = entry
			}
			if updated {
				enriched := &schema.BuyerConsentExtension{}
				if err := enriched.SetPurposes(purposes); err == nil {
					cp.Consent = enriched
				}
			}
		}
	}
	return &cp, nil
}

func defaultConsentDescription(key string) string {
	switch key {
	case schema.ConsentPurposeMarketing:
		return "Promotional communications across channels."
	case schema.ConsentMarketingEmail:
		return "Promotional emails and offers."
	case schema.ConsentMarketingSMS:
		return "Promotional SMS messages."
	case schema.ConsentPurposeAnalytics:
		return "Analytics and performance measurement."
	case schema.ConsentPurposePreferences:
		return "Personalized preferences and settings."
	case schema.ConsentPurposeSaleOrSharing:
		return "Data sharing or sale preferences."
	default:
		return "Buyer consent preference for " + key + "."
	}
}

func (m *Merchant) buildLineItems(_ string, inputs []schema.LineItemInput) ([]schema.LineItem, int64, error) {
	out := make([]schema.LineItem, 0, len(inputs))
	var subtotal int64
	for i, in := range inputs {
		var unitPrice int64
		title := in.Item.Title
		imageURL := in.Item.ImageURL
		found := false
		for _, cat := range m.catalog {
			if cat.ID == in.Item.ID {
				unitPrice = cat.Price.Amount
				if title == "" {
					title = cat.Title
				}
				if imageURL == "" {
					imageURL = cat.ImageURL
				}
				found = true
				break
			}
		}
		if !found {
			if in.Item.Price == nil {
				return nil, 0, fmt.Errorf("%w: unknown catalog item %q", transport.ErrNotFound, in.Item.ID)
			}
			unitPrice = *in.Item.Price
			if title == "" {
				title = in.Item.ID
			}
		}
		total := unitPrice * in.Quantity
		subtotal += total
		out = append(out, schema.LineItem{
			ID: fmt.Sprintf("li_%d", i+1),
			Item: schema.ItemRef{
				ID:       in.Item.ID,
				Title:    title,
				Price:    unitPrice,
				ImageURL: imageURL,
			},
			Quantity: in.Quantity,
			Totals: []schema.Total{
				{Type: "subtotal", DisplayText: "Subtotal", Amount: total},
				{Type: "total", DisplayText: "Total", Amount: total},
			},
		})
	}
	return out, subtotal, nil
}

func (m *Merchant) applyDiscounts(in *schema.DiscountsExtension, subtotal int64, items []schema.LineItem) (*schema.DiscountsExtension, int64) {
	if in == nil || len(in.Codes) == 0 {
		return nil, 0
	}
	out := &schema.DiscountsExtension{
		Codes: slices.Clone(in.Codes),
	}
	remaining := subtotal
	var totalDiscount int64
	for _, rawCode := range in.Codes {
		code := strings.ToUpper(strings.TrimSpace(rawCode))
		rule, ok := m.promos[code]
		if !ok || remaining <= 0 {
			continue
		}
		var amt int64
		if rule.percentOff > 0 {
			amt = (remaining * rule.percentOff) / 100
		} else {
			amt = rule.fixedAmount
		}
		amt = min(amt, remaining)
		if amt <= 0 {
			continue
		}
		remaining -= amt
		totalDiscount += amt
		alloc := schema.DiscountAllocation{
			Target: "subtotal",
			Path:   "$.totals",
			Amount: amt,
		}
		if len(items) == 1 {
			alloc.Target = "line_item"
			alloc.LineItemID = items[0].ID
			alloc.Path = "$.line_items[0]"
		}
		out.Applied = append(out.Applied, schema.AppliedDiscount{
			Code:        rule.code,
			Title:       rule.title,
			Amount:      amt,
			Method:      "across",
			Allocations: []schema.DiscountAllocation{alloc},
		})
	}
	return out, totalDiscount
}

func (m *Merchant) applyLoyalty(in *schema.LoyaltyExtension, currency string, remaining int64) (*schema.LoyaltyExtension, int64) {
	if in == nil {
		return nil, 0
	}
	out := &schema.LoyaltyExtension{}
	rem := max(int64(0), remaining)
	var totalLoyaltyDiscount int64

	availByProgram := make(map[string]int64)
	if in.Account != nil || len(in.Programs) == 0 {
		progID := DefaultLoyaltyProgramID
		memberID := DefaultLoyaltyMemberID
		if in.Account != nil {
			progID = in.Account.ProgramID
			memberID = in.Account.MemberID
		}
		key := loyaltyKey(progID, memberID)
		bal, ok := m.loyalty[key]
		if !ok && in.Account != nil {
			bal = in.Account.PointsBalance
			m.loyalty[key] = bal
		}
		availByProgram[progID] = bal
		out.Account = &schema.LoyaltyAccount{
			ProgramID:     progID,
			MemberID:      memberID,
			Tier:          "gold",
			PointsBalance: bal,
			CurrencyValue: &schema.Money{Amount: bal, Currency: currency},
		}
	}

	if len(in.Programs) > 0 {
		out.Programs = make(map[string]schema.LoyaltyProgramEntry, len(in.Programs))
		for progID, entry := range in.Programs {
			memberID := cmp.Or(entry.MemberID, DefaultLoyaltyMemberID)
			key := loyaltyKey(progID, memberID)
			bal, ok := m.loyalty[key]
			if !ok {
				bal = entry.PointsBalance
				m.loyalty[key] = bal
			}
			availByProgram[progID] = bal
			cp := entry
			cp.MemberID = memberID
			cp.Tier = cmp.Or(entry.Tier, "gold")
			cp.PointsBalance = bal
			cp.PointsToEarn = max(int64(0), rem/100)
			cp.CurrencyValue = &schema.Money{Amount: bal, Currency: currency}
			out.Programs[progID] = cp
		}
	}

	for _, red := range in.Redemptions {
		rCopy := red
		avail, known := availByProgram[red.ProgramID]
		if known && red.PointsToRedeem > 0 && avail >= red.PointsToRedeem && rem > 0 {
			amt := min(red.PointsToRedeem, rem)
			availByProgram[red.ProgramID] = avail - red.PointsToRedeem
			rem -= amt
			totalLoyaltyDiscount += amt
			rCopy.Status = "applied"
			rCopy.DiscountAmount = &schema.Money{Amount: amt, Currency: currency}
		} else {
			rCopy.Status = "rejected"
			rCopy.DiscountAmount = &schema.Money{Amount: 0, Currency: currency}
		}
		out.Redemptions = append(out.Redemptions, rCopy)
	}
	return out, totalLoyaltyDiscount
}

func structuredFulfillmentOptionsForType(methodType string) []schema.FulfillmentMethodOption {
	switch methodType {
	case "pickup":
		return []schema.FulfillmentMethodOption{{
			ID:          "pickup_store",
			Title:       "Store Pickup",
			Description: "Ready in 2 hours",
			Totals: []schema.Total{
				{Type: "subtotal", DisplayText: "Subtotal", Amount: 0},
				{Type: "total", DisplayText: "Total", Amount: 0},
			},
		}}
	case "digital":
		return []schema.FulfillmentMethodOption{{
			ID:          "digital_instant",
			Title:       "Digital Delivery",
			Description: "Instant",
			Totals: []schema.Total{
				{Type: "subtotal", DisplayText: "Subtotal", Amount: 0},
				{Type: "total", DisplayText: "Total", Amount: 0},
			},
		}}
	default:
		return []schema.FulfillmentMethodOption{
			{
				ID:          "ship_std",
				Title:       "Standard Ground",
				Description: "3-5 business days",
				Totals: []schema.Total{
					{Type: "subtotal", DisplayText: "Subtotal", Amount: 500},
					{Type: "total", DisplayText: "Total", Amount: 500},
				},
			},
			{
				ID:          "ship_free",
				Title:       "Economy Free Shipping",
				Description: "5-7 business days",
				Totals: []schema.Total{
					{Type: "subtotal", DisplayText: "Subtotal", Amount: 0},
					{Type: "total", DisplayText: "Total", Amount: 0},
				},
			},
		}
	}
}

func lineItemIDs(items []schema.LineItem) []string {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		if it.ID != "" {
			ids = append(ids, it.ID)
		}
	}
	return ids
}

func isExplicitCardCredential(raw json.RawMessage) bool {
	var cred struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(raw, &cred) == nil && cred.Type == "card"
}

func extractStructuredFulfillmentOption(f *schema.Fulfillment) (methodType, title string) {
	methods, ok, err := f.StructuredMethods()
	if err != nil || !ok || len(methods) == 0 {
		return "", ""
	}
	for _, mt := range methods {
		for _, g := range mt.Groups {
			if g.SelectedOptionID == "" {
				continue
			}
			for _, opt := range g.Options {
				if opt.ID == g.SelectedOptionID && opt.Title != "" {
					return mt.Type, opt.Title
				}
			}
		}
	}
	for _, mt := range methods {
		for _, g := range mt.Groups {
			for _, opt := range g.Options {
				if opt.Title != "" {
					return mt.Type, opt.Title
				}
			}
		}
	}
	return methods[0].Type, ""
}

func extractStructuredFulfillmentDestination(f *schema.Fulfillment) *schema.PostalAddress {
	methods, ok, err := f.StructuredMethods()
	if err != nil || !ok || len(methods) == 0 {
		return nil
	}
	strField := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if s, ok := m[k].(string); ok && s != "" {
				return s
			}
		}
		return ""
	}
	for _, mt := range methods {
		if len(mt.Destinations) == 0 {
			continue
		}
		chosen := mt.Destinations[0]
		if mt.SelectedDestinationID != "" {
			for _, d := range mt.Destinations {
				if strField(d, "id") == mt.SelectedDestinationID {
					chosen = d
					break
				}
			}
		}
		country := strField(chosen, "address_country", "country")
		if country == "" {
			continue
		}
		return &schema.PostalAddress{
			StreetAddress: strField(chosen, "street_address", "street"),
			Locality:      strField(chosen, "address_locality", "locality", "city"),
			Region:        strField(chosen, "address_region", "region", "state"),
			PostalCode:    strField(chosen, "postal_code"),
			Country:       country,
		}
	}
	return nil
}

func (m *Merchant) normalizeFulfillment(in *schema.Fulfillment, currency string, defaultLineItemIDs []string) *schema.Fulfillment {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Extensions = schema.CloneExtensions(in.Extensions)
	if methods, ok, err := in.StructuredMethods(); err == nil && ok && len(methods) > 0 {
		for i := range methods {
			mt := &methods[i]
			if mt.ID == "" {
				mt.ID = fmt.Sprintf("method_%d", i+1)
			}
			if mt.Type == "" {
				mt.Type = "shipping"
			}
			if len(mt.LineItemIDs) == 0 && len(defaultLineItemIDs) > 0 {
				mt.LineItemIDs = slices.Clone(defaultLineItemIDs)
			}
			opts := structuredFulfillmentOptionsForType(mt.Type)
			if len(mt.Groups) == 0 {
				sel := ""
				if mt.SelectedDestinationID != "" || len(mt.Destinations) > 0 {
					sel = opts[0].ID
				}
				mt.Groups = []schema.FulfillmentMethodGroup{{
					ID:               "group_1",
					LineItemIDs:      slices.Clone(mt.LineItemIDs),
					SelectedOptionID: sel,
					Options:          opts,
				}}
			} else {
				for j := range mt.Groups {
					g := &mt.Groups[j]
					if g.ID == "" {
						g.ID = fmt.Sprintf("group_%d", j+1)
					}
					if len(g.LineItemIDs) == 0 && len(mt.LineItemIDs) > 0 {
						g.LineItemIDs = slices.Clone(mt.LineItemIDs)
					}
					if len(g.Options) == 0 {
						g.Options = slices.Clone(opts)
					}
					if g.SelectedOptionID == "" && len(g.Options) > 0 {
						g.SelectedOptionID = g.Options[0].ID
					}
				}
			}
		}
		_ = cp.SetStructuredMethods(methods)
		ensureDefaultAvailableMethods(&cp, defaultLineItemIDs)
		return &cp
	}
	if len(cp.Groups) > 0 {
		cp.Groups = slices.Clone(in.Groups)
		for i := range cp.Groups {
			g := &cp.Groups[i]
			if len(g.Options) == 0 {
				switch g.Method {
				case "pickup":
					g.Options = []schema.FulfillmentOption{{
						ID:                "pickup_store",
						Title:             "Store Pickup",
						Method:            "pickup",
						Cost:              schema.Money{Amount: 0, Currency: currency},
						EstimatedDelivery: "Ready in 2 hours",
					}}
				case "digital":
					g.Options = []schema.FulfillmentOption{{
						ID:                "digital_instant",
						Title:             "Digital Delivery",
						Method:            "digital",
						Cost:              schema.Money{Amount: 0, Currency: currency},
						EstimatedDelivery: "Instant",
					}}
				default:
					g.Options = []schema.FulfillmentOption{{
						ID:                "ship_std",
						Title:             "Standard Ground",
						Method:            "shipping",
						Cost:              schema.Money{Amount: 500, Currency: currency},
						EstimatedDelivery: "3-5 business days",
					}}
				}
			}
			if g.SelectedOptionID == "" && len(g.Options) > 0 {
				g.SelectedOptionID = g.Options[0].ID
			}
		}
		ensureDefaultAvailableMethods(&cp, defaultLineItemIDs)
		return &cp
	}
	if len(cp.Options) == 0 {
		cp.Options = []schema.FulfillmentOption{
			{
				ID:                "ship_std",
				Title:             "Standard Ground",
				Method:            "shipping",
				Cost:              schema.Money{Amount: 500, Currency: currency},
				EstimatedDelivery: "3-5 business days",
			},
			{
				ID:                "pickup_store",
				Title:             "Store Pickup",
				Method:            "pickup",
				Cost:              schema.Money{Amount: 0, Currency: currency},
				EstimatedDelivery: "Ready in 2 hours",
			},
		}
	}
	if cp.SelectedOptionID == "" && len(cp.Options) > 0 {
		cp.SelectedOptionID = cp.Options[0].ID
	}
	ensureDefaultAvailableMethods(&cp, defaultLineItemIDs)
	return &cp
}

func ensureDefaultAvailableMethods(cp *schema.Fulfillment, defaultLineItemIDs []string) {
	if len(cp.AvailableMethods) == 0 && len(defaultLineItemIDs) > 0 {
		cp.AvailableMethods = []schema.FulfillmentAvailableMethod{
			{
				Type:        "shipping",
				LineItemIDs: slices.Clone(defaultLineItemIDs),
				Description: "Available for shipping",
			},
			{
				Type:        "pickup",
				LineItemIDs: slices.Clone(defaultLineItemIDs),
				Description: "Available for store pickup",
			},
		}
	}
}

func (m *Merchant) normalizePayment(in *schema.PaymentBlock) *schema.PaymentBlock {
	if in != nil {
		cp := *in
		if len(cp.Handlers) == 0 {
			cp.Handlers = []schema.PaymentHandlerRef{
				{ID: "google_pay", Name: payment.HandlerGooglePay, Version: schema.SpecVersion},
				{ID: "card", Name: "com.example.card", Version: schema.SpecVersion},
				{ID: "ap2_mandate", Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion},
			}
		}
		return &cp
	}
	return &schema.PaymentBlock{
		Handlers: []schema.PaymentHandlerRef{
			{ID: "google_pay", Name: payment.HandlerGooglePay, Version: schema.SpecVersion},
			{ID: "card", Name: "com.example.card", Version: schema.SpecVersion},
			{ID: "ap2_mandate", Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion},
		},
	}
}

func selectedFulfillmentCost(f *schema.Fulfillment) int64 {
	if f == nil {
		return 0
	}
	if methods, ok, err := f.StructuredMethods(); err == nil && ok && len(methods) > 0 {
		var sum int64
		for _, mt := range methods {
			for _, g := range mt.Groups {
				if g.SelectedOptionID == "" {
					continue
				}
				for _, opt := range g.Options {
					if opt.ID == g.SelectedOptionID {
						if amt := findTotalAmount(opt.Totals, "total"); amt > 0 {
							sum += amt
						} else if sub := findTotalAmount(opt.Totals, "subtotal"); sub > 0 {
							sum += sub
						}
						break
					}
				}
			}
		}
		return sum
	}
	if len(f.Groups) > 0 {
		var sum int64
		for _, g := range f.Groups {
			if g.SelectedOptionID == "" {
				continue
			}
			for _, opt := range g.Options {
				if opt.ID == g.SelectedOptionID {
					sum += opt.Cost.Amount
					break
				}
			}
		}
		return sum
	}
	if f.SelectedOptionID == "" {
		return 0
	}
	for _, opt := range f.Options {
		if opt.ID == f.SelectedOptionID {
			return opt.Cost.Amount
		}
	}
	return 0
}

func sumLineItems(items []schema.LineItem) int64 {
	var total int64
	for _, it := range items {
		if amt := findTotalAmount(it.Totals, "total"); amt > 0 {
			total += amt
		} else if sub := findTotalAmount(it.Totals, "subtotal"); sub > 0 {
			total += sub
		} else {
			total += it.Item.Price * it.Quantity
		}
	}
	return total
}

func computeTotals(subtotal, discount, fulfillment int64) []schema.Total {
	totals := []schema.Total{
		{Type: "subtotal", DisplayText: "Subtotal", Amount: subtotal},
	}
	if discount > 0 {
		totals = append(totals, schema.Total{Type: "discount", DisplayText: "Discounts & Loyalty", Amount: -discount})
	}
	if fulfillment > 0 {
		totals = append(totals, schema.Total{Type: "fulfillment", DisplayText: "Shipping", Amount: fulfillment})
	}
	grand := max(int64(0), subtotal-discount+fulfillment)
	totals = append(totals, schema.Total{Type: "total", DisplayText: "Total", Amount: grand})
	return totals
}

func findTotalAmount(totals []schema.Total, typ string) int64 {
	for _, t := range totals {
		if t.Type == typ {
			return t.Amount
		}
	}
	return 0
}

func paginateSlice[T any](items []T, cursor string, limit int) ([]T, string) {
	offset := 0
	if cursor != "" {
		_, _ = fmt.Sscanf(cursor, "cur_%d", &offset)
		if offset < 0 {
			offset = 0
		}
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset >= len(items) {
		return nil, ""
	}
	end := min(offset+limit, len(items))
	page := slices.Clone(items[offset:end])
	var next string
	if end < len(items) {
		next = fmt.Sprintf("cur_%d", end)
	}
	return page, next
}
