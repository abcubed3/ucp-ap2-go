package agent

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/rest"
)

const defaultMandateTTL = 30 * time.Minute

var (
	// ErrAP2NotNegotiated indicates the merchant session did not lock the AP2
	// mandate extension when AP2 was required.
	ErrAP2NotNegotiated = errors.New("agent: AP2 mandate extension was not locked during negotiation")
	// ErrAP2SignerRequired indicates an AP2 mandate operation was invoked without
	// configuring an AP2 signer via [WithAP2Signer].
	ErrAP2SignerRequired = errors.New("agent: AP2 signer is required for mandate binding")
	// ErrNilCheckout indicates a nil checkout was passed to an AP2 helper.
	ErrNilCheckout = errors.New("agent: nil checkout")
	// ErrNilProfile indicates a nil merchant profile was provided.
	ErrNilProfile = errors.New("agent: nil merchant profile")
	// ErrMissingCheckoutTotal indicates a checkout payload has no "total" entry
	// in its totals list.
	ErrMissingCheckoutTotal = errors.New("agent: checkout missing total entry")
	// ErrCheckoutNotCompleted indicates CompleteCheckout (and any
	// OnCompleteInProgress callback) did not reach the "completed" status.
	ErrCheckoutNotCompleted = errors.New("agent: checkout did not reach completed status")
)

// Option configures a [Client].
type Option func(*clientConfig)

type clientConfig struct {
	profileURL    string
	profile       *discovery.Profile
	httpKeyID     string
	httpSigner    crypto.Signer
	ap2KeyID      string
	ap2Signer     crypto.Signer
	httpClient    *http.Client
	fetcher       *discovery.Fetcher
	telemetryHook telemetry.Hook
	logger        *slog.Logger
	debugLogging  bool
	clock         func() time.Time
	discClock     func() time.Time
	allowLoopback bool
	allowPrivate  bool
	defaultKind   transport.TransportKind
	tokenSource   identity.TokenSource
	mandateTTL    time.Duration
}

// WithProfileURL sets the agent's UCP-Agent profile URL advertised on outbound
// REST and MCP requests and during capability negotiation.
func WithProfileURL(profileURL string) Option {
	return func(c *clientConfig) { c.profileURL = strings.TrimSpace(profileURL) }
}

// WithProfile sets the agent's UCP discovery profile used during capability
// negotiation. When omitted, [NewClient] constructs a default UCP 2026-08-25
// shopping profile advertising core capabilities and AP2 dc+sd-jwt support.
func WithProfile(profile *discovery.Profile) Option {
	return func(c *clientConfig) { c.profile = profile }
}

// WithHTTPSigner configures RFC 9421 ecdsa-p256-sha256 request signing using a
// pluggable [crypto.Signer] (such as an in-memory key, KMS, or HSM). The signer
// is eagerly validated to be ECDSA P-256 via [signing.ValidateP256Signer].
func WithHTTPSigner(keyID string, signer crypto.Signer) Option {
	return func(c *clientConfig) {
		c.httpKeyID = keyID
		c.httpSigner = signer
	}
}

// WithHTTPKey configures RFC 9421 ecdsa-p256-sha256 request signing using an
// in-memory [*ecdsa.PrivateKey].
func WithHTTPKey(keyID string, priv *ecdsa.PrivateKey) Option {
	return func(c *clientConfig) {
		c.httpKeyID = keyID
		if priv != nil {
			c.httpSigner = priv
		} else {
			c.httpSigner = nil
		}
	}
}

// WithAP2Signer configures the [crypto.Signer] used to delegate Closed AP2
// Checkout and Payment Mandates (ES256 or EdDSA). The signer is wrapped with
// [vdc.NewCachedPublicKeySigner] to avoid repeated public-key RPCs.
func WithAP2Signer(keyID string, signer crypto.Signer) Option {
	return func(c *clientConfig) {
		c.ap2KeyID = keyID
		c.ap2Signer = signer
	}
}

// WithHTTPClient injects a custom [*http.Client] used for discovery and
// outbound REST/MCP commerce transport calls (SSRF dial controls and redirect
// blocking remain enforced by the underlying packages).
func WithHTTPClient(client *http.Client) Option {
	return func(c *clientConfig) { c.httpClient = client }
}

// WithFetcher injects a pre-configured [*discovery.Fetcher] instead of
// constructing one from the client's HTTP, clock, telemetry, and loopback options.
func WithFetcher(fetcher *discovery.Fetcher) Option {
	return func(c *clientConfig) { c.fetcher = fetcher }
}

// WithTelemetryHook attaches a [telemetry.Hook] for discovery, negotiation,
// and REST/MCP transport events.
func WithTelemetryHook(hook telemetry.Hook) Option {
	return func(c *clientConfig) { c.telemetryHook = hook }
}

// WithLogger attaches a structured [*slog.Logger] for discovery and transport
// diagnostics.
func WithLogger(logger *slog.Logger) Option {
	return func(c *clientConfig) { c.logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics on outbound REST and
// MCP transport clients.
func WithDebugLogging(enabled bool) Option {
	return func(c *clientConfig) { c.debugLogging = enabled }
}

// WithClock overrides the clock used for request signing, negotiation,
// discovery caching (unless [WithDiscoveryClock] is also set), and AP2 mandate
// issuance timestamps.
func WithClock(clock func() time.Time) Option {
	return func(c *clientConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithDiscoveryClock optionally overrides only the clock used by the internal
// [discovery.Fetcher] cache (useful for deterministic ETag 304 revalidation
// tests without shifting signing clocks).
func WithDiscoveryClock(clock func() time.Time) Option {
	return func(c *clientConfig) {
		if clock != nil {
			c.discClock = clock
		}
	}
}

// WithAllowInsecureLoopback permits plain HTTP URLs strictly on localhost,
// 127.0.0.1, and [::1] for local development while keeping private networks
// blocked.
func WithAllowInsecureLoopback(allow bool) Option {
	return func(c *clientConfig) { c.allowLoopback = allow }
}

// WithAllowPrivateNetworks permits loopback and private network targets for
// in-process test harnesses.
func WithAllowPrivateNetworks(allow bool) Option {
	return func(c *clientConfig) { c.allowPrivate = allow }
}

// WithTransport sets the default preferred transport ([transport.TransportREST]
// or [transport.TransportMCP]) when [Client.Connect] is called without an
// explicit [WithConnectTransport] override.
func WithTransport(kind transport.TransportKind) Option {
	return func(c *clientConfig) { c.defaultKind = kind }
}

// WithBearerToken attaches a static OAuth 2.0 Bearer access token sent on
// outbound REST and MCP requests.
func WithBearerToken(token string) Option {
	return func(c *clientConfig) { c.tokenSource = identity.StaticTokenSource(token) }
}

// WithTokenSource configures a dynamic [identity.TokenSource] supplying OAuth
// 2.0 Bearer access tokens on outbound REST and MCP requests.
func WithTokenSource(ts identity.TokenSource) Option {
	return func(c *clientConfig) { c.tokenSource = ts }
}

// WithMandateTTL overrides the lifetime applied to newly delegated Closed AP2
// Checkout and Payment Mandates (defaults to 30 minutes).
func WithMandateTTL(ttl time.Duration) Option {
	return func(c *clientConfig) {
		if ttl > 0 {
			c.mandateTTL = ttl
		}
	}
}

// Client is a reusable, concurrency-safe high-level UCP + AP2 client for
// autonomous shopping agents.
type Client struct {
	profileURL    string
	profile       *discovery.Profile
	httpKeyID     string
	httpSigner    *signing.CachedP256Signer
	ap2KeyID      string
	ap2Signer     crypto.Signer
	ap2JWK        *vdc.JWK
	httpClient    *http.Client
	fetcher       *discovery.Fetcher
	telemetryHook telemetry.Hook
	logger        *slog.Logger
	debugLogging  bool
	clock         func() time.Time
	allowLoopback bool
	allowPrivate  bool
	defaultKind   transport.TransportKind
	tokenSource   identity.TokenSource
	mandateTTL    time.Duration
}

// NewClient constructs a high-level UCP + AP2 autonomous shopping agent [*Client].
//
// Any configured profile URL is validated against [discovery.ValidateURLWithOptions]
// (HTTPS required unless [WithAllowInsecureLoopback] is enabled). Any configured
// HTTP signer is eagerly validated to be ECDSA P-256 via [signing.ValidateP256Signer].
func NewClient(opts ...Option) (*Client, error) {
	cfg := clientConfig{
		telemetryHook: telemetry.Nop(),
		clock:         time.Now,
		mandateTTL:    defaultMandateTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.telemetryHook == nil {
		cfg.telemetryHook = telemetry.Nop()
	}
	if cfg.discClock == nil {
		cfg.discClock = cfg.clock
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowLoopback}
	if cfg.profileURL != "" {
		u, err := discovery.ValidateURLWithOptions(cfg.profileURL, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("agent: invalid profile URL %q: %w", cfg.profileURL, err)
		}
		cfg.profileURL = u.String()
	}

	var cachedHTTPSigner *signing.CachedP256Signer
	var httpJWK *discovery.SigningKey
	if cfg.httpSigner != nil {
		validated, err := signing.ValidateP256Signer(cfg.httpSigner)
		if err != nil {
			return nil, fmt.Errorf("agent: invalid HTTP signer: %w", err)
		}
		cachedHTTPSigner = validated
		ecPub, ok := validated.Public().(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("agent: HTTP signer public key is not ECDSA")
		}
		jwk, err := signing.ECDSAPublicKeyToJWK(cfg.httpKeyID, ecPub)
		if err != nil {
			return nil, fmt.Errorf("agent: encoding HTTP signing JWK: %w", err)
		}
		httpJWK = &jwk
	}

	var cachedAP2Signer crypto.Signer
	var ap2JWK *vdc.JWK
	if cfg.ap2Signer != nil {
		cached, err := vdc.NewCachedPublicKeySigner(cfg.ap2Signer)
		if err != nil {
			return nil, fmt.Errorf("agent: invalid AP2 signer: %w", err)
		}
		cachedAP2Signer = cached
		jwk, err := vdc.JWKFromPublicKey(cachedAP2Signer.Public())
		if err != nil {
			return nil, fmt.Errorf("agent: encoding AP2 public JWK: %w", err)
		}
		jwk.Kid = cfg.ap2KeyID
		ap2JWK = jwk
	}

	var profile *discovery.Profile
	if cfg.profile != nil {
		profile = discovery.CloneProfile(cfg.profile)
	} else {
		profile = DefaultProfile(httpJWK)
	}

	fetcher := cfg.fetcher
	if fetcher == nil {
		effectiveHook := cfg.telemetryHook
		if cfg.logger != nil {
			effectiveHook = telemetry.NewMultiHook(cfg.telemetryHook, telemetry.NewSlogHook(cfg.logger))
		}
		fetcherOpts := []discovery.Option{
			discovery.WithClock(cfg.discClock),
			discovery.WithTelemetryHook(effectiveHook),
			discovery.WithAllowPrivateNetworks(cfg.allowPrivate),
			discovery.WithAllowInsecureLoopback(cfg.allowLoopback),
		}
		if cfg.httpClient != nil {
			fetcherOpts = append(fetcherOpts, discovery.WithHTTPClient(cfg.httpClient))
		}
		fetcher = discovery.NewFetcher(fetcherOpts...)
	}

	return &Client{
		profileURL:    cfg.profileURL,
		profile:       profile,
		httpKeyID:     cfg.httpKeyID,
		httpSigner:    cachedHTTPSigner,
		ap2KeyID:      cfg.ap2KeyID,
		ap2Signer:     cachedAP2Signer,
		ap2JWK:        ap2JWK,
		httpClient:    cfg.httpClient,
		fetcher:       fetcher,
		telemetryHook: cfg.telemetryHook,
		logger:        cfg.logger,
		debugLogging:  cfg.debugLogging,
		clock:         cfg.clock,
		allowLoopback: cfg.allowLoopback,
		allowPrivate:  cfg.allowPrivate,
		defaultKind:   cfg.defaultKind,
		tokenSource:   cfg.tokenSource,
		mandateTTL:    cfg.mandateTTL,
	}, nil
}

// DefaultProfile constructs a standard UCP 2026-08-25 autonomous shopping agent
// discovery profile advertising catalog, location, cart, checkout, order,
// discounts, loyalty, payment authentication, and AP2 dc+sd-jwt support.
func DefaultProfile(httpSigningKey *discovery.SigningKey) *discovery.Profile {
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				}},
				schema.CapabilityCartID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
				}},
				schema.CapabilityCatalogID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityCatalogSearchID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityCatalogLookupID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityLocationID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
				}},
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
				}},
				schema.DiscountExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/discount",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.LoyaltyExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
				schema.PaymentAuthenticationExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/payment/extensions/authentication/",
					Schema:  "https://ucp.dev/2026-08-25/schemas/payment_authentication.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			},
		},
	}
	if httpSigningKey != nil {
		prof.Keys = []discovery.SigningKey{*httpSigningKey}
	}
	return prof
}

// ProfileURL returns the configured UCP-Agent profile URL.
func (c *Client) ProfileURL() string { return c.profileURL }

// Profile returns a deep copy of the agent's UCP discovery profile.
func (c *Client) Profile() *discovery.Profile { return discovery.CloneProfile(c.profile) }

// AP2PublicJWK returns a copy of the agent's AP2 public JWK for cnf mandate
// binding, or nil if no AP2 signer was configured.
func (c *Client) AP2PublicJWK() *vdc.JWK {
	if c.ap2JWK == nil {
		return nil
	}
	cp := *c.ap2JWK
	return &cp
}

// Fetcher returns the underlying [*discovery.Fetcher] used for merchant
// profile discovery and caching.
func (c *Client) Fetcher() *discovery.Fetcher { return c.fetcher }

// Discover fetches and caches the merchant's /.well-known/ucp discovery profile.
func (c *Client) Discover(ctx context.Context, merchantURL string) (*discovery.Profile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	prof, err := c.fetcher.FetchProfile(ctx, merchantURL)
	if err != nil {
		return nil, fmt.Errorf("agent: discovering merchant %q: %w", merchantURL, err)
	}
	return prof, nil
}

// Negotiate intersects the discovered merchant profile with the agent's profile.
func (c *Client) Negotiate(ctx context.Context, merchantURL string, merchantProfile *discovery.Profile) (*negotiate.NegotiatedSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if merchantProfile == nil {
		return nil, ErrNilProfile
	}
	opts := []negotiate.Option{
		negotiate.WithTelemetryHook(c.telemetryHook),
		negotiate.WithMerchantURL(merchantURL),
		negotiate.WithClock(c.clock),
	}
	if c.profileURL != "" {
		opts = append(opts, negotiate.WithAgentProfileURL(c.profileURL))
	}
	session, err := negotiate.IntersectContext(ctx, merchantProfile, c.profile, opts...)
	if err != nil {
		return nil, fmt.Errorf("agent: capability negotiation failed: %w", err)
	}
	return session, nil
}

// NewCommerceClient binds a signed REST or MCP [transport.CommerceClient] to
// merchantProfile using the client's HTTP signer, telemetry, clock, and network
// guardrail settings.
func (c *Client) NewCommerceClient(ctx context.Context, merchantProfile *discovery.Profile, kind transport.TransportKind) (transport.CommerceClient, error) {
	return c.newCommerceClient(ctx, merchantProfile, kind, "", false)
}

func (c *Client) newCommerceClient(
	ctx context.Context,
	merchantProfile *discovery.Profile,
	kind transport.TransportKind,
	negotiatedVersion string,
	verifyMCPTools bool,
) (transport.CommerceClient, error) {
	if merchantProfile == nil {
		return nil, ErrNilProfile
	}
	if ctx == nil {
		ctx = context.Background()
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: c.allowLoopback}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(merchantProfile, transport.DefaultShoppingService, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("agent: discovering service bindings: %w", err)
	}

	if kind == "" {
		kind = c.selectTransport(bindings)
	}

	switch kind {
	case transport.TransportREST:
		binding, ok := bindings[transport.TransportREST]
		if !ok || binding == nil || binding.Endpoint == "" {
			return nil, fmt.Errorf("%w: merchant profile missing REST binding", transport.ErrUnsupportedTransport)
		}
		opts := []rest.ClientOption{
			rest.WithTelemetryHook(c.telemetryHook),
			rest.WithClock(c.clock),
			rest.WithAllowPrivateNetworks(c.allowPrivate),
			rest.WithAllowInsecureLoopback(c.allowLoopback),
		}
		if c.profileURL != "" {
			opts = append(opts, rest.WithAgentProfileURL(c.profileURL))
		}
		if negotiatedVersion != "" {
			opts = append(opts, rest.WithNegotiatedVersion(negotiatedVersion))
		}
		if c.httpSigner != nil {
			opts = append(opts, rest.WithSigner(c.httpKeyID, c.httpSigner))
		}
		if c.logger != nil {
			opts = append(opts, rest.WithLogger(c.logger))
		}
		if c.debugLogging {
			opts = append(opts, rest.WithDebugLogging(true))
		}
		if c.httpClient != nil {
			opts = append(opts, rest.WithHTTPClient(c.httpClient))
		}
		if c.tokenSource != nil {
			opts = append(opts, rest.WithTokenSource(c.tokenSource))
		}
		client, err := rest.NewClient(binding.Endpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("agent: creating REST client: %w", err)
		}
		return client, nil

	case transport.TransportMCP:
		binding, ok := bindings[transport.TransportMCP]
		if !ok || binding == nil || binding.Endpoint == "" {
			return nil, fmt.Errorf("%w: merchant profile missing MCP binding", transport.ErrUnsupportedTransport)
		}
		opts := []mcp.ClientOption{
			mcp.WithTelemetryHook(c.telemetryHook),
			mcp.WithClock(c.clock),
			mcp.WithAllowPrivateNetworks(c.allowPrivate),
			mcp.WithAllowInsecureLoopback(c.allowLoopback),
		}
		if c.profileURL != "" {
			opts = append(opts, mcp.WithAgentProfileURL(c.profileURL))
		}
		if negotiatedVersion != "" {
			opts = append(opts, mcp.WithNegotiatedVersion(negotiatedVersion))
		}
		if c.httpSigner != nil {
			opts = append(opts, mcp.WithSigner(c.httpKeyID, c.httpSigner))
		}
		if c.logger != nil {
			opts = append(opts, mcp.WithLogger(c.logger))
		}
		if c.debugLogging {
			opts = append(opts, mcp.WithDebugLogging(true))
		}
		if c.httpClient != nil {
			opts = append(opts, mcp.WithHTTPClient(c.httpClient))
		}
		if c.tokenSource != nil {
			opts = append(opts, mcp.WithTokenSource(c.tokenSource))
		}
		client, err := mcp.NewClient(binding.Endpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("agent: creating MCP client: %w", err)
		}
		if verifyMCPTools {
			tools, err := client.ListTools(ctx)
			if err != nil {
				_ = client.Close()
				return nil, fmt.Errorf("agent: MCP ListTools: %w", err)
			}
			if len(tools) == 0 {
				_ = client.Close()
				return nil, errors.New("agent: MCP server advertised zero tools")
			}
		}
		return client, nil

	default:
		return nil, fmt.Errorf("%w: %q", transport.ErrUnsupportedTransport, kind)
	}
}

func (c *Client) selectTransport(bindings transport.ServiceBindings) transport.TransportKind {
	if c.defaultKind != "" {
		return c.defaultKind
	}
	if b, ok := bindings[transport.TransportREST]; ok && b != nil && b.Endpoint != "" {
		return transport.TransportREST
	}
	if b, ok := bindings[transport.TransportMCP]; ok && b != nil && b.Endpoint != "" {
		return transport.TransportMCP
	}
	return transport.TransportREST
}

// ConnectOption configures [Client.Connect].
type ConnectOption func(*connectConfig)

type connectConfig struct {
	kind            transport.TransportKind
	merchantProfile *discovery.Profile
	merchantID      string
	requireAP2      bool
	verifyMCPTools  bool
}

// WithConnectTransport selects the UCP transport ([transport.TransportREST] or
// [transport.TransportMCP]) for this merchant session.
func WithConnectTransport(kind transport.TransportKind) ConnectOption {
	return func(c *connectConfig) { c.kind = kind }
}

// WithMerchantProfile supplies a pre-fetched merchant discovery profile,
// skipping the network discovery call in [Client.Connect].
func WithMerchantProfile(profile *discovery.Profile) ConnectOption {
	return func(c *connectConfig) { c.merchantProfile = profile }
}

// WithMerchantID overrides the expected AP2 merchant identifier (defaults to
// merchantURL).
func WithMerchantID(merchantID string) ConnectOption {
	return func(c *connectConfig) { c.merchantID = strings.TrimSpace(merchantID) }
}

// WithRequireAP2 fails [Client.Connect] with [ErrAP2NotNegotiated] if the
// negotiated session does not lock dev.ucp.common.payment.ap2_mandate.
func WithRequireAP2(require bool) ConnectOption {
	return func(c *connectConfig) { c.requireAP2 = require }
}

// WithVerifyMCPTools invokes ListTools immediately when connecting over MCP
// and fails if the server advertises zero tools.
func WithVerifyMCPTools(verify bool) ConnectOption {
	return func(c *connectConfig) { c.verifyMCPTools = verify }
}

// Connect discovers merchantURL (unless [WithMerchantProfile] is supplied),
// negotiates capabilities against the agent profile, and constructs a signed
// REST or MCP [MerchantSession].
func (c *Client) Connect(ctx context.Context, merchantURL string, opts ...ConnectOption) (*MerchantSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cfg connectConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	merchantProf := cfg.merchantProfile
	if merchantProf == nil {
		var err error
		merchantProf, err = c.Discover(ctx, merchantURL)
		if err != nil {
			return nil, err
		}
	}

	session, err := c.Negotiate(ctx, merchantURL, merchantProf)
	if err != nil {
		return nil, err
	}
	if cfg.requireAP2 && !session.AP2Locked {
		return nil, ErrAP2NotNegotiated
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: c.allowLoopback}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(merchantProf, transport.DefaultShoppingService, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("agent: discovering service bindings: %w", err)
	}

	kind := cfg.kind
	if kind == "" {
		kind = c.selectTransport(bindings)
	}

	commerce, err := c.newCommerceClient(ctx, merchantProf, kind, session.Version, cfg.verifyMCPTools)
	if err != nil {
		return nil, err
	}

	merchantID := cfg.merchantID
	if merchantID == "" {
		merchantID = merchantURL
	}

	return &MerchantSession{
		client:          c,
		merchantURL:     merchantURL,
		merchantID:      merchantID,
		kind:            kind,
		merchantProfile: merchantProf,
		negotiated:      session,
		commerce:        commerce,
	}, nil
}

// MerchantSession holds a discovered, negotiated, and transport-bound session
// with a single UCP merchant. Call [MerchantSession.Close] when finished to
// release underlying MCP transport resources.
type MerchantSession struct {
	client          *Client
	merchantURL     string
	merchantID      string
	kind            transport.TransportKind
	merchantProfile *discovery.Profile
	negotiated      *negotiate.NegotiatedSession
	commerce        transport.CommerceClient
}

// MerchantURL returns the target merchant base URL.
func (s *MerchantSession) MerchantURL() string { return s.merchantURL }

// MerchantID returns the AP2 merchant identifier bound to this session.
func (s *MerchantSession) MerchantID() string { return s.merchantID }

// Transport returns the active UCP transport kind (rest or mcp).
func (s *MerchantSession) Transport() transport.TransportKind { return s.kind }

// MerchantProfile returns the merchant's discovered UCP profile.
func (s *MerchantSession) MerchantProfile() *discovery.Profile { return s.merchantProfile }

// NegotiatedSession returns the intersected UCP capability session.
func (s *MerchantSession) NegotiatedSession() *negotiate.NegotiatedSession { return s.negotiated }

// Commerce returns the underlying signed REST or MCP [transport.CommerceClient].
func (s *MerchantSession) Commerce() transport.CommerceClient { return s.commerce }

// Close releases any underlying transport resources (such as an MCP session).
func (s *MerchantSession) Close() error {
	if s == nil || s.commerce == nil {
		return nil
	}
	if closer, ok := s.commerce.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// VerifyMerchantAuthorization verifies checkout's ap2.merchant_authorization
// detached JWS against the merchant's discovered profile signing keys.
func (s *MerchantSession) VerifyMerchantAuthorization(checkout *schema.Checkout, opts ...ap2bridge.VerifyAuthOption) (*vdc.ParsedJWS, error) {
	if checkout == nil {
		return nil, ErrNilCheckout
	}
	allOpts := make([]ap2bridge.VerifyAuthOption, 0, len(opts)+1)
	allOpts = append(allOpts, ap2bridge.WithProfile(s.merchantProfile))
	allOpts = append(allOpts, opts...)
	parsed, err := ap2bridge.VerifyMerchantAuthorization(nil, checkout, allOpts...)
	if err != nil {
		return nil, fmt.Errorf("agent: VerifyMerchantAuthorization: %w", err)
	}
	return parsed, nil
}

// MandateBindingInput configures Open-to-Closed AP2 mandate binding in
// [MerchantSession.BindMandates].
type MandateBindingInput struct {
	// OpenCheckoutVDC is the buyer-delegated OpenCheckoutMandateV2 dSD-JWT.
	OpenCheckoutVDC string
	// OpenPaymentVDC is the buyer-delegated OpenPaymentMandateV2 dSD-JWT.
	OpenPaymentVDC string
	// Instrument identifies the payment instrument bound into the Closed PaymentMandate.
	Instrument mandate.PaymentInstrument
	// HandlerID overrides the UCP payment handler ID (defaults to "ap2_mandate").
	HandlerID string
	// InstrumentToken optionally sets PaymentInstrument.Token on the completion
	// request (for example, to pass a test or challenge token).
	InstrumentToken string
	// MerchantID overrides the session's merchant ID for mandate audience/payee.
	MerchantID string
	// TTL overrides the client's default mandate expiration duration.
	TTL time.Duration
	// VerifyAuthOptions passes optional verification overrides to
	// [MerchantSession.VerifyMerchantAuthorization].
	VerifyAuthOptions []ap2bridge.VerifyAuthOption
}

// BoundCompletion holds the verified merchant authorization, signed
// CompleteCheckoutRequest carrying Closed Checkout and Payment mandates, and
// mandate reference digests needed for subsequent receipt verification.
type BoundCompletion struct {
	Request            *schema.CompleteCheckoutRequest
	MerchantAuth       *vdc.ParsedJWS
	MerchantPublicKey  crypto.PublicKey
	CheckoutMandateRef string
	PaymentMandateRef  string
}

// BindMandates verifies checkout's ap2.merchant_authorization, delegates
// Closed AP2 Checkout and Payment mandates from the buyer's Open mandates, and
// returns a ready-to-send [schema.CompleteCheckoutRequest] with mandate
// reference digests for receipt verification.
func (s *MerchantSession) BindMandates(ctx context.Context, checkout *schema.Checkout, in MandateBindingInput) (*BoundCompletion, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if checkout == nil {
		return nil, ErrNilCheckout
	}
	if s.client.ap2Signer == nil {
		return nil, ErrAP2SignerRequired
	}
	if strings.TrimSpace(in.OpenCheckoutVDC) == "" || strings.TrimSpace(in.OpenPaymentVDC) == "" {
		return nil, errors.New("agent: OpenCheckoutVDC and OpenPaymentVDC are required")
	}
	totalAmount, hasTotal := findTotalEntry(checkout.Totals)
	if !hasTotal {
		return nil, ErrMissingCheckoutTotal
	}

	merchantAuth, err := s.VerifyMerchantAuthorization(checkout, in.VerifyAuthOptions...)
	if err != nil {
		return nil, err
	}
	merchantPubKey, err := merchantAuth.Key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("agent: extracting verified merchant public key: %w", err)
	}

	rawCheckout := checkout.WireJSON()
	if len(rawCheckout) == 0 {
		rawCheckout, err = json.Marshal(checkout)
		if err != nil {
			return nil, fmt.Errorf("agent: marshaling checkout: %w", err)
		}
	}

	merchantID := in.MerchantID
	if merchantID == "" {
		merchantID = s.merchantID
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = s.client.mandateTTL
	}
	handlerID := in.HandlerID
	if handlerID == "" {
		handlerID = "ap2_mandate"
	}

	now := s.client.clock().UTC()
	iat := now.Unix()
	exp := now.Add(ttl).Unix()

	chkChain, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       rawCheckout,
		MerchantProfile:   s.merchantProfile,
		OpenCheckoutChain: in.OpenCheckoutVDC,
		HolderSigner:      s.client.ap2Signer,
		HolderKeyID:       s.client.ap2KeyID,
		Audience:          merchantID,
		Nonce:             checkout.ID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: minting CheckoutMandate: %w", err)
	}

	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(rawCheckout, vdc.HashAlgSHA256)
	if err != nil {
		return nil, fmt.Errorf("agent: reconstructing checkout_jwt digest: %w", err)
	}

	totalMoney, err := ap2bridge.ToAP2Money(schema.Money{
		Amount:   totalAmount,
		Currency: checkout.Currency,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: converting checkout total: %w", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: merchantID, Name: merchantID}).
		PaymentAmount(totalMoney).
		PaymentInstrument(in.Instrument).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		return nil, fmt.Errorf("agent: building PaymentMandate: %w", err)
	}
	payChain, err := vdc.DelegateMandate(in.OpenPaymentVDC, s.client.ap2Signer, vdc.DelegateHopOptions{
		KeyID:    s.client.ap2KeyID,
		Audience: merchantID,
		Nonce:    checkout.ID,
		IssuedAt: iat,
	}, cp)
	if err != nil {
		return nil, fmt.Errorf("agent: delegating PaymentMandate: %w", err)
	}

	credJSON, err := json.Marshal(map[string]string{
		"type":  "ap2_payment_mandate",
		"token": payChain,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: marshaling payment credential: %w", err)
	}

	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:         in.Instrument.ID,
			HandlerID:  handlerID,
			Type:       in.Instrument.Type,
			Token:      in.InstrumentToken,
			Credential: credJSON,
		},
	}
	if err := schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: chkChain,
	}); err != nil {
		return nil, fmt.Errorf("agent: encoding AP2 completion block: %w", err)
	}

	chkRef, err := receipt.MandateReference(chkChain)
	if err != nil {
		return nil, fmt.Errorf("agent: computing checkout mandate reference: %w", err)
	}
	payRef, err := receipt.MandateReference(payChain)
	if err != nil {
		return nil, fmt.Errorf("agent: computing payment mandate reference: %w", err)
	}

	return &BoundCompletion{
		Request:            req,
		MerchantAuth:       merchantAuth,
		MerchantPublicKey:  merchantPubKey,
		CheckoutMandateRef: chkRef,
		PaymentMandateRef:  payRef,
	}, nil
}

// ReceiptVerifyInput configures [MerchantSession.VerifyReceipts].
type ReceiptVerifyInput struct {
	MerchantPublicKey           crypto.PublicKey
	ProcessorPublicKey          crypto.PublicKey
	ExpectedCheckoutMandateHash string
	ExpectedPaymentMandateHash  string
}

// VerifyReceipts verifies the signed CheckoutReceipt and PaymentReceipt
// attached to a completed checkout. When MerchantPublicKey or
// ProcessorPublicKey are omitted, keys are resolved from the merchant's
// discovered profile using the receipt JWS kid headers.
func (s *MerchantSession) VerifyReceipts(checkout *schema.Checkout, in ReceiptVerifyInput) (*ap2bridge.VerifiedReceipts, error) {
	if checkout == nil {
		return nil, ErrNilCheckout
	}
	block, err := extractReceiptBlock(checkout)
	if err != nil {
		return nil, fmt.Errorf("agent: VerifyReceipts: %w", err)
	}
	if strings.TrimSpace(block.CheckoutReceipt) == "" {
		return nil, fmt.Errorf("agent: VerifyReceipts: %w: checkout_receipt is empty", ap2bridge.ErrMissingReceipt)
	}
	if strings.TrimSpace(block.PaymentReceipt) == "" {
		return nil, fmt.Errorf("agent: VerifyReceipts: %w: payment_receipt is empty", ap2bridge.ErrMissingReceipt)
	}
	merchPub := in.MerchantPublicKey
	if merchPub == nil {
		merchPub, err = resolveReceiptPublicKey(s.merchantProfile, block.CheckoutReceipt, false)
		if err != nil {
			return nil, fmt.Errorf("agent: resolving merchant public key: %w", err)
		}
	}
	procPub := in.ProcessorPublicKey
	if procPub == nil {
		procPub, err = resolveReceiptPublicKey(s.merchantProfile, block.PaymentReceipt, true)
		if err != nil {
			return nil, fmt.Errorf("agent: resolving processor public key: %w", err)
		}
	}
	verified, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    checkout,
		MerchantPublicKey:           merchPub,
		ProcessorPublicKey:          procPub,
		ExpectedCheckoutMandateHash: in.ExpectedCheckoutMandateHash,
		ExpectedPaymentMandateHash:  in.ExpectedPaymentMandateHash,
	})
	if err != nil {
		return nil, fmt.Errorf("agent: VerifyReceipts: %w", err)
	}
	return verified, nil
}

// AutonomousCompletionInput configures [MerchantSession.CompleteAutonomousCheckout].
type AutonomousCompletionInput struct {
	MandateBindingInput
	// ProcessorPublicKey optionally supplies the payment processor's receipt
	// verification key; when nil, the key is resolved from the merchant profile.
	ProcessorPublicKey crypto.PublicKey
	// OnCompleteInProgress is an optional callback invoked when CompleteCheckout
	// returns status "complete_in_progress" (for example, to reconcile a 3DS
	// Embedded Action challenge). It must return the finalized checkout.
	OnCompleteInProgress func(ctx context.Context, client transport.CommerceClient, checkout *schema.Checkout, merchantPubKey crypto.PublicKey) (*schema.Checkout, error)
}

// CompletedCheckoutResult holds the verified artifacts produced by
// [MerchantSession.CompleteAutonomousCheckout].
type CompletedCheckoutResult struct {
	MerchantAuth       *vdc.ParsedJWS
	CompleteRequest    *schema.CompleteCheckoutRequest
	InitialCheckout    *schema.Checkout
	CompletedCheckout  *schema.Checkout
	VerifiedReceipts   *ap2bridge.VerifiedReceipts
	CheckoutMandateRef string
	PaymentMandateRef  string
}

// IncompleteCheckoutError is returned by [MerchantSession.CompleteAutonomousCheckout]
// when the merchant returns a checkout whose status is not "completed" (for
// example, "complete_in_progress", "requires_escalation", "incomplete", or
// "canceled"). It wraps [ErrCheckoutNotCompleted] and preserves the initial and
// latest checkout payloads (including Status, ContinueURL, Actions, and
// Messages) together with bound mandate metadata for caller recovery.
type IncompleteCheckoutError struct {
	Status             string
	InitialCheckout    *schema.Checkout
	CompletedCheckout  *schema.Checkout
	MerchantAuth       *vdc.ParsedJWS
	CompleteRequest    *schema.CompleteCheckoutRequest
	CheckoutMandateRef string
	PaymentMandateRef  string
}

// Error implements the error interface.
func (e *IncompleteCheckoutError) Error() string {
	if e == nil {
		return ErrCheckoutNotCompleted.Error()
	}
	return fmt.Sprintf("%s: status=%q", ErrCheckoutNotCompleted.Error(), e.Status)
}

// Unwrap returns [ErrCheckoutNotCompleted] so callers can match via [errors.Is].
func (e *IncompleteCheckoutError) Unwrap() error {
	return ErrCheckoutNotCompleted
}

// CompleteAutonomousCheckout executes the full AP2 autonomous checkout
// completion flow: verifies ap2.merchant_authorization, delegates Closed
// Checkout and Payment mandates, submits CompleteCheckout, optionally handles
// complete_in_progress challenges, and verifies both signed AP2 receipts.
func (s *MerchantSession) CompleteAutonomousCheckout(
	ctx context.Context,
	checkout *schema.Checkout,
	in AutonomousCompletionInput,
) (*CompletedCheckoutResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	bound, err := s.BindMandates(ctx, checkout, in.MandateBindingInput)
	if err != nil {
		return nil, err
	}

	completed, err := s.commerce.CompleteCheckout(ctx, checkout.ID, bound.Request)
	if err != nil {
		return nil, fmt.Errorf("agent: CompleteCheckout: %w", err)
	}
	if completed == nil {
		return nil, ErrNilCheckout
	}
	initial := completed
	if completed.Status == "complete_in_progress" && in.OnCompleteInProgress != nil {
		completed, err = in.OnCompleteInProgress(ctx, s.commerce, completed, bound.MerchantPublicKey)
		if err != nil {
			return nil, err
		}
		if completed == nil {
			return nil, ErrNilCheckout
		}
	}
	if completed.Status != "completed" {
		return nil, &IncompleteCheckoutError{
			Status:             completed.Status,
			InitialCheckout:    initial,
			CompletedCheckout:  completed,
			MerchantAuth:       bound.MerchantAuth,
			CompleteRequest:    bound.Request,
			CheckoutMandateRef: bound.CheckoutMandateRef,
			PaymentMandateRef:  bound.PaymentMandateRef,
		}
	}

	verifiedReceipts, err := s.VerifyReceipts(completed, ReceiptVerifyInput{
		MerchantPublicKey:           bound.MerchantPublicKey,
		ProcessorPublicKey:          in.ProcessorPublicKey,
		ExpectedCheckoutMandateHash: bound.CheckoutMandateRef,
		ExpectedPaymentMandateHash:  bound.PaymentMandateRef,
	})
	if err != nil {
		return nil, err
	}

	return &CompletedCheckoutResult{
		MerchantAuth:       bound.MerchantAuth,
		CompleteRequest:    bound.Request,
		InitialCheckout:    initial,
		CompletedCheckout:  completed,
		VerifiedReceipts:   verifiedReceipts,
		CheckoutMandateRef: bound.CheckoutMandateRef,
		PaymentMandateRef:  bound.PaymentMandateRef,
	}, nil
}

func findTotalEntry(totals []schema.Total) (int64, bool) {
	for _, t := range totals {
		if t.Type == "total" {
			return t.Amount, true
		}
	}
	return 0, false
}

func extractReceiptBlock(chk *schema.Checkout) (*ap2bridge.AP2CheckoutBlock, error) {
	if chk == nil {
		return nil, ErrNilCheckout
	}
	var blocks []*ap2bridge.AP2CheckoutBlock
	if b, ok, err := ap2bridge.ExtractAP2Block(chk); err != nil {
		return nil, err
	} else if ok {
		blocks = append(blocks, b)
	}
	if chk.Order != nil {
		var ordBlock ap2bridge.AP2CheckoutBlock
		ok, err := schema.DecodeExtension(chk.Order.Extensions, ap2bridge.AP2BlockKey, &ordBlock)
		if err != nil {
			return nil, err
		}
		if ok {
			blocks = append(blocks, &ordBlock)
		}
	}
	if len(blocks) == 0 {
		return nil, ap2bridge.ErrMissingAP2Block
	}
	merged := *blocks[0]
	for _, b := range blocks[1:] {
		if merged.CheckoutReceipt != "" && b.CheckoutReceipt != "" && merged.CheckoutReceipt != b.CheckoutReceipt {
			return nil, fmt.Errorf("%w: checkout and order carry different checkout_receipt tokens", ap2bridge.ErrReceiptOrderMismatch)
		}
		if merged.PaymentReceipt != "" && b.PaymentReceipt != "" && merged.PaymentReceipt != b.PaymentReceipt {
			return nil, fmt.Errorf("%w: checkout and order carry different payment_receipt tokens", ap2bridge.ErrReceiptOrderMismatch)
		}
		merged.CheckoutReceipt = cmp.Or(merged.CheckoutReceipt, b.CheckoutReceipt)
		merged.PaymentReceipt = cmp.Or(merged.PaymentReceipt, b.PaymentReceipt)
		merged.CheckoutMandate = cmp.Or(merged.CheckoutMandate, b.CheckoutMandate)
		merged.PaymentMandate = cmp.Or(merged.PaymentMandate, b.PaymentMandate)
	}
	return &merged, nil
}

func resolveReceiptPublicKey(prof *discovery.Profile, tok string, processor bool) (crypto.PublicKey, error) {
	if prof == nil {
		return nil, ErrNilProfile
	}
	var wantKid, wantAlg string
	if hdrSeg, _, cutOK := strings.Cut(tok, "."); cutOK && hdrSeg != "" {
		if rawHdr, dErr := base64.RawURLEncoding.Strict().DecodeString(hdrSeg); dErr == nil {
			var hdr vdc.JWSHeader
			if json.Unmarshal(rawHdr, &hdr) == nil {
				wantKid = hdr.Kid
				wantAlg = hdr.Alg
			}
		}
	}
	var candidates []crypto.PublicKey
	for _, k := range prof.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		jwk, err := ap2bridge.SigningKeyToJWK(k)
		if err != nil {
			continue
		}
		pub, err := jwk.PublicKey()
		if err != nil {
			continue
		}
		if wantKid != "" {
			if k.Kid == wantKid {
				return pub, nil
			}
			continue
		}
		if jwk.Kty != "EC" && jwk.Kty != "OKP" {
			continue
		}
		keyAlg, err := jwk.Algorithm()
		if err != nil {
			continue
		}
		if wantAlg != "" && keyAlg != wantAlg {
			continue
		}
		candidates = append(candidates, pub)
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	if len(candidates) > 1 {
		for _, pub := range candidates {
			if _, err := vdc.VerifyJWS(pub, tok, vdc.JWSVerifyOptions{}); err == nil {
				return pub, nil
			}
		}
		return candidates[0], nil
	}
	role := "merchant"
	if processor {
		role = "processor"
	}
	return nil, fmt.Errorf("no %s signing key found in merchant profile (kid=%q)", role, wantKid)
}
