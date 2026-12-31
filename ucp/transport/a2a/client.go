package a2a

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	ap2a2a "ap2.abcubed3.dev/a2a"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const maxPaginationPages = 1000

// ClientOption configures an A2A JSON-RPC [Client].
type ClientOption func(*Client)

// WithHTTPClient injects a custom *http.Client (HTTP redirects remain blocked
// and SSRF dial controls still apply unless [WithAllowPrivateNetworks](true) is set).
func WithHTTPClient(client *http.Client) ClientOption {
	return func(c *Client) { c.cfg.HTTPClient = client }
}

// WithAllowPrivateNetworks permits loopback and private network targets for local testing.
func WithAllowPrivateNetworks(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowPrivateNetworks = allow }
}

// WithAllowInsecureLoopback permits plain HTTP targets strictly on localhost,
// 127.0.0.1, and [::1] for local development while keeping private networks blocked.
func WithAllowInsecureLoopback(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowInsecureLoopback = allow }
}

// WithNegotiatedVersion attaches a negotiated UCP version hint to outbound
// UCP-Agent headers, extension URIs, and transport telemetry events.
func WithNegotiatedVersion(version string) ClientOption {
	return func(c *Client) { c.cfg.NegotiatedVersion = strings.TrimSpace(version) }
}

// WithAgentProfileURL sets the UCP-Agent profile URL sent on outbound A2A requests.
func WithAgentProfileURL(profileURL string) ClientOption {
	return func(c *Client) { c.cfg.AgentProfileURL = strings.TrimSpace(profileURL) }
}

// WithExtensionURI overrides the UCP A2A extension URI sent in X-A2A-Extensions
// and DataPart metadata.
func WithExtensionURI(uri string) ClientOption {
	return func(c *Client) { c.extensionURI = strings.TrimSpace(uri) }
}

// WithSigningKey enables RFC 9421 ecdsa-p256-sha256 request signing on outbound A2A requests.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningKey = priv
		c.cfg.SigningSigner = nil
	}
}

// WithSigner enables RFC 9421 ecdsa-p256-sha256 request signing using a [crypto.Signer] (such as KMS or HSM).
func WithSigner(keyID string, signer crypto.Signer) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningSigner = signer
		c.cfg.SigningKey = nil
	}
}

// WithClock overrides the clock used for retry timing, request signatures, and telemetry.
func WithClock(clock func() time.Time) ClientOption {
	return func(c *Client) {
		if clock != nil {
			c.cfg.Clock = clock
		}
	}
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive client transport events.
func WithTelemetryHook(hook telemetry.Hook) ClientOption {
	return func(c *Client) { c.cfg.TelemetryHook = hook }
}

// WithLogger enables structured [log/slog] diagnostics on the A2A client via
// [telemetry.SlogHook]. When combined with [WithTelemetryHook], both hooks
// receive every event via [telemetry.MultiHook].
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) { c.cfg.Logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics on the A2A client.
// When no explicit logger is configured via [WithLogger], [slog.Default] is used.
func WithDebugLogging(enabled bool) ClientOption {
	return func(c *Client) { c.cfg.DebugLogging = enabled }
}

// WithRetryBackoffs overrides the transient 429/502/503/504 retry backoff schedule.
func WithRetryBackoffs(delays []time.Duration) ClientOption {
	return func(c *Client) {
		if delays != nil {
			c.cfg.RetryBackoffs = slices.Clone(delays)
		}
	}
}

// WithRequestTimeout sets the per-attempt timeout when ctx carries no deadline.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.cfg.RequestTimeout = d
		}
	}
}

// WithBearerToken attaches a static OAuth 2.0 Bearer access token sent in the
// Authorization header on outbound A2A HTTP requests.
func WithBearerToken(token string) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = identity.StaticTokenSource(token) }
}

// WithTokenSource configures a dynamic [identity.TokenSource] supplying OAuth 2.0
// Bearer access tokens for outbound A2A HTTP requests.
func WithTokenSource(ts identity.TokenSource) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = ts }
}

// WithProfileFetcher injects a [*discovery.Fetcher] used when resolving remote
// Agent Cards in [NewClientFromProfile] or [NewTransportAdapter].
func WithProfileFetcher(f *discovery.Fetcher) ClientOption {
	return func(c *Client) { c.fetcher = f }
}

// WithAgentCardCache injects a shared [*AgentCardCache] used when resolving
// remote Agent Cards in [NewClientFromProfile], [NewCommonClientFromProfile],
// and [NewAdapter].
func WithAgentCardCache(cache *AgentCardCache) ClientOption {
	return func(c *Client) { c.cardCache = cache }
}

// Client implements [transport.CommerceClient], [transport.AskClient],
// [transport.OrderClient], and [transport.FullCommerceClient] over the UCP
// 2026-08-25 A2A JSON-RPC transport binding.
type Client struct {
	endpoint     string
	extensionURI string
	card         *AgentCard
	fetcher      *discovery.Fetcher
	cardCache    *AgentCardCache
	cfg          transport.HTTPClientConfig
	nextID       atomic.Int64
}

var (
	_ transport.CommerceClient     = (*Client)(nil)
	_ transport.AskClient          = (*Client)(nil)
	_ transport.OrderClient        = (*Client)(nil)
	_ transport.FullCommerceClient = (*Client)(nil)
)

// NewClient constructs a UCP A2A JSON-RPC client bound to endpoint.
// Any configured signer is eagerly validated to be ECDSA P-256.
func NewClient(endpoint string, opts ...ClientOption) (*Client, error) {
	c := &Client{}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: c.cfg.AllowInsecureLoopback,
	}
	u, err := discovery.ValidateEndpointURLWithOptions(endpoint, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("a2a: invalid endpoint %q: %w", endpoint, err)
	}
	c.endpoint = u.String()
	if c.cfg.AgentProfileURL != "" {
		au, err := discovery.ValidateURLWithOptions(c.cfg.AgentProfileURL, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid agent profile URL %q: %w", c.cfg.AgentProfileURL, err)
		}
		c.cfg.AgentProfileURL = au.String()
	}
	if c.cfg.SigningSigner != nil {
		cached, err := signing.ValidateP256Signer(c.cfg.SigningSigner)
		if err != nil {
			return nil, fmt.Errorf("a2a: invalid signer: %w", err)
		}
		c.cfg.SigningSigner = cached
	}
	if c.cfg.SigningKey != nil {
		if _, err := signing.ValidateP256Signer(c.cfg.SigningKey); err != nil {
			return nil, fmt.Errorf("a2a: invalid signing key: %w", err)
		}
	}
	if c.extensionURI == "" {
		c.extensionURI = ExtensionURIForVersion(c.cfg.NegotiatedVersion)
	}
	c.cfg.ClassifyDecline = func(body []byte) (bool, string) {
		return classifyA2ADeclineJSON(body, urlOpts)
	}
	c.cfg.Normalize()
	return c, nil
}

// NewClientFromAgentCard validates card, checks for UCP extension support, and
// constructs a [*Client] bound to card's resolved JSON-RPC endpoint.
func NewClientFromAgentCard(card *AgentCard, opts ...ClientOption) (*Client, error) {
	probe := &Client{}
	for _, opt := range opts {
		if opt != nil {
			opt(probe)
		}
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: probe.cfg.AllowInsecureLoopback}
	if err := card.ValidateWithOptions(urlOpts); err != nil {
		return nil, err
	}
	ext, ok := card.SupportsUCPExtension(probe.cfg.NegotiatedVersion)
	if !ok {
		return nil, fmt.Errorf("%w: agent card %q does not advertise UCP extension", ErrMissingExtension, card.Name)
	}
	endpoint, err := card.ResolveEndpoint(urlOpts)
	if err != nil {
		return nil, err
	}
	effOpts := slices.Clone(opts)
	if probe.extensionURI == "" && ext.URI != "" {
		effOpts = append(effOpts, WithExtensionURI(ext.URI))
	}
	c, err := NewClient(endpoint, effOpts...)
	if err != nil {
		return nil, err
	}
	c.card = card.Clone()
	return c, nil
}

// NewClientFromProfile resolves the A2A transport binding for
// [transport.DefaultShoppingService] from profile, fetching the Agent Card when
// the binding endpoint points to an agent-card.json document.
func NewClientFromProfile(ctx context.Context, profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(ctx, profile, transport.DefaultShoppingService, false, opts...)
}

// NewCommonClientFromProfile resolves the A2A transport binding for
// [transport.DefaultCommonService] from profile, falling back to
// [transport.DefaultShoppingService] only when legacy profiles omit dev.ucp.common.
func NewCommonClientFromProfile(ctx context.Context, profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(ctx, profile, transport.DefaultCommonService, true, opts...)
}

func newClientFromProfileService(ctx context.Context, profile *discovery.Profile, service string, fallbackCommon bool, opts ...ClientOption) (*Client, error) {
	probe := &Client{}
	for _, opt := range opts {
		if opt != nil {
			opt(probe)
		}
	}
	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: probe.cfg.AllowInsecureLoopback,
	}
	var (
		bindings transport.ServiceBindings
		err      error
	)
	if fallbackCommon {
		bindings, err = transport.DiscoverCommonServiceBindingsWithOptions(profile, urlOpts)
	} else {
		bindings, err = transport.DiscoverServiceBindingsWithOptions(profile, service, urlOpts)
	}
	if err != nil {
		return nil, fmt.Errorf("a2a: discovering %s binding: %w", service, err)
	}
	binding, ok := bindings[transport.TransportA2A]
	if !ok || binding == nil || binding.Endpoint == "" {
		return nil, fmt.Errorf("%w: service %q has no a2a endpoint", transport.ErrUnsupportedTransport, service)
	}
	return bindA2AClient(ctx, binding, probe, opts)
}

func newAgentCardFetcher(probe *Client) *discovery.Fetcher {
	var fOpts []discovery.Option
	if probe.cfg.HTTPClient != nil {
		fOpts = append(fOpts, discovery.WithHTTPClient(probe.cfg.HTTPClient))
	}
	if probe.cfg.AllowPrivateNetworks {
		fOpts = append(fOpts, discovery.WithAllowPrivateNetworks(true))
	}
	if probe.cfg.AllowInsecureLoopback {
		fOpts = append(fOpts, discovery.WithAllowInsecureLoopback(true))
	}
	if probe.cfg.TelemetryHook != nil {
		fOpts = append(fOpts, discovery.WithTelemetryHook(probe.cfg.TelemetryHook))
	}
	if probe.cfg.Clock != nil {
		fOpts = append(fOpts, discovery.WithClock(probe.cfg.Clock))
	}
	return discovery.NewFetcher(fOpts...)
}

func bindA2AClient(ctx context.Context, binding *schema.ServiceBinding, probe *Client, opts []ClientOption) (*Client, error) {
	if binding == nil || strings.TrimSpace(binding.Endpoint) == "" {
		return nil, fmt.Errorf("%w: missing a2a binding endpoint", transport.ErrUnsupportedTransport)
	}
	effOpts := slices.Clone(opts)
	if probe.cfg.NegotiatedVersion == "" && binding.Version != "" {
		effOpts = append(effOpts, WithNegotiatedVersion(binding.Version))
	}
	if isAgentCardURL(binding.Endpoint) {
		fetcher := probe.fetcher
		if fetcher == nil {
			fetcher = newAgentCardFetcher(probe)
		}
		var (
			card *AgentCard
			err  error
		)
		if probe.cardCache != nil {
			card, err = probe.cardCache.Fetch(ctx, fetcher, binding.Endpoint)
		} else {
			card, err = FetchAgentCard(ctx, fetcher, binding.Endpoint)
		}
		if err != nil {
			return nil, fmt.Errorf("a2a: fetching agent card: %w", err)
		}
		return NewClientFromAgentCard(card, effOpts...)
	}
	return NewClient(binding.Endpoint, effOpts...)
}

// NewAdapter returns a concrete [transport.A2ATransportAdapter] that binds
// discovered UCP A2A service bindings (both Agent Card URLs and direct JSON-RPC
// endpoints) to [*Client] instances configured with opts.
//
// When [WithProfileFetcher] or [WithAgentCardCache] are not provided in opts,
// NewAdapter initializes one adapter-scoped [*discovery.Fetcher] and one
// adapter-scoped [*AgentCardCache] reused across all binds.
func NewAdapter(opts ...ClientOption) transport.A2ATransportAdapter {
	clonedOpts := slices.Clone(opts)
	baseProbe := &Client{}
	for _, opt := range clonedOpts {
		if opt != nil {
			opt(baseProbe)
		}
	}
	if baseProbe.fetcher == nil {
		clonedOpts = append(clonedOpts, WithProfileFetcher(newAgentCardFetcher(baseProbe)))
	}
	if baseProbe.cardCache == nil {
		var cacheOpts []AgentCardCacheOption
		if baseProbe.cfg.Clock != nil {
			cacheOpts = append(cacheOpts, WithAgentCardCacheClock(baseProbe.cfg.Clock))
		}
		clonedOpts = append(clonedOpts, WithAgentCardCache(NewAgentCardCache(cacheOpts...)))
	}
	return transport.A2ATransportAdapterFunc(func(ctx context.Context, _ string, binding *schema.ServiceBinding, _ *discovery.Profile) (transport.CommerceClient, error) {
		probe := &Client{}
		for _, opt := range clonedOpts {
			if opt != nil {
				opt(probe)
			}
		}
		return bindA2AClient(ctx, binding, probe, clonedOpts)
	})
}

// NewTransportAdapter is an alias for [NewAdapter] returning a concrete
// [transport.A2ATransportAdapter] ready for registration on a [transport.TransportRegistry].
func NewTransportAdapter(opts ...ClientOption) transport.A2ATransportAdapter {
	return NewAdapter(opts...)
}

// RegisterWithRegistry registers the concrete A2A transport adapter onto reg
// for service (empty string registers as the wildcard default for all services).
func RegisterWithRegistry(reg *transport.TransportRegistry, service string, opts ...ClientOption) error {
	if reg == nil {
		return fmt.Errorf("%w: nil transport registry", transport.ErrInvalidRequest)
	}
	return reg.RegisterA2A(service, NewAdapter(opts...))
}

// Endpoint returns the validated A2A JSON-RPC endpoint URL.
func (c *Client) Endpoint() string {
	if c == nil {
		return ""
	}
	return c.endpoint
}

// AgentCard returns a copy of the resolved [AgentCard] when constructed via
// [NewClientFromAgentCard] or [NewClientFromProfile], or nil otherwise.
func (c *Client) AgentCard() *AgentCard {
	if c == nil {
		return nil
	}
	return c.card.Clone()
}

func (c *Client) urlOpts() discovery.URLValidationOptions {
	return discovery.URLValidationOptions{AllowInsecureLoopback: c.cfg.AllowInsecureLoopback}
}

// SendMessage sends an explicit A2A message/send RPC and returns the resulting [*Task].
func (c *Client) SendMessage(ctx context.Context, params SendMessageParams) (*Task, error) {
	if c == nil {
		return nil, errors.New("a2a: nil client")
	}
	hasAP2 := false
	for _, p := range params.Message.Parts {
		if isAP2DataPart(p, "mandate_bundle") {
			hasAP2 = true
			break
		}
	}
	return c.callRPC(ctx, MethodMessageSend, MethodMessageSend, params, false, hasAP2)
}

// GetTask retrieves an A2A task by ID via tasks/get.
func (c *Client) GetTask(ctx context.Context, taskID string) (*Task, error) {
	if c == nil {
		return nil, errors.New("a2a: nil client")
	}
	if strings.TrimSpace(taskID) == "" {
		return nil, fmt.Errorf("%w: task id is required", transport.ErrInvalidRequest)
	}
	return c.callRPC(ctx, MethodTasksGet, MethodTasksGet, TaskQueryParams{ID: taskID}, false, false)
}

// CancelTask cancels an A2A task by ID via tasks/cancel.
func (c *Client) CancelTask(ctx context.Context, taskID string) (*Task, error) {
	if c == nil {
		return nil, errors.New("a2a: nil client")
	}
	if strings.TrimSpace(taskID) == "" {
		return nil, fmt.Errorf("%w: task id is required", transport.ErrInvalidRequest)
	}
	return c.callRPC(ctx, MethodTasksCancel, MethodTasksCancel, TaskQueryParams{ID: taskID}, true, false)
}

// SearchCatalogPage fetches a single page of catalog results over A2A.
func (c *Client) SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if c == nil {
		return nil, errors.New("a2a: nil client")
	}
	var curReq schema.CatalogSearchRequest
	if req != nil {
		curReq = *req
	}
	return callActionJSON[schema.CatalogSearchResponse](ctx, c, transport.OpSearchCatalog, "", &curReq, false)
}

// SearchCatalog iterates across paginated catalog results over A2A.
func (c *Client) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error] {
	return func(yield func(*schema.CatalogItem, error) bool) {
		var curReq schema.CatalogSearchRequest
		if req != nil {
			curReq = *req
		}
		seenCursors := make(map[string]struct{})
		if curReq.Cursor != "" {
			seenCursors[curReq.Cursor] = struct{}{}
		}
		for range maxPaginationPages {
			resp, err := c.SearchCatalogPage(ctx, &curReq)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range resp.Items {
				item := resp.Items[i]
				if !yield(&item, nil) {
					return
				}
			}
			if resp.NextCursor == "" {
				return
			}
			if _, seen := seenCursors[resp.NextCursor]; seen {
				return
			}
			seenCursors[resp.NextCursor] = struct{}{}
			curReq.Cursor = resp.NextCursor
		}
	}
}

// LookupCatalog invokes lookup_catalog over A2A.
func (c *Client) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.CatalogLookupResponse](ctx, c, transport.OpLookupCatalog, "", req, false)
}

// GetProduct invokes get_product over A2A.
func (c *Client) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	if req == nil || req.ID == "" {
		return nil, fmt.Errorf("%w: product id is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.CatalogItem](ctx, c, transport.OpGetProduct, req.ID, req, false)
}

// LookupCatalogItem invokes lookup_catalog_item over A2A.
func (c *Client) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: catalog item id is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.CatalogItem](ctx, c, transport.OpLookupCatalogItem, id, nil, false)
}

// SearchLocationsPage fetches a single page of location results over A2A.
func (c *Client) SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	if c == nil {
		return nil, errors.New("a2a: nil client")
	}
	var curReq schema.LocationSearchRequest
	if req != nil {
		curReq = *req
	}
	return callActionJSON[schema.LocationSearchResponse](ctx, c, transport.OpSearchLocations, "", &curReq, false)
}

// SearchLocations iterates across paginated location results over A2A.
func (c *Client) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	return func(yield func(*schema.Location, error) bool) {
		var curReq schema.LocationSearchRequest
		if req != nil {
			curReq = *req
		}
		seenCursors := make(map[string]struct{})
		if curReq.Cursor != "" {
			seenCursors[curReq.Cursor] = struct{}{}
		}
		for range maxPaginationPages {
			resp, err := c.SearchLocationsPage(ctx, &curReq)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range resp.Locations {
				loc := resp.Locations[i]
				if !yield(&loc, nil) {
					return
				}
			}
			if resp.NextCursor == "" {
				return
			}
			if _, seen := seenCursors[resp.NextCursor]; seen {
				return
			}
			seenCursors[resp.NextCursor] = struct{}{}
			curReq.Cursor = resp.NextCursor
		}
	}
}

// LookupLocation invokes lookup_location over A2A.
func (c *Client) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: location id is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Location](ctx, c, transport.OpLookupLocation, id, nil, false)
}

// LookupLocations invokes lookup_locations over A2A.
func (c *Client) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: location lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.LocationLookupResponse](ctx, c, transport.OpLookupLocations, "", req, false)
}

// Ask invokes read-only dev.ucp.common.ask over A2A.
func (c *Client) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: ask request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.AskResponse](ctx, c, transport.OpAsk, "", req, false)
}

// CreateCart invokes create_cart over A2A.
func (c *Client) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpCreateCart, "", req, true)
}

// GetCart invokes get_cart over A2A.
func (c *Client) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpGetCart, id, nil, false)
}

// UpdateCart invokes update_cart over A2A.
func (c *Client) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: cart id and request are required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpUpdateCart, id, req, true)
}

// CancelCart invokes cancel_cart over A2A.
func (c *Client) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpCancelCart, id, nil, true)
}

// CreateCheckout invokes create_checkout over A2A.
func (c *Client) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create checkout request is required", transport.ErrInvalidRequest)
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpCreateCheckout, "", req, true, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// GetCheckout invokes get_checkout over A2A.
func (c *Client) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpGetCheckout, id, nil, false, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// UpdateCheckout invokes update_checkout over A2A.
func (c *Client) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: checkout id and request are required", transport.ErrInvalidRequest)
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpUpdateCheckout, id, req, true, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// CompleteCheckout invokes complete_checkout over A2A. If req carries an AP2
// mandate extension block, an accompanying AP2 v0.2 MandateBundle DataPart is
// automatically attached alongside the UCP DataPart.
func (c *Client) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	var ap2Part *Part
	if bundle, ok, err := extractMandateBundleFromCompleteRequest(req); err != nil {
		return nil, fmt.Errorf("%w: extracting AP2 mandate bundle: %w", transport.ErrInvalidRequest, err)
	} else if ok && bundle != nil {
		p, err := EmbedAP2MandateBundle(*bundle)
		if err != nil {
			return nil, fmt.Errorf("%w: embedding AP2 mandate bundle: %w", transport.ErrInvalidRequest, err)
		}
		ap2Part = &p
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpCompleteCheckout, id, req, true, ap2Part)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// CompleteCheckoutWithMandates invokes complete_checkout over A2A carrying an
// explicit AP2 v0.2 [ap2a2a.MandateBundle] DataPart alongside req, returning
// both the decoded [*schema.Checkout] and the raw A2A [*Task] (including any
// embedded AP2 receipt DataParts).
func (c *Client) CompleteCheckoutWithMandates(
	ctx context.Context,
	id string,
	req *schema.CompleteCheckoutRequest,
	bundle ap2a2a.MandateBundle,
) (*schema.Checkout, *Task, error) {
	if id == "" {
		return nil, nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	ap2Part, err := EmbedAP2MandateBundle(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: embedding AP2 mandate bundle: %w", transport.ErrInvalidRequest, err)
	}
	raw, task, err := c.callActionRaw(ctx, transport.OpCompleteCheckout, id, req, true, &ap2Part)
	if err != nil {
		return nil, task, err
	}
	chk, err := transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
	return chk, task, err
}

// CancelCheckout invokes cancel_checkout over A2A.
func (c *Client) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpCancelCheckout, id, nil, true, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// GetOrder invokes get_order over A2A.
func (c *Client) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Order](ctx, c, transport.OpGetOrder, id, nil, false)
}

// UpdateOrder invokes update_order over A2A.
func (c *Client) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: order id and request are required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Order](ctx, c, transport.OpUpdateOrder, id, req, true)
}

// CancelOrder invokes cancel_order over A2A.
func (c *Client) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Order](ctx, c, transport.OpCancelOrder, id, nil, true)
}

func callActionJSON[T any](ctx context.Context, c *Client, op, resourceID string, payload any, mutating bool) (*T, error) {
	raw, _, err := c.callActionRaw(ctx, op, resourceID, payload, mutating, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeJSONOrRecoverableWithOptions[T](raw, c.urlOpts())
}

func (c *Client) callActionRaw(ctx context.Context, op, resourceID string, payload any, mutating bool, extraPart *Part) ([]byte, *Task, error) {
	if c == nil {
		return nil, nil, errors.New("a2a: nil client")
	}
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: marshaling %s payload: %w", transport.ErrInvalidRequest, op, err)
		}
		rawPayload = b
	}

	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if mutating && idemKey == "" {
		var err error
		idemKey, err = transport.GenerateIdempotencyKey()
		if err != nil {
			return nil, nil, err
		}
	}

	var meta *RequestMetaData
	if resourceID != "" || idemKey != "" || c.cfg.AgentProfileURL != "" {
		meta = &RequestMetaData{
			ID:             resourceID,
			IdempotencyKey: idemKey,
		}
		if c.cfg.AgentProfileURL != "" {
			meta.UCPAgent = &RequestMetaAgent{
				Profile: c.cfg.AgentProfileURL,
				Version: c.cfg.NegotiatedVersion,
			}
		}
	}

	actionPart, err := EncodeUCPActionPart(op, resourceID, rawPayload, meta, c.extensionURI)
	if err != nil {
		return nil, nil, err
	}
	parts := []Part{actionPart}
	hasAP2 := false
	if extraPart != nil {
		parts = append(parts, *extraPart)
		hasAP2 = isAP2DataPart(*extraPart, "mandate_bundle")
	}

	msg := Message{
		Kind:      EntityKindMessage,
		Role:      RoleUser,
		MessageID: "msg_" + strconv.FormatInt(c.nextID.Add(1), 10),
		Parts:     parts,
	}
	if isCheckoutOp(op) && resourceID != "" {
		msg.TaskID = taskIDForCheckout(resourceID)
		msg.ContextID = resourceID
	}

	params := SendMessageParams{
		ID:      msg.TaskID,
		Message: msg,
	}
	if idemKey != "" {
		ctx = transport.WithIdempotencyKey(ctx, idemKey)
	}

	task, err := c.callRPC(ctx, op, MethodMessageSend, params, mutating, hasAP2)
	if err != nil {
		return nil, nil, err
	}

	_, respKey := DataKeyForOperation(op)
	rawBody, isRecoverable, receipts, err := extractTaskPayload(task, respKey)
	if err != nil {
		return nil, task, err
	}

	if !isRecoverable && receipts != nil && isCheckoutOp(op) {
		if existing, ok, bErr := ap2bridge.ExtractAP2BlockFromJSON(rawBody); bErr == nil {
			if ok && existing != nil {
				if receipts.CheckoutReceipt != "" && existing.CheckoutReceipt != "" && existing.CheckoutReceipt != receipts.CheckoutReceipt {
					return nil, task, fmt.Errorf("%w: conflicting checkout_receipt between payload and A2A receipt_bundle", transport.ErrInvalidResponse)
				}
				if receipts.PaymentReceipt != "" && existing.PaymentReceipt != "" && existing.PaymentReceipt != receipts.PaymentReceipt {
					return nil, task, fmt.Errorf("%w: conflicting payment_receipt between payload and A2A receipt_bundle", transport.ErrInvalidResponse)
				}
			}
			needsAttach := !ok || existing == nil ||
				(receipts.CheckoutReceipt != "" && existing.CheckoutReceipt == "") ||
				(receipts.PaymentReceipt != "" && existing.PaymentReceipt == "")
			if needsAttach {
				if attached, aErr := ap2bridge.AttachReceiptsRaw(rawBody, receipts.CheckoutReceipt, receipts.PaymentReceipt); aErr == nil {
					rawBody = attached
				}
			}
		}
	}
	return rawBody, task, nil
}

func (c *Client) callRPC(ctx context.Context, op, method string, params any, mutating, includeAP2Ext bool) (*Task, error) {
	if c == nil {
		return nil, errors.New("a2a: nil client")
	}
	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if mutating && idemKey == "" {
		var err error
		idemKey, err = transport.GenerateIdempotencyKey()
		if err != nil {
			return nil, err
		}
	}

	reqID := json.RawMessage(strconv.FormatInt(c.nextID.Add(1), 10))
	extHeader := c.extensionURI
	if includeAP2Ext {
		extHeader = extHeader + ", " + AP2ExtensionURI
	}

	status, respHeader, respBody, err := transport.DoHTTPWithRetry(
		ctx,
		&c.cfg,
		transport.TransportA2A,
		op,
		func(reqCtx context.Context) (*http.Request, error) {
			p := params
			if smp, ok := p.(SendMessageParams); ok {
				meta := make(map[string]any, len(smp.Message.Metadata)+2)
				for k, v := range smp.Message.Metadata {
					meta[k] = v
				}
				telemetry.InjectMeta(reqCtx, c.cfg.TelemetryHook, meta)
				if len(meta) > 0 {
					smp.Message.Metadata = meta
				}
				p = smp
			}
			rawParams, mErr := json.Marshal(p)
			if mErr != nil {
				return nil, fmt.Errorf("%w: marshaling %s params: %w", transport.ErrInvalidRequest, method, mErr)
			}
			rpcReq := RPCRequest{
				JSONRPC: JSONRPCVersion,
				ID:      reqID,
				Method:  method,
				Params:  rawParams,
			}
			wireBody, mErr := json.Marshal(rpcReq)
			if mErr != nil {
				return nil, fmt.Errorf("%w: marshaling JSON-RPC request: %w", transport.ErrInvalidRequest, mErr)
			}
			req, rErr := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(wireBody))
			if rErr != nil {
				return nil, fmt.Errorf("a2a: building request: %w", rErr)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			if extHeader != "" {
				req.Header.Set(HeaderA2AExtensions, extHeader)
			}
			if idemKey != "" {
				req.Header.Set("Idempotency-Key", idemKey)
			}
			return req, nil
		},
	)
	if err != nil {
		return nil, err
	}

	var rpcResp RPCResponse
	if uErr := json.Unmarshal(respBody, &rpcResp); uErr != nil {
		if status < 200 || status >= 300 {
			return nil, transport.DecodeHTTPErrorWithHeader(status, respHeader, respBody)
		}
		return nil, fmt.Errorf("%w: decoding A2A JSON-RPC response: %w", transport.ErrInvalidResponse, uErr)
	}
	if rpcResp.Error != nil {
		return nil, normalizeRPCError(rpcResp.Error, status, respHeader)
	}
	if status < 200 || status >= 300 {
		return nil, transport.DecodeHTTPErrorWithHeader(status, respHeader, respBody)
	}
	if len(bytes.TrimSpace(rpcResp.Result)) == 0 {
		return nil, fmt.Errorf("%w: empty A2A JSON-RPC result", transport.ErrInvalidResponse)
	}
	var task Task
	if err := json.Unmarshal(rpcResp.Result, &task); err != nil {
		return nil, fmt.Errorf("%w: decoding A2A task: %w", transport.ErrInvalidResponse, err)
	}
	return &task, nil
}

func normalizeRPCError(rpcErr *RPCError, httpStatus int, header http.Header) error {
	if rpcErr == nil {
		return nil
	}
	cp := *rpcErr
	cp.Message = transport.SanitizeMessage(rpcErr.Message)
	if header != nil {
		cp.RequestID = transport.SanitizeRequestID(header.Get(transport.HeaderRequestID))
	}
	switch rpcErr.Code {
	case CodeTaskNotFound:
		cp.cause = fmt.Errorf("%w: %w", ErrTaskNotFound, transport.ErrNotFound)
	case CodeAppNotFound:
		cp.cause = transport.ErrNotFound
	case CodeUnsupportedOperation:
		cp.cause = transport.ErrUnsupportedCapability
	case CodeAppSessionLock:
		if strings.Contains(strings.ToLower(cp.Message), "unknown") {
			cp.cause = transport.ErrAP2SessionStateUnknown
		} else {
			cp.cause = transport.ErrSessionLocked
		}
	case CodeAppConflict:
		if strings.Contains(strings.ToLower(cp.Message), "idempotency") {
			cp.cause = transport.ErrIdempotencyMismatch
		} else {
			cp.cause = transport.ErrConflict
		}
	case CodeAppUnauthorized:
		cp.cause = transport.ErrUnauthorized
	case CodeAppForbidden:
		cp.cause = transport.ErrForbidden
	case CodeAppCapacityExceeded:
		cp.cause = transport.ErrCapacityExceeded
	case CodeAppUnprocessable:
		cp.cause = transport.ErrUnprocessable
	case CodeInvalidParams, CodeInvalidRequest, CodeParseError, CodeAppBadRequest:
		cp.cause = transport.ErrInvalidRequest
	default:
		if httpStatus >= 400 {
			cp.cause = transport.DecodeHTTPErrorWithHeader(httpStatus, header, nil)
		}
	}
	return &cp
}

func classifyA2ADeclineJSON(body []byte, opts discovery.URLValidationOptions) (bool, string) {
	if !bytes.Contains(body, []byte(DataKeyError)) {
		return false, ""
	}
	var rpcResp RPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return false, ""
	}
	var task Task
	if err := json.Unmarshal(rpcResp.Result, &task); err != nil {
		return false, ""
	}
	raw, isRec, _, err := extractTaskPayload(&task, "")
	if err != nil || !isRec || len(raw) == 0 {
		return false, ""
	}
	if rec, ok, recErr := transport.TryDecodeRecoverableErrorWithOptions(raw, opts); ok && recErr == nil && rec != nil {
		return true, rec.Code
	}
	return false, ""
}
