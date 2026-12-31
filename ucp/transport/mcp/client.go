package mcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const maxPaginationPages = 1000

type opNameContextKey struct{}

// ClientOption configures an MCP Streamable HTTP [Client].
type ClientOption func(*Client)

// WithHTTPClient injects a custom *http.Client (HTTP redirects remain blocked).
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
// UCP-Agent headers and transport telemetry events.
func WithNegotiatedVersion(version string) ClientOption {
	return func(c *Client) { c.cfg.NegotiatedVersion = version }
}

// WithAgentProfileURL sets the agent profile URL sent in
// params.arguments.meta["ucp-agent"].profile (and the UCP-Agent HTTP header
// for RFC 9421 request signing).
func WithAgentProfileURL(profileURL string) ClientOption {
	return func(c *Client) { c.cfg.AgentProfileURL = profileURL }
}

// WithSigningKey enables RFC 9421 ecdsa-p256-sha256 request signing on outbound requests.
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

// WithLogger enables structured [log/slog] diagnostics on the MCP client via
// [telemetry.SlogHook]. When combined with [WithTelemetryHook], both hooks
// receive every event via [telemetry.MultiHook].
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) { c.cfg.Logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics on the MCP client.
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

// WithEnableStandaloneSSE enables the optional background GET SSE stream on
// the underlying StreamableClientTransport for server-initiated notifications
// (disabled by default for request-response ergonomics and deterministic tests).
func WithEnableStandaloneSSE(enabled bool) ClientOption {
	return func(c *Client) { c.enableStandaloneSSE = enabled }
}

// WithBearerToken attaches a static OAuth 2.0 Bearer access token sent in the
// Authorization header on outbound MCP HTTP requests (never logged or emitted in telemetry).
func WithBearerToken(token string) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = identity.StaticTokenSource(token) }
}

// WithTokenSource configures a dynamic [identity.TokenSource] supplying OAuth 2.0
// Bearer access tokens for outbound MCP HTTP requests.
func WithTokenSource(ts identity.TokenSource) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = ts }
}

type initCall struct {
	done chan struct{}
	res  *InitializeResult
	err  error
}

// Client implements [transport.CommerceClient] over MCP 2025-06-18 Streamable
// HTTP JSON-RPC 2.0 using github.com/modelcontextprotocol/go-sdk/mcp.
type Client struct {
	endpoint            string
	cfg                 transport.HTTPClientConfig
	sdkHTTPClient       *http.Client
	sdkClient           *sdkmcp.Client
	enableStandaloneSSE bool

	session atomic.Pointer[sdkmcp.ClientSession]

	initMu       sync.Mutex
	inflightInit *initCall
}

var (
	_ transport.CommerceClient     = (*Client)(nil)
	_ transport.AskClient          = (*Client)(nil)
	_ transport.OrderClient        = (*Client)(nil)
	_ transport.FullCommerceClient = (*Client)(nil)
)

// NewClient constructs a UCP MCP Streamable HTTP client bound to endpoint.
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
		return nil, fmt.Errorf("mcp: invalid endpoint %q: %w", endpoint, err)
	}
	c.endpoint = u.String()
	if c.cfg.AgentProfileURL != "" {
		au, err := discovery.ValidateURLWithOptions(c.cfg.AgentProfileURL, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("mcp: invalid agent profile URL %q: %w", c.cfg.AgentProfileURL, err)
		}
		c.cfg.AgentProfileURL = au.String()
	}
	if c.cfg.SigningSigner != nil {
		cached, err := signing.ValidateP256Signer(c.cfg.SigningSigner)
		if err != nil {
			return nil, fmt.Errorf("mcp: invalid signer: %w", err)
		}
		c.cfg.SigningSigner = cached
	}
	if c.cfg.SigningKey != nil {
		if _, err := signing.ValidateP256Signer(c.cfg.SigningKey); err != nil {
			return nil, fmt.Errorf("mcp: invalid signing key: %w", err)
		}
	}
	c.cfg.Normalize()

	baseClient := c.cfg.HTTPClient
	rt := &ucpMCPRoundTripper{
		cfg:  &c.cfg,
		base: baseClient,
	}
	c.sdkHTTPClient = &http.Client{
		Transport:     rt,
		CheckRedirect: baseClient.CheckRedirect,
	}
	c.sdkClient = sdkmcp.NewClient(defaultImplementation(), nil)
	return c, nil
}

// NewClientFromProfile resolves the MCP transport binding for
// [transport.DefaultShoppingService] from profile and constructs a [*Client].
func NewClientFromProfile(profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(profile, transport.DefaultShoppingService, false, opts...)
}

// NewCommonClientFromProfile resolves the MCP transport binding for
// [transport.DefaultCommonService] (for Location and Ask capabilities) from
// profile, falling back to [transport.DefaultShoppingService] only when legacy
// profiles omit dev.ucp.common.
func NewCommonClientFromProfile(profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(profile, transport.DefaultCommonService, true, opts...)
}

func newClientFromProfileService(profile *discovery.Profile, service string, fallbackCommon bool, opts ...ClientOption) (*Client, error) {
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
		return nil, fmt.Errorf("mcp: discovering %s binding: %w", service, err)
	}
	binding, ok := bindings[transport.TransportMCP]
	if !ok || binding == nil || binding.Endpoint == "" {
		return nil, fmt.Errorf("%w: service %q has no mcp endpoint", transport.ErrUnsupportedTransport, service)
	}
	return NewClient(binding.Endpoint, opts...)
}

// Close closes the active MCP client session (sending DELETE when stateful).
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	sess := c.session.Swap(nil)
	if sess == nil {
		return nil
	}
	return sess.Close()
}

// SessionID returns the active Mcp-Session-Id negotiated with the server.
func (c *Client) SessionID() string {
	if sess := c.session.Load(); sess != nil {
		return sess.ID()
	}
	return ""
}

// Initialize performs the MCP 2025-06-18 initialize handshake and stores the
// active SDK client session.
func (c *Client) Initialize(ctx context.Context) (*InitializeResult, error) {
	return c.doInitialize(ctx, true)
}

func (c *Client) ensureSession(ctx context.Context) (*sdkmcp.ClientSession, error) {
	if sess := c.session.Load(); sess != nil {
		return sess, nil
	}
	if _, err := c.doInitialize(ctx, false); err != nil {
		return nil, err
	}
	sess := c.session.Load()
	if sess == nil {
		return nil, errors.New("mcp: session unavailable after initialize")
	}
	return sess, nil
}

func (c *Client) doInitialize(ctx context.Context, force bool) (*InitializeResult, error) {
	c.initMu.Lock()
	if !force {
		if sess := c.session.Load(); sess != nil {
			c.initMu.Unlock()
			return convertInitResult(sess.InitializeResult()), nil
		}
	}
	if call := c.inflightInit; call != nil {
		c.initMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.done:
			return call.res, call.err
		}
	}
	if err := ctx.Err(); err != nil {
		c.initMu.Unlock()
		return nil, err
	}
	call := &initCall{done: make(chan struct{})}
	c.inflightInit = call
	c.initMu.Unlock()

	// Run the shared initialize handshake detached from the leader's cancellation
	// so a single caller aborting/timing out never poisons coalesced waiters.
	initCtx := context.WithoutCancel(ctx)
	var cancel context.CancelFunc
	if c.cfg.RequestTimeout > 0 {
		initCtx, cancel = context.WithTimeout(initCtx, c.cfg.RequestTimeout)
	}
	go func() {
		if cancel != nil {
			defer cancel()
		}
		defer func() {
			c.initMu.Lock()
			if c.inflightInit == call {
				c.inflightInit = nil
			}
			c.initMu.Unlock()
			close(call.done)
		}()
		call.res, call.err = c.performInitialize(initCtx)
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-call.done:
		return call.res, call.err
	}
}

func (c *Client) performInitialize(ctx context.Context) (*InitializeResult, error) {
	tr := &sdkmcp.StreamableClientTransport{
		Endpoint:             c.endpoint,
		HTTPClient:           c.sdkHTTPClient,
		MaxRetries:           -1,
		DisableStandaloneSSE: !c.enableStandaloneSSE,
	}
	sess, err := c.sdkClient.Connect(ctx, tr, nil)
	if err != nil {
		return nil, c.normalizeSDKError(nil, err)
	}
	prev := c.session.Swap(sess)
	if prev != nil {
		_ = prev.Close()
	}
	return convertInitResult(sess.InitializeResult()), nil
}

// ListTools calls tools/list and returns the server's advertised MCP tools.
func (c *Client) ListTools(ctx context.Context) ([]ToolDefinition, error) {
	sess, err := c.ensureSession(ctx)
	if err != nil {
		return nil, err
	}
	callCtx := context.WithValue(ctx, opNameContextKey{}, MethodToolsList)
	res, err := sess.ListTools(callCtx, nil)
	if err != nil {
		return nil, c.normalizeSDKError(sess, err)
	}
	out := make([]ToolDefinition, 0, len(res.Tools))
	for _, t := range res.Tools {
		if t == nil {
			continue
		}
		var rawSchema json.RawMessage
		if t.InputSchema != nil {
			if b, ok := t.InputSchema.(json.RawMessage); ok {
				rawSchema = b
			} else if encoded, mErr := json.Marshal(t.InputSchema); mErr == nil {
				rawSchema = encoded
			}
		}
		out = append(out, ToolDefinition{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: rawSchema,
		})
	}
	return out, nil
}

// SearchCatalogPage fetches a single page of catalog results via the search_catalog tool.
func (c *Client) SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if c == nil {
		return nil, errors.New("mcp: nil client")
	}
	var curReq schema.CatalogSearchRequest
	if req != nil {
		curReq = *req
	}
	return callToolJSON[schema.CatalogSearchResponse](ctx, c, ToolSearchCatalog, &curReq, false)
}

// SearchCatalog iterates across paginated results via the search_catalog tool.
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

// LookupCatalog invokes the lookup_catalog batch lookup tool.
func (c *Client) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callToolJSON[schema.CatalogLookupResponse](ctx, c, ToolLookupCatalog, req, false)
}

// GetProduct invokes the get_product detail tool.
func (c *Client) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	if req == nil || req.ID == "" {
		return nil, fmt.Errorf("%w: product id is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callToolJSON[schema.CatalogItem](ctx, c, ToolGetProduct, req, false)
}

// LookupCatalogItem invokes the lookup_catalog_item tool.
func (c *Client) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: catalog item id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.CatalogItem](ctx, c, ToolLookupCatalogItem, map[string]string{"id": id}, false)
}

// SearchLocationsPage fetches a single page of location results via the search_locations tool.
func (c *Client) SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	if c == nil {
		return nil, errors.New("mcp: nil client")
	}
	var curReq schema.LocationSearchRequest
	if req != nil {
		curReq = *req
	}
	return callToolJSON[schema.LocationSearchResponse](ctx, c, ToolSearchLocations, &curReq, false)
}

// SearchLocations iterates across paginated results via the search_locations tool.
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

// LookupLocation invokes the lookup_location tool.
func (c *Client) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: location id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Location](ctx, c, ToolLookupLocation, map[string]string{"id": id}, false)
}

// LookupLocations invokes the lookup_locations batch tool.
func (c *Client) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: location lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callToolJSON[schema.LocationLookupResponse](ctx, c, ToolLookupLocations, req, false)
}

// Ask invokes the read-only ask tool (dev.ucp.common.ask).
func (c *Client) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: ask request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callToolJSON[schema.AskResponse](ctx, c, ToolAsk, req, false)
}

// CreateCart invokes the create_cart tool.
func (c *Client) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Cart](ctx, c, ToolCreateCart, req, true)
}

// GetCart invokes the get_cart tool.
func (c *Client) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Cart](ctx, c, ToolGetCart, map[string]string{"id": id}, false)
}

// UpdateCart invokes the update_cart tool.
func (c *Client) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: cart id and request are required", transport.ErrInvalidRequest)
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	return callToolJSON[schema.Cart](ctx, c, ToolUpdateCart, args, true)
}

// CancelCart invokes the cancel_cart tool.
func (c *Client) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Cart](ctx, c, ToolCancelCart, map[string]string{"id": id}, true)
}

func (c *Client) urlOpts() discovery.URLValidationOptions {
	return discovery.URLValidationOptions{AllowInsecureLoopback: c.cfg.AllowInsecureLoopback}
}

// CreateCheckout invokes the create_checkout tool.
func (c *Client) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create checkout request is required", transport.ErrInvalidRequest)
	}
	return c.callToolCheckout(ctx, ToolCreateCheckout, req, true)
}

// GetCheckout invokes the get_checkout tool.
func (c *Client) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	return c.callToolCheckout(ctx, ToolGetCheckout, map[string]string{"id": id}, false)
}

// UpdateCheckout invokes the update_checkout tool.
func (c *Client) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: checkout id and request are required", transport.ErrInvalidRequest)
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	return c.callToolCheckout(ctx, ToolUpdateCheckout, args, true)
}

// CompleteCheckout invokes the complete_checkout tool.
func (c *Client) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	return c.callToolCheckout(ctx, ToolCompleteCheckout, args, true)
}

// CancelCheckout invokes the cancel_checkout tool.
func (c *Client) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	return c.callToolCheckout(ctx, ToolCancelCheckout, map[string]string{"id": id}, true)
}

// GetOrder invokes the get_order tool.
func (c *Client) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Order](ctx, c, ToolGetOrder, map[string]string{"id": id}, false)
}

// UpdateOrder invokes the update_order tool.
func (c *Client) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: order id and request are required", transport.ErrInvalidRequest)
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	return callToolJSON[schema.Order](ctx, c, ToolUpdateOrder, args, true)
}

// CancelOrder invokes the cancel_order tool.
func (c *Client) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: order id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Order](ctx, c, ToolCancelOrder, map[string]string{"id": id}, true)
}

func (c *Client) callToolCheckout(ctx context.Context, toolName string, args any, mutating bool) (*schema.Checkout, error) {
	return callToolDecode[schema.Checkout](ctx, c, toolName, args, mutating, transport.DecodeCheckoutSinglePassWithOptions)
}

func callToolJSON[T any](ctx context.Context, c *Client, toolName string, args any, mutating bool) (*T, error) {
	return callToolDecode[T](ctx, c, toolName, args, mutating, transport.DecodeSinglePassWithOptions[T])
}

type transportSpanStateKey struct{}

type transportSpanState struct {
	mu                 sync.Mutex
	statusCode         int
	recoverableDecline bool
	declineCode        string
	identityLinked     bool
	authOutcome        string
	err                error
	rawBody            []byte
	contentType        string
	structuredContent  []byte
}

func (s *transportSpanState) record(status int, decl bool, declCode string, identityLinked bool, authOutcome string, err error) {
	s.mu.Lock()
	if status != 0 {
		s.statusCode = status
	}
	if decl {
		s.recoverableDecline = true
		s.declineCode = declCode
	}
	if identityLinked {
		s.identityLinked = true
	}
	if authOutcome != "" {
		s.authOutcome = authOutcome
	}
	if err != nil {
		s.err = err
	}
	s.mu.Unlock()
}

func (s *transportSpanState) recordRawResponse(contentType string, body []byte) {
	s.mu.Lock()
	s.contentType = contentType
	s.rawBody = body
	s.mu.Unlock()
}

func (s *transportSpanState) rawResponse() (string, []byte) {
	s.mu.Lock()
	ct, body := s.contentType, s.rawBody
	s.mu.Unlock()
	return ct, body
}

func (s *transportSpanState) recordStructuredContent(raw []byte) {
	s.mu.Lock()
	s.structuredContent = raw
	s.mu.Unlock()
}

func (s *transportSpanState) rawStructuredContent() []byte {
	s.mu.Lock()
	raw := s.structuredContent
	s.mu.Unlock()
	return raw
}

func callToolDecode[T any](
	ctx context.Context,
	c *Client,
	toolName string,
	args any,
	mutating bool,
	decode func(raw []byte, opts discovery.URLValidationOptions) (*T, *transport.RecoverableError, error),
) (*T, error) {
	if c == nil {
		return nil, errors.New("mcp: nil client")
	}
	sess, err := c.ensureSession(ctx)
	if err != nil {
		return nil, err
	}

	rawArgs, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling %s arguments: %w", transport.ErrInvalidRequest, toolName, err)
	}

	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if mutating && idemKey == "" {
		idemKey, err = transport.GenerateIdempotencyKey()
		if err != nil {
			return nil, err
		}
	}

	start := c.cfg.Clock()
	reqID := transport.ResolveOrGenerateRequestID(ctx, nil)
	if reqID != "" {
		ctx = transport.ContextWithRequestID(ctx, reqID)
	}
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, c.cfg.TelemetryHook, "client", string(transport.TransportMCP), toolName)
	spanState := &transportSpanState{}
	defer func() {
		spanState.mu.Lock()
		ev := telemetry.TransportEvent{
			Role:               "client",
			Transport:          string(transport.TransportMCP),
			Operation:          toolName,
			SpecVersion:        c.cfg.NegotiatedVersion,
			RequestID:          reqID,
			StatusCode:         spanState.statusCode,
			RecoverableDecline: spanState.recoverableDecline,
			DeclineCode:        spanState.declineCode,
			IdentityLinked:     spanState.identityLinked,
			AuthOutcome:        spanState.authOutcome,
			Duration:           c.cfg.Clock().Sub(start),
			Err:                spanState.err,
		}
		spanState.mu.Unlock()
		endSpan(ev)
	}()

	var argsMeta *ArgumentsMeta
	if c.cfg.AgentProfileURL != "" || idemKey != "" {
		argsMeta = &ArgumentsMeta{
			IdempotencyKey: idemKey,
		}
		if c.cfg.AgentProfileURL != "" {
			argsMeta.UCPAgent = &ArgumentsMetaAgent{
				Profile: c.cfg.AgentProfileURL,
				Version: c.cfg.NegotiatedVersion,
			}
		}
	}
	if argsMeta != nil {
		rawArgs, err = InjectArgumentsMeta(rawArgs, argsMeta)
		if err != nil {
			spanState.record(0, false, "", false, "", err)
			return nil, err
		}
	}

	meta := sdkmcp.Meta{}
	telemetry.InjectMeta(spanCtx, c.cfg.TelemetryHook, meta)
	if len(meta) == 0 {
		meta = nil
	}

	callCtx := context.WithValue(spanCtx, opNameContextKey{}, toolName)
	callCtx = context.WithValue(callCtx, transportSpanStateKey{}, spanState)
	callRes, err := sess.CallTool(callCtx, &sdkmcp.CallToolParams{
		Name:      toolName,
		Arguments: json.RawMessage(rawArgs),
		Meta:      meta,
	})
	if err != nil {
		normErr := c.normalizeSDKError(sess, err)
		spanState.record(0, false, "", false, "", normErr)
		return nil, normErr
	}

	contentType, rawBody := spanState.rawResponse()
	payload := extractSDKToolPayloadWithRaw(callRes, rawBody, contentType, spanState.rawStructuredContent())
	if callRes.IsError {
		if rec, ok, recErr := transport.TryDecodeRecoverableErrorWithOptions(payload, c.urlOpts()); ok {
			if recErr != nil {
				spanState.record(0, false, "", false, "", recErr)
				return nil, recErr
			}
			spanState.record(http.StatusOK, true, rec.Code, false, "", nil)
			return nil, rec
		}
		stErr := transport.NewStatusError(http.StatusBadRequest, "mcp_tool_error", string(payload), transport.ErrInvalidRequest)
		spanState.record(http.StatusBadRequest, false, "", false, "", stErr)
		return nil, stErr
	}

	out, rec, decErr := decode(payload, c.urlOpts())
	if decErr != nil {
		spanState.record(0, false, "", false, "", decErr)
		return nil, decErr
	}
	if rec != nil {
		spanState.record(0, true, rec.Code, false, "", nil)
		return nil, rec
	}
	return out, nil
}

func (c *Client) normalizeSDKError(sess *sdkmcp.ClientSession, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sdkmcp.ErrSessionMissing) {
		if sess != nil {
			c.session.CompareAndSwap(sess, nil)
		}
		return fmt.Errorf("%w: %w", transport.ErrNotFound, err)
	}
	var wireErr *jsonrpc.Error
	if errors.As(err, &wireErr) {
		return mapRPCErrorToTransportError(&RPCError{
			Code:    int(wireErr.Code),
			Message: wireErr.Message,
			Data:    wireErr.Data,
		})
	}
	return err
}

func convertInitResult(res *sdkmcp.InitializeResult) *InitializeResult {
	if res == nil {
		return &InitializeResult{}
	}
	out := &InitializeResult{
		ProtocolVersion: res.ProtocolVersion,
	}
	if res.Capabilities != nil && res.Capabilities.Tools != nil {
		out.Capabilities.Tools = &ToolsCapability{
			ListChanged: res.Capabilities.Tools.ListChanged,
		}
	}
	if res.ServerInfo != nil {
		out.ServerInfo = ImplementationInfo{
			Name:    res.ServerInfo.Name,
			Version: res.ServerInfo.Version,
		}
	}
	return out
}

func mapRPCErrorToTransportError(rpcErr *RPCError) error {
	if rpcErr == nil {
		return nil
	}
	var cause error
	status := http.StatusInternalServerError
	switch rpcErr.Code {
	case CodeAppNotFound:
		cause = transport.ErrNotFound
		status = http.StatusNotFound
	case CodeAppUnauthorized:
		cause = transport.ErrUnauthorized
		status = http.StatusUnauthorized
	case CodeAppForbidden:
		cause = transport.ErrForbidden
		status = http.StatusForbidden
	case CodeAppSessionLock:
		cause = transport.ErrSessionLocked
		status = http.StatusConflict
	case CodeAppCapacityExceeded:
		cause = transport.ErrCapacityExceeded
		status = http.StatusServiceUnavailable
	case CodeAppConflict:
		cause = transport.ErrConflict
		status = http.StatusConflict
	case CodeAppUnprocessable:
		cause = transport.ErrUnprocessable
		status = http.StatusUnprocessableEntity
	case CodeInvalidParams, CodeInvalidRequest, CodeParseError, CodeMethodNotFound, CodeAppBadRequest:
		cause = transport.ErrInvalidRequest
		status = http.StatusBadRequest
	}
	code := fmt.Sprintf("rpc_%d", rpcErr.Code)

	if data, ok := parseRPCErrorData(rpcErr.Data); ok {
		if data.HTTPStatus >= http.StatusBadRequest && data.HTTPStatus <= 599 && data.HTTPStatus != status {
			status = data.HTTPStatus
			cause = transport.SentinelForErrorCode(status, "")
		}
		if data.Code != "" {
			code = data.Code
			if sentinel := transport.SentinelForErrorCode(status, data.Code); sentinel != nil {
				cause = sentinel
			}
		}
	}
	return transport.NewStatusError(status, code, rpcErr.Message, cause)
}

func mergeIDArgs(id string, req any) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling arguments: %w", transport.ErrInvalidRequest, err)
	}
	obj := make(map[string]json.RawMessage)
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("%w: arguments must be JSON object: %w", transport.ErrInvalidRequest, err)
	}
	idJSON, _ := json.Marshal(id)
	obj["id"] = idJSON
	return obj, nil
}

// onRoundTripDeclineClassify is an internal test hook invoked when
// ucpMCPRoundTripper.RoundTrip runs classifyMCPDeclineResponseWithOptions (nil in production).
var onRoundTripDeclineClassify func()

// ucpMCPRoundTripper injects UCP-Agent, RFC 9421 signing, bounded retries with
// Retry-After/JitterFunc, redirect blocking, response size caps, and telemetry
// beneath github.com/modelcontextprotocol/go-sdk's StreamableClientTransport.
type ucpMCPRoundTripper struct {
	cfg  *transport.HTTPClientConfig
	base *http.Client
}

func (rt *ucpMCPRoundTripper) RoundTrip(origReq *http.Request) (*http.Response, error) {
	ctx := origReq.Context()
	start := rt.cfg.Clock()

	var reqBody []byte
	if origReq.Body != nil && origReq.Body != http.NoBody {
		var err error
		reqBody, err = io.ReadAll(origReq.Body)
		_ = origReq.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("mcp: reading outbound request body: %w", err)
		}
	}

	opName, _ := ctx.Value(opNameContextKey{}).(string)
	if opName == "" {
		opName = peekRPCMethod(reqBody, origReq.Method)
	}

	spanState, hasOuterSpan := ctx.Value(transportSpanStateKey{}).(*transportSpanState)
	reqID := transport.ResolveOrGenerateRequestID(ctx, origReq.Header)
	spanCtx := ctx
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transport.TransportMCP),
		Operation:   opName,
		SpecVersion: rt.cfg.NegotiatedVersion,
		RequestID:   reqID,
	}
	var endSpan func(telemetry.TransportEvent)
	if !hasOuterSpan {
		spanCtx, endSpan = telemetry.StartTransportCall(ctx, rt.cfg.TelemetryHook, "client", string(transport.TransportMCP), opName)
	}
	defer func() {
		if hasOuterSpan {
			spanState.record(ev.StatusCode, ev.RecoverableDecline, ev.DeclineCode, ev.IdentityLinked, ev.AuthOutcome, ev.Err)
		} else {
			ev.Duration = rt.cfg.Clock().Sub(start)
			endSpan(ev)
		}
	}()

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: rt.cfg.AllowInsecureLoopback}
	maxAttempts := 1 + len(rt.cfg.RetryBackoffs)
	var (
		lastResp *http.Response
		lastErr  error
	)

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := spanCtx.Err(); err != nil {
			ev.Err = err
			return nil, err
		}

		reqCtx := spanCtx
		var (
			cancelCause context.CancelCauseFunc
			headerTimer *time.Timer
			timedOut    atomic.Bool
		)
		if _, hasDeadline := spanCtx.Deadline(); !hasDeadline && rt.cfg.RequestTimeout > 0 {
			reqCtx, cancelCause = context.WithCancelCause(spanCtx)
			headerTimer = time.AfterFunc(rt.cfg.RequestTimeout, func() {
				timedOut.Store(true)
				cancelCause(context.DeadlineExceeded)
			})
		}
		cleanupAttempt := func() {
			if headerTimer != nil {
				headerTimer.Stop()
			}
			if cancelCause != nil {
				cancelCause(nil)
			}
		}
		mapTimeoutErr := func(err error) error {
			if err == nil || !timedOut.Load() || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			if spanCtx.Err() == nil {
				return context.DeadlineExceeded
			}
			return err
		}

		attemptReq := origReq.Clone(reqCtx)
		attemptReq.RequestURI = ""
		if attemptReq.Host == "" && attemptReq.URL != nil {
			attemptReq.Host = attemptReq.URL.Host
		}
		if reqID != "" {
			attemptReq.Header.Set(transport.HeaderRequestID, reqID)
		} else {
			attemptReq.Header.Del(transport.HeaderRequestID)
		}
		if len(reqBody) > 0 {
			attemptReq.Body = io.NopCloser(bytes.NewReader(reqBody))
			attemptReq.ContentLength = int64(len(reqBody))
		} else {
			attemptReq.Body = http.NoBody
			attemptReq.ContentLength = 0
		}

		if rt.cfg.AgentProfileURL != "" && attemptReq.Header.Get("UCP-Agent") == "" {
			hdr, err := signing.FormatUCPAgentWithOptions(rt.cfg.AgentProfileURL, rt.cfg.NegotiatedVersion, rt.cfg.AllowInsecureLoopback)
			if err != nil {
				cleanupAttempt()
				ev.Err = err
				return nil, err
			}
			attemptReq.Header.Set("UCP-Agent", hdr)
		}
		if attemptReq.Header.Get("Authorization") == "" {
			tok := identity.BearerTokenFromContext(spanCtx)
			if tok == "" && rt.cfg.TokenSource != nil {
				var tokErr error
				tok, tokErr = rt.cfg.TokenSource.AccessToken(reqCtx)
				if tokErr != nil {
					cleanupAttempt()
					tokErr = mapTimeoutErr(tokErr)
					safeErr := fmt.Errorf("%w: obtaining access token: %s", transport.ErrUnauthorized, transport.SanitizeMessage(tokErr.Error()))
					ev.AuthOutcome = telemetry.AuthOutcomeInvalidToken
					ev.Err = safeErr
					return nil, safeErr
				}
			}
			if tok != "" {
				attemptReq.Header.Set("Authorization", "Bearer "+tok)
				ev.IdentityLinked = true
			}
		} else if _, hasBearer, _ := identity.ExtractBearerToken(attemptReq.Header); hasBearer {
			ev.IdentityLinked = true
		}
		telemetry.InjectHTTP(reqCtx, rt.cfg.TelemetryHook, attemptReq.Header)
		if rt.cfg.SigningSigner != nil || rt.cfg.SigningKey != nil {
			// Clear any previous signature headers before re-signing on retries.
			attemptReq.Header.Del("Signature")
			attemptReq.Header.Del("Signature-Input")
			attemptReq.Header.Del("Content-Digest")
			if err := signing.SignRequest(attemptReq, signing.SignOptions{
				KeyID:      rt.cfg.SigningKeyID,
				PrivateKey: rt.cfg.SigningKey,
				Signer:     rt.cfg.SigningSigner,
				Clock:      rt.cfg.Clock,
			}); err != nil {
				cleanupAttempt()
				ev.Err = err
				return nil, err
			}
		}

		resp, err := rt.base.Do(attemptReq) // #nosec G107,G704 -- URL validated by discovery and dialer guarded by SSRFDialControl
		if err != nil {
			cleanupAttempt()
			err = mapTimeoutErr(err)
			ev.Err = err
			return nil, err
		}

		transport.RecordResponseMeta(ctx, resp.StatusCode, resp.Header)

		if resp.StatusCode >= 200 && resp.StatusCode < 300 && isEventStreamContentType(resp.Header.Get("Content-Type")) {
			if headerTimer != nil && !headerTimer.Stop() {
				_ = resp.Body.Close()
				if cancelCause != nil {
					cancelCause(nil)
				}
				ev.StatusCode = resp.StatusCode
				ev.Err = context.DeadlineExceeded
				return nil, context.DeadlineExceeded
			}
			ev.StatusCode = resp.StatusCode
			var cancel context.CancelFunc
			if cancelCause != nil {
				cancel = func() { cancelCause(nil) }
			}
			if attemptReq.Method == http.MethodGet || !hasOuterSpan || spanState == nil {
				if cancel != nil {
					resp.Body = &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancel}
				}
				return resp, nil
			}
			resp.Body = newSSEStructuredContentTapReadCloser(resp.Body, rt.cfg.MaxResponseBytes, spanState.recordStructuredContent, cancel)
			return resp, nil
		}

		respBody, readErr := transport.ReadLimitedWithHint(resp.Body, rt.cfg.MaxResponseBytes, resp.ContentLength)
		if int64(len(respBody)) <= rt.cfg.MaxResponseBytes {
			_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		}
		_ = resp.Body.Close()
		cleanupAttempt()
		if readErr != nil {
			readErr = mapTimeoutErr(readErr)
			ev.StatusCode = resp.StatusCode
			ev.Err = readErr
			return nil, fmt.Errorf("mcp: reading response: %w", readErr)
		}
		if int64(len(respBody)) > rt.cfg.MaxResponseBytes {
			err = fmt.Errorf("%w: response body exceeds %d bytes", transport.ErrInvalidRequest, rt.cfg.MaxResponseBytes)
			ev.StatusCode = resp.StatusCode
			ev.Err = err
			return nil, err
		}

		ev.StatusCode = resp.StatusCode
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			err = fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
			ev.Err = err
			return nil, err
		}

		resp.Body = io.NopCloser(bytes.NewReader(respBody))
		resp.ContentLength = int64(len(respBody))
		lastResp = resp

		if !transport.IsRetryableStatus(resp.StatusCode) {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if hasOuterSpan {
					spanState.recordRawResponse(resp.Header.Get("Content-Type"), respBody)
				} else {
					if onRoundTripDeclineClassify != nil {
						onRoundTripDeclineClassify()
					}
					if ok, code := classifyMCPDeclineResponseWithOptions(resp.Header.Get("Content-Type"), respBody, urlOpts); ok {
						ev.RecoverableDecline = true
						ev.DeclineCode = code
					}
				}
			} else {
				ev.Err = transport.DecodeHTTPErrorWithHeader(resp.StatusCode, resp.Header, respBody)
			}
			return resp, nil
		}

		lastErr = transport.DecodeHTTPErrorWithHeader(resp.StatusCode, resp.Header, respBody)
		if attempt < maxAttempts {
			delay := rt.cfg.RetryBackoffs[attempt-1]
			if ra, ok := transport.ParseRetryAfter(resp.Header.Get("Retry-After"), rt.cfg.Clock()); ok && ra > delay {
				delay = ra
			}
			if rt.cfg.JitterFunc != nil {
				delay = rt.cfg.JitterFunc(delay)
			}
			if err := sleepWithContext(spanCtx, delay); err != nil {
				ev.Err = err
				return nil, err
			}
		}
	}

	finalErr := fmt.Errorf("%w: %w", transport.ErrRetryExhausted, lastErr)
	ev.Err = finalErr
	if lastResp != nil {
		return nil, finalErr
	}
	return nil, finalErr
}

func peekRPCMethod(body []byte, fallback string) string {
	if len(bytes.TrimSpace(body)) == 0 {
		return fallback
	}
	var env struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal(body, &env); err == nil && env.Method != "" {
		return env.Method
	}
	return fallback
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancelOnce sync.Once
	cancel     context.CancelFunc
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cancelOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
	})
	return err
}

type sseStructuredContentTapReadCloser struct {
	io.ReadCloser
	parser     *sseStructuredContentParser
	cancelOnce sync.Once
	cancel     context.CancelFunc
}

func newSSEStructuredContentTapReadCloser(
	body io.ReadCloser,
	maxFrameBytes int64,
	onStructuredContent func([]byte),
	cancel context.CancelFunc,
) *sseStructuredContentTapReadCloser {
	return &sseStructuredContentTapReadCloser{
		ReadCloser: body,
		parser:     newSSEStructuredContentParser(maxFrameBytes, onStructuredContent),
		cancel:     cancel,
	}
}

func (s *sseStructuredContentTapReadCloser) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	if n > 0 {
		s.parser.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		s.parser.Flush()
	}
	return n, err
}

func (s *sseStructuredContentTapReadCloser) Close() error {
	err := s.ReadCloser.Close()
	s.cancelOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
	})
	return err
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
