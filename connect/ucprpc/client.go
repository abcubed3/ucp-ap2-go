package ucprpc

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
	"strings"
	"time"

	"connectrpc.com/connect"

	connectucp "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/gen/ucprpcv1"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const maxPaginationPages = 1000

// ClientOption configures a UCP ConnectRPC/gRPC [Client].
type ClientOption func(*Client)

// WithProtocol selects the wire protocol ([connectucp.ProtocolConnect],
// [connectucp.ProtocolGRPC], or [connectucp.ProtocolGRPCWeb]). Defaults to
// [connectucp.ProtocolConnect].
func WithProtocol(mode connectucp.ProtocolMode) ClientOption {
	return func(c *Client) {
		c.protocol = mode
	}
}

// WithH2C enables unencrypted HTTP/2 (h2c) for local or trusted sidecar endpoints.
func WithH2C(allow bool) ClientOption {
	return func(c *Client) { c.allowH2C = allow }
}

// WithHTTPClient injects a custom [*http.Client] (SSRF dial controls and
// redirect rejection remain enforced unless disabled for testing).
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
// UCP-Agent headers, OperationRequest.SpecVersion, and telemetry events.
func WithNegotiatedVersion(version string) ClientOption {
	return func(c *Client) { c.cfg.NegotiatedVersion = strings.TrimSpace(version) }
}

// WithAgentProfileURL sets the UCP-Agent profile URL sent on outbound requests.
func WithAgentProfileURL(profileURL string) ClientOption {
	return func(c *Client) { c.cfg.AgentProfileURL = strings.TrimSpace(profileURL) }
}

// WithSigningKey enables RFC 9421 ecdsa-p256-sha256 request signing on outbound
// Connect unary requests.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningKey = priv
		c.cfg.SigningSigner = nil
	}
}

// WithSigner enables RFC 9421 ecdsa-p256-sha256 request signing using a
// [crypto.Signer] (such as KMS or HSM).
func WithSigner(keyID string, signer crypto.Signer) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningSigner = signer
		c.cfg.SigningKey = nil
	}
}

// WithBearerToken attaches a static OAuth 2.0 Bearer access token sent in the
// Authorization header on outbound requests.
func WithBearerToken(token string) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = identity.StaticTokenSource(token) }
}

// WithTokenSource configures a dynamic [identity.TokenSource] supplying OAuth 2.0
// Bearer access tokens for outbound requests.
func WithTokenSource(ts identity.TokenSource) ClientOption {
	return func(c *Client) { c.cfg.TokenSource = ts }
}

// WithClock overrides the clock used for request signatures and telemetry.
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

// WithLogger enables structured [log/slog] diagnostics on the client via [telemetry.SlogHook].
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) { c.cfg.Logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics on the client.
func WithDebugLogging(enabled bool) ClientOption {
	return func(c *Client) { c.cfg.DebugLogging = enabled }
}

// WithRequestTimeout sets the per-call timeout when ctx carries no deadline.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.cfg.RequestTimeout = d
		}
	}
}

// WithMaxResponseBytes limits inbound response message sizes (default 4 MiB).
func WithMaxResponseBytes(n int64) ClientOption {
	return func(c *Client) {
		if n > 0 {
			c.cfg.MaxResponseBytes = n
		}
	}
}

// WithUseStreaming configures [Client.SearchCatalog] and [Client.SearchLocations]
// to use server-streaming RPCs instead of unary pagination.
func WithUseStreaming(enabled bool) ClientOption {
	return func(c *Client) { c.useStreaming = enabled }
}

// WithRetryBackoffs overrides the backoff delays for transient
// [connect.CodeUnavailable] and [connect.CodeResourceExhausted] errors.
func WithRetryBackoffs(delays []time.Duration) ClientOption {
	return func(c *Client) {
		if delays != nil {
			c.cfg.RetryBackoffs = slices.Clone(delays)
		}
	}
}

// WithVerifyResponses enables client-side RFC 9421 response signature
// verification on eligible Connect unary responses.
func WithVerifyResponses(opts signing.VerifyOptions) ClientOption {
	return func(c *Client) {
		cp := opts
		c.verifyResponses = &cp
	}
}

// Client implements [transport.CommerceClient], [transport.AskClient],
// [transport.OrderClient], and [transport.FullCommerceClient] over the UCP
// ConnectRPC/gRPC transport binding.
type Client struct {
	endpoint        string
	protocol        connectucp.ProtocolMode
	allowH2C        bool
	useStreaming    bool
	verifyResponses *signing.VerifyOptions
	cfg             transport.HTTPClientConfig
	urlOpts         discovery.URLValidationOptions
	httpClient      *http.Client
	connectOpts     []connect.ClientOption
	unaryClients    map[string]*connect.Client[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse]
	streamClients   map[string]*connect.Client[ucprpcv1.OperationRequest, ucprpcv1.StreamItem]
}

var (
	_ transport.CommerceClient     = (*Client)(nil)
	_ transport.AskClient          = (*Client)(nil)
	_ transport.OrderClient        = (*Client)(nil)
	_ transport.FullCommerceClient = (*Client)(nil)
)

// NewClient constructs a UCP ConnectRPC/gRPC client targeting endpoint.
// Endpoint and AgentProfileURL are validated with
// [discovery.ValidateEndpointURLWithOptions] / [discovery.ValidateURLWithOptions],
// and any configured signing key or signer is eagerly verified to be ECDSA P-256.
func NewClient(endpoint string, opts ...ClientOption) (*Client, error) {
	c := &Client{
		protocol: connectucp.ProtocolConnect,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.protocol == "" {
		c.protocol = connectucp.ProtocolConnect
	}
	if err := connectucp.ValidateProtocolMode(c.protocol); err != nil {
		return nil, fmt.Errorf("ucprpc: %w", err)
	}

	c.urlOpts = discovery.URLValidationOptions{
		AllowInsecureLoopback: c.cfg.AllowInsecureLoopback,
	}
	u, err := discovery.ValidateEndpointURLWithOptions(endpoint, c.urlOpts)
	if err != nil {
		return nil, fmt.Errorf("ucprpc: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(endpoint), err)
	}
	c.endpoint = u.String()

	if c.cfg.AgentProfileURL != "" {
		au, err := discovery.ValidateURLWithOptions(c.cfg.AgentProfileURL, c.urlOpts)
		if err != nil {
			return nil, fmt.Errorf("ucprpc: invalid agent profile URL %q: %w", discovery.ScrubURLForTelemetry(c.cfg.AgentProfileURL), err)
		}
		c.cfg.AgentProfileURL = au.String()
	}

	if c.cfg.SigningSigner != nil {
		cached, err := signing.ValidateP256Signer(c.cfg.SigningSigner)
		if err != nil {
			return nil, fmt.Errorf("ucprpc: invalid signer: %w", err)
		}
		c.cfg.SigningSigner = cached
	}
	if c.cfg.SigningKey != nil {
		if _, err := signing.ValidateP256Signer(c.cfg.SigningKey); err != nil {
			return nil, fmt.Errorf("ucprpc: invalid signing key: %w", err)
		}
	}
	if (c.cfg.SigningSigner != nil || c.cfg.SigningKey != nil) &&
		(c.protocol == connectucp.ProtocolGRPC || c.protocol == connectucp.ProtocolGRPCWeb) {
		return nil, fmt.Errorf("%w: RFC 9421 request signing requires ProtocolConnect (not %s)", transport.ErrInvalidRequest, c.protocol)
	}
	if c.verifyResponses != nil &&
		(c.protocol == connectucp.ProtocolGRPC || c.protocol == connectucp.ProtocolGRPCWeb) {
		return nil, fmt.Errorf("%w: RFC 9421 response verification requires ProtocolConnect (not %s)", transport.ErrInvalidRequest, c.protocol)
	}
	if c.verifyResponses != nil && c.useStreaming {
		return nil, fmt.Errorf("%w: RFC 9421 response verification is not supported with WithUseStreaming", transport.ErrInvalidRequest)
	}

	c.cfg.Normalize()

	ctOpts := connectucp.ClientTransportOptions{
		AllowH2C:        c.allowH2C,
		VerifyResponses: c.verifyResponses,
	}
	if c.protocol == connectucp.ProtocolGRPC {
		c.httpClient = connectucp.NewGRPCClientHTTPClientWithOptions(&c.cfg, ctOpts)
	} else {
		c.httpClient = connectucp.NewClientHTTPClientWithOptions(&c.cfg, ctOpts)
	}

	c.connectOpts = append(
		connectucp.ClientOptionsForProtocol(c.protocol),
		connect.WithReadMaxBytes(connectucp.ReadMaxBytesWithOverhead(c.cfg.MaxResponseBytes)),
	)
	unaryProcs := []string{
		ProcedureInvoke,
		ProcedureSearchCatalog,
		ProcedureLookupCatalog,
		ProcedureGetProduct,
		ProcedureLookupCatalogItem,
		ProcedureSearchLocations,
		ProcedureLookupLocation,
		ProcedureLookupLocations,
		ProcedureAsk,
		ProcedureCreateCart,
		ProcedureGetCart,
		ProcedureUpdateCart,
		ProcedureCancelCart,
		ProcedureCreateCheckout,
		ProcedureGetCheckout,
		ProcedureUpdateCheckout,
		ProcedureCompleteCheckout,
		ProcedureCancelCheckout,
		ProcedureGetOrder,
		ProcedureUpdateOrder,
		ProcedureCancelOrder,
	}
	c.unaryClients = make(map[string]*connect.Client[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse], len(unaryProcs))
	for _, proc := range unaryProcs {
		c.unaryClients[proc] = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
			c.httpClient,
			c.endpoint+proc,
			c.connectOpts...,
		)
	}
	streamProcs := []string{ProcedureSearchCatalogStream, ProcedureSearchLocationsStream}
	c.streamClients = make(map[string]*connect.Client[ucprpcv1.OperationRequest, ucprpcv1.StreamItem], len(streamProcs))
	for _, proc := range streamProcs {
		c.streamClients[proc] = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.StreamItem](
			c.httpClient,
			c.endpoint+proc,
			c.connectOpts...,
		)
	}
	return c, nil
}

// NewClientFromProfile discovers the ConnectRPC or gRPC binding on profile
// for [transport.DefaultShoppingService] and constructs a [*Client].
func NewClientFromProfile(profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(profile, transport.DefaultShoppingService, false, opts...)
}

// NewCommonClientFromProfile discovers the ConnectRPC or gRPC binding on
// profile for [transport.DefaultCommonService], falling back to
// [transport.DefaultShoppingService] only when legacy profiles omit
// dev.ucp.common.
func NewCommonClientFromProfile(profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(profile, transport.DefaultCommonService, true, opts...)
}

func newClientFromProfileService(profile *discovery.Profile, service string, fallbackCommon bool, opts ...ClientOption) (*Client, error) {
	probe := &Client{protocol: connectucp.ProtocolConnect}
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
		return nil, fmt.Errorf("ucprpc: discovering %s binding: %w", service, err)
	}
	order := []transport.TransportKind{TransportConnect, TransportGRPC}
	if probe.protocol == connectucp.ProtocolGRPC {
		order = []transport.TransportKind{TransportGRPC, TransportConnect}
	}
	var (
		chosenKind transport.TransportKind
		binding    *schema.ServiceBinding
	)
	for _, k := range order {
		if b, ok := bindings[k]; ok && b != nil && b.Endpoint != "" {
			chosenKind = k
			binding = b
			break
		}
	}
	if binding == nil {
		return nil, fmt.Errorf("%w: service %q has no connect or grpc endpoint", transport.ErrUnsupportedTransport, service)
	}
	effOpts := make([]ClientOption, 0, len(opts)+2)
	if chosenKind == TransportGRPC {
		effOpts = append(effOpts, WithProtocol(connectucp.ProtocolGRPC))
	} else {
		effOpts = append(effOpts, WithProtocol(connectucp.ProtocolConnect))
	}
	if probe.cfg.NegotiatedVersion == "" && binding.Version != "" {
		effOpts = append(effOpts, WithNegotiatedVersion(binding.Version))
	}
	effOpts = append(effOpts, opts...)
	return NewClient(binding.Endpoint, effOpts...)
}

type adapter struct {
	kind transport.TransportKind
	opts []ClientOption
}

// NewAdapter returns a [transport.TransportAdapter] that binds discovered UCP
// service bindings for kind (for example [TransportConnect] or [TransportGRPC])
// to a [*Client].
func NewAdapter(kind transport.TransportKind, opts ...ClientOption) transport.TransportAdapter {
	if kind == "" {
		kind = TransportConnect
	}
	cloned := make([]ClientOption, len(opts))
	copy(cloned, opts)
	return &adapter{
		kind: kind,
		opts: cloned,
	}
}

func (a *adapter) Kind() transport.TransportKind {
	return a.kind
}

func (a *adapter) Bind(_ context.Context, _ string, binding *schema.ServiceBinding, _ *discovery.Profile) (transport.CommerceClient, error) {
	if binding == nil || binding.Endpoint == "" {
		return nil, fmt.Errorf("%w: binding has no %s endpoint", transport.ErrUnsupportedTransport, a.kind)
	}
	probe := &Client{}
	for _, opt := range a.opts {
		if opt != nil {
			opt(probe)
		}
	}
	opts := make([]ClientOption, 0, len(a.opts)+2)
	if a.kind == TransportGRPC {
		opts = append(opts, WithProtocol(connectucp.ProtocolGRPC))
	}
	if probe.cfg.NegotiatedVersion == "" && binding.Version != "" {
		opts = append(opts, WithNegotiatedVersion(binding.Version))
	}
	opts = append(opts, a.opts...)
	return NewClient(binding.Endpoint, opts...)
}

func (c *Client) transportKind() transport.TransportKind {
	if c != nil && c.protocol == connectucp.ProtocolGRPC {
		return TransportGRPC
	}
	return TransportConnect
}

// Invoke sends a raw-JSON UCP operation through [ProcedureInvoke] and returns
// the raw response bytes, HTTP status, headers, and any scrubbed recoverable decline.
func (c *Client) Invoke(ctx context.Context, op, resourceID string, rawReq json.RawMessage) (*transport.RawCallResult, error) {
	if c == nil {
		return nil, errors.New("ucprpc: nil client")
	}
	op = strings.TrimSpace(op)
	if op == "" {
		return nil, fmt.Errorf("%w: operation is required", transport.ErrInvalidRequest)
	}
	resourceID = strings.TrimSpace(resourceID)
	if resourceID != "" {
		if err := transport.ValidateResourceID(resourceID); err != nil {
			return nil, err
		}
	}

	resp, err := c.callUnary(ctx, ProcedureInvoke, op, resourceID, rawReq, isMutatingOp(op))
	if err != nil {
		return nil, err
	}

	var rec *schema.RecoverableError
	if resp.Msg.GetRecoverableError() != nil {
		recErr, pErr := ProtoToRecoverableError(resp.Msg.GetRecoverableError(), c.urlOpts)
		if pErr != nil {
			return nil, pErr
		}
		if recErr != nil {
			rec = recErr.Raw
		}
	}

	var headers http.Header
	if len(resp.Msg.GetHeaders()) > 0 {
		headers = make(http.Header, len(resp.Msg.GetHeaders()))
		for k, v := range resp.Msg.GetHeaders() {
			headers.Set(k, v)
		}
	}
	status := int(resp.Msg.GetStatusCode())
	if status == 0 {
		status = http.StatusOK
	}
	return &transport.RawCallResult{
		StatusCode:  status,
		Headers:     headers,
		RawBody:     json.RawMessage(bytes.Clone(resp.Msg.GetRawJson())),
		Recoverable: rec,
	}, nil
}

// SearchCatalogPage fetches a single page of catalog results via [ProcedureSearchCatalog].
func (c *Client) SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	var curReq schema.CatalogSearchRequest
	if req != nil {
		curReq = *req
	}
	return doJSON[schema.CatalogSearchResponse](ctx, c, ProcedureSearchCatalog, transport.OpSearchCatalog, "", &curReq, false)
}

// SearchCatalog iterates across catalog search results, using
// [Client.SearchCatalogStream] when [WithUseStreaming] is enabled or bounded
// unary pagination otherwise.
func (c *Client) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error] {
	if c != nil && c.useStreaming {
		return c.SearchCatalogStream(ctx, req)
	}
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

// SearchCatalogStream streams catalog items via [ProcedureSearchCatalogStream].
func (c *Client) SearchCatalogStream(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error] {
	return streamItems[schema.CatalogItem](ctx, c, ProcedureSearchCatalogStream, transport.OpSearchCatalog, req)
}

// LookupCatalog resolves a batch of catalog IDs via [ProcedureLookupCatalog].
func (c *Client) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.CatalogLookupResponse](ctx, c, ProcedureLookupCatalog, transport.OpLookupCatalog, "", req, false)
}

// GetProduct retrieves detailed product information via [ProcedureGetProduct].
func (c *Client) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	if req == nil || req.ID == "" {
		return nil, fmt.Errorf("%w: product id is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(req.ID); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.CatalogItem](ctx, c, ProcedureGetProduct, transport.OpGetProduct, req.ID, req, false)
}

// LookupCatalogItem retrieves a single catalog item via [ProcedureLookupCatalogItem].
func (c *Client) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.CatalogItem](ctx, c, ProcedureLookupCatalogItem, transport.OpLookupCatalogItem, id, nil, false)
}

// SearchLocationsPage fetches a single page of location results via [ProcedureSearchLocations].
func (c *Client) SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	var curReq schema.LocationSearchRequest
	if req != nil {
		curReq = *req
	}
	return doJSON[schema.LocationSearchResponse](ctx, c, ProcedureSearchLocations, transport.OpSearchLocations, "", &curReq, false)
}

// SearchLocations iterates across location search results, using
// [Client.SearchLocationsStream] when [WithUseStreaming] is enabled or bounded
// unary pagination otherwise.
func (c *Client) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	if c != nil && c.useStreaming {
		return c.SearchLocationsStream(ctx, req)
	}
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

// SearchLocationsStream streams locations via [ProcedureSearchLocationsStream].
func (c *Client) SearchLocationsStream(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	return streamItems[schema.Location](ctx, c, ProcedureSearchLocationsStream, transport.OpSearchLocations, req)
}

// LookupLocation fetches a single location via [ProcedureLookupLocation].
func (c *Client) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.Location](ctx, c, ProcedureLookupLocation, transport.OpLookupLocation, id, nil, false)
}

// LookupLocations batch-fetches locations via [ProcedureLookupLocations].
func (c *Client) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: location lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.LocationLookupResponse](ctx, c, ProcedureLookupLocations, transport.OpLookupLocations, "", req, false)
}

// Ask sends a read-only dev.ucp.common.ask query via [ProcedureAsk].
func (c *Client) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: ask request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return doJSON[schema.AskResponse](ctx, c, ProcedureAsk, transport.OpAsk, "", req, false)
}

// CreateCart creates a shopping cart via [ProcedureCreateCart].
func (c *Client) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	return doJSON[schema.Cart](ctx, c, ProcedureCreateCart, transport.OpCreateCart, "", req, true)
}

// GetCart retrieves a shopping cart via [ProcedureGetCart].
func (c *Client) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.Cart](ctx, c, ProcedureGetCart, transport.OpGetCart, id, nil, false)
}

// UpdateCart updates a shopping cart via [ProcedureUpdateCart].
func (c *Client) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: cart request is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.Cart](ctx, c, ProcedureUpdateCart, transport.OpUpdateCart, id, req, true)
}

// CancelCart cancels a shopping cart via [ProcedureCancelCart].
func (c *Client) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.Cart](ctx, c, ProcedureCancelCart, transport.OpCancelCart, id, nil, true)
}

// CreateCheckout creates a checkout session via [ProcedureCreateCheckout].
func (c *Client) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create checkout request is required", transport.ErrInvalidRequest)
	}
	return c.doCheckout(ctx, ProcedureCreateCheckout, transport.OpCreateCheckout, "", req, true)
}

// GetCheckout retrieves a checkout session via [ProcedureGetCheckout].
func (c *Client) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return c.doCheckout(ctx, ProcedureGetCheckout, transport.OpGetCheckout, id, nil, false)
}

// UpdateCheckout updates a checkout session via [ProcedureUpdateCheckout].
func (c *Client) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: checkout request is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return c.doCheckout(ctx, ProcedureUpdateCheckout, transport.OpUpdateCheckout, id, req, true)
}

// CompleteCheckout completes a checkout session via [ProcedureCompleteCheckout].
func (c *Client) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	return c.doCheckout(ctx, ProcedureCompleteCheckout, transport.OpCompleteCheckout, id, req, true)
}

// CancelCheckout cancels a checkout session via [ProcedureCancelCheckout].
func (c *Client) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return c.doCheckout(ctx, ProcedureCancelCheckout, transport.OpCancelCheckout, id, nil, true)
}

// GetOrder retrieves an order via [ProcedureGetOrder].
func (c *Client) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.Order](ctx, c, ProcedureGetOrder, transport.OpGetOrder, id, nil, false)
}

// UpdateOrder updates an order via [ProcedureUpdateOrder].
func (c *Client) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: order request is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	body := req
	if body.ID == "" {
		cp := *req
		cp.ID = id
		body = &cp
	}
	return doJSON[schema.Order](ctx, c, ProcedureUpdateOrder, transport.OpUpdateOrder, id, body, true)
}

// CancelOrder cancels an order via [ProcedureCancelOrder].
func (c *Client) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return doJSON[schema.Order](ctx, c, ProcedureCancelOrder, transport.OpCancelOrder, id, nil, true)
}

func (c *Client) doCheckout(ctx context.Context, proc, op, resourceID string, reqBody any, mutating bool) (*schema.Checkout, error) {
	if c == nil {
		return nil, errors.New("ucprpc: nil client")
	}
	rawReq, err := marshalRequest(op, reqBody)
	if err != nil {
		return nil, err
	}
	resp, err := c.callUnary(ctx, proc, op, resourceID, rawReq, mutating)
	if err != nil {
		return nil, err
	}
	if resp.Msg.GetRecoverableError() != nil {
		recErr, pErr := ProtoToRecoverableError(resp.Msg.GetRecoverableError(), c.urlOpts)
		if pErr != nil {
			return nil, pErr
		}
		return nil, recErr
	}
	raw := resp.Msg.GetRawJson()
	chk, recErr, err := transport.DecodeCheckoutSinglePassWithOptions(raw, c.urlOpts)
	if err != nil {
		return nil, err
	}
	if recErr != nil {
		return nil, recErr
	}
	chk.SetWireJSON(raw)
	return chk, nil
}

func doJSON[T any](ctx context.Context, c *Client, proc, op, resourceID string, reqBody any, mutating bool) (*T, error) {
	if c == nil {
		return nil, errors.New("ucprpc: nil client")
	}
	rawReq, err := marshalRequest(op, reqBody)
	if err != nil {
		return nil, err
	}
	resp, err := c.callUnary(ctx, proc, op, resourceID, rawReq, mutating)
	if err != nil {
		return nil, err
	}
	if resp.Msg.GetRecoverableError() != nil {
		recErr, pErr := ProtoToRecoverableError(resp.Msg.GetRecoverableError(), c.urlOpts)
		if pErr != nil {
			return nil, pErr
		}
		return nil, recErr
	}
	out, recErr, err := transport.DecodeSinglePassWithOptions[T](resp.Msg.GetRawJson(), c.urlOpts)
	if err != nil {
		return nil, err
	}
	if recErr != nil {
		return nil, recErr
	}
	return out, nil
}

func streamItems[T any](ctx context.Context, c *Client, proc, op string, reqBody any) iter.Seq2[*T, error] {
	return func(yield func(*T, error) bool) {
		if c == nil {
			yield(nil, errors.New("ucprpc: nil client"))
			return
		}
		rawReq, err := marshalRequest(op, reqBody)
		if err != nil {
			yield(nil, err)
			return
		}
		callCtx, cancel := c.withTimeout(ctx)
		defer cancel()

		start := c.cfg.Clock()
		spanCtx, endSpan := telemetry.StartTransportCall(callCtx, c.cfg.TelemetryHook, "client", string(c.transportKind()), op)
		ev := telemetry.TransportEvent{
			Role:        "client",
			Transport:   string(c.transportKind()),
			Operation:   op,
			SpecVersion: c.cfg.NegotiatedVersion,
			RequestID:   transport.RequestIDFromContext(spanCtx),
		}
		defer func() {
			ev.Duration = c.cfg.Clock().Sub(start)
			endSpan(ev)
		}()

		pbReq, err := c.newOperationRequest(spanCtx, op, "", rawReq, false)
		if err != nil {
			ev.StatusCode = transport.HTTPStatusForError(err)
			ev.Err = err
			yield(nil, err)
			return
		}

		rpcClient := c.streamClients[proc]
		if rpcClient == nil {
			rpcClient = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.StreamItem](
				c.httpClient,
				c.endpoint+proc,
				c.connectOpts...,
			)
		}
		stream, err := rpcClient.CallServerStream(spanCtx, pbReq)
		if err != nil {
			tErr := connectucp.TransportErrorFromConnect(err)
			ev.StatusCode = transport.HTTPStatusForError(tErr)
			ev.Err = tErr
			yield(nil, tErr)
			return
		}
		defer func() { _ = stream.Close() }()
		if reqID := transport.SanitizeRequestID(stream.ResponseHeader().Get(transport.HeaderRequestID)); reqID != "" {
			ev.RequestID = reqID
		}

		lastHasMore := false
		lastNextCursor := ""
		for stream.Receive() {
			msg := stream.Msg()
			if msg.GetRecoverableError() != nil {
				recErr, pErr := ProtoToRecoverableError(msg.GetRecoverableError(), c.urlOpts)
				if pErr != nil {
					ev.StatusCode = transport.HTTPStatusForError(pErr)
					ev.Err = pErr
					yield(nil, pErr)
					return
				}
				ev.StatusCode = http.StatusOK
				ev.RecoverableDecline = true
				ev.DeclineCode = recErr.Code
				ev.Err = recErr
				yield(nil, recErr)
				return
			}
			var item T
			if err := json.Unmarshal(msg.GetRawJson(), &item); err != nil {
				dErr := fmt.Errorf("%w: decoding stream item: %w", transport.ErrInvalidResponse, err)
				ev.StatusCode = transport.HTTPStatusForError(dErr)
				ev.Err = dErr
				yield(nil, dErr)
				return
			}
			if ci, ok := any(&item).(*schema.CatalogItem); ok && ci != nil {
				for i, act := range ci.Actions {
					if act.ContinueURL != "" {
						if _, vErr := transport.ValidateContinueURLWithOptions(act.ContinueURL, c.urlOpts); vErr != nil {
							ev.StatusCode = transport.HTTPStatusForError(vErr)
							ev.Err = vErr
							yield(nil, fmt.Errorf("%w: actions[%d].continue_url: %w", transport.ErrInvalidContinueURL, i, vErr))
							return
						}
					}
				}
			}
			lastHasMore = msg.GetHasMore()
			lastNextCursor = msg.GetNextCursor()
			if !yield(&item, nil) {
				ev.StatusCode = http.StatusOK
				return
			}
		}

		if err := stream.Err(); err != nil {
			tErr := connectucp.TransportErrorFromConnect(err)
			ev.StatusCode = transport.HTTPStatusForError(tErr)
			ev.Err = tErr
			yield(nil, tErr)
			return
		}
		if lastHasMore && lastNextCursor != "" {
			truncErr := fmt.Errorf("%w: search stream ended prematurely with remaining cursor %q", transport.ErrInvalidResponse, lastNextCursor)
			ev.StatusCode = transport.HTTPStatusForError(truncErr)
			ev.Err = truncErr
			yield(nil, truncErr)
			return
		}
		ev.StatusCode = http.StatusOK
	}
}

func (c *Client) callUnary(
	ctx context.Context,
	proc, op, resourceID string,
	rawReq []byte,
	mutating bool,
) (*connect.Response[ucprpcv1.OperationResponse], error) {
	callCtx, cancel := c.withTimeout(ctx)
	defer cancel()

	start := c.cfg.Clock()
	spanCtx, endSpan := telemetry.StartTransportCall(callCtx, c.cfg.TelemetryHook, "client", string(c.transportKind()), op)
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(c.transportKind()),
		Operation:   op,
		SpecVersion: c.cfg.NegotiatedVersion,
		RequestID:   transport.RequestIDFromContext(spanCtx),
	}
	defer func() {
		ev.Duration = c.cfg.Clock().Sub(start)
		endSpan(ev)
	}()

	pbReq, err := c.newOperationRequest(spanCtx, op, resourceID, rawReq, mutating)
	if err != nil {
		ev.StatusCode = transport.HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}

	rpcClient := c.unaryClients[proc]
	if rpcClient == nil {
		rpcClient = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
			c.httpClient,
			c.endpoint+proc,
			c.connectOpts...,
		)
	}
	allowRetry := !mutating || pbReq.Msg.GetIdempotencyKey() != ""
	resp, err := connectucp.DoWithRetry(spanCtx, c.cfg.RetryBackoffs, allowRetry, func(retryCtx context.Context) (*connect.Response[ucprpcv1.OperationResponse], error) {
		clonedReq := connect.NewRequest(pbReq.Msg)
		for k, vals := range pbReq.Header() {
			for _, v := range vals {
				clonedReq.Header().Add(k, v)
			}
		}
		return rpcClient.CallUnary(retryCtx, clonedReq)
	})
	if err != nil {
		tErr := connectucp.TransportErrorFromConnect(err)
		ev.StatusCode = transport.HTTPStatusForError(tErr)
		ev.Err = tErr
		return nil, tErr
	}
	if reqID := transport.SanitizeRequestID(resp.Header().Get(transport.HeaderRequestID)); reqID != "" {
		ev.RequestID = reqID
	}
	status := int(resp.Msg.GetStatusCode())
	if status == 0 {
		status = http.StatusOK
	}
	ev.StatusCode = status
	// Record recoverable declines inside the span lifetime so spans and metrics
	// never report declines as clean successes.
	if pbRec := resp.Msg.GetRecoverableError(); pbRec != nil {
		recErr, pErr := ProtoToRecoverableError(pbRec, c.urlOpts)
		if pErr != nil {
			ev.StatusCode = transport.HTTPStatusForError(pErr)
			ev.Err = pErr
		} else if recErr != nil {
			ev.RecoverableDecline = true
			ev.DeclineCode = recErr.Code
			ev.Err = recErr
		}
	} else if status >= 200 && status < 300 {
		if recErr, ok, rErr := transport.TryDecodeRecoverableErrorWithOptions(resp.Msg.GetRawJson(), c.urlOpts); ok {
			if rErr != nil {
				ev.StatusCode = transport.HTTPStatusForError(rErr)
				ev.Err = rErr
			} else if recErr != nil {
				ev.RecoverableDecline = true
				ev.DeclineCode = recErr.Code
				ev.Err = recErr
			}
		}
	}
	return resp, nil
}

func (c *Client) newOperationRequest(
	ctx context.Context,
	op, resourceID string,
	rawReq []byte,
	mutating bool,
) (*connect.Request[ucprpcv1.OperationRequest], error) {
	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if err := transport.ValidateIdempotencyKey(idemKey); err != nil {
		return nil, err
	}
	if mutating && idemKey == "" {
		var err error
		idemKey, err = transport.GenerateIdempotencyKey()
		if err != nil {
			return nil, err
		}
	}

	req := connect.NewRequest(&ucprpcv1.OperationRequest{
		Operation:       op,
		ResourceId:      resourceID,
		SpecVersion:     c.cfg.NegotiatedVersion,
		RawJson:         bytes.Clone(rawReq),
		IdempotencyKey:  idemKey,
		AgentProfileUrl: c.cfg.AgentProfileURL,
		AgentVersion:    c.cfg.NegotiatedVersion,
	})
	if idemKey != "" {
		req.Header().Set("Idempotency-Key", idemKey)
	}
	if reqID := transport.RequestIDFromContext(ctx); reqID != "" {
		req.Header().Set(transport.HeaderRequestID, reqID)
	}
	return req, nil
}

func (c *Client) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline || c.cfg.RequestTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.cfg.RequestTimeout)
}

func marshalRequest(op string, body any) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding %s request: %w", transport.ErrInvalidRequest, op, err)
	}
	return b, nil
}

func isMutatingOp(op string) bool {
	switch op {
	case transport.OpCreateCart,
		transport.OpUpdateCart,
		transport.OpCancelCart,
		transport.OpCreateCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout,
		transport.OpUpdateOrder,
		transport.OpCancelOrder:
		return true
	default:
		return false
	}
}
