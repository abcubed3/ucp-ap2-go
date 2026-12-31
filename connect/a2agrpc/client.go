package a2agrpc

import (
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

	"connectrpc.com/connect"

	ap2a2a "ap2.abcubed3.dev/a2a"
	ucpconnect "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/gen/a2av1"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
)

const maxPaginationPages = 1000

// ClientOption configures an A2A v1.0 ConnectRPC/gRPC [Client].
type ClientOption func(*Client)

// WithProtocol selects the wire protocol spoken by [Client] (defaults to
// [ucpconnect.ProtocolGRPC]).
func WithProtocol(mode ucpconnect.ProtocolMode) ClientOption {
	return func(c *Client) { c.protocol = mode }
}

// WithH2C enables prior-knowledge unencrypted HTTP/2 (h2c) for plain http://
// endpoints (for local development or trusted loopback sidecars).
func WithH2C(allow bool) ClientOption {
	return func(c *Client) { c.allowH2C = allow }
}

// WithHTTPClient injects a custom [*http.Client]. Redirect blocking and SSRF
// dial controls still apply unless [WithAllowPrivateNetworks](true) is set.
func WithHTTPClient(client *http.Client) ClientOption {
	return func(c *Client) { c.cfg.HTTPClient = client }
}

// WithAllowPrivateNetworks permits loopback and private network targets for
// local testing.
func WithAllowPrivateNetworks(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowPrivateNetworks = allow }
}

// WithAllowInsecureLoopback permits plain HTTP targets strictly on localhost,
// 127.0.0.1, and [::1] for local development while keeping private networks blocked.
func WithAllowInsecureLoopback(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowInsecureLoopback = allow }
}

// WithNegotiatedVersion attaches a negotiated UCP version hint to outbound
// UCP-Agent headers, extension URIs, and telemetry events.
func WithNegotiatedVersion(version string) ClientOption {
	return func(c *Client) { c.cfg.NegotiatedVersion = strings.TrimSpace(version) }
}

// WithAgentProfileURL sets the UCP-Agent profile URL sent on outbound requests.
func WithAgentProfileURL(profileURL string) ClientOption {
	return func(c *Client) { c.cfg.AgentProfileURL = strings.TrimSpace(profileURL) }
}

// WithExtensionURI overrides the UCP A2A extension URI sent in X-A2A-Extensions
// and DataPart metadata.
func WithExtensionURI(uri string) ClientOption {
	return func(c *Client) { c.extensionURI = strings.TrimSpace(uri) }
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

// WithTokenSource configures a dynamic [identity.TokenSource] supplying OAuth
// 2.0 Bearer access tokens on outbound requests.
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

// WithTelemetryHook attaches a [telemetry.Hook] to receive client events.
func WithTelemetryHook(hook telemetry.Hook) ClientOption {
	return func(c *Client) { c.cfg.TelemetryHook = hook }
}

// WithLogger enables structured [log/slog] diagnostics on the client.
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

// WithProfileFetcher injects a [*discovery.Fetcher] used when resolving remote
// Agent Cards in [NewClientFromProfile] or [NewAdapter].
func WithProfileFetcher(f *discovery.Fetcher) ClientOption {
	return func(c *Client) { c.fetcher = f }
}

// WithAgentCardCache injects a shared [*a2a.AgentCardCache] used when resolving
// remote Agent Cards in [NewClientFromProfile], [NewCommonClientFromProfile],
// and [NewAdapter].
func WithAgentCardCache(cache *a2a.AgentCardCache) ClientOption {
	return func(c *Client) { c.cardCache = cache }
}

// WithMaxResponseBytes sets the maximum decoded Protobuf message size in bytes
// accepted by the ConnectRPC/gRPC client (defaults to
// [transport.DefaultMaxResponseBytes] plus framing overhead).
func WithMaxResponseBytes(n int) ClientOption {
	return func(c *Client) {
		if n > 0 {
			c.maxResponseBytes = n
		}
	}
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
// [transport.OrderClient], and [transport.FullCommerceClient] over the A2A v1.0
// ConnectRPC/gRPC transport binding.
type Client struct {
	endpoint         string
	baseURL          string
	protocol         ucpconnect.ProtocolMode
	allowH2C         bool
	extensionURI     string
	maxResponseBytes int
	verifyResponses  *signing.VerifyOptions
	card             *a2a.AgentCard
	fetcher          *discovery.Fetcher
	cardCache        *a2a.AgentCardCache
	cfg              transport.HTTPClientConfig
	nextID           atomic.Int64

	sendClient   *connect.Client[a2av1.SendMessageRequest, a2av1.SendMessageResponse]
	streamClient *connect.Client[a2av1.SendMessageRequest, a2av1.StreamResponse]
	getClient    *connect.Client[a2av1.GetTaskRequest, a2av1.Task]
	cancelClient *connect.Client[a2av1.CancelTaskRequest, a2av1.Task]
}

var (
	_ transport.CommerceClient     = (*Client)(nil)
	_ transport.AskClient          = (*Client)(nil)
	_ transport.OrderClient        = (*Client)(nil)
	_ transport.FullCommerceClient = (*Client)(nil)
)

// NewClient constructs an A2A v1.0 ConnectRPC/gRPC client bound to endpoint.
// The default wire protocol is [ucpconnect.ProtocolGRPC]. Any configured signer
// is eagerly validated to be ECDSA P-256.
func NewClient(endpoint string, opts ...ClientOption) (*Client, error) {
	c := &Client{protocol: ucpconnect.ProtocolGRPC}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.protocol == "" {
		c.protocol = ucpconnect.ProtocolGRPC
	}
	if err := ucpconnect.ValidateProtocolMode(c.protocol); err != nil {
		return nil, fmt.Errorf("a2agrpc: %w", err)
	}

	urlOpts := discovery.URLValidationOptions{
		AllowInsecureLoopback: c.cfg.AllowInsecureLoopback,
	}
	u, err := discovery.ValidateEndpointURLWithOptions(endpoint, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("a2agrpc: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(endpoint), err)
	}
	c.endpoint = u.String()
	baseURL := strings.TrimSuffix(c.endpoint, "/")
	baseURL = strings.TrimSuffix(baseURL, strings.TrimSuffix(PathPrefix, "/"))
	c.baseURL = baseURL

	if c.cfg.AgentProfileURL != "" {
		au, err := discovery.ValidateURLWithOptions(c.cfg.AgentProfileURL, urlOpts)
		if err != nil {
			return nil, fmt.Errorf("a2agrpc: invalid agent profile URL %q: %w", discovery.ScrubURLForTelemetry(c.cfg.AgentProfileURL), err)
		}
		c.cfg.AgentProfileURL = au.String()
	}
	if c.cfg.SigningSigner != nil {
		cached, err := signing.ValidateP256Signer(c.cfg.SigningSigner)
		if err != nil {
			return nil, fmt.Errorf("a2agrpc: invalid signer: %w", err)
		}
		c.cfg.SigningSigner = cached
	}
	if c.cfg.SigningKey != nil {
		if _, err := signing.ValidateP256Signer(c.cfg.SigningKey); err != nil {
			return nil, fmt.Errorf("a2agrpc: invalid signing key: %w", err)
		}
	}
	if (c.cfg.SigningSigner != nil || c.cfg.SigningKey != nil) &&
		(c.protocol == ucpconnect.ProtocolGRPC || c.protocol == ucpconnect.ProtocolGRPCWeb) {
		return nil, fmt.Errorf("%w: RFC 9421 request signing requires ProtocolConnect (not %s)", transport.ErrInvalidRequest, c.protocol)
	}
	if c.verifyResponses != nil &&
		(c.protocol == ucpconnect.ProtocolGRPC || c.protocol == ucpconnect.ProtocolGRPCWeb) {
		return nil, fmt.Errorf("%w: RFC 9421 response verification requires ProtocolConnect (not %s)", transport.ErrInvalidRequest, c.protocol)
	}
	if c.extensionURI == "" {
		c.extensionURI = a2a.ExtensionURIForVersion(c.cfg.NegotiatedVersion)
	}
	c.cfg.Normalize()

	ctOpts := ucpconnect.ClientTransportOptions{
		AllowH2C:        c.allowH2C,
		VerifyResponses: c.verifyResponses,
	}
	var httpClient *http.Client
	if c.protocol == ucpconnect.ProtocolGRPC {
		httpClient = ucpconnect.NewGRPCClientHTTPClientWithOptions(&c.cfg, ctOpts)
	} else {
		httpClient = ucpconnect.NewClientHTTPClientWithOptions(&c.cfg, ctOpts)
	}

	readMax := c.maxResponseBytes
	if readMax <= 0 {
		readMax = ucpconnect.ReadMaxBytesWithOverhead(c.cfg.MaxResponseBytes)
	}
	clientOpts := append(
		ucpconnect.ClientOptionsForProtocol(c.protocol),
		connect.WithReadMaxBytes(readMax),
	)

	c.sendClient = connect.NewClient[a2av1.SendMessageRequest, a2av1.SendMessageResponse](
		httpClient,
		c.baseURL+ProcedureSendMessage,
		clientOpts...,
	)
	c.streamClient = connect.NewClient[a2av1.SendMessageRequest, a2av1.StreamResponse](
		httpClient,
		c.baseURL+ProcedureSendStreamingMessage,
		clientOpts...,
	)
	c.getClient = connect.NewClient[a2av1.GetTaskRequest, a2av1.Task](
		httpClient,
		c.baseURL+ProcedureGetTask,
		clientOpts...,
	)
	c.cancelClient = connect.NewClient[a2av1.CancelTaskRequest, a2av1.Task](
		httpClient,
		c.baseURL+ProcedureCancelTask,
		clientOpts...,
	)
	return c, nil
}

// NewClientFromAgentCard validates card, checks for UCP extension support,
// resolves its [a2a.ProtocolBindingGRPC] endpoint, and constructs a [*Client].
func NewClientFromAgentCard(card *a2a.AgentCard, opts ...ClientOption) (*Client, error) {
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
		return nil, fmt.Errorf("%w: agent card %q does not advertise UCP extension", a2a.ErrMissingExtension, card.Name)
	}
	endpoint, found, err := card.ResolveEndpointForBinding(a2a.ProtocolBindingGRPC, urlOpts)
	if err != nil {
		return nil, err
	}
	if !found || endpoint == "" {
		return nil, fmt.Errorf("%w: agent card %q does not advertise %s binding", transport.ErrUnsupportedTransport, card.Name, a2a.ProtocolBindingGRPC)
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

// NewClientFromProfile discovers the A2A binding on profile for
// [transport.DefaultShoppingService], fetches the Agent Card if the endpoint is
// an Agent Card document, and resolves its [a2a.ProtocolBindingGRPC] interface.
func NewClientFromProfile(ctx context.Context, profile *discovery.Profile, opts ...ClientOption) (*Client, error) {
	return newClientFromProfileService(ctx, profile, transport.DefaultShoppingService, false, opts...)
}

// NewCommonClientFromProfile discovers the A2A binding on profile for
// [transport.DefaultCommonService], falling back to
// [transport.DefaultShoppingService] only when legacy profiles omit
// dev.ucp.common.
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
		return nil, fmt.Errorf("a2agrpc: discovering %s binding: %w", service, err)
	}
	binding, ok := bindings[transport.TransportA2A]
	if !ok || binding == nil || binding.Endpoint == "" {
		return nil, fmt.Errorf("%w: service %q has no a2a endpoint", transport.ErrUnsupportedTransport, service)
	}
	return bindA2AGRPCClient(ctx, binding, probe, opts)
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

func bindA2AGRPCClient(ctx context.Context, binding *schema.ServiceBinding, probe *Client, opts []ClientOption) (*Client, error) {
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
			card *a2a.AgentCard
			err  error
		)
		if probe.cardCache != nil {
			card, err = probe.cardCache.Fetch(ctx, fetcher, binding.Endpoint)
		} else {
			card, err = a2a.FetchAgentCard(ctx, fetcher, binding.Endpoint)
		}
		if err != nil {
			return nil, fmt.Errorf("a2agrpc: fetching agent card: %w", err)
		}
		return NewClientFromAgentCard(card, effOpts...)
	}
	return NewClient(binding.Endpoint, effOpts...)
}

// NewAdapter returns a [transport.A2ATransportAdapter] that binds discovered
// UCP A2A bindings with a [a2a.ProtocolBindingGRPC] endpoint to [*Client].
//
// When [WithProfileFetcher] or [WithAgentCardCache] are not provided in opts,
// NewAdapter initializes one adapter-scoped [*discovery.Fetcher] and one
// adapter-scoped [*a2a.AgentCardCache] reused across all binds.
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
		var cacheOpts []a2a.AgentCardCacheOption
		if baseProbe.cfg.Clock != nil {
			cacheOpts = append(cacheOpts, a2a.WithAgentCardCacheClock(baseProbe.cfg.Clock))
		}
		clonedOpts = append(clonedOpts, WithAgentCardCache(a2a.NewAgentCardCache(cacheOpts...)))
	}
	return transport.A2ATransportAdapterFunc(func(ctx context.Context, _ string, binding *schema.ServiceBinding, _ *discovery.Profile) (transport.CommerceClient, error) {
		probe := &Client{}
		for _, opt := range clonedOpts {
			if opt != nil {
				opt(probe)
			}
		}
		return bindA2AGRPCClient(ctx, binding, probe, clonedOpts)
	})
}

// RegisterWithRegistry registers the A2A gRPC/ConnectRPC adapter onto reg for
// service (empty string registers the wildcard default).
func RegisterWithRegistry(reg *transport.TransportRegistry, service string, opts ...ClientOption) error {
	if reg == nil {
		return fmt.Errorf("%w: nil transport registry", transport.ErrInvalidRequest)
	}
	return reg.RegisterA2A(service, NewAdapter(opts...))
}

// Endpoint returns the validated endpoint URL configured on c.
func (c *Client) Endpoint() string {
	if c == nil {
		return ""
	}
	return c.endpoint
}

// AgentCard returns a copy of the resolved [a2a.AgentCard] when constructed via
// [NewClientFromAgentCard] or [NewClientFromProfile], or nil otherwise.
func (c *Client) AgentCard() *a2a.AgentCard {
	if c == nil {
		return nil
	}
	return c.card.Clone()
}

func (c *Client) urlOpts() discovery.URLValidationOptions {
	return discovery.URLValidationOptions{AllowInsecureLoopback: c.cfg.AllowInsecureLoopback}
}

// SendMessage calls A2AService.SendMessage and returns the resulting [*a2a.Task].
func (c *Client) SendMessage(ctx context.Context, params a2a.SendMessageParams) (*a2a.Task, error) {
	if c == nil {
		return nil, errors.New("a2agrpc: nil client")
	}
	hasAP2 := hasAP2MandatePart(params.Message.Parts)
	start := c.cfg.Clock()
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, c.cfg.TelemetryHook, "client", string(transport.TransportA2A), "message/send")
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transport.TransportA2A),
		Operation:   "message/send",
		SpecVersion: c.cfg.NegotiatedVersion,
		RequestID:   transport.RequestIDFromContext(spanCtx),
	}
	task, reqID, err := c.callSendMessage(spanCtx, params, false, hasAP2)
	if reqID != "" {
		ev.RequestID = reqID
	}
	if err != nil {
		ev.StatusCode = transport.HTTPStatusForError(err)
		ev.Err = err
	} else {
		ev.StatusCode = http.StatusOK
	}
	ev.Duration = c.cfg.Clock().Sub(start)
	endSpan(ev)
	return task, err
}

// SendStreamingMessage calls A2AService.SendStreamingMessage and yields each
// [*a2av1.StreamResponse] received from the server stream.
func (c *Client) SendStreamingMessage(ctx context.Context, params a2a.SendMessageParams) iter.Seq2[*a2av1.StreamResponse, error] {
	return func(yield func(*a2av1.StreamResponse, error) bool) {
		if c == nil {
			yield(nil, errors.New("a2agrpc: nil client"))
			return
		}
		reqCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.cfg.RequestTimeout > 0 {
			reqCtx, cancel = context.WithTimeout(ctx, c.cfg.RequestTimeout)
			defer cancel()
		}

		start := c.cfg.Clock()
		spanCtx, endSpan := telemetry.StartTransportCall(reqCtx, c.cfg.TelemetryHook, "client", string(transport.TransportA2A), "message/stream")
		ev := telemetry.TransportEvent{
			Role:        "client",
			Transport:   string(transport.TransportA2A),
			Operation:   "message/stream",
			SpecVersion: c.cfg.NegotiatedVersion,
			RequestID:   transport.RequestIDFromContext(spanCtx),
		}
		defer func() {
			ev.Duration = c.cfg.Clock().Sub(start)
			endSpan(ev)
		}()

		msg := params
		msg.Message.Metadata = injectTraceMetadata(spanCtx, c.cfg.TelemetryHook, msg.Message.Metadata)
		req := connect.NewRequest(SendMessageParamsToProto(msg))
		idemKey := transport.IdempotencyKeyFromContext(spanCtx)
		c.setOutboundHeaders(spanCtx, req.Header(), hasAP2MandatePart(msg.Message.Parts), idemKey)

		stream, err := c.streamClient.CallServerStream(spanCtx, req)
		if err != nil {
			tErr := ucpconnect.TransportErrorFromConnect(err)
			ev.StatusCode = transport.HTTPStatusForError(tErr)
			ev.Err = tErr
			yield(nil, tErr)
			return
		}
		defer func() { _ = stream.Close() }()
		if reqID := transport.SanitizeRequestID(stream.ResponseHeader().Get(transport.HeaderRequestID)); reqID != "" {
			ev.RequestID = reqID
		}

		for stream.Receive() {
			if !yield(stream.Msg(), nil) {
				ev.StatusCode = http.StatusOK
				return
			}
		}
		if err := stream.Err(); err != nil {
			tErr := ucpconnect.TransportErrorFromConnect(err)
			ev.StatusCode = transport.HTTPStatusForError(tErr)
			ev.Err = tErr
			yield(nil, tErr)
			return
		}
		ev.StatusCode = http.StatusOK
	}
}

// GetTask retrieves an A2A task by ID via A2AService.GetTask.
func (c *Client) GetTask(ctx context.Context, taskID string) (*a2a.Task, error) {
	if c == nil {
		return nil, errors.New("a2agrpc: nil client")
	}
	if err := transport.ValidateResourceID(strings.TrimSpace(taskID)); err != nil {
		return nil, err
	}
	reqCtx, cancel := c.withTimeout(ctx)
	defer cancel()

	start := c.cfg.Clock()
	spanCtx, endSpan := telemetry.StartTransportCall(reqCtx, c.cfg.TelemetryHook, "client", string(transport.TransportA2A), "tasks/get")
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transport.TransportA2A),
		Operation:   "tasks/get",
		SpecVersion: c.cfg.NegotiatedVersion,
		RequestID:   transport.RequestIDFromContext(spanCtx),
	}
	defer func() {
		ev.Duration = c.cfg.Clock().Sub(start)
		endSpan(ev)
	}()

	resp, err := ucpconnect.DoWithRetry(spanCtx, c.cfg.RetryBackoffs, true, func(callCtx context.Context) (*connect.Response[a2av1.Task], error) {
		req := connect.NewRequest(&a2av1.GetTaskRequest{Id: taskID})
		c.setOutboundHeaders(callCtx, req.Header(), false, "")
		return c.getClient.CallUnary(callCtx, req)
	})
	if err != nil {
		tErr := ucpconnect.TransportErrorFromConnect(err)
		ev.StatusCode = transport.HTTPStatusForError(tErr)
		ev.Err = tErr
		return nil, tErr
	}
	if reqID := transport.SanitizeRequestID(resp.Header().Get(transport.HeaderRequestID)); reqID != "" {
		ev.RequestID = reqID
	}
	task, err := ProtoToTask(resp.Msg)
	if err != nil {
		ev.StatusCode = transport.HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}
	ev.StatusCode = http.StatusOK
	return task, nil
}

// CancelTask cancels an A2A task by ID via A2AService.CancelTask.
func (c *Client) CancelTask(ctx context.Context, taskID string) (*a2a.Task, error) {
	if c == nil {
		return nil, errors.New("a2agrpc: nil client")
	}
	if err := transport.ValidateResourceID(strings.TrimSpace(taskID)); err != nil {
		return nil, err
	}
	reqCtx, cancel := c.withTimeout(ctx)
	defer cancel()

	start := c.cfg.Clock()
	spanCtx, endSpan := telemetry.StartTransportCall(reqCtx, c.cfg.TelemetryHook, "client", string(transport.TransportA2A), "tasks/cancel")
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transport.TransportA2A),
		Operation:   "tasks/cancel",
		SpecVersion: c.cfg.NegotiatedVersion,
		RequestID:   transport.RequestIDFromContext(spanCtx),
	}
	defer func() {
		ev.Duration = c.cfg.Clock().Sub(start)
		endSpan(ev)
	}()

	idemKey, err := resolveIdempotencyKey(spanCtx, true)
	if err != nil {
		ev.StatusCode = transport.HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}
	resp, err := ucpconnect.DoWithRetry(spanCtx, c.cfg.RetryBackoffs, idemKey != "", func(callCtx context.Context) (*connect.Response[a2av1.Task], error) {
		req := connect.NewRequest(&a2av1.CancelTaskRequest{Id: taskID})
		c.setOutboundHeaders(callCtx, req.Header(), false, idemKey)
		return c.cancelClient.CallUnary(callCtx, req)
	})
	if err != nil {
		tErr := ucpconnect.TransportErrorFromConnect(err)
		ev.StatusCode = transport.HTTPStatusForError(tErr)
		ev.Err = tErr
		return nil, tErr
	}
	if reqID := transport.SanitizeRequestID(resp.Header().Get(transport.HeaderRequestID)); reqID != "" {
		ev.RequestID = reqID
	}
	task, err := ProtoToTask(resp.Msg)
	if err != nil {
		ev.StatusCode = transport.HTTPStatusForError(err)
		ev.Err = err
		return nil, err
	}
	ev.StatusCode = http.StatusOK
	return task, nil
}

// SearchCatalogPage fetches a single page of catalog results over A2A gRPC.
func (c *Client) SearchCatalogPage(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if c == nil {
		return nil, errors.New("a2agrpc: nil client")
	}
	var curReq schema.CatalogSearchRequest
	if req != nil {
		curReq = *req
	}
	return callActionJSON[schema.CatalogSearchResponse](ctx, c, transport.OpSearchCatalog, "", &curReq, false)
}

// SearchCatalog iterates across paginated catalog results over A2A gRPC.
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

// LookupCatalog invokes lookup_catalog over A2A gRPC.
func (c *Client) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: catalog lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.CatalogLookupResponse](ctx, c, transport.OpLookupCatalog, "", req, false)
}

// GetProduct invokes get_product over A2A gRPC.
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
	return callActionJSON[schema.CatalogItem](ctx, c, transport.OpGetProduct, req.ID, req, false)
}

// LookupCatalogItem invokes lookup_catalog_item over A2A gRPC.
func (c *Client) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.CatalogItem](ctx, c, transport.OpLookupCatalogItem, id, nil, false)
}

// SearchLocationsPage fetches a single page of location results over A2A gRPC.
func (c *Client) SearchLocationsPage(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	if c == nil {
		return nil, errors.New("a2agrpc: nil client")
	}
	var curReq schema.LocationSearchRequest
	if req != nil {
		curReq = *req
	}
	return callActionJSON[schema.LocationSearchResponse](ctx, c, transport.OpSearchLocations, "", &curReq, false)
}

// SearchLocations iterates across paginated location results over A2A gRPC.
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

// LookupLocation invokes lookup_location over A2A gRPC.
func (c *Client) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.Location](ctx, c, transport.OpLookupLocation, id, nil, false)
}

// LookupLocations invokes lookup_locations over A2A gRPC.
func (c *Client) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: location lookup request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.LocationLookupResponse](ctx, c, transport.OpLookupLocations, "", req, false)
}

// Ask invokes read-only dev.ucp.common.ask over A2A gRPC.
func (c *Client) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: ask request is required", transport.ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
	}
	return callActionJSON[schema.AskResponse](ctx, c, transport.OpAsk, "", req, false)
}

// CreateCart invokes create_cart over A2A gRPC.
func (c *Client) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpCreateCart, "", req, true)
}

// GetCart invokes get_cart over A2A gRPC.
func (c *Client) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpGetCart, id, nil, false)
}

// UpdateCart invokes update_cart over A2A gRPC.
func (c *Client) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: cart request is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpUpdateCart, id, req, true)
}

// CancelCart invokes cancel_cart over A2A gRPC.
func (c *Client) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.Cart](ctx, c, transport.OpCancelCart, id, nil, true)
}

// CreateCheckout invokes create_checkout over A2A gRPC, preserving raw wire JSON
// via [schema.Checkout.SetWireJSON] for AP2 signature verification.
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

// GetCheckout invokes get_checkout over A2A gRPC.
func (c *Client) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpGetCheckout, id, nil, false, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// UpdateCheckout invokes update_checkout over A2A gRPC.
func (c *Client) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: checkout request is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpUpdateCheckout, id, req, true, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// CompleteCheckout invokes complete_checkout over A2A gRPC, automatically
// attaching an AP2 MandateBundle DataPart when present on req.
func (c *Client) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	var ap2Part *a2a.Part
	if bundle, ok, err := extractMandateBundleFromCompleteRequest(req); err != nil {
		return nil, fmt.Errorf("%w: extracting AP2 mandate bundle: %w", transport.ErrInvalidRequest, err)
	} else if ok && bundle != nil {
		p, err := a2a.EmbedAP2MandateBundle(*bundle)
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

// CompleteCheckoutWithMandates invokes complete_checkout carrying an explicit
// AP2 [ap2a2a.MandateBundle] DataPart, returning both the decoded
// [*schema.Checkout] and raw [*a2a.Task].
func (c *Client) CompleteCheckoutWithMandates(
	ctx context.Context,
	id string,
	req *schema.CompleteCheckoutRequest,
	bundle ap2a2a.MandateBundle,
) (*schema.Checkout, *a2a.Task, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, nil, err
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	ap2Part, err := a2a.EmbedAP2MandateBundle(bundle)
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

// CancelCheckout invokes cancel_checkout over A2A gRPC.
func (c *Client) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	raw, _, err := c.callActionRaw(ctx, transport.OpCancelCheckout, id, nil, true, nil)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponseWithOptions(raw, c.urlOpts())
}

// GetOrder invokes get_order over A2A gRPC.
func (c *Client) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.Order](ctx, c, transport.OpGetOrder, id, nil, false)
}

// UpdateOrder invokes update_order over A2A gRPC.
func (c *Client) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: order request is required", transport.ErrInvalidRequest)
	}
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
	}
	return callActionJSON[schema.Order](ctx, c, transport.OpUpdateOrder, id, req, true)
}

// CancelOrder invokes cancel_order over A2A gRPC.
func (c *Client) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	if err := transport.ValidateResourceID(id); err != nil {
		return nil, err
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

func (c *Client) callActionRaw(ctx context.Context, op, resourceID string, payload any, mutating bool, extraPart *a2a.Part) ([]byte, *a2a.Task, error) {
	if c == nil {
		return nil, nil, errors.New("a2agrpc: nil client")
	}
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: marshaling %s payload: %w", transport.ErrInvalidRequest, op, err)
		}
		rawPayload = b
	}

	idemKey, err := resolveIdempotencyKey(ctx, mutating)
	if err != nil {
		return nil, nil, err
	}

	var meta *a2a.RequestMetaData
	if resourceID != "" || idemKey != "" || c.cfg.AgentProfileURL != "" {
		meta = &a2a.RequestMetaData{
			ID:             resourceID,
			IdempotencyKey: idemKey,
		}
		if c.cfg.AgentProfileURL != "" {
			meta.UCPAgent = &a2a.RequestMetaAgent{
				Profile: c.cfg.AgentProfileURL,
				Version: c.cfg.NegotiatedVersion,
			}
		}
	}

	actionPart, err := a2a.EncodeUCPActionPart(op, resourceID, rawPayload, meta, c.extensionURI)
	if err != nil {
		return nil, nil, err
	}
	parts := []a2a.Part{actionPart}
	hasAP2 := false
	if extraPart != nil {
		parts = append(parts, *extraPart)
		hasAP2 = hasAP2MandatePart([]a2a.Part{*extraPart})
	}

	msg := a2a.Message{
		Kind:      a2a.EntityKindMessage,
		Role:      a2a.RoleUser,
		MessageID: "msg_" + strconv.FormatInt(c.nextID.Add(1), 10),
		Parts:     parts,
	}
	if isCheckoutOp(op) && resourceID != "" {
		msg.TaskID = "ucp-checkout-" + resourceID
		msg.ContextID = resourceID
	}

	params := a2a.SendMessageParams{
		ID:      msg.TaskID,
		Message: msg,
	}
	if idemKey != "" {
		ctx = transport.WithIdempotencyKey(ctx, idemKey)
	}

	start := c.cfg.Clock()
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, c.cfg.TelemetryHook, "client", string(transport.TransportA2A), op)
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(transport.TransportA2A),
		Operation:   op,
		SpecVersion: c.cfg.NegotiatedVersion,
		RequestID:   transport.RequestIDFromContext(spanCtx),
	}
	var callErr error
	defer func() {
		ev.Duration = c.cfg.Clock().Sub(start)
		if callErr != nil {
			ev.Err = callErr
		} else if ev.StatusCode == 0 {
			ev.StatusCode = http.StatusOK
		}
		endSpan(ev)
	}()

	task, respReqID, err := c.callSendMessage(spanCtx, params, mutating, hasAP2)
	if respReqID != "" {
		ev.RequestID = respReqID
	}
	if err != nil {
		callErr = err
		return nil, nil, err
	}

	_, respKey := a2a.DataKeyForOperation(op)
	rawBody, isRecoverable, receipts, err := extractTaskPayload(task, respKey)
	if err != nil {
		callErr = err
		return nil, task, err
	}
	ev.RecoverableDecline = isRecoverable

	if !isRecoverable && receipts != nil && isCheckoutOp(op) {
		existing, ok, bErr := ap2bridge.ExtractAP2BlockFromJSON(rawBody)
		if bErr != nil {
			callErr = fmt.Errorf("%w: parsing AP2 block from checkout: %w", transport.ErrInvalidResponse, bErr)
			return nil, task, callErr
		}
		if ok && existing != nil {
			if receipts.CheckoutReceipt != "" && existing.CheckoutReceipt != "" && existing.CheckoutReceipt != receipts.CheckoutReceipt {
				callErr = fmt.Errorf("%w: conflicting checkout_receipt between payload and A2A receipt_bundle", transport.ErrInvalidResponse)
				return nil, task, callErr
			}
			if receipts.PaymentReceipt != "" && existing.PaymentReceipt != "" && existing.PaymentReceipt != receipts.PaymentReceipt {
				callErr = fmt.Errorf("%w: conflicting payment_receipt between payload and A2A receipt_bundle", transport.ErrInvalidResponse)
				return nil, task, callErr
			}
		}
		needsAttach := !ok || existing == nil ||
			(receipts.CheckoutReceipt != "" && existing.CheckoutReceipt == "") ||
			(receipts.PaymentReceipt != "" && existing.PaymentReceipt == "")
		if needsAttach {
			attached, aErr := ap2bridge.AttachReceiptsRaw(rawBody, receipts.CheckoutReceipt, receipts.PaymentReceipt)
			if aErr != nil {
				callErr = fmt.Errorf("%w: attaching AP2 receipts: %w", transport.ErrInvalidResponse, aErr)
				return nil, task, callErr
			}
			rawBody = attached
		}
	}
	return rawBody, task, nil
}

func (c *Client) callSendMessage(ctx context.Context, params a2a.SendMessageParams, mutating, includeAP2Ext bool) (*a2a.Task, string, error) {
	reqCtx, cancel := c.withTimeout(ctx)
	defer cancel()

	idemKey, err := resolveIdempotencyKey(reqCtx, mutating)
	if err != nil {
		return nil, "", err
	}

	msg := params
	msg.Message.Metadata = injectTraceMetadata(reqCtx, c.cfg.TelemetryHook, msg.Message.Metadata)
	resp, err := ucpconnect.DoWithRetry(reqCtx, c.cfg.RetryBackoffs, !mutating || idemKey != "", func(callCtx context.Context) (*connect.Response[a2av1.SendMessageResponse], error) {
		req := connect.NewRequest(SendMessageParamsToProto(msg))
		c.setOutboundHeaders(callCtx, req.Header(), includeAP2Ext, idemKey)
		return c.sendClient.CallUnary(callCtx, req)
	})
	if err != nil {
		return nil, "", ucpconnect.TransportErrorFromConnect(err)
	}
	respReqID := transport.SanitizeRequestID(resp.Header().Get(transport.HeaderRequestID))
	if resp.Msg == nil || resp.Msg.GetTask() == nil {
		return nil, respReqID, fmt.Errorf("%w: empty A2A SendMessage response task", transport.ErrInvalidResponse)
	}
	task, err := ProtoToTask(resp.Msg.GetTask())
	return task, respReqID, err
}

func (c *Client) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.cfg.RequestTimeout > 0 {
		return context.WithTimeout(ctx, c.cfg.RequestTimeout)
	}
	return ctx, func() {}
}

func (c *Client) setOutboundHeaders(_ context.Context, h http.Header, includeAP2Ext bool, idemKey string) {
	if h == nil {
		return
	}
	extHeader := c.extensionURI
	if includeAP2Ext && extHeader != "" {
		extHeader = extHeader + ", " + a2a.AP2ExtensionURI
	} else if includeAP2Ext {
		extHeader = a2a.AP2ExtensionURI
	}
	if extHeader != "" {
		h.Set(a2a.HeaderA2AExtensions, extHeader)
	}
	if idemKey != "" {
		h.Set("Idempotency-Key", idemKey)
	}
}

func resolveIdempotencyKey(ctx context.Context, mutating bool) (string, error) {
	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if mutating && idemKey == "" {
		return transport.GenerateIdempotencyKey()
	}
	return idemKey, nil
}

func injectTraceMetadata(ctx context.Context, hook telemetry.Hook, existing map[string]any) map[string]any {
	meta := make(map[string]any, len(existing)+2)
	for k, v := range existing {
		meta[k] = v
	}
	telemetry.InjectMeta(ctx, hook, meta)
	if len(meta) == 0 {
		return nil
	}
	return meta
}

func hasAP2MandatePart(parts []a2a.Part) bool {
	for _, p := range parts {
		kind, err := p.EffectiveKind()
		if err != nil || kind != a2a.PartKindData {
			continue
		}
		if _, ok := p.Data["mandate_bundle"]; ok {
			return true
		}
		if _, ok := p.Data[ap2a2a.DataKeyCheckoutMandateSDJWT]; ok {
			return true
		}
		if _, ok := p.Data[ap2a2a.DataKeyPaymentMandateSDJWT]; ok {
			return true
		}
	}
	return false
}

func extractMandateBundleFromCompleteRequest(req *schema.CompleteCheckoutRequest) (*ap2a2a.MandateBundle, bool, error) {
	if req == nil {
		return nil, false, nil
	}
	var block ap2bridge.AP2CheckoutBlock
	found := false
	if ok, err := schema.DecodeExtension(req.Extensions, ap2bridge.AP2BlockKey, &block); err != nil {
		return nil, false, err
	} else if ok {
		found = true
	}
	if !found && req.PaymentData != nil {
		if ok, err := schema.DecodeExtension(req.PaymentData.Extensions, ap2bridge.AP2BlockKey, &block); err != nil {
			return nil, false, err
		} else if ok {
			found = true
		}
	}
	if !found {
		return nil, false, nil
	}
	if block.CheckoutMandate == "" && block.PaymentMandate == "" &&
		block.OpenCheckoutMandate == "" && block.OpenPaymentMandate == "" {
		return nil, false, nil
	}
	mode := "direct"
	if block.OpenCheckoutMandate != "" || block.OpenPaymentMandate != "" {
		mode = "autonomous"
	}
	return &ap2a2a.MandateBundle{
		Mode:                  mode,
		OpenCheckoutMandate:   block.OpenCheckoutMandate,
		OpenPaymentMandate:    block.OpenPaymentMandate,
		ClosedCheckoutMandate: block.CheckoutMandate,
		ClosedPaymentMandate:  block.PaymentMandate,
	}, true, nil
}

func extractTaskPayload(task *a2a.Task, expectedKey string) (rawPayload json.RawMessage, isRecoverable bool, receipts *ap2a2a.ReceiptBundle, err error) {
	if task == nil {
		return nil, false, nil, fmt.Errorf("%w: nil A2A task", transport.ErrInvalidResponse)
	}

	var allParts []a2a.Part
	for _, art := range task.Artifacts {
		allParts = append(allParts, art.Parts...)
	}
	if task.Status.Message != nil {
		allParts = append(allParts, task.Status.Message.Parts...)
	}

	if recBundle, ok, rErr := a2a.ExtractAP2ReceiptBundle(allParts); rErr != nil {
		return nil, false, nil, fmt.Errorf("%w: invalid AP2 receipt DataPart: %w", transport.ErrInvalidResponse, rErr)
	} else if ok {
		receipts = recBundle
	}

	for _, part := range allParts {
		if rawErr, ok, dErr := a2a.DecodeUCPDataPart(part, a2a.DataKeyError); dErr != nil {
			return nil, false, receipts, fmt.Errorf("%w: %w", transport.ErrInvalidResponse, dErr)
		} else if ok {
			return rawErr, true, receipts, nil
		}
	}

	if expectedKey != "" {
		for _, part := range allParts {
			if raw, ok, dErr := a2a.DecodeUCPDataPart(part, expectedKey); dErr != nil {
				return nil, false, receipts, fmt.Errorf("%w: %w", transport.ErrInvalidResponse, dErr)
			} else if ok {
				return raw, false, receipts, nil
			}
		}
	}

	for _, key := range []string{
		a2a.DataKeyCheckout,
		a2a.DataKeyCart,
		a2a.DataKeyCatalog,
		a2a.DataKeyLocation,
		a2a.DataKeyAsk,
		a2a.DataKeyOrder,
	} {
		for _, part := range allParts {
			if raw, ok, dErr := a2a.DecodeUCPDataPart(part, key); dErr != nil {
				return nil, false, receipts, fmt.Errorf("%w: %w", transport.ErrInvalidResponse, dErr)
			} else if ok {
				return raw, false, receipts, nil
			}
		}
	}

	return nil, false, receipts, fmt.Errorf("%w: A2A task %q contains no UCP DataPart", transport.ErrInvalidResponse, task.ID)
}

func isCheckoutOp(op string) bool {
	switch op {
	case transport.OpCreateCheckout,
		transport.OpGetCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout:
		return true
	default:
		return false
	}
}

func isAgentCardURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasSuffix(lower, "/agent-card.json") || strings.HasSuffix(lower, ".json")
}
