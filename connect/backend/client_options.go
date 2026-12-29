package backend

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	ucpconnect "ucp.abcubed3.dev/connect"
	ucprpcv1 "ucp.abcubed3.dev/connect/gen/ucprpcv1"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const defaultRequestTimeout = 10 * time.Second

// ClientOption configures [EnvelopeHandler] and typed microservice clients in
// package backend.
type ClientOption func(*clientConfig)

type clientConfig struct {
	protocol                   ucpconnect.ProtocolMode
	allowH2C                   bool
	httpClient                 *http.Client
	allowPrivateNetworks       bool
	allowInsecureLoopback      bool
	forwardIdentityHeaders     bool
	forwardAuthorizationHeader bool
	tokenSource                identity.TokenSource
	signingKeyID               string
	signingKey                 *ecdsa.PrivateKey
	signingSigner              crypto.Signer
	verifyResponses            *signing.VerifyOptions
	retryBackoffs              []time.Duration
	clock                      func() time.Time
	telemetryHook              telemetry.Hook
	logger                     *slog.Logger
	debugLogging               bool
	requestTimeout             time.Duration
	maxResponseBytes           int64
}

func defaultClientConfig() clientConfig {
	return clientConfig{
		protocol:         ucpconnect.ProtocolGRPC,
		clock:            time.Now,
		telemetryHook:    telemetry.Nop(),
		requestTimeout:   defaultRequestTimeout,
		maxResponseBytes: transport.DefaultMaxResponseBytes,
	}
}

// WithProtocol selects the ConnectRPC wire protocol (defaults to
// [ucpconnect.ProtocolGRPC]).
func WithProtocol(mode ucpconnect.ProtocolMode) ClientOption {
	return func(c *clientConfig) {
		c.protocol = mode
	}
}

// WithH2C enables unencrypted HTTP/2 (h2c) for local development or trusted
// service-mesh sidecars while preserving SSRF dial controls and redirect
// rejection.
func WithH2C(allow bool) ClientOption {
	return func(c *clientConfig) { c.allowH2C = allow }
}

// WithHTTPClient supplies a custom base [*http.Client]. SSRF dial controls and
// redirect blocking remain enforced unless [WithAllowPrivateNetworks](true) is
// explicitly set.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *clientConfig) { c.httpClient = hc }
}

// WithAllowPrivateNetworks disables SSRF private-IP blocking and permits plain
// HTTP internal service endpoints (for trusted private meshes and test harnesses).
// ContinueURL validation remains strict unless [WithAllowInsecureLoopback](true)
// is also set.
func WithAllowPrivateNetworks(allow bool) ClientOption {
	return func(c *clientConfig) { c.allowPrivateNetworks = allow }
}

// WithAllowInsecureLoopback permits plain HTTP loopback endpoints and
// continue_url values (localhost, 127.0.0.1, [::1]) for local development.
func WithAllowInsecureLoopback(allow bool) ClientOption {
	return func(c *clientConfig) { c.allowInsecureLoopback = allow }
}

// WithForwardIdentityHeaders controls whether verified [*identity.LinkedIdentity]
// context values are serialized into outbound UCP-Identity-* headers (defaults
// to false).
func WithForwardIdentityHeaders(forward bool) ClientOption {
	return func(c *clientConfig) { c.forwardIdentityHeaders = forward }
}

// WithForwardAuthorizationHeader controls whether an inbound Authorization
// header from the caller envelope is forwarded verbatim to internal backends
// when no internal [WithTokenSource]/[WithBearerToken] is configured (defaults
// to false so external buyer Bearer tokens are never leaked to internal services).
func WithForwardAuthorizationHeader(forward bool) ClientOption {
	return func(c *clientConfig) { c.forwardAuthorizationHeader = forward }
}

// WithBearerToken attaches a static OAuth 2.0 Bearer token to outbound requests.
func WithBearerToken(token string) ClientOption {
	return func(c *clientConfig) {
		if strings.TrimSpace(token) != "" {
			c.tokenSource = identity.StaticTokenSource(token)
		}
	}
}

// WithTokenSource configures a dynamic OAuth 2.0 Bearer token source for
// outbound requests.
func WithTokenSource(ts identity.TokenSource) ClientOption {
	return func(c *clientConfig) { c.tokenSource = ts }
}

// WithSigningKey enables RFC 9421 ECDSA P-256 request signing on eligible
// non-gRPC Connect unary requests.
func WithSigningKey(keyID string, key *ecdsa.PrivateKey) ClientOption {
	return func(c *clientConfig) {
		c.signingKeyID = keyID
		c.signingKey = key
		c.signingSigner = nil
	}
}

// WithSigner enables RFC 9421 ECDSA P-256 request signing using signer on
// eligible non-gRPC Connect unary requests.
func WithSigner(keyID string, signer crypto.Signer) ClientOption {
	return func(c *clientConfig) {
		c.signingKeyID = keyID
		c.signingSigner = signer
		c.signingKey = nil
	}
}

// WithVerifyResponses enables client-side RFC 9421 response signature
// verification on eligible Connect unary responses.
func WithVerifyResponses(opts signing.VerifyOptions) ClientOption {
	return func(c *clientConfig) {
		cp := opts
		c.verifyResponses = &cp
	}
}

// WithRetryBackoffs overrides the backoff delays for transient
// [connect.CodeUnavailable] and [connect.CodeResourceExhausted] errors.
func WithRetryBackoffs(delays []time.Duration) ClientOption {
	return func(c *clientConfig) {
		if delays != nil {
			c.retryBackoffs = slices.Clone(delays)
		}
	}
}

// WithClock overrides the clock used for request signing timestamps and
// telemetry duration measurement.
func WithClock(clock func() time.Time) ClientOption {
	return func(c *clientConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithTelemetryHook attaches a [telemetry.Hook] for client spans and W3C
// traceparent/tracestate propagation.
func WithTelemetryHook(hook telemetry.Hook) ClientOption {
	return func(c *clientConfig) { c.telemetryHook = hook }
}

// WithLogger enables structured [log/slog] diagnostics via [telemetry.SlogHook].
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *clientConfig) { c.logger = logger }
}

// WithDebugLogging enables verbose [log/slog] diagnostics.
func WithDebugLogging(enabled bool) ClientOption {
	return func(c *clientConfig) { c.debugLogging = enabled }
}

// WithRequestTimeout sets a per-call timeout applied when the caller context
// does not already carry a tighter deadline.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		if d > 0 {
			c.requestTimeout = d
		}
	}
}

// WithMaxResponseBytes caps decoded Connect/gRPC response message sizes
// (defaults to [transport.DefaultMaxResponseBytes]).
func WithMaxResponseBytes(n int64) ClientOption {
	return func(c *clientConfig) {
		if n > 0 {
			c.maxResponseBytes = n
		}
	}
}

type clientRuntime struct {
	baseURL     string
	cfg         clientConfig
	hook        telemetry.Hook
	httpClient  *http.Client
	connectOpts []connect.ClientOption
	clients     map[string]*connect.Client[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse]
	urlOpts     discovery.URLValidationOptions
}

func newClientRuntime(endpoint string, opts ...ClientOption) (*clientRuntime, error) {
	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.protocol == "" {
		cfg.protocol = ucpconnect.ProtocolGRPC
	}
	if err := ucpconnect.ValidateProtocolMode(cfg.protocol); err != nil {
		return nil, fmt.Errorf("backend: %w", err)
	}
	if cfg.signingSigner != nil {
		cached, err := signing.ValidateP256Signer(cfg.signingSigner)
		if err != nil {
			return nil, fmt.Errorf("backend: invalid signer: %w", err)
		}
		cfg.signingSigner = cached
	}
	if cfg.signingKey != nil {
		if _, err := signing.ValidateP256Signer(cfg.signingKey); err != nil {
			return nil, fmt.Errorf("backend: invalid signing key: %w", err)
		}
	}
	if (cfg.signingSigner != nil || cfg.signingKey != nil) &&
		(cfg.protocol == ucpconnect.ProtocolGRPC || cfg.protocol == ucpconnect.ProtocolGRPCWeb) {
		return nil, fmt.Errorf("%w: RFC 9421 request signing requires ProtocolConnect (not %s)", transport.ErrInvalidRequest, cfg.protocol)
	}
	if cfg.verifyResponses != nil &&
		(cfg.protocol == ucpconnect.ProtocolGRPC || cfg.protocol == ucpconnect.ProtocolGRPCWeb) {
		return nil, fmt.Errorf("%w: RFC 9421 response verification requires ProtocolConnect (not %s)", transport.ErrInvalidRequest, cfg.protocol)
	}
	baseURL, err := validateBackendEndpoint(endpoint, cfg.allowPrivateNetworks, cfg.allowInsecureLoopback)
	if err != nil {
		return nil, err
	}

	hook := telemetry.Safe(cfg.telemetryHook)
	if cfg.logger != nil || cfg.debugLogging {
		hook = telemetry.NewMultiHook(
			hook,
			telemetry.NewSlogHook(cfg.logger, telemetry.WithSlogDebug(cfg.debugLogging)),
		)
	}

	httpCfg := &transport.HTTPClientConfig{
		HTTPClient:            cfg.httpClient,
		AllowPrivateNetworks:  cfg.allowPrivateNetworks,
		AllowInsecureLoopback: cfg.allowInsecureLoopback,
		SigningKeyID:          cfg.signingKeyID,
		SigningKey:            cfg.signingKey,
		SigningSigner:         cfg.signingSigner,
		TokenSource:           cfg.tokenSource,
		Clock:                 cfg.clock,
		TelemetryHook:         hook,
		RequestTimeout:        cfg.requestTimeout,
		MaxResponseBytes:      cfg.maxResponseBytes,
	}

	ctOpts := ucpconnect.ClientTransportOptions{
		AllowH2C:        cfg.allowH2C,
		VerifyResponses: cfg.verifyResponses,
	}
	var hc *http.Client
	if cfg.protocol == ucpconnect.ProtocolGRPC {
		hc = ucpconnect.NewGRPCClientHTTPClientWithOptions(httpCfg, ctOpts)
	} else {
		hc = ucpconnect.NewClientHTTPClientWithOptions(httpCfg, ctOpts)
	}

	cOpts := append(
		ucpconnect.ClientOptionsForProtocol(cfg.protocol),
		connect.WithReadMaxBytes(ucpconnect.ReadMaxBytesWithOverhead(cfg.maxResponseBytes)),
	)

	if cfg.retryBackoffs == nil {
		cfg.retryBackoffs = slices.Clone(transport.DefaultRetryBackoffs)
	}

	clients := make(map[string]*connect.Client[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse], 1+len(unaryOperationProcedures))
	clients[procedureInvoke] = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		hc, baseURL+procedureInvoke, cOpts...,
	)
	for _, item := range unaryOperationProcedures {
		clients[item.proc] = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
			hc, baseURL+item.proc, cOpts...,
		)
	}

	return &clientRuntime{
		baseURL:     baseURL,
		cfg:         cfg,
		hook:        hook,
		httpClient:  hc,
		connectOpts: cOpts,
		clients:     clients,
		urlOpts: discovery.URLValidationOptions{
			AllowInsecureLoopback: cfg.allowInsecureLoopback,
		},
	}, nil
}

func validateBackendEndpoint(raw string, allowPrivate, allowLoopback bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !allowPrivate {
		u, err := discovery.ValidateEndpointURLWithOptions(trimmed, discovery.URLValidationOptions{
			AllowInsecureLoopback: allowLoopback,
		})
		if err != nil {
			return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), err)
		}
		return u.String(), nil
	}

	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrInvalidURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), err)
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrInsecureScheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrUserinfoDisallowed)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrInvalidHostname)
	}
	if strings.EqualFold(u.Scheme, "http") && !isPrivateOrLocalHTTPHost(host) {
		return "", fmt.Errorf("backend: plaintext http endpoint %q must target a loopback, private IP, or internal hostname: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrInsecureScheme)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(trimmed, "#") {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrQueryOrFragmentDisallowed)
	}
	if strings.HasSuffix(u.Path, "/") || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("backend: invalid endpoint %q: %w", discovery.ScrubURLForTelemetry(trimmed), discovery.ErrTrailingSlashDisallowed)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	return u.String(), nil
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isPrivateOrLocalHTTPHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		return unmapped.IsLoopback() || unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() || cgnatPrefix.Contains(unmapped)
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || !strings.Contains(lower, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".localhost", ".cluster.local", ".lan", ".home.arpa"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func (rt *clientRuntime) call(
	ctx context.Context,
	op string,
	proc string,
	req *ucprpcv1.OperationRequest,
	hdrs http.Header,
) (*ucprpcv1.OperationResponse, http.Header, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	callCtx := ctx
	var cancel context.CancelFunc
	if rt.cfg.requestTimeout > 0 {
		existingDeadline, hasDeadline := ctx.Deadline()
		if !hasDeadline || rt.cfg.clock().Add(rt.cfg.requestTimeout).Before(existingDeadline) {
			callCtx, cancel = context.WithTimeout(ctx, rt.cfg.requestTimeout)
			defer cancel()
		}
	}

	start := rt.cfg.clock()
	reqID := transport.SanitizeRequestID(hdrs.Get(transport.HeaderRequestID))
	if reqID == "" {
		reqID = transport.RequestIDFromContext(callCtx)
	}
	if reqID != "" {
		callCtx = transport.ContextWithRequestID(callCtx, reqID)
	}

	spanCtx, endSpan := telemetry.StartTransportCall(callCtx, rt.hook, "client", string(rt.cfg.protocol), op)
	ev := telemetry.TransportEvent{
		Role:        "client",
		Transport:   string(rt.cfg.protocol),
		Operation:   op,
		SpecVersion: req.GetSpecVersion(),
		RequestID:   reqID,
	}
	defer func() {
		ev.Duration = rt.cfg.clock().Sub(start)
		endSpan(ev)
	}()

	cli := rt.clients[proc]
	if cli == nil {
		cli = connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
			rt.httpClient,
			rt.baseURL+proc,
			rt.connectOpts...,
		)
	}
	allowRetry := !isMutatingOp(op) || req.GetIdempotencyKey() != ""
	cresp, err := ucpconnect.DoWithRetry(spanCtx, rt.cfg.retryBackoffs, allowRetry, func(retryCtx context.Context) (*connect.Response[ucprpcv1.OperationResponse], error) {
		creq := connect.NewRequest(req)
		for k, vals := range hdrs {
			for _, v := range vals {
				creq.Header().Add(k, v)
			}
		}
		telemetry.InjectHTTP(retryCtx, rt.hook, creq.Header())
		return cli.CallUnary(retryCtx, creq)
	})
	if err != nil {
		tErr := ucpconnect.TransportErrorFromConnect(err)
		ev.StatusCode = transport.HTTPStatusForError(tErr)
		ev.Err = tErr
		return nil, nil, tErr
	}

	msg := cresp.Msg
	if msg == nil {
		msg = &ucprpcv1.OperationResponse{}
	}
	ev.StatusCode = cmp.Or(int(msg.GetStatusCode()), http.StatusOK)
	if msg.GetRecoverableError() != nil {
		ev.RecoverableDecline = true
		ev.DeclineCode = msg.GetRecoverableError().GetCode()
	}

	outHdr := headersFromMap(msg.GetHeaders())
	if outHdr == nil {
		outHdr = make(http.Header)
	}
	for k, vals := range cresp.Header() {
		if isHopByHopOrTransportHeader(k) {
			continue
		}
		if outHdr.Get(k) == "" && len(vals) > 0 {
			for _, v := range vals {
				outHdr.Add(k, v)
			}
		}
	}
	return msg, outHdr, nil
}

func (rt *clientRuntime) buildContextHeaders(ctx context.Context, src http.Header, explicitID, explicitAgent, explicitVersion string) (http.Header, string, string) {
	hdr := make(http.Header)
	call, hasCall := transport.CallFromContext(ctx)

	reqID := ""
	if src != nil {
		reqID = transport.SanitizeRequestID(src.Get(transport.HeaderRequestID))
	}
	if reqID == "" && hasCall {
		reqID = transport.SanitizeRequestID(call.RequestID)
	}
	if reqID == "" {
		reqID = transport.RequestIDFromContext(ctx)
	}
	if reqID != "" {
		hdr.Set(transport.HeaderRequestID, reqID)
	}

	specVer := strings.TrimSpace(explicitVersion)
	if specVer == "" && hasCall {
		if call.Session != nil && call.Session.Version != "" {
			specVer = call.Session.Version
		} else if call.UCPMeta != nil && call.UCPMeta.Version != "" {
			specVer = call.UCPMeta.Version
		}
	}
	if specVer == "" && src != nil {
		specVer = strings.TrimSpace(src.Get(HeaderNegotiatedVersion))
	}
	if specVer != "" {
		hdr.Set(HeaderNegotiatedVersion, specVer)
	}

	sessID := ""
	if src != nil {
		sessID = cleanHeaderValue(src.Get(HeaderSessionID))
	}
	if sessID == "" && hasCall && call.UCPMeta != nil {
		sessID = cleanHeaderValue(call.UCPMeta.SessionID)
	}
	if sessID != "" {
		hdr.Set(HeaderSessionID, sessID)
	}

	idemKey := strings.TrimSpace(explicitID)
	if idemKey == "" && src != nil {
		idemKey = strings.TrimSpace(src.Get(headerIdempotencyKey))
	}
	if idemKey == "" && hasCall {
		idemKey = strings.TrimSpace(call.IdempotencyKey)
	}
	if idemKey == "" {
		idemKey = strings.TrimSpace(transport.IdempotencyKeyFromContext(ctx))
	}
	if idemKey != "" {
		hdr.Set(headerIdempotencyKey, idemKey)
	}

	agentHdr := strings.TrimSpace(explicitAgent)
	if agentHdr == "" && src != nil {
		agentHdr = strings.TrimSpace(src.Get(headerUCPAgent))
	}
	if agentHdr != "" {
		hdr.Set(headerUCPAgent, agentHdr)
	}

	// Never leak external buyer Authorization headers raw to internal backends
	// or override an explicit internal TokenSource unless opted in.
	if rt.cfg.forwardAuthorizationHeader && rt.cfg.tokenSource == nil && src != nil {
		if auth := strings.TrimSpace(src.Get(headerAuthorization)); auth != "" {
			hdr.Set(headerAuthorization, auth)
		}
	}

	// Never forward inbound UCP-Identity-* headers verbatim; only emit them
	// when explicitly opted in and backed by an in-process LinkedIdentity.
	if rt.cfg.forwardIdentityHeaders {
		var linked *identity.LinkedIdentity
		if hasCall && call.Identity != nil {
			linked = call.Identity
		} else if id, ok := identity.FromContext(ctx); ok {
			linked = id
		}
		if linked != nil {
			injectForwardedIdentity(hdr, linked)
		}
	}

	return hdr, specVer, idemKey
}
