// Package proxy implements UCP 2026-08-25 HTTP REST, MCP Streamable HTTP, and
// Server-Sent Events (SSE) reverse-proxy handlers built atop [transport.EnvelopeEngine]
// and [ap2bridge.WrapEnvelopeHandler].
//
// Both [NewRESTProxyHandler] and [NewMCPProxyHandler] verify inbound RFC 9421
// signatures, strip verified Signature and Signature-Input headers before
// upstream forwarding, inject W3C traceparent/tracestate headers along with
// UCP-Negotiated-Version and UCP-Session-Id, enforce AP2 session locks and
// pre-forward CompleteCheckout fast-path mandate verification + RedemptionStore
// reservations, splice "ucp" (prior to SignCheckoutRaw) and "ap2" onto checkout
// JSON payloads without decoding custom merchant keys, and strip invalidated
// upstream Content-Length, Content-Digest, and ETag headers.
package proxy

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
)

const (
	defaultMaxBodyBytes     int64 = 1 << 20
	defaultMaxResponseBytes int64 = transport.DefaultMaxResponseBytes
	defaultMaxMCPSessions   int   = 1024
	streamChunkSize         int   = 4096

	headerNegotiatedVersion = "UCP-Negotiated-Version"
	headerSessionID         = "UCP-Session-Id"
	headerIdentitySubject   = "UCP-Identity-Subject"
	headerIdentityIssuer    = "UCP-Identity-Issuer"
	headerIdentityScopes    = "UCP-Identity-Scopes"
	headerIdentityClientID  = "UCP-Identity-Client-Id"
	defaultMCPEndpointPath  = "/mcp"
)

// Config holds reverse-proxy configuration shared by [NewRESTProxyHandler] and
// [NewMCPProxyHandler].
type Config struct {
	HTTPClient              *http.Client
	RoundTripper            http.RoundTripper
	BasePath                string
	AllowInsecureLoopback   bool
	AllowPrivateNetworks    bool
	WrapperOptions          []transport.WrapperOption
	AP2Config               ap2bridge.CheckoutMiddlewareConfig
	MCPSessionStore         mcp.SessionStore
	VerifyOptions           *signing.VerifyOptions
	ResponseSignOptions     *signing.SignOptions
	RequireSignatures       bool
	RequireMCPSession       bool
	requireMCPSessionSet    bool
	AcceptLegacyMeta        bool
	SessionTimeout          time.Duration
	MaxSessions             int
	MaxBodyBytes            int64
	MaxResponseBytes        int64
	ForwardIdentityHeader   bool
	StripAuthorization      bool
	UpstreamTokenSource     identity.TokenSource
	TranslateLegacyUpstream bool
}

// Option configures a [Config] passed to [NewRESTProxyHandler] or
// [NewMCPProxyHandler].
type Option func(*Config)

// WithHTTPClient injects a custom *http.Client used for upstream requests
// (HTTP redirects remain blocked and SSRF dial controls apply unless
// [WithAllowPrivateNetworks] is enabled).
func WithHTTPClient(client *http.Client) Option {
	return func(c *Config) { c.HTTPClient = client }
}

// WithRoundTripper overrides the [http.RoundTripper] used to forward requests
// to the upstream backend.
func WithRoundTripper(rt http.RoundTripper) Option {
	return func(c *Config) { c.RoundTripper = rt }
}

// WithBasePath strips prefix from inbound request paths before matching REST
// routes or forwarding MCP requests. Inbound RFC 9421 signatures are verified
// against the original request path prior to stripping.
func WithBasePath(prefix string) Option {
	return func(c *Config) {
		p := strings.TrimSpace(prefix)
		if p != "" && !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.BasePath = strings.TrimSuffix(p, "/")
	}
}

// WithAllowInsecureLoopback permits plain HTTP upstream URLs, UCP-Agent
// profiles, and continue_url redirects strictly on localhost, 127.0.0.1, and [::1].
func WithAllowInsecureLoopback(allow bool) Option {
	return func(c *Config) { c.AllowInsecureLoopback = allow }
}

// WithAllowPrivateNetworks permits loopback and private-network upstream dials.
func WithAllowPrivateNetworks(allow bool) Option {
	return func(c *Config) { c.AllowPrivateNetworks = allow }
}

// WithWrapperOptions forwards [transport.WrapperOption] values to the
// underlying [transport.EnvelopeEngine].
func WithWrapperOptions(opts ...transport.WrapperOption) Option {
	return func(c *Config) { c.WrapperOptions = append(c.WrapperOptions, opts...) }
}

// WithLogger enables structured [log/slog] diagnostics on the reverse proxy's
// underlying [transport.EnvelopeEngine] and AP2 middleware via [telemetry.SlogHook].
func WithLogger(logger *slog.Logger) Option {
	return func(c *Config) {
		c.WrapperOptions = append(c.WrapperOptions, transport.WithLogger(logger))
	}
}

// WithDebugLogging enables verbose [log/slog] diagnostics on the reverse proxy.
func WithDebugLogging(enabled bool) Option {
	return func(c *Config) {
		c.WrapperOptions = append(c.WrapperOptions, transport.WithDebugLogging(enabled))
	}
}

// WithAP2Config configures AP2 detached signing, fast-path completion
// verification, two-phase [ap2bridge.RedemptionStore] reservation, and receipt
// attachment via [ap2bridge.WrapEnvelopeHandler].
func WithAP2Config(cfg ap2bridge.CheckoutMiddlewareConfig) Option {
	return func(c *Config) { c.AP2Config = cfg }
}

// WithMCPSessionStore injects a pluggable [mcp.SessionStore] for multi-replica
// MCP Streamable HTTP session enforcement and enables session checking unless
// explicitly disabled via [WithRequireMCPSession].
func WithMCPSessionStore(store mcp.SessionStore) Option {
	return func(c *Config) {
		c.MCPSessionStore = store
		if store != nil && !c.requireMCPSessionSet {
			c.RequireMCPSession = true
		}
	}
}

// WithVerifySignatures enforces RFC 9421 + Content-Digest verification on
// inbound proxy requests using opts.
func WithVerifySignatures(opts signing.VerifyOptions) Option {
	return func(c *Config) {
		cp := opts
		c.VerifyOptions = &cp
		c.RequireSignatures = true
	}
}

// WithRequireSignatures enables RFC 9421 verification against the resolved
// UCP-Agent profile's keys when true, or disables signature enforcement
// when false.
func WithRequireSignatures(required bool) Option {
	return func(c *Config) {
		c.RequireSignatures = required
		if !required {
			c.VerifyOptions = nil
		}
	}
}

// WithSignResponses configures RFC 9421 ecdsa-p256-sha256 signing for outbound
// proxy HTTP responses, executing strictly after [transport.EnvelopeEngine] and
// [ap2bridge.WrapEnvelopeHandler] complete body splicing and invalidated
// upstream headers (Content-Length, Content-Digest, ETag, Signature,
// Signature-Input) are stripped.
func WithSignResponses(opts signing.SignOptions) Option {
	return func(c *Config) {
		cp := opts
		c.ResponseSignOptions = &cp
	}
}

// WithRequireMCPSession enforces Mcp-Session-Id validation on MCP requests.
func WithRequireMCPSession(required bool) Option {
	return func(c *Config) {
		c.RequireMCPSession = required
		c.requireMCPSessionSet = true
	}
}

// WithAcceptLegacyMeta enables fallback extraction of legacy params._meta.ucp
// metadata on inbound MCP tools/call requests during migration from
// pre-OpenRPC MCP clients (default false). Conflicting params.arguments.meta
// and params._meta.ucp values are always rejected.
func WithAcceptLegacyMeta(accept bool) Option {
	return func(c *Config) { c.AcceptLegacyMeta = accept }
}

// WithSessionTimeout configures the idle timeout for MCP sessions.
func WithSessionTimeout(d time.Duration) Option {
	return func(c *Config) {
		if d >= 0 {
			c.SessionTimeout = d
		}
	}
}

// WithMaxSessions bounds the fallback in-memory MCP session cache.
func WithMaxSessions(n int) Option {
	return func(c *Config) {
		if n > 0 {
			c.MaxSessions = n
		}
	}
}

// WithMaxBodyBytes caps inbound request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) Option {
	return func(c *Config) {
		if n > 0 {
			c.MaxBodyBytes = n
		}
	}
}

// WithMaxResponseBytes caps buffered JSON response body sizes from upstream
// (default 4 MiB). Streaming SSE responses are not buffered to this limit.
func WithMaxResponseBytes(n int64) Option {
	return func(c *Config) {
		if n > 0 {
			c.MaxResponseBytes = n
		}
	}
}

// WithTokenVerifier configures an [identity.TokenVerifier] on the proxy's
// underlying [transport.EnvelopeEngine] to verify inbound Bearer tokens.
func WithTokenVerifier(v identity.TokenVerifier) Option {
	return func(c *Config) {
		c.WrapperOptions = append(c.WrapperOptions, transport.WithTokenVerifier(v))
	}
}

// WithRequireLinkedIdentity enforces OAuth 2.0 Bearer authentication on inbound
// proxied operations (all operations when ops is empty, or the listed ops).
func WithRequireLinkedIdentity(ops ...string) Option {
	return func(c *Config) {
		c.WrapperOptions = append(c.WrapperOptions, transport.WithRequireLinkedIdentity(ops...))
	}
}

// WithForwardIdentityHeaders injects verified UCP-Identity-Subject,
// UCP-Identity-Issuer, UCP-Identity-Scopes, and UCP-Identity-Client-Id headers
// onto upstream requests when a linked identity was verified by the proxy.
// Any untrusted inbound UCP-Identity-* headers are always stripped.
func WithForwardIdentityHeaders(enabled bool) Option {
	return func(c *Config) { c.ForwardIdentityHeader = enabled }
}

// WithStripAuthorization removes the inbound Authorization header before
// forwarding requests upstream (useful when the proxy verifies Bearer tokens
// and forwards verified identity headers or exchanges for an upstream token).
func WithStripAuthorization(strip bool) Option {
	return func(c *Config) { c.StripAuthorization = strip }
}

// WithUpstreamTokenSource replaces the upstream Authorization header with a
// Bearer token supplied by ts (for example, an exchanged backend service token).
func WithUpstreamTokenSource(ts identity.TokenSource) Option {
	return func(c *Config) { c.UpstreamTokenSource = ts }
}

// WithLegacyCodecs enables the built-in down-level UCP "2026-04-08",
// "2026-01-23", and "2026-01-11" [schema.VersionCodec] adapters on the proxy's
// [transport.EnvelopeEngine] and translates legacy wire requests/responses to
// and from a canonical "2026-08-25" upstream backend before AP2 signing and
// response signing execute.
func WithLegacyCodecs() Option {
	return func(c *Config) {
		c.WrapperOptions = append(c.WrapperOptions, transport.WithLegacyCodecs())
		c.TranslateLegacyUpstream = true
	}
}

// WithTranslateLegacyUpstream enables translating negotiated legacy wire
// versions registered in the proxy's [*schema.CodecRegistry] to and from a
// canonical "2026-08-25" upstream backend.
func WithTranslateLegacyUpstream(enabled bool) Option {
	return func(c *Config) { c.TranslateLegacyUpstream = enabled }
}

type verifiedBodyKey struct{}
type sigVerifiedKey struct{}
type sseStreamStateKey struct{}
type origRequestURLKey struct{}

type resolvedProxy struct {
	cfg            Config
	upstream       *url.URL
	httpClient     *http.Client
	wrapper        *transport.ServiceWrapper
	engine         *transport.EnvelopeEngine
	hook           telemetry.Hook
	clock          func() time.Time
	allowLoopback  bool
	mcpStore       mcp.SessionStore
	requireSession bool
	respSignOpts   *signing.SignOptions
}

type probeSentinelCheckoutStore struct {
	transport.CheckoutSessionStore
}

func sameCheckoutSessionStore(a, b transport.CheckoutSessionStore) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb {
		return false
	}
	if ta.Comparable() {
		return a == b
	}
	return false
}

func buildResolvedProxy(upstreamURL string, upstreamHandler transport.EnvelopeHandler, opts ...Option) (*resolvedProxy, error) {
	var cfg Config
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = defaultMaxResponseBytes
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxMCPSessions
	}
	if cfg.MCPSessionStore != nil && !cfg.requireMCPSessionSet {
		cfg.RequireMCPSession = true
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	parsedUpstream, err := discovery.ValidateEndpointURLWithOptions(upstreamURL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("proxy: invalid upstream URL %q: %w", upstreamURL, err)
	}

	baseClient := cfg.HTTPClient
	if cfg.RoundTripper != nil {
		if baseClient != nil {
			cloned := *baseClient
			cloned.Transport = cfg.RoundTripper
			baseClient = &cloned
		} else {
			baseClient = &http.Client{Transport: cfg.RoundTripper}
		}
	}
	safeClient := transport.BuildSafeHTTPClientWithOptions(baseClient, cfg.AllowPrivateNetworks, cfg.AllowInsecureLoopback)

	probeOpts := make([]transport.WrapperOption, 0, len(cfg.WrapperOptions)+2)
	if cfg.AllowInsecureLoopback {
		probeOpts = append(probeOpts, transport.WithAllowInsecureLoopback(true))
	}
	sentinelStore := &probeSentinelCheckoutStore{}
	probeOpts = append(probeOpts, transport.WithCheckoutSessionStore(sentinelStore))
	probeOpts = append(probeOpts, cfg.WrapperOptions...)

	probeWrapper := transport.NewEnvelopeWrapper(nil, probeOpts...)
	hook := probeWrapper.TelemetryHook()
	clock := probeWrapper.Clock()
	allowLoopback := cfg.AllowInsecureLoopback || probeWrapper.AllowInsecureLoopback()

	var wrapperStore transport.CheckoutSessionStore
	if probed := probeWrapper.CheckoutSessionStore(); probed != nil && probed != sentinelStore {
		wrapperStore = probed
	}

	ap2Cfg := cfg.AP2Config
	if ap2Cfg.Telemetry == nil {
		ap2Cfg.Telemetry = hook
	}
	if ap2Cfg.VerifyOptions.Clock == nil {
		ap2Cfg.VerifyOptions.Clock = clock
	}

	var resolvedStore transport.CheckoutSessionStore
	switch {
	case ap2Cfg.CheckoutSessionStore != nil && wrapperStore != nil:
		if !sameCheckoutSessionStore(ap2Cfg.CheckoutSessionStore, wrapperStore) {
			return nil, errors.New("proxy: conflicting CheckoutSessionStore configured in WithAP2Config and WithWrapperOptions")
		}
		resolvedStore = ap2Cfg.CheckoutSessionStore
	case wrapperStore != nil:
		resolvedStore = wrapperStore
	case ap2Cfg.CheckoutSessionStore != nil:
		resolvedStore = ap2Cfg.CheckoutSessionStore
	default:
		resolvedStore = transport.NewMemoryCheckoutSessionStore(0, 0, ap2Cfg.VerifyOptions.Clock)
	}
	ap2Cfg.CheckoutSessionStore = resolvedStore

	wrapperOpts := make([]transport.WrapperOption, 0, len(cfg.WrapperOptions)+2)
	if cfg.AllowInsecureLoopback {
		wrapperOpts = append(wrapperOpts, transport.WithAllowInsecureLoopback(true))
	}
	wrapperOpts = append(wrapperOpts, cfg.WrapperOptions...)
	wrapperOpts = append(wrapperOpts, transport.WithCheckoutSessionStore(resolvedStore))

	wrappedUpstream, err := ap2bridge.WrapEnvelopeHandler(upstreamHandler, ap2Cfg)
	if err != nil {
		return nil, fmt.Errorf("proxy: wrapping upstream handler with AP2 middleware: %w", err)
	}

	wrapper := transport.NewEnvelopeWrapper(wrappedUpstream, wrapperOpts...)
	engine := wrapper.Engine()

	var respSignOpts *signing.SignOptions
	if cfg.ResponseSignOptions != nil {
		cp := *cfg.ResponseSignOptions
		if cp.Clock == nil {
			cp.Clock = clock
		}
		if cp.KeyID == "" {
			return nil, fmt.Errorf("proxy: response signing requires KeyID: %w", signing.ErrKeyNotFound)
		}
		signer := cp.Signer
		if signer == nil && cp.PrivateKey != nil {
			signer = cp.PrivateKey
		}
		cached, err := signing.ValidateP256Signer(signer)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid response signer: %w", err)
		}
		cp.Signer = cached
		cp.PrivateKey = nil
		respSignOpts = &cp
	}

	mcpStore := cfg.MCPSessionStore
	if cfg.RequireMCPSession && mcpStore == nil {
		mcpStore = mcp.NewMemorySessionStore(cfg.MaxSessions, clock)
	}

	return &resolvedProxy{
		cfg:            cfg,
		upstream:       parsedUpstream,
		httpClient:     safeClient,
		wrapper:        wrapper,
		engine:         engine,
		hook:           hook,
		clock:          clock,
		allowLoopback:  allowLoopback,
		mcpStore:       mcpStore,
		requireSession: cfg.RequireMCPSession,
		respSignOpts:   respSignOpts,
	}, nil
}

// NewRESTProxyHandler constructs a UCP 2026-08-25 HTTP/JSON reverse-proxy
// [http.Handler] forwarding validated UCP REST requests to upstreamURL.
func NewRESTProxyHandler(upstreamURL string, opts ...Option) (http.Handler, error) {
	rp := &restProxy{}
	resolved, err := buildResolvedProxy(upstreamURL, rp, opts...)
	if err != nil {
		return nil, err
	}
	rp.p = resolved

	mux := http.NewServeMux()
	mux.HandleFunc("POST /catalog/search", rp.handleOp(transport.OpSearchCatalog, true))
	mux.HandleFunc("POST /catalog/lookup", rp.handleOp(transport.OpLookupCatalog, false))
	mux.HandleFunc("POST /catalog/product", rp.handleOp(transport.OpGetProduct, false))
	mux.HandleFunc("GET /catalog/products/{id}", rp.handleOp(transport.OpGetProduct, true))
	mux.HandleFunc("GET /catalog/items/{id}", rp.handleOp(transport.OpLookupCatalogItem, true))
	mux.HandleFunc("POST /locations/search", rp.handleOp(transport.OpSearchLocations, true))
	mux.HandleFunc("GET /locations/{id}", rp.handleOp(transport.OpLookupLocation, true))
	mux.HandleFunc("POST /locations/lookup", rp.handleOp(transport.OpLookupLocations, false))
	mux.HandleFunc("POST /ask", rp.handleOp(transport.OpAsk, false))
	mux.HandleFunc("POST /carts", rp.handleOp(transport.OpCreateCart, false))
	mux.HandleFunc("GET /carts/{id}", rp.handleOp(transport.OpGetCart, true))
	mux.HandleFunc("PUT /carts/{id}", rp.handleOp(transport.OpUpdateCart, false))
	mux.HandleFunc("POST /carts/{id}/cancel", rp.handleOp(transport.OpCancelCart, true))
	mux.HandleFunc("POST /checkout-sessions", rp.handleOp(transport.OpCreateCheckout, false))
	mux.HandleFunc("GET /checkout-sessions/{id}", rp.handleOp(transport.OpGetCheckout, true))
	mux.HandleFunc("PUT /checkout-sessions/{id}", rp.handleOp(transport.OpUpdateCheckout, false))
	mux.HandleFunc("POST /checkout-sessions/{id}/complete", rp.handleOp(transport.OpCompleteCheckout, true))
	mux.HandleFunc("POST /checkout-sessions/{id}/cancel", rp.handleOp(transport.OpCancelCheckout, true))
	mux.HandleFunc("GET /orders/{id}", rp.handleOp(transport.OpGetOrder, true))
	mux.HandleFunc("PUT /orders/{id}", rp.handleOp(transport.OpUpdateOrder, false))
	mux.HandleFunc("POST /orders/{id}/cancel", rp.handleOp(transport.OpCancelOrder, true))

	var handler http.Handler = mux
	if resolved.cfg.BasePath != "" {
		handler = http.StripPrefix(resolved.cfg.BasePath, mux)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		reqID := transport.ResolveOrGenerateRequestID(ctx, r.Header)
		if reqID != "" {
			w.Header().Set(transport.HeaderRequestID, reqID)
			ctx = transport.ContextWithRequestID(ctx, reqID)
		}
		ctx = telemetry.ExtractHTTP(ctx, resolved.hook, r.Header)
		if resolved.cfg.RequireSignatures || resolved.cfg.VerifyOptions != nil {
			if ctx != r.Context() {
				r = r.WithContext(ctx)
			}
			verifyRes, _, nextCtx, verifiedBody, err := verifyInboundRequest(
				r,
				resolved.cfg.MaxBodyBytes,
				r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodDelete,
				resolved.cfg.VerifyOptions,
				resolved.wrapper,
				transport.TransportREST,
			)
			if err != nil {
				transport.WriteJSONError(w, err)
				return
			}
			ctx = context.WithValue(nextCtx, sigVerifiedKey{}, true)
			if verifyRes != nil {
				ctx = context.WithValue(ctx, verifiedBodyKey{}, verifiedBody)
			}
		}
		if ctx != r.Context() {
			r = r.WithContext(ctx)
		}
		handler.ServeHTTP(w, r)
	}), nil
}

type inboundHTTPReqKey struct{}

type restProxy struct {
	p *resolvedProxy
}

func (rp *restProxy) handleOp(op string, allowEmpty bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := readInboundBody(r, rp.p.cfg.MaxBodyBytes, allowEmpty)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		resID := r.PathValue("id")
		if resID != "" {
			if err := transport.ValidateResourceID(resID); err != nil {
				transport.WriteJSONError(w, err)
				return
			}
		}
		hdrs := r.Header.Clone()
		stripSpoofableMetaHeaders(hdrs)
		env := &transport.OperationEnvelope{
			Operation:  op,
			ResourceID: resID,
			Meta: transport.RequestMeta{
				Transport:          transport.TransportREST,
				Operation:          op,
				ResourceID:         resID,
				RequestID:          transport.RequestIDFromContext(r.Context()),
				AgentProfileHeader: r.Header.Get("UCP-Agent"),
				IdempotencyKey:     r.Header.Get("Idempotency-Key"),
				RawRequest:         rawBody,
				Headers:            hdrs,
			},
			RawRequest: rawBody,
		}
		ctx := context.WithValue(r.Context(), inboundHTTPReqKey{}, r)
		res, err := rp.p.engine.HandleEnvelope(ctx, env)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		writeRESTResult(w, r, op, res, rp.p.respSignOpts)
	}
}

func (rp *restProxy) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	inbound, _ := ctx.Value(inboundHTTPReqKey{}).(*http.Request)
	if inbound == nil {
		return nil, fmt.Errorf("%w: missing inbound HTTP request context", transport.ErrInvalidRequest)
	}

	rawCodec := rp.p.rawCodecFor(env.SpecVersion)
	reqBody := env.RawRequest
	outEnv := env
	if rawCodec != nil {
		if len(bytes.TrimSpace(reqBody)) > 0 {
			normBody, normErr := rawCodec.NormalizeRequestJSON(env.Operation, reqBody)
			if normErr != nil {
				return nil, fmt.Errorf("%w: translating %s request: %w", transport.ErrInvalidRequest, env.SpecVersion, normErr)
			}
			reqBody = normBody
		}
		cpEnv := *env
		cpEnv.SpecVersion = schema.SpecVersion
		outEnv = &cpEnv
	}

	targetURL := joinUpstreamPath(rp.p.upstream, inbound.URL.EscapedPath(), inbound.URL.RawQuery)
	outReq, err := buildUpstreamRequest(ctx, targetURL, inbound, reqBody, outEnv, rp.p.hook, rp.p.cfg)
	if err != nil {
		return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_request_error", err.Error(), err)
	}
	if rawCodec != nil {
		if !bytes.Equal(reqBody, env.RawRequest) {
			outReq.Header.Del("Content-Digest")
		}
		if agentHdr := outReq.Header.Get("UCP-Agent"); agentHdr != "" {
			if parsed, pErr := signing.ParseUCPAgentWithOptions(agentHdr, rp.p.allowLoopback); pErr == nil && parsed.Version != "" && parsed.Version != schema.SpecVersion {
				if rewritten, fErr := signing.FormatUCPAgentWithOptions(parsed.Profile, schema.SpecVersion, rp.p.allowLoopback); fErr == nil {
					outReq.Header.Set("UCP-Agent", rewritten)
				}
			}
		}
	}

	resp, err := rp.p.httpClient.Do(outReq) // #nosec G107,G704 -- URL validated by discovery and dialer guarded by SSRFDialControl
	if err != nil {
		return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_error", err.Error(), err)
	}
	body, readErr := readLimitedResponse(resp.Body, rp.p.cfg.MaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, transport.NewStatusError(http.StatusBadGateway, "redirect_blocked", fmt.Sprintf("upstream redirect HTTP %d blocked", resp.StatusCode), discovery.ErrRedirectBlocked)
	}
	if resp.StatusCode >= 400 {
		return nil, transport.DecodeHTTPError(resp.StatusCode, body)
	}

	hdr := cloneSanitizedHeaders(resp.Header)
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: rp.p.allowLoopback}
	if rec, ok, recErr := transport.TryDecodeRecoverableErrorWithOptions(body, urlOpts); ok {
		if recErr != nil {
			return nil, recErr
		}
		clearInvalidatedHeaders(hdr)
		return &transport.RawCallResult{
			StatusCode:  resp.StatusCode,
			Headers:     hdr,
			Recoverable: rec.Raw,
		}, nil
	}

	if isCheckoutOp(env.Operation) && len(bytes.TrimSpace(body)) > 0 && rp.p.needsPreScrubCheckoutMessages(env) {
		body = preScrubCheckoutMessages(body)
	}

	if rawCodec != nil && len(bytes.TrimSpace(body)) > 0 {
		// Attach canonical ucp metadata before down-conversion so legacy wire
		// responses carry the negotiated version's ucp shape prior to AP2
		// SignCheckoutRaw hashing.
		if env.Session != nil {
			if top, pErr := schema.ParseTopLevelEnvelope(body); pErr == nil {
				if _, hasUCP := top["ucp"]; !hasUCP {
					resID := cmp.Or(decodeJSONString(top["id"]), env.ResourceID)
					if ucpBytes, mErr := json.Marshal(env.Session.ToUCPMeta(resID)); mErr == nil {
						if spliced, sErr := schema.SpliceTopLevelFields(body, map[string]json.RawMessage{"ucp": ucpBytes}); sErr == nil {
							body = spliced
						}
					}
				}
			}
		}
		downBody, downErr := rawCodec.DownconvertResponseJSON(env.Operation, body)
		if downErr != nil {
			return nil, fmt.Errorf("proxy: down-converting %s response: %w", env.SpecVersion, downErr)
		}
		body = downBody
		clearInvalidatedHeaders(hdr)
	}

	return &transport.RawCallResult{
		StatusCode: resp.StatusCode,
		Headers:    hdr,
		RawBody:    body,
	}, nil
}

func (p *resolvedProxy) rawCodecFor(version string) schema.RawVersionCodec {
	if p == nil || !p.cfg.TranslateLegacyUpstream || version == "" || version == schema.SpecVersion {
		return nil
	}
	reg := p.wrapper.CodecRegistry()
	if reg == nil {
		return nil
	}
	c, ok := reg.Codec(version)
	if !ok || c == nil {
		return nil
	}
	rc, _ := c.(schema.RawVersionCodec)
	return rc
}

func writeRESTResult(w http.ResponseWriter, r *http.Request, op string, res *transport.RawCallResult, respSignOpts *signing.SignOptions) {
	if res == nil {
		transport.WriteJSONError(w, fmt.Errorf("%w: empty proxy result", transport.ErrInvalidRequest))
		return
	}
	stripInvalidated := isCheckoutOp(op) || op == transport.OpAsk || res.Recoverable != nil || respSignOpts != nil
	copyResponseHeaders(w.Header(), res.Headers, stripInvalidated)
	if reqID := transport.RequestIDFromContext(r.Context()); reqID != "" {
		w.Header().Set(transport.HeaderRequestID, reqID)
	}
	if respSignOpts != nil {
		w.Header().Del("Signature")
		w.Header().Del("Signature-Input")
	}
	if len(res.RawBody) > 0 && w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	status := cmp.Or(res.StatusCode, http.StatusOK)
	if respSignOpts != nil {
		if err := signing.SignResponseHeaders(w.Header(), status, res.RawBody, r, *respSignOpts); err != nil {
			w.Header().Del("Content-Digest")
			w.Header().Del("Signature")
			w.Header().Del("Signature-Input")
			transport.WriteJSONError(w, fmt.Errorf("proxy: signing response: %w", err))
			return
		}
	}
	w.WriteHeader(status)
	if len(res.RawBody) > 0 {
		_, _ = w.Write(res.RawBody) // #nosec G705 -- JSON API response with nosniff header
	}
}

// NewMCPProxyHandler constructs a UCP 2026-08-25 MCP 2025-06-18 Streamable HTTP
// reverse-proxy [http.Handler] fronting upstreamURL, with multi-replica
// [mcp.SessionStore] enforcement, JSON structuredContent splicing, line-by-line
// checkout SSE transformation, and unbuffered http.Flusher-preserving streaming.
func NewMCPProxyHandler(upstreamURL string, opts ...Option) (http.Handler, error) {
	mp := &mcpProxy{}
	resolved, err := buildResolvedProxy(upstreamURL, mp, opts...)
	if err != nil {
		return nil, err
	}
	mp.p = resolved
	mp.targetPath = resolveMCPTargetPath(resolved.upstream)

	var inner http.Handler = http.HandlerFunc(mp.serveMCP)
	if resolved.cfg.BasePath != "" {
		inner = http.StripPrefix(resolved.cfg.BasePath, inner)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		reqID := transport.ResolveOrGenerateRequestID(ctx, r.Header)
		if reqID != "" {
			w.Header().Set(transport.HeaderRequestID, reqID)
			ctx = transport.ContextWithRequestID(ctx, reqID)
		}
		ctx = telemetry.ExtractHTTP(ctx, resolved.hook, r.Header)
		if resolved.cfg.BasePath != "" && r.URL != nil {
			origURL := *r.URL
			ctx = context.WithValue(ctx, origRequestURLKey{}, &origURL)
		}
		if ctx != r.Context() {
			r = r.WithContext(ctx)
		}
		inner.ServeHTTP(w, r)
	}), nil
}

type mcpProxy struct {
	p          *resolvedProxy
	targetPath string
}

func (mp *mcpProxy) serveMCP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || !mp.isAllowedPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodDelete:
		mp.handleDelete(w, r)
	case http.MethodGet:
		mp.handleGet(w, r)
	case http.MethodPost:
		mp.handlePost(w, r)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (mp *mcpProxy) handleGet(w http.ResponseWriter, r *http.Request) {
	var owner string
	if mp.p.cfg.RequireSignatures || mp.p.cfg.VerifyOptions != nil {
		verifyRes, _, nextCtx, _, err := verifyInboundRequest(
			r,
			mp.p.cfg.MaxBodyBytes,
			false,
			mp.p.cfg.VerifyOptions,
			mp.p.wrapper,
			transport.TransportMCP,
		)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		r = r.WithContext(context.WithValue(nextCtx, sigVerifiedKey{}, true))
		owner = sessionOwner(r, verifyRes)
	}
	if mp.p.requireSession {
		sid := r.Header.Get(mcp.HeaderSessionID)
		if err := mp.validateSession(r.Context(), sid, owner); err != nil {
			transport.WriteJSONError(w, err)
			return
		}
	}
	mp.forwardPassthrough(w, r, nil, false, "", false)
}

func (mp *mcpProxy) handleDelete(w http.ResponseWriter, r *http.Request) {
	var owner string
	if mp.p.cfg.RequireSignatures || mp.p.cfg.VerifyOptions != nil {
		verifyRes, _, nextCtx, _, err := verifyInboundRequest(
			r,
			mp.p.cfg.MaxBodyBytes,
			false,
			mp.p.cfg.VerifyOptions,
			mp.p.wrapper,
			transport.TransportMCP,
		)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		r = r.WithContext(context.WithValue(nextCtx, sigVerifiedKey{}, true))
		owner = sessionOwner(r, verifyRes)
	}
	if !mp.p.requireSession {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	sid := r.Header.Get(mcp.HeaderSessionID)
	if sid == "" {
		telemetry.RecordMCPSession(r.Context(), mp.p.hook, telemetry.MCPSessionEvent{
			Event:      "delete_rejected",
			ReasonCode: "missing_session_id",
			Err:        transport.ErrInvalidRequest,
		})
		http.Error(w, "missing Mcp-Session-Id", http.StatusBadRequest)
		return
	}
	err := mp.p.mcpStore.Delete(r.Context(), sid, owner)
	if err != nil {
		reason := "session_delete_error"
		if errors.Is(err, transport.ErrNotFound) {
			reason = "session_not_found"
		} else if errors.Is(err, transport.ErrUnauthorized) {
			reason = "session_owner_mismatch"
		}
		telemetry.RecordMCPSession(r.Context(), mp.p.hook, telemetry.MCPSessionEvent{
			Event:      "delete_rejected",
			SessionID:  sid,
			ReasonCode: reason,
			Err:        err,
		})
		if errors.Is(err, transport.ErrNotFound) {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		transport.WriteJSONError(w, err)
		return
	}
	telemetry.RecordMCPSession(r.Context(), mp.p.hook, telemetry.MCPSessionEvent{
		Event:     "deleted",
		SessionID: sid,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (mp *mcpProxy) handlePost(w http.ResponseWriter, r *http.Request) {
	var (
		verifyRes *signing.VerifyResult
		owner     string
		body      []byte
		err       error
	)
	if mp.p.cfg.RequireSignatures || mp.p.cfg.VerifyOptions != nil {
		var nextCtx context.Context
		verifyRes, _, nextCtx, body, err = verifyInboundRequest(
			r,
			mp.p.cfg.MaxBodyBytes,
			true,
			mp.p.cfg.VerifyOptions,
			mp.p.wrapper,
			transport.TransportMCP,
		)
		if err != nil {
			writeMCPRPCError(w, transport.HTTPStatusForError(err), nil, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		r = r.WithContext(context.WithValue(nextCtx, sigVerifiedKey{}, true))
		owner = sessionOwner(r, verifyRes)
	} else {
		body, err = readInboundBody(r, mp.p.cfg.MaxBodyBytes, false)
		if err != nil {
			var stErr *transport.StatusError
			if errors.As(err, &stErr) && stErr.StatusCode == http.StatusRequestEntityTooLarge {
				writeMCPRPCError(w, http.StatusRequestEntityTooLarge, nil, mcp.CodeInvalidRequest, "request body exceeds limit")
				return
			}
			writeMCPRPCError(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, err.Error())
			return
		}
	}

	if err := rejectCaseFoldingDuplicateProtocolKeys(body, "jsonrpc", "id", "method", "params"); err != nil {
		writeMCPRPCError(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, err.Error())
		return
	}
	var rpcReq mcp.RPCRequest
	if err := unmarshalStrictJSON(body, &rpcReq); err != nil {
		writeMCPRPCError(w, http.StatusBadRequest, nil, mcp.CodeParseError, "invalid JSON-RPC payload")
		return
	}
	rpcReq.ID = sanitizeRPCID(rpcReq.ID)
	if rpcReq.JSONRPC != mcp.JSONRPCVersion || rpcReq.Method == "" {
		writeMCPRPCError(w, http.StatusBadRequest, rpcReq.ID, mcp.CodeInvalidRequest, "invalid JSON-RPC 2.0 envelope")
		return
	}

	if mp.p.requireSession && rpcReq.Method != mcp.MethodInitialize {
		sid := r.Header.Get(mcp.HeaderSessionID)
		if err := mp.validateSession(r.Context(), sid, owner); err != nil {
			switch {
			case errors.Is(err, transport.ErrNotFound):
				writeMCPRPCError(w, http.StatusNotFound, rpcReq.ID, mcp.CodeAppNotFound, err.Error())
			case errors.Is(err, transport.ErrUnauthorized):
				writeMCPRPCError(w, http.StatusUnauthorized, rpcReq.ID, mcp.CodeAppUnauthorized, err.Error())
			default:
				writeMCPRPCError(w, http.StatusBadRequest, rpcReq.ID, mcp.CodeInvalidRequest, err.Error())
			}
			return
		}
	}

	if rpcReq.Method == mcp.MethodToolsCall {
		if len(bytes.TrimSpace(rpcReq.Params)) > 0 {
			if err := rejectCaseFoldingDuplicateProtocolKeys(rpcReq.Params, "name", "arguments", "_meta"); err != nil {
				writeMCPRPCError(w, http.StatusBadRequest, rpcReq.ID, mcp.CodeInvalidParams, err.Error())
				return
			}
		}
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      map[string]any  `json:"_meta"`
		}
		if len(bytes.TrimSpace(rpcReq.Params)) > 0 {
			if err := unmarshalStrictJSON(rpcReq.Params, &params); err != nil {
				writeMCPRPCError(w, http.StatusBadRequest, rpcReq.ID, mcp.CodeInvalidParams, "invalid tools/call params")
				return
			}
		}
		if len(params.Meta) > 0 {
			ctx := telemetry.ExtractMeta(r.Context(), mp.p.hook, params.Meta)
			if ctx != r.Context() {
				r = r.WithContext(ctx)
			}
		}
		if isUCPOp(params.Name) {
			mp.handleUCPToolCall(w, r, body, rpcReq, params.Name, params.Arguments, params.Meta)
			return
		}
		// Passthrough non-UCP tools/call: preserve params.arguments.meta
		// untouched and inject W3C traceparent/tracestate into params._meta.
		updatedBody := injectRPCParamsMetaTrace(r.Context(), mp.p.hook, body)
		bodyModified := !bytes.Equal(updatedBody, body)
		body = updatedBody
		isInit := mp.p.requireSession && rpcReq.Method == mcp.MethodInitialize
		mp.forwardPassthrough(w, r, body, isInit, owner, bodyModified)
		return
	}

	isInit := mp.p.requireSession && rpcReq.Method == mcp.MethodInitialize
	mp.forwardPassthrough(w, r, body, isInit, owner, false)
}

func (mp *mcpProxy) handleUCPToolCall(
	w http.ResponseWriter,
	r *http.Request,
	rawRPCBody []byte,
	rpcReq mcp.RPCRequest,
	op string,
	rawArgs json.RawMessage,
	paramsMeta map[string]any,
) {
	hdrs := r.Header.Clone()
	stripSpoofableMetaHeaders(hdrs)
	strippedArgs, meta, err := mcp.ResolveCallRequestMeta(rawArgs, paramsMeta, hdrs, mp.p.cfg.AcceptLegacyMeta)
	if err != nil {
		writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
		return
	}

	var resID string
	var opReq json.RawMessage
	switch op {
	case transport.OpSearchCatalog,
		transport.OpLookupCatalog,
		transport.OpSearchLocations,
		transport.OpLookupLocations,
		transport.OpAsk,
		transport.OpCreateCart,
		transport.OpCreateCheckout:
		opReq = strippedArgs
	case transport.OpGetProduct:
		id, _, err := splitMCPIDAndBody(strippedArgs)
		if err != nil {
			writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		resID = id
		opReq = strippedArgs
	case transport.OpLookupCatalogItem,
		transport.OpLookupLocation,
		transport.OpGetCart,
		transport.OpCancelCart,
		transport.OpGetCheckout,
		transport.OpCancelCheckout,
		transport.OpGetOrder,
		transport.OpCancelOrder:
		id, _, err := splitMCPIDAndBody(strippedArgs)
		if err != nil {
			writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		resID = id
	case transport.OpUpdateCart,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout:
		id, reqBody, err := splitMCPIDAndBody(strippedArgs)
		if err != nil {
			writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		resID = id
		opReq = reqBody
	case transport.OpUpdateOrder:
		id, reqBody, err := splitMCPIDAndOrderBody(strippedArgs)
		if err != nil {
			writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		resID = id
		opReq = reqBody
	}

	if resID != "" {
		if err := transport.ValidateResourceID(resID); err != nil {
			writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
	}

	meta.Operation = op
	meta.ResourceID = resID
	meta.RequestID = transport.RequestIDFromContext(r.Context())
	meta.RawRequest = opReq

	env := &transport.OperationEnvelope{
		Operation:  op,
		ResourceID: resID,
		Meta:       meta,
		RawRequest: opReq,
	}

	flusher, _ := w.(http.Flusher)
	sseState := &mcpSSEState{
		w:          w,
		flusher:    flusher,
		rawRPCBody: rawRPCBody,
		rpcReqID:   rpcReq.ID,
	}
	ctx := context.WithValue(r.Context(), inboundHTTPReqKey{}, r)
	ctx = context.WithValue(ctx, sseStreamStateKey{}, sseState)

	res, err := mp.p.engine.HandleEnvelope(ctx, env)
	if sseState.respBody != nil {
		defer func() { _ = sseState.respBody.Close() }()
	}

	if err != nil {
		var rawErr *mcpPassthroughError
		if errors.As(err, &rawErr) {
			copyResponseHeaders(w.Header(), rawErr.headers, false)
			if w.Header().Get("Content-Type") == "" {
				w.Header().Set("Content-Type", "application/json")
			}
			w.WriteHeader(cmp.Or(rawErr.statusCode, http.StatusOK))
			_, _ = w.Write(rawErr.body)
			return
		}
		if errors.Is(err, errSSEStreamTerminated) {
			return
		}
		if sseState.headersWritten {
			// HTTP 200 text/event-stream headers were already flushed for earlier frames.
			writeMCPSSEErrorFrame(w, flusher, rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		if errors.Is(err, identity.ErrInvalidToken) || errors.Is(err, identity.ErrInsufficientScope) {
			w.Header().Set("WWW-Authenticate", identity.FormatWWWAuthenticate(err))
		}
		writeMCPRPCError(w, transport.HTTPStatusForError(err), rpcReq.ID, mapTransportErrorToRPCCode(err), err.Error())
		return
	}

	if sseState.isSSE {
		if !sseState.headersWritten {
			sseState.writeHeaders(res.StatusCode, res.Headers)
		}
		wrappedFrame, wErr := rewrapMCPToolResult(sseState.resultTemplate, rpcReq.ID, res.RawBody)
		if wErr != nil {
			writeMCPSSEErrorFrame(w, flusher, rpcReq.ID, mcp.CodeInternalError, wErr.Error())
			return
		}
		writeSSEEvent(w, flusher, sseState.eventMetaLines, wrappedFrame)
		mp.drainRemainingSSEFrames(r.Context(), sseState, env)
		return
	}

	wrappedRPC, wErr := rewrapMCPToolResult(sseState.resultTemplate, rpcReq.ID, res.RawBody)
	if wErr != nil {
		writeMCPRPCError(w, http.StatusInternalServerError, rpcReq.ID, mcp.CodeInternalError, wErr.Error())
		return
	}
	copyResponseHeaders(w.Header(), res.Headers, true)
	if reqID := transport.RequestIDFromContext(r.Context()); reqID != "" {
		w.Header().Set(transport.HeaderRequestID, reqID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	status := cmp.Or(res.StatusCode, http.StatusOK)
	if mp.p.respSignOpts != nil {
		w.Header().Del("Signature")
		w.Header().Del("Signature-Input")
		if err := signing.SignResponseHeaders(w.Header(), status, wrappedRPC, r, *mp.p.respSignOpts); err != nil {
			w.Header().Del("Content-Digest")
			w.Header().Del("Signature")
			w.Header().Del("Signature-Input")
			writeMCPRPCError(w, http.StatusInternalServerError, rpcReq.ID, mcp.CodeInternalError, "failed to sign response")
			return
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(wrappedRPC) // #nosec G705 -- JSON-RPC response with application/json and nosniff
}

func (mp *mcpProxy) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	inbound, _ := ctx.Value(inboundHTTPReqKey{}).(*http.Request)
	sseState, _ := ctx.Value(sseStreamStateKey{}).(*mcpSSEState)
	if inbound == nil || sseState == nil {
		return nil, fmt.Errorf("%w: missing inbound MCP request context", transport.ErrInvalidRequest)
	}

	targetURL := joinMCPUpstreamURL(mp.p.upstream, mp.targetPath, inbound.URL.RawQuery)

	// Legacy wire versions (proxy.WithLegacyCodecs): translate tool arguments
	// to the canonical upstream version and down-convert results below, before
	// any AP2 wrapper hashes the response.
	rawCodec := mp.p.rawCodecFor(env.SpecVersion)
	rpcBody := sseState.rawRPCBody
	outEnv := env
	if rawCodec != nil {
		translated, tErr := translateMCPToolCallToCanonical(rawCodec, env.Operation, rpcBody)
		if tErr != nil {
			return nil, fmt.Errorf("%w: translating %s request: %w", transport.ErrInvalidRequest, env.SpecVersion, tErr)
		}
		rpcBody = translated
		cpEnv := *env
		cpEnv.SpecVersion = schema.SpecVersion
		outEnv = &cpEnv
	}
	outBody := injectRPCParamsMetaTrace(ctx, mp.p.hook, rpcBody)
	outReq, err := buildUpstreamRequest(ctx, targetURL, inbound, outBody, outEnv, mp.p.hook, mp.p.cfg)
	if err != nil {
		return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_request_error", err.Error(), err)
	}
	if !bytes.Equal(outBody, sseState.rawRPCBody) {
		outReq.Header.Del("Content-Digest")
	}
	if rawCodec != nil {
		if agentHdr := outReq.Header.Get("UCP-Agent"); agentHdr != "" {
			if parsed, pErr := signing.ParseUCPAgentWithOptions(agentHdr, mp.p.allowLoopback); pErr == nil && parsed.Version != "" && parsed.Version != schema.SpecVersion {
				if rewritten, fErr := signing.FormatUCPAgentWithOptions(parsed.Profile, schema.SpecVersion, mp.p.allowLoopback); fErr == nil {
					outReq.Header.Set("UCP-Agent", rewritten)
				}
			}
		}
	}

	res, err := mp.forwardToolCall(ctx, env, outReq, sseState)
	if err != nil || rawCodec == nil || res == nil || res.Recoverable != nil || len(bytes.TrimSpace(res.RawBody)) == 0 {
		return res, err
	}
	body := res.RawBody
	if env.Session != nil {
		if top, pErr := schema.ParseTopLevelEnvelope(body); pErr == nil {
			if _, hasUCP := top["ucp"]; !hasUCP {
				resID := cmp.Or(decodeJSONString(top["id"]), env.ResourceID)
				if ucpBytes, mErr := json.Marshal(env.Session.ToUCPMeta(resID)); mErr == nil {
					if spliced, sErr := schema.SpliceTopLevelFields(body, map[string]json.RawMessage{"ucp": ucpBytes}); sErr == nil {
						body = spliced
					}
				}
			}
		}
	}
	downBody, downErr := rawCodec.DownconvertResponseJSON(env.Operation, body)
	if downErr != nil {
		return nil, fmt.Errorf("proxy: down-converting %s response: %w", env.SpecVersion, downErr)
	}
	res.RawBody = downBody
	if res.Headers != nil {
		clearInvalidatedHeaders(res.Headers)
	}
	return res, nil
}

func (mp *mcpProxy) forwardToolCall(ctx context.Context, env *transport.OperationEnvelope, outReq *http.Request, sseState *mcpSSEState) (*transport.RawCallResult, error) {
	resp, err := mp.p.httpClient.Do(outReq) // #nosec G107,G704 -- URL validated by discovery and dialer guarded by SSRFDialControl
	if err != nil {
		return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_error", err.Error(), err)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, transport.NewStatusError(http.StatusBadGateway, "redirect_blocked", fmt.Sprintf("upstream redirect HTTP %d blocked", resp.StatusCode), discovery.ErrRedirectBlocked)
	}
	if resp.StatusCode >= 400 {
		errBody, readErr := readLimitedResponse(resp.Body, mp.p.cfg.MaxResponseBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		return nil, transport.DecodeHTTPError(resp.StatusCode, errBody)
	}

	mediaType := parseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/event-stream" {
		return mp.handleMCPSSEResponse(ctx, env, resp, sseState)
	}

	body, readErr := readLimitedResponse(resp.Body, mp.p.cfg.MaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}

	hdr := cloneSanitizedHeaders(resp.Header)
	var rpcResp mcp.RPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("%w: invalid upstream JSON-RPC response: %w", transport.ErrInvalidRequest, err)
	}
	return mp.parseMCPToolRPCResult(env, resp.StatusCode, hdr, body, &rpcResp, sseState)
}

func (mp *mcpProxy) handleMCPSSEResponse(ctx context.Context, env *transport.OperationEnvelope, resp *http.Response, sseState *mcpSSEState) (*transport.RawCallResult, error) {
	sseState.isSSE = true
	sseState.respBody = resp.Body
	sseState.reader = bufio.NewReader(resp.Body)
	hdr := cloneSanitizedHeaders(resp.Header)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ev, err := readNextSSEEvent(sseState.reader, mp.p.cfg.MaxResponseBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: SSE stream ended without JSON-RPC result", errSSEStreamTerminated)
			}
			return nil, fmt.Errorf("%w: reading upstream SSE frame: %w", errSSEStreamTerminated, err)
		}

		if len(ev.data) == 0 || bytes.Equal(ev.data, []byte("[DONE]")) {
			sseState.writeHeaders(resp.StatusCode, hdr)
			writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
			continue
		}

		var rpcResp mcp.RPCResponse
		if jsonErr := json.Unmarshal(ev.data, &rpcResp); jsonErr != nil || (len(rpcResp.Result) == 0 && rpcResp.Error == nil) {
			sseState.writeHeaders(resp.StatusCode, hdr)
			writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
			continue
		}

		if rpcResp.Error != nil {
			sseState.writeHeaders(resp.StatusCode, hdr)
			writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
			return nil, fmt.Errorf("%w: upstream returned JSON-RPC error %d", errSSEStreamTerminated, rpcResp.Error.Code)
		}

		sseState.eventMetaLines = ev.metaLines
		res, parseErr := mp.parseMCPToolRPCResult(env, resp.StatusCode, hdr, ev.data, &rpcResp, sseState)
		if parseErr != nil {
			var rawErr *mcpPassthroughError
			if errors.As(parseErr, &rawErr) {
				sseState.writeHeaders(resp.StatusCode, hdr)
				writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
				return nil, fmt.Errorf("%w: %w", errSSEStreamTerminated, parseErr)
			}
			return nil, parseErr
		}
		return res, nil
	}
}

func (mp *mcpProxy) drainRemainingSSEFrames(ctx context.Context, sseState *mcpSSEState, env *transport.OperationEnvelope) {
	if sseState == nil || sseState.reader == nil {
		return
	}
	for {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		ev, err := readNextSSEEvent(sseState.reader, mp.p.cfg.MaxResponseBytes)
		if err != nil {
			return
		}
		if len(ev.data) == 0 || bytes.Equal(ev.data, []byte("[DONE]")) {
			writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
			continue
		}
		var rpcResp mcp.RPCResponse
		if jsonErr := json.Unmarshal(ev.data, &rpcResp); jsonErr != nil {
			writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
			continue
		}
		if len(rpcResp.Result) > 0 {
			if isCheckoutOp(env.Operation) && bytes.Equal(bytes.TrimSpace(rpcResp.ID), bytes.TrimSpace(sseState.rpcReqID)) {
				writeMCPSSEErrorFrame(sseState.w, sseState.flusher, sseState.rpcReqID, mcp.CodeInternalError, "unexpected duplicate result frame in SSE stream")
				return
			}
			writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
			continue
		}
		writeRawSSEEvent(sseState.w, sseState.flusher, ev.rawLines)
	}
}

func (mp *mcpProxy) parseMCPToolRPCResult(env *transport.OperationEnvelope, statusCode int, hdr http.Header, rpcBody []byte, rpcResp *mcp.RPCResponse, sseState *mcpSSEState) (*transport.RawCallResult, error) {
	op := ""
	if env != nil {
		op = env.Operation
	}
	if rpcResp.Error != nil {
		return nil, &mcpPassthroughError{
			statusCode: statusCode,
			headers:    hdr,
			body:       rpcBody,
		}
	}
	tpl, payload, isErrResult, ok := unwrapMCPToolResult(rpcResp.Result)
	if !ok {
		if isErrResult {
			return nil, &mcpPassthroughError{
				statusCode: statusCode,
				headers:    hdr,
				body:       rpcBody,
			}
		}
		if !isCheckoutOp(op) {
			sseState.resultTemplate = tpl
			clearInvalidatedHeaders(hdr)
			return &transport.RawCallResult{
				StatusCode: statusCode,
				Headers:    hdr,
			}, nil
		}
		return nil, fmt.Errorf("%w: upstream MCP tools/call result missing structuredContent or JSON text", transport.ErrInvalidRequest)
	}
	sseState.resultTemplate = tpl

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: mp.p.allowLoopback}
	if rec, isRec, recErr := transport.TryDecodeRecoverableErrorWithOptions(payload, urlOpts); isRec {
		if recErr != nil {
			return nil, recErr
		}
		clearInvalidatedHeaders(hdr)
		return &transport.RawCallResult{
			StatusCode:  statusCode,
			Headers:     hdr,
			Recoverable: rec.Raw,
		}, nil
	}
	if isErrResult {
		return nil, &mcpPassthroughError{
			statusCode: statusCode,
			headers:    hdr,
			body:       rpcBody,
		}
	}

	if isCheckoutOp(op) && mp.p.needsPreScrubCheckoutMessages(env) {
		payload = preScrubCheckoutMessages(payload)
	}
	clearInvalidatedHeaders(hdr)
	return &transport.RawCallResult{
		StatusCode: statusCode,
		Headers:    hdr,
		RawBody:    payload,
	}, nil
}

func (mp *mcpProxy) forwardPassthrough(w http.ResponseWriter, r *http.Request, body []byte, mintOnInit bool, owner string, bodyModified bool) {
	targetURL := joinMCPUpstreamURL(mp.p.upstream, mp.targetPath, r.URL.RawQuery)
	outReq, err := buildUpstreamRequest(r.Context(), targetURL, r, body, nil, mp.p.hook, mp.p.cfg)
	if err != nil {
		transport.WriteJSONError(w, transport.NewStatusError(http.StatusBadGateway, "upstream_request_error", err.Error(), err))
		return
	}
	if mintOnInit {
		outReq.Header.Del(mcp.HeaderSessionID)
	}
	if bodyModified {
		outReq.Header.Del("Content-Digest")
	}

	resp, err := mp.p.httpClient.Do(outReq) // #nosec G107,G704 -- URL validated by discovery and dialer guarded by SSRFDialControl
	if err != nil {
		transport.WriteJSONError(w, transport.NewStatusError(http.StatusBadGateway, "upstream_error", err.Error(), err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		transport.WriteJSONError(w, transport.NewStatusError(http.StatusBadGateway, "redirect_blocked", fmt.Sprintf("upstream redirect HTTP %d blocked", resp.StatusCode), discovery.ErrRedirectBlocked))
		return
	}

	mediaType := parseMediaType(resp.Header.Get("Content-Type"))
	isSSE := mediaType == "text/event-stream"

	targetWriter := w
	if mintOnInit {
		mw := &mcpSessionMintWriter{
			ResponseWriter: w,
			mint: func() (string, error) {
				sid := strings.TrimSpace(w.Header().Get(mcp.HeaderSessionID))
				if sid == "" || transport.ValidateResourceID(sid) != nil {
					var mErr error
					sid, mErr = randomMCPSessionID()
					if mErr != nil {
						return "", mErr
					}
				}
				now := mp.p.clock()
				var exp time.Time
				if mp.p.cfg.SessionTimeout > 0 {
					exp = now.Add(mp.p.cfg.SessionTimeout)
				}
				rec := mcp.SessionRecord{
					ID:              sid,
					Owner:           owner,
					ProtocolVersion: mcp.ProtocolVersion,
					CreatedAt:       now,
					ExpiresAt:       exp,
				}
				if cErr := mp.p.mcpStore.Create(r.Context(), rec, mp.p.cfg.SessionTimeout); cErr != nil {
					return "", cErr
				}
				telemetry.RecordMCPSession(r.Context(), mp.p.hook, telemetry.MCPSessionEvent{
					Event:     "created",
					SessionID: sid,
				})
				return sid, nil
			},
		}
		targetWriter = mw
	}

	if !isSSE && mp.p.respSignOpts != nil {
		respBody, readErr := readLimitedResponse(resp.Body, mp.p.cfg.MaxResponseBytes)
		if readErr != nil {
			transport.WriteJSONError(w, readErr)
			return
		}
		copyResponseHeaders(targetWriter.Header(), resp.Header, true)
		if reqID := transport.RequestIDFromContext(r.Context()); reqID != "" {
			targetWriter.Header().Set(transport.HeaderRequestID, reqID)
		}
		targetWriter.Header().Set("X-Content-Type-Options", "nosniff")
		if err := signing.SignResponseHeaders(targetWriter.Header(), resp.StatusCode, respBody, r, *mp.p.respSignOpts); err != nil {
			targetWriter.Header().Del("Content-Digest")
			targetWriter.Header().Del("Signature")
			targetWriter.Header().Del("Signature-Input")
			transport.WriteJSONError(w, errors.New("proxy: failed to sign response"))
			return
		}
		targetWriter.WriteHeader(resp.StatusCode)
		if len(respBody) > 0 {
			_, _ = targetWriter.Write(respBody) // #nosec G705 -- passthrough API response with nosniff
		}
		return
	}

	copyResponseHeaders(targetWriter.Header(), resp.Header, isSSE)
	if reqID := transport.RequestIDFromContext(r.Context()); reqID != "" {
		targetWriter.Header().Set(transport.HeaderRequestID, reqID)
	}
	targetWriter.WriteHeader(resp.StatusCode)
	if isSSE {
		if flusher, ok := targetWriter.(http.Flusher); ok {
			flusher.Flush()
		}
		streamBodyWithFlusher(targetWriter, resp.Body)
		return
	}
	bufPtr := copyBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(targetWriter, resp.Body, *bufPtr)
	copyBufPool.Put(bufPtr)
}

func (mp *mcpProxy) validateSession(ctx context.Context, sid, owner string) error {
	if sid == "" {
		telemetry.RecordMCPSession(ctx, mp.p.hook, telemetry.MCPSessionEvent{
			Event:      "rejected",
			ReasonCode: "missing_session_id",
			Err:        transport.ErrInvalidRequest,
		})
		return fmt.Errorf("%w: missing %s header", transport.ErrInvalidRequest, mcp.HeaderSessionID)
	}
	err := mp.p.mcpStore.ValidateAndTouch(ctx, sid, owner, mp.p.cfg.SessionTimeout)
	if err != nil {
		reason := "session_error"
		if errors.Is(err, transport.ErrNotFound) {
			reason = "session_not_found"
		} else if errors.Is(err, transport.ErrUnauthorized) {
			reason = "session_owner_mismatch"
		}
		telemetry.RecordMCPSession(ctx, mp.p.hook, telemetry.MCPSessionEvent{
			Event:      "rejected",
			SessionID:  sid,
			ReasonCode: reason,
			Err:        err,
		})
		return err
	}
	return nil
}

// --- Shared Request Verification, Forwarding, JSON & SSE Helpers ---

func verifyInboundRequest(
	r *http.Request,
	maxBodyBytes int64,
	requireDigest bool,
	verifyOpts *signing.VerifyOptions,
	wrapper *transport.ServiceWrapper,
	kind transport.TransportKind,
) (*signing.VerifyResult, *discovery.Profile, context.Context, []byte, error) {
	ctx := r.Context()
	opts := signing.VerifyOptions{
		RequireContentDigest: requireDigest,
		MaxBodyBytes:         maxBodyBytes,
		Clock:                wrapper.Clock(),
	}
	if verifyOpts != nil {
		opts = *verifyOpts
		if opts.MaxBodyBytes <= 0 || opts.MaxBodyBytes > maxBodyBytes {
			opts.MaxBodyBytes = maxBodyBytes
		}
		if opts.Clock == nil {
			opts.Clock = wrapper.Clock()
		}
		if !requireDigest && r.ContentLength <= 0 && r.Header.Get("Content-Digest") == "" {
			opts.RequireContentDigest = false
		}
	}
	var (
		agentURL  string
		agentProf *discovery.Profile
		reqVer    string
		err       error
	)
	if opts.Resolver == nil && opts.PublicKey == nil {
		meta := transport.RequestMeta{
			Transport:          kind,
			AgentProfileHeader: r.Header.Get("UCP-Agent"),
			Headers:            r.Header,
		}
		agentURL, agentProf, reqVer, err = wrapper.ResolveAgentProfileWithVersion(ctx, meta)
		if err != nil {
			telemetry.RecordSignatureReject(ctx, wrapper.TelemetryHook(), telemetry.SignatureRejectEvent{
				Transport:  string(kind),
				ReasonCode: signing.ErrorCode(err),
				Err:        err,
			})
			return nil, nil, ctx, nil, err
		}
	}
	verifyReq := r
	if origURL, ok := ctx.Value(origRequestURLKey{}).(*url.URL); ok && origURL != nil {
		cloned := r.Clone(ctx)
		cloned.URL = origURL
		verifyReq = cloned
	}
	res, err := transport.VerifyInboundHTTPRequestWithTelemetry(verifyReq, &opts, agentProf, kind, "", wrapper.TelemetryHook())
	if err != nil && errors.Is(err, signing.ErrKeyNotFound) && opts.Resolver == nil && opts.PublicKey == nil && agentURL != "" {
		if refreshed, didRefresh, refreshErr := wrapper.RefreshAgentProfile(ctx, agentURL); refreshErr == nil && didRefresh && refreshed != nil {
			agentProf = refreshed
			res, err = transport.VerifyInboundHTTPRequestWithTelemetry(verifyReq, &opts, agentProf, kind, "", wrapper.TelemetryHook())
		}
	}
	if verifyReq != r {
		r.Body = verifyReq.Body
		r.GetBody = verifyReq.GetBody
	}
	if err != nil {
		if strings.Contains(err.Error(), "request body exceeds") {
			err = transport.NewStatusError(http.StatusRequestEntityTooLarge, "payload_too_large", err.Error(), transport.ErrInvalidRequest)
		}
		return nil, nil, ctx, nil, err
	}
	var keyID string
	var body []byte
	if res != nil {
		keyID = res.KeyID
		body = res.Body
	}
	if agentURL != "" || agentProf != nil {
		ctx = transport.ContextWithVerifiedAgent(ctx, agentURL, agentProf, keyID, reqVer)
	}
	return res, agentProf, ctx, body, nil
}

func readInboundBody(r *http.Request, maxBodyBytes int64, allowEmpty bool) ([]byte, error) {
	if cached, ok := r.Context().Value(verifiedBodyKey{}).([]byte); ok {
		if int64(len(cached)) > maxBodyBytes {
			return nil, transport.NewStatusError(http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds limit", transport.ErrInvalidRequest)
		}
		if len(bytes.TrimSpace(cached)) == 0 && !allowEmpty {
			return nil, fmt.Errorf("%w: empty JSON body", transport.ErrInvalidRequest)
		}
		return cached, nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		if allowEmpty {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: empty request body", transport.ErrInvalidRequest)
	}
	data, err := transport.ReadLimitedWithHint(r.Body, maxBodyBytes, r.ContentLength)
	if err != nil {
		return nil, fmt.Errorf("%w: reading request body: %w", transport.ErrInvalidRequest, err)
	}
	if int64(len(data)) > maxBodyBytes {
		return nil, transport.NewStatusError(http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds limit", transport.ErrInvalidRequest)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		if allowEmpty {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: empty JSON body", transport.ErrInvalidRequest)
	}
	return data, nil
}

func readLimitedResponse(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_read_error", err.Error(), err)
	}
	if int64(len(data)) > maxBytes {
		return nil, transport.NewStatusError(http.StatusBadGateway, "upstream_response_too_large", fmt.Sprintf("upstream response exceeds %d bytes", maxBytes), transport.ErrInvalidRequest)
	}
	return data, nil
}

func buildUpstreamRequest(
	ctx context.Context,
	targetURL *url.URL,
	inbound *http.Request,
	body []byte,
	env *transport.OperationEnvelope,
	hook telemetry.Hook,
	cfg Config,
) (*http.Request, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	} else {
		bodyReader = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, inbound.Method, targetURL.String(), bodyReader) // #nosec G704 -- targetURL scheme/host pinned to discovery-validated upstream and dialer guarded by SSRFDialControl
	if err != nil {
		return nil, err
	}
	req.Host = targetURL.Host
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	} else {
		req.ContentLength = 0
	}

	sigVerified, _ := ctx.Value(sigVerifiedKey{}).(bool)
	for k, vals := range inbound.Header {
		if isHopByHopHeader(k) || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Accept-Encoding") {
			continue
		}
		if strings.EqualFold(k, headerNegotiatedVersion) || strings.EqualFold(k, headerSessionID) || strings.EqualFold(k, "Forwarded") || strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			continue
		}
		if isProxyManagedIdentityHeader(k) {
			continue
		}
		if (cfg.StripAuthorization || cfg.UpstreamTokenSource != nil) && strings.EqualFold(k, "Authorization") {
			continue
		}
		if sigVerified && (strings.EqualFold(k, "Signature") || strings.EqualFold(k, "Signature-Input")) {
			continue
		}
		req.Header[k] = slices.Clone(vals)
	}

	if cfg.UpstreamTokenSource != nil {
		tok, tokErr := cfg.UpstreamTokenSource.AccessToken(ctx)
		if tokErr != nil {
			return nil, fmt.Errorf("obtaining upstream access token: %s", transport.SanitizeMessage(tokErr.Error()))
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	if cfg.ForwardIdentityHeader {
		var linked *identity.LinkedIdentity
		if call, ok := transport.CallFromContext(ctx); ok && call.Identity != nil {
			linked = call.Identity
		} else if id, ok := identity.FromContext(ctx); ok {
			linked = id
		}
		if linked != nil {
			if linked.Subject != "" {
				req.Header.Set(headerIdentitySubject, linked.Subject)
			}
			if linked.Issuer != "" {
				req.Header.Set(headerIdentityIssuer, linked.Issuer)
			}
			if len(linked.Scopes) > 0 {
				req.Header.Set(headerIdentityScopes, strings.Join(linked.Scopes, " "))
			}
			if linked.ClientID != "" {
				req.Header.Set(headerIdentityClientID, linked.ClientID)
			}
		}
	}

	telemetry.InjectHTTP(ctx, hook, req.Header)
	if reqID := transport.RequestIDFromContext(ctx); reqID != "" {
		req.Header.Set(transport.HeaderRequestID, reqID)
	} else {
		req.Header.Del(transport.HeaderRequestID)
	}

	if env != nil {
		if ver := cmp.Or(env.SpecVersion, sessionVersion(env.Session)); ver != "" {
			req.Header.Set(headerNegotiatedVersion, ver)
		}
		if sid := resolveSessionHeaderID(ctx, env); sid != "" {
			req.Header.Set(headerSessionID, sid)
		}
	}
	return req, nil
}

func stripSpoofableMetaHeaders(h http.Header) {
	if h == nil {
		return
	}
	for k := range h {
		if strings.EqualFold(k, headerNegotiatedVersion) || strings.EqualFold(k, headerSessionID) || isProxyManagedIdentityHeader(k) {
			delete(h, k)
		}
	}
}

func isProxyManagedIdentityHeader(k string) bool {
	return strings.EqualFold(k, headerIdentitySubject) ||
		strings.EqualFold(k, headerIdentityIssuer) ||
		strings.EqualFold(k, headerIdentityScopes) ||
		strings.EqualFold(k, headerIdentityClientID)
}

func sessionVersion(s *negotiate.NegotiatedSession) string {
	if s == nil {
		return ""
	}
	return s.Version
}

func resolveSessionHeaderID(ctx context.Context, env *transport.OperationEnvelope) string {
	if call, ok := transport.CallFromContext(ctx); ok && call.UCPMeta != nil && call.UCPMeta.SessionID != "" {
		return call.UCPMeta.SessionID
	}
	if env != nil {
		if env.Session != nil && env.Session.SessionID != "" {
			return env.Session.SessionID
		}
		if env.ResourceID != "" {
			return env.ResourceID
		}
	}
	return ""
}

func joinUpstreamPath(base *url.URL, reqPath, rawQuery string) *url.URL {
	u := *base
	baseRaw := strings.TrimSuffix(u.EscapedPath(), "/")
	cleanReqRaw := reqPath
	if cleanReqRaw != "" && !strings.HasPrefix(cleanReqRaw, "/") {
		cleanReqRaw = "/" + cleanReqRaw
	}
	if cleanReqRaw == "/" {
		cleanReqRaw = ""
	}
	joinedRaw := baseRaw + cleanReqRaw
	if joinedRaw == "" {
		joinedRaw = "/"
	}
	if unescaped, err := url.PathUnescape(joinedRaw); err == nil {
		u.Path = unescaped
		if joinedRaw != unescaped {
			u.RawPath = joinedRaw
		} else {
			u.RawPath = ""
		}
	} else {
		u.Path = joinedRaw
		u.RawPath = ""
	}
	u.RawQuery = rawQuery
	return &u
}

func resolveMCPTargetPath(upstream *url.URL) string {
	if upstream == nil || upstream.Path == "" || upstream.Path == "/" {
		return defaultMCPEndpointPath
	}
	if !strings.HasPrefix(upstream.Path, "/") {
		return "/" + upstream.Path
	}
	return upstream.Path
}

func (mp *mcpProxy) isAllowedPath(reqPath string) bool {
	return reqPath == mp.targetPath || reqPath == "/" || reqPath == ""
}

func joinMCPUpstreamURL(base *url.URL, pinnedPath, rawQuery string) *url.URL {
	u := *base
	u.Path = pinnedPath
	u.RawPath = ""
	u.RawQuery = rawQuery
	return &u
}

func cloneSanitizedHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		dst[k] = slices.Clone(vals)
	}
	return dst
}

func copyResponseHeaders(dst, src http.Header, stripInvalidated bool) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		if stripInvalidated && isInvalidatedHeader(k) {
			continue
		}
		dst[k] = slices.Clone(vals)
	}
	if stripInvalidated {
		clearInvalidatedHeaders(dst)
	}
}

func clearInvalidatedHeaders(h http.Header) {
	if h == nil {
		return
	}
	h.Del("Content-Length")
	h.Del("Content-Digest")
	h.Del("Content-Encoding")
	h.Del("ETag")
	h.Del("Signature")
	h.Del("Signature-Input")
}

func isInvalidatedHeader(k string) bool {
	return strings.EqualFold(k, "Content-Length") ||
		strings.EqualFold(k, "Content-Digest") ||
		strings.EqualFold(k, "Content-Encoding") ||
		strings.EqualFold(k, "ETag") ||
		strings.EqualFold(k, "Signature") ||
		strings.EqualFold(k, "Signature-Input")
}

func isHopByHopHeader(k string) bool {
	switch http.CanonicalHeaderKey(k) {
	case "Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade":
		return true
	default:
		return false
	}
}

func isUCPOp(op string) bool {
	switch op {
	case transport.OpSearchCatalog,
		transport.OpLookupCatalog,
		transport.OpGetProduct,
		transport.OpLookupCatalogItem,
		transport.OpSearchLocations,
		transport.OpLookupLocation,
		transport.OpLookupLocations,
		transport.OpAsk,
		transport.OpCreateCart,
		transport.OpGetCart,
		transport.OpUpdateCart,
		transport.OpCancelCart,
		transport.OpCreateCheckout,
		transport.OpGetCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout,
		transport.OpGetOrder,
		transport.OpUpdateOrder,
		transport.OpCancelOrder:
		return true
	default:
		return false
	}
}

func isCheckoutOp(op string) bool {
	switch op {
	case transport.OpCreateCheckout,
		transport.OpGetCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout,
		transport.OpGetOrder,
		transport.OpUpdateOrder,
		transport.OpCancelOrder:
		return true
	default:
		return false
	}
}

// needsPreScrubCheckoutMessages reports whether the proxy must scrub checkout
// messages before returning the raw body to ap2bridge.WrapEnvelopeHandler.
// EnvelopeEngine.processCheckoutResponse always scrubs checkout messages on its
// way out, so pre-scrubbing is only required when AP2 merchant signing will
// sign the response prior to EnvelopeEngine.processCheckoutResponse.
func (p *resolvedProxy) needsPreScrubCheckoutMessages(env *transport.OperationEnvelope) bool {
	if p.cfg.AP2Config.MerchantSigner == nil {
		return false
	}
	if env == nil || env.Session == nil {
		return false
	}
	return env.Session.HasCapability(schema.AP2MandateExtensionID)
}

func preScrubCheckoutMessages(body []byte) []byte {
	if !bytes.Contains(body, []byte("messages")) && !bytes.Contains(body, []byte(`\u`)) {
		return body
	}
	parsed, err := schema.ParseEnvelope(body)
	if err != nil {
		return body
	}
	rawMsgs, ok := parsed.Get("messages")
	if !ok || len(rawMsgs) == 0 || bytes.Equal(rawMsgs, []byte("null")) {
		return body
	}
	var msgs []schema.CheckoutMessage
	if err := json.Unmarshal(rawMsgs, &msgs); err != nil {
		return body
	}
	changed := false
	for i := range msgs {
		clean := transport.SanitizeMessage(msgs[i].Message)
		if clean != msgs[i].Message {
			msgs[i].Message = clean
			changed = true
		}
	}
	if !changed {
		return body
	}
	b, err := json.Marshal(msgs)
	if err != nil {
		return body
	}
	spliced, err := parsed.Splice(map[string]json.RawMessage{"messages": b})
	if err != nil {
		return body
	}
	return spliced
}

func parseMediaType(ct string) string {
	mt := strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(mt, ';'); semi >= 0 {
		mt = strings.TrimSpace(mt[:semi])
	}
	return mt
}

func streamBodyWithFlusher(w http.ResponseWriter, body io.Reader) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, streamChunkSize)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// --- MCP JSON & SSE Result Splicing Helpers ---

type mcpToolResultTemplate struct {
	rawResult          json.RawMessage
	hasStructured      bool
	hasContent         bool
	firstContentIsText bool
	rawContent         []json.RawMessage
}

func unwrapMCPToolResult(rawResult json.RawMessage) (*mcpToolResultTemplate, []byte, bool, bool) {
	top, err := schema.ParseTopLevelEnvelope(rawResult)
	if err != nil {
		return nil, nil, false, false
	}
	isErr := false
	if rawErrFlag, ok := top["isError"]; ok {
		_ = json.Unmarshal(rawErrFlag, &isErr)
	}

	tpl := &mcpToolResultTemplate{rawResult: rawResult}
	var payload []byte

	if sc, ok := top["structuredContent"]; ok {
		trimmed := bytes.TrimSpace(sc)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			tpl.hasStructured = true
			payload = trimmed
		}
	}

	if rawContent, ok := top["content"]; ok {
		trimmed := bytes.TrimSpace(rawContent)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			var items []json.RawMessage
			if err := json.Unmarshal(trimmed, &items); err == nil {
				tpl.hasContent = true
				tpl.rawContent = items
				if len(items) > 0 {
					var first struct {
						Type string `json:"type"`
						Text string `json:"text"`
					}
					if err := json.Unmarshal(items[0], &first); err == nil && first.Type == "text" {
						tpl.firstContentIsText = true
						if len(payload) == 0 && first.Text != "" {
							trimmedText := bytes.TrimSpace([]byte(first.Text))
							if len(trimmedText) > 0 && trimmedText[0] == '{' {
								payload = trimmedText
							}
						}
					}
				}
			}
		}
	}

	if len(payload) == 0 {
		return tpl, nil, isErr, false
	}
	return tpl, payload, isErr, true
}

func rewrapMCPToolResult(tpl *mcpToolResultTemplate, rpcID json.RawMessage, payload []byte) ([]byte, error) {
	trimmedPayload := bytes.TrimSpace(payload)
	if tpl == nil || len(tpl.rawResult) == 0 {
		var resBytes json.RawMessage
		switch {
		case len(trimmedPayload) == 0:
			resBytes = json.RawMessage("{}")
		case json.Valid(trimmedPayload):
			b, err := json.Marshal(map[string]any{
				"structuredContent": json.RawMessage(trimmedPayload),
			})
			if err != nil {
				return nil, err
			}
			resBytes = b
		default:
			b, err := json.Marshal(map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(payload)},
				},
			})
			if err != nil {
				return nil, err
			}
			resBytes = b
		}
		return json.Marshal(mcp.RPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      rpcID,
			Result:  resBytes,
		})
	}

	if len(trimmedPayload) == 0 {
		return json.Marshal(mcp.RPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      rpcID,
			Result:  tpl.rawResult,
		})
	}

	updates := make(map[string]json.RawMessage, 2)
	if tpl.hasStructured {
		updates["structuredContent"] = json.RawMessage(payload)
	}
	if tpl.hasContent && tpl.firstContentIsText && len(tpl.rawContent) > 0 {
		textJSON, err := json.Marshal(string(payload))
		if err != nil {
			return nil, err
		}
		updatedFirst, err := schema.SpliceTopLevelFields(tpl.rawContent[0], map[string]json.RawMessage{
			"text": textJSON,
		})
		if err != nil {
			return nil, err
		}
		newItems := slices.Clone(tpl.rawContent)
		newItems[0] = updatedFirst
		contentBytes, err := json.Marshal(newItems)
		if err != nil {
			return nil, err
		}
		updates["content"] = contentBytes
	}

	updatedResult, err := schema.SpliceTopLevelFields(tpl.rawResult, updates)
	if err != nil {
		return nil, err
	}
	return json.Marshal(mcp.RPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      rpcID,
		Result:  updatedResult,
	})
}

var errSSEStreamTerminated = errors.New("proxy: SSE stream terminated")

type mcpPassthroughError struct {
	statusCode int
	headers    http.Header
	body       []byte
}

func (e *mcpPassthroughError) Error() string {
	return fmt.Sprintf("proxy: upstream MCP error status=%d", e.statusCode)
}

type mcpSSEState struct {
	w              http.ResponseWriter
	flusher        http.Flusher
	rawRPCBody     []byte
	rpcReqID       json.RawMessage
	isSSE          bool
	headersWritten bool
	respBody       io.ReadCloser
	reader         *bufio.Reader
	eventMetaLines []string
	resultTemplate *mcpToolResultTemplate
}

func (s *mcpSSEState) writeHeaders(statusCode int, hdr http.Header) {
	if s.headersWritten {
		return
	}
	s.headersWritten = true
	copyResponseHeaders(s.w.Header(), hdr, true)
	if s.w.Header().Get("Content-Type") == "" {
		s.w.Header().Set("Content-Type", "text/event-stream")
	}
	s.w.WriteHeader(cmp.Or(statusCode, http.StatusOK))
	if s.flusher != nil {
		s.flusher.Flush()
	}
}

type sseEvent struct {
	rawLines  []string
	metaLines []string
	data      []byte
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func readNextSSEEvent(r *bufio.Reader, maxEventBytes int64) (sseEvent, error) {
	var ev sseEvent
	var dataLines []string
	var totalBytes int64
	for {
		line, err := r.ReadString('\n')
		if len(line) > 0 {
			totalBytes += int64(len(line))
			if maxEventBytes > 0 && totalBytes > maxEventBytes {
				return sseEvent{}, fmt.Errorf("SSE event exceeds %d bytes", maxEventBytes)
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				if len(ev.rawLines) > 0 {
					if len(dataLines) > 0 {
						ev.data = bytes.TrimSpace([]byte(strings.Join(dataLines, "\n")))
					}
					return ev, nil
				}
				if err != nil {
					return sseEvent{}, err
				}
				continue
			}
			ev.rawLines = append(ev.rawLines, trimmed)
			if rest, isData := strings.CutPrefix(trimmed, "data:"); isData {
				dataLines = append(dataLines, strings.TrimPrefix(rest, " "))
			} else {
				ev.metaLines = append(ev.metaLines, trimmed)
			}
		}
		if err != nil {
			if len(ev.rawLines) > 0 {
				if len(dataLines) > 0 {
					ev.data = bytes.TrimSpace([]byte(strings.Join(dataLines, "\n")))
				}
				return ev, nil
			}
			return sseEvent{}, err
		}
	}
}

func writeRawSSEEvent(w http.ResponseWriter, flusher http.Flusher, lines []string) {
	for _, line := range lines {
		_, _ = io.WriteString(w, line+"\n")
	}
	_, _ = io.WriteString(w, "\n")
	if flusher != nil {
		flusher.Flush()
	}
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, metaLines []string, data []byte) {
	for _, line := range metaLines {
		_, _ = io.WriteString(w, line+"\n")
	}
	_, _ = io.WriteString(w, "data: ")
	_, _ = w.Write(data)
	_, _ = io.WriteString(w, "\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}

func writeMCPSSEErrorFrame(w http.ResponseWriter, flusher http.Flusher, id json.RawMessage, code int, message string) {
	payload, _ := json.Marshal(mcp.RPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      id,
		Error: &mcp.RPCError{
			Code:    code,
			Message: transport.SanitizeMessage(message),
		},
	})
	writeSSEEvent(w, flusher, nil, payload)
}

func writeMCPRPCError(w http.ResponseWriter, statusCode int, id json.RawMessage, code int, message string) {
	w.Header().Set(mcp.HeaderProtocolVersion, mcp.ProtocolVersion)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(mcp.RPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      sanitizeRPCID(id),
		Error: &mcp.RPCError{
			Code:    code,
			Message: transport.SanitizeMessage(message),
		},
	})
}

func unmarshalStrictJSON(data []byte, dst any) error {
	return jsonv2.Unmarshal(data, dst, jsontext.AllowDuplicateNames(false), jsonv2.MatchCaseInsensitiveNames(false))
}

func rejectCaseFoldingDuplicateProtocolKeys(raw []byte, keys ...string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return fmt.Errorf("%w: invalid JSON object", transport.ErrInvalidRequest)
	}
	seen := make(map[string]struct{}, len(keys))
	for {
		tok, err = dec.ReadToken()
		if err != nil {
			return fmt.Errorf("%w: invalid JSON object", transport.ErrInvalidRequest)
		}
		if tok.Kind() == '}' {
			return nil
		}
		lower := strings.ToLower(tok.String())
		if slices.Contains(keys, lower) {
			if _, dup := seen[lower]; dup {
				return fmt.Errorf("%w: duplicate protocol key %q", transport.ErrInvalidRequest, lower)
			}
			seen[lower] = struct{}{}
		}
		if err := dec.SkipValue(); err != nil {
			return fmt.Errorf("%w: invalid JSON value", transport.ErrInvalidRequest)
		}
	}
}

func sanitizeRPCID(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 256 {
		return nil
	}
	switch trimmed[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return trimmed
	case 'n':
		if bytes.Equal(trimmed, []byte("null")) {
			return trimmed
		}
	}
	return nil
}

func injectRPCParamsMetaTrace(ctx context.Context, hook telemetry.Hook, rawBody []byte) []byte {
	if _, ok := hook.(telemetry.PropagationHook); !ok {
		return rawBody
	}
	injected := make(map[string]any, 2)
	telemetry.InjectMeta(ctx, hook, injected)
	if len(injected) == 0 {
		return rawBody
	}
	top, err := schema.ParseTopLevelEnvelope(rawBody)
	if err != nil {
		return rawBody
	}
	rawParams, ok := top["params"]
	if !ok {
		return rawBody
	}
	paramsTop, err := schema.ParseTopLevelEnvelope(rawParams)
	if err != nil {
		return rawBody
	}
	metaMap := make(map[string]any, len(injected)+2)
	if existingMeta, hasMeta := paramsTop["_meta"]; hasMeta {
		trimmed := bytes.TrimSpace(existingMeta)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &metaMap); err != nil {
				return rawBody
			}
		}
	}
	for k, v := range injected {
		metaMap[k] = v
	}
	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		return rawBody
	}
	updatedParams, err := schema.SpliceTopLevelFields(rawParams, map[string]json.RawMessage{"_meta": metaBytes})
	if err != nil {
		return rawBody
	}
	updatedBody, err := schema.SpliceTopLevelFields(rawBody, map[string]json.RawMessage{"params": updatedParams})
	if err != nil {
		return rawBody
	}
	return updatedBody
}

// translateMCPToolCallToCanonical rewrites a legacy-version MCP tools/call
// JSON-RPC body so params.arguments carry the canonical upstream
// ([schema.SpecVersion]) payload shape and arguments.meta["ucp-agent"].version
// advertises the canonical version. Untouched JSON-RPC/params bytes are
// preserved via top-level splicing.
func translateMCPToolCallToCanonical(rc schema.RawVersionCodec, op string, rpcBody []byte) ([]byte, error) {
	top, err := schema.ParseTopLevelEnvelope(rpcBody)
	if err != nil {
		return nil, err
	}
	rawParams, ok := top["params"]
	if !ok {
		return rpcBody, nil
	}
	paramsTop, err := schema.ParseTopLevelEnvelope(rawParams)
	if err != nil {
		return nil, err
	}
	rawArgs, ok := paramsTop["arguments"]
	if !ok {
		return rpcBody, nil
	}
	stripped, meta, err := mcp.ExtractArgumentsMeta(rawArgs)
	if err != nil {
		return nil, err
	}
	normalized, err := normalizeMCPToolArguments(rc, op, stripped)
	if err != nil {
		return nil, err
	}
	if meta != nil && meta.UCPAgent != nil && meta.UCPAgent.Version != "" {
		meta.UCPAgent.Version = schema.SpecVersion
	}
	newArgs, err := mcp.InjectArgumentsMeta(normalized, meta)
	if err != nil {
		return nil, err
	}
	newParams, err := schema.SpliceTopLevelFields(rawParams, map[string]json.RawMessage{"arguments": newArgs})
	if err != nil {
		return nil, err
	}
	return schema.SpliceTopLevelFields(rpcBody, map[string]json.RawMessage{"params": newParams})
}

// normalizeMCPToolArguments normalizes the operation request body embedded in
// MCP tool arguments (meta already stripped) from a legacy wire version to the
// canonical version. ID-only tools are returned unchanged; tools that wrap the
// body under a nested key ({"id","checkout"}, {"id","order"}, ...) have only
// the nested body normalized.
func normalizeMCPToolArguments(rc schema.RawVersionCodec, op string, args json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return args, nil
	}
	var nestedKeys []string
	switch op {
	case transport.OpLookupCatalogItem,
		transport.OpLookupLocation,
		transport.OpGetCart,
		transport.OpCancelCart,
		transport.OpGetCheckout,
		transport.OpCancelCheckout,
		transport.OpGetOrder,
		transport.OpCancelOrder:
		return args, nil
	case transport.OpUpdateCart, transport.OpUpdateCheckout, transport.OpCompleteCheckout:
		nestedKeys = []string{"cart", "checkout", "request"}
	case transport.OpUpdateOrder:
		nestedKeys = []string{"order", "request"}
	}
	if len(nestedKeys) > 0 {
		argTop, err := schema.ParseTopLevelEnvelope(trimmed)
		if err != nil {
			return nil, err
		}
		if _, hasID := argTop["id"]; hasID && len(argTop) == 2 {
			for _, k := range nestedKeys {
				nested, exists := argTop[k]
				if !exists {
					continue
				}
				norm, err := rc.NormalizeRequestJSON(op, nested)
				if err != nil {
					return nil, err
				}
				return schema.SpliceTopLevelFields(trimmed, map[string]json.RawMessage{k: norm})
			}
		}
	}
	return rc.NormalizeRequestJSON(op, trimmed)
}

func splitMCPIDAndBody(raw json.RawMessage) (string, []byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil, fmt.Errorf("%w: arguments object with id is required", transport.ErrInvalidRequest)
	}
	if err := rejectCaseFoldingDuplicateProtocolKeys(raw, "id", "cart", "checkout", "request"); err != nil {
		return "", nil, err
	}
	var obj map[string]json.RawMessage
	if err := unmarshalStrictJSON(raw, &obj); err != nil {
		return "", nil, fmt.Errorf("%w: invalid arguments JSON: %w", transport.ErrInvalidRequest, err)
	}
	rawID, ok := obj["id"]
	if !ok {
		return "", nil, fmt.Errorf("%w: missing required \"id\" argument", transport.ErrInvalidRequest)
	}
	var id string
	if err := unmarshalStrictJSON(rawID, &id); err != nil || id == "" {
		return "", nil, fmt.Errorf("%w: invalid \"id\" argument", transport.ErrInvalidRequest)
	}
	delete(obj, "id")
	for _, nestedKey := range []string{"cart", "checkout", "request"} {
		if nested, exists := obj[nestedKey]; exists && len(obj) == 1 {
			return id, nested, nil
		}
	}
	rest, err := json.Marshal(obj)
	if err != nil {
		return "", nil, fmt.Errorf("%w: re-encoding arguments: %w", transport.ErrInvalidRequest, err)
	}
	return id, rest, nil
}

func splitMCPIDAndOrderBody(raw json.RawMessage) (string, []byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil, fmt.Errorf("%w: arguments object with id is required", transport.ErrInvalidRequest)
	}
	if err := rejectCaseFoldingDuplicateProtocolKeys(raw, "id", "order", "request"); err != nil {
		return "", nil, err
	}
	var obj map[string]json.RawMessage
	if err := unmarshalStrictJSON(raw, &obj); err != nil {
		return "", nil, fmt.Errorf("%w: invalid arguments JSON: %w", transport.ErrInvalidRequest, err)
	}
	rawID, ok := obj["id"]
	if !ok {
		return "", nil, fmt.Errorf("%w: missing required \"id\" argument", transport.ErrInvalidRequest)
	}
	var id string
	if err := unmarshalStrictJSON(rawID, &id); err != nil || id == "" {
		return "", nil, fmt.Errorf("%w: invalid \"id\" argument", transport.ErrInvalidRequest)
	}
	if len(obj) == 2 {
		for _, nestedKey := range []string{"order", "request"} {
			if nested, exists := obj[nestedKey]; exists {
				top, err := schema.ParseTopLevelEnvelope(nested)
				if err == nil {
					existingID, hasID := top["id"]
					trimmedID := bytes.TrimSpace(existingID)
					if !hasID || len(trimmedID) == 0 || bytes.Equal(trimmedID, []byte(`""`)) || bytes.Equal(trimmedID, []byte("null")) {
						if spliced, sErr := schema.SpliceTopLevelFields(nested, map[string]json.RawMessage{"id": rawID}); sErr == nil {
							return id, spliced, nil
						}
					}
				}
				return id, nested, nil
			}
		}
	}
	return id, raw, nil
}

func mapTransportErrorToRPCCode(err error) int {
	if errors.Is(err, transport.ErrSessionLocked) ||
		errors.Is(err, negotiate.ErrAP2SessionLockViolation) ||
		errors.Is(err, transport.ErrAP2SessionStateUnknown) {
		return mcp.CodeAppSessionLock
	}
	switch transport.HTTPStatusForError(err) {
	case http.StatusNotFound:
		return mcp.CodeAppNotFound
	case http.StatusServiceUnavailable:
		return mcp.CodeAppCapacityExceeded
	case http.StatusConflict:
		return mcp.CodeAppConflict
	case http.StatusUnauthorized:
		return mcp.CodeAppUnauthorized
	case http.StatusForbidden:
		return mcp.CodeAppForbidden
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return mcp.CodeInvalidParams
	default:
		return mcp.CodeInternalError
	}
}

func sessionOwner(r *http.Request, verifyRes *signing.VerifyResult) string {
	if verifyRes == nil {
		return ""
	}
	var agent string
	if r != nil {
		if agentURL, _, keyID, _, ok := transport.VerifiedAgentFromContext(r.Context()); ok {
			if agentURL != "" {
				agent = agentURL
			}
			if verifyRes.KeyID == "" && keyID != "" {
				return "kid:" + keyID + "|agent:" + agent
			}
		}
		if agent == "" && slices.Contains(verifyRes.CoveredComponents, "ucp-agent") {
			agent = strings.TrimSpace(r.Header.Get("UCP-Agent"))
		}
	}
	switch {
	case verifyRes.KeyID != "" && agent != "":
		return "kid:" + verifyRes.KeyID + "|agent:" + agent
	case verifyRes.KeyID != "":
		return "kid:" + verifyRes.KeyID
	case agent != "":
		return "agent:" + agent
	default:
		return ""
	}
}

func decodeJSONString(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return ""
	}
	return s
}

func randomMCPSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("proxy: generating MCP session ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

type mcpSessionMintWriter struct {
	http.ResponseWriter
	mint       func() (string, error)
	minted     bool
	statusCode int
}

func (w *mcpSessionMintWriter) ensureMinted(statusCode int) {
	if w.minted {
		return
	}
	w.minted = true
	if statusCode >= 200 && statusCode < 300 && w.mint != nil {
		if sid, err := w.mint(); err == nil && sid != "" {
			w.Header().Set(mcp.HeaderSessionID, sid)
		}
	}
}

func (w *mcpSessionMintWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ensureMinted(statusCode)
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *mcpSessionMintWriter) Write(p []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	w.ensureMinted(w.statusCode)
	return w.ResponseWriter.Write(p)
}

func (w *mcpSessionMintWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *mcpSessionMintWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
