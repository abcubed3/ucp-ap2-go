package backend

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	ucprpcv1 "github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const defaultMaxBodyBytes int64 = 1 << 20

// ServerOption configures [NewServer].
type ServerOption func(*serverConfig)

type serverConfig struct {
	basePath               string
	wrapperOpts            []transport.WrapperOption
	verifyOpts             *signing.VerifyOptions
	signResponses          *signing.SignOptions
	requireSignatures      bool
	maxBodyBytes           int64
	telemetryHook          telemetry.Hook
	trustForwardedIdentity bool
}

// WithBasePath mounts the backend service beneath prefix (e.g., "/internal")
// without breaking RFC 9421 request signature verification over the original
// request path.
func WithBasePath(prefix string) ServerOption {
	return func(c *serverConfig) {
		p := strings.TrimSpace(prefix)
		if p != "" && !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.basePath = strings.TrimSuffix(p, "/")
	}
}

// WithWrapperOptions forwards [transport.WrapperOption] values to the
// underlying [transport.ServiceWrapper]. By default [NewServer] uses trusted
// internal defaults ([transport.WithRequireUCPAgent](false) and
// [transport.WithWireValidationMode]([transport.WireValidationDisabled])); options
// passed here override those defaults.
func WithWrapperOptions(opts ...transport.WrapperOption) ServerOption {
	return func(c *serverConfig) { c.wrapperOpts = append(c.wrapperOpts, opts...) }
}

// WithVerifySignatures enforces RFC 9421 ECDSA P-256 request verification on
// inbound backend requests.
func WithVerifySignatures(opts signing.VerifyOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.verifyOpts = &cp
		c.requireSignatures = true
	}
}

// WithRequireSignatures enables RFC 9421 verification against the resolved
// UCP-Agent profile keys when true.
func WithRequireSignatures(required bool) ServerOption {
	return func(c *serverConfig) { c.requireSignatures = required }
}

// WithSignResponses signs eligible outbound Connect unary responses using
// RFC 9421 ecdsa-p256-sha256 headers and Content-Digest.
func WithSignResponses(opts signing.SignOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.signResponses = &cp
	}
}

// WithMaxBodyBytes caps inbound request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithServerTelemetryHook attaches a [telemetry.Hook] for trace extraction and
// server telemetry events.
func WithServerTelemetryHook(hook telemetry.Hook) ServerOption {
	return func(c *serverConfig) {
		c.telemetryHook = hook
		if hook != nil {
			c.wrapperOpts = append(c.wrapperOpts, transport.WithTelemetryHook(hook))
		}
	}
}

// WithServerLogger enables structured [log/slog] diagnostics on the backend
// server via [telemetry.SlogHook].
func WithServerLogger(logger *slog.Logger) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithLogger(logger))
	}
}

// WithServerDebugLogging enables verbose [log/slog] diagnostics on the backend
// server.
func WithServerDebugLogging(enabled bool) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithDebugLogging(enabled))
	}
}

// WithTrustForwardedIdentity controls whether inbound UCP-Identity-* headers
// are trusted to reconstruct [*identity.LinkedIdentity] on the handler context
// and [transport.CallContext.Identity]. Defaults to false (fail closed) so
// untrusted callers cannot spoof buyer identity. Enable only when the backend
// is strictly unreachable except through a trusted gateway or authenticated mesh.
func WithTrustForwardedIdentity(trust bool) ServerOption {
	return func(c *serverConfig) { c.trustForwardedIdentity = trust }
}

type backendServer struct {
	wrapper                *transport.ServiceWrapper
	supported              map[string]bool
	maxBodyBytes           int64
	trustForwardedIdentity bool
}

// NewServer constructs an internal ucp.rpc.v1.UCPService Connect/gRPC handler
// backed by capability-scoped [transport.Handlers] and returns the mount path
// pattern and [http.Handler].
//
// It defaults to trusted internal mode (UCP-Agent header not required and wire
// schema validation disabled) unless overridden via [WithWrapperOptions].
// Forwarded UCP-Identity-* headers are ignored by default; opt in explicitly
// with [WithTrustForwardedIdentity](true).
func NewServer(h transport.Handlers, opts ...ServerOption) (string, http.Handler) {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.maxBodyBytes <= 0 {
		cfg.maxBodyBytes = defaultMaxBodyBytes
	}

	wrappedHandlers := h
	if cfg.trustForwardedIdentity {
		wrappedHandlers = wrapHandlersForForwardedIdentity(h)
	}

	wrapperOpts := make([]transport.WrapperOption, 0, 3+len(cfg.wrapperOpts))
	wrapperOpts = append(wrapperOpts,
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	)
	if cfg.trustForwardedIdentity {
		wrapperOpts = append(wrapperOpts, transport.WithTrustForwardedIdentity(true))
	}
	wrapperOpts = append(wrapperOpts, cfg.wrapperOpts...)

	wrapper := transport.NewServiceWrapperFromHandlers(wrappedHandlers, wrapperOpts...)
	srv := &backendServer{
		wrapper:                wrapper,
		supported:              wrapper.SupportedOperations(),
		maxBodyBytes:           cfg.maxBodyBytes,
		trustForwardedIdentity: cfg.trustForwardedIdentity,
	}

	handlerOpts := []connect.HandlerOption{
		connect.WithReadMaxBytes(ucpconnect.ReadMaxBytesWithOverhead(cfg.maxBodyBytes)),
	}

	mux := http.NewServeMux()
	mux.Handle(procedureInvoke, connect.NewUnaryHandler(
		procedureInvoke,
		srv.handleInvoke,
		handlerOpts...,
	))
	for _, item := range unaryOperationProcedures {
		op := item.op
		proc := item.proc
		mux.Handle(proc, connect.NewUnaryHandler(
			proc,
			func(ctx context.Context, req *connect.Request[ucprpcv1.OperationRequest]) (*connect.Response[ucprpcv1.OperationResponse], error) {
				return srv.handleOperation(ctx, op, req)
			},
			handlerOpts...,
		))
	}
	for _, streamProc := range []string{procSearchCatalogStream, procSearchLocationsStream} {
		mux.Handle(streamProc, connect.NewServerStreamHandler(
			streamProc,
			func(_ context.Context, _ *connect.Request[ucprpcv1.OperationRequest], _ *connect.ServerStream[ucprpcv1.StreamItem]) error {
				return ucpconnect.ErrorFromTransport(fmt.Errorf("%w: streaming search is not supported on backend server", transport.ErrUnsupportedCapability))
			},
			handlerOpts...,
		))
	}

	var core http.Handler = mux
	pattern := servicePrefix
	if cfg.basePath != "" {
		pattern = cfg.basePath + servicePrefix
		core = http.StripPrefix(cfg.basePath, mux)
	}

	hook := cfg.telemetryHook
	if hook == nil {
		hook = wrapper.TelemetryHook()
	}

	wrapped := ucpconnect.WrapServerHandler(core, ucpconnect.ServerMiddlewareOptions{
		Engine:            wrapper.Engine(),
		TransportKind:     transport.TransportConnect,
		VerifyOptions:     cfg.verifyOpts,
		RequireSignatures: cfg.requireSignatures,
		SignResponses:     cfg.signResponses,
		MaxBodyBytes:      ucpconnect.AddFrameOverheadInt64(cfg.maxBodyBytes),
		Clock:             wrapper.Clock(),
		TelemetryHook:     hook,
	})
	return pattern, wrapped
}

func (s *backendServer) handleInvoke(
	ctx context.Context,
	req *connect.Request[ucprpcv1.OperationRequest],
) (*connect.Response[ucprpcv1.OperationResponse], error) {
	op := strings.TrimSpace(req.Msg.GetOperation())
	if op == "" {
		return nil, ucpconnect.ErrorFromTransport(fmt.Errorf("%w: operation is required", transport.ErrInvalidRequest))
	}
	return s.handleOperation(ctx, op, req)
}

func (s *backendServer) handleOperation(
	ctx context.Context,
	op string,
	req *connect.Request[ucprpcv1.OperationRequest],
) (*connect.Response[ucprpcv1.OperationResponse], error) {
	if !s.supported[op] {
		return nil, ucpconnect.ErrorFromTransport(fmt.Errorf("%w: operation %s not supported", transport.ErrUnsupportedCapability, op))
	}

	msg := req.Msg
	if int64(len(msg.GetRawJson())) > s.maxBodyBytes {
		return nil, ucpconnect.ErrorFromTransport(fmt.Errorf("%w: raw_json exceeds %d bytes", transport.ErrInvalidRequest, s.maxBodyBytes))
	}

	inHdr := cloneHeaderValues(req.Header())
	var forwardedID *identity.LinkedIdentity
	if !s.trustForwardedIdentity {
		deleteIdentityHeaders(inHdr)
	} else if linked := extractForwardedIdentity(inHdr); linked != nil {
		forwardedID = linked
		ctx = identity.ContextWithIdentity(ctx, linked)
	}

	resID := strings.TrimSpace(msg.GetResourceId())
	if requiresResourceID(op) || resID != "" {
		if err := transport.ValidateResourceID(resID); err != nil {
			return nil, ucpconnect.ErrorFromTransport(err)
		}
	}

	reqID := transport.SanitizeRequestID(inHdr.Get(transport.HeaderRequestID))
	if reqID == "" {
		reqID = transport.RequestIDFromContext(ctx)
	}
	if reqID != "" {
		ctx = transport.ContextWithRequestID(ctx, reqID)
		inHdr.Set(transport.HeaderRequestID, reqID)
	}

	specVer := cmp.Or(strings.TrimSpace(msg.GetSpecVersion()), strings.TrimSpace(inHdr.Get(HeaderNegotiatedVersion)))
	if specVer != "" {
		inHdr.Set(HeaderNegotiatedVersion, specVer)
	}

	idemKey, err := resolveIdempotencyKey(inHdr, msg.GetIdempotencyKey())
	if err != nil {
		return nil, ucpconnect.ErrorFromTransport(err)
	}
	if idemKey != "" {
		inHdr.Set(headerIdempotencyKey, idemKey)
	}
	agentHdr := strings.TrimSpace(inHdr.Get(headerUCPAgent))

	tk := transport.TransportConnect
	if ucpconnect.IsGRPCContentType(inHdr.Get("Content-Type")) {
		tk = transport.TransportGRPC
	}

	env := &transport.OperationEnvelope{
		Operation:   op,
		ResourceID:  resID,
		SpecVersion: specVer,
		RawRequest:  json.RawMessage(slices.Clone(msg.GetRawJson())),
		Meta: transport.RequestMeta{
			Transport:          tk,
			Operation:          op,
			ResourceID:         resID,
			RequestID:          reqID,
			AgentProfileHeader: agentHdr,
			AgentProfileURL:    strings.TrimSpace(msg.GetAgentProfileUrl()),
			AgentVersion:       strings.TrimSpace(msg.GetAgentVersion()),
			IdempotencyKey:     idemKey,
			VerifiedIdentity:   forwardedID,
			RawRequest:         json.RawMessage(slices.Clone(msg.GetRawJson())),
			Headers:            inHdr,
		},
	}

	res, err := s.wrapper.HandleEnvelope(ctx, env)
	if err != nil {
		return nil, ucpconnect.ErrorFromTransport(err)
	}
	if res == nil {
		return nil, ucpconnect.ErrorFromTransport(fmt.Errorf("%w: nil envelope result", transport.ErrInvalidRequest))
	}

	statusCode := cmp.Or(res.StatusCode, http.StatusOK)
	pbResp := &ucprpcv1.OperationResponse{
		StatusCode:       int32(min(statusCode, math.MaxInt32)), // #nosec G115 -- HTTP status code is bounded
		RawJson:          slices.Clone(res.RawBody),
		RecoverableError: recoverableToProto(res.Recoverable, res.RawBody),
		Headers:          headersToMap(res.Headers),
	}
	cresp := connect.NewResponse(pbResp)
	if reqID != "" {
		cresp.Header().Set(transport.HeaderRequestID, reqID)
	}
	if sessID := cleanHeaderValue(inHdr.Get(HeaderSessionID)); sessID != "" {
		cresp.Header().Set(HeaderSessionID, sessID)
	}
	return cresp, nil
}

// withForwardedIdentity mirrors a trusted forwarded [*identity.LinkedIdentity]
// from identity.FromContext onto transport.CallContext.Identity without ever
// overriding a token-verified identity already populated by EnvelopeEngine.
func withForwardedIdentity(ctx context.Context) context.Context {
	linked, ok := identity.FromContext(ctx)
	if !ok || linked == nil {
		return ctx
	}
	call, hasCall := transport.CallFromContext(ctx)
	if !hasCall || call == nil || call.Identity != nil {
		return ctx
	}
	cp := *call
	cp.Identity = linked.Clone()
	return transport.ContextWithCall(ctx, &cp)
}

func wrapHandlersForForwardedIdentity(h transport.Handlers) transport.Handlers {
	out := transport.Handlers{}
	if h.Catalog != nil {
		if lookup, ok := h.Catalog.(transport.CatalogLookupService); ok {
			out.Catalog = identityCatalogFullAdapter{cat: h.Catalog, lookup: lookup}
		} else {
			out.Catalog = identityCatalogAdapter{cat: h.Catalog}
		}
	}
	if h.CatalogSearch != nil {
		out.CatalogSearch = identityCatalogSearchAdapter{svc: h.CatalogSearch}
	}
	if h.CatalogLookup != nil {
		out.CatalogLookup = identityCatalogLookupAdapter{svc: h.CatalogLookup}
	}
	if h.Location != nil {
		out.Location = identityLocationAdapter{svc: h.Location}
	}
	if h.Ask != nil {
		out.Ask = identityAskAdapter{svc: h.Ask}
	}
	if h.Cart != nil {
		out.Cart = identityCartAdapter{svc: h.Cart}
	}
	if h.Checkout != nil {
		if fin, ok := h.Checkout.(transport.CheckoutWireFinalizer); ok {
			out.Checkout = identityCheckoutFinalizerAdapter{svc: h.Checkout, fin: fin}
		} else {
			out.Checkout = identityCheckoutAdapter{svc: h.Checkout}
		}
	}
	if h.Order != nil {
		out.Order = identityOrderAdapter{svc: h.Order}
	}
	return out
}

type identityCatalogAdapter struct{ cat transport.CatalogService }

func (a identityCatalogAdapter) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return a.cat.SearchCatalog(withForwardedIdentity(ctx), req)
}

func (a identityCatalogAdapter) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	return a.cat.LookupCatalogItem(withForwardedIdentity(ctx), id)
}

type identityCatalogFullAdapter struct {
	cat    transport.CatalogService
	lookup transport.CatalogLookupService
}

func (a identityCatalogFullAdapter) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return a.cat.SearchCatalog(withForwardedIdentity(ctx), req)
}

func (a identityCatalogFullAdapter) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	return a.cat.LookupCatalogItem(withForwardedIdentity(ctx), id)
}

func (a identityCatalogFullAdapter) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	return a.lookup.LookupCatalog(withForwardedIdentity(ctx), req)
}

func (a identityCatalogFullAdapter) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	return a.lookup.GetProduct(withForwardedIdentity(ctx), req)
}

type identityCatalogSearchAdapter struct{ svc transport.CatalogSearchService }

func (a identityCatalogSearchAdapter) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return a.svc.SearchCatalog(withForwardedIdentity(ctx), req)
}

type identityCatalogLookupAdapter struct{ svc transport.CatalogLookupService }

func (a identityCatalogLookupAdapter) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	return a.svc.LookupCatalog(withForwardedIdentity(ctx), req)
}

func (a identityCatalogLookupAdapter) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	return a.svc.GetProduct(withForwardedIdentity(ctx), req)
}

type identityLocationAdapter struct{ svc transport.LocationService }

func (a identityLocationAdapter) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return a.svc.SearchLocations(withForwardedIdentity(ctx), req)
}

func (a identityLocationAdapter) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	return a.svc.LookupLocation(withForwardedIdentity(ctx), id)
}

func (a identityLocationAdapter) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	return a.svc.LookupLocations(withForwardedIdentity(ctx), req)
}

type identityAskAdapter struct{ svc transport.AskService }

func (a identityAskAdapter) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	return a.svc.Ask(withForwardedIdentity(ctx), req)
}

type identityCartAdapter struct{ svc transport.CartService }

func (a identityCartAdapter) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	return a.svc.CreateCart(withForwardedIdentity(ctx), req)
}

func (a identityCartAdapter) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	return a.svc.GetCart(withForwardedIdentity(ctx), id)
}

func (a identityCartAdapter) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	return a.svc.UpdateCart(withForwardedIdentity(ctx), id, req)
}

func (a identityCartAdapter) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	return a.svc.CancelCart(withForwardedIdentity(ctx), id)
}

type identityCheckoutAdapter struct{ svc transport.CheckoutService }

func (a identityCheckoutAdapter) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return a.svc.CreateCheckout(withForwardedIdentity(ctx), req)
}

func (a identityCheckoutAdapter) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return a.svc.GetCheckout(withForwardedIdentity(ctx), id)
}

func (a identityCheckoutAdapter) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return a.svc.UpdateCheckout(withForwardedIdentity(ctx), id, req)
}

func (a identityCheckoutAdapter) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return a.svc.CompleteCheckout(withForwardedIdentity(ctx), id, req)
}

func (a identityCheckoutAdapter) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return a.svc.CancelCheckout(withForwardedIdentity(ctx), id)
}

type identityCheckoutFinalizerAdapter struct {
	svc transport.CheckoutService
	fin transport.CheckoutWireFinalizer
}

func (a identityCheckoutFinalizerAdapter) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return a.svc.CreateCheckout(withForwardedIdentity(ctx), req)
}

func (a identityCheckoutFinalizerAdapter) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return a.svc.GetCheckout(withForwardedIdentity(ctx), id)
}

func (a identityCheckoutFinalizerAdapter) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return a.svc.UpdateCheckout(withForwardedIdentity(ctx), id, req)
}

func (a identityCheckoutFinalizerAdapter) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return a.svc.CompleteCheckout(withForwardedIdentity(ctx), id, req)
}

func (a identityCheckoutFinalizerAdapter) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return a.svc.CancelCheckout(withForwardedIdentity(ctx), id)
}

func (a identityCheckoutFinalizerAdapter) FinalizeCheckoutWire(ctx context.Context, op, specVersion string, chk *schema.Checkout, raw []byte, session *negotiate.NegotiatedSession) ([]byte, error) {
	return a.fin.FinalizeCheckoutWire(withForwardedIdentity(ctx), op, specVersion, chk, raw, session)
}

type identityOrderAdapter struct{ svc transport.OrderService }

func (a identityOrderAdapter) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	return a.svc.GetOrder(withForwardedIdentity(ctx), id)
}

func (a identityOrderAdapter) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	return a.svc.UpdateOrder(withForwardedIdentity(ctx), id, req)
}

func (a identityOrderAdapter) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	return a.svc.CancelOrder(withForwardedIdentity(ctx), id)
}
