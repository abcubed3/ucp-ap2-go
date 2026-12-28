package ucprpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	connectucp "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	// TransportConnect identifies the UCP ConnectRPC transport binding.
	TransportConnect transport.TransportKind = transport.TransportConnect
	// TransportGRPC identifies the UCP gRPC transport binding.
	TransportGRPC transport.TransportKind = transport.TransportGRPC
)

// Service and procedure path constants matching ucp/rpc/v1/commerce.proto.
const (
	ServiceName = "ucp.rpc.v1.UCPService"
	PathPrefix  = "/ucp.rpc.v1.UCPService/"

	ProcedureInvoke                = PathPrefix + "Invoke"
	ProcedureSearchCatalog         = PathPrefix + "SearchCatalog"
	ProcedureSearchCatalogStream   = PathPrefix + "SearchCatalogStream"
	ProcedureLookupCatalog         = PathPrefix + "LookupCatalog"
	ProcedureGetProduct            = PathPrefix + "GetProduct"
	ProcedureLookupCatalogItem     = PathPrefix + "LookupCatalogItem"
	ProcedureSearchLocations       = PathPrefix + "SearchLocations"
	ProcedureSearchLocationsStream = PathPrefix + "SearchLocationsStream"
	ProcedureLookupLocation        = PathPrefix + "LookupLocation"
	ProcedureLookupLocations       = PathPrefix + "LookupLocations"
	ProcedureAsk                   = PathPrefix + "Ask"
	ProcedureCreateCart            = PathPrefix + "CreateCart"
	ProcedureGetCart               = PathPrefix + "GetCart"
	ProcedureUpdateCart            = PathPrefix + "UpdateCart"
	ProcedureCancelCart            = PathPrefix + "CancelCart"
	ProcedureCreateCheckout        = PathPrefix + "CreateCheckout"
	ProcedureGetCheckout           = PathPrefix + "GetCheckout"
	ProcedureUpdateCheckout        = PathPrefix + "UpdateCheckout"
	ProcedureCompleteCheckout      = PathPrefix + "CompleteCheckout"
	ProcedureCancelCheckout        = PathPrefix + "CancelCheckout"
	ProcedureGetOrder              = PathPrefix + "GetOrder"
	ProcedureUpdateOrder           = PathPrefix + "UpdateOrder"
	ProcedureCancelOrder           = PathPrefix + "CancelOrder"
)

const (
	defaultMaxBodyBytes   int64 = 1 << 20
	defaultMaxStreamPages       = 1000
)

var allStandardOperations = []string{
	transport.OpSearchCatalog,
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
	transport.OpCancelOrder,
}

var knownOperations = func() map[string]bool {
	m := make(map[string]bool, len(allStandardOperations))
	for _, op := range allStandardOperations {
		m[op] = true
	}
	return m
}()

// ServerOption configures a UCP ConnectRPC/gRPC [http.Handler].
type ServerOption func(*serverConfig)

type serverConfig struct {
	basePath          string
	wrapperOpts       []transport.WrapperOption
	verifyOpts        *signing.VerifyOptions
	signResponses     *signing.SignOptions
	requireSignatures bool
	maxBodyBytes      int64
	supportedOpsSet   bool
	supportedOps      map[string]bool
	maxStreamPages    int
}

// WithBasePath mounts the service under prefix and strips prefix before routing
// to individual RPC procedures. RFC 9421 request signature verification runs
// against the original unstripped path.
func WithBasePath(prefix string) ServerOption {
	return func(c *serverConfig) {
		p := strings.TrimSpace(prefix)
		if p != "" && !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.basePath = strings.TrimSuffix(p, "/")
	}
}

// WithWrapperOptions forwards [transport.WrapperOption] values to the underlying
// [transport.ServiceWrapper].
func WithWrapperOptions(opts ...transport.WrapperOption) ServerOption {
	return func(c *serverConfig) { c.wrapperOpts = append(c.wrapperOpts, opts...) }
}

// WithVerifySignatures enforces RFC 9421 ECDSA P-256 verification on inbound
// ConnectRPC/gRPC requests.
func WithVerifySignatures(opts signing.VerifyOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.verifyOpts = &cp
		c.requireSignatures = true
	}
}

// WithRequireSignatures enables RFC 9421 verification against the resolved
// UCP-Agent profile keys when required is true.
func WithRequireSignatures(required bool) ServerOption {
	return func(c *serverConfig) { c.requireSignatures = required }
}

// WithSignResponses signs outbound Connect unary responses with RFC 9421
// ecdsa-p256-sha256 headers and Content-Digest.
func WithSignResponses(opts signing.SignOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.signResponses = &cp
	}
}

// WithMaxBodyBytes caps inbound request body and raw_json payload sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithSupportedOperations restricts the exposed UCP operations. When paired with
// a [transport.ServiceWrapper], the effective set is intersected with the
// wrapper's SupportedOperations map.
func WithSupportedOperations(ops ...string) ServerOption {
	return func(c *serverConfig) {
		c.supportedOpsSet = true
		m := make(map[string]bool, len(ops))
		for _, op := range ops {
			trimmed := strings.TrimSpace(op)
			if trimmed != "" {
				m[trimmed] = true
			}
		}
		c.supportedOps = m
	}
}

// WithTokenVerifier configures an [identity.TokenVerifier] for inbound Bearer
// access token verification on the underlying [transport.ServiceWrapper].
func WithTokenVerifier(v identity.TokenVerifier) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithTokenVerifier(v))
	}
}

// WithRequireLinkedIdentity enforces OAuth 2.0 Bearer authentication on inbound
// operations (all operations when ops is empty, or strictly the listed ops).
func WithRequireLinkedIdentity(ops ...string) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithRequireLinkedIdentity(ops...))
	}
}

// WithServerLogger enables structured [log/slog] diagnostics on the underlying
// [transport.ServiceWrapper].
func WithServerLogger(logger *slog.Logger) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithLogger(logger))
	}
}

// WithServerDebugLogging enables verbose [log/slog] diagnostics on the underlying
// [transport.ServiceWrapper].
func WithServerDebugLogging(enabled bool) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithDebugLogging(enabled))
	}
}

// WithMaxStreamPages caps the number of merchant pagination pages emitted per
// server-streaming call (default 1000).
func WithMaxStreamPages(n int) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxStreamPages = n
		}
	}
}

// NewHandler constructs a UCP ConnectRPC/gRPC mount path and [http.Handler]
// backed by svc.
func NewHandler(svc transport.MerchantService, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	wrapper := transport.NewServiceWrapper(svc, cfg.wrapperOpts...)
	return newHandlerFromWrapper(wrapper, cfg)
}

// NewHandlerFromHandlers constructs a UCP ConnectRPC/gRPC mount path and
// [http.Handler] backed by capability-scoped handlers h.
func NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	wrapper := transport.NewServiceWrapperFromHandlers(h, cfg.wrapperOpts...)
	return newHandlerFromWrapper(wrapper, cfg)
}

// NewHandlerFromWrapper constructs a UCP ConnectRPC/gRPC mount path and
// [http.Handler] sharing an existing [*transport.ServiceWrapper].
//
// Supplying wrapper options (such as [WithTokenVerifier],
// [WithRequireLinkedIdentity], or [WithWrapperOptions]) fails closed because
// those options must be configured on the underlying [*transport.ServiceWrapper].
func NewHandlerFromWrapper(wrapper *transport.ServiceWrapper, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	if len(cfg.wrapperOpts) > 0 {
		return mountPathForBase(cfg.basePath), failClosedHandler(errors.New("ucprpc: wrapper options cannot be applied to an existing ServiceWrapper; configure them on transport.NewServiceWrapper"))
	}
	return newHandlerFromWrapper(wrapper, cfg)
}

// NewHandlerFromEngine constructs a UCP ConnectRPC/gRPC mount path and
// [http.Handler] backed directly by engine.
//
// Supplying wrapper options (such as [WithTokenVerifier],
// [WithRequireLinkedIdentity], or [WithWrapperOptions]) fails closed because
// those options must be configured on the underlying [*transport.EnvelopeEngine].
func NewHandlerFromEngine(engine *transport.EnvelopeEngine, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	if len(cfg.wrapperOpts) > 0 {
		return mountPathForBase(cfg.basePath), failClosedHandler(errors.New("ucprpc: wrapper options cannot be applied to an existing EnvelopeEngine; configure them on transport.NewEnvelopeEngine"))
	}
	supported := make(map[string]bool, len(allStandardOperations))
	if cfg.supportedOpsSet {
		for op := range cfg.supportedOps {
			if knownOperations[op] {
				supported[op] = true
			}
		}
	} else {
		for _, op := range allStandardOperations {
			supported[op] = true
		}
	}
	return newServerHandler(engine, supported, cfg)
}

func mountPathForBase(basePath string) string {
	if basePath != "" {
		return basePath + PathPrefix
	}
	return PathPrefix
}

func failClosedHandler(err error) http.Handler {
	errWriter := connect.NewErrorWriter()
	cerr := connectucp.ErrorFromTransport(fmt.Errorf("server misconfiguration: %w", err))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connectucp.WriteServerError(errWriter, w, r, cerr)
	})
}

func applyServerOptions(opts []ServerOption) serverConfig {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func newHandlerFromWrapper(wrapper *transport.ServiceWrapper, cfg serverConfig) (string, http.Handler) {
	var engine *transport.EnvelopeEngine
	var supported map[string]bool
	if wrapper != nil {
		engine = wrapper.Engine()
		baseOps := wrapper.SupportedOperations()
		if cfg.supportedOpsSet {
			supported = make(map[string]bool, len(cfg.supportedOps))
			for op := range cfg.supportedOps {
				if baseOps[op] {
					supported[op] = true
				}
			}
		} else {
			supported = baseOps
		}
	} else {
		supported = map[string]bool{}
	}
	return newServerHandler(engine, supported, cfg)
}

type server struct {
	engine         *transport.EnvelopeEngine
	supported      map[string]bool
	maxBodyBytes   int64
	maxStreamPages int
}

func newServerHandler(engine *transport.EnvelopeEngine, supported map[string]bool, cfg serverConfig) (string, http.Handler) {
	maxBodyBytes := cfg.maxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxBodyBytes
	}
	maxStreamPages := cfg.maxStreamPages
	if maxStreamPages <= 0 {
		maxStreamPages = defaultMaxStreamPages
	}
	s := &server{
		engine:         engine,
		supported:      supported,
		maxBodyBytes:   maxBodyBytes,
		maxStreamPages: maxStreamPages,
	}

	readMax := connectucp.ReadMaxBytesWithOverhead(maxBodyBytes)
	hOpts := []connect.HandlerOption{connect.WithReadMaxBytes(readMax)}

	mux := http.NewServeMux()
	mux.Handle(ProcedureInvoke, connect.NewUnaryHandler(ProcedureInvoke, s.handleInvoke, hOpts...))

	registerUnary := func(proc, op string) {
		mux.Handle(proc, connect.NewUnaryHandler(proc, func(ctx context.Context, req *connect.Request[ucprpcv1.OperationRequest]) (*connect.Response[ucprpcv1.OperationResponse], error) {
			return s.dispatchUnary(ctx, op, req)
		}, hOpts...))
	}

	registerUnary(ProcedureSearchCatalog, transport.OpSearchCatalog)
	registerUnary(ProcedureLookupCatalog, transport.OpLookupCatalog)
	registerUnary(ProcedureGetProduct, transport.OpGetProduct)
	registerUnary(ProcedureLookupCatalogItem, transport.OpLookupCatalogItem)
	registerUnary(ProcedureSearchLocations, transport.OpSearchLocations)
	registerUnary(ProcedureLookupLocation, transport.OpLookupLocation)
	registerUnary(ProcedureLookupLocations, transport.OpLookupLocations)
	registerUnary(ProcedureAsk, transport.OpAsk)
	registerUnary(ProcedureCreateCart, transport.OpCreateCart)
	registerUnary(ProcedureGetCart, transport.OpGetCart)
	registerUnary(ProcedureUpdateCart, transport.OpUpdateCart)
	registerUnary(ProcedureCancelCart, transport.OpCancelCart)
	registerUnary(ProcedureCreateCheckout, transport.OpCreateCheckout)
	registerUnary(ProcedureGetCheckout, transport.OpGetCheckout)
	registerUnary(ProcedureUpdateCheckout, transport.OpUpdateCheckout)
	registerUnary(ProcedureCompleteCheckout, transport.OpCompleteCheckout)
	registerUnary(ProcedureCancelCheckout, transport.OpCancelCheckout)
	registerUnary(ProcedureGetOrder, transport.OpGetOrder)
	registerUnary(ProcedureUpdateOrder, transport.OpUpdateOrder)
	registerUnary(ProcedureCancelOrder, transport.OpCancelOrder)

	mux.Handle(ProcedureSearchCatalogStream, connect.NewServerStreamHandler(ProcedureSearchCatalogStream, func(ctx context.Context, req *connect.Request[ucprpcv1.OperationRequest], stream *connect.ServerStream[ucprpcv1.StreamItem]) error {
		return s.handleSearchStream(ctx, transport.OpSearchCatalog, "items", req, stream)
	}, hOpts...))
	mux.Handle(ProcedureSearchLocationsStream, connect.NewServerStreamHandler(ProcedureSearchLocationsStream, func(ctx context.Context, req *connect.Request[ucprpcv1.OperationRequest], stream *connect.ServerStream[ucprpcv1.StreamItem]) error {
		return s.handleSearchStream(ctx, transport.OpSearchLocations, "locations", req, stream)
	}, hOpts...))

	var inner http.Handler = mux
	if cfg.basePath != "" {
		inner = http.StripPrefix(cfg.basePath, mux)
	}

	wrapped := connectucp.WrapServerHandler(inner, connectucp.ServerMiddlewareOptions{
		Engine:            engine,
		TransportKind:     TransportConnect,
		VerifyOptions:     cfg.verifyOpts,
		RequireSignatures: cfg.requireSignatures,
		SignResponses:     cfg.signResponses,
		MaxBodyBytes:      connectucp.AddFrameOverheadInt64(maxBodyBytes),
	})

	return mountPathForBase(cfg.basePath), wrapped
}

func (s *server) handleInvoke(ctx context.Context, req *connect.Request[ucprpcv1.OperationRequest]) (*connect.Response[ucprpcv1.OperationResponse], error) {
	op := strings.TrimSpace(req.Msg.GetOperation())
	if op == "" {
		return nil, connectucp.ErrorFromTransport(fmt.Errorf("%w: operation is required", transport.ErrInvalidRequest))
	}
	if !knownOperations[op] || !s.supported[op] {
		return nil, connectucp.ErrorFromTransport(fmt.Errorf("%w: operation %q is not supported", transport.ErrUnsupportedCapability, op))
	}
	return s.dispatchUnary(ctx, op, req)
}

func (s *server) dispatchUnary(ctx context.Context, op string, req *connect.Request[ucprpcv1.OperationRequest]) (*connect.Response[ucprpcv1.OperationResponse], error) {
	if !s.supported[op] {
		return nil, connectucp.ErrorFromTransport(fmt.Errorf("%w: operation %q is not supported", transport.ErrUnsupportedCapability, op))
	}
	if s.engine == nil {
		return nil, connectucp.ErrorFromTransport(fmt.Errorf("%w: nil envelope engine", transport.ErrInvalidRequest))
	}

	env, err := s.buildEnvelope(ctx, op, req.Header(), req.Msg)
	if err != nil {
		return nil, connectucp.ErrorFromTransport(err)
	}

	res, err := s.engine.HandleEnvelope(ctx, env)
	if err != nil {
		return nil, connectucp.ErrorFromTransport(err)
	}

	resp := connect.NewResponse(ResponseToProto(res))
	copySafeResponseHeaders(resp.Header(), res)
	return resp, nil
}

func (s *server) handleSearchStream(
	ctx context.Context,
	op string,
	itemsField string,
	req *connect.Request[ucprpcv1.OperationRequest],
	stream *connect.ServerStream[ucprpcv1.StreamItem],
) error {
	if !s.supported[op] {
		return connectucp.ErrorFromTransport(fmt.Errorf("%w: operation %q is not supported", transport.ErrUnsupportedCapability, op))
	}
	if s.engine == nil {
		return connectucp.ErrorFromTransport(fmt.Errorf("%w: nil envelope engine", transport.ErrInvalidRequest))
	}

	baseEnv, err := s.buildEnvelope(ctx, op, req.Header(), req.Msg)
	if err != nil {
		return connectucp.ErrorFromTransport(err)
	}

	rawReq := baseEnv.RawRequest
	if len(bytes.TrimSpace(rawReq)) == 0 {
		rawReq = json.RawMessage(`{}`)
	}

	// Resolve the agent profile once per stream so unsigned multi-page streams
	// do not re-fetch or re-negotiate the agent profile on every page.
	if _, _, _, _, ok := transport.VerifiedAgentFromContext(ctx); !ok &&
		(baseEnv.Meta.AgentProfileHeader != "" || baseEnv.Meta.AgentProfileURL != "") {
		if agentURL, agentProf, reqVer, rErr := s.engine.ResolveAgentProfileWithVersion(ctx, baseEnv.Meta); rErr == nil && (agentURL != "" || agentProf != nil) {
			ctx = transport.ContextWithVerifiedAgent(ctx, agentURL, agentProf, "", reqVer)
		}
	}

	seenCursors := make(map[string]struct{})
	if initialCursor := extractTopLevelString(rawReq, "cursor"); initialCursor != "" {
		seenCursors[initialCursor] = struct{}{}
	}

	headersSent := false
	lastNextCursor := ""
	for range s.maxStreamPages {
		if err := ctx.Err(); err != nil {
			return connectucp.ErrorFromTransport(err)
		}

		env := *baseEnv
		env.Meta = baseEnv.Meta
		if baseEnv.Meta.Headers != nil {
			env.Meta.Headers = baseEnv.Meta.Headers.Clone()
		}
		env.RawRequest = bytes.Clone(rawReq)
		env.Meta.RawRequest = env.RawRequest

		res, err := s.engine.HandleEnvelope(ctx, &env)
		if err != nil {
			return connectucp.ErrorFromTransport(err)
		}
		if !headersSent {
			copySafeResponseHeaders(stream.ResponseHeader(), res)
			headersSent = true
		}
		if res != nil && res.Recoverable != nil {
			return stream.Send(&ucprpcv1.StreamItem{
				RecoverableError: recoverableToProto(res.Recoverable),
			})
		}

		var rawBody []byte
		if res != nil {
			rawBody = res.RawBody
		}
		items, nextCursor, err := extractStreamPage(rawBody, itemsField)
		if err != nil {
			return connectucp.ErrorFromTransport(err)
		}

		hasNextPage := false
		if nextCursor != "" {
			if _, seen := seenCursors[nextCursor]; !seen {
				hasNextPage = true
			}
		}
		lastNextCursor = nextCursor

		for i, itemRaw := range items {
			item := &ucprpcv1.StreamItem{
				RawJson: bytes.Clone(itemRaw),
				HasMore: i < len(items)-1 || hasNextPage,
			}
			if i == len(items)-1 && hasNextPage {
				item.NextCursor = nextCursor
			}
			if err := stream.Send(item); err != nil {
				return err
			}
		}

		if !hasNextPage {
			return nil
		}
		seenCursors[nextCursor] = struct{}{}

		encodedCursor, err := json.Marshal(nextCursor)
		if err != nil {
			return connectucp.ErrorFromTransport(fmt.Errorf("%w: encoding cursor: %w", transport.ErrInvalidRequest, err))
		}
		rawReq, err = schema.SpliceTopLevelFields(rawReq, map[string]json.RawMessage{
			"cursor": encodedCursor,
		})
		if err != nil {
			return connectucp.ErrorFromTransport(fmt.Errorf("%w: updating cursor: %w", transport.ErrInvalidRequest, err))
		}
	}

	return connectucp.ErrorFromTransport(fmt.Errorf("%w: stream exceeded max pages (%d) with remaining cursor %q", transport.ErrCapacityExceeded, s.maxStreamPages, lastNextCursor))
}

func (s *server) buildEnvelope(ctx context.Context, op string, hdr http.Header, msg *ucprpcv1.OperationRequest) (*transport.OperationEnvelope, error) {
	if msg == nil {
		msg = &ucprpcv1.OperationRequest{}
	}

	raw := msg.GetRawJson()
	if int64(len(raw)) > s.maxBodyBytes {
		return nil, fmt.Errorf("%w: raw_json payload exceeds %d bytes", transport.ErrInvalidRequest, s.maxBodyBytes)
	}

	var headers http.Header
	if hdr != nil {
		headers = hdr.Clone()
	} else {
		headers = make(http.Header)
	}

	tk := TransportConnect
	if connectucp.IsGRPCContentType(headers.Get("Content-Type")) {
		tk = TransportGRPC
	}

	resID := strings.TrimSpace(msg.GetResourceId())
	if requiresResourceID(op) || resID != "" {
		if err := transport.ValidateResourceID(resID); err != nil {
			return nil, err
		}
	}

	idemKey, err := resolveIdempotencyKey(headers, msg.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	if idemKey != "" {
		headers.Set("Idempotency-Key", idemKey)
	}

	bearer, _, err := identity.ExtractBearerToken(headers)
	if err != nil {
		return nil, err
	}

	reqID := transport.RequestIDFromContext(ctx)
	if reqID == "" {
		reqID = transport.SanitizeRequestID(headers.Get(transport.HeaderRequestID))
	}
	if reqID != "" {
		headers.Set(transport.HeaderRequestID, reqID)
	}

	var rawMsg json.RawMessage
	if len(raw) > 0 {
		rawMsg = json.RawMessage(bytes.Clone(raw))
	}

	meta := transport.RequestMeta{
		Transport:          tk,
		Operation:          op,
		ResourceID:         resID,
		RequestID:          reqID,
		AgentProfileHeader: headers.Get("UCP-Agent"),
		AgentProfileURL:    strings.TrimSpace(msg.GetAgentProfileUrl()),
		AgentVersion:       strings.TrimSpace(msg.GetAgentVersion()),
		IdempotencyKey:     idemKey,
		BearerToken:        bearer,
		RawRequest:         rawMsg,
		Headers:            headers,
	}
	return &transport.OperationEnvelope{
		Operation:   op,
		ResourceID:  resID,
		SpecVersion: strings.TrimSpace(msg.GetSpecVersion()),
		Meta:        meta,
		RawRequest:  rawMsg,
	}, nil
}

// ResponseToProto converts a [transport.RawCallResult] into a Protobuf
// [ucprpcv1.OperationResponse] while preserving RawBody verbatim and sanitizing
// any recoverable decline payload.
func ResponseToProto(res *transport.RawCallResult) *ucprpcv1.OperationResponse {
	if res == nil {
		return &ucprpcv1.OperationResponse{StatusCode: http.StatusOK}
	}
	status := res.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	if status < 0 || status > 999 {
		status = http.StatusInternalServerError
	}

	out := &ucprpcv1.OperationResponse{
		StatusCode: int32(status), //nolint:gosec // Bounded to [0, 999] above.
		RawJson:    bytes.Clone(res.RawBody),
	}
	if res.Recoverable != nil {
		out.RecoverableError = recoverableToProto(res.Recoverable)
	}
	if len(res.Headers) > 0 {
		out.Headers = make(map[string]string, len(res.Headers))
		for k, vals := range res.Headers {
			if k == "" || len(vals) == 0 {
				continue
			}
			out.Headers[k] = strings.Join(vals, ", ")
		}
	}
	return out
}

// ProtoToRecoverableError converts a Protobuf [ucprpcv1.RecoverableError] into
// a validated, PII-scrubbed [*transport.RecoverableError], validating any
// continue_url with urlOpts.
func ProtoToRecoverableError(pb *ucprpcv1.RecoverableError, urlOpts discovery.URLValidationOptions) (*transport.RecoverableError, error) {
	if pb == nil {
		return nil, nil
	}
	var rec schema.RecoverableError
	if raw := bytes.TrimSpace(pb.GetRawJson()); len(raw) > 0 {
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("%w: decoding recoverable error raw_json: %w", transport.ErrInvalidResponse, err)
		}
	}
	if v := pb.GetCode(); v != "" {
		rec.Code = v
	}
	if v := pb.GetSeverity(); v != "" {
		rec.Severity = v
	}
	if v := pb.GetMessage(); v != "" {
		rec.Message = v
	}
	if v := pb.GetPath(); v != "" {
		rec.Path = v
	}
	if pb.GetRetryable() {
		rec.Retryable = true
	}
	if v := pb.GetContinueUrl(); v != "" {
		rec.ContinueURL = v
	}
	if rec.ContinueURL != "" {
		if _, err := transport.ValidateContinueURLWithOptions(rec.ContinueURL, urlOpts); err != nil {
			return nil, err
		}
	}
	return transport.NewRecoverableError(&rec), nil
}

func recoverableToProto(rec *schema.RecoverableError) *ucprpcv1.RecoverableError {
	if rec == nil {
		return nil
	}
	sanitized := transport.SanitizeRecoverableError(rec)
	if sanitized == nil {
		return nil
	}
	raw, err := json.Marshal(sanitized)
	if err != nil {
		raw = nil
	}
	return &ucprpcv1.RecoverableError{
		Code:        sanitized.Code,
		Severity:    sanitized.Severity,
		Message:     sanitized.Message,
		Path:        sanitized.Path,
		Retryable:   sanitized.Retryable,
		ContinueUrl: sanitized.ContinueURL,
		RawJson:     raw,
	}
}

func requiresResourceID(op string) bool {
	switch op {
	case transport.OpLookupCatalogItem,
		transport.OpLookupLocation,
		transport.OpGetCart,
		transport.OpUpdateCart,
		transport.OpCancelCart,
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

func resolveIdempotencyKey(hdr http.Header, msgKey string) (string, error) {
	var hdrKey string
	if hdr != nil {
		vals := hdr.Values("Idempotency-Key")
		for _, raw := range vals {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if hdrKey != "" && hdrKey != trimmed {
				return "", fmt.Errorf("%w: conflicting Idempotency-Key headers", transport.ErrInvalidRequest)
			}
			hdrKey = trimmed
		}
	}
	msgTrimmed := strings.TrimSpace(msgKey)
	if msgTrimmed != "" && hdrKey != "" && msgTrimmed != hdrKey {
		return "", fmt.Errorf("%w: conflicting Idempotency-Key header and message field", transport.ErrInvalidRequest)
	}
	key := msgTrimmed
	if key == "" {
		key = hdrKey
	}
	if err := transport.ValidateIdempotencyKey(key); err != nil {
		return "", err
	}
	return key, nil
}

func copySafeResponseHeaders(dst http.Header, res *transport.RawCallResult) {
	if dst == nil || res == nil || len(res.Headers) == 0 {
		return
	}
	for k, vals := range res.Headers {
		if len(vals) == 0 {
			continue
		}
		switch http.CanonicalHeaderKey(k) {
		case "Content-Type", "Content-Length", "Content-Encoding", "Transfer-Encoding",
			"Connection", "Trailer", "Te", "Grpc-Status", "Grpc-Message", "Grpc-Status-Details-Bin":
			continue
		default:
			for _, v := range vals {
				if v != "" {
					dst.Add(k, v)
				}
			}
		}
	}
}

func extractStreamPage(raw []byte, itemsField string) ([]json.RawMessage, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, "", nil
	}
	top, err := schema.ParseTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("%w: parsing stream page: %w", transport.ErrInvalidResponse, err)
	}

	var items []json.RawMessage
	if rawItems, ok := top[itemsField]; ok {
		it := bytes.TrimSpace(rawItems)
		if len(it) > 0 && !bytes.Equal(it, []byte("null")) {
			if err := json.Unmarshal(it, &items); err != nil {
				return nil, "", fmt.Errorf("%w: parsing %s array: %w", transport.ErrInvalidResponse, itemsField, err)
			}
		}
	}

	var nextCursor string
	if rawCursor, ok := top["next_cursor"]; ok {
		ct := bytes.TrimSpace(rawCursor)
		if len(ct) > 0 && !bytes.Equal(ct, []byte("null")) {
			if err := json.Unmarshal(ct, &nextCursor); err != nil {
				return nil, "", fmt.Errorf("%w: parsing next_cursor: %w", transport.ErrInvalidResponse, err)
			}
		}
	}
	return items, nextCursor, nil
}

func extractTopLevelString(raw []byte, field string) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	top, err := schema.ParseTopLevelEnvelope(trimmed)
	if err != nil {
		return ""
	}
	val, ok := top[field]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		return ""
	}
	return s
}
