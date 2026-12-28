package a2agrpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

const (
	// ServiceName is the fully qualified Protobuf service name for A2A v1.0.
	ServiceName = "a2a.v1.A2AService"
	// PathPrefix is the HTTP mount path prefix for all A2AService procedures.
	PathPrefix = "/a2a.v1.A2AService/"

	// ProcedureSendMessage is the Connect/gRPC procedure path for SendMessage.
	ProcedureSendMessage = "/a2a.v1.A2AService/SendMessage"
	// ProcedureSendStreamingMessage is the Connect/gRPC procedure path for SendStreamingMessage.
	ProcedureSendStreamingMessage = "/a2a.v1.A2AService/SendStreamingMessage"
	// ProcedureGetTask is the Connect/gRPC procedure path for GetTask.
	ProcedureGetTask = "/a2a.v1.A2AService/GetTask"
	// ProcedureListTasks is the Connect/gRPC procedure path for ListTasks.
	ProcedureListTasks = "/a2a.v1.A2AService/ListTasks"
	// ProcedureCancelTask is the Connect/gRPC procedure path for CancelTask.
	ProcedureCancelTask = "/a2a.v1.A2AService/CancelTask"
	// ProcedureSubscribeToTask is the Connect/gRPC procedure path for SubscribeToTask.
	ProcedureSubscribeToTask = "/a2a.v1.A2AService/SubscribeToTask"
	// ProcedureGetExtendedAgentCard is the Connect/gRPC procedure path for GetExtendedAgentCard.
	ProcedureGetExtendedAgentCard = "/a2a.v1.A2AService/GetExtendedAgentCard"
)

// ServerOption configures an A2A v1.0 ConnectRPC/gRPC server handler.
type ServerOption func(*serverConfig)

type serverConfig struct {
	basePath             string
	a2aOpts              []a2a.ServerOption
	verifyOpts           *signing.VerifyOptions
	requireSignatures    bool
	requireSignaturesSet bool
	signResponses        *signing.SignOptions
	maxBodyBytes         int64
	maxBodyBytesSet      bool
}

// WithBasePath mounts the A2A Connect/gRPC procedures under prefix (for example,
// "/a2a") without requiring http.StripPrefix so RFC 9421 request signatures
// verify against the original wire path.
func WithBasePath(prefix string) ServerOption {
	return func(c *serverConfig) {
		p := strings.TrimSpace(prefix)
		if p != "" && !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.basePath = strings.TrimSuffix(p, "/")
	}
}

// WithWrapperOptions forwards [transport.WrapperOption] values when building
// the underlying [a2a.Server].
func WithWrapperOptions(opts ...transport.WrapperOption) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithWrapperOptions(opts...))
	}
}

// WithVerifySignatures enforces RFC 9421 + Content-Digest verification on
// inbound A2A Connect/gRPC requests.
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
	return func(c *serverConfig) {
		c.requireSignatures = required
		c.requireSignaturesSet = true
	}
}

// WithSignResponses enables RFC 9421 ECDSA P-256 response signing on Connect
// unary responses (skipping gRPC and streaming responses that use trailers).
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
			c.maxBodyBytesSet = true
		}
	}
}

// WithServerExtensionURI overrides the UCP A2A extension URI echoed on
// responses and embedded in outbound UCP DataParts.
func WithServerExtensionURI(uri string) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithServerExtensionURI(uri))
	}
}

// WithRequireExtensionHeader enforces that inbound requests include the active
// UCP extension URI in the X-A2A-Extensions header.
func WithRequireExtensionHeader(required bool) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithRequireExtensionHeader(required))
	}
}

// WithAgentCard configures the [a2a.AgentCard] served by [NewMuxHandler].
func WithAgentCard(card *a2a.AgentCard) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithAgentCard(card))
	}
}

// WithAgentCardProfile builds and configures an [a2a.AgentCard] from profile
// and opts for serving by [NewMuxHandler].
func WithAgentCardProfile(profile *schema.Profile, opts a2a.AgentCardOptions) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithAgentCardProfile(profile, opts))
	}
}

// WithSupportedOperations restricts accepted UCP operations to the keys mapped
// to true in ops.
func WithSupportedOperations(ops map[string]bool) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithSupportedOperations(ops))
	}
}

// WithTaskStore injects a pluggable [a2a.TaskStore] for task persistence across
// GetTask and CancelTask calls.
func WithTaskStore(store a2a.TaskStore) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithTaskStore(store))
	}
}

// WithTaskTTL sets the retention TTL passed to [a2a.TaskStore.Put].
func WithTaskTTL(ttl time.Duration) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithTaskTTL(ttl))
	}
}

// WithTokenVerifier configures an [identity.TokenVerifier] for inbound Bearer
// authentication on the underlying [transport.ServiceWrapper].
func WithTokenVerifier(v identity.TokenVerifier) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithTokenVerifier(v))
	}
}

// WithRequireLinkedIdentity enforces OAuth 2.0 Bearer authentication on inbound
// A2A operations (all operations when ops is empty, or the listed ops).
func WithRequireLinkedIdentity(ops ...string) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithRequireLinkedIdentity(ops...))
	}
}

// WithServerLogger enables structured [log/slog] diagnostics on the underlying
// [transport.ServiceWrapper].
func WithServerLogger(logger *slog.Logger) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithServerLogger(logger))
	}
}

// WithServerDebugLogging enables verbose [log/slog] diagnostics on the
// underlying [transport.ServiceWrapper].
func WithServerDebugLogging(enabled bool) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, a2a.WithServerDebugLogging(enabled))
	}
}

// WithA2AServerOptions appends raw [a2a.ServerOption] values when building the
// underlying [a2a.Server].
func WithA2AServerOptions(opts ...a2a.ServerOption) ServerOption {
	return func(c *serverConfig) {
		c.a2aOpts = append(c.a2aOpts, opts...)
	}
}

type verifyResultCtxKey struct{}

func contextWithVerifyResult(ctx context.Context, res *signing.VerifyResult) context.Context {
	if res == nil {
		return ctx
	}
	return context.WithValue(ctx, verifyResultCtxKey{}, res)
}

func verifyResultFromContext(ctx context.Context) *signing.VerifyResult {
	if ctx == nil {
		return nil
	}
	if res := transport.VerifyResultFromContext(ctx); res != nil {
		return res
	}
	if res, ok := ctx.Value(verifyResultCtxKey{}).(*signing.VerifyResult); ok {
		return res
	}
	if agentURL, _, keyID, _, ok := transport.VerifiedAgentFromContext(ctx); ok && (keyID != "" || agentURL != "") {
		return &signing.VerifyResult{KeyID: keyID}
	}
	return nil
}

// NewHandler constructs an A2A v1.0 ConnectRPC/gRPC handler backed by svc.
func NewHandler(svc transport.MerchantService, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	a2aOpts := effectiveA2AServerOptions(cfg)
	h := a2a.NewHandler(svc, a2aOpts...)
	srv, _ := h.(*a2a.Server)
	return newHandlerFromA2AServerWithConfig(srv, cfg)
}

// NewHandlerFromHandlers constructs an A2A v1.0 ConnectRPC/gRPC handler backed
// by capability-scoped handlers h.
func NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	a2aOpts := effectiveA2AServerOptions(cfg)
	ah := a2a.NewHandlerFromHandlers(h, a2aOpts...)
	srv, _ := ah.(*a2a.Server)
	return newHandlerFromA2AServerWithConfig(srv, cfg)
}

// NewHandlerFromWrapper constructs an A2A v1.0 ConnectRPC/gRPC handler
// sharing an existing [*transport.ServiceWrapper].
func NewHandlerFromWrapper(wrapper *transport.ServiceWrapper, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	a2aOpts := effectiveA2AServerOptions(cfg)
	ah := a2a.NewHandlerFromWrapper(wrapper, a2aOpts...)
	srv, _ := ah.(*a2a.Server)
	return newHandlerFromA2AServerWithConfig(srv, cfg)
}

// NewHandlerFromA2AServer constructs an A2A v1.0 ConnectRPC/gRPC handler
// delegating directly to srv without duplicating signature verification.
//
// Supplying A2A server-construction options (such as [WithTokenVerifier],
// [WithRequireLinkedIdentity], [WithTaskStore], or [WithA2AServerOptions]) or
// conflicting signature options fails closed because those must be configured
// on srv itself.
func NewHandlerFromA2AServer(srv *a2a.Server, opts ...ServerOption) (string, http.Handler) {
	cfg := applyServerOptions(opts)
	mountPath := mountPathForBase(cfg.basePath)
	if err := validateAttachServerConfig(srv, cfg); err != nil {
		return mountPath, failClosedHandler(err)
	}
	return newHandlerFromA2AServerWithConfig(srv, cfg)
}

// NewMuxHandler mounts /.well-known/agent-card.json, the A2A v1.0 Connect/gRPC
// procedures at [PathPrefix] (prefixed by [WithBasePath] when set), and srv's
// JSON-RPC 2.0 handler on a single [http.Handler].
//
// When signature verification or body-size limits are supplied on opts and srv
// does not already enforce signatures itself, the JSON-RPC "/" route is wrapped
// with the same security middleware so callers cannot bypass enforcement.
func NewMuxHandler(srv *a2a.Server, opts ...ServerOption) http.Handler {
	cfg := applyServerOptions(opts)
	if err := validateAttachServerConfig(srv, cfg); err != nil {
		return failClosedHandler(err)
	}
	mountPath, rpcHandler := newHandlerFromA2AServerWithConfig(srv, cfg)

	mux := http.NewServeMux()
	if srv != nil {
		if card := srv.AgentCard(); card != nil {
			cardHandler := a2a.AgentCardHandler(card)
			mux.Handle(a2a.WellKnownAgentCardPath, cardHandler)
			if cfg.basePath != "" {
				mux.Handle(cfg.basePath+a2a.WellKnownAgentCardPath, cardHandler)
			}
		}
		var jsonRPCHandler http.Handler = srv
		if !srv.RequireSignatures() && (cfg.verifyOpts != nil || cfg.requireSignatures || cfg.signResponses != nil || cfg.maxBodyBytesSet) {
			maxBody := effectiveMaxBodyBytes(srv, cfg)
			jsonRPCHandler = ucpconnect.WrapServerHandler(srv, ucpconnect.ServerMiddlewareOptions{
				Engine:            srv.Engine(),
				TransportKind:     transport.TransportA2A,
				VerifyOptions:     cfg.verifyOpts,
				RequireSignatures: cfg.requireSignatures,
				SignResponses:     cfg.signResponses,
				MaxBodyBytes:      ucpconnect.AddFrameOverheadInt64(maxBody),
			})
		}
		mux.Handle("/", jsonRPCHandler)
	}
	mux.Handle(mountPath, rpcHandler)
	return mux
}

func validateAttachServerConfig(srv *a2a.Server, cfg serverConfig) error {
	if len(cfg.a2aOpts) > 0 {
		return errors.New("a2agrpc: A2A server options cannot be applied to an existing a2a.Server; configure them when creating the server")
	}
	if srv != nil && srv.RequireSignatures() && (cfg.verifyOpts != nil || (cfg.requireSignaturesSet && !cfg.requireSignatures)) {
		return errors.New("a2agrpc: conflicting signature options for an a2a.Server that already enforces signatures")
	}
	return nil
}

func failClosedHandler(err error) http.Handler {
	errWriter := connect.NewErrorWriter()
	cerr := ucpconnect.ErrorFromTransport(fmt.Errorf("server misconfiguration: %w", err))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ucpconnect.WriteServerError(errWriter, w, r, cerr)
	})
}

func mountPathForBase(basePath string) string {
	if basePath != "" {
		return basePath + PathPrefix
	}
	return PathPrefix
}

func effectiveMaxBodyBytes(srv *a2a.Server, cfg serverConfig) int64 {
	maxBodyBytes := cfg.maxBodyBytes
	if maxBodyBytes <= 0 && srv != nil {
		maxBodyBytes = srv.MaxBodyBytes()
	} else if maxBodyBytes > 0 && srv != nil && srv.MaxBodyBytes() > 0 && srv.MaxBodyBytes() < maxBodyBytes {
		maxBodyBytes = srv.MaxBodyBytes()
	}
	return maxBodyBytes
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

// effectiveA2AServerOptions forwards signature config into the constructed
// a2a.Server so a single verification call via srv.VerifyHTTPRequest yields the
// full *signing.VerifyResult (including KeyID and CoveredComponents) for task
// ownership isolation.
func effectiveA2AServerOptions(cfg serverConfig) []a2a.ServerOption {
	out := make([]a2a.ServerOption, 0, len(cfg.a2aOpts)+3)
	out = append(out, cfg.a2aOpts...)
	if cfg.maxBodyBytes > 0 {
		out = append(out, a2a.WithMaxBodyBytes(cfg.maxBodyBytes))
	}
	if cfg.verifyOpts != nil {
		out = append(out, a2a.WithVerifySignatures(*cfg.verifyOpts))
	} else if cfg.requireSignatures {
		out = append(out, a2a.WithRequireSignatures(true))
	}
	return out
}

func newHandlerFromA2AServerWithConfig(srv *a2a.Server, cfg serverConfig) (string, http.Handler) {
	maxBodyBytes := effectiveMaxBodyBytes(srv, cfg)

	var handlerOpts []connect.HandlerOption
	if readMax := ucpconnect.ReadMaxBytesWithOverhead(maxBodyBytes); readMax > 0 {
		handlerOpts = append(handlerOpts, connect.WithReadMaxBytes(readMax))
	}

	rpcMux := http.NewServeMux()
	rpcMux.Handle(ProcedureSendMessage, connect.NewUnaryHandler(
		ProcedureSendMessage,
		func(ctx context.Context, req *connect.Request[a2av1.SendMessageRequest]) (*connect.Response[a2av1.SendMessageResponse], error) {
			params, err := ProtoToSendMessageParams(req.Msg)
			if err != nil {
				return nil, ucpconnect.ErrorFromTransport(err)
			}
			task, extHeader, err := srv.SendMessage(ctx, req.Header(), verifyResultFromContext(ctx), params)
			if err != nil {
				return nil, ucpconnect.ErrorFromTransport(err)
			}
			resp := connect.NewResponse(&a2av1.SendMessageResponse{
				Payload: &a2av1.SendMessageResponse_Task{Task: TaskToProto(task)},
			})
			if extHeader != "" {
				resp.Header().Set(a2a.HeaderA2AExtensions, extHeader)
			}
			return resp, nil
		},
		handlerOpts...,
	))

	rpcMux.Handle(ProcedureSendStreamingMessage, connect.NewServerStreamHandler(
		ProcedureSendStreamingMessage,
		func(ctx context.Context, req *connect.Request[a2av1.SendMessageRequest], stream *connect.ServerStream[a2av1.StreamResponse]) error {
			params, err := ProtoToSendMessageParams(req.Msg)
			if err != nil {
				return ucpconnect.ErrorFromTransport(err)
			}
			task, extHeader, err := srv.SendMessage(ctx, req.Header(), verifyResultFromContext(ctx), params)
			if err != nil {
				return ucpconnect.ErrorFromTransport(err)
			}
			if extHeader != "" {
				stream.ResponseHeader().Set(a2a.HeaderA2AExtensions, extHeader)
			}
			if task != nil {
				for i, art := range task.Artifacts {
					if err := stream.Send(&a2av1.StreamResponse{
						Payload: &a2av1.StreamResponse_ArtifactUpdate{
							ArtifactUpdate: &a2av1.TaskArtifactUpdateEvent{
								TaskId:    task.ID,
								ContextId: task.ContextID,
								Artifact:  ArtifactToProto(art),
								LastChunk: i == len(task.Artifacts)-1,
							},
						},
					}); err != nil {
						return err
					}
				}
				if err := stream.Send(&a2av1.StreamResponse{
					Payload: &a2av1.StreamResponse_StatusUpdate{
						StatusUpdate: &a2av1.TaskStatusUpdateEvent{
							TaskId:    task.ID,
							ContextId: task.ContextID,
							Status:    TaskStatusToProto(task.Status),
						},
					},
				}); err != nil {
					return err
				}
			}
			return stream.Send(&a2av1.StreamResponse{
				Payload: &a2av1.StreamResponse_Task{Task: TaskToProto(task)},
			})
		},
		handlerOpts...,
	))

	rpcMux.Handle(ProcedureGetTask, connect.NewUnaryHandler(
		ProcedureGetTask,
		func(ctx context.Context, req *connect.Request[a2av1.GetTaskRequest]) (*connect.Response[a2av1.Task], error) {
			params := a2a.TaskQueryParams{
				ID:            req.Msg.GetId(),
				HistoryLength: int(req.Msg.GetHistoryLength()),
			}
			task, extHeader, err := srv.GetTask(ctx, req.Header(), verifyResultFromContext(ctx), params)
			if err != nil {
				return nil, ucpconnect.ErrorFromTransport(err)
			}
			resp := connect.NewResponse(TaskToProto(task))
			if extHeader != "" {
				resp.Header().Set(a2a.HeaderA2AExtensions, extHeader)
			}
			return resp, nil
		},
		handlerOpts...,
	))

	rpcMux.Handle(ProcedureListTasks, connect.NewUnaryHandler(
		ProcedureListTasks,
		func(_ context.Context, _ *connect.Request[a2av1.ListTasksRequest]) (*connect.Response[a2av1.ListTasksResponse], error) {
			return nil, ucpconnect.ErrorFromTransport(fmt.Errorf("%w: ListTasks is not supported", transport.ErrUnsupportedCapability))
		},
		handlerOpts...,
	))

	rpcMux.Handle(ProcedureCancelTask, connect.NewUnaryHandler(
		ProcedureCancelTask,
		func(ctx context.Context, req *connect.Request[a2av1.CancelTaskRequest]) (*connect.Response[a2av1.Task], error) {
			params := a2a.TaskQueryParams{ID: req.Msg.GetId()}
			task, extHeader, err := srv.CancelTask(ctx, req.Header(), verifyResultFromContext(ctx), params)
			if err != nil {
				return nil, ucpconnect.ErrorFromTransport(err)
			}
			resp := connect.NewResponse(TaskToProto(task))
			if extHeader != "" {
				resp.Header().Set(a2a.HeaderA2AExtensions, extHeader)
			}
			return resp, nil
		},
		handlerOpts...,
	))

	rpcMux.Handle(ProcedureSubscribeToTask, connect.NewServerStreamHandler(
		ProcedureSubscribeToTask,
		func(ctx context.Context, req *connect.Request[a2av1.SubscribeToTaskRequest], stream *connect.ServerStream[a2av1.StreamResponse]) error {
			task, extHeader, err := srv.GetTask(ctx, req.Header(), verifyResultFromContext(ctx), a2a.TaskQueryParams{ID: req.Msg.GetId()})
			if err != nil {
				return ucpconnect.ErrorFromTransport(err)
			}
			if task == nil {
				return ucpconnect.ErrorFromTransport(a2a.ErrTaskNotFound)
			}
			switch task.Status.State {
			case a2a.TaskStateCompleted, a2a.TaskStateFailed, a2a.TaskStateCanceled, a2a.TaskStateRejected:
				return ucpconnect.ErrorFromTransport(fmt.Errorf("%w: cannot subscribe to task in terminal state %s", transport.ErrUnsupportedCapability, task.Status.State))
			}
			if extHeader != "" {
				stream.ResponseHeader().Set(a2a.HeaderA2AExtensions, extHeader)
			}
			if err := stream.Send(&a2av1.StreamResponse{
				Payload: &a2av1.StreamResponse_StatusUpdate{
					StatusUpdate: &a2av1.TaskStatusUpdateEvent{
						TaskId:    task.ID,
						ContextId: task.ContextID,
						Status:    TaskStatusToProto(task.Status),
					},
				},
			}); err != nil {
				return err
			}
			return stream.Send(&a2av1.StreamResponse{
				Payload: &a2av1.StreamResponse_Task{Task: TaskToProto(task)},
			})
		},
		handlerOpts...,
	))

	rpcMux.Handle(ProcedureGetExtendedAgentCard, connect.NewUnaryHandler(
		ProcedureGetExtendedAgentCard,
		func(_ context.Context, _ *connect.Request[a2av1.GetExtendedAgentCardRequest]) (*connect.Response[a2av1.AgentCard], error) {
			if srv == nil || srv.AgentCard() == nil {
				return nil, ucpconnect.ErrorFromTransport(fmt.Errorf("%w: no agent card configured", transport.ErrUnsupportedCapability))
			}
			return connect.NewResponse(AgentCardToProto(srv.AgentCard())), nil
		},
		handlerOpts...,
	))

	// Strip basePath only after signature verification so RFC 9421 verifies
	// against the original request path.
	var dispatch http.Handler = rpcMux
	if cfg.basePath != "" {
		prefix := cfg.basePath
		dispatch = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, prefix+"/") {
				r2 := r.Clone(r.Context())
				r2.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
				if r2.URL.RawPath != "" {
					r2.URL.RawPath = strings.TrimPrefix(r2.URL.RawPath, prefix)
				}
				rpcMux.ServeHTTP(w, r2)
				return
			}
			http.NotFound(w, r)
		})
	}

	mwOpts := ucpconnect.ServerMiddlewareOptions{
		TransportKind: transport.TransportA2A,
		SignResponses: cfg.signResponses,
		MaxBodyBytes:  ucpconnect.AddFrameOverheadInt64(maxBodyBytes),
	}
	if srv != nil {
		mwOpts.Engine = srv.Engine()
	}

	// Avoid double-verification: when a2a.Server already carries signature
	// config, verify once through srv.VerifyHTTPRequest to preserve the full
	// *signing.VerifyResult for task owner isolation; otherwise let
	// connect.WrapServerHandler enforce cfg's signature options.
	if srv != nil && srv.RequireSignatures() {
		errWriter := connect.NewErrorWriter()
		inner := dispatch
		dispatch = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			verifyRes, nextCtx, err := srv.VerifyHTTPRequest(r)
			if err != nil {
				ucpconnect.WriteServerError(errWriter, w, r, ucpconnect.ErrorFromTransport(err))
				return
			}
			if nextCtx != r.Context() {
				r = r.WithContext(nextCtx)
			}
			if verifyRes != nil {
				r.Body = io.NopCloser(bytes.NewReader(verifyRes.Body))
				r.ContentLength = int64(len(verifyRes.Body))
				r = r.WithContext(contextWithVerifyResult(r.Context(), verifyRes))
			}
			inner.ServeHTTP(w, r)
		})
	} else if cfg.verifyOpts != nil || cfg.requireSignatures {
		mwOpts.VerifyOptions = cfg.verifyOpts
		mwOpts.RequireSignatures = cfg.requireSignatures
	}

	return mountPathForBase(cfg.basePath), ucpconnect.WrapServerHandler(dispatch, mwOpts)
}
