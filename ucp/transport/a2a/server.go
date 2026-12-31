package a2a

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	ap2a2a "ap2.abcubed3.dev/a2a"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const (
	defaultMaxBodyBytes int64 = 1 << 20
	defaultMaxTasks     int   = 1024
	defaultTaskTTL            = 1 * time.Hour
)

// TaskRecord captures an A2A [Task] and its owning agent scope stored by a [TaskStore].
type TaskRecord struct {
	Task       Task
	Owner      string
	Operation  string
	ResourceID string
	UpdatedAt  time.Time
	ExpiresAt  time.Time
}

// TaskStore persists A2A tasks across requests for tasks/get and multi-replica
// deployments. When nil, the server operates in stateless mode and resolves
// checkout tasks deterministically via get_checkout.
type TaskStore interface {
	Put(ctx context.Context, rec TaskRecord, ttl time.Duration) error
	Get(ctx context.Context, taskID, owner string) (*TaskRecord, error)
}

// TaskStoreWritePolicy controls how [Server] handles non-unauthorized
// [TaskStore.Put] errors after the underlying commerce operation has already
// committed in [*transport.EnvelopeEngine].
type TaskStoreWritePolicy int

const (
	// TaskStoreWriteStrict (default) fails closed on all [TaskStore.Put] errors,
	// returning a wrapped error to the caller so RPCs never succeed with stale
	// task-store state.
	TaskStoreWriteStrict TaskStoreWritePolicy = iota

	// TaskStoreWriteBestEffort is an opt-in policy for high-availability
	// deployments where returning the committed task is preferred over risking
	// duplicate client retries during transient task-store outages.
	//
	// Security errors ([transport.ErrUnauthorized]) still fail closed and abort
	// the RPC. Non-unauthorized [TaskStore.Put] errors emit a warning via
	// telemetry and invoke any configured [TaskStoreErrorObserver] before
	// returning the task.
	//
	// WARNING: Enabling TaskStoreWriteBestEffort risks stale or missing
	// tasks/get responses during task-store outages because the committed state
	// was not persisted.
	TaskStoreWriteBestEffort
)

// TaskStoreErrorObserver observes non-unauthorized [TaskStore.Put] failures
// suppressed under [TaskStoreWriteBestEffort].
type TaskStoreErrorObserver func(ctx context.Context, rec TaskRecord, err error)

// ServerOption configures an inbound UCP A2A HTTP JSON-RPC server.
type ServerOption func(*serverConfig)

type serverConfig struct {
	serverCfg              transport.HTTPServerConfig
	wrapperOpts            []transport.WrapperOption
	extensionURI           string
	requireExtensionHeader bool
	agentCard              *AgentCard
	cardProfile            *schema.Profile
	cardOpts               *AgentCardOptions
	supportedOps           map[string]bool
	taskStore              TaskStore
	taskTTL                time.Duration
	taskStoreWritePolicy   TaskStoreWritePolicy
	taskStoreErrFn         TaskStoreErrorObserver
}

// WithBasePath mounts the A2A JSON-RPC endpoint under prefix (for example, "/a2a")
// without requiring http.StripPrefix so RFC 9421 request signatures verify against
// the original request path.
func WithBasePath(prefix string) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetBasePath(prefix)
	}
}

// WithWrapperOptions forwards [transport.WrapperOption] values when constructing
// a [transport.ServiceWrapper] via [NewHandler] or [NewHandlerFromHandlers].
func WithWrapperOptions(opts ...transport.WrapperOption) ServerOption {
	return func(c *serverConfig) { c.wrapperOpts = append(c.wrapperOpts, opts...) }
}

// WithVerifySignatures enforces RFC 9421 + Content-Digest verification on inbound
// A2A JSON-RPC requests.
func WithVerifySignatures(opts signing.VerifyOptions) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetVerifySignatures(opts)
	}
}

// WithRequireSignatures enables RFC 9421 verification against the resolved
// UCP-Agent profile's keys when true, or disables signature enforcement when
// false.
func WithRequireSignatures(required bool) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetRequireSignatures(required)
	}
}

// WithSignResponses signs outbound A2A JSON HTTP responses with RFC 9421
// ecdsa-p256-sha256 headers and Content-Digest while passing text/event-stream
// SSE responses through unsigned.
func WithSignResponses(opts signing.SignOptions) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetSignResponses(opts)
	}
}

// WithMaxBodyBytes caps inbound A2A JSON-RPC request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetMaxBodyBytes(n)
	}
}

// WithServerExtensionURI overrides the UCP A2A extension URI echoed on responses
// and embedded in outbound UCP DataParts (defaults to [DefaultExtensionURI]).
func WithServerExtensionURI(uri string) ServerOption {
	return func(c *serverConfig) { c.extensionURI = strings.TrimSpace(uri) }
}

// WithRequireExtensionHeader enforces that inbound A2A JSON-RPC requests
// advertise the active UCP extension URI in the X-A2A-Extensions HTTP header.
func WithRequireExtensionHeader(required bool) ServerOption {
	return func(c *serverConfig) { c.requireExtensionHeader = required }
}

// WithAgentCard enables serving GET/HEAD /.well-known/agent-card.json with card.
func WithAgentCard(card *AgentCard) ServerOption {
	return func(c *serverConfig) { c.agentCard = card.Clone() }
}

// WithAgentCardProfile builds and serves GET/HEAD /.well-known/agent-card.json
// from profile and opts (automatically inheriting SupportedOperations from the
// underlying ServiceWrapper when opts.SupportedOperations is nil).
func WithAgentCardProfile(profile *schema.Profile, opts AgentCardOptions) ServerOption {
	return func(c *serverConfig) {
		c.cardProfile = profile
		cp := opts
		c.cardOpts = &cp
	}
}

// WithSupportedOperations restricts accepted UCP operations on the A2A server
// to the keys mapped to true in ops.
func WithSupportedOperations(ops map[string]bool) ServerOption {
	return func(c *serverConfig) {
		if ops == nil {
			c.supportedOps = nil
			return
		}
		c.supportedOps = maps.Clone(ops)
	}
}

// WithTaskStore injects a pluggable [TaskStore] for persisting A2A tasks across
// tasks/get lookups. When nil (default), the server runs statelessly and resolves
// checkout tasks deterministically via get_checkout.
func WithTaskStore(store TaskStore) ServerOption {
	return func(c *serverConfig) { c.taskStore = store }
}

// WithTaskTTL sets the retention TTL passed to [TaskStore.Put] (default 1h).
func WithTaskTTL(ttl time.Duration) ServerOption {
	return func(c *serverConfig) {
		if ttl > 0 {
			c.taskTTL = ttl
		}
	}
}

// WithTaskStoreWritePolicy configures how [Server] handles non-unauthorized
// [TaskStore.Put] errors in [Server.SendMessage] and [Server.CancelTask] after
// the underlying commerce operation has committed. The default policy is
// [TaskStoreWriteStrict].
//
// [TaskStoreWriteBestEffort] is opt-in only and risks stale or missing
// tasks/get responses during task-store outages. Security errors
// ([transport.ErrUnauthorized]) always fail closed regardless of policy. When
// onErr is non-nil in [TaskStoreWriteBestEffort] mode, it is invoked for each
// suppressed non-unauthorized persistence failure in addition to telemetry
// warning emission.
func WithTaskStoreWritePolicy(policy TaskStoreWritePolicy, onErr TaskStoreErrorObserver) ServerOption {
	return func(c *serverConfig) {
		c.taskStoreWritePolicy = policy
		c.taskStoreErrFn = onErr
	}
}

// WithTokenVerifier configures an [identity.TokenVerifier] for inbound Bearer
// access token authentication on the underlying [transport.ServiceWrapper].
func WithTokenVerifier(v identity.TokenVerifier) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithTokenVerifier(v))
	}
}

// WithRequireLinkedIdentity enforces OAuth 2.0 Bearer authentication on inbound
// A2A operations (all operations when ops is empty, or the listed ops).
func WithRequireLinkedIdentity(ops ...string) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithRequireLinkedIdentity(ops...))
	}
}

// WithServerLogger enables structured [log/slog] diagnostics on the underlying
// [transport.ServiceWrapper] via [telemetry.SlogHook].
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

// Server serves UCP 2026-08-25 commerce operations over A2A JSON-RPC 2.0
// backed by a [*transport.EnvelopeEngine] and optional /.well-known/agent-card.json.
type Server struct {
	engine                 *transport.EnvelopeEngine
	supportedOps           map[string]bool
	serverCfg              transport.HTTPServerConfig
	maxBodyBytes           int64
	extensionURI           string
	requireExtensionHeader bool
	agentCard              *AgentCard
	agentCardHandler       http.Handler
	taskStore              TaskStore
	taskTTL                time.Duration
	taskStoreWritePolicy   TaskStoreWritePolicy
	taskStoreErrFn         TaskStoreErrorObserver
	serveHandler           http.Handler
	configErr              error
}

// NewServer constructs an A2A JSON-RPC [http.Handler] wrapping engine directly.
// Supplying wrapper options (such as [WithTokenVerifier] or
// [WithRequireLinkedIdentity]) or an invalid [WithAgentCardProfile] fails
// closed on requests with HTTP 500 and [CodeInternalError]. Prefer [NewServerE]
// to catch configuration errors at startup.
func NewServer(engine *transport.EnvelopeEngine, opts ...ServerOption) http.Handler {
	return newServerFromOptions(engine, opts...)
}

// NewServerE constructs a [*Server] wrapping engine directly and returns any
// configuration error (such as invalid [WithAgentCardProfile], response signing
// setup, or disallowed wrapper options) immediately at startup.
func NewServerE(engine *transport.EnvelopeEngine, opts ...ServerOption) (*Server, error) {
	srv := newServerFromOptions(engine, opts...)
	if srv.configErr != nil {
		return nil, srv.configErr
	}
	return srv, nil
}

func newServerFromOptions(engine *transport.EnvelopeEngine, opts ...ServerOption) *Server {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	srv := newServer(engine, cfg)
	if len(cfg.wrapperOpts) > 0 {
		srv.configErr = errors.Join(
			srv.configErr,
			errors.New("a2a: wrapper options cannot be applied to an existing EnvelopeEngine; configure them on transport.NewEnvelopeEngine"),
		)
	}
	return srv
}

// NewHandler constructs a UCP 2026-08-25 A2A [http.Handler] backed by svc.
// Configuration errors fail closed on requests with HTTP 500 and
// [CodeInternalError]. Prefer [NewHandlerE] to catch configuration errors at
// startup.
func NewHandler(svc transport.MerchantService, opts ...ServerOption) http.Handler {
	return newHandlerFromOptions(svc, opts...)
}

// NewHandlerE constructs a UCP 2026-08-25 A2A [*Server] backed by svc and
// returns any configuration error immediately at startup.
func NewHandlerE(svc transport.MerchantService, opts ...ServerOption) (*Server, error) {
	srv := newHandlerFromOptions(svc, opts...)
	if srv.configErr != nil {
		return nil, srv.configErr
	}
	return srv, nil
}

func newHandlerFromOptions(svc transport.MerchantService, opts ...ServerOption) *Server {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wrapper := transport.NewServiceWrapper(svc, cfg.wrapperOpts...)
	return newHandlerFromWrapper(wrapper, cfg)
}

// NewHandlerFromHandlers constructs a UCP 2026-08-25 A2A [http.Handler] backed
// by capability-scoped handlers h, gating both Agent Card skills and inbound
// A2A dispatch strictly to implemented operations. Configuration errors fail
// closed on requests with HTTP 500 and [CodeInternalError]. Prefer
// [NewHandlerFromHandlersE] to catch configuration errors at startup.
func NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) http.Handler {
	return newHandlerFromHandlersOptions(h, opts...)
}

// NewHandlerFromHandlersE constructs a UCP 2026-08-25 A2A [*Server] backed by
// capability-scoped handlers h and returns any configuration error immediately
// at startup.
func NewHandlerFromHandlersE(h transport.Handlers, opts ...ServerOption) (*Server, error) {
	srv := newHandlerFromHandlersOptions(h, opts...)
	if srv.configErr != nil {
		return nil, srv.configErr
	}
	return srv, nil
}

func newHandlerFromHandlersOptions(h transport.Handlers, opts ...ServerOption) *Server {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wrapper := transport.NewServiceWrapperFromHandlers(h, cfg.wrapperOpts...)
	return newHandlerFromWrapper(wrapper, cfg)
}

// NewHandlerFromWrapper constructs a UCP 2026-08-25 A2A [http.Handler] sharing
// an existing [*transport.ServiceWrapper] (allowing REST, MCP, and A2A handlers
// to share AP2 session locks and idempotency state).
// Supplying wrapper options (such as [WithTokenVerifier] or
// [WithRequireLinkedIdentity]) or an invalid [WithAgentCardProfile] fails
// closed on requests with HTTP 500 and [CodeInternalError]. Prefer
// [NewHandlerFromWrapperE] to catch configuration errors at startup.
func NewHandlerFromWrapper(wrapper *transport.ServiceWrapper, opts ...ServerOption) http.Handler {
	return newHandlerFromWrapperOptions(wrapper, opts...)
}

// NewHandlerFromWrapperE constructs a UCP 2026-08-25 A2A [*Server] sharing an
// existing [*transport.ServiceWrapper] and returns any configuration error
// immediately at startup.
func NewHandlerFromWrapperE(wrapper *transport.ServiceWrapper, opts ...ServerOption) (*Server, error) {
	srv := newHandlerFromWrapperOptions(wrapper, opts...)
	if srv.configErr != nil {
		return nil, srv.configErr
	}
	return srv, nil
}

func newHandlerFromWrapperOptions(wrapper *transport.ServiceWrapper, opts ...ServerOption) *Server {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	srv := newHandlerFromWrapper(wrapper, cfg)
	if len(cfg.wrapperOpts) > 0 {
		srv.configErr = errors.Join(
			srv.configErr,
			errors.New("a2a: wrapper options cannot be applied to an existing ServiceWrapper; configure them on transport.NewServiceWrapper"),
		)
	}
	return srv
}

func newHandlerFromWrapper(wrapper *transport.ServiceWrapper, cfg serverConfig) *Server {
	var engine *transport.EnvelopeEngine
	if wrapper != nil {
		engine = wrapper.Engine()
		if cfg.supportedOps == nil {
			cfg.supportedOps = wrapper.SupportedOperations()
		}
	}
	return newServer(engine, cfg)
}

func newServer(engine *transport.EnvelopeEngine, cfg serverConfig) *Server {
	maxBodyBytes := cfg.serverCfg.EffectiveMaxBodyBytes()
	cfg.serverCfg.MaxBodyBytes = maxBodyBytes
	if cfg.taskTTL <= 0 {
		cfg.taskTTL = defaultTaskTTL
	}
	extURI := cmp.Or(strings.TrimSpace(cfg.extensionURI), DefaultExtensionURI)

	var cardErr error
	card := cfg.agentCard
	if card == nil && cfg.cardOpts != nil {
		cardOpts := *cfg.cardOpts
		if cardOpts.SupportedOperations == nil && cfg.supportedOps != nil {
			cardOpts.SupportedOperations = cfg.supportedOps
		}
		if !cardOpts.AllowInsecureLoopback && engine != nil && engine.AllowInsecureLoopback() {
			cardOpts.AllowInsecureLoopback = true
		}
		if cardOpts.ExtensionURI == "" && cfg.extensionURI != "" {
			cardOpts.ExtensionURI = cfg.extensionURI
		}
		built, err := BuildAgentCard(cfg.cardProfile, cardOpts)
		if err != nil {
			cardErr = err
		} else {
			card = built
		}
	}

	var policyErr error
	if cfg.taskStoreWritePolicy != TaskStoreWriteStrict && cfg.taskStoreWritePolicy != TaskStoreWriteBestEffort {
		policyErr = fmt.Errorf("a2a: invalid TaskStoreWritePolicy %d", cfg.taskStoreWritePolicy)
	}

	var cardHandler http.Handler
	if card != nil {
		cardHandler = AgentCardHandler(card)
	}

	clock := time.Now
	if engine != nil {
		clock = engine.Clock()
	}
	respSignMW, respSignInitErr := cfg.serverCfg.ResponseSigningMiddleware(clock)

	s := &Server{
		engine:                 engine,
		supportedOps:           cfg.supportedOps,
		serverCfg:              cfg.serverCfg,
		maxBodyBytes:           maxBodyBytes,
		extensionURI:           extURI,
		requireExtensionHeader: cfg.requireExtensionHeader,
		agentCard:              card,
		agentCardHandler:       cardHandler,
		taskStore:              cfg.taskStore,
		taskTTL:                cfg.taskTTL,
		taskStoreWritePolicy:   cfg.taskStoreWritePolicy,
		taskStoreErrFn:         cfg.taskStoreErrFn,
		configErr:              errors.Join(cardErr, respSignInitErr, policyErr),
	}
	core := http.HandlerFunc(s.serveHTTP)
	if respSignMW != nil {
		s.serveHandler = respSignMW(core)
	} else {
		s.serveHandler = core
	}
	return s
}

// AgentCard returns a copy of the configured [AgentCard], or nil if disabled.
func (s *Server) AgentCard() *AgentCard {
	if s == nil {
		return nil
	}
	return s.agentCard.Clone()
}

// ExtensionURI returns the active UCP A2A extension URI configured on s.
func (s *Server) ExtensionURI() string {
	if s == nil {
		return DefaultExtensionURI
	}
	return s.extensionURI
}

// RequireExtensionHeader reports whether s requires inbound requests to
// advertise the active UCP extension URI in the X-A2A-Extensions header.
func (s *Server) RequireExtensionHeader() bool {
	if s == nil {
		return false
	}
	return s.requireExtensionHeader
}

// RequireSignatures reports whether s requires RFC 9421 request signature
// verification on inbound requests.
func (s *Server) RequireSignatures() bool {
	if s == nil {
		return false
	}
	return s.serverCfg.SignaturesRequired()
}

// MaxBodyBytes returns the configured inbound request body limit in bytes.
func (s *Server) MaxBodyBytes() int64 {
	if s == nil || s.maxBodyBytes <= 0 {
		return defaultMaxBodyBytes
	}
	return s.maxBodyBytes
}

// SupportedOperations returns a cloned copy of s's supported operation filter,
// or nil when all operations are allowed.
func (s *Server) SupportedOperations() map[string]bool {
	if s == nil || s.supportedOps == nil {
		return nil
	}
	return maps.Clone(s.supportedOps)
}

// Engine returns the underlying [*transport.EnvelopeEngine] configured on s.
func (s *Server) Engine() *transport.EnvelopeEngine {
	if s == nil {
		return nil
	}
	return s.engine
}

// VerifyHTTPRequest verifies r using s's RFC 9421 verification configuration
// and returns the verification result along with a context carrying any
// resolved verified agent profile.
func (s *Server) VerifyHTTPRequest(r *http.Request) (*signing.VerifyResult, context.Context, error) {
	if s == nil {
		return nil, r.Context(), fmt.Errorf("%w: nil A2A server", transport.ErrInvalidRequest)
	}
	if s.configErr != nil {
		return nil, r.Context(), s.configErr
	}
	return s.verifyRequest(r)
}

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	transport.RequestIDMiddleware(http.HandlerFunc(s.serveEntry)).ServeHTTP(w, r)
}

func (s *Server) serveEntry(w http.ResponseWriter, r *http.Request) {
	if s != nil && s.configErr != nil {
		writeRPCError(w, http.StatusInternalServerError, nil, CodeInternalError, "server misconfiguration", s.extensionURI)
		return
	}
	if s != nil && s.serveHandler != nil {
		s.serveHandler.ServeHTTP(w, r)
		return
	}
	s.serveHTTP(w, r)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	hook := s.telemetryHook()
	ctx := telemetry.ExtractHTTP(r.Context(), hook, r.Header)
	if ctx != r.Context() {
		r = r.WithContext(ctx)
	}

	if s.isAgentCardPath(r.URL.Path) {
		if s.agentCardHandler == nil {
			http.NotFound(w, r)
			return
		}
		s.agentCardHandler.ServeHTTP(w, r)
		return
	}

	if !s.isRPCPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.handlePost(w, r)
}

func (s *Server) isAgentCardPath(path string) bool {
	if path == WellKnownAgentCardPath {
		return true
	}
	if s.serverCfg.BasePath != "" && path == s.serverCfg.BasePath+WellKnownAgentCardPath {
		return true
	}
	return false
}

func (s *Server) isRPCPath(path string) bool {
	if s.serverCfg.BasePath == "" {
		return path == "/" || path == ""
	}
	return path == s.serverCfg.BasePath || path == s.serverCfg.BasePath+"/"
}

func (s *Server) telemetryHook() telemetry.Hook {
	if s == nil || s.engine == nil {
		return telemetry.Nop()
	}
	return s.engine.TelemetryHook()
}

func (s *Server) clock() func() time.Time {
	if s == nil || s.engine == nil {
		return time.Now
	}
	return s.engine.Clock()
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	var (
		verifyRes *signing.VerifyResult
		body      []byte
		err       error
	)
	if s.serverCfg.SignaturesRequired() {
		var nextCtx context.Context
		verifyRes, nextCtx, err = s.verifyRequest(r)
		if err != nil {
			writeRPCError(w, transport.HTTPStatusForError(err), nil, mapTransportErrorToRPCCode(err), err.Error(), s.extensionURI)
			return
		}
		if nextCtx != r.Context() {
			r = r.WithContext(nextCtx)
		}
		if verifyRes != nil {
			body = verifyRes.Body
		}
	} else {
		if r.Body == nil || r.Body == http.NoBody {
			writeRPCError(w, http.StatusBadRequest, nil, CodeInvalidRequest, "empty request body", s.extensionURI)
			return
		}
		body, err = transport.ReadLimitedWithHint(r.Body, s.maxBodyBytes, r.ContentLength)
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "failed to read body", s.extensionURI)
			return
		}
		verifyRes = transport.VerifyResultFromContext(r.Context())
	}

	if int64(len(body)) > s.maxBodyBytes {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, "request body exceeds limit", s.extensionURI)
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		writeRPCError(w, http.StatusBadRequest, nil, CodeInvalidRequest, "empty request body", s.extensionURI)
		return
	}

	var req RPCRequest
	if err := jsonv2.Unmarshal(body, &req, jsontext.AllowDuplicateNames(false), jsonv2.MatchCaseInsensitiveNames(false)); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "invalid JSON-RPC payload", s.extensionURI)
		return
	}
	req.ID = sanitizeRPCID(req.ID)
	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 envelope", s.extensionURI)
		return
	}

	if s.requireExtensionHeader && !headerHasExtension(r.Header, s.extensionURI) {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, fmt.Sprintf("%s: %s header must include %s", ErrMissingExtension.Error(), HeaderA2AExtensions, s.extensionURI), s.extensionURI)
		return
	}

	switch req.Method {
	case MethodMessageSend, MethodTasksSend:
		s.handleMessageSend(w, r, req, verifyRes)
	case MethodTasksGet:
		s.handleTasksGet(w, r, req, verifyRes)
	case MethodTasksCancel:
		s.handleTasksCancel(w, r, req, verifyRes)
	default:
		writeRPCError(w, http.StatusOK, req.ID, CodeMethodNotFound, fmt.Sprintf("method not found: %s", req.Method), s.extensionURI)
	}
}

// SendMessage executes an A2A message/send request against s's
// [*transport.EnvelopeEngine] without JSON-RPC framing. It returns the resulting
// [*Task], the X-A2A-Extensions response header value, and any error.
func (s *Server) SendMessage(ctx context.Context, headers http.Header, verifyRes *signing.VerifyResult, params SendMessageParams) (*Task, string, error) {
	if s == nil || s.engine == nil {
		return nil, s.ExtensionURI(), errors.New("A2A server has no configured EnvelopeEngine")
	}
	if s.configErr != nil {
		return nil, s.extensionURI, s.configErr
	}
	if s.requireExtensionHeader && !headerHasExtension(headers, s.extensionURI) {
		return nil, s.extensionURI, fmt.Errorf("%w: %s header must include %s", ErrMissingExtension, HeaderA2AExtensions, s.extensionURI)
	}
	hook := s.telemetryHook()
	if len(params.Metadata) > 0 {
		ctx = telemetry.ExtractMeta(ctx, hook, params.Metadata)
	}
	if len(params.Message.Metadata) > 0 {
		ctx = telemetry.ExtractMeta(ctx, hook, params.Message.Metadata)
	}

	if params.ID != "" && params.Message.TaskID == "" {
		params.Message.TaskID = params.ID
	}

	action, err := decodeInboundMessageAction(params.Message)
	if err != nil {
		return nil, s.extensionURI, err
	}

	if s.supportedOps != nil && !s.supportedOps[action.Operation] {
		return nil, s.extensionURI, fmt.Errorf("%w: operation %q is not supported by this A2A agent", transport.ErrUnsupportedCapability, action.Operation)
	}

	reqMeta, err := buildRequestMeta(headers, action)
	if err != nil {
		return nil, s.extensionURI, err
	}
	if reqMeta.RequestID == "" {
		reqMeta.RequestID = transport.RequestIDFromContext(ctx)
	}

	env := &transport.OperationEnvelope{
		Operation:  action.Operation,
		ResourceID: action.ResourceID,
		Meta:       reqMeta,
		RawRequest: action.RawPayload,
	}

	rawRes, err := s.engine.HandleEnvelope(ctx, env)
	if err != nil {
		return nil, s.extensionURI, err
	}

	task, ap2Attached, entityID, err := s.buildTaskFromResult(action.Operation, action.ResourceID, params.Message, rawRes)
	if err != nil {
		return nil, s.extensionURI, err
	}

	if s.engine != nil && s.engine.HasIdentityAuth() {
		if _, ok := identity.FromContext(ctx); !ok {
			authCtx, _, authErr := s.engine.VerifyLinkedIdentity(ctx, action.Operation, headers)
			if authErr != nil {
				return nil, s.extensionURI, authErr
			}
			ctx = authCtx
		}
	}
	owner := taskOwnerFromContext(ctx, headers, verifyRes)
	if s.taskStore != nil {
		now := s.clock()().UTC()
		if err := s.persistTask(ctx, TaskRecord{
			Task:       *task,
			Owner:      owner,
			Operation:  action.Operation,
			ResourceID: cmp.Or(entityID, action.ResourceID),
			UpdatedAt:  now,
			ExpiresAt:  now.Add(s.taskTTL),
		}); err != nil {
			return nil, s.extensionURI, err
		}
	}

	extHeader := s.extensionURI
	if ap2Attached {
		extHeader = extHeader + ", " + AP2ExtensionURI
	}
	return task, extHeader, nil
}

// GetTask retrieves an A2A task by ID from s's [TaskStore] or via the
// deterministic stateless get_checkout fallback. It returns the [*Task], the
// X-A2A-Extensions response header value, and any error.
func (s *Server) GetTask(ctx context.Context, headers http.Header, verifyRes *signing.VerifyResult, params TaskQueryParams) (*Task, string, error) {
	if s == nil {
		return nil, DefaultExtensionURI, fmt.Errorf("%w: nil A2A server", transport.ErrInvalidRequest)
	}
	if s.configErr != nil {
		return nil, s.extensionURI, s.configErr
	}
	if s.requireExtensionHeader && !headerHasExtension(headers, s.extensionURI) {
		return nil, s.extensionURI, fmt.Errorf("%w: %s header must include %s", ErrMissingExtension, HeaderA2AExtensions, s.extensionURI)
	}
	taskID := strings.TrimSpace(params.ID)
	if taskID == "" {
		return nil, s.extensionURI, fmt.Errorf("%w: task id is required", transport.ErrInvalidRequest)
	}
	var (
		parsedChkID string
		hasChkPref  bool
	)
	if strings.HasPrefix(taskID, checkoutTaskPrefix) {
		hasChkPref = true
		parsedChkID = strings.TrimPrefix(taskID, checkoutTaskPrefix)
		if err := transport.ValidateResourceID(parsedChkID); err != nil {
			return nil, s.extensionURI, fmt.Errorf("%w: invalid checkout task id: %w", transport.ErrInvalidRequest, err)
		}
	}
	var linked *identity.LinkedIdentity
	if s.engine != nil && s.engine.HasIdentityAuth() {
		checkOp := ""
		if hasChkPref {
			checkOp = transport.OpGetCheckout
		}
		authCtx, verifiedID, authErr := s.engine.VerifyLinkedIdentity(ctx, checkOp, headers)
		if authErr != nil {
			return nil, s.extensionURI, authErr
		}
		ctx = authCtx
		linked = verifiedID
	}
	owner := taskOwnerFromContext(ctx, headers, verifyRes)

	if s.taskStore != nil {
		rec, err := s.taskStore.Get(ctx, taskID, owner)
		if err == nil && rec != nil {
			if linked == nil && s.engine != nil && s.engine.IsIdentityRequired(rec.Operation) {
				return nil, s.extensionURI, fmt.Errorf("%w: missing bearer access token", identity.ErrInvalidToken)
			}
			task := rec.Task
			if params.HistoryLength > 0 && len(task.History) > params.HistoryLength {
				task.History = task.History[len(task.History)-params.HistoryLength:]
			}
			return &task, s.extensionURI, nil
		}
		if err != nil && !errors.Is(err, ErrTaskNotFound) && !errors.Is(err, transport.ErrNotFound) {
			return nil, s.extensionURI, err
		}
		// Fail closed: never fall through to an unowned stateless lookup when a
		// TaskStore is configured (prevents post-TTL/post-eviction owner bypass).
		return nil, s.extensionURI, fmt.Errorf("%w: task %q not found", ErrTaskNotFound, taskID)
	}

	// Stateless fallback: deterministically derive checkout ID from ucp-checkout-<id> task IDs
	// strictly when no TaskStore is configured.
	if hasChkPref && s.engine != nil && (s.supportedOps == nil || s.supportedOps[transport.OpGetCheckout]) {
		env := &transport.OperationEnvelope{
			Operation:  transport.OpGetCheckout,
			ResourceID: parsedChkID,
			Meta: transport.RequestMeta{
				Transport:          transport.TransportA2A,
				Operation:          transport.OpGetCheckout,
				ResourceID:         parsedChkID,
				AgentProfileHeader: headers.Get("UCP-Agent"),
				Headers:            headers,
			},
		}
		rawRes, err := s.engine.HandleEnvelope(ctx, env)
		if err != nil {
			if errors.Is(err, transport.ErrNotFound) {
				return nil, s.extensionURI, fmt.Errorf("%w: %w", ErrTaskNotFound, err)
			}
			return nil, s.extensionURI, err
		}
		task, ap2Attached, _, err := s.buildTaskFromResult(transport.OpGetCheckout, parsedChkID, Message{TaskID: taskID, ContextID: parsedChkID}, rawRes)
		if err != nil {
			return nil, s.extensionURI, err
		}
		extHeader := s.extensionURI
		if ap2Attached {
			extHeader = extHeader + ", " + AP2ExtensionURI
		}
		return task, extHeader, nil
	}

	return nil, s.extensionURI, fmt.Errorf("%w: task %q not found", ErrTaskNotFound, taskID)
}

// CancelTask cancels an A2A checkout task via s's [*transport.EnvelopeEngine]
// and updates s's [TaskStore] when configured. It returns the [*Task], the
// X-A2A-Extensions response header value, and any error.
func (s *Server) CancelTask(ctx context.Context, headers http.Header, verifyRes *signing.VerifyResult, params TaskQueryParams) (*Task, string, error) {
	if s == nil {
		return nil, DefaultExtensionURI, fmt.Errorf("%w: nil A2A server", transport.ErrInvalidRequest)
	}
	if s.configErr != nil {
		return nil, s.extensionURI, s.configErr
	}
	if s.requireExtensionHeader && !headerHasExtension(headers, s.extensionURI) {
		return nil, s.extensionURI, fmt.Errorf("%w: %s header must include %s", ErrMissingExtension, HeaderA2AExtensions, s.extensionURI)
	}
	taskID := strings.TrimSpace(params.ID)
	if taskID == "" {
		return nil, s.extensionURI, fmt.Errorf("%w: task id is required", transport.ErrInvalidRequest)
	}
	var (
		parsedChkID string
		hasChkPref  bool
	)
	if strings.HasPrefix(taskID, checkoutTaskPrefix) {
		hasChkPref = true
		parsedChkID = strings.TrimPrefix(taskID, checkoutTaskPrefix)
		if err := transport.ValidateResourceID(parsedChkID); err != nil {
			return nil, s.extensionURI, fmt.Errorf("%w: invalid checkout task id: %w", transport.ErrInvalidRequest, err)
		}
	}
	var linked *identity.LinkedIdentity
	if s.engine != nil && s.engine.HasIdentityAuth() {
		authCtx, verifiedID, authErr := s.engine.VerifyLinkedIdentity(ctx, transport.OpCancelCheckout, headers)
		if authErr != nil {
			return nil, s.extensionURI, authErr
		}
		ctx = authCtx
		linked = verifiedID
	}
	owner := taskOwnerFromContext(ctx, headers, verifyRes)

	var checkoutID string
	if s.taskStore != nil {
		rec, err := s.taskStore.Get(ctx, taskID, owner)
		if err != nil {
			if errors.Is(err, ErrTaskNotFound) || errors.Is(err, transport.ErrNotFound) {
				// Fail closed: never fall through to an unowned stateless cancel
				// when a TaskStore is configured.
				if hasChkPref {
					return nil, s.extensionURI, fmt.Errorf("%w: task %q not found", ErrTaskNotFound, taskID)
				}
				return nil, s.extensionURI, fmt.Errorf("%w: task %q cannot be canceled", ErrTaskNotCancelable, taskID)
			}
			return nil, s.extensionURI, err
		}
		if rec != nil && linked == nil && s.engine != nil && s.engine.IsIdentityRequired(rec.Operation) {
			return nil, s.extensionURI, fmt.Errorf("%w: missing bearer access token", identity.ErrInvalidToken)
		}
		if rec != nil && isCheckoutOp(rec.Operation) {
			checkoutID = rec.ResourceID
		}
	} else if hasChkPref {
		checkoutID = parsedChkID
	}
	if checkoutID != "" {
		if err := transport.ValidateResourceID(checkoutID); err != nil {
			return nil, s.extensionURI, fmt.Errorf("%w: invalid checkout id: %w", transport.ErrInvalidRequest, err)
		}
	}
	if checkoutID == "" || s.engine == nil || (s.supportedOps != nil && !s.supportedOps[transport.OpCancelCheckout]) {
		return nil, s.extensionURI, fmt.Errorf("%w: task %q cannot be canceled", ErrTaskNotCancelable, taskID)
	}

	env := &transport.OperationEnvelope{
		Operation:  transport.OpCancelCheckout,
		ResourceID: checkoutID,
		Meta: transport.RequestMeta{
			Transport:          transport.TransportA2A,
			Operation:          transport.OpCancelCheckout,
			ResourceID:         checkoutID,
			AgentProfileHeader: headers.Get("UCP-Agent"),
			IdempotencyKey:     headers.Get("Idempotency-Key"),
			Headers:            headers,
		},
	}
	rawRes, err := s.engine.HandleEnvelope(ctx, env)
	if err != nil {
		return nil, s.extensionURI, err
	}
	task, _, _, err := s.buildTaskFromResult(transport.OpCancelCheckout, checkoutID, Message{TaskID: taskID, ContextID: checkoutID}, rawRes)
	if err != nil {
		return nil, s.extensionURI, err
	}
	if s.taskStore != nil {
		now := s.clock()().UTC()
		if err := s.persistTask(ctx, TaskRecord{
			Task:       *task,
			Owner:      owner,
			Operation:  transport.OpCancelCheckout,
			ResourceID: checkoutID,
			UpdatedAt:  now,
			ExpiresAt:  now.Add(s.taskTTL),
		}); err != nil {
			return nil, s.extensionURI, err
		}
	}
	return task, s.extensionURI, nil
}

func (s *Server) persistTask(ctx context.Context, rec TaskRecord) error {
	if s.taskStore == nil {
		return nil
	}
	putErr := s.taskStore.Put(ctx, rec, s.taskTTL)
	if putErr == nil {
		return nil
	}
	// Security errors must always fail closed regardless of write policy.
	if errors.Is(putErr, transport.ErrUnauthorized) {
		return fmt.Errorf("a2a: persisting task %q: %w", rec.Task.ID, putErr)
	}
	if s.taskStoreWritePolicy == TaskStoreWriteBestEffort {
		telemetry.RecordTaskStoreWarning(ctx, s.telemetryHook(), telemetry.TaskStoreWarningEvent{
			Transport:  string(transport.TransportA2A),
			Operation:  rec.Operation,
			TaskID:     rec.Task.ID,
			ResourceID: rec.ResourceID,
			Err:        putErr,
		})
		if s.taskStoreErrFn != nil {
			s.taskStoreErrFn(ctx, rec, putErr)
		}
		return nil
	}
	return fmt.Errorf("a2a: persisting task %q: %w", rec.Task.ID, putErr)
}

func (s *Server) handleMessageSend(w http.ResponseWriter, r *http.Request, req RPCRequest, verifyRes *signing.VerifyResult) {
	if s.engine == nil {
		writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "A2A server has no configured EnvelopeEngine", s.extensionURI)
		return
	}
	var params SendMessageParams
	if len(bytes.TrimSpace(req.Params)) == 0 {
		writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, "missing params", s.extensionURI)
		return
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, fmt.Sprintf("invalid params: %v", err), s.extensionURI)
		return
	}
	task, extHeader, err := s.SendMessage(r.Context(), r.Header, verifyRes, params)
	if err != nil {
		writeRPCError(w, http.StatusOK, req.ID, mapTransportErrorToRPCCode(err), err.Error(), extHeader)
		return
	}
	writeRPCResult(w, req.ID, task, extHeader)
}

func (s *Server) handleTasksGet(w http.ResponseWriter, r *http.Request, req RPCRequest, verifyRes *signing.VerifyResult) {
	var params TaskQueryParams
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
		writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, "task id is required", s.extensionURI)
		return
	}
	task, extHeader, err := s.GetTask(r.Context(), r.Header, verifyRes, params)
	if err != nil {
		writeRPCError(w, http.StatusOK, req.ID, mapTransportErrorToRPCCode(err), err.Error(), extHeader)
		return
	}
	writeRPCResult(w, req.ID, task, extHeader)
}

func (s *Server) handleTasksCancel(w http.ResponseWriter, r *http.Request, req RPCRequest, verifyRes *signing.VerifyResult) {
	var params TaskQueryParams
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.ID) == "" {
		writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, "task id is required", s.extensionURI)
		return
	}
	task, extHeader, err := s.CancelTask(r.Context(), r.Header, verifyRes, params)
	if err != nil {
		writeRPCError(w, http.StatusOK, req.ID, mapTransportErrorToRPCCode(err), err.Error(), extHeader)
		return
	}
	writeRPCResult(w, req.ID, task, extHeader)
}

func (s *Server) buildTaskFromResult(op, resourceID string, inMsg Message, res *transport.RawCallResult) (*Task, bool, string, error) {
	nowStr := s.clock()().UTC().Format(time.RFC3339Nano)
	entityID, entityStatus := extractEntityMeta(res.RawBody)
	entityID = cmp.Or(entityID, resourceID)

	var taskID string
	if isCheckoutOp(op) && entityID != "" {
		taskID = taskIDForCheckout(entityID)
	} else {
		var err error
		taskID, err = randomTaskID()
		if err != nil {
			return nil, false, "", err
		}
	}
	contextID := cmp.Or(strings.TrimSpace(inMsg.ContextID), entityID, taskID)

	if res.Recoverable != nil {
		sanitizedMsg := transport.SanitizeMessage(res.Recoverable.Message)
		errPart, err := EncodeUCPDataPart(DataKeyError, res.RawBody, s.extensionURI)
		if err != nil {
			return nil, false, "", err
		}
		state := TaskStateInputRequired
		if strings.EqualFold(res.Recoverable.Severity, "fatal") {
			state = TaskStateFailed
		}
		return &Task{
			Kind:      EntityKindTask,
			ID:        taskID,
			ContextID: contextID,
			Status: TaskStatus{
				State:     state,
				Timestamp: nowStr,
				Message: &Message{
					Kind:      EntityKindMessage,
					Role:      RoleAgent,
					TaskID:    taskID,
					ContextID: contextID,
					Parts: []Part{
						{Kind: PartKindText, Text: sanitizedMsg},
						errPart,
					},
				},
			},
			Artifacts: []Artifact{
				{
					ArtifactID: taskID + "-error",
					Name:       DataKeyError,
					Parts:      []Part{errPart},
				},
			},
			Metadata: map[string]any{
				"ucp_operation":   op,
				"ucp_resource_id": entityID,
			},
		}, false, entityID, nil
	}

	_, respKey := DataKeyForOperation(op)
	dataPart, err := EncodeUCPDataPart(respKey, res.RawBody, s.extensionURI)
	if err != nil {
		return nil, false, "", err
	}
	parts := []Part{dataPart}

	ap2Attached := false
	if isCheckoutOp(op) || isOrderOp(op) {
		if block, ok, bErr := ap2bridge.ExtractAP2BlockFromJSON(res.RawBody); bErr == nil && ok && block != nil {
			if block.CheckoutReceipt != "" || block.PaymentReceipt != "" {
				receiptPart, rErr := EmbedAP2ReceiptBundle(ap2a2a.ReceiptBundle{
					CheckoutReceipt: block.CheckoutReceipt,
					PaymentReceipt:  block.PaymentReceipt,
				})
				if rErr != nil {
					return nil, false, "", rErr
				}
				parts = append(parts, receiptPart)
				ap2Attached = true
			}
		}
	}

	state := taskStateForStatus(op, entityStatus)
	return &Task{
		Kind:      EntityKindTask,
		ID:        taskID,
		ContextID: contextID,
		Status: TaskStatus{
			State:     state,
			Timestamp: nowStr,
		},
		Artifacts: []Artifact{
			{
				ArtifactID: taskID + "-result",
				Name:       respKey,
				Parts:      parts,
			},
		},
		Metadata: map[string]any{
			"ucp_operation":   op,
			"ucp_resource_id": entityID,
		},
	}, ap2Attached, entityID, nil
}

func (s *Server) verifyRequest(r *http.Request) (*signing.VerifyResult, context.Context, error) {
	ctx := r.Context()
	opts := s.serverCfg.ResolveVerifyOptions(r, s.clock())
	var profileResolver transport.InboundProfileResolver
	if s.engine != nil {
		profileResolver = s.engine
	}
	verified, err := transport.VerifyInboundHTTPRequestLazy(r, &opts, profileResolver, transport.TransportA2A, "", s.telemetryHook())
	if err != nil {
		return nil, ctx, err
	}
	var (
		res   *signing.VerifyResult
		keyID string
	)
	if verified != nil {
		res = verified.VerifyResult
		if res != nil {
			keyID = res.KeyID
			ctx = transport.ContextWithVerifyResult(ctx, res)
		}
		if verified.AgentURL != "" || verified.AgentProfile != nil {
			ctx = transport.ContextWithVerifiedAgent(ctx, verified.AgentURL, verified.AgentProfile, keyID, verified.RequestVer)
		}
	}
	return res, ctx, nil
}

func buildRequestMeta(headers http.Header, action *decodedActionRequest) (transport.RequestMeta, error) {
	var (
		metaProfile string
		metaVersion string
		metaIdem    string
	)
	if action.Meta != nil {
		metaIdem = strings.TrimSpace(action.Meta.IdempotencyKey)
		if action.Meta.UCPAgent != nil {
			metaProfile = strings.TrimSpace(action.Meta.UCPAgent.Profile)
			metaVersion = strings.TrimSpace(action.Meta.UCPAgent.Version)
		}
	}
	var hdrAgent, hdrIdem string
	if headers != nil {
		hdrAgent = headers.Get("UCP-Agent")
		hdrIdem = strings.TrimSpace(headers.Get("Idempotency-Key"))
	}
	if hdrIdem != "" && metaIdem != "" && hdrIdem != metaIdem {
		return transport.RequestMeta{}, fmt.Errorf("%w: conflicting Idempotency-Key header and a2a.ucp.meta.idempotency_key values", transport.ErrInvalidRequest)
	}
	return transport.RequestMeta{
		Transport:          transport.TransportA2A,
		Operation:          action.Operation,
		ResourceID:         action.ResourceID,
		AgentProfileHeader: hdrAgent,
		AgentProfileURL:    metaProfile,
		AgentVersion:       metaVersion,
		IdempotencyKey:     cmp.Or(metaIdem, hdrIdem),
		RawRequest:         action.RawPayload,
		Headers:            headers,
	}, nil
}

func taskStateForStatus(op, status string) TaskState {
	switch {
	case isCheckoutOp(op):
		return MapCheckoutStatusToTaskState(status)
	case op == transport.OpCancelCart || op == transport.OpCancelOrder || strings.EqualFold(status, "canceled"):
		return TaskStateCanceled
	default:
		return TaskStateCompleted
	}
}

func extractEntityMeta(raw json.RawMessage) (id, status string) {
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return "", ""
	}
	if rawID, ok := top["id"]; ok {
		_ = json.Unmarshal(rawID, &id)
		id = strings.TrimSpace(id)
	}
	if rawStatus, ok := top["status"]; ok {
		_ = json.Unmarshal(rawStatus, &status)
		status = strings.TrimSpace(status)
	}
	return id, status
}

func isCheckoutOp(op string) bool {
	switch op {
	case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout, transport.OpCompleteCheckout, transport.OpCancelCheckout:
		return true
	default:
		return false
	}
}

func isOrderOp(op string) bool {
	switch op {
	case transport.OpGetOrder, transport.OpUpdateOrder, transport.OpCancelOrder:
		return true
	default:
		return false
	}
}

func headerHasExtension(h http.Header, extURI string) bool {
	if h == nil || extURI == "" {
		return false
	}
	for _, val := range h.Values(HeaderA2AExtensions) {
		for item := range strings.SplitSeq(val, ",") {
			if strings.TrimSpace(item) == extURI {
				return true
			}
		}
	}
	return false
}

func taskOwner(r *http.Request, verifyRes *signing.VerifyResult) string {
	if r == nil {
		return taskOwnerFromContext(context.Background(), nil, verifyRes)
	}
	return taskOwnerFromContext(r.Context(), r.Header, verifyRes)
}

func taskOwnerFromContext(ctx context.Context, headers http.Header, verifyRes *signing.VerifyResult) string {
	var parts []string
	if verifyRes != nil {
		if verifyRes.KeyID != "" {
			parts = append(parts, "kid:"+verifyRes.KeyID)
		}
		var agent string
		if ctx != nil {
			if agentURL, _, _, _, ok := transport.VerifiedAgentFromContext(ctx); ok && agentURL != "" {
				agent = agentURL
			} else if headers != nil && slices.Contains(verifyRes.CoveredComponents, "ucp-agent") {
				agent = strings.TrimSpace(headers.Get("UCP-Agent"))
			}
		}
		if agent != "" {
			parts = append(parts, "agent:"+agent)
		}
	}
	if ctx != nil {
		if id, ok := identity.FromContext(ctx); ok && id != nil && id.Subject != "" {
			parts = append(parts, "sub:"+id.Issuer+"|"+id.Subject)
		}
	}
	return strings.Join(parts, "|")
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

func randomTaskID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("a2a: generating task ID: %w", err)
	}
	return "task_" + hex.EncodeToString(b[:]), nil
}

func mapTransportErrorToRPCCode(err error) int {
	if errors.Is(err, ErrTaskNotFound) {
		return CodeTaskNotFound
	}
	if errors.Is(err, ErrTaskNotCancelable) {
		return CodeTaskNotCancelable
	}
	if errors.Is(err, transport.ErrSessionLocked) ||
		errors.Is(err, negotiate.ErrAP2SessionLockViolation) ||
		errors.Is(err, transport.ErrAP2SessionStateUnknown) {
		return CodeAppSessionLock
	}
	if errors.Is(err, transport.ErrUnsupportedCapability) {
		return CodeUnsupportedOperation
	}
	switch transport.HTTPStatusForError(err) {
	case http.StatusNotFound:
		return CodeAppNotFound
	case http.StatusServiceUnavailable:
		return CodeAppCapacityExceeded
	case http.StatusConflict:
		return CodeAppConflict
	case http.StatusUnauthorized:
		return CodeAppUnauthorized
	case http.StatusForbidden:
		return CodeAppForbidden
	case http.StatusUnprocessableEntity:
		return CodeAppUnprocessable
	case http.StatusBadRequest:
		return CodeInvalidParams
	default:
		return CodeInternalError
	}
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any, extHeader string) {
	body, err := json.Marshal(RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      sanitizeRPCID(id),
		Result:  mustMarshalRawResult(result),
	})
	if err != nil {
		writeRPCError(w, http.StatusInternalServerError, id, CodeInternalError, "encoding task result", extHeader)
		return
	}
	if extHeader != "" {
		w.Header().Set(HeaderA2AExtensions, extHeader)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) // #nosec G705 -- JSON-RPC response with application/json and nosniff
}

func mustMarshalRawResult(v any) json.RawMessage {
	if raw, ok := v.(json.RawMessage); ok {
		return raw
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func writeRPCError(w http.ResponseWriter, statusCode int, id json.RawMessage, code int, message, extHeader string) {
	if extHeader != "" {
		w.Header().Set(HeaderA2AExtensions, extHeader)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      sanitizeRPCID(id),
		Error: &RPCError{
			Code:    code,
			Message: transport.SanitizeMessage(message),
		},
	})
}

type memoryTaskEntry struct {
	rec     TaskRecord
	lruElem *list.Element
}

type memoryTaskStore struct {
	mu          sync.Mutex
	maxTasks    int
	clock       func() time.Time
	tasks       map[string]*memoryTaskEntry
	checkoutLRU *list.List
	otherLRU    *list.List
}

// NewMemoryTaskStore constructs a bounded, concurrency-safe in-memory [TaskStore]
// with TTL expiry, owner enforcement, and LRU eviction.
func NewMemoryTaskStore(maxTasks int, clock func() time.Time) TaskStore {
	if maxTasks <= 0 {
		maxTasks = defaultMaxTasks
	}
	if clock == nil {
		clock = time.Now
	}
	return &memoryTaskStore{
		maxTasks:    maxTasks,
		clock:       clock,
		tasks:       make(map[string]*memoryTaskEntry),
		checkoutLRU: list.New(),
		otherLRU:    list.New(),
	}
}

func (s *memoryTaskStore) lruForOp(op string) *list.List {
	if isCheckoutOp(op) {
		return s.checkoutLRU
	}
	return s.otherLRU
}

func (s *memoryTaskStore) Put(ctx context.Context, rec TaskRecord, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.Task.ID == "" {
		return fmt.Errorf("%w: empty task ID", transport.ErrInvalidRequest)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	if ttl > 0 && rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = now.Add(ttl)
	}
	if ent, exists := s.tasks[rec.Task.ID]; exists {
		if ent.rec.Owner != "" && ent.rec.Owner != rec.Owner {
			return fmt.Errorf("%w: A2A task belongs to another agent", transport.ErrUnauthorized)
		}
		oldList := s.lruForOp(ent.rec.Operation)
		newList := s.lruForOp(rec.Operation)
		ent.rec = rec
		if oldList != newList {
			if ent.lruElem != nil {
				oldList.Remove(ent.lruElem)
			}
			ent.lruElem = newList.PushFront(ent)
		} else if ent.lruElem != nil {
			newList.MoveToFront(ent.lruElem)
		}
		return nil
	}
	if len(s.tasks) >= s.maxTasks {
		// Prefer evicting the oldest non-checkout task before active checkout tasks.
		victimList := s.otherLRU
		victim := victimList.Back()
		if victim == nil {
			victimList = s.checkoutLRU
			victim = victimList.Back()
		}
		if victim != nil {
			if evicted, ok := victim.Value.(*memoryTaskEntry); ok {
				delete(s.tasks, evicted.rec.Task.ID)
				evicted.lruElem = nil
			}
			victimList.Remove(victim)
		}
	}
	ent := &memoryTaskEntry{rec: rec}
	ent.lruElem = s.lruForOp(rec.Operation).PushFront(ent)
	s.tasks[rec.Task.ID] = ent
	return nil
}

func (s *memoryTaskStore) Get(ctx context.Context, taskID, owner string) (*TaskRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ent, ok := s.tasks[taskID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTaskNotFound, taskID)
	}
	now := s.clock()
	if !ent.rec.ExpiresAt.IsZero() && !now.Before(ent.rec.ExpiresAt) {
		delete(s.tasks, taskID)
		if ent.lruElem != nil {
			s.lruForOp(ent.rec.Operation).Remove(ent.lruElem)
			ent.lruElem = nil
		}
		return nil, fmt.Errorf("%w: expired task %s", ErrTaskNotFound, taskID)
	}
	if ent.rec.Owner != "" && ent.rec.Owner != owner {
		return nil, fmt.Errorf("%w: A2A task belongs to another agent", transport.ErrUnauthorized)
	}
	if ent.lruElem != nil {
		s.lruForOp(ent.rec.Operation).MoveToFront(ent.lruElem)
	}
	cp := ent.rec
	return &cp, nil
}
