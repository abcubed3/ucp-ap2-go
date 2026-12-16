package mcp

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	defaultMaxBodyBytes int64 = 1 << 20
	defaultMaxSessions  int   = 1024
)

// SessionRecord captures MCP Streamable HTTP session metadata persisted by a [SessionStore].
type SessionRecord struct {
	ID              string
	Owner           string
	ProtocolVersion string
	CreatedAt       time.Time
	ExpiresAt       time.Time
}

// SessionStore persists and validates MCP Streamable HTTP sessions across
// requests and server replicas.
type SessionStore interface {
	Create(ctx context.Context, rec SessionRecord, ttl time.Duration) error
	ValidateAndTouch(ctx context.Context, sessionID, owner string, ttl time.Duration) error
	Delete(ctx context.Context, sessionID, owner string) error
}

// ServerOption configures the UCP MCP Streamable HTTP [http.Handler] and [*sdkmcp.Server].
type ServerOption func(*serverConfig)

type serverConfig struct {
	wrapperOpts              []transport.WrapperOption
	verifyOpts               *signing.VerifyOptions
	requireSignatures        bool
	requireSession           bool
	requireSessionSet        bool
	maxBodyBytes             int64
	maxSessions              int
	sessionTimeout           time.Duration
	localhostProtection      bool
	omitDuplicateTextContent bool
	acceptLegacyMeta         bool
	sessionStore             SessionStore
}

// WithWrapperOptions forwards [transport.WrapperOption] values to the underlying
// [transport.ServiceWrapper].
func WithWrapperOptions(opts ...transport.WrapperOption) ServerOption {
	return func(c *serverConfig) { c.wrapperOpts = append(c.wrapperOpts, opts...) }
}

// WithVerifySignatures enforces RFC 9421 + Content-Digest verification on
// inbound MCP HTTP requests.
func WithVerifySignatures(opts signing.VerifyOptions) ServerOption {
	return func(c *serverConfig) {
		cp := opts
		c.verifyOpts = &cp
		c.requireSignatures = true
	}
}

// WithRequireSignatures enables RFC 9421 verification against the resolved
// UCP-Agent profile's keys when true.
func WithRequireSignatures(required bool) ServerOption {
	return func(c *serverConfig) { c.requireSignatures = required }
}

// WithRequireSession enforces that tools/list and tools/call include a valid
// Mcp-Session-Id obtained from initialize.
func WithRequireSession(required bool) ServerOption {
	return func(c *serverConfig) {
		c.requireSession = required
		c.requireSessionSet = true
	}
}

// WithMaxBodyBytes caps inbound MCP JSON-RPC request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithMaxSessions bounds the default in-memory Mcp-Session-Id LRU cache (default 1024).
func WithMaxSessions(n int) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxSessions = n
		}
	}
}

// WithSessionTimeout configures the idle timeout after which inactive MCP
// sessions expire (0 disables idle timeout).
func WithSessionTimeout(d time.Duration) ServerOption {
	return func(c *serverConfig) {
		if d >= 0 {
			c.sessionTimeout = d
		}
	}
}

// WithLocalhostProtection enables the MCP SDK's automatic localhost Host header
// DNS-rebinding check (disabled by default for reverse-proxied and test servers).
func WithLocalhostProtection(enabled bool) ServerOption {
	return func(c *serverConfig) { c.localhostProtection = enabled }
}

// WithOmitDuplicateTextContent omits the duplicated JSON string in Content
// when StructuredContent is returned on MCP tool calls.
func WithOmitDuplicateTextContent(omit bool) ServerOption {
	return func(c *serverConfig) { c.omitDuplicateTextContent = omit }
}

// WithAcceptLegacyMeta enables fallback extraction of legacy params._meta.ucp
// metadata during migration from pre-OpenRPC MCP clients (default false).
// Conflicting params.arguments.meta and params._meta.ucp values are always
// rejected.
func WithAcceptLegacyMeta(accept bool) ServerOption {
	return func(c *serverConfig) { c.acceptLegacyMeta = accept }
}

// WithSessionStore injects a pluggable [SessionStore] for multi-replica MCP
// session lifecycle management and enables session checking unless explicitly
// disabled via [WithRequireSession].
func WithSessionStore(store SessionStore) ServerOption {
	return func(c *serverConfig) {
		c.sessionStore = store
		if store != nil && !c.requireSessionSet {
			c.requireSession = true
		}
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
// MCP tool operations (all operations when ops is empty, or the listed ops).
func WithRequireLinkedIdentity(ops ...string) ServerOption {
	return func(c *serverConfig) {
		c.wrapperOpts = append(c.wrapperOpts, transport.WithRequireLinkedIdentity(ops...))
	}
}

// NewServer constructs an official [*sdkmcp.Server] pre-registered with the
// UCP 2026-08-25 commerce tools supported by wrapper.
func NewServer(wrapper *transport.ServiceWrapper) *sdkmcp.Server {
	return NewServerWithOptions(wrapper)
}

// NewServerWithOptions constructs an official [*sdkmcp.Server] configured with
// opts and registering only tools for wrapper.SupportedOperations().
func NewServerWithOptions(wrapper *transport.ServiceWrapper, opts ...ServerOption) *sdkmcp.Server {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	srv := sdkmcp.NewServer(defaultImplementation(), &sdkmcp.ServerOptions{
		Capabilities: &sdkmcp.ServerCapabilities{
			Tools: &sdkmcp.ToolCapabilities{ListChanged: false},
		},
		SupportedProtocolVersions: []string{ProtocolVersion},
	})

	if wrapper == nil {
		return srv
	}

	defs := ToolDefinitionsForOperations(wrapper.SupportedOperations(), wrapper.AP2Enabled())
	hook := wrapper.TelemetryHook()
	for _, def := range defs {
		toolName := def.Name
		srv.AddTool(&sdkmcp.Tool{
			Name:        def.Name,
			Description: def.Description,
			InputSchema: def.InputSchema,
		}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
			if req != nil && req.Params != nil && len(req.Params.Meta) > 0 {
				ctx = telemetry.ExtractMeta(ctx, hook, req.Params.Meta)
			}
			strippedArgs, meta, err := buildToolRequestMeta(req, cfg.acceptLegacyMeta)
			if err != nil {
				return nil, &jsonrpc.Error{
					Code:    int64(mapTransportErrorToRPCCode(err)),
					Message: transport.SanitizeMessage(err.Error()),
				}
			}
			rawResult, err := dispatchTool(ctx, wrapper, meta, toolName, strippedArgs)
			if err != nil {
				return nil, &jsonrpc.Error{
					Code:    int64(mapTransportErrorToRPCCode(err)),
					Message: transport.SanitizeMessage(err.Error()),
				}
			}
			if cfg.omitDuplicateTextContent {
				return &sdkmcp.CallToolResult{
					StructuredContent: json.RawMessage(rawResult),
				}, nil
			}
			return &sdkmcp.CallToolResult{
				Content: []sdkmcp.Content{
					&sdkmcp.TextContent{Text: string(rawResult)},
				},
				StructuredContent: json.RawMessage(rawResult),
			}, nil
		})
	}
	return srv
}

// NewHandler constructs a UCP 2026-08-25 MCP 2025-06-18 Streamable HTTP
// [http.Handler] backed by svc using github.com/modelcontextprotocol/go-sdk/mcp.
func NewHandler(svc transport.MerchantService, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wrapper := transport.NewServiceWrapper(svc, cfg.wrapperOpts...)
	return newHandler(wrapper, cfg, opts)
}

// NewHandlerFromHandlers constructs a UCP 2026-08-25 MCP Streamable HTTP
// [http.Handler] backed by capability-scoped handlers h, advertising only tools
// implemented in h.
func NewHandlerFromHandlers(h transport.Handlers, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	wrapper := transport.NewServiceWrapperFromHandlers(h, cfg.wrapperOpts...)
	return newHandler(wrapper, cfg, opts)
}

// NewHandlerFromWrapper constructs a UCP MCP Streamable HTTP [http.Handler]
// sharing an existing [*transport.ServiceWrapper].
func NewHandlerFromWrapper(wrapper *transport.ServiceWrapper, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return newHandler(wrapper, cfg, opts)
}

type mcpServer struct {
	wrapper           *transport.ServiceWrapper
	sdkServer         *sdkmcp.Server
	sdkHandler        http.Handler
	verifyOpts        *signing.VerifyOptions
	requireSignatures bool
	requireSession    bool
	maxBodyBytes      int64
	sessionTimeout    time.Duration
	sessionStore      SessionStore
}

func newHandler(wrapper *transport.ServiceWrapper, cfg serverConfig, opts []ServerOption) http.Handler {
	if cfg.maxBodyBytes <= 0 {
		cfg.maxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.maxSessions <= 0 {
		cfg.maxSessions = defaultMaxSessions
	}
	if cfg.sessionStore != nil && !cfg.requireSessionSet {
		cfg.requireSession = true
	}
	store := cfg.sessionStore
	if store == nil {
		store = newMemorySessionStore(cfg.maxSessions, wrapper.Clock())
	}

	sdkServer := NewServerWithOptions(wrapper, opts...)
	sdkHandler := sdkmcp.NewStreamableHTTPHandler(
		func(*http.Request) *sdkmcp.Server { return sdkServer },
		&sdkmcp.StreamableHTTPOptions{
			Stateless:                  true,
			JSONResponse:               true,
			DisableLocalhostProtection: !cfg.localhostProtection,
			MaxRequestBodyBytes:        cfg.maxBodyBytes,
		},
	)
	return &mcpServer{
		wrapper:           wrapper,
		sdkServer:         sdkServer,
		sdkHandler:        sdkHandler,
		verifyOpts:        cfg.verifyOpts,
		requireSignatures: cfg.requireSignatures,
		requireSession:    cfg.requireSession,
		maxBodyBytes:      cfg.maxBodyBytes,
		sessionTimeout:    cfg.sessionTimeout,
		sessionStore:      store,
	}
}

func (s *mcpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := telemetry.ExtractHTTP(r.Context(), s.wrapper.TelemetryHook(), r.Header)
	if ctx != r.Context() {
		r = r.WithContext(ctx)
	}
	switch r.Method {
	case http.MethodDelete:
		s.handleDelete(w, r)
	case http.MethodPost:
		s.handlePost(w, r)
	case http.MethodGet:
		s.handleGet(w, r)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *mcpServer) handleGet(w http.ResponseWriter, r *http.Request) {
	var owner string
	if s.requireSignatures || s.verifyOpts != nil {
		verifyRes, nextCtx, err := s.verifyRequest(r, false)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		if nextCtx != r.Context() {
			r = r.WithContext(nextCtx)
		}
		owner = sessionOwner(r, verifyRes)
	}
	if s.requireSession {
		sid := r.Header.Get(HeaderSessionID)
		if err := s.validateSession(r.Context(), sid, owner); err != nil {
			transport.WriteJSONError(w, err)
			return
		}
	}
	cloned := cloneRequestWithoutSessionHeader(r, nil)
	s.sdkHandler.ServeHTTP(w, cloned)
}

func (s *mcpServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	var owner string
	if s.requireSignatures || s.verifyOpts != nil {
		verifyRes, nextCtx, err := s.verifyRequest(r, false)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		if nextCtx != r.Context() {
			r = r.WithContext(nextCtx)
		}
		owner = sessionOwner(r, verifyRes)
	}
	if !s.requireSession {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	sid := r.Header.Get(HeaderSessionID)
	if sid == "" {
		telemetry.RecordMCPSession(r.Context(), s.wrapper.TelemetryHook(), telemetry.MCPSessionEvent{
			Event:      "delete_rejected",
			ReasonCode: "missing_session_id",
			Err:        transport.ErrInvalidRequest,
		})
		http.Error(w, "missing Mcp-Session-Id", http.StatusBadRequest)
		return
	}
	err := s.sessionStore.Delete(r.Context(), sid, owner)
	if err != nil {
		reason := "session_delete_error"
		if errors.Is(err, transport.ErrNotFound) {
			reason = "session_not_found"
		} else if errors.Is(err, transport.ErrUnauthorized) {
			reason = "session_owner_mismatch"
		}
		telemetry.RecordMCPSession(r.Context(), s.wrapper.TelemetryHook(), telemetry.MCPSessionEvent{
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
	telemetry.RecordMCPSession(r.Context(), s.wrapper.TelemetryHook(), telemetry.MCPSessionEvent{
		Event:     "deleted",
		SessionID: sid,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *mcpServer) handlePost(w http.ResponseWriter, r *http.Request) {
	var (
		verifyRes *signing.VerifyResult
		owner     string
		body      []byte
		err       error
	)
	if s.requireSignatures || s.verifyOpts != nil {
		var nextCtx context.Context
		verifyRes, nextCtx, err = s.verifyRequest(r, true)
		if err != nil {
			reqID := peekRequestID(r, s.maxBodyBytes)
			writeRPCError(w, transport.HTTPStatusForError(err), reqID, mapTransportErrorToRPCCode(err), err.Error())
			return
		}
		if nextCtx != r.Context() {
			r = r.WithContext(nextCtx)
		}
		owner = sessionOwner(r, verifyRes)
		if verifyRes != nil {
			body = verifyRes.Body
		}
	} else {
		if r.Body == nil || r.Body == http.NoBody {
			writeRPCError(w, http.StatusBadRequest, nil, CodeInvalidRequest, "empty request body")
			return
		}
		body, err = io.ReadAll(io.LimitReader(r.Body, s.maxBodyBytes+1))
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "failed to read body")
			return
		}
	}

	if int64(len(body)) > s.maxBodyBytes {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, "request body exceeds limit")
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		writeRPCError(w, http.StatusBadRequest, nil, CodeInvalidRequest, "empty request body")
		return
	}

	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "invalid JSON-RPC payload")
		return
	}
	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 envelope")
		return
	}

	cloned := cloneRequestWithoutSessionHeader(r, body)

	if !s.requireSession {
		s.sdkHandler.ServeHTTP(w, cloned)
		return
	}

	if req.Method == MethodInitialize {
		mw := &sessionMintWriter{
			ResponseWriter: w,
			mint: func() (string, error) {
				sid, mErr := randomSessionID()
				if mErr != nil {
					return "", mErr
				}
				now := s.wrapper.Clock()()
				var exp time.Time
				if s.sessionTimeout > 0 {
					exp = now.Add(s.sessionTimeout)
				}
				rec := SessionRecord{
					ID:              sid,
					Owner:           owner,
					ProtocolVersion: ProtocolVersion,
					CreatedAt:       now,
					ExpiresAt:       exp,
				}
				if cErr := s.sessionStore.Create(r.Context(), rec, s.sessionTimeout); cErr != nil {
					return "", cErr
				}
				telemetry.RecordMCPSession(r.Context(), s.wrapper.TelemetryHook(), telemetry.MCPSessionEvent{
					Event:     "created",
					SessionID: sid,
				})
				return sid, nil
			},
		}
		s.sdkHandler.ServeHTTP(mw, cloned)
		return
	}

	sid := r.Header.Get(HeaderSessionID)
	if err := s.validateSession(r.Context(), sid, owner); err != nil {
		switch {
		case errors.Is(err, transport.ErrNotFound):
			writeRPCError(w, http.StatusNotFound, req.ID, CodeAppNotFound, err.Error())
		case errors.Is(err, transport.ErrUnauthorized):
			writeRPCError(w, http.StatusUnauthorized, req.ID, CodeAppUnauthorized, err.Error())
		default:
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, err.Error())
		}
		return
	}

	s.sdkHandler.ServeHTTP(w, cloned)
}

func (s *mcpServer) verifyRequest(r *http.Request, requireDigest bool) (*signing.VerifyResult, context.Context, error) {
	ctx := r.Context()
	opts := signing.VerifyOptions{
		RequireContentDigest: requireDigest,
		MaxBodyBytes:         s.maxBodyBytes,
		Clock:                s.wrapper.Clock(),
	}
	if s.verifyOpts != nil {
		opts = *s.verifyOpts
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
			Transport:          transport.TransportMCP,
			AgentProfileHeader: r.Header.Get("UCP-Agent"),
			Headers:            r.Header,
		}
		agentURL, agentProf, reqVer, err = s.wrapper.ResolveAgentProfileWithVersion(ctx, meta)
		if err != nil {
			telemetry.RecordSignatureReject(ctx, s.wrapper.TelemetryHook(), telemetry.SignatureRejectEvent{
				Transport:  string(transport.TransportMCP),
				ReasonCode: signing.ErrorCode(err),
				Err:        err,
			})
			return nil, ctx, err
		}
	}
	res, err := transport.VerifyInboundHTTPRequestWithTelemetry(r, &opts, agentProf, transport.TransportMCP, "", s.wrapper.TelemetryHook())
	if err != nil {
		return nil, ctx, err
	}
	var keyID string
	if res != nil {
		keyID = res.KeyID
	}
	if agentURL != "" || agentProf != nil {
		ctx = transport.ContextWithVerifiedAgent(ctx, agentURL, agentProf, keyID, reqVer)
	}
	return res, ctx, nil
}

func (s *mcpServer) validateSession(ctx context.Context, sid, owner string) error {
	if sid == "" {
		if s.requireSession {
			telemetry.RecordMCPSession(ctx, s.wrapper.TelemetryHook(), telemetry.MCPSessionEvent{
				Event:      "rejected",
				ReasonCode: "missing_session_id",
				Err:        transport.ErrInvalidRequest,
			})
			return fmt.Errorf("%w: missing %s header", transport.ErrInvalidRequest, HeaderSessionID)
		}
		return nil
	}
	err := s.sessionStore.ValidateAndTouch(ctx, sid, owner, s.sessionTimeout)
	if err != nil {
		reason := "session_error"
		if errors.Is(err, transport.ErrNotFound) {
			reason = "session_not_found"
		} else if errors.Is(err, transport.ErrUnauthorized) {
			reason = "session_owner_mismatch"
		}
		telemetry.RecordMCPSession(ctx, s.wrapper.TelemetryHook(), telemetry.MCPSessionEvent{
			Event:      "rejected",
			SessionID:  sid,
			ReasonCode: reason,
			Err:        err,
		})
		return err
	}
	return nil
}

func cloneRequestWithoutSessionHeader(r *http.Request, body []byte) *http.Request {
	cloned := r.Clone(r.Context())
	cloned.Header.Del(HeaderSessionID)
	if body != nil {
		cloned.Body = io.NopCloser(bytes.NewReader(body))
		cloned.ContentLength = int64(len(body))
	}
	return cloned
}

func peekRequestID(r *http.Request, maxBodyBytes int64) json.RawMessage {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxBodyBytes {
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil
	}
	return probe.ID
}

func sessionOwner(r *http.Request, verifyRes *signing.VerifyResult) string {
	if verifyRes == nil {
		return ""
	}
	var agent string
	if r != nil && slices.Contains(verifyRes.CoveredComponents, "ucp-agent") {
		agent = strings.TrimSpace(r.Header.Get("UCP-Agent"))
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

func randomSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("mcp: generating session ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

type sessionMintWriter struct {
	http.ResponseWriter
	mint       func() (string, error)
	minted     bool
	statusCode int
}

func (w *sessionMintWriter) ensureMinted(statusCode int) {
	if w.minted {
		return
	}
	w.minted = true
	if statusCode >= 200 && statusCode < 300 && w.mint != nil {
		if sid, err := w.mint(); err == nil && sid != "" {
			w.Header().Set(HeaderSessionID, sid)
		}
	}
}

func (w *sessionMintWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ensureMinted(statusCode)
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *sessionMintWriter) Write(p []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	w.ensureMinted(w.statusCode)
	return w.ResponseWriter.Write(p)
}

func (w *sessionMintWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

type memorySessionEntry struct {
	rec     SessionRecord
	lruElem *list.Element
}

type memorySessionStore struct {
	mu          sync.Mutex
	maxSessions int
	clock       func() time.Time
	sessions    map[string]*memorySessionEntry
	lru         *list.List
}

// NewMemorySessionStore constructs a bounded, concurrency-safe in-memory
// [SessionStore] with sliding idle timeouts, owner enforcement, and LRU eviction.
func NewMemorySessionStore(maxSessions int, clock func() time.Time) SessionStore {
	return newMemorySessionStore(maxSessions, clock)
}

func newMemorySessionStore(maxSessions int, clock func() time.Time) SessionStore {
	if maxSessions <= 0 {
		maxSessions = defaultMaxSessions
	}
	if clock == nil {
		clock = time.Now
	}
	return &memorySessionStore{
		maxSessions: maxSessions,
		clock:       clock,
		sessions:    make(map[string]*memorySessionEntry),
		lru:         list.New(),
	}
}

func (s *memorySessionStore) Create(ctx context.Context, rec SessionRecord, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.ID == "" {
		return fmt.Errorf("%w: empty MCP session ID", transport.ErrInvalidRequest)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if ttl > 0 && rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = now.Add(ttl)
	}

	if ent, exists := s.sessions[rec.ID]; exists {
		ent.rec = rec
		s.lru.MoveToFront(ent.lruElem)
		return nil
	}

	if s.lru.Len() >= s.maxSessions {
		if back := s.lru.Back(); back != nil {
			if evicted, ok := back.Value.(*memorySessionEntry); ok {
				delete(s.sessions, evicted.rec.ID)
			}
			s.lru.Remove(back)
		}
	}

	ent := &memorySessionEntry{rec: rec}
	ent.lruElem = s.lru.PushFront(ent)
	s.sessions[rec.ID] = ent
	return nil
}

func (s *memorySessionStore) ValidateAndTouch(ctx context.Context, sessionID, owner string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ent, ok := s.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: unknown MCP session", transport.ErrNotFound)
	}
	now := s.clock()
	if !ent.rec.ExpiresAt.IsZero() && !now.Before(ent.rec.ExpiresAt) {
		delete(s.sessions, sessionID)
		s.lru.Remove(ent.lruElem)
		return fmt.Errorf("%w: expired MCP session", transport.ErrNotFound)
	}
	if ent.rec.Owner != "" && ent.rec.Owner != owner {
		return fmt.Errorf("%w: MCP session belongs to another agent", transport.ErrUnauthorized)
	}
	if ttl > 0 {
		ent.rec.ExpiresAt = now.Add(ttl)
	}
	s.lru.MoveToFront(ent.lruElem)
	return nil
}

func (s *memorySessionStore) Delete(ctx context.Context, sessionID, owner string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ent, ok := s.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: unknown MCP session", transport.ErrNotFound)
	}
	now := s.clock()
	if !ent.rec.ExpiresAt.IsZero() && !now.Before(ent.rec.ExpiresAt) {
		delete(s.sessions, sessionID)
		s.lru.Remove(ent.lruElem)
		return fmt.Errorf("%w: expired MCP session", transport.ErrNotFound)
	}
	if ent.rec.Owner != "" && ent.rec.Owner != owner {
		return fmt.Errorf("%w: MCP session belongs to another agent", transport.ErrUnauthorized)
	}
	delete(s.sessions, sessionID)
	s.lru.Remove(ent.lruElem)
	return nil
}

func buildToolRequestMeta(req *sdkmcp.CallToolRequest, acceptLegacyMeta bool) (json.RawMessage, transport.RequestMeta, error) {
	if req == nil {
		return nil, transport.RequestMeta{Transport: transport.TransportMCP}, nil
	}
	var (
		rawArgs    json.RawMessage
		paramsMeta map[string]any
		headers    http.Header
	)
	if req.Extra != nil {
		headers = req.Extra.Header
	}
	if req.Params != nil {
		rawArgs = req.Params.Arguments
		paramsMeta = req.Params.Meta
	}
	return ResolveCallRequestMeta(rawArgs, paramsMeta, headers, acceptLegacyMeta)
}

func dispatchTool(ctx context.Context, wrapper *transport.ServiceWrapper, meta transport.RequestMeta, toolName string, rawArgs json.RawMessage) (json.RawMessage, error) {
	switch toolName {
	case ToolSearchCatalog:
		var req schema.CatalogSearchRequest
		if len(bytes.TrimSpace(rawArgs)) > 0 {
			if err := json.Unmarshal(rawArgs, &req); err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			}
		}
		res, err := wrapper.SearchCatalog(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolLookupCatalog:
		var req schema.CatalogLookupRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.LookupCatalog(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolGetProduct:
		var req schema.GetProductRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.GetProduct(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolLookupCatalogItem:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.LookupCatalogItem(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolSearchLocations:
		var req schema.LocationSearchRequest
		if len(bytes.TrimSpace(rawArgs)) > 0 {
			if err := json.Unmarshal(rawArgs, &req); err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			}
		}
		res, err := wrapper.SearchLocations(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolLookupLocation:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.LookupLocation(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolLookupLocations:
		var req schema.LocationLookupRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.LookupLocations(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolAsk:
		var req schema.AskRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.Ask(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolCreateCart:
		var req schema.CreateCartRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.CreateCart(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolGetCart:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.GetCart(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolUpdateCart:
		id, body, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		meta.RawRequest = body
		var req schema.UpdateCartRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.UpdateCart(ctx, meta, id, &req)
		return rawResultOrErr(res, err)
	case ToolCancelCart:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.CancelCart(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolCreateCheckout:
		var req schema.CreateCheckoutRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.CreateCheckout(ctx, meta, &req)
		return rawResultOrErr(res, err)
	case ToolGetCheckout:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.GetCheckout(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolUpdateCheckout:
		id, body, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		meta.RawRequest = body
		var req schema.UpdateCheckoutRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.UpdateCheckout(ctx, meta, id, &req)
		return rawResultOrErr(res, err)
	case ToolCompleteCheckout:
		id, body, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		meta.RawRequest = body
		var req schema.CompleteCheckoutRequest
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
			}
		}
		res, err := wrapper.CompleteCheckout(ctx, meta, id, &req)
		return rawResultOrErr(res, err)
	case ToolCancelCheckout:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.CancelCheckout(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolGetOrder:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.GetOrder(ctx, meta, id)
		return rawResultOrErr(res, err)
	case ToolUpdateOrder:
		id, body, err := splitIDAndOrderBody(rawArgs)
		if err != nil {
			return nil, err
		}
		meta.RawRequest = body
		var req schema.Order
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrInvalidRequest, err)
		}
		res, err := wrapper.UpdateOrder(ctx, meta, id, &req)
		return rawResultOrErr(res, err)
	case ToolCancelOrder:
		id, _, err := splitIDAndBody(rawArgs)
		if err != nil {
			return nil, err
		}
		res, err := wrapper.CancelOrder(ctx, meta, id)
		return rawResultOrErr(res, err)
	default:
		return nil, fmt.Errorf("%w: unknown MCP tool %q", transport.ErrInvalidRequest, toolName)
	}
}

func rawResultOrErr[T any](res *transport.CallResult[T], err error) (json.RawMessage, error) {
	if err != nil {
		return nil, err
	}
	return res.RawBody, nil
}

func splitIDAndBody(raw json.RawMessage) (string, []byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil, fmt.Errorf("%w: arguments object with id is required", transport.ErrInvalidRequest)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", nil, fmt.Errorf("%w: invalid arguments JSON: %w", transport.ErrInvalidRequest, err)
	}
	rawID, ok := obj["id"]
	if !ok {
		return "", nil, fmt.Errorf("%w: missing required \"id\" argument", transport.ErrInvalidRequest)
	}
	var id string
	if err := json.Unmarshal(rawID, &id); err != nil || id == "" {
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

func splitIDAndOrderBody(raw json.RawMessage) (string, []byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil, fmt.Errorf("%w: arguments object with id is required", transport.ErrInvalidRequest)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", nil, fmt.Errorf("%w: invalid arguments JSON: %w", transport.ErrInvalidRequest, err)
	}
	rawID, ok := obj["id"]
	if !ok {
		return "", nil, fmt.Errorf("%w: missing required \"id\" argument", transport.ErrInvalidRequest)
	}
	var id string
	if err := json.Unmarshal(rawID, &id); err != nil || id == "" {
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
		return CodeAppSessionLock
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
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return CodeInvalidParams
	default:
		return CodeInternalError
	}
}

func writeRPCError(w http.ResponseWriter, statusCode int, id json.RawMessage, code int, message string) {
	w.Header().Set(HeaderProtocolVersion, ProtocolVersion)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: transport.SanitizeMessage(message),
		},
	})
}
