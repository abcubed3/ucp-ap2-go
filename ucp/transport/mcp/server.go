package mcp

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

const defaultMaxSessions int = 1024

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
	serverCfg                transport.HTTPServerConfig
	wrapperOpts              []transport.WrapperOption
	requireSession           bool
	requireSessionSet        bool
	maxSessions              int
	sessionTimeout           time.Duration
	localhostProtection      bool
	omitDuplicateTextContent bool
	acceptLegacyMeta         bool
	sessionStore             SessionStore
}

// WithBasePath mounts the MCP Streamable HTTP endpoint under prefix (for
// example, "/mcp") without requiring http.StripPrefix so RFC 9421 request
// signatures verify against the original wire path.
func WithBasePath(prefix string) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetBasePath(prefix)
	}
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

// WithSignResponses signs outbound MCP JSON HTTP responses with RFC 9421
// ecdsa-p256-sha256 headers and Content-Digest while passing text/event-stream
// SSE responses through unsigned.
func WithSignResponses(opts signing.SignOptions) ServerOption {
	return func(c *serverConfig) {
		c.serverCfg.SetSignResponses(opts)
	}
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
		c.serverCfg.SetMaxBodyBytes(n)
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
//
// Supplying wrapper options (such as [WithWrapperOptions], [WithTokenVerifier],
// [WithRequireLinkedIdentity], [WithServerLogger], or [WithServerDebugLogging])
// fails closed because those options must be configured on the underlying
// [*transport.ServiceWrapper].
func NewHandlerFromWrapper(wrapper *transport.ServiceWrapper, opts ...ServerOption) http.Handler {
	var cfg serverConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if len(cfg.wrapperOpts) > 0 {
		return transport.RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeRPCError(w, http.StatusInternalServerError, nil, CodeInternalError, "server misconfiguration")
		}))
	}
	return newHandler(wrapper, cfg, opts)
}

type mcpServer struct {
	wrapper        *transport.ServiceWrapper
	sdkServer      *sdkmcp.Server
	sdkHandler     http.Handler
	serverCfg      transport.HTTPServerConfig
	requireSession bool
	maxBodyBytes   int64
	sessionTimeout time.Duration
	sessionStore   SessionStore
	serveHandler   http.Handler
	configErr      error
}

func newHandler(wrapper *transport.ServiceWrapper, cfg serverConfig, opts []ServerOption) http.Handler {
	maxBodyBytes := cfg.serverCfg.EffectiveMaxBodyBytes()
	cfg.serverCfg.MaxBodyBytes = maxBodyBytes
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
			MaxRequestBodyBytes:        maxBodyBytes,
		},
	)
	respSignMW, respSignInitErr := cfg.serverCfg.ResponseSigningMiddleware(wrapper.Clock())
	s := &mcpServer{
		wrapper:        wrapper,
		sdkServer:      sdkServer,
		sdkHandler:     sdkHandler,
		serverCfg:      cfg.serverCfg,
		requireSession: cfg.requireSession,
		maxBodyBytes:   maxBodyBytes,
		sessionTimeout: cfg.sessionTimeout,
		sessionStore:   store,
		configErr:      respSignInitErr,
	}
	core := http.HandlerFunc(s.serveCore)
	if respSignMW != nil {
		s.serveHandler = respSignMW(core)
	} else {
		s.serveHandler = core
	}
	return s
}

func (s *mcpServer) matchesBasePath(path string) bool {
	if s.serverCfg.BasePath == "" {
		return true
	}
	return path == s.serverCfg.BasePath || path == s.serverCfg.BasePath+"/"
}

func (s *mcpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	reqID := transport.ResolveOrGenerateRequestID(ctx, r.Header)
	if reqID != "" {
		w.Header().Set(transport.HeaderRequestID, reqID)
		ctx = transport.ContextWithRequestID(ctx, reqID)
	}
	ctx = telemetry.ExtractHTTP(ctx, s.wrapper.TelemetryHook(), r.Header)
	if ctx != r.Context() {
		r = r.WithContext(ctx)
	}
	if s.configErr != nil {
		writeRPCError(w, http.StatusInternalServerError, nil, CodeInternalError, "server misconfiguration")
		return
	}
	s.serveHandler.ServeHTTP(w, r)
}

func (s *mcpServer) serveCore(w http.ResponseWriter, r *http.Request) {
	if !s.matchesBasePath(r.URL.Path) {
		http.NotFound(w, r)
		return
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
	if s.serverCfg.SignaturesRequired() {
		verifyRes, nextCtx, err := s.verifyRequest(r)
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
	if s.serverCfg.SignaturesRequired() {
		verifyRes, nextCtx, err := s.verifyRequest(r)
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
	if s.serverCfg.SignaturesRequired() {
		var nextCtx context.Context
		verifyRes, nextCtx, err = s.verifyRequest(r)
		if err != nil {
			writeRPCError(w, transport.HTTPStatusForError(err), nil, mapTransportErrorToRPCCode(err), err.Error())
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
		body, err = transport.ReadLimitedWithHint(r.Body, s.maxBodyBytes, r.ContentLength)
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

	if err := rejectCaseFoldingDuplicateProtocolKeys(body, "jsonrpc", "id", "method", "params"); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, CodeInvalidRequest, err.Error())
		return
	}
	var req RPCRequest
	if err := unmarshalStrictJSON(body, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "invalid JSON-RPC payload")
		return
	}
	req.ID = sanitizeRPCID(req.ID)
	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 envelope")
		return
	}
	if req.Method == MethodToolsCall && len(bytes.TrimSpace(req.Params)) > 0 {
		if err := rejectCaseFoldingDuplicateProtocolKeys(req.Params, "name", "arguments", "_meta"); err != nil {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidParams, err.Error())
			return
		}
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

func (s *mcpServer) verifyRequest(r *http.Request) (*signing.VerifyResult, context.Context, error) {
	ctx := r.Context()
	opts := s.serverCfg.ResolveVerifyOptions(r, s.wrapper.Clock())
	verified, err := transport.VerifyInboundHTTPRequestLazy(r, &opts, s.wrapper, transport.TransportMCP, "", s.wrapper.TelemetryHook())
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
		}
		if verified.AgentURL != "" || verified.AgentProfile != nil {
			ctx = transport.ContextWithVerifiedAgent(ctx, verified.AgentURL, verified.AgentProfile, keyID, verified.RequestVer)
		}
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
		name := tok.String()
		lower := strings.ToLower(name)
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
	failed     bool
	statusCode int
}

func (w *sessionMintWriter) ensureMinted(statusCode int) {
	if w.minted {
		return
	}
	w.minted = true
	if statusCode >= 200 && statusCode < 300 && w.mint != nil {
		sid, err := w.mint()
		if err != nil || sid == "" {
			w.failed = true
			w.Header().Del(HeaderSessionID)
			writeRPCError(w.ResponseWriter, http.StatusServiceUnavailable, nil, CodeAppCapacityExceeded, "session creation failed")
			return
		}
		w.Header().Set(HeaderSessionID, sid)
	}
}

func (w *sessionMintWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ensureMinted(statusCode)
	if w.failed {
		return
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *sessionMintWriter) Write(p []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	w.ensureMinted(w.statusCode)
	if w.failed {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

func (w *sessionMintWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

const numSessionShards = 32

type memorySessionEntry struct {
	rec     SessionRecord
	lruElem *list.Element
}

type sessionShard struct {
	mu       sync.Mutex
	sessions map[string]*memorySessionEntry
	lru      *list.List
}

type memorySessionStore struct {
	shards      []sessionShard
	maxPerShard int
	maxPerOwner int
	clock       func() time.Time

	ownerMu     sync.Mutex
	ownerCounts map[string]int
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
	numShards := 1
	if maxSessions >= 64 {
		numShards = numSessionShards
	}
	maxPerShard := (maxSessions + numShards - 1) / numShards
	if maxPerShard < 1 {
		maxPerShard = 1
	}
	maxPerOwner := 0
	if maxSessions >= 16 {
		maxPerOwner = min(64, max(4, maxSessions/4))
	}
	s := &memorySessionStore{
		shards:      make([]sessionShard, numShards),
		maxPerShard: maxPerShard,
		maxPerOwner: maxPerOwner,
		clock:       clock,
		ownerCounts: make(map[string]int),
	}
	for i := range s.shards {
		s.shards[i].sessions = make(map[string]*memorySessionEntry)
		s.shards[i].lru = list.New()
	}
	return s
}

func (s *memorySessionStore) shardFor(sessionID string) *sessionShard {
	if len(s.shards) == 1 {
		return &s.shards[0]
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(sessionID))
	return &s.shards[h.Sum32()&(numSessionShards-1)]
}

func (s *memorySessionStore) decOwner(owner string) {
	if owner == "" {
		return
	}
	s.ownerMu.Lock()
	if c := s.ownerCounts[owner]; c <= 1 {
		delete(s.ownerCounts, owner)
	} else {
		s.ownerCounts[owner] = c - 1
	}
	s.ownerMu.Unlock()
}

func (s *memorySessionStore) incOwnerBounded(owner string) bool {
	if owner == "" || s.maxPerOwner <= 0 {
		return true
	}
	s.ownerMu.Lock()
	defer s.ownerMu.Unlock()
	if s.ownerCounts[owner] >= s.maxPerOwner {
		return false
	}
	s.ownerCounts[owner]++
	return true
}

func (s *memorySessionStore) Create(ctx context.Context, rec SessionRecord, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.ID == "" {
		return fmt.Errorf("%w: empty MCP session ID", transport.ErrInvalidRequest)
	}
	sh := s.shardFor(rec.ID)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	now := s.clock()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if ttl > 0 && rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = now.Add(ttl)
	}

	if ent, exists := sh.sessions[rec.ID]; exists {
		if ent.rec.ExpiresAt.IsZero() || now.Before(ent.rec.ExpiresAt) {
			return fmt.Errorf("%w: MCP session ID already exists", transport.ErrConflict)
		}
		delete(sh.sessions, rec.ID)
		sh.lru.Remove(ent.lruElem)
		s.decOwner(ent.rec.Owner)
	}

	if !s.incOwnerBounded(rec.Owner) {
		return fmt.Errorf("%w: per-owner MCP session limit reached", transport.ErrCapacityExceeded)
	}

	if sh.lru.Len() >= s.maxPerShard {
		if back := sh.lru.Back(); back != nil {
			if evicted, ok := back.Value.(*memorySessionEntry); ok {
				delete(sh.sessions, evicted.rec.ID)
				s.decOwner(evicted.rec.Owner)
			}
			sh.lru.Remove(back)
		}
	}

	ent := &memorySessionEntry{rec: rec}
	ent.lruElem = sh.lru.PushFront(ent)
	sh.sessions[rec.ID] = ent
	return nil
}

func (s *memorySessionStore) ValidateAndTouch(ctx context.Context, sessionID, owner string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sh := s.shardFor(sessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	ent, ok := sh.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: unknown MCP session", transport.ErrNotFound)
	}
	now := s.clock()
	if !ent.rec.ExpiresAt.IsZero() && !now.Before(ent.rec.ExpiresAt) {
		delete(sh.sessions, sessionID)
		sh.lru.Remove(ent.lruElem)
		s.decOwner(ent.rec.Owner)
		return fmt.Errorf("%w: expired MCP session", transport.ErrNotFound)
	}
	if ent.rec.Owner != "" && ent.rec.Owner != owner {
		return fmt.Errorf("%w: MCP session belongs to another agent", transport.ErrUnauthorized)
	}
	if ttl > 0 {
		ent.rec.ExpiresAt = now.Add(ttl)
	}
	if sh.lru.Front() != ent.lruElem {
		sh.lru.MoveToFront(ent.lruElem)
	}
	return nil
}

func (s *memorySessionStore) Delete(ctx context.Context, sessionID, owner string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sh := s.shardFor(sessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	ent, ok := sh.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: unknown MCP session", transport.ErrNotFound)
	}
	now := s.clock()
	if !ent.rec.ExpiresAt.IsZero() && !now.Before(ent.rec.ExpiresAt) {
		delete(sh.sessions, sessionID)
		sh.lru.Remove(ent.lruElem)
		s.decOwner(ent.rec.Owner)
		return fmt.Errorf("%w: expired MCP session", transport.ErrNotFound)
	}
	if ent.rec.Owner != "" && ent.rec.Owner != owner {
		return fmt.Errorf("%w: MCP session belongs to another agent", transport.ErrUnauthorized)
	}
	delete(sh.sessions, sessionID)
	sh.lru.Remove(ent.lruElem)
	s.decOwner(ent.rec.Owner)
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
	var (
		op    string
		resID string
		body  []byte
		err   error
	)
	switch toolName {
	case ToolSearchCatalog:
		op, body = transport.OpSearchCatalog, rawArgs
	case ToolLookupCatalog:
		op, body = transport.OpLookupCatalog, rawArgs
	case ToolGetProduct:
		op, body = transport.OpGetProduct, rawArgs
	case ToolLookupCatalogItem:
		op = transport.OpLookupCatalogItem
		resID, err = extractRequiredID(rawArgs)
	case ToolSearchLocations:
		op, body = transport.OpSearchLocations, rawArgs
	case ToolLookupLocation:
		op = transport.OpLookupLocation
		resID, err = extractRequiredID(rawArgs)
	case ToolLookupLocations:
		op, body = transport.OpLookupLocations, rawArgs
	case ToolAsk:
		op, body = transport.OpAsk, rawArgs
	case ToolCreateCart:
		op, body = transport.OpCreateCart, rawArgs
	case ToolGetCart:
		op = transport.OpGetCart
		resID, err = extractRequiredID(rawArgs)
	case ToolUpdateCart:
		op = transport.OpUpdateCart
		resID, body, err = splitIDAndBody(rawArgs)
	case ToolCancelCart:
		op = transport.OpCancelCart
		resID, err = extractRequiredID(rawArgs)
	case ToolCreateCheckout:
		op, body = transport.OpCreateCheckout, rawArgs
	case ToolGetCheckout:
		op = transport.OpGetCheckout
		resID, err = extractRequiredID(rawArgs)
	case ToolUpdateCheckout:
		op = transport.OpUpdateCheckout
		resID, body, err = splitIDAndBody(rawArgs)
	case ToolCompleteCheckout:
		op = transport.OpCompleteCheckout
		resID, body, err = splitIDAndBody(rawArgs)
	case ToolCancelCheckout:
		op = transport.OpCancelCheckout
		resID, err = extractRequiredID(rawArgs)
	case ToolGetOrder:
		op = transport.OpGetOrder
		resID, err = extractRequiredID(rawArgs)
	case ToolUpdateOrder:
		op = transport.OpUpdateOrder
		resID, body, err = splitIDAndOrderBody(rawArgs)
	case ToolCancelOrder:
		op = transport.OpCancelOrder
		resID, err = extractRequiredID(rawArgs)
	default:
		return nil, fmt.Errorf("%w: unknown MCP tool %q", transport.ErrInvalidRequest, toolName)
	}
	if err != nil {
		return nil, err
	}
	if resID != "" {
		if err := transport.ValidateResourceID(resID); err != nil {
			return nil, err
		}
	}
	meta.Operation = op
	meta.ResourceID = resID
	meta.RawRequest = body
	res, err := wrapper.HandleEnvelope(ctx, &transport.OperationEnvelope{
		Operation:  op,
		ResourceID: resID,
		Meta:       meta,
		RawRequest: body,
	})
	if err != nil {
		return nil, err
	}
	return res.RawBody, nil
}

func extractRequiredID(raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", fmt.Errorf("%w: arguments object with id is required", transport.ErrInvalidRequest)
	}
	if err := rejectCaseFoldingDuplicateProtocolKeys(raw, "id"); err != nil {
		return "", err
	}
	var obj struct {
		ID string `json:"id"`
	}
	if err := unmarshalStrictJSON(raw, &obj); err != nil {
		return "", fmt.Errorf("%w: invalid arguments JSON: %w", transport.ErrInvalidRequest, err)
	}
	if obj.ID == "" {
		return "", fmt.Errorf("%w: missing required \"id\" argument", transport.ErrInvalidRequest)
	}
	return obj.ID, nil
}

func splitIDAndBody(raw json.RawMessage) (string, []byte, error) {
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

func splitIDAndOrderBody(raw json.RawMessage) (string, []byte, error) {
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
