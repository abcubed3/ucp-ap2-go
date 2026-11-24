package mcp

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	defaultMaxBodyBytes int64 = 1 << 20
	defaultMaxSessions  int   = 1024
)

// ServerOption configures the UCP MCP Streamable HTTP [http.Handler].
type ServerOption func(*serverConfig)

type serverConfig struct {
	wrapperOpts         []transport.WrapperOption
	verifyOpts          *signing.VerifyOptions
	requireSignatures   bool
	requireSession      bool
	maxBodyBytes        int64
	maxSessions         int
	sessionTimeout      time.Duration
	localhostProtection bool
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
// UCP-Agent profile's signing_keys when true.
func WithRequireSignatures(required bool) ServerOption {
	return func(c *serverConfig) { c.requireSignatures = required }
}

// WithRequireSession enforces that tools/list and tools/call include a valid
// Mcp-Session-Id obtained from initialize.
func WithRequireSession(required bool) ServerOption {
	return func(c *serverConfig) { c.requireSession = required }
}

// WithMaxBodyBytes caps inbound MCP JSON-RPC request body sizes (default 1 MiB).
func WithMaxBodyBytes(n int64) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithMaxSessions bounds the active Mcp-Session-Id LRU cache (default 1024).
func WithMaxSessions(n int) ServerOption {
	return func(c *serverConfig) {
		if n > 0 {
			c.maxSessions = n
		}
	}
}

// WithSessionTimeout configures the idle timeout after which the underlying
// MCP SDK closes inactive Streamable HTTP sessions (0 disables idle timeout).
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

// NewServer constructs an official [*sdkmcp.Server] pre-registered with all 13
// UCP 2026-08-25 commerce tools backed by wrapper.
func NewServer(wrapper *transport.ServiceWrapper) *sdkmcp.Server {
	srv := sdkmcp.NewServer(defaultImplementation(), &sdkmcp.ServerOptions{
		Capabilities: &sdkmcp.ServerCapabilities{
			Tools: &sdkmcp.ToolCapabilities{ListChanged: false},
		},
		SupportedProtocolVersions: []string{ProtocolVersion},
	})
	for _, def := range ToolDefinitions() {
		toolName := def.Name
		srv.AddTool(&sdkmcp.Tool{
			Name:        def.Name,
			Description: def.Description,
			InputSchema: def.InputSchema,
		}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
			meta := buildToolRequestMeta(req)
			rawResult, err := dispatchTool(ctx, wrapper, meta, toolName, req.Params.Arguments)
			if err != nil {
				return nil, &jsonrpc.Error{
					Code:    int64(mapTransportErrorToRPCCode(err)),
					Message: transport.SanitizeMessage(err.Error()),
				}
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
	return newHandler(wrapper, cfg)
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
	return newHandler(wrapper, cfg)
}

type sessionEntry struct {
	id    string
	owner string
}

type mcpServer struct {
	wrapper           *transport.ServiceWrapper
	sdkServer         *sdkmcp.Server
	sdkHandler        http.Handler
	verifyOpts        *signing.VerifyOptions
	requireSignatures bool
	requireSession    bool
	maxBodyBytes      int64
	maxSessions       int

	mu         sync.Mutex
	sessionMap map[string]*list.Element
	sessionLRU *list.List
}

func newHandler(wrapper *transport.ServiceWrapper, cfg serverConfig) http.Handler {
	if cfg.maxBodyBytes <= 0 {
		cfg.maxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.maxSessions <= 0 {
		cfg.maxSessions = defaultMaxSessions
	}
	sdkServer := NewServer(wrapper)
	sdkHandler := sdkmcp.NewStreamableHTTPHandler(
		func(*http.Request) *sdkmcp.Server { return sdkServer },
		&sdkmcp.StreamableHTTPOptions{
			Stateless:                  !cfg.requireSession,
			JSONResponse:               true,
			SessionTimeout:             cfg.sessionTimeout,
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
		maxSessions:       cfg.maxSessions,
		sessionMap:        make(map[string]*list.Element),
		sessionLRU:        list.New(),
	}
}

func (s *mcpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		verifyRes, err := s.verifyRequest(r, false)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		owner = sessionOwner(r, verifyRes)
	}
	if s.requireSession {
		sid := r.Header.Get(HeaderSessionID)
		if err := s.validateSession(sid, owner); err != nil {
			transport.WriteJSONError(w, err)
			return
		}
	}
	s.sdkHandler.ServeHTTP(w, r)
}

func (s *mcpServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	var owner string
	if s.requireSignatures || s.verifyOpts != nil {
		verifyRes, err := s.verifyRequest(r, false)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
		}
		owner = sessionOwner(r, verifyRes)
	}
	if !s.requireSession {
		s.sdkHandler.ServeHTTP(w, r)
		return
	}
	sid := r.Header.Get(HeaderSessionID)
	if sid == "" {
		http.Error(w, "missing Mcp-Session-Id", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	elem, ok := s.sessionMap[sid]
	if ok {
		entry, _ := elem.Value.(sessionEntry)
		if entry.owner != "" && entry.owner != owner {
			s.mu.Unlock()
			transport.WriteJSONError(w, fmt.Errorf("%w: MCP session belongs to another agent", transport.ErrUnauthorized))
			return
		}
		delete(s.sessionMap, sid)
		s.sessionLRU.Remove(elem)
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	s.sdkHandler.ServeHTTP(w, r)
}

func (s *mcpServer) handlePost(w http.ResponseWriter, r *http.Request) {
	var (
		verifyRes *signing.VerifyResult
		owner     string
		body      []byte
		err       error
	)
	if s.requireSignatures || s.verifyOpts != nil {
		verifyRes, err = s.verifyRequest(r, true)
		if err != nil {
			transport.WriteJSONError(w, err)
			return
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

	// Restore verified body bytes for the underlying MCP SDK handler.
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))

	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "invalid JSON-RPC payload")
		return
	}
	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 envelope")
		return
	}

	if !s.requireSession {
		s.sdkHandler.ServeHTTP(w, r)
		return
	}

	if req.Method == MethodInitialize {
		rec := &sessionCaptureWriter{
			ResponseWriter: w,
			onSessionID: func(sid string) {
				s.registerSession(sid, owner)
			},
		}
		s.sdkHandler.ServeHTTP(rec, r)
		return
	}

	sid := r.Header.Get(HeaderSessionID)
	if err := s.validateSession(sid, owner); err != nil {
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

	s.sdkHandler.ServeHTTP(w, r)
}

func (s *mcpServer) verifyRequest(r *http.Request, requireDigest bool) (*signing.VerifyResult, error) {
	opts := signing.VerifyOptions{
		RequireContentDigest: requireDigest,
		MaxBodyBytes:         s.maxBodyBytes,
	}
	if s.verifyOpts != nil {
		opts = *s.verifyOpts
		if !requireDigest && r.ContentLength <= 0 && r.Header.Get("Content-Digest") == "" {
			opts.RequireContentDigest = false
		}
	}
	var agentProf *discovery.Profile
	if opts.Resolver == nil && opts.PublicKey == nil {
		meta := transport.RequestMeta{
			Transport:          transport.TransportMCP,
			AgentProfileHeader: r.Header.Get("UCP-Agent"),
		}
		_, prof, err := s.wrapper.ResolveAgentProfile(r.Context(), meta)
		if err != nil {
			return nil, err
		}
		agentProf = prof
	}
	return transport.VerifyInboundHTTPRequest(r, &opts, agentProf)
}

func sessionOwner(r *http.Request, verifyRes *signing.VerifyResult) string {
	if verifyRes == nil {
		return ""
	}
	if agent := strings.TrimSpace(r.Header.Get("UCP-Agent")); agent != "" {
		return "agent:" + agent
	}
	if verifyRes.KeyID != "" {
		return "kid:" + verifyRes.KeyID
	}
	return ""
}

func (s *mcpServer) registerSession(sid, owner string) {
	if sid == "" {
		return
	}
	var evictedID string
	s.mu.Lock()
	if elem, exists := s.sessionMap[sid]; exists {
		s.sessionLRU.MoveToFront(elem)
	} else {
		if s.sessionLRU.Len() >= s.maxSessions {
			if back := s.sessionLRU.Back(); back != nil {
				if evicted, ok := back.Value.(sessionEntry); ok {
					delete(s.sessionMap, evicted.id)
					evictedID = evicted.id
				}
				s.sessionLRU.Remove(back)
			}
		}
		s.sessionMap[sid] = s.sessionLRU.PushFront(sessionEntry{id: sid, owner: owner})
	}
	s.mu.Unlock()

	if evictedID != "" {
		s.closeSDKSession(evictedID)
	}
}

func (s *mcpServer) closeSDKSession(sid string) {
	if s.sdkServer == nil || sid == "" {
		return
	}
	for sess := range s.sdkServer.Sessions() {
		if sess.ID() == sid {
			_ = sess.Close()
			return
		}
	}
}

func (s *mcpServer) validateSession(sid, owner string) error {
	if sid == "" {
		if s.requireSession {
			return fmt.Errorf("%w: missing %s header", transport.ErrInvalidRequest, HeaderSessionID)
		}
		return nil
	}
	s.mu.Lock()
	elem, ok := s.sessionMap[sid]
	var entry sessionEntry
	if ok {
		entry, _ = elem.Value.(sessionEntry)
		if entry.owner == "" || entry.owner == owner {
			s.sessionLRU.MoveToFront(elem)
		}
	}
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: unknown MCP session", transport.ErrNotFound)
	}
	if entry.owner != "" && entry.owner != owner {
		return fmt.Errorf("%w: MCP session belongs to another agent", transport.ErrUnauthorized)
	}
	return nil
}

type sessionCaptureWriter struct {
	http.ResponseWriter
	onSessionID func(string)
	captured    bool
}

func (w *sessionCaptureWriter) capture() {
	if w.captured {
		return
	}
	w.captured = true
	if sid := w.Header().Get(HeaderSessionID); sid != "" && w.onSessionID != nil {
		w.onSessionID(sid)
	}
}

func (w *sessionCaptureWriter) WriteHeader(statusCode int) {
	if statusCode >= 200 && statusCode < 300 {
		w.capture()
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *sessionCaptureWriter) Write(p []byte) (int, error) {
	w.capture()
	return w.ResponseWriter.Write(p)
}

func (w *sessionCaptureWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func buildToolRequestMeta(req *sdkmcp.CallToolRequest) transport.RequestMeta {
	meta := transport.RequestMeta{
		Transport: transport.TransportMCP,
	}
	if req == nil {
		return meta
	}
	if req.Extra != nil && req.Extra.Header != nil {
		meta.AgentProfileHeader = req.Extra.Header.Get("UCP-Agent")
		meta.IdempotencyKey = req.Extra.Header.Get("Idempotency-Key")
	}
	if req.Params != nil {
		meta.RawRequest = req.Params.Arguments
		if ucpRaw, ok := req.Params.Meta["ucp"]; ok {
			if ucpMap, ok := ucpRaw.(map[string]any); ok {
				if prof, ok := ucpMap["profile"].(string); ok && prof != "" {
					meta.AgentProfileURL = prof
				}
				if idem, ok := ucpMap["idempotency_key"].(string); ok && idem != "" {
					meta.IdempotencyKey = idem
				}
			}
		}
	}
	return meta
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

func mapTransportErrorToRPCCode(err error) int {
	switch {
	case errors.Is(err, transport.ErrNotFound):
		return CodeAppNotFound
	case errors.Is(err, transport.ErrSessionLocked), errors.Is(err, negotiate.ErrAP2SessionLockViolation):
		return CodeAppSessionLock
	case errors.Is(err, transport.ErrCapacityExceeded):
		return CodeAppCapacityExceeded
	case errors.Is(err, transport.ErrConflict):
		return CodeAppConflict
	case errors.Is(err, transport.ErrUnauthorized),
		errors.Is(err, signing.ErrMissingSignature),
		errors.Is(err, signing.ErrInvalidSignature),
		errors.Is(err, signing.ErrSignatureExpired),
		errors.Is(err, signing.ErrKeyNotFound):
		return CodeAppUnauthorized
	case errors.Is(err, transport.ErrInvalidRequest),
		errors.Is(err, transport.ErrMissingUCPAgent),
		errors.Is(err, signing.ErrMalformedUCPAgent),
		errors.Is(err, transport.ErrInvalidContinueURL),
		errors.Is(err, transport.ErrUnsupportedCapability),
		errors.Is(err, negotiate.ErrVersionMismatch),
		errors.Is(err, negotiate.ErrExtensionCycle):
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
