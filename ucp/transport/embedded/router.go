package embedded

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

// LifecycleState tracks the ECP frame session state machine.
type LifecycleState string

const (
	// StateInit is the initial state before ec.ready has succeeded.
	StateInit LifecycleState = "init"
	// StateReady indicates the embedded UI has completed the ec.ready handshake.
	StateReady LifecycleState = "ready"
	// StateStarted indicates the embedded checkout flow has entered ec.start.
	StateStarted LifecycleState = "started"
	// StateCompleted indicates ec.complete succeeded after authoritative verification.
	StateCompleted LifecycleState = "completed"
	// StateError indicates a fatal ec.error terminated the embedded session.
	StateError LifecycleState = "error"

	// DefaultMaxSessions is the default maximum number of embedded session
	// lifecycle entries retained in memory by [HostRouter].
	DefaultMaxSessions = 10000

	// DefaultSessionTTL is the default time-to-live for embedded session
	// lifecycle entries retained in memory by [HostRouter].
	DefaultSessionTTL = time.Hour
)

// Handlers defines typed host-side callbacks invoked by [HostRouter] after
// origin, framing, lifecycle, delegation, and security checks pass.
type Handlers struct {
	OnReady                           func(ctx context.Context, params ReadyParams) (*ReadyResult, error)
	OnStart                           func(ctx context.Context, params StartParams) (*StartResult, error)
	OnComplete                        func(ctx context.Context, params CompleteParams) (*CompleteResult, error)
	OnError                           func(ctx context.Context, params ErrorParams) (*ErrorResult, error)
	OnResize                          func(ctx context.Context, params ResizeParams) (*ResizeResult, error)
	OnCheckoutUpdate                  func(ctx context.Context, params CheckoutUpdateParams) (*CheckoutUpdateResult, error)
	OnPaymentCredentialRequest        func(ctx context.Context, params PaymentCredentialRequestParams) (*PaymentCredentialResponse, error)
	OnPaymentInstrumentsChangeRequest func(ctx context.Context, params PaymentInstrumentsChangeParams) (*PaymentInstrumentsChangeResult, error)
	OnFulfillmentAddressChangeRequest func(ctx context.Context, params FulfillmentAddressChangeParams) (*FulfillmentAddressChangeResult, error)
	OnCartGet                         func(ctx context.Context, params CartGetParams) (*CartGetResult, error)
	OnCartUpdate                      func(ctx context.Context, params CartUpdateParams) (*CartUpdateResult, error)
	OnAuth                            func(ctx context.Context, params AuthParams) (*AuthResult, error)
	OnFulfillmentChange               func(ctx context.Context, params CheckoutChangeParams) error
	OnCheckoutChange                  func(ctx context.Context, method string, params CheckoutChangeParams) error
	OnWindowOpenRequest               func(ctx context.Context, params WindowOpenRequestParams) (*WindowOpenResult, error)
	OnCartEvent                       func(ctx context.Context, method string, params CartChangeParams) error
}

// CompletionVerifier verifies an inbound ec.complete notification/request
// against authoritative merchant server state before [HostRouter] accepts it.
type CompletionVerifier func(ctx context.Context, params CompleteParams) (*CompletionVerificationResult, error)

// RouterOption configures a [*HostRouter].
type RouterOption func(*routerConfig)

type routerConfig struct {
	allowedOrigins          []string
	originOpts              OriginOptions
	ecVersion               string
	delegated               []string
	defaultSessionID        string
	decodeOpts              DecodeOptions
	enforceLifecycle        bool
	ap2Locked               bool
	allowUnverifiedComplete bool
	maxSessions             int
	sessionTTL              time.Duration
	sessionStore            transport.CheckoutSessionStore
	merchantID              string
	completionVerifier      CompletionVerifier
	hook                    telemetry.Hook
	clock                   func() time.Time
}

// WithAllowedOrigins configures the strict postMessage/HTTP origin allowlist
// enforced on every inbound JSON-RPC frame.
func WithAllowedOrigins(origins ...string) RouterOption {
	return func(c *routerConfig) {
		c.allowedOrigins = slices.Clone(origins)
	}
}

// WithOriginOptions configures origin canonicalization and loopback policy.
func WithOriginOptions(opts OriginOptions) RouterOption {
	return func(c *routerConfig) {
		c.originOpts = opts
	}
}

// WithECVersion configures the negotiated ECP specification version recorded on
// telemetry and defaulted on ec.ready responses.
func WithECVersion(version string) RouterOption {
	return func(c *routerConfig) {
		c.ecVersion = strings.TrimSpace(version)
	}
}

// WithDelegatedCapabilities grants the listed ECP delegation scopes (for
// example, [DelegatePaymentCredential], [DelegateBuyerAddress]). Any delegated
// method whose scope is not granted is rejected before handler execution.
func WithDelegatedCapabilities(scopes ...string) RouterOption {
	return func(c *routerConfig) {
		c.delegated = slices.Clone(scopes)
	}
}

// WithDescriptor configures allowed origins, ECP version, delegated scopes,
// and default session ID from a resolved [*transport.EmbeddedHandoffDescriptor].
func WithDescriptor(desc *transport.EmbeddedHandoffDescriptor) RouterOption {
	return func(c *routerConfig) {
		if desc == nil {
			return
		}
		if len(desc.AllowedOrigins) > 0 {
			c.allowedOrigins = slices.Clone(desc.AllowedOrigins)
		}
		if desc.ECVersion != "" {
			c.ecVersion = strings.TrimSpace(desc.ECVersion)
		}
		if len(desc.Delegate) > 0 {
			c.delegated = slices.Clone(desc.Delegate)
		}
		if desc.SessionID != "" {
			c.defaultSessionID = strings.TrimSpace(desc.SessionID)
		}
	}
}

// WithDecodeOptions configures JSON-RPC 2.0 size bounds and batch settings.
func WithDecodeOptions(opts DecodeOptions) RouterOption {
	return func(c *routerConfig) {
		c.decodeOpts = opts
	}
}

// WithEnforceLifecycle toggles ECP lifecycle state-machine enforcement
// (ec.ready -> ec.start -> delegation/updates -> ec.complete). Enabled by default.
func WithEnforceLifecycle(enforce bool) RouterOption {
	return func(c *routerConfig) {
		c.enforceLifecycle = enforce
	}
}

// WithAP2Locked marks all checkout sessions routed by this HostRouter as
// AP2-locked, forbidding silent downgrade on ec.payment.credential_request and
// requiring authoritative server verification on ec.complete.
func WithAP2Locked(locked bool) RouterOption {
	return func(c *routerConfig) {
		c.ap2Locked = locked
	}
}

// WithCheckoutSessionStore attaches a [transport.CheckoutSessionStore] and
// merchant identifier used to inspect per-checkout AP2 lock status dynamically.
func WithCheckoutSessionStore(store transport.CheckoutSessionStore, merchantID string) RouterOption {
	return func(c *routerConfig) {
		c.sessionStore = store
		c.merchantID = strings.TrimSpace(merchantID)
	}
}

// WithCompletionVerifier attaches an authoritative server-side verifier run
// before accepting ec.complete.
func WithCompletionVerifier(verifier CompletionVerifier) RouterOption {
	return func(c *routerConfig) {
		c.completionVerifier = verifier
	}
}

// WithAllowUnverifiedComplete explicitly opts in to accepting non-AP2
// ec.complete frames when no [CompletionVerifier] is configured. This option is
// intended for local prototypes or unit tests and never bypasses AP2 lock
// enforcement.
func WithAllowUnverifiedComplete(allow bool) RouterOption {
	return func(c *routerConfig) {
		c.allowUnverifiedComplete = allow
	}
}

// WithMaxSessions configures the maximum number of session lifecycle entries
// cached in memory by [HostRouter] before least-recently-used eviction occurs.
// Non-positive values fall back to [DefaultMaxSessions].
func WithMaxSessions(limit int) RouterOption {
	return func(c *routerConfig) {
		c.maxSessions = limit
	}
}

// WithSessionTTL configures the time-to-live for session lifecycle entries
// cached in memory by [HostRouter]. Non-positive values fall back to
// [DefaultSessionTTL].
func WithSessionTTL(ttl time.Duration) RouterOption {
	return func(c *routerConfig) {
		c.sessionTTL = ttl
	}
}

// WithTelemetryHook attaches a [telemetry.Hook] receiving bounded-cardinality
// [telemetry.TransportEvent] records with Transport="embedded".
func WithTelemetryHook(hook telemetry.Hook) RouterOption {
	return func(c *routerConfig) {
		c.hook = telemetry.Safe(hook)
	}
}

// WithClock overrides the clock used for telemetry duration measurement and
// session lifecycle TTL expiration.
func WithClock(clock func() time.Time) RouterOption {
	return func(c *routerConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

type sessionStateEntry struct {
	key       string
	state     LifecycleState
	expiresAt time.Time
	lruElem   *list.Element
}

// HostRouter validates and dispatches inbound Embedded Checkout Protocol (ECP)
// and Embedded Cart (ep.cart.*) JSON-RPC 2.0 messages sent by a merchant iframe
// or WebView to the host platform / relay backend.
type HostRouter struct {
	handlers Handlers
	cfg      routerConfig

	mu       sync.Mutex
	states   map[string]*sessionStateEntry
	stateLRU *list.List
}

// NewHostRouter constructs a [*HostRouter] enforcing strict origin allowlisting,
// JSON-RPC 2.0 validation, per-method delegation gating, lifecycle ordering,
// PII scrubbing, AP2 lock enforcement, and bounded telemetry.
func NewHostRouter(handlers Handlers, opts ...RouterOption) *HostRouter {
	cfg := routerConfig{
		ecVersion:        schema.SpecVersion,
		enforceLifecycle: true,
		maxSessions:      DefaultMaxSessions,
		sessionTTL:       DefaultSessionTTL,
		hook:             telemetry.Nop(),
		clock:            time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	cfg.decodeOpts = cfg.decodeOpts.normalized()
	cfg.hook = telemetry.Safe(cfg.hook)
	if cfg.clock == nil {
		cfg.clock = time.Now
	}
	if cfg.maxSessions <= 0 {
		cfg.maxSessions = DefaultMaxSessions
	}
	if cfg.sessionTTL <= 0 {
		cfg.sessionTTL = DefaultSessionTTL
	}
	if len(cfg.allowedOrigins) > 0 {
		canon := make([]string, 0, len(cfg.allowedOrigins))
		for _, o := range cfg.allowedOrigins {
			if c, err := CanonicalizeOrigin(o, cfg.originOpts); err == nil {
				canon = append(canon, c)
			} else {
				canon = append(canon, o)
			}
		}
		cfg.allowedOrigins = canon
	}
	return &HostRouter{
		handlers: handlers,
		cfg:      cfg,
		states:   make(map[string]*sessionStateEntry),
		stateLRU: list.New(),
	}
}

// State returns the current [LifecycleState] recorded for sessionKey (defaulting
// to [StateInit] when unseen or expired).
func (r *HostRouter) State(sessionKey string) LifecycleState {
	if r == nil {
		return StateInit
	}
	key := r.resolveSessionKey(sessionKey, "")
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.getStateLocked(key)
}

// Dispatch validates origin and raw JSON-RPC 2.0 request bytes, executes the
// matched handler with security and delegation checks, and returns the
// structured JSON-RPC [*Response] (nil for notifications) along with any
// underlying protocol or handler error.
func (r *HostRouter) Dispatch(ctx context.Context, origin string, raw []byte) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := r.cfg.clock()
	if r == nil {
		err := NewRPCError(CodeInternalError, "nil HostRouter", ErrInvalidEnvelope)
		return errorResponse(nil, err), err
	}

	// 1. Strict origin verification before parsing untrusted payload.
	if err := MatchAllowedOrigin(origin, r.cfg.allowedOrigins, r.cfg.originOpts); err != nil {
		rpcErr := NewRPCError(CodeOriginMismatch, err.Error(), err)
		r.recordTelemetry(ctx, TelemetryOperationUnknown, http.StatusForbidden, r.cfg.clock().Sub(start), rpcErr)
		return errorResponse(nil, rpcErr), rpcErr
	}

	// 2. Strict JSON-RPC 2.0 request decoding.
	req, err := DecodeRequestWithOptions(raw, r.cfg.decodeOpts)
	if err != nil {
		rpcErr := toRPCError(err)
		status := http.StatusBadRequest
		if errors.Is(err, ErrPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		r.recordTelemetry(ctx, TelemetryOperationUnknown, status, r.cfg.clock().Sub(start), rpcErr)
		return errorResponse(nil, rpcErr), rpcErr
	}

	return r.dispatchRequest(ctx, req, start)
}

// HandleRaw dispatches a JSON-RPC 2.0 message (or a bounded batch array when
// [DecodeOptions.AllowBatch] is explicitly enabled) from origin and encodes
// any resulting response(s) to JSON bytes. When an error occurs on a
// non-notification request (or on origin/parse rejection), respBytes contains
// the valid JSON-RPC 2.0 error envelope alongside the returned error so relays
// can forward it safely.
func (r *HostRouter) HandleRaw(ctx context.Context, origin string, raw []byte) ([]byte, error) {
	if r != nil && r.cfg.decodeOpts.AllowBatch && len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '[' {
		return r.handleRawBatch(ctx, origin, raw)
	}
	resp, err := r.Dispatch(ctx, origin, raw)
	if resp == nil {
		return nil, err
	}
	encoded, mErr := json.Marshal(resp)
	if mErr != nil {
		return nil, fmt.Errorf("embedded: encoding JSON-RPC response: %w", mErr)
	}
	return encoded, err
}

func (r *HostRouter) handleRawBatch(ctx context.Context, origin string, raw []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := r.cfg.clock()
	if err := MatchAllowedOrigin(origin, r.cfg.allowedOrigins, r.cfg.originOpts); err != nil {
		rpcErr := NewRPCError(CodeOriginMismatch, err.Error(), err)
		r.recordTelemetry(ctx, TelemetryOperationUnknown, http.StatusForbidden, r.cfg.clock().Sub(start), rpcErr)
		encoded, _ := json.Marshal(errorResponse(nil, rpcErr))
		return encoded, rpcErr
	}
	reqs, _, err := DecodeRequestsWithOptions(raw, r.cfg.decodeOpts)
	if err != nil {
		rpcErr := toRPCError(err)
		status := http.StatusBadRequest
		if errors.Is(err, ErrPayloadTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		r.recordTelemetry(ctx, TelemetryOperationUnknown, status, r.cfg.clock().Sub(start), rpcErr)
		encoded, _ := json.Marshal(errorResponse(nil, rpcErr))
		return encoded, rpcErr
	}
	responses := make([]*Response, 0, len(reqs))
	var firstErr error
	for _, req := range reqs {
		resp, dErr := r.dispatchRequest(ctx, req, r.cfg.clock())
		if dErr != nil && firstErr == nil {
			firstErr = dErr
		}
		if resp != nil {
			responses = append(responses, resp)
		}
	}
	if len(responses) == 0 {
		return nil, firstErr
	}
	encoded, mErr := json.Marshal(responses)
	if mErr != nil {
		return nil, fmt.Errorf("embedded: encoding JSON-RPC batch response: %w", mErr)
	}
	return encoded, firstErr
}

// HTTPHandler returns an [http.Handler] that serves ECP JSON-RPC 2.0 relay
// requests over HTTP POST, enforcing the HTTP Origin header, bounded body
// reads, W3C trace context extraction, and sanitized JSON-RPC responses.
func (r *HostRouter) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx := telemetry.ExtractHTTP(req.Context(), r.cfg.hook, req.Header)
		origin := req.Header.Get("Origin")

		maxBytes := int64(r.cfg.decodeOpts.MaxBytes)
		var body []byte
		if req.Body != nil {
			var readErr error
			body, readErr = io.ReadAll(io.LimitReader(req.Body, maxBytes+1))
			if readErr != nil {
				rpcErr := NewRPCError(CodeParseError, "failed to read request body", readErr)
				r.writeJSONRPCError(w, http.StatusBadRequest, nil, rpcErr)
				return
			}
		}
		if int64(len(body)) > maxBytes {
			rpcErr := NewRPCError(CodeInvalidRequest, "request body exceeds maximum size", ErrPayloadTooLarge)
			r.writeJSONRPCError(w, http.StatusRequestEntityTooLarge, nil, rpcErr)
			return
		}

		respBytes, err := r.HandleRaw(ctx, origin, body)
		if len(respBytes) == 0 && err == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		switch {
		case errors.Is(err, ErrOriginMismatch):
			w.WriteHeader(http.StatusForbidden)
		case errors.Is(err, ErrPayloadTooLarge):
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		default:
			w.WriteHeader(http.StatusOK)
		}
		if len(respBytes) > 0 {
			_, _ = w.Write(respBytes) // #nosec G705 -- encoded application/json JSON-RPC 2.0 response with nosniff
		}
	})
}

func (r *HostRouter) writeJSONRPCError(w http.ResponseWriter, status int, id json.RawMessage, rpcErr *RPCError) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if encoded, err := EncodeResponse(id, nil, rpcErr); err == nil {
		_, _ = w.Write(encoded) // #nosec G705 -- encoded application/json JSON-RPC 2.0 response with nosniff
	}
}

func (r *HostRouter) dispatchRequest(ctx context.Context, req *Request, start time.Time) (*Response, error) {
	boundedOp := TelemetryOperation(req.Method)
	spanCtx, endSpan := telemetry.StartTransportCall(ctx, r.cfg.hook, "host", string(transport.TransportEmbedded), boundedOp)
	ev := telemetry.TransportEvent{
		Role:        "host",
		Transport:   string(transport.TransportEmbedded),
		Operation:   boundedOp,
		SpecVersion: r.cfg.ecVersion,
	}
	defer func() {
		ev.Duration = r.cfg.clock().Sub(start)
		endSpan(ev)
	}()

	if !IsKnownMethod(req.Method) {
		rpcErr := NewRPCError(CodeMethodNotFound, fmt.Sprintf("unknown embedded method %q", boundedOp), ErrMethodNotFound)
		ev.StatusCode = http.StatusNotFound
		ev.Err = rpcErr
		return r.finishError(req, rpcErr)
	}

	if !IsMethodDelegated(req.Method, r.cfg.delegated) {
		rpcErr := NewRPCError(CodeDelegationDenied, fmt.Sprintf("method %s is not delegated", boundedOp), ErrDelegationDenied)
		ev.StatusCode = http.StatusForbidden
		ev.Err = rpcErr
		return r.finishError(req, rpcErr)
	}

	result, err := r.executeMethod(spanCtx, req)
	if err != nil {
		rpcErr := toRPCError(err)
		ev.StatusCode = httpStatusForRPCError(rpcErr)
		ev.Err = rpcErr
		return r.finishError(req, rpcErr)
	}

	ev.StatusCode = http.StatusOK
	if req.IsNotification() {
		return nil, nil
	}
	rawResult, mErr := json.Marshal(result)
	if mErr != nil {
		rpcErr := NewRPCError(CodeInternalError, "encoding method result", mErr)
		ev.StatusCode = http.StatusInternalServerError
		ev.Err = rpcErr
		return errorResponse(req.ID, rpcErr), rpcErr
	}
	return &Response{
		JSONRPC: JSONRPCVersion,
		ID:      bytes.Clone(req.ID),
		Result:  rawResult,
	}, nil
}

func (r *HostRouter) finishError(req *Request, rpcErr *RPCError) (*Response, error) {
	if req.IsNotification() {
		return nil, rpcErr
	}
	return errorResponse(req.ID, rpcErr), rpcErr
}

func (r *HostRouter) executeMethod(ctx context.Context, req *Request) (any, error) {
	switch req.Method {
	case MethodReady:
		var params ReadyParams
		if err := decodeOptionalParams(req.Params, &params); err != nil {
			return nil, err
		}
		key := r.resolveSessionKey(params.SessionID, cmp.Or(params.CheckoutID, params.CartID))
		if err := r.checkLifecycle(key, MethodReady); err != nil {
			return nil, err
		}
		var res *ReadyResult
		if r.handlers.OnReady != nil {
			var err error
			res, err = r.handlers.OnReady(ctx, params)
			if err != nil {
				return nil, err
			}
		}
		if res == nil {
			res = &ReadyResult{
				ECVersion: cmp.Or(params.ECVersion, r.cfg.ecVersion),
				SessionID: cmp.Or(params.SessionID, r.cfg.defaultSessionID),
				Delegate:  slices.Clone(r.cfg.delegated),
				Accepted:  true,
			}
		}
		r.setState(key, StateReady)
		return res, nil

	case MethodStart:
		var params StartParams
		if err := decodeOptionalParams(req.Params, &params); err != nil {
			return nil, err
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodStart); err != nil {
			return nil, err
		}
		var res *StartResult
		if r.handlers.OnStart != nil {
			var err error
			res, err = r.handlers.OnStart(ctx, params)
			if err != nil {
				return nil, err
			}
		}
		if res == nil {
			res = &StartResult{
				CheckoutID: params.CheckoutID,
				SessionID:  cmp.Or(params.SessionID, r.cfg.defaultSessionID),
				Started:    true,
			}
		}
		r.setState(key, StateStarted)
		return res, nil

	case MethodComplete:
		var params CompleteParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodComplete); err != nil {
			return nil, err
		}
		var verified *CompletionVerificationResult
		if r.cfg.completionVerifier != nil {
			var err error
			verified, err = r.cfg.completionVerifier(ctx, params)
			if err != nil {
				return nil, err
			}
			if verified == nil || !verified.Verified {
				return nil, NewRPCError(CodeInvalidState, "checkout completion verification returned unverified outcome", ErrCompletionNotVerified)
			}
		} else {
			ap2Locked, err := r.isAP2Locked(ctx, params.CheckoutID, false)
			if err != nil {
				return nil, err
			}
			if ap2Locked {
				return nil, NewRPCError(
					CodeAP2LockViolation,
					"AP2-locked checkout cannot complete without authoritative server verification",
					negotiate.ErrAP2SessionLockViolation,
				)
			}
			if !r.cfg.allowUnverifiedComplete {
				return nil, NewRPCError(
					CodeInvalidState,
					"checkout completion requires authoritative verification unless unverified completion is explicitly allowed",
					ErrCompletionNotVerified,
				)
			}
		}

		var res *CompleteResult
		if r.handlers.OnComplete != nil {
			handlerParams := params
			if verified != nil && verified.Checkout != nil {
				handlerParams.Checkout = verified.Checkout
				handlerParams.Status = verified.Checkout.Status
				handlerParams.OrderID = verified.OrderID
				handlerParams.Order = verified.Checkout.Order
			}
			var err error
			res, err = r.handlers.OnComplete(ctx, handlerParams)
			if err != nil {
				return nil, err
			}
		}
		if res == nil {
			res = &CompleteResult{
				CheckoutID: params.CheckoutID,
				SessionID:  cmp.Or(params.SessionID, r.cfg.defaultSessionID),
				Status:     cmp.Or(params.Status, "completed"),
				OrderID:    params.OrderID,
			}
		}
		if verified != nil {
			res.Verified = true
			if verified.Checkout != nil {
				res.Checkout = verified.Checkout
				res.Status = verified.Checkout.Status
				if verified.Checkout.Order != nil {
					res.Order = verified.Checkout.Order
				}
			}
			if verified.OrderID != "" {
				res.OrderID = verified.OrderID
			}
		}
		r.setState(key, StateCompleted)
		return res, nil

	case MethodError:
		var params ErrorParams
		if err := decodeOptionalParams(req.Params, &params); err != nil {
			return nil, err
		}
		sanitized := params.Sanitize()
		key := r.resolveSessionKey(sanitized.SessionID, sanitized.CheckoutID)
		if err := r.checkLifecycle(key, MethodError); err != nil {
			return nil, err
		}
		var res *ErrorResult
		if r.handlers.OnError != nil {
			var err error
			res, err = r.handlers.OnError(ctx, sanitized)
			if err != nil {
				return nil, err
			}
		}
		if res == nil {
			action := "acknowledge"
			if sanitized.Fatal {
				action = "close"
			} else if sanitized.Retryable {
				action = "retry"
			}
			res = &ErrorResult{Acknowledged: true, Action: action}
		}
		if sanitized.Fatal {
			r.setState(key, StateError)
		}
		return res, nil

	case MethodResize:
		var params ResizeParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		if r.handlers.OnResize != nil {
			res, err := r.handlers.OnResize(ctx, params)
			if err != nil {
				return nil, err
			}
			if res != nil {
				return res, nil
			}
		}
		return &ResizeResult{Accepted: true, Width: params.Width, Height: params.Height}, nil

	case MethodCheckoutUpdate:
		var params CheckoutUpdateParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodCheckoutUpdate); err != nil {
			return nil, err
		}
		if r.handlers.OnCheckoutUpdate == nil {
			return &CheckoutUpdateResult{Checkout: params.Checkout, Acknowledged: true}, nil
		}
		res, err := r.handlers.OnCheckoutUpdate(ctx, params)
		if err != nil {
			return nil, err
		}
		if res == nil {
			return &CheckoutUpdateResult{Checkout: params.Checkout, Acknowledged: true}, nil
		}
		return res, nil

	case MethodPaymentCredentialRequest:
		var params PaymentCredentialRequestParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodPaymentCredentialRequest); err != nil {
			return nil, err
		}
		if r.handlers.OnPaymentCredentialRequest == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ec.payment.credential_request handler not configured", ErrMethodNotFound)
		}
		ap2Locked, err := r.isAP2Locked(ctx, params.CheckoutID, params.AP2Required)
		if err != nil {
			return nil, err
		}
		res, err := r.handlers.OnPaymentCredentialRequest(ctx, params)
		if err != nil {
			return nil, err
		}
		if err := res.Validate(); err != nil {
			return nil, NewRPCError(CodePaymentRejected, err.Error(), err)
		}
		if ap2Locked && !HasAP2DelegationProof(res.AP2) {
			return nil, NewRPCError(
				CodeAP2LockViolation,
				"AP2-locked checkout requires AP2 mandate payload in ec.payment.credential_request response",
				negotiate.ErrAP2SessionLockViolation,
			)
		}
		return res, nil

	case MethodPaymentInstrumentsChangeRequest:
		var params PaymentInstrumentsChangeParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			if errors.Is(err, payment.ErrRawPANDetected) || errors.Is(err, payment.ErrInvalidCredential) {
				return nil, NewRPCError(CodePaymentRejected, err.Error(), err)
			}
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodPaymentInstrumentsChangeRequest); err != nil {
			return nil, err
		}
		if r.handlers.OnPaymentInstrumentsChangeRequest == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ec.payment.instruments_change_request handler not configured", ErrMethodNotFound)
		}
		res, err := r.handlers.OnPaymentInstrumentsChangeRequest(ctx, params)
		if err != nil {
			return nil, err
		}
		if res != nil && res.Instrument != nil {
			if err := validatePaymentInstrumentNoPAN(res.Instrument); err != nil {
				return nil, NewRPCError(CodePaymentRejected, err.Error(), err)
			}
		}
		return res, nil

	case MethodFulfillmentAddressChangeRequest:
		var params FulfillmentAddressChangeParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodFulfillmentAddressChangeRequest); err != nil {
			return nil, err
		}
		if r.handlers.OnFulfillmentAddressChangeRequest == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ec.fulfillment.address_change_request handler not configured", ErrMethodNotFound)
		}
		return r.handlers.OnFulfillmentAddressChangeRequest(ctx, params)

	case MethodAuth:
		var params AuthParams
		if len(bytes.TrimSpace(req.Params)) > 0 {
			if err := decodeRequiredParams(req.Params, &params); err != nil {
				return nil, err
			}
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodAuth); err != nil {
			return nil, err
		}
		if r.handlers.OnAuth == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ec.auth handler not configured", ErrMethodNotFound)
		}
		return r.handlers.OnAuth(ctx, params)

	case MethodFulfillmentChange,
		MethodMessagesChange,
		MethodLineItemsChange,
		MethodBuyerChange,
		MethodTotalsChange,
		MethodPaymentChange:
		var params CheckoutChangeParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		cid := params.CheckoutID
		if cid == "" && params.Checkout != nil {
			cid = params.Checkout.ID
		}
		key := r.resolveSessionKey(params.SessionID, cid)
		if err := r.checkLifecycle(key, req.Method); err != nil {
			return nil, err
		}
		if req.Method == MethodFulfillmentChange && r.handlers.OnFulfillmentChange != nil {
			if err := r.handlers.OnFulfillmentChange(ctx, params); err != nil {
				return nil, err
			}
			return map[string]any{"accepted": true}, nil
		}
		if r.handlers.OnCheckoutChange != nil {
			if err := r.handlers.OnCheckoutChange(ctx, req.Method, params); err != nil {
				return nil, err
			}
			return map[string]any{"accepted": true}, nil
		}
		return map[string]any{"accepted": true}, nil

	case MethodWindowOpenRequest:
		var params WindowOpenRequestParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.ValidateWithOptions(discovery.URLValidationOptions{
			AllowInsecureLoopback: r.cfg.originOpts.AllowInsecureLoopback,
		}); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		key := r.resolveSessionKey(params.SessionID, params.CheckoutID)
		if err := r.checkLifecycle(key, MethodWindowOpenRequest); err != nil {
			return nil, err
		}
		if r.handlers.OnWindowOpenRequest == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ec.window.open_request handler not configured", ErrMethodNotFound)
		}
		return r.handlers.OnWindowOpenRequest(ctx, params)

	case MethodCartReady,
		MethodCartAuth,
		MethodCartError,
		MethodCartStart,
		MethodCartComplete,
		MethodCartLineItemsChange,
		MethodCartBuyerChange,
		MethodCartMessagesChange:
		var params CartChangeParams
		if len(bytes.TrimSpace(req.Params)) > 0 {
			if err := decodeRequiredParams(req.Params, &params); err != nil {
				return nil, err
			}
		}
		if r.handlers.OnCartEvent != nil {
			if err := r.handlers.OnCartEvent(ctx, req.Method, params); err != nil {
				return nil, err
			}
		}
		return map[string]any{"accepted": true}, nil

	case MethodCartGet:
		var params CartGetParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		if r.handlers.OnCartGet == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ep.cart.get handler not configured", ErrMethodNotFound)
		}
		return r.handlers.OnCartGet(ctx, params)

	case MethodCartUpdate:
		var params CartUpdateParams
		if err := decodeRequiredParams(req.Params, &params); err != nil {
			return nil, err
		}
		if err := params.Validate(); err != nil {
			return nil, NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
		}
		if r.handlers.OnCartUpdate == nil {
			return nil, NewRPCError(CodeMethodNotFound, "ep.cart.update handler not configured", ErrMethodNotFound)
		}
		return r.handlers.OnCartUpdate(ctx, params)

	default:
		return nil, NewRPCError(CodeMethodNotFound, "method not found", ErrMethodNotFound)
	}
}

func (r *HostRouter) resolveSessionKey(sessionID, resourceID string) string {
	// Bind to defaultSessionID when configured so untrusted frame session_id cannot fork lifecycle state.
	if def := strings.TrimSpace(r.cfg.defaultSessionID); def != "" {
		return def
	}
	return cmp.Or(strings.TrimSpace(sessionID), strings.TrimSpace(resourceID), "default")
}

func (r *HostRouter) checkLifecycle(sessionKey, method string) error {
	if !r.cfg.enforceLifecycle {
		return nil
	}
	r.mu.Lock()
	st := r.getStateLocked(sessionKey)
	r.mu.Unlock()

	switch method {
	case MethodReady:
		if st == StateCompleted || st == StateError {
			return NewRPCError(CodeInvalidState, fmt.Sprintf("cannot invoke ec.ready in state %s", st), ErrInvalidLifecycleState)
		}
		return nil
	case MethodStart:
		if st != StateReady && st != StateStarted {
			return NewRPCError(CodeInvalidState, fmt.Sprintf("ec.start requires ec.ready first (current state: %s)", st), ErrInvalidLifecycleState)
		}
		return nil
	case MethodComplete,
		MethodAuth,
		MethodCheckoutUpdate,
		MethodFulfillmentChange,
		MethodMessagesChange,
		MethodLineItemsChange,
		MethodBuyerChange,
		MethodTotalsChange,
		MethodPaymentChange,
		MethodWindowOpenRequest,
		MethodPaymentCredentialRequest,
		MethodPaymentInstrumentsChangeRequest,
		MethodFulfillmentAddressChangeRequest:
		if st != StateReady && st != StateStarted {
			return NewRPCError(CodeInvalidState, fmt.Sprintf("%s requires active session after ec.ready (current state: %s)", method, st), ErrInvalidLifecycleState)
		}
		return nil
	default:
		return nil
	}
}

func (r *HostRouter) getStateLocked(sessionKey string) LifecycleState {
	if r.states == nil {
		return StateInit
	}
	ent, ok := r.states[sessionKey]
	if !ok {
		return StateInit
	}
	now := r.cfg.clock()
	if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
		delete(r.states, sessionKey)
		if r.stateLRU != nil && ent.lruElem != nil {
			r.stateLRU.Remove(ent.lruElem)
		}
		return StateInit
	}
	if r.stateLRU != nil && ent.lruElem != nil {
		r.stateLRU.MoveToFront(ent.lruElem)
	}
	if ent.state == "" {
		return StateInit
	}
	return ent.state
}

func (r *HostRouter) setState(sessionKey string, st LifecycleState) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.states == nil {
		r.states = make(map[string]*sessionStateEntry)
	}
	if r.stateLRU == nil {
		r.stateLRU = list.New()
	}

	now := r.cfg.clock()
	ttl := r.cfg.sessionTTL
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	expiresAt := now.Add(ttl)

	if ent, exists := r.states[sessionKey]; exists {
		ent.state = st
		ent.expiresAt = expiresAt
		r.stateLRU.MoveToFront(ent.lruElem)
		return
	}

	maxSessions := r.cfg.maxSessions
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	for r.stateLRU.Len() >= maxSessions {
		back := r.stateLRU.Back()
		if back == nil {
			break
		}
		if evicted, ok := back.Value.(*sessionStateEntry); ok {
			delete(r.states, evicted.key)
		}
		r.stateLRU.Remove(back)
	}

	ent := &sessionStateEntry{
		key:       sessionKey,
		state:     st,
		expiresAt: expiresAt,
	}
	ent.lruElem = r.stateLRU.PushFront(ent)
	r.states[sessionKey] = ent
}

func (r *HostRouter) isAP2Locked(ctx context.Context, checkoutID string, paramRequiresAP2 bool) (bool, error) {
	if r.cfg.ap2Locked || paramRequiresAP2 {
		return true, nil
	}
	if r.cfg.sessionStore == nil || strings.TrimSpace(checkoutID) == "" {
		return false, nil
	}
	rec, found, err := r.cfg.sessionStore.Get(ctx, transport.SessionKey{
		MerchantID: r.cfg.merchantID,
		CheckoutID: checkoutID,
	})
	if err != nil {
		return false, fmt.Errorf("embedded: checking AP2 session lock: %w", err)
	}
	if !found && paramRequiresAP2 {
		return true, nil
	}
	return found && rec.AP2Locked, nil
}

func (r *HostRouter) recordTelemetry(ctx context.Context, boundedOp string, status int, dur time.Duration, err error) {
	_, endSpan := telemetry.StartTransportCall(ctx, r.cfg.hook, "host", string(transport.TransportEmbedded), boundedOp)
	endSpan(telemetry.TransportEvent{
		Role:        "host",
		Transport:   string(transport.TransportEmbedded),
		Operation:   boundedOp,
		SpecVersion: r.cfg.ecVersion,
		StatusCode:  status,
		Duration:    dur,
		Err:         err,
	})
}

func decodeOptionalParams(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] != '{' {
		return NewRPCError(CodeInvalidParams, "params must be a JSON object", ErrInvalidEnvelope)
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
	}
	return nil
}

func decodeRequiredParams(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return NewRPCError(CodeInvalidParams, "params object is required", ErrInvalidEnvelope)
	}
	if trimmed[0] != '{' {
		return NewRPCError(CodeInvalidParams, "params must be a JSON object", ErrInvalidEnvelope)
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return NewRPCError(CodeInvalidParams, err.Error(), ErrInvalidEnvelope)
	}
	return nil
}

func errorResponse(id json.RawMessage, rpcErr *RPCError) *Response {
	cleanID := bytes.TrimSpace(id)
	if len(cleanID) == 0 {
		cleanID = json.RawMessage("null")
	}
	return &Response{
		JSONRPC: JSONRPCVersion,
		ID:      bytes.Clone(cleanID),
		Error:   rpcErr,
	}
}

func toRPCError(err error) *RPCError {
	if err == nil {
		return nil
	}
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) && rpcErr != nil {
		cp := *rpcErr
		cp.Message = cmp.Or(transport.SanitizeMessage(rpcErr.Message), defaultMessageForCode(rpcErr.Code))
		if cp.cause == nil {
			cp.cause = err
		}
		return &cp
	}
	switch {
	case errors.Is(err, ErrOriginMismatch):
		return NewRPCError(CodeOriginMismatch, err.Error(), err)
	case errors.Is(err, ErrDelegationDenied):
		return NewRPCError(CodeDelegationDenied, err.Error(), err)
	case errors.Is(err, ErrSessionExpired):
		return NewRPCError(CodeSessionExpired, err.Error(), err)
	case errors.Is(err, negotiate.ErrAP2SessionLockViolation),
		errors.Is(err, negotiate.ErrAP2SessionStateUnknown),
		errors.Is(err, transport.ErrSessionLocked):
		return NewRPCError(CodeAP2LockViolation, err.Error(), err)
	case errors.Is(err, ErrInvalidLifecycleState), errors.Is(err, ErrCompletionNotVerified):
		return NewRPCError(CodeInvalidState, err.Error(), err)
	case errors.Is(err, payment.ErrRawPANDetected),
		errors.Is(err, payment.ErrInvalidCredential),
		errors.Is(err, payment.ErrInvalidAuthAction),
		errors.Is(err, payment.ErrUnsupportedHandler):
		return NewRPCError(CodePaymentRejected, err.Error(), err)
	case errors.Is(err, ErrMethodNotFound):
		return NewRPCError(CodeMethodNotFound, err.Error(), err)
	case errors.Is(err, ErrPayloadTooLarge), errors.Is(err, ErrBatchDisallowed), errors.Is(err, ErrInvalidEnvelope), errors.Is(err, transport.ErrInvalidRequest):
		return NewRPCError(CodeInvalidRequest, err.Error(), err)
	case errors.Is(err, transport.ErrConflict):
		return NewRPCError(CodeConflict, err.Error(), err)
	case errors.Is(err, transport.ErrNotFound):
		return NewRPCError(CodeSessionExpired, err.Error(), err)
	default:
		return NewRPCError(CodeInternalError, err.Error(), err)
	}
}

func httpStatusForRPCError(rpcErr *RPCError) int {
	if rpcErr == nil {
		return http.StatusOK
	}
	switch rpcErr.Code {
	case CodeOriginMismatch, CodeDelegationDenied:
		return http.StatusForbidden
	case CodeMethodNotFound, CodeSessionExpired:
		return http.StatusNotFound
	case CodeAP2LockViolation, CodeConflict, CodeInvalidState:
		return http.StatusConflict
	case CodePaymentRejected:
		return http.StatusUnprocessableEntity
	case CodeParseError, CodeInvalidRequest, CodeInvalidParams:
		if errors.Is(rpcErr, ErrPayloadTooLarge) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
