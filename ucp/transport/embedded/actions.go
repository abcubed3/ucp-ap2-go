package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// UCP 2026-08-25 Embedded Action Protocol JSON-RPC 2.0 methods, host-reserved
// error codes, and native bridge identifiers.
const (
	MethodActionReady = "action.ready"
	MethodActionDone  = "action.done"
	MethodActionError = "action.error"

	// Host-reserved error codes (embedded action error.code is an open string set).
	ActionErrUnavailable = "action_unavailable"
	ActionErrExpired     = "action_expired"
	ActionErrFailed      = "action_failed"

	// Native WebView/mobile bridge global & consumer registration token.
	NativeBridgeGlobal  = "EmbeddedActionProtocol"
	NativeConsumerToken = "EmbeddedActionProtocolConsumer"

	// DefaultEmbeddedActionVersion is the UCP spec version expected by action hosts
	// when ActionHostConfig.ExpectedVersion is omitted.
	DefaultEmbeddedActionVersion = schema.SpecVersion
)

var (
	// ErrInvalidActionConfig indicates missing or insecure Embedded Action session configuration.
	ErrInvalidActionConfig = errors.New("embedded: invalid action host configuration")
	// ErrActionHandshakeMismatch indicates action.ready id or version did not match the expected occurrence.
	ErrActionHandshakeMismatch = errors.New("embedded: action.ready handshake mismatch")
	// ErrActionTerminated indicates the action host session is already terminally unmounted.
	ErrActionTerminated = errors.New("embedded: action host session terminated")
)

// ActionSessionState represents the lifecycle phase of an Embedded Action frame host.
type ActionSessionState string

// Embedded Action host lifecycle states driven by [ActionHostSession.HandleFrame].
const (
	ActionStateMounting         ActionSessionState = "mounting"
	ActionStateActive           ActionSessionState = "active"
	ActionStateReconcilingDone  ActionSessionState = "reconciling_done"
	ActionStateReconcilingError ActionSessionState = "reconciling_error"
	ActionStateTerminated       ActionSessionState = "terminated"
)

// ActionReadyParams carries the JSON-RPC parameters for `action.ready`.
type ActionReadyParams struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// ActionDoneParams carries optional JSON-RPC parameters for `action.done`.
// Extra fields sent by the action frame are tolerated and preserved in Extra.
type ActionDoneParams struct {
	Extra map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON parses ActionDoneParams while tolerating arbitrary extra fields.
func (p *ActionDoneParams) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		p.Extra = nil
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	p.Extra = obj
	return nil
}

// ActionErrorParams carries the JSON-RPC parameters for `action.error`.
// Code preserves any arbitrary open-set string sent by the action frame.
type ActionErrorParams struct {
	Code    string                     `json:"code"`
	Message string                     `json:"message,omitzero"`
	Extra   map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON parses ActionErrorParams while preserving extra fields and open-set error codes.
func (p *ActionErrorParams) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if codeRaw, ok := raw["code"]; ok && !bytes.Equal(bytes.TrimSpace(codeRaw), []byte("null")) {
		if err := json.Unmarshal(codeRaw, &p.Code); err != nil {
			return err
		}
	}
	if msgRaw, ok := raw["message"]; ok && !bytes.Equal(bytes.TrimSpace(msgRaw), []byte("null")) {
		if err := json.Unmarshal(msgRaw, &p.Message); err != nil {
			return err
		}
		p.Message = transport.SanitizeMessage(p.Message)
	}
	delete(raw, "code")
	delete(raw, "message")
	if len(raw) > 0 {
		p.Extra = raw
	}
	return nil
}

// ActionHostConfig configures origin, source identity, and handshake verification
// for [ActionHostSession].
type ActionHostConfig struct {
	// ActionID is the expected PaymentAction.ID occurrence identifier.
	ActionID string
	// ActionURL is the expected Action.Config.URL launched in the iframe/WebView.
	ActionURL string
	// ExpectedVersion defaults to [DefaultEmbeddedActionVersion].
	ExpectedVersion string
	// FrameID identifies the authorized child iframe / WebView window instance.
	FrameID string
	// HandlerAllowedOrigins lists additional HTTPS origins authorized for the handler.
	HandlerAllowedOrigins []string
	// DecodeOptions bounds inbound JSON-RPC frame decoding.
	DecodeOptions DecodeOptions
	// AllowInsecureLoopback permits http://localhost, http://127.0.0.1, or http://[::1] in local tests.
	AllowInsecureLoopback bool
	// ActionType identifies the action category for telemetry (e.g. "three_ds_challenge").
	ActionType string
	// Telemetry optionally receives bounded payment-action lifecycle spans and metrics.
	Telemetry telemetry.Hook
}

// ActionHostSession enforces the UCP 2026-08-25 Embedded Action Protocol host
// security state machine across postMessage / native WebView JSON-RPC frames.
type ActionHostSession struct {
	actionID        string
	actionURL       string
	actionType      string
	expectedVersion string
	frameID         string
	allowedOrigins  map[string]struct{}
	urlOpts         discovery.URLValidationOptions
	decodeOpts      DecodeOptions
	telemetryHook   telemetry.Hook

	mu           sync.Mutex
	state        ActionSessionState
	lastError    *ActionErrorParams
	lastDone     *ActionDoneParams
	unmountCause error
}

// NewActionHostSession validates cfg and constructs a host session starting in
// [ActionStateMounting].
func NewActionHostSession(cfg ActionHostConfig) (*ActionHostSession, error) {
	actionID := strings.TrimSpace(cfg.ActionID)
	if actionID == "" {
		return nil, fmt.Errorf("%w: action_id is required", ErrInvalidActionConfig)
	}
	frameID := strings.TrimSpace(cfg.FrameID)
	if frameID == "" {
		return nil, fmt.Errorf("%w: frame_id is required", ErrInvalidActionConfig)
	}
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	actionOrigin, err := normalizeActionOrigin(cfg.ActionURL, urlOpts)
	if err != nil {
		return nil, fmt.Errorf("%w: action_url: %w", ErrInvalidActionConfig, err)
	}

	origins := map[string]struct{}{
		actionOrigin: {},
	}
	for i, raw := range cfg.HandlerAllowedOrigins {
		norm, oErr := normalizeActionOrigin(raw, urlOpts)
		if oErr != nil {
			return nil, fmt.Errorf("%w: handler_allowed_origins[%d]: %w", ErrInvalidActionConfig, i, oErr)
		}
		origins[norm] = struct{}{}
	}

	expectedVer := strings.TrimSpace(cfg.ExpectedVersion)
	if expectedVer == "" {
		expectedVer = DefaultEmbeddedActionVersion
	}

	return &ActionHostSession{
		actionID:        actionID,
		actionURL:       strings.TrimSpace(cfg.ActionURL),
		actionType:      strings.TrimSpace(cfg.ActionType),
		expectedVersion: expectedVer,
		frameID:         frameID,
		allowedOrigins:  origins,
		urlOpts:         urlOpts,
		decodeOpts:      cfg.DecodeOptions,
		telemetryHook:   telemetry.Safe(cfg.Telemetry),
		state:           ActionStateMounting,
	}, nil
}

// State returns the current lifecycle state.
func (s *ActionHostSession) State() ActionSessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// ShouldUnmount reports whether the host must immediately unmount the action frame
// (for example, after an action.ready id/version mismatch or fatal state violation).
func (s *ActionHostSession) ShouldUnmount() bool {
	return s.State() == ActionStateTerminated
}

// LastError returns a copy of the parameters captured from `action.error`, if any.
func (s *ActionHostSession) LastError() (ActionErrorParams, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastError == nil {
		return ActionErrorParams{}, false
	}
	cp := *s.lastError
	cp.Extra = maps.Clone(s.lastError.Extra)
	return cp, true
}

// HandleFrame validates sourceFrameID and sourceOrigin, parses rawPayload as a
// JSON-RPC 2.0 frame, and drives the Embedded Action state machine.
//
// Untrusted frames whose sourceFrameID or origin does not match are silently
// dropped (`nil, false, nil`) per postMessage host hardening rules.
func (s *ActionHostSession) HandleFrame(sourceFrameID, sourceOrigin string, rawPayload []byte) (outboundJSONRPC []byte, accepted bool, err error) {
	return s.HandleFrameContext(context.Background(), sourceFrameID, sourceOrigin, rawPayload)
}

// HandleFrameContext behaves identically to [ActionHostSession.HandleFrame]
// while propagating ctx for active payment-action telemetry spans.
func (s *ActionHostSession) HandleFrameContext(ctx context.Context, sourceFrameID, sourceOrigin string, rawPayload []byte) (outboundJSONRPC []byte, accepted bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil {
		return nil, false, ErrInvalidActionConfig
	}
	if strings.TrimSpace(sourceFrameID) != s.frameID {
		return nil, false, nil
	}
	normOrigin, oErr := CanonicalizeOrigin(sourceOrigin, OriginOptions{AllowInsecureLoopback: s.urlOpts.AllowInsecureLoopback})
	if oErr != nil {
		telemetry.RecordPaymentAction(ctx, s.telemetryHook, telemetry.PaymentActionEvent{
			ActionType:     s.actionType,
			LifecycleEvent: telemetry.ActionEventError,
			DiagnosticCode: "origin_rejected",
			ActionURL:      s.actionURL,
			Outcome:        "failure",
			Err:            oErr,
		})
		return nil, false, nil
	}
	if _, ok := s.allowedOrigins[normOrigin]; !ok {
		telemetry.RecordPaymentAction(ctx, s.telemetryHook, telemetry.PaymentActionEvent{
			ActionType:     s.actionType,
			LifecycleEvent: telemetry.ActionEventError,
			DiagnosticCode: "origin_rejected",
			ActionURL:      s.actionURL,
			Outcome:        "failure",
		})
		return nil, false, nil
	}

	req, err := DecodeRequestWithOptions(rawPayload, s.decodeOpts)
	if err != nil {
		return nil, true, err
	}

	var telEv *telemetry.PaymentActionEvent
	defer func() {
		if telEv != nil {
			telemetry.RecordPaymentAction(ctx, s.telemetryHook, *telEv)
		}
	}()
	s.mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			s.mu.Unlock()
			locked = false
		}
	}
	defer unlock()

	if s.state == ActionStateTerminated {
		return nil, true, cmpErrorOr(s.unmountCause, ErrActionTerminated)
	}

	switch req.Method {
	case MethodActionReady:
		if s.state != ActionStateMounting {
			return nil, true, fmt.Errorf("%w: action.ready only allowed in mounting state (current=%s)", ErrInvalidLifecycleState, s.state)
		}
		var p ActionReadyParams
		if len(bytes.TrimSpace(req.Params)) == 0 {
			s.state = ActionStateTerminated
			s.unmountCause = fmt.Errorf("%w: missing action.ready params", ErrActionHandshakeMismatch)
			return nil, true, s.unmountCause
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			s.state = ActionStateTerminated
			s.unmountCause = fmt.Errorf("%w: invalid action.ready params: %w", ErrActionHandshakeMismatch, err)
			return nil, true, s.unmountCause
		}
		if p.ID != s.actionID || p.Version != s.expectedVersion {
			s.state = ActionStateTerminated
			s.unmountCause = fmt.Errorf("%w: got id=%q version=%q, want id=%q version=%q", ErrActionHandshakeMismatch, p.ID, p.Version, s.actionID, s.expectedVersion)
			diag := "version_mismatch"
			if p.ID != s.actionID {
				diag = "action_unavailable"
			}
			telEv = &telemetry.PaymentActionEvent{
				ActionType:     s.actionType,
				LifecycleEvent: telemetry.ActionEventError,
				DiagnosticCode: diag,
				ActionURL:      s.actionURL,
				Outcome:        "failure",
				Err:            s.unmountCause,
			}
			return nil, true, s.unmountCause
		}
		if req.IsNotification() {
			s.state = ActionStateTerminated
			s.unmountCause = fmt.Errorf("%w: action.ready request must include id", ErrInvalidEnvelope)
			return nil, true, s.unmountCause
		}
		respBytes, encErr := EncodeResponse(req.ID, struct{}{}, nil)
		if encErr != nil {
			return nil, true, encErr
		}
		s.state = ActionStateActive
		telEv = &telemetry.PaymentActionEvent{
			ActionType:     s.actionType,
			LifecycleEvent: telemetry.ActionEventReady,
			ActionURL:      s.actionURL,
			Outcome:        "success",
		}
		return respBytes, true, nil

	case MethodActionDone:
		if s.state != ActionStateActive {
			return nil, true, fmt.Errorf("%w: action.done requires active state after action.ready (current=%s)", ErrInvalidLifecycleState, s.state)
		}
		var p ActionDoneParams
		if len(bytes.TrimSpace(req.Params)) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return nil, true, NewRPCError(CodeInvalidParams, "invalid action.done params", err)
			}
		}
		var respBytes []byte
		if !req.IsNotification() {
			var encErr error
			respBytes, encErr = EncodeResponse(req.ID, struct{}{}, nil)
			if encErr != nil {
				return nil, true, encErr
			}
		}
		s.lastDone = &p
		s.state = ActionStateReconcilingDone
		telEv = &telemetry.PaymentActionEvent{
			ActionType:     s.actionType,
			LifecycleEvent: telemetry.ActionEventDone,
			ActionURL:      s.actionURL,
			Outcome:        "success",
		}
		return respBytes, true, nil

	case MethodActionError:
		if s.state != ActionStateMounting && s.state != ActionStateActive {
			return nil, true, fmt.Errorf("%w: action.error unexpected in state %s", ErrInvalidLifecycleState, s.state)
		}
		var p ActionErrorParams
		if len(bytes.TrimSpace(req.Params)) == 0 {
			return nil, true, NewRPCError(CodeInvalidParams, "action.error requires params", ErrInvalidEnvelope)
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, NewRPCError(CodeInvalidParams, "invalid action.error params", err)
		}
		if strings.TrimSpace(p.Code) == "" {
			return nil, true, NewRPCError(CodeInvalidParams, "action.error params.code is required", ErrInvalidEnvelope)
		}
		var respBytes []byte
		if !req.IsNotification() {
			var encErr error
			respBytes, encErr = EncodeResponse(req.ID, struct{}{}, nil)
			if encErr != nil {
				return nil, true, encErr
			}
		}
		s.lastError = &p
		s.state = ActionStateReconcilingError
		telEv = &telemetry.PaymentActionEvent{
			ActionType:     s.actionType,
			LifecycleEvent: telemetry.ActionEventError,
			DiagnosticCode: p.Code,
			ActionURL:      s.actionURL,
			Outcome:        "failure",
		}
		return respBytes, true, nil

	default:
		return nil, true, fmt.Errorf("%w: unsupported action method %q", ErrMethodNotFound, req.Method)
	}
}

// BuildActionCSPFrameSrc constructs a strict, deterministically sorted Content
// Security Policy `frame-src` directive covering the HTTPS origins derived from
// actionURLs and handlerAllowedOrigins. Non-HTTPS URLs and userinfo credentials
// are rejected fail-closed.
func BuildActionCSPFrameSrc(actionURLs []string, handlerAllowedOrigins []string) (string, error) {
	return BuildActionCSPFrameSrcWithOptions(actionURLs, handlerAllowedOrigins, discovery.URLValidationOptions{})
}

// BuildActionCSPFrameSrcWithOptions behaves identically to [BuildActionCSPFrameSrc]
// while applying explicit [discovery.URLValidationOptions].
func BuildActionCSPFrameSrcWithOptions(actionURLs []string, handlerAllowedOrigins []string, opts discovery.URLValidationOptions) (string, error) {
	originSet := make(map[string]struct{}, len(actionURLs)+len(handlerAllowedOrigins))
	for i, raw := range actionURLs {
		norm, err := normalizeActionOrigin(raw, opts)
		if err != nil {
			return "", fmt.Errorf("action_urls[%d]: %w", i, err)
		}
		originSet[norm] = struct{}{}
	}
	for i, raw := range handlerAllowedOrigins {
		norm, err := normalizeActionOrigin(raw, opts)
		if err != nil {
			return "", fmt.Errorf("handler_allowed_origins[%d]: %w", i, err)
		}
		originSet[norm] = struct{}{}
	}
	if len(originSet) == 0 {
		return "frame-src 'none'", nil
	}
	sorted := slices.Sorted(maps.Keys(originSet))
	return "frame-src " + strings.Join(sorted, " "), nil
}

func normalizeActionOrigin(raw string, opts discovery.URLValidationOptions) (string, error) {
	u, err := discovery.ValidateURLWithOptions(strings.TrimSpace(raw), opts)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	formattedHost := host
	if strings.Contains(host, ":") {
		formattedHost = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + formattedHost + ":" + port, nil
	}
	return scheme + "://" + formattedHost, nil
}

func cmpErrorOr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}
