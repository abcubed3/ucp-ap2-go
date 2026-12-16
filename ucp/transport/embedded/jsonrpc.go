package embedded

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	// JSONRPCVersion is the required JSON-RPC protocol version string.
	JSONRPCVersion = "2.0"

	// DefaultMaxRPCBytes caps inbound JSON-RPC 2.0 frame payloads at 1 MiB.
	DefaultMaxRPCBytes = 1 << 20

	// DefaultMaxBatchSize bounds optional JSON-RPC 2.0 batch arrays when enabled.
	DefaultMaxBatchSize = 16
)

// Standard JSON-RPC 2.0 and ECP domain error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// ECP domain error codes (server-defined JSON-RPC range -32000..-32099).
	CodeOriginMismatch   = -32001
	CodeDelegationDenied = -32002
	CodeSessionExpired   = -32003
	CodeAP2LockViolation = -32004
	CodeInvalidState     = -32005
	CodePaymentRejected  = -32006
	CodeConflict         = -32007
)

var (
	// ErrInvalidEnvelope indicates a malformed JSON-RPC 2.0 request or response envelope.
	ErrInvalidEnvelope = errors.New("embedded: invalid JSON-RPC 2.0 envelope")
	// ErrPayloadTooLarge indicates an inbound JSON-RPC 2.0 payload exceeded the configured byte limit.
	ErrPayloadTooLarge = errors.New("embedded: JSON-RPC payload exceeds maximum size")
	// ErrBatchDisallowed indicates a JSON-RPC 2.0 batch array was received when batches are disabled.
	ErrBatchDisallowed = errors.New("embedded: JSON-RPC batch requests are disallowed")
	// ErrOriginMismatch indicates an untrusted, malformed, or disallowed postMessage/HTTP origin.
	ErrOriginMismatch = errors.New("embedded: origin not allowed")
	// ErrDelegationDenied indicates an embedded UI requested a delegated capability not granted by the host.
	ErrDelegationDenied = errors.New("embedded: capability delegation denied")
	// ErrSessionExpired indicates the referenced checkout or cart session has expired or does not exist.
	ErrSessionExpired = errors.New("embedded: session expired")
	// ErrInvalidLifecycleState indicates an ECP method was invoked out of lifecycle order.
	ErrInvalidLifecycleState = errors.New("embedded: invalid ECP lifecycle state")
	// ErrCompletionNotVerified indicates ec.complete could not be verified against authoritative checkout state.
	ErrCompletionNotVerified = errors.New("embedded: checkout completion not verified")
	// ErrMethodNotFound indicates an unknown or unsupported ECP/cart JSON-RPC method.
	ErrMethodNotFound = errors.New("embedded: method not found")
)

// Request represents a strict JSON-RPC 2.0 request or notification envelope.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitzero"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitzero"`
}

// IsNotification reports whether r omits the JSON-RPC "id" member.
func (r *Request) IsNotification() bool {
	return r == nil || len(bytes.TrimSpace(r.ID)) == 0
}

// Response represents a strict JSON-RPC 2.0 response envelope.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitzero"`
	Result  json.RawMessage `json:"result,omitzero"`
	Error   *RPCError       `json:"error,omitzero"`
}

// RPCError represents a structured JSON-RPC 2.0 error object.
// Error messages are sanitized to prevent buyer PII or credential leakage.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitzero"`
	cause   error
}

// NewRPCError constructs a sanitized [*RPCError] optionally wrapping cause.
func NewRPCError(code int, message string, cause error) *RPCError {
	msg := transport.SanitizeMessage(message)
	if msg == "" {
		msg = defaultMessageForCode(code)
	}
	return &RPCError{
		Code:    code,
		Message: msg,
		cause:   cause,
	}
}

// Error implements error without exposing buyer PII.
func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("embedded rpc error (%d): %s", e.Code, transport.SanitizeMessage(e.Message))
}

// Unwrap returns the underlying sentinel or cause error, if any.
func (e *RPCError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// DecodeOptions configures JSON-RPC 2.0 decoding bounds and batch handling.
type DecodeOptions struct {
	// MaxBytes caps raw payload size in bytes (defaults to [DefaultMaxRPCBytes]).
	MaxBytes int
	// AllowBatch permits JSON-RPC 2.0 batch arrays up to MaxBatchSize when true.
	AllowBatch bool
	// MaxBatchSize caps batch array length when AllowBatch is true (defaults to [DefaultMaxBatchSize]).
	MaxBatchSize int
}

func (o DecodeOptions) normalized() DecodeOptions {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxRPCBytes
	}
	if o.MaxBatchSize <= 0 {
		o.MaxBatchSize = DefaultMaxBatchSize
	}
	return o
}

// EncodeRequest marshals a strict JSON-RPC 2.0 request envelope.
// Passing nil for id produces a notification without an "id" member; otherwise
// id must be a string, integer, or raw JSON string/integer.
func EncodeRequest(id any, method string, params any) ([]byte, error) {
	if strings.TrimSpace(method) == "" {
		return nil, NewRPCError(CodeInvalidRequest, "method is required", ErrInvalidEnvelope)
	}
	rawID, err := marshalRequestID(id)
	if err != nil {
		return nil, err
	}
	var rawParams json.RawMessage
	if params != nil {
		switch p := params.(type) {
		case json.RawMessage:
			trimmed := bytes.TrimSpace(p)
			if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
				if err := validateParamsJSON(trimmed); err != nil {
					return nil, err
				}
				rawParams = trimmed
			}
		default:
			b, mErr := json.Marshal(params)
			if mErr != nil {
				return nil, fmt.Errorf("%w: marshaling params: %w", ErrInvalidEnvelope, mErr)
			}
			trimmed := bytes.TrimSpace(b)
			if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
				if err := validateParamsJSON(trimmed); err != nil {
					return nil, err
				}
				rawParams = trimmed
			}
		}
	}
	req := Request{
		JSONRPC: JSONRPCVersion,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	}
	return json.Marshal(req)
}

// DecodeRequest decodes and strictly validates a single JSON-RPC 2.0 request
// using default size bounds (1 MiB) and batch arrays disallowed.
func DecodeRequest(raw []byte) (*Request, error) {
	return DecodeRequestWithOptions(raw, DecodeOptions{})
}

// DecodeRequestWithOptions decodes and strictly validates a single JSON-RPC 2.0
// request under opts (rejecting batch arrays, duplicate keys, trailing data,
// wrong jsonrpc version, float/null/boolean IDs, and oversized payloads).
func DecodeRequestWithOptions(raw []byte, opts DecodeOptions) (*Request, error) {
	opts = opts.normalized()
	if len(raw) > opts.MaxBytes {
		return nil, NewRPCError(CodeInvalidRequest, fmt.Sprintf("payload exceeds maximum %d bytes", opts.MaxBytes), ErrPayloadTooLarge)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, NewRPCError(CodeParseError, "empty JSON-RPC payload", ErrInvalidEnvelope)
	}
	if err := validateStrictJSON(trimmed); err != nil {
		return nil, NewRPCError(CodeParseError, err.Error(), ErrInvalidEnvelope)
	}
	if trimmed[0] == '[' {
		return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC batch requests are not permitted", ErrBatchDisallowed)
	}
	if trimmed[0] != '{' {
		return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC request must be a JSON object", ErrInvalidEnvelope)
	}
	return decodeSingleRequestObject(trimmed)
}

// DecodeRequestsWithOptions decodes either a single JSON-RPC 2.0 request or,
// when opts.AllowBatch is true, a bounded batch array of up to opts.MaxBatchSize
// requests. The returned boolean is true when the input was a batch array.
func DecodeRequestsWithOptions(raw []byte, opts DecodeOptions) ([]*Request, bool, error) {
	opts = opts.normalized()
	if len(raw) > opts.MaxBytes {
		return nil, false, NewRPCError(CodeInvalidRequest, fmt.Sprintf("payload exceeds maximum %d bytes", opts.MaxBytes), ErrPayloadTooLarge)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, NewRPCError(CodeParseError, "empty JSON-RPC payload", ErrInvalidEnvelope)
	}
	if err := validateStrictJSON(trimmed); err != nil {
		return nil, false, NewRPCError(CodeParseError, err.Error(), ErrInvalidEnvelope)
	}
	if trimmed[0] == '[' {
		if !opts.AllowBatch {
			return nil, true, NewRPCError(CodeInvalidRequest, "JSON-RPC batch requests are not permitted", ErrBatchDisallowed)
		}
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, true, NewRPCError(CodeParseError, "invalid JSON-RPC batch array", ErrInvalidEnvelope)
		}
		if len(items) == 0 {
			return nil, true, NewRPCError(CodeInvalidRequest, "empty JSON-RPC batch array", ErrInvalidEnvelope)
		}
		if len(items) > opts.MaxBatchSize {
			return nil, true, NewRPCError(CodeInvalidRequest, fmt.Sprintf("JSON-RPC batch size %d exceeds maximum %d", len(items), opts.MaxBatchSize), ErrInvalidEnvelope)
		}
		reqs := make([]*Request, 0, len(items))
		for i, item := range items {
			req, err := decodeSingleRequestObject(bytes.TrimSpace(item))
			if err != nil {
				return nil, true, fmt.Errorf("batch[%d]: %w", i, err)
			}
			reqs = append(reqs, req)
		}
		return reqs, true, nil
	}
	if trimmed[0] != '{' {
		return nil, false, NewRPCError(CodeInvalidRequest, "JSON-RPC request must be a JSON object", ErrInvalidEnvelope)
	}
	req, err := decodeSingleRequestObject(trimmed)
	if err != nil {
		return nil, false, err
	}
	return []*Request{req}, false, nil
}

func decodeSingleRequestObject(trimmed []byte) (*Request, error) {
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC request must be a JSON object", ErrInvalidEnvelope)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, NewRPCError(CodeParseError, "malformed JSON-RPC request", ErrInvalidEnvelope)
	}

	rawVer, hasVer := fields["jsonrpc"]
	if !hasVer {
		return nil, NewRPCError(CodeInvalidRequest, `missing "jsonrpc": "2.0"`, ErrInvalidEnvelope)
	}
	var ver string
	if err := json.Unmarshal(rawVer, &ver); err != nil || ver != JSONRPCVersion {
		return nil, NewRPCError(CodeInvalidRequest, `invalid "jsonrpc" version; must be "2.0"`, ErrInvalidEnvelope)
	}

	rawMethod, hasMethod := fields["method"]
	if !hasMethod {
		return nil, NewRPCError(CodeInvalidRequest, `missing "method"`, ErrInvalidEnvelope)
	}
	var method string
	if err := json.Unmarshal(rawMethod, &method); err != nil || strings.TrimSpace(method) == "" {
		return nil, NewRPCError(CodeInvalidRequest, `"method" must be a non-empty string`, ErrInvalidEnvelope)
	}

	var id json.RawMessage
	if rawID, hasID := fields["id"]; hasID {
		cleanID := bytes.TrimSpace(rawID)
		if err := validateRequestIDRaw(cleanID); err != nil {
			return nil, err
		}
		id = bytes.Clone(cleanID)
	}

	var params json.RawMessage
	if rawParams, hasParams := fields["params"]; hasParams {
		cleanParams := bytes.TrimSpace(rawParams)
		if len(cleanParams) > 0 && !bytes.Equal(cleanParams, []byte("null")) {
			if err := validateParamsJSON(cleanParams); err != nil {
				return nil, err
			}
			params = bytes.Clone(cleanParams)
		}
	}

	return &Request{
		JSONRPC: ver,
		ID:      id,
		Method:  method,
		Params:  params,
	}, nil
}

// EncodeResponse marshals a strict JSON-RPC 2.0 response envelope.
// Exactly one of result or rpcErr must be non-nil (for empty success results,
// pass struct{}{} or map[string]any{}).
func EncodeResponse(id json.RawMessage, result any, rpcErr *RPCError) ([]byte, error) {
	if result != nil && rpcErr != nil {
		return nil, NewRPCError(CodeInternalError, "JSON-RPC response cannot include both result and error", ErrInvalidEnvelope)
	}
	if result == nil && rpcErr == nil {
		return nil, NewRPCError(CodeInternalError, "JSON-RPC response requires either result or error", ErrInvalidEnvelope)
	}

	cleanID := bytes.TrimSpace(id)
	switch {
	case len(cleanID) == 0:
		if rpcErr == nil {
			return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC success response requires id", ErrInvalidEnvelope)
		}
		cleanID = json.RawMessage("null")
	case bytes.Equal(cleanID, []byte("null")):
		if rpcErr == nil {
			return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC success response cannot use null id", ErrInvalidEnvelope)
		}
	default:
		if err := validateRequestIDRaw(cleanID); err != nil {
			return nil, err
		}
	}

	resp := Response{
		JSONRPC: JSONRPCVersion,
		ID:      cleanID,
	}
	if rpcErr != nil {
		sanitized := *rpcErr
		sanitized.Message = cmp.Or(transport.SanitizeMessage(rpcErr.Message), defaultMessageForCode(rpcErr.Code))
		resp.Error = &sanitized
	} else {
		switch r := result.(type) {
		case json.RawMessage:
			trimmed := bytes.TrimSpace(r)
			if len(trimmed) == 0 || !json.Valid(trimmed) {
				return nil, NewRPCError(CodeInternalError, "invalid raw JSON result", ErrInvalidEnvelope)
			}
			resp.Result = trimmed
		default:
			rawRes, err := json.Marshal(result)
			if err != nil {
				return nil, fmt.Errorf("%w: marshaling result: %w", ErrInvalidEnvelope, err)
			}
			resp.Result = rawRes
		}
	}
	return json.Marshal(resp)
}

// DecodeResponse decodes and strictly validates a single JSON-RPC 2.0 response
// using default size bounds (1 MiB).
func DecodeResponse(raw []byte) (*Response, error) {
	return DecodeResponseWithOptions(raw, DecodeOptions{})
}

// DecodeResponseWithOptions decodes and strictly validates a single JSON-RPC 2.0
// response under opts.
func DecodeResponseWithOptions(raw []byte, opts DecodeOptions) (*Response, error) {
	opts = opts.normalized()
	if len(raw) > opts.MaxBytes {
		return nil, NewRPCError(CodeInvalidRequest, fmt.Sprintf("payload exceeds maximum %d bytes", opts.MaxBytes), ErrPayloadTooLarge)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, NewRPCError(CodeParseError, "empty JSON-RPC response", ErrInvalidEnvelope)
	}
	if err := validateStrictJSON(trimmed); err != nil {
		return nil, NewRPCError(CodeParseError, err.Error(), ErrInvalidEnvelope)
	}
	if trimmed[0] != '{' {
		return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC response must be a JSON object", ErrInvalidEnvelope)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, NewRPCError(CodeParseError, "malformed JSON-RPC response", ErrInvalidEnvelope)
	}

	rawVer, hasVer := fields["jsonrpc"]
	if !hasVer {
		return nil, NewRPCError(CodeInvalidRequest, `missing "jsonrpc": "2.0"`, ErrInvalidEnvelope)
	}
	var ver string
	if err := json.Unmarshal(rawVer, &ver); err != nil || ver != JSONRPCVersion {
		return nil, NewRPCError(CodeInvalidRequest, `invalid "jsonrpc" version; must be "2.0"`, ErrInvalidEnvelope)
	}

	rawRes, hasRes := fields["result"]
	rawErr, hasErr := fields["error"]
	errPresent := hasErr && !bytes.Equal(bytes.TrimSpace(rawErr), []byte("null"))
	if hasRes && errPresent {
		return nil, NewRPCError(CodeInvalidRequest, `JSON-RPC response must not include both "result" and "error"`, ErrInvalidEnvelope)
	}
	if !hasRes && !errPresent {
		return nil, NewRPCError(CodeInvalidRequest, `JSON-RPC response must include either "result" or "error"`, ErrInvalidEnvelope)
	}

	rawID, hasID := fields["id"]
	if !hasID {
		return nil, NewRPCError(CodeInvalidRequest, `JSON-RPC response missing "id"`, ErrInvalidEnvelope)
	}
	cleanID := bytes.TrimSpace(rawID)
	if bytes.Equal(cleanID, []byte("null")) {
		if !errPresent {
			return nil, NewRPCError(CodeInvalidRequest, `JSON-RPC success response cannot use null "id"`, ErrInvalidEnvelope)
		}
	} else if err := validateRequestIDRaw(cleanID); err != nil {
		return nil, err
	}

	resp := &Response{
		JSONRPC: ver,
		ID:      bytes.Clone(cleanID),
	}
	if hasRes {
		resp.Result = bytes.Clone(bytes.TrimSpace(rawRes))
	}
	if errPresent {
		var rpcErr RPCError
		if err := json.Unmarshal(rawErr, &rpcErr); err != nil {
			return nil, NewRPCError(CodeInvalidRequest, `malformed JSON-RPC "error" object`, ErrInvalidEnvelope)
		}
		rpcErr.Message = transport.SanitizeMessage(rpcErr.Message)
		rpcErr.cause = sentinelForRPCCode(rpcErr.Code)
		resp.Error = &rpcErr
	}
	return resp, nil
}

func marshalRequestID(id any) (json.RawMessage, error) {
	if id == nil {
		return nil, nil
	}
	switch v := id.(type) {
	case string:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, NewRPCError(CodeInvalidRequest, "invalid string id", ErrInvalidEnvelope)
		}
		return b, nil
	case int:
		return json.RawMessage(strconv.FormatInt(int64(v), 10)), nil
	case int8:
		return json.RawMessage(strconv.FormatInt(int64(v), 10)), nil
	case int16:
		return json.RawMessage(strconv.FormatInt(int64(v), 10)), nil
	case int32:
		return json.RawMessage(strconv.FormatInt(int64(v), 10)), nil
	case int64:
		return json.RawMessage(strconv.FormatInt(v, 10)), nil
	case uint:
		if uint64(v) > uint64(1<<63-1) {
			return nil, NewRPCError(CodeInvalidRequest, "integer id out of int64 range", ErrInvalidEnvelope)
		}
		return json.RawMessage(strconv.FormatUint(uint64(v), 10)), nil
	case uint8:
		return json.RawMessage(strconv.FormatUint(uint64(v), 10)), nil
	case uint16:
		return json.RawMessage(strconv.FormatUint(uint64(v), 10)), nil
	case uint32:
		return json.RawMessage(strconv.FormatUint(uint64(v), 10)), nil
	case uint64:
		if v > uint64(1<<63-1) {
			return nil, NewRPCError(CodeInvalidRequest, "integer id out of int64 range", ErrInvalidEnvelope)
		}
		return json.RawMessage(strconv.FormatUint(v, 10)), nil
	case json.RawMessage:
		clean := bytes.TrimSpace(v)
		if len(clean) == 0 {
			return nil, nil
		}
		if err := validateRequestIDRaw(clean); err != nil {
			return nil, err
		}
		return bytes.Clone(clean), nil
	default:
		return nil, NewRPCError(CodeInvalidRequest, "JSON-RPC id must be a string, integer, or nil", ErrInvalidEnvelope)
	}
}

func validateRequestIDRaw(clean []byte) error {
	if len(clean) == 0 {
		return NewRPCError(CodeInvalidRequest, "empty JSON-RPC id", ErrInvalidEnvelope)
	}
	switch clean[0] {
	case '"':
		var s string
		if err := json.Unmarshal(clean, &s); err != nil {
			return NewRPCError(CodeInvalidRequest, "invalid string JSON-RPC id", ErrInvalidEnvelope)
		}
		return nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		if !isStrictJSONInteger(clean) {
			return NewRPCError(CodeInvalidRequest, "JSON-RPC numeric id must be an integer (no fractional or exponent parts)", ErrInvalidEnvelope)
		}
		if _, err := strconv.ParseInt(string(clean), 10, 64); err != nil {
			return NewRPCError(CodeInvalidRequest, "JSON-RPC integer id out of range", ErrInvalidEnvelope)
		}
		return nil
	default:
		return NewRPCError(CodeInvalidRequest, "JSON-RPC id must be a string or integer", ErrInvalidEnvelope)
	}
}

func isStrictJSONInteger(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	i := 0
	if b[0] == '-' {
		i = 1
		if i == len(b) {
			return false
		}
	}
	if b[i] == '0' {
		return len(b) == i+1
	}
	if b[i] < '1' || b[i] > '9' {
		return false
	}
	for j := i + 1; j < len(b); j++ {
		if b[j] < '0' || b[j] > '9' {
			return false
		}
	}
	return true
}

func validateParamsJSON(clean []byte) error {
	if len(clean) == 0 || (clean[0] != '{' && clean[0] != '[') {
		return NewRPCError(CodeInvalidParams, `JSON-RPC "params" must be an object or array`, ErrInvalidEnvelope)
	}
	if err := validateStrictJSON(clean); err != nil {
		return NewRPCError(CodeParseError, err.Error(), ErrInvalidEnvelope)
	}
	return nil
}

// validateStrictJSON parses raw with jsontext.Decoder, rejecting syntax errors,
// duplicate object member names at any nesting depth, and trailing tokens.
func validateStrictJSON(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if err := walkStrictJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

const maxStrictJSONDepth = 64

func walkStrictJSONValue(dec *jsontext.Decoder, depth int) error {
	if depth > maxStrictJSONDepth {
		return errors.New("JSON nesting depth exceeds maximum")
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return fmt.Errorf("invalid JSON syntax: %w", err)
	}
	switch tok.Kind() {
	case '{':
		seen := make(map[string]struct{})
		for dec.PeekKind() != '}' {
			keyTok, kErr := dec.ReadToken()
			if kErr != nil {
				return fmt.Errorf("invalid JSON object key: %w", kErr)
			}
			key := keyTok.String()
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if vErr := walkStrictJSONValue(dec, depth+1); vErr != nil {
				return vErr
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return fmt.Errorf("invalid JSON object close: %w", err)
		}
		return nil
	case '[':
		for dec.PeekKind() != ']' {
			if vErr := walkStrictJSONValue(dec, depth+1); vErr != nil {
				return vErr
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return fmt.Errorf("invalid JSON array close: %w", err)
		}
		return nil
	default:
		return nil
	}
}

func defaultMessageForCode(code int) string {
	switch code {
	case CodeParseError:
		return "parse error"
	case CodeInvalidRequest:
		return "invalid request"
	case CodeMethodNotFound:
		return "method not found"
	case CodeInvalidParams:
		return "invalid params"
	case CodeOriginMismatch:
		return "origin not allowed"
	case CodeDelegationDenied:
		return "delegation denied"
	case CodeSessionExpired:
		return "session expired"
	case CodeAP2LockViolation:
		return "AP2 session lock violation"
	case CodeInvalidState:
		return "invalid lifecycle state"
	case CodePaymentRejected:
		return "payment credential rejected"
	case CodeConflict:
		return "conflict"
	default:
		return "internal error"
	}
}

func sentinelForRPCCode(code int) error {
	switch code {
	case CodeParseError, CodeInvalidRequest, CodeInvalidParams:
		return ErrInvalidEnvelope
	case CodeMethodNotFound:
		return ErrMethodNotFound
	case CodeOriginMismatch:
		return ErrOriginMismatch
	case CodeDelegationDenied:
		return ErrDelegationDenied
	case CodeSessionExpired:
		return ErrSessionExpired
	case CodeAP2LockViolation:
		return transport.ErrSessionLocked
	case CodeInvalidState:
		return ErrInvalidLifecycleState
	case CodeConflict:
		return transport.ErrConflict
	default:
		return nil
	}
}
