// Package a2a implements the Universal Commerce Protocol (UCP 2026-08-25)
// Agent2Agent (A2A) transport binding, including SSRF-hardened Agent Card
// discovery and publishing, bidirectional a2a.ucp.* and AP2 DataPart marshaling,
// an inbound JSON-RPC 2.0 server backed by [transport.EnvelopeEngine], and an
// outbound [transport.CommerceClient] and [transport.A2ATransportAdapter].
package a2a

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ap2a2a "github.com/abcubed3/ucp-ap2-go/ap2/a2a"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	// ProtocolVersion is the target A2A protocol version advertised on Agent Cards.
	ProtocolVersion = "1.0"
	// ProtocolBindingJSONRPC identifies the A2A JSON-RPC 2.0 protocol binding.
	ProtocolBindingJSONRPC = "JSONRPC"
	// ProtocolBindingGRPC identifies the A2A gRPC / Connect protocol binding.
	ProtocolBindingGRPC = "GRPC"
	// JSONRPCVersion is the JSON-RPC envelope version.
	JSONRPCVersion = "2.0"

	// WellKnownAgentCardPath is the standard RFC 8615 Agent Card discovery path.
	WellKnownAgentCardPath = "/.well-known/agent-card.json"

	// DefaultExtensionURI is the canonical UCP 2026-08-25 A2A extension URI.
	DefaultExtensionURI = "https://ucp.dev/" + schema.SpecVersion + "/specification/reference"
	// AP2ExtensionURI is the canonical AP2 v0.2 A2A extension URI.
	AP2ExtensionURI = ap2a2a.ExtensionURI
	// AP2ExtensionURIV1 is the upstream AP2 v1 A2A extension URI.
	AP2ExtensionURIV1 = ap2a2a.ExtensionURIV1

	// HeaderA2AExtensions carries active A2A extension URIs on HTTP requests and responses.
	HeaderA2AExtensions = "X-A2A-Extensions"

	// MetadataExtensionKey identifies an extension URI in DataPart metadata.
	MetadataExtensionKey = ap2a2a.MetadataExtensionKey

	// MethodMessageSend submits an A2A message and returns a Task.
	MethodMessageSend = "message/send"
	// MethodTasksSend is a legacy A2A alias for message/send accepted for interoperability.
	MethodTasksSend = "tasks/send"
	// MethodTasksGet retrieves an A2A task by ID.
	MethodTasksGet = "tasks/get"
	// MethodTasksCancel cancels an active A2A task by ID.
	MethodTasksCancel = "tasks/cancel"

	// PartKindData is the canonical A2A structured data part discriminator.
	PartKindData = "data"
	// PartKindText is the canonical A2A plain-text part discriminator.
	PartKindText = "text"

	// RoleUser identifies messages sent by the shopping agent / platform.
	RoleUser = "user"
	// RoleAgent identifies messages produced by the merchant business agent.
	RoleAgent = "agent"

	// EntityKindMessage is the canonical A2A Message kind discriminator.
	EntityKindMessage = "message"
	// EntityKindTask is the canonical A2A Task kind discriminator.
	EntityKindTask = "task"
)

// Canonical a2a.ucp.* DataPart keys for UCP commerce entities and actions.
const (
	DataKeyAction          = "a2a.ucp.action"
	DataKeyCheckout        = "a2a.ucp.checkout"
	DataKeyCheckoutPayment = "a2a.ucp.checkout.payment"
	DataKeyCart            = "a2a.ucp.cart"
	DataKeyCatalog         = "a2a.ucp.catalog"
	DataKeyLocation        = "a2a.ucp.location"
	DataKeyAsk             = "a2a.ucp.ask"
	DataKeyOrder           = "a2a.ucp.order"
	DataKeyError           = "a2a.ucp.error"
	DataKeyMeta            = "a2a.ucp.meta"
)

// Standard JSON-RPC 2.0, A2A, and UCP application error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// Standard A2A JSON-RPC error codes.
	CodeTaskNotFound         = -32001
	CodeTaskNotCancelable    = -32002
	CodeUnsupportedOperation = -32004

	// Application-defined UCP error codes (aligned with ucp/transport/mcp).
	CodeAppBadRequest       = -31000
	CodeAppNotFound         = -31001
	CodeAppUnauthorized     = -31002
	CodeAppConflict         = -31003
	CodeAppSessionLock      = -31004
	CodeAppCapacityExceeded = -31005
	CodeAppForbidden        = -31006
	CodeAppUnprocessable    = -31007
)

// TaskState represents the lifecycle state of an A2A Task.
type TaskState string

// Standard A2A Task lifecycle states.
const (
	TaskStateSubmitted     TaskState = "submitted"
	TaskStateWorking       TaskState = "working"
	TaskStateInputRequired TaskState = "input-required"
	TaskStateCompleted     TaskState = "completed"
	TaskStateCanceled      TaskState = "canceled"
	TaskStateFailed        TaskState = "failed"
	TaskStateRejected      TaskState = "rejected"
	TaskStateUnknown       TaskState = "unknown"
)

var (
	// ErrInvalidAgentCard indicates a malformed or invalid A2A Agent Card.
	ErrInvalidAgentCard = errors.New("a2a: invalid agent card")
	// ErrInvalidDataPart indicates a missing, malformed, or incompatible A2A DataPart.
	ErrInvalidDataPart = errors.New("a2a: invalid DataPart")
	// ErrMissingExtension indicates a required UCP A2A extension URI was not negotiated or advertised.
	ErrMissingExtension = errors.New("a2a: missing UCP extension URI")
	// ErrTaskNotFound indicates the requested A2A task does not exist.
	ErrTaskNotFound = errors.New("a2a: task not found")
	// ErrTaskNotCancelable indicates the requested A2A task cannot be canceled.
	ErrTaskNotCancelable = errors.New("a2a: task not cancelable")
)

// ExtensionURIForVersion returns the canonical UCP A2A extension URI for version
// (defaulting to [schema.SpecVersion] when version is empty).
func ExtensionURIForVersion(version string) string {
	ver := cmp.Or(strings.TrimSpace(version), schema.SpecVersion)
	return "https://ucp.dev/" + ver + "/specification/reference"
}

// RPCRequest represents a JSON-RPC 2.0 request envelope for A2A methods.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitzero"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitzero"`
}

// RPCResponse represents a JSON-RPC 2.0 response envelope for A2A methods.
type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitzero"`
	Result  json.RawMessage `json:"result,omitzero"`
	Error   *RPCError       `json:"error,omitzero"`
}

// RPCError represents a structured JSON-RPC 2.0 error payload.
type RPCError struct {
	Code      int             `json:"code"`
	Message   string          `json:"message"`
	Data      json.RawMessage `json:"data,omitzero"`
	RequestID string          `json:"-"`
	cause     error
}

// Error implements error without exposing buyer PII.
func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	base := fmt.Sprintf("a2a rpc error (%d): %s", e.Code, transport.SanitizeMessage(e.Message))
	if reqID := transport.SanitizeRequestID(e.RequestID); reqID != "" {
		return fmt.Sprintf("%s (request_id=%s)", base, reqID)
	}
	return base
}

// Unwrap returns any mapped transport sentinel error.
func (e *RPCError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Part represents an A2A message or artifact part. On decode, both "kind"
// (canonical A2A / UCP 2026-08-25) and "type" (legacy A2A / ap2/a2a)
// discriminators are accepted; on encode, "kind" is emitted canonically.
// Data values remain raw JSON bytes to preserve wire-byte integrity for AP2 JCS signing.
type Part struct {
	Kind     string                     `json:"kind,omitzero"`
	Type     string                     `json:"type,omitzero"`
	Text     string                     `json:"text,omitzero"`
	Data     map[string]json.RawMessage `json:"data,omitzero"`
	Metadata map[string]any             `json:"metadata,omitzero"`
}

// EffectiveKind returns the resolved part discriminator ("data", "text", etc.),
// returning an error if both kind and type are populated with conflicting values.
func (p Part) EffectiveKind() (string, error) {
	k := strings.TrimSpace(p.Kind)
	t := strings.TrimSpace(p.Type)
	if k != "" && t != "" && k != t {
		return "", fmt.Errorf("%w: conflicting part kind %q and type %q", ErrInvalidDataPart, k, t)
	}
	return cmp.Or(k, t), nil
}

// Message represents an A2A user or agent message carrying text and DataParts.
type Message struct {
	Kind      string         `json:"kind,omitzero"`
	Role      string         `json:"role"`
	Parts     []Part         `json:"parts"`
	MessageID string         `json:"messageId,omitzero"`
	TaskID    string         `json:"taskId,omitzero"`
	ContextID string         `json:"contextId,omitzero"`
	Metadata  map[string]any `json:"metadata,omitzero"`
}

// TaskStatus describes the current execution state and optional status message of a [Task].
type TaskStatus struct {
	State     TaskState `json:"state"`
	Message   *Message  `json:"message,omitzero"`
	Timestamp string    `json:"timestamp,omitzero"`
}

// Artifact holds structured output parts generated by an A2A task.
type Artifact struct {
	ArtifactID  string         `json:"artifactId,omitzero"`
	Name        string         `json:"name,omitzero"`
	Description string         `json:"description,omitzero"`
	Parts       []Part         `json:"parts"`
	Metadata    map[string]any `json:"metadata,omitzero"`
}

// Task represents an A2A task returned by message/send, tasks/get, or tasks/cancel.
type Task struct {
	Kind      string         `json:"kind,omitzero"`
	ID        string         `json:"id"`
	ContextID string         `json:"contextId,omitzero"`
	Status    TaskStatus     `json:"status"`
	Artifacts []Artifact     `json:"artifacts,omitzero"`
	History   []Message      `json:"history,omitzero"`
	Metadata  map[string]any `json:"metadata,omitzero"`
}

// SendMessageParams carries JSON-RPC parameters for message/send (and tasks/send).
type SendMessageParams struct {
	ID       string         `json:"id,omitzero"`
	Message  Message        `json:"message"`
	Metadata map[string]any `json:"metadata,omitzero"`
}

// TaskQueryParams carries JSON-RPC parameters for tasks/get and tasks/cancel.
type TaskQueryParams struct {
	ID            string `json:"id"`
	HistoryLength int    `json:"historyLength,omitzero"`
}

// RequestMetaAgent carries UCP agent identity inside a2a.ucp.meta.
type RequestMetaAgent struct {
	Profile string `json:"profile,omitzero"`
	Version string `json:"version,omitzero"`
}

// RequestMetaData carries optional UCP protocol metadata inside a DataPart's a2a.ucp.meta entry.
type RequestMetaData struct {
	ID             string            `json:"id,omitzero"`
	IdempotencyKey string            `json:"idempotency_key,omitzero"`
	UCPAgent       *RequestMetaAgent `json:"ucp_agent,omitzero"`
}

// DataKeyForOperation returns the canonical a2a.ucp.* request and response
// DataPart keys for a standard UCP operation identifier.
func DataKeyForOperation(op string) (reqKey, respKey string) {
	switch op {
	case transport.OpCompleteCheckout:
		return DataKeyCheckoutPayment, DataKeyCheckout
	case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout, transport.OpCancelCheckout:
		return DataKeyCheckout, DataKeyCheckout
	case transport.OpCreateCart, transport.OpGetCart, transport.OpUpdateCart, transport.OpCancelCart:
		return DataKeyCart, DataKeyCart
	case transport.OpSearchCatalog, transport.OpLookupCatalog, transport.OpGetProduct, transport.OpLookupCatalogItem:
		return DataKeyCatalog, DataKeyCatalog
	case transport.OpSearchLocations, transport.OpLookupLocation, transport.OpLookupLocations:
		return DataKeyLocation, DataKeyLocation
	case transport.OpAsk:
		return DataKeyAsk, DataKeyAsk
	case transport.OpGetOrder, transport.OpUpdateOrder, transport.OpCancelOrder:
		return DataKeyOrder, DataKeyOrder
	default:
		return DataKeyCheckout, DataKeyCheckout
	}
}

// MapCheckoutStatusToTaskState maps a UCP checkout status string to its canonical A2A [TaskState].
func MapCheckoutStatusToTaskState(status string) TaskState {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed":
		return TaskStateCompleted
	case "canceled", "cancelled":
		return TaskStateCanceled
	case "incomplete", "requires_escalation":
		return TaskStateInputRequired
	case "ready_for_complete", "complete_in_progress":
		return TaskStateWorking
	default:
		return TaskStateWorking
	}
}
