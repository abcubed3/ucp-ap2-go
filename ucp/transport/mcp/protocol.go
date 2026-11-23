// Package mcp implements the UCP 2026-08-25 Model Context Protocol (MCP
// 2025-06-18 Streamable HTTP JSON-RPC 2.0) client and server bindings.
package mcp

import (
	"encoding/json"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	// ProtocolVersion is the target MCP Streamable HTTP specification version.
	ProtocolVersion = "2025-06-18"
	// JSONRPCVersion is the JSON-RPC envelope version.
	JSONRPCVersion = "2.0"

	// HeaderSessionID carries the server-assigned MCP session identifier.
	HeaderSessionID = "Mcp-Session-Id"
	// HeaderProtocolVersion carries the negotiated MCP protocol version.
	HeaderProtocolVersion = "MCP-Protocol-Version"

	// MethodInitialize negotiates MCP capabilities and establishes a session.
	MethodInitialize = "initialize"
	// MethodNotificationsInitialized acknowledges client initialization readiness.
	MethodNotificationsInitialized = "notifications/initialized"
	// MethodToolsList lists all available UCP tools.
	MethodToolsList = "tools/list"
	// MethodToolsCall invokes a named UCP tool.
	MethodToolsCall = "tools/call"
)

// Standard JSON-RPC 2.0 and UCP MCP error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	CodeAppBadRequest   = -32000
	CodeAppNotFound     = -32001
	CodeAppUnauthorized = -32002
	CodeAppConflict     = -32003
	CodeAppSessionLock  = -32004
)

// All 13 UCP MCP tool names mapping to [transport.MerchantService] operations.
const (
	ToolSearchCatalog     = transport.OpSearchCatalog
	ToolLookupCatalogItem = transport.OpLookupCatalogItem
	ToolSearchLocations   = transport.OpSearchLocations
	ToolLookupLocation    = transport.OpLookupLocation
	ToolCreateCart        = transport.OpCreateCart
	ToolGetCart           = transport.OpGetCart
	ToolUpdateCart        = transport.OpUpdateCart
	ToolCancelCart        = transport.OpCancelCart
	ToolCreateCheckout    = transport.OpCreateCheckout
	ToolGetCheckout       = transport.OpGetCheckout
	ToolUpdateCheckout    = transport.OpUpdateCheckout
	ToolCompleteCheckout  = transport.OpCompleteCheckout
	ToolCancelCheckout    = transport.OpCancelCheckout
)

// RPCRequest represents a JSON-RPC 2.0 request or notification.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitzero"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitzero"`
}

// RPCResponse represents a JSON-RPC 2.0 response envelope.
type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitzero"`
	Result  json.RawMessage `json:"result,omitzero"`
	Error   *RPCError       `json:"error,omitzero"`
}

// RPCError represents a structured JSON-RPC 2.0 error payload.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitzero"`
}

// Error implements error without exposing buyer PII.
func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("mcp rpc error (%d): %s", e.Code, transport.SanitizeMessage(e.Message))
}

// ImplementationInfo describes an MCP client or server implementation.
type ImplementationInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// InitializeParams carries parameters for the MCP initialize request.
type InitializeParams struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    map[string]any     `json:"capabilities,omitzero"`
	ClientInfo      ImplementationInfo `json:"clientInfo"`
}

// ToolsCapability describes server tool listing capabilities.
type ToolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

// ServerCapabilities describes MCP capabilities supported by the server.
type ServerCapabilities struct {
	Tools *ToolsCapability `json:"tools,omitzero"`
}

// InitializeResult carries the server's response to initialize.
type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      ImplementationInfo `json:"serverInfo"`
}

// ToolDefinition describes one UCP operation exposed as an MCP tool.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ToolsListResult holds the list of tools returned by tools/list.
type ToolsListResult struct {
	Tools []ToolDefinition `json:"tools"`
}

// CallMetaUCP carries UCP protocol metadata inside params._meta.ucp.
type CallMetaUCP struct {
	Profile        string `json:"profile,omitzero"`
	IdempotencyKey string `json:"idempotency_key,omitzero"`
}

// CallMeta carries MCP _meta parameters including UCP metadata.
type CallMeta struct {
	UCP *CallMetaUCP `json:"ucp,omitzero"`
}

// ToolsCallParams carries parameters for tools/call.
type ToolsCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitzero"`
	Meta      *CallMeta       `json:"_meta,omitzero"`
}

// ToolContent represents a single content item in a tools/call result.
type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text,omitzero"`
}

// ToolsCallResult carries the structured and text results from tools/call.
type ToolsCallResult struct {
	Content           []ToolContent   `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitzero"`
	IsError           bool            `json:"isError,omitzero"`
}

// ToolDefinitions returns all 13 UCP 2026-08-25 MCP tool definitions in
// deterministic order.
func ToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        ToolSearchCatalog,
			Description: "Search merchant catalog items with optional query, category, location_id, cursor, and limit.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"category":{"type":"string"},"location_id":{"type":"string"},"cursor":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":100}}}`),
		},
		{
			Name:        ToolLookupCatalogItem,
			Description: "Look up a single catalog item by ID.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
		{
			Name:        ToolSearchLocations,
			Description: "Search store and pickup/delivery locations.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"postal_code":{"type":"string"},"country":{"type":"string"},"latitude":{"type":"number"},"longitude":{"type":"number"},"radius_meters":{"type":"integer"},"cursor":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":100}}}`),
		},
		{
			Name:        ToolLookupLocation,
			Description: "Look up a single merchant location by ID.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
		{
			Name:        ToolCreateCart,
			Description: "Create a shopping cart with line items, optional discounts, and loyalty account.",
			InputSchema: json.RawMessage(`{"type":"object","required":["currency","line_items"],"properties":{"currency":{"type":"string"},"line_items":{"type":"array"},"location_id":{"type":"string"},"discount_codes":{"type":"array"},"discounts":{"type":"object"},"loyalty":{"type":"object"}}}`),
		},
		{
			Name:        ToolGetCart,
			Description: "Retrieve a shopping cart by ID.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
		{
			Name:        ToolUpdateCart,
			Description: "Update an existing shopping cart's line items, discounts, or loyalty.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1},"line_items":{"type":"array"},"location_id":{"type":"string"},"discount_codes":{"type":"array"},"discounts":{"type":"object"},"loyalty":{"type":"object"}}}`),
		},
		{
			Name:        ToolCancelCart,
			Description: "Cancel an active shopping cart.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
		{
			Name:        ToolCreateCheckout,
			Description: "Create a checkout session from a cart or line items.",
			InputSchema: json.RawMessage(`{"type":"object","required":["currency"],"properties":{"cart_id":{"type":"string"},"currency":{"type":"string"},"line_items":{"type":"array"},"buyer":{"type":"object"},"fulfillment":{"type":"object"},"payment":{"type":"object"},"discounts":{"type":"object"},"loyalty":{"type":"object"},"risk_signals":{"type":"object"}}}`),
		},
		{
			Name:        ToolGetCheckout,
			Description: "Retrieve a checkout session by ID.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
		{
			Name:        ToolUpdateCheckout,
			Description: "Update a checkout session's fulfillment, discounts, loyalty, or payment selection.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1},"line_items":{"type":"array"},"buyer":{"type":"object"},"fulfillment":{"type":"object"},"payment":{"type":"object"},"discounts":{"type":"object"},"loyalty":{"type":"object"},"risk_signals":{"type":"object"}}}`),
		},
		{
			Name:        ToolCompleteCheckout,
			Description: "Complete a checkout session with a payment instrument or AP2 mandate proof.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1},"payment_data":{"type":"object"},"risk_signals":{"type":"object"}}}`),
		},
		{
			Name:        ToolCancelCheckout,
			Description: "Cancel a checkout session by ID.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
	}
}

func extractToolPayload(res *ToolsCallResult) []byte {
	if res == nil {
		return nil
	}
	if len(res.StructuredContent) > 0 {
		return res.StructuredContent
	}
	for _, c := range res.Content {
		if c.Type == "text" && c.Text != "" {
			return []byte(c.Text)
		}
	}
	return nil
}

func classifyMCPDecline(body []byte) (bool, string) {
	var rpcResp RPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return false, ""
	}
	var callRes ToolsCallResult
	if err := json.Unmarshal(rpcResp.Result, &callRes); err != nil {
		return false, ""
	}
	payload := extractToolPayload(&callRes)
	if len(payload) == 0 {
		return false, ""
	}
	if rec, ok, err := transport.TryDecodeRecoverableError(payload); ok && err == nil && rec != nil {
		return true, rec.Code
	}
	return false, ""
}

func defaultImplementationInfo() ImplementationInfo {
	return ImplementationInfo{
		Name:    "ucp-ap2-go",
		Version: schema.SpecVersion,
	}
}
