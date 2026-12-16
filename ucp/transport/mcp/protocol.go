// Package mcp implements the UCP 2026-08-25 Model Context Protocol (MCP
// 2025-06-18 Streamable HTTP JSON-RPC 2.0) client and server bindings powered
// by the official github.com/modelcontextprotocol/go-sdk/mcp library.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const (
	// SDKImplementationVersion is the server/client implementation version
	// reported in MCP initialize serverInfo/clientInfo (distinct from UCP SpecVersion).
	SDKImplementationVersion = "0.1.0"

	// ProtocolVersion is the target MCP Streamable HTTP specification version.
	ProtocolVersion = "2025-06-18"
	// JSONRPCVersion is the JSON-RPC envelope version.
	JSONRPCVersion = "2.0"

	// HeaderSessionID carries the server-assigned MCP session identifier.
	HeaderSessionID = "Mcp-Session-Id"
	// HeaderProtocolVersion carries the negotiated MCP protocol version.
	HeaderProtocolVersion = "MCP-Protocol-Version"

	// MetaTraceparentKey is the top-level W3C traceparent carrier key in params._meta.
	MetaTraceparentKey = "traceparent"
	// MetaTracestateKey is the top-level W3C tracestate carrier key in params._meta.
	MetaTracestateKey = "tracestate"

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

	// Application-defined UCP MCP error codes (outside JSON-RPC 2.0 reserved -32768..-32000).
	CodeAppBadRequest       = -31000
	CodeAppNotFound         = -31001
	CodeAppUnauthorized     = -31002
	CodeAppConflict         = -31003
	CodeAppSessionLock      = -31004
	CodeAppCapacityExceeded = -31005
	CodeAppForbidden        = -31006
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

// RPCRequest represents a JSON-RPC 2.0 request or notification envelope.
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

// CallMetaUCP carries UCP protocol metadata inside params._meta.ucp.
type CallMetaUCP struct {
	Profile        string `json:"profile,omitzero"`
	IdempotencyKey string `json:"idempotency_key,omitzero"`
}

// CallMeta carries MCP _meta parameters including UCP metadata and W3C trace context.
type CallMeta struct {
	UCP         *CallMetaUCP `json:"ucp,omitzero"`
	Traceparent string       `json:"traceparent,omitzero"`
	Tracestate  string       `json:"tracestate,omitzero"`
}

// ToolDefinitions returns all 13 UCP 2026-08-25 MCP tool definitions in
// deterministic order.
func ToolDefinitions() []ToolDefinition {
	return toolDefinitions(false)
}

// ToolDefinitionsForOperations returns MCP tool definitions filtered to
// operations present and true in supported. When ap2Enabled is true and
// complete_checkout is supported, its inputSchema includes an "ap2" extension
// schema hint.
func ToolDefinitionsForOperations(supported map[string]bool, ap2Enabled bool) []ToolDefinition {
	all := toolDefinitions(ap2Enabled)
	if len(supported) == 0 {
		return nil
	}
	out := make([]ToolDefinition, 0, len(supported))
	for _, def := range all {
		if supported[def.Name] {
			out = append(out, def)
		}
	}
	return out
}

func toolDefinitions(ap2Enabled bool) []ToolDefinition {
	completeSchema := json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1},"payment_data":{"type":"object"},"risk_signals":{"type":"object"}}}`)
	if ap2Enabled {
		completeSchema = json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1},"payment_data":{"type":"object"},"risk_signals":{"type":"object"},"ap2":{"type":"object","description":"AP2 v0.2 mandate proofs (checkout_mandate, payment_mandate)"}}}`)
	}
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
			InputSchema: completeSchema,
		},
		{
			Name:        ToolCancelCheckout,
			Description: "Cancel a checkout session by ID.",
			InputSchema: json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string","minLength":1}}}`),
		},
	}
}

func extractSDKToolPayload(res *sdkmcp.CallToolResult) []byte {
	if res == nil {
		return nil
	}
	if res.StructuredContent != nil {
		switch v := res.StructuredContent.(type) {
		case json.RawMessage:
			if len(v) > 0 {
				return v
			}
		case []byte:
			if len(v) > 0 {
				return v
			}
		default:
			if raw, err := json.Marshal(v); err == nil && len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
				return raw
			}
		}
	}
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok && tc.Text != "" {
			return []byte(tc.Text)
		}
	}
	return nil
}

func classifyMCPDeclineResponseWithOptions(contentType string, body []byte, opts discovery.URLValidationOptions) (bool, string) {
	mediaType := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(mediaType, ';'); semi >= 0 {
		mediaType = strings.TrimSpace(mediaType[:semi])
	}
	if mediaType == "text/event-stream" {
		var dataLines []string
		check := func() (bool, string) {
			if len(dataLines) == 0 {
				return false, ""
			}
			payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
			dataLines = dataLines[:0]
			if payload == "" || payload == "[DONE]" {
				return false, ""
			}
			return classifyMCPDeclineJSONWithOptions([]byte(payload), opts)
		}
		scanner := bufio.NewScanner(bytes.NewReader(body))
		scanner.Buffer(make([]byte, 0, 4096), len(body)+64)
		for scanner.Scan() {
			line := strings.TrimSuffix(scanner.Text(), "\r")
			if line == "" {
				if ok, code := check(); ok {
					return true, code
				}
				continue
			}
			if rest, ok := strings.CutPrefix(line, "data:"); ok {
				dataLines = append(dataLines, strings.TrimPrefix(rest, " "))
			}
		}
		return check()
	}
	return classifyMCPDeclineJSONWithOptions(body, opts)
}

func classifyMCPDeclineJSONWithOptions(body []byte, opts discovery.URLValidationOptions) (bool, string) {
	var rpcResp RPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return false, ""
	}
	var callRes struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(rpcResp.Result, &callRes); err != nil {
		return false, ""
	}
	payload := callRes.StructuredContent
	if len(payload) == 0 {
		for _, c := range callRes.Content {
			if c.Type == "text" && c.Text != "" {
				payload = []byte(c.Text)
				break
			}
		}
	}
	if len(payload) == 0 {
		return false, ""
	}
	if rec, ok, err := transport.TryDecodeRecoverableErrorWithOptions(payload, opts); ok && err == nil && rec != nil {
		return true, rec.Code
	}
	return false, ""
}

func defaultImplementation() *sdkmcp.Implementation {
	return &sdkmcp.Implementation{
		Name:    "ucp-ap2-go",
		Version: SDKImplementationVersion,
	}
}
