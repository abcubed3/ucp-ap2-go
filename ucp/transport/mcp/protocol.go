// Package mcp implements the UCP 2026-08-25 Model Context Protocol (MCP
// 2025-06-18 Streamable HTTP JSON-RPC 2.0) client and server bindings powered
// by the official github.com/modelcontextprotocol/go-sdk/mcp library.
package mcp

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/transport"
)

const (
	// SDKImplementationVersion is the server/client implementation version
	// reported in MCP initialize serverInfo/clientInfo (distinct from UCP SpecVersion).
	SDKImplementationVersion = "0.7.0"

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
	CodeAppUnprocessable    = -31007
)

// UCP MCP shopping tool names matching services/shopping/mcp.openrpc.json.
const (
	ToolSearchCatalog     = transport.OpSearchCatalog
	ToolLookupCatalog     = transport.OpLookupCatalog
	ToolGetProduct        = transport.OpGetProduct
	ToolLookupCatalogItem = transport.OpLookupCatalogItem
	ToolSearchLocations   = transport.OpSearchLocations
	ToolLookupLocation    = transport.OpLookupLocation
	ToolLookupLocations   = transport.OpLookupLocations
	ToolAsk               = transport.OpAsk
	ToolCreateCart        = transport.OpCreateCart
	ToolGetCart           = transport.OpGetCart
	ToolUpdateCart        = transport.OpUpdateCart
	ToolCancelCart        = transport.OpCancelCart
	ToolCreateCheckout    = transport.OpCreateCheckout
	ToolGetCheckout       = transport.OpGetCheckout
	ToolUpdateCheckout    = transport.OpUpdateCheckout
	ToolCompleteCheckout  = transport.OpCompleteCheckout
	ToolCancelCheckout    = transport.OpCancelCheckout
	ToolGetOrder          = transport.OpGetOrder
	ToolUpdateOrder       = transport.OpUpdateOrder
	ToolCancelOrder       = transport.OpCancelOrder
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

// RPCErrorData carries sanitized UCP HTTP/REST error metadata inside
// JSON-RPC 2.0 error.data so MCP clients recover exact HTTP status codes,
// canonical REST error codes, and fine-grained transport sentinels.
type RPCErrorData struct {
	HTTPStatus int    `json:"http_status"`
	Code       string `json:"code,omitzero"`
}

// Error implements error without exposing buyer PII.
func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("mcp rpc error (%d): %s", e.Code, transport.SanitizeMessage(e.Message))
}

// MapTransportErrorToRPCCode maps a transport or protocol error to its
// JSON-RPC 2.0 or UCP MCP application error code.
func MapTransportErrorToRPCCode(err error) int {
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
	case http.StatusUnprocessableEntity:
		return CodeAppUnprocessable
	case http.StatusBadRequest:
		return CodeInvalidParams
	default:
		return CodeInternalError
	}
}

// BuildRPCError builds a sanitized [*RPCError] from err, populating
// JSON-RPC error.data with validated HTTP status and canonical REST code.
func BuildRPCError(err error) *RPCError {
	if err == nil {
		return nil
	}
	status := transport.HTTPStatusForError(err)
	canonicalCode := sanitizeRPCErrorCode(transport.ErrorCodeForError(err))
	if canonicalCode == "" {
		canonicalCode = transport.CanonicalCodeForHTTPStatus(status)
	}
	return newRPCErrorWithCode(status, MapTransportErrorToRPCCode(err), canonicalCode, err.Error())
}

// NewRPCError builds a sanitized [*RPCError] for an explicit HTTP status code,
// JSON-RPC error code, and message, populating error.data with sanitized metadata.
func NewRPCError(statusCode, rpcCode int, message string) *RPCError {
	return newRPCErrorWithCode(statusCode, rpcCode, transport.CanonicalCodeForHTTPStatus(statusCode), message)
}

func newRPCErrorWithCode(statusCode, rpcCode int, canonicalCode, message string) *RPCError {
	rpcErr := &RPCError{
		Code:    rpcCode,
		Message: transport.SanitizeMessage(message),
	}
	if statusCode >= http.StatusBadRequest && statusCode <= 599 {
		safeCode := sanitizeRPCErrorCode(canonicalCode)
		if safeCode == "" {
			safeCode = transport.CanonicalCodeForHTTPStatus(statusCode)
		}
		if raw, err := json.Marshal(RPCErrorData{
			HTTPStatus: statusCode,
			Code:       safeCode,
		}); err == nil {
			rpcErr.Data = raw
		}
	}
	return rpcErr
}

func buildJSONRPCError(err error) *jsonrpc.Error {
	rpcErr := BuildRPCError(err)
	if rpcErr == nil {
		return nil
	}
	return &jsonrpc.Error{
		Code:    int64(rpcErr.Code),
		Message: rpcErr.Message,
		Data:    rpcErr.Data,
	}
}

// sanitizeRPCErrorCode ensures error.data.code is a bounded, canonical ASCII
// identifier without buyer PII, raw tokens, or stack traces.
func sanitizeRPCErrorCode(code string) string {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 64 {
		return ""
	}
	for i := range len(code) {
		c := code[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		isAllowedPunct := c == '_' || c == '-' || c == '.' || c == ':'
		if !isLower && !isUpper && !isDigit && !isAllowedPunct {
			return ""
		}
	}
	return code
}

func parseRPCErrorData(raw json.RawMessage) (RPCErrorData, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return RPCErrorData{}, false
	}
	var data RPCErrorData
	if err := json.Unmarshal(trimmed, &data); err != nil {
		return RPCErrorData{}, false
	}
	if data.HTTPStatus != 0 && (data.HTTPStatus < http.StatusBadRequest || data.HTTPStatus > 599) {
		return RPCErrorData{}, false
	}
	data.Code = sanitizeRPCErrorCode(data.Code)
	if data.HTTPStatus == 0 && data.Code == "" {
		return RPCErrorData{}, false
	}
	return data, true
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

// ArgumentsMetaAgent carries the UCP agent identity inside
// params.arguments.meta["ucp-agent"].
type ArgumentsMetaAgent struct {
	Profile string `json:"profile,omitzero"`
	Version string `json:"version,omitzero"`
}

// ArgumentsMeta carries UCP protocol metadata inside params.arguments.meta
// per the official UCP 2026-08-25 MCP OpenRPC specification.
type ArgumentsMeta struct {
	UCPAgent       *ArgumentsMetaAgent `json:"ucp-agent,omitzero"`
	IdempotencyKey string              `json:"idempotency-key,omitzero"`
}

// CallMetaUCP carries legacy UCP protocol metadata inside params._meta.ucp.
//
// Deprecated: Use [ArgumentsMeta] in params.arguments.meta instead.
type CallMetaUCP struct {
	Profile        string `json:"profile,omitzero"`
	IdempotencyKey string `json:"idempotency_key,omitzero"`
}

// CallMeta carries MCP _meta parameters including W3C trace context and
// optional legacy UCP metadata.
type CallMeta struct {
	UCP         *CallMetaUCP `json:"ucp,omitzero"`
	Traceparent string       `json:"traceparent,omitzero"`
	Tracestate  string       `json:"tracestate,omitzero"`
}

var (
	defaultArgumentsMetaSchema = json.RawMessage(`{"description":"UCP protocol request metadata.","properties":{"idempotency-key":{"minLength":1,"type":"string"},"ucp-agent":{"description":"Agent profile and optional UCP protocol version hint.","properties":{"profile":{"format":"uri","type":"string"},"version":{"minLength":1,"type":"string"}},"required":["profile"],"type":"object"}},"type":"object"}`)
	ap2ExtensionPropertySchema = json.RawMessage(`{"description":"AP2 v0.2 mandate proofs (checkout_mandate, payment_mandate)","type":"object"}`)
)

// ExtractArgumentsMeta extracts and strips the top-level "meta" object from
// MCP tools/call params.arguments while preserving untouched argument bytes.
func ExtractArgumentsMeta(rawArgs json.RawMessage) (json.RawMessage, *ArgumentsMeta, error) {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return rawArgs, nil, nil
	}
	top, err := schema.ParseTopLevelEnvelope(trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid arguments JSON: %w", transport.ErrInvalidRequest, err)
	}
	rawMeta, hasMeta := top["meta"]
	if !hasMeta {
		return rawArgs, nil, nil
	}
	stripped, err := schema.SpliceTopLevelFields(trimmed, nil, "meta")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: stripping arguments.meta: %w", transport.ErrInvalidRequest, err)
	}
	trimmedMeta := bytes.TrimSpace(rawMeta)
	if len(trimmedMeta) == 0 || bytes.Equal(trimmedMeta, []byte("null")) {
		return stripped, nil, nil
	}
	if trimmedMeta[0] != '{' {
		return nil, nil, fmt.Errorf("%w: arguments.meta must be a JSON object", transport.ErrInvalidRequest)
	}
	var meta ArgumentsMeta
	if err := json.Unmarshal(trimmedMeta, &meta); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid arguments.meta: %w", transport.ErrInvalidRequest, err)
	}
	return stripped, &meta, nil
}

// InjectArgumentsMeta splices a top-level "meta" object into MCP tools/call
// params.arguments while preserving existing argument bytes untouched.
func InjectArgumentsMeta(rawArgs json.RawMessage, meta *ArgumentsMeta) (json.RawMessage, error) {
	if meta == nil {
		return rawArgs, nil
	}
	clean := ArgumentsMeta{
		IdempotencyKey: strings.TrimSpace(meta.IdempotencyKey),
	}
	if meta.UCPAgent != nil {
		prof := strings.TrimSpace(meta.UCPAgent.Profile)
		ver := strings.TrimSpace(meta.UCPAgent.Version)
		if prof != "" || ver != "" {
			clean.UCPAgent = &ArgumentsMetaAgent{
				Profile: prof,
				Version: ver,
			}
		}
	}
	if clean.UCPAgent == nil && clean.IdempotencyKey == "" {
		return rawArgs, nil
	}
	metaJSON, err := json.Marshal(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling arguments.meta: %w", transport.ErrInvalidRequest, err)
	}
	base := bytes.TrimSpace(rawArgs)
	if len(base) == 0 || bytes.Equal(base, []byte("null")) {
		base = []byte("{}")
	}
	spliced, err := schema.SpliceTopLevelFields(base, map[string]json.RawMessage{"meta": metaJSON})
	if err != nil {
		return nil, fmt.Errorf("%w: injecting arguments.meta: %w", transport.ErrInvalidRequest, err)
	}
	return spliced, nil
}

// ResolveCallRequestMeta extracts UCP protocol metadata from params.arguments.meta
// (and optionally legacy params._meta.ucp when acceptLegacyMeta is true), strips
// "meta" from rawArgs before schema validation, and rejects conflicting values
// across params.arguments.meta, params._meta.ucp, and HTTP headers.
func ResolveCallRequestMeta(
	rawArgs json.RawMessage,
	paramsMeta map[string]any,
	headers http.Header,
	acceptLegacyMeta bool,
) (json.RawMessage, transport.RequestMeta, error) {
	strippedArgs, argsMeta, err := ExtractArgumentsMeta(rawArgs)
	if err != nil {
		return nil, transport.RequestMeta{}, err
	}

	var argsProfile, argsVersion, argsIdem string
	if argsMeta != nil {
		if argsMeta.UCPAgent != nil {
			argsProfile = strings.TrimSpace(argsMeta.UCPAgent.Profile)
			argsVersion = strings.TrimSpace(argsMeta.UCPAgent.Version)
		}
		argsIdem = strings.TrimSpace(argsMeta.IdempotencyKey)
	}

	var legacyProfile, legacyIdem string
	if ucpRaw, hasLegacy := paramsMeta["ucp"]; hasLegacy && ucpRaw != nil {
		ucpMap, ok := ucpRaw.(map[string]any)
		if !ok {
			if acceptLegacyMeta {
				return nil, transport.RequestMeta{}, fmt.Errorf("%w: invalid _meta.ucp payload", transport.ErrInvalidRequest)
			}
		} else {
			if prof, ok := ucpMap["profile"].(string); ok {
				legacyProfile = strings.TrimSpace(prof)
			}
			if idem, ok := ucpMap["idempotency_key"].(string); ok {
				legacyIdem = strings.TrimSpace(idem)
			}
		}
	}

	if argsProfile != "" && legacyProfile != "" && argsProfile != legacyProfile {
		return nil, transport.RequestMeta{}, fmt.Errorf("%w: conflicting arguments.meta.ucp-agent.profile and _meta.ucp.profile values", transport.ErrInvalidRequest)
	}
	if argsIdem != "" && legacyIdem != "" && argsIdem != legacyIdem {
		return nil, transport.RequestMeta{}, fmt.Errorf("%w: conflicting arguments.meta.idempotency-key and _meta.ucp.idempotency_key values", transport.ErrInvalidRequest)
	}

	resolvedProfile := argsProfile
	resolvedIdem := argsIdem
	if acceptLegacyMeta {
		resolvedProfile = cmp.Or(resolvedProfile, legacyProfile)
		resolvedIdem = cmp.Or(resolvedIdem, legacyIdem)
	}

	reqMeta := transport.RequestMeta{
		Transport:       transport.TransportMCP,
		AgentProfileURL: resolvedProfile,
		AgentVersion:    argsVersion,
		RawRequest:      strippedArgs,
	}
	var hdrIdem string
	if headers != nil {
		reqMeta.AgentProfileHeader = headers.Get("UCP-Agent")
		hdrIdem = strings.TrimSpace(headers.Get("Idempotency-Key"))
		reqMeta.Headers = headers
	}
	if hdrIdem != "" && resolvedIdem != "" && hdrIdem != resolvedIdem {
		return nil, transport.RequestMeta{}, fmt.Errorf("%w: conflicting Idempotency-Key header and MCP metadata idempotency-key values", transport.ErrInvalidRequest)
	}
	reqMeta.IdempotencyKey = cmp.Or(resolvedIdem, hdrIdem)
	return strippedArgs, reqMeta, nil
}

// ToolDefinitions returns all UCP 2026-08-25 shopping MCP tool definitions
// loaded from the embedded OpenRPC manifest in deterministic order.
func ToolDefinitions() []ToolDefinition {
	return toolDefinitions(false)
}

// CommonToolDefinitions returns all UCP 2026-08-25 common service
// (dev.ucp.common) MCP tool definitions loaded from the embedded OpenRPC
// manifest in deterministic order.
func CommonToolDefinitions() []ToolDefinition {
	return toolDefinitionsFromRegistry(spec.DefaultRegistry(), spec.BuiltinVersion20260825, spec.DefaultCommonServiceName, false)
}

// ToolDefinitionsForOperations returns MCP tool definitions loaded from the
// embedded shopping and common OpenRPC manifests and filtered to operations
// present and true in supported. When ap2Enabled is true and complete_checkout
// is supported, its inputSchema includes an "ap2" extension schema hint.
func ToolDefinitionsForOperations(supported map[string]bool, ap2Enabled bool) []ToolDefinition {
	all := mergedToolDefinitions(ap2Enabled)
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

func mergedToolDefinitions(ap2Enabled bool) []ToolDefinition {
	shopping := toolDefinitions(ap2Enabled)
	common := CommonToolDefinitions()
	if len(common) == 0 {
		return shopping
	}
	commonByName := make(map[string]ToolDefinition, len(common))
	for _, def := range common {
		commonByName[def.Name] = def
	}
	seen := make(map[string]bool, len(shopping)+len(common))
	out := make([]ToolDefinition, 0, len(shopping)+len(common))
	for _, def := range shopping {
		if override, ok := commonByName[def.Name]; ok {
			out = append(out, override)
		} else {
			out = append(out, def)
		}
		seen[def.Name] = true
	}
	for _, def := range common {
		if !seen[def.Name] {
			out = append(out, def)
			seen[def.Name] = true
		}
	}
	return out
}

func toolDefinitions(ap2Enabled bool) []ToolDefinition {
	return toolDefinitionsFromRegistry(spec.DefaultRegistry(), spec.BuiltinVersion20260825, spec.DefaultShoppingServiceName, ap2Enabled)
}

func toolDefinitionsFromRegistry(reg *spec.Registry, version, service string, ap2Enabled bool) []ToolDefinition {
	var (
		openRPCTools []spec.OpenRPCTool
		err          error
	)
	if reg != nil {
		openRPCTools, err = reg.OpenRPCTools(version, service)
	}
	if err != nil || len(openRPCTools) == 0 {
		openRPCTools, err = spec.DefaultRegistry().OpenRPCTools(spec.BuiltinVersion20260825, spec.DefaultShoppingServiceName)
		if err != nil {
			return nil
		}
	}

	out := make([]ToolDefinition, 0, len(openRPCTools))
	for _, t := range openRPCTools {
		inputSchema := enrichToolInputSchema(t.InputSchema, t.Name == ToolCompleteCheckout && ap2Enabled)
		out = append(out, ToolDefinition{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: inputSchema,
		})
	}
	return out
}

func enrichToolInputSchema(raw json.RawMessage, includeAP2 bool) json.RawMessage {
	var obj struct {
		Type       string                     `json:"type"`
		Properties map[string]json.RawMessage `json:"properties,omitempty"`
		Required   []string                   `json:"required,omitempty"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	changed := false
	if obj.Properties == nil {
		obj.Properties = make(map[string]json.RawMessage)
	}
	if _, hasMeta := obj.Properties["meta"]; !hasMeta {
		obj.Properties["meta"] = defaultArgumentsMetaSchema
		changed = true
	}
	if includeAP2 {
		if _, hasAP2 := obj.Properties["ap2"]; !hasAP2 {
			obj.Properties["ap2"] = ap2ExtensionPropertySchema
			changed = true
		}
	}
	if !changed {
		return raw
	}
	if obj.Type == "" {
		obj.Type = "object"
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return encoded
}

// onExtractMarshalFallback is an internal test hook invoked when
// extractSDKToolPayloadWithRaw falls back to json.Marshal (nil in production).
var onExtractMarshalFallback func()

func extractSDKToolPayload(res *sdkmcp.CallToolResult) []byte {
	return extractSDKToolPayloadWithRaw(res, nil, "", nil)
}

func extractSDKToolPayloadWithRaw(res *sdkmcp.CallToolResult, rawHTTPBody []byte, contentType string, rawStructuredContent []byte) []byte {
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
		}
	}
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok && strings.TrimSpace(tc.Text) != "" {
			return []byte(tc.Text)
		}
	}
	if res.StructuredContent != nil {
		if len(rawStructuredContent) > 0 {
			return rawStructuredContent
		}
		if len(rawHTTPBody) > 0 {
			if raw := extractStructuredContentFromHTTPBody(contentType, rawHTTPBody); len(raw) > 0 {
				return raw
			}
		}
		if onExtractMarshalFallback != nil {
			onExtractMarshalFallback()
		}
		if raw, err := json.Marshal(res.StructuredContent); err == nil && len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
			return raw
		}
	}
	return nil
}

func isEventStreamContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mediaType == "text/event-stream"
}

func extractStructuredContentFromHTTPBody(contentType string, body []byte) []byte {
	if isEventStreamContentType(contentType) {
		var dataLines []string
		extract := func() []byte {
			if len(dataLines) == 0 {
				return nil
			}
			payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
			dataLines = dataLines[:0]
			if payload == "" || payload == "[DONE]" {
				return nil
			}
			return extractStructuredContentFromJSON([]byte(payload))
		}
		scanner := bufio.NewScanner(bytes.NewReader(body))
		scanner.Buffer(make([]byte, 0, 4096), len(body)+64)
		for scanner.Scan() {
			line := strings.TrimSuffix(scanner.Text(), "\r")
			if line == "" {
				if raw := extract(); len(raw) > 0 {
					return raw
				}
				continue
			}
			if rest, ok := strings.CutPrefix(line, "data:"); ok {
				dataLines = append(dataLines, strings.TrimPrefix(rest, " "))
			}
		}
		return extract()
	}
	return extractStructuredContentFromJSON(body)
}

// sseStructuredContentParser incrementally parses text/event-stream bytes and
// invokes onStructuredContent whenever a completed event frame carries a
// non-null JSON-RPC result.structuredContent payload. Memory is bounded to
// maxFrameBytes per event frame while total stream size remains unbounded.
type sseStructuredContentParser struct {
	maxFrameBytes       int64
	onStructuredContent func([]byte)

	lineBuf       []byte
	lineOverflow  bool
	dataBuf       []byte
	hasDataLine   bool
	frameOverflow bool
}

func newSSEStructuredContentParser(maxFrameBytes int64, onStructuredContent func([]byte)) *sseStructuredContentParser {
	if maxFrameBytes <= 0 {
		maxFrameBytes = transport.DefaultMaxResponseBytes
	}
	return &sseStructuredContentParser{
		maxFrameBytes:       maxFrameBytes,
		onStructuredContent: onStructuredContent,
	}
}

func (p *sseStructuredContentParser) Write(chunk []byte) {
	maxLineBytes := p.maxFrameBytes + int64(len("data: ")) + 1
	for len(chunk) > 0 {
		nl := bytes.IndexByte(chunk, '\n')
		var seg []byte
		if nl >= 0 {
			seg = chunk[:nl]
			chunk = chunk[nl+1:]
		} else {
			seg = chunk
			chunk = nil
		}

		if !p.lineOverflow {
			if int64(len(p.lineBuf))+int64(len(seg)) > maxLineBytes {
				if lineCouldBeDataField(p.lineBuf, seg) {
					p.frameOverflow = true
					p.dataBuf = p.dataBuf[:0]
				}
				p.lineOverflow = true
				p.lineBuf = p.lineBuf[:0]
			} else {
				p.lineBuf = append(p.lineBuf, seg...)
			}
		}

		if nl >= 0 {
			if p.lineOverflow {
				p.lineOverflow = false
				p.lineBuf = p.lineBuf[:0]
			} else {
				p.processLine(p.lineBuf)
				p.lineBuf = p.lineBuf[:0]
			}
		}
	}
}

func (p *sseStructuredContentParser) Flush() {
	if !p.lineOverflow && len(p.lineBuf) > 0 {
		p.processLine(p.lineBuf)
	}
	p.lineBuf = p.lineBuf[:0]
	p.lineOverflow = false
	p.dispatchEvent()
}

func (p *sseStructuredContentParser) processLine(line []byte) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) == 0 {
		p.dispatchEvent()
		return
	}
	rest, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return
	}
	if len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	if p.frameOverflow {
		return
	}
	needed := int64(len(p.dataBuf)) + int64(len(rest))
	if p.hasDataLine {
		needed++
	}
	if needed > p.maxFrameBytes {
		p.frameOverflow = true
		p.dataBuf = p.dataBuf[:0]
		return
	}
	if p.hasDataLine {
		p.dataBuf = append(p.dataBuf, '\n')
	}
	p.dataBuf = append(p.dataBuf, rest...)
	p.hasDataLine = true
}

func (p *sseStructuredContentParser) dispatchEvent() {
	if p.hasDataLine && !p.frameOverflow {
		payload := bytes.TrimSpace(p.dataBuf)
		if len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]")) {
			if raw := extractStructuredContentFromJSON(payload); len(raw) > 0 && p.onStructuredContent != nil {
				p.onStructuredContent(bytes.Clone(raw))
			}
		}
	}
	p.dataBuf = p.dataBuf[:0]
	p.hasDataLine = false
	p.frameOverflow = false
}

func lineCouldBeDataField(prefix, next []byte) bool {
	const dataPrefix = "data:"
	if len(prefix) >= len(dataPrefix) {
		return bytes.HasPrefix(prefix, []byte(dataPrefix))
	}
	var head [len(dataPrefix)]byte
	n := copy(head[:], prefix)
	n += copy(head[n:], next)
	return n >= len(dataPrefix) && string(head[:len(dataPrefix)]) == dataPrefix
}

func extractStructuredContentFromJSON(body []byte) []byte {
	var rpcResp struct {
		Result struct {
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil
	}
	trimmed := bytes.TrimSpace(rpcResp.Result.StructuredContent)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return trimmed
}

func classifyMCPDeclineResponseWithOptions(contentType string, body []byte, opts discovery.URLValidationOptions) (bool, string) {
	if isEventStreamContentType(contentType) {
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
