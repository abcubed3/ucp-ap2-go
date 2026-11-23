package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

const maxPaginationPages = 1000

// ClientOption configures an MCP Streamable HTTP [Client].
type ClientOption func(*Client)

// WithHTTPClient injects a custom *http.Client (HTTP redirects remain blocked).
func WithHTTPClient(client *http.Client) ClientOption {
	return func(c *Client) { c.cfg.HTTPClient = client }
}

// WithAllowPrivateNetworks permits loopback and private network targets for local testing.
func WithAllowPrivateNetworks(allow bool) ClientOption {
	return func(c *Client) { c.cfg.AllowPrivateNetworks = allow }
}

// WithAgentProfileURL sets the agent profile URL sent in params._meta.ucp.profile
// (and UCP-Agent header for RFC 9421 request signing).
func WithAgentProfileURL(profileURL string) ClientOption {
	return func(c *Client) { c.cfg.AgentProfileURL = profileURL }
}

// WithSigningKey enables RFC 9421 ecdsa-p256-sha256 request signing on outbound requests.
func WithSigningKey(keyID string, priv *ecdsa.PrivateKey) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningKey = priv
		c.cfg.SigningSigner = nil
	}
}

// WithSigner enables RFC 9421 ecdsa-p256-sha256 request signing using a [crypto.Signer] (such as KMS or HSM).
func WithSigner(keyID string, signer crypto.Signer) ClientOption {
	return func(c *Client) {
		c.cfg.SigningKeyID = keyID
		c.cfg.SigningSigner = signer
		c.cfg.SigningKey = nil
	}
}

// WithClock overrides the clock used for retry timing, request signatures, and telemetry.
func WithClock(clock func() time.Time) ClientOption {
	return func(c *Client) {
		if clock != nil {
			c.cfg.Clock = clock
		}
	}
}

// WithTelemetryHook attaches a [telemetry.Hook] to receive client transport events.
func WithTelemetryHook(hook telemetry.Hook) ClientOption {
	return func(c *Client) { c.cfg.TelemetryHook = hook }
}

// WithRetryBackoffs overrides the transient 429/502/503/504 retry backoff schedule.
func WithRetryBackoffs(delays []time.Duration) ClientOption {
	return func(c *Client) {
		if delays != nil {
			c.cfg.RetryBackoffs = slices.Clone(delays)
		}
	}
}

// WithRequestTimeout sets the per-attempt timeout when ctx carries no deadline.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.cfg.RequestTimeout = d
		}
	}
}

type initCall struct {
	done chan struct{}
	res  *InitializeResult
	err  error
}

// Client implements [transport.CommerceClient] over MCP 2025-06-18 Streamable
// HTTP JSON-RPC 2.0.
type Client struct {
	endpoint string
	cfg      transport.HTTPClientConfig

	nextID atomic.Int64

	sessionID atomic.Pointer[string]

	initMu       sync.Mutex
	inflightInit *initCall
}

var _ transport.CommerceClient = (*Client)(nil)

// NewClient constructs a UCP MCP Streamable HTTP client bound to endpoint.
func NewClient(endpoint string, opts ...ClientOption) (*Client, error) {
	u, err := discovery.ValidateEndpointURL(endpoint)
	if err != nil {
		return nil, fmt.Errorf("mcp: invalid endpoint %q: %w", endpoint, err)
	}
	c := &Client{
		endpoint: u.String(),
		cfg: transport.HTTPClientConfig{
			ClassifyDecline: classifyMCPDecline,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.cfg.AgentProfileURL != "" {
		au, err := discovery.ValidateHTTPSURL(c.cfg.AgentProfileURL)
		if err != nil {
			return nil, fmt.Errorf("mcp: invalid agent profile URL %q: %w", c.cfg.AgentProfileURL, err)
		}
		c.cfg.AgentProfileURL = au.String()
	}
	c.cfg.Normalize()
	return c, nil
}

// SessionID returns the active Mcp-Session-Id negotiated with the server.
func (c *Client) SessionID() string {
	if p := c.sessionID.Load(); p != nil {
		return *p
	}
	return ""
}

func (c *Client) setSessionID(sid string) {
	cp := sid
	c.sessionID.Store(&cp)
}

func (c *Client) clearSessionID(expected string) {
	for {
		cur := c.sessionID.Load()
		if cur == nil || *cur != expected {
			return
		}
		if c.sessionID.CompareAndSwap(cur, nil) {
			return
		}
	}
}

// Initialize performs the MCP 2025-06-18 initialize handshake and stores the
// returned Mcp-Session-Id header.
func (c *Client) Initialize(ctx context.Context) (*InitializeResult, error) {
	return c.doInitialize(ctx, true)
}

func (c *Client) ensureInitialized(ctx context.Context) (string, error) {
	if sid := c.SessionID(); sid != "" {
		return sid, nil
	}
	if _, err := c.doInitialize(ctx, false); err != nil {
		return "", err
	}
	return c.SessionID(), nil
}

func (c *Client) doInitialize(ctx context.Context, force bool) (*InitializeResult, error) {
	c.initMu.Lock()
	if !force {
		if sid := c.SessionID(); sid != "" {
			c.initMu.Unlock()
			return nil, nil
		}
	}
	if call := c.inflightInit; call != nil {
		c.initMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.done:
			return call.res, call.err
		}
	}
	call := &initCall{done: make(chan struct{})}
	c.inflightInit = call
	c.initMu.Unlock()

	res, err := c.performInitialize(ctx)
	call.res = res
	call.err = err
	close(call.done)

	c.initMu.Lock()
	if c.inflightInit == call {
		c.inflightInit = nil
	}
	c.initMu.Unlock()
	return res, err
}

func (c *Client) performInitialize(ctx context.Context) (*InitializeResult, error) {
	params := InitializeParams{
		ProtocolVersion: ProtocolVersion,
		Capabilities:    map[string]any{},
		ClientInfo:      defaultImplementationInfo(),
	}
	header, rawRes, err := c.rpcCall(ctx, "", MethodInitialize, MethodInitialize, params)
	if err != nil {
		return nil, err
	}
	var res InitializeResult
	if err := json.Unmarshal(rawRes, &res); err != nil {
		return nil, fmt.Errorf("mcp: decoding initialize result: %w", err)
	}
	sid := header.Get(HeaderSessionID)
	if sid != "" {
		c.setSessionID(sid)
	}
	_ = c.sendNotification(ctx, sid, MethodNotificationsInitialized)
	return &res, nil
}

// ListTools calls tools/list and returns the server's advertised MCP tools.
func (c *Client) ListTools(ctx context.Context) ([]ToolDefinition, error) {
	sid, err := c.ensureInitialized(ctx)
	if err != nil {
		return nil, err
	}
	_, rawRes, err := c.rpcCall(ctx, sid, MethodToolsList, MethodToolsList, struct{}{})
	if err != nil {
		return nil, err
	}
	var res ToolsListResult
	if err := json.Unmarshal(rawRes, &res); err != nil {
		return nil, fmt.Errorf("mcp: decoding tools/list result: %w", err)
	}
	return res.Tools, nil
}

// SearchCatalog iterates across paginated results via the search_catalog tool.
func (c *Client) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) iter.Seq2[*schema.CatalogItem, error] {
	return func(yield func(*schema.CatalogItem, error) bool) {
		var curReq schema.CatalogSearchRequest
		if req != nil {
			curReq = *req
		}
		seenCursors := make(map[string]struct{})
		if curReq.Cursor != "" {
			seenCursors[curReq.Cursor] = struct{}{}
		}
		for page := 0; page < maxPaginationPages; page++ {
			resp, err := callToolJSON[schema.CatalogSearchResponse](ctx, c, ToolSearchCatalog, &curReq, false)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range resp.Items {
				item := resp.Items[i]
				if !yield(&item, nil) {
					return
				}
			}
			if resp.NextCursor == "" {
				return
			}
			if _, seen := seenCursors[resp.NextCursor]; seen {
				return
			}
			seenCursors[resp.NextCursor] = struct{}{}
			curReq.Cursor = resp.NextCursor
		}
	}
}

// LookupCatalogItem invokes the lookup_catalog_item tool.
func (c *Client) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: catalog item id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.CatalogItem](ctx, c, ToolLookupCatalogItem, map[string]string{"id": id}, false)
}

// SearchLocations iterates across paginated results via the search_locations tool.
func (c *Client) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) iter.Seq2[*schema.Location, error] {
	return func(yield func(*schema.Location, error) bool) {
		var curReq schema.LocationSearchRequest
		if req != nil {
			curReq = *req
		}
		seenCursors := make(map[string]struct{})
		if curReq.Cursor != "" {
			seenCursors[curReq.Cursor] = struct{}{}
		}
		for page := 0; page < maxPaginationPages; page++ {
			resp, err := callToolJSON[schema.LocationSearchResponse](ctx, c, ToolSearchLocations, &curReq, false)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range resp.Locations {
				loc := resp.Locations[i]
				if !yield(&loc, nil) {
					return
				}
			}
			if resp.NextCursor == "" {
				return
			}
			if _, seen := seenCursors[resp.NextCursor]; seen {
				return
			}
			seenCursors[resp.NextCursor] = struct{}{}
			curReq.Cursor = resp.NextCursor
		}
	}
}

// LookupLocation invokes the lookup_location tool.
func (c *Client) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: location id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Location](ctx, c, ToolLookupLocation, map[string]string{"id": id}, false)
}

// CreateCart invokes the create_cart tool.
func (c *Client) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create cart request is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Cart](ctx, c, ToolCreateCart, req, true)
}

// GetCart invokes the get_cart tool.
func (c *Client) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Cart](ctx, c, ToolGetCart, map[string]string{"id": id}, false)
}

// UpdateCart invokes the update_cart tool.
func (c *Client) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: cart id and request are required", transport.ErrInvalidRequest)
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	return callToolJSON[schema.Cart](ctx, c, ToolUpdateCart, args, true)
}

// CancelCart invokes the cancel_cart tool.
func (c *Client) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: cart id is required", transport.ErrInvalidRequest)
	}
	return callToolJSON[schema.Cart](ctx, c, ToolCancelCart, map[string]string{"id": id}, true)
}

// CreateCheckout invokes the create_checkout tool.
func (c *Client) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: create checkout request is required", transport.ErrInvalidRequest)
	}
	raw, err := c.callToolRaw(ctx, ToolCreateCheckout, req, true)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponse(raw)
}

// GetCheckout invokes the get_checkout tool.
func (c *Client) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	raw, err := c.callToolRaw(ctx, ToolGetCheckout, map[string]string{"id": id}, false)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponse(raw)
}

// UpdateCheckout invokes the update_checkout tool.
func (c *Client) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if id == "" || req == nil {
		return nil, fmt.Errorf("%w: checkout id and request are required", transport.ErrInvalidRequest)
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	raw, err := c.callToolRaw(ctx, ToolUpdateCheckout, args, true)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponse(raw)
}

// CompleteCheckout invokes the complete_checkout tool.
func (c *Client) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	if req == nil {
		req = &schema.CompleteCheckoutRequest{}
	}
	args, err := mergeIDArgs(id, req)
	if err != nil {
		return nil, err
	}
	raw, err := c.callToolRaw(ctx, ToolCompleteCheckout, args, true)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponse(raw)
}

// CancelCheckout invokes the cancel_checkout tool.
func (c *Client) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: checkout id is required", transport.ErrInvalidRequest)
	}
	raw, err := c.callToolRaw(ctx, ToolCancelCheckout, map[string]string{"id": id}, true)
	if err != nil {
		return nil, err
	}
	return transport.DecodeCheckoutResponse(raw)
}

func callToolJSON[T any](ctx context.Context, c *Client, toolName string, args any, mutating bool) (*T, error) {
	raw, err := c.callToolRaw(ctx, toolName, args, mutating)
	if err != nil {
		return nil, err
	}
	return transport.DecodeJSONOrRecoverable[T](raw)
}

func (c *Client) callToolRaw(ctx context.Context, toolName string, args any, mutating bool) ([]byte, error) {
	if c == nil {
		return nil, errors.New("mcp: nil client")
	}
	sid, err := c.ensureInitialized(ctx)
	if err != nil {
		return nil, err
	}

	rawArgs, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling %s arguments: %w", transport.ErrInvalidRequest, toolName, err)
	}

	idemKey := transport.IdempotencyKeyFromContext(ctx)
	if mutating && idemKey == "" {
		idemKey, err = transport.GenerateIdempotencyKey()
		if err != nil {
			return nil, err
		}
	}

	var meta *CallMeta
	if c.cfg.AgentProfileURL != "" || idemKey != "" {
		meta = &CallMeta{
			UCP: &CallMetaUCP{
				Profile:        c.cfg.AgentProfileURL,
				IdempotencyKey: idemKey,
			},
		}
	}

	params := ToolsCallParams{
		Name:      toolName,
		Arguments: rawArgs,
		Meta:      meta,
	}

	_, rawRes, err := c.rpcCall(ctx, sid, MethodToolsCall, toolName, params)
	if err != nil {
		return nil, err
	}
	var callRes ToolsCallResult
	if err := json.Unmarshal(rawRes, &callRes); err != nil {
		return nil, fmt.Errorf("%w: decoding MCP tool result: %w", transport.ErrInvalidRequest, err)
	}
	payload := extractToolPayload(&callRes)
	if callRes.IsError {
		if rec, ok, recErr := transport.TryDecodeRecoverableError(payload); ok {
			if recErr != nil {
				return nil, recErr
			}
			return nil, rec
		}
		return nil, transport.NewStatusError(http.StatusBadRequest, "mcp_tool_error", string(payload), transport.ErrInvalidRequest)
	}
	return payload, nil
}

func (c *Client) sendNotification(ctx context.Context, sessionID, method string) error {
	env := RPCRequest{
		JSONRPC: JSONRPCVersion,
		Method:  method,
	}
	payload, err := json.Marshal(env)
	if err != nil {
		return err
	}
	_, _, _, err = transport.DoHTTPWithRetry(ctx, &c.cfg, transport.TransportMCP, method, func(reqCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set(HeaderProtocolVersion, ProtocolVersion)
		if sessionID != "" {
			req.Header.Set(HeaderSessionID, sessionID)
		}
		return req, nil
	})
	return err
}

func (c *Client) rpcCall(ctx context.Context, sessionID, method, opName string, params any) (http.Header, json.RawMessage, error) {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: marshaling %s params: %w", transport.ErrInvalidRequest, opName, err)
	}
	idVal := c.nextID.Add(1)
	rawID, _ := json.Marshal(idVal)
	env := RPCRequest{
		JSONRPC: JSONRPCVersion,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	}
	payload, err := json.Marshal(env)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: marshaling %s envelope: %w", transport.ErrInvalidRequest, opName, err)
	}

	status, header, body, err := transport.DoHTTPWithRetry(ctx, &c.cfg, transport.TransportMCP, opName, func(reqCtx context.Context) (*http.Request, error) {
		req, rErr := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set(HeaderProtocolVersion, ProtocolVersion)
		if sessionID != "" {
			req.Header.Set(HeaderSessionID, sessionID)
		}
		return req, nil
	})
	if err != nil {
		return header, nil, err
	}
	if status == http.StatusNotFound && sessionID != "" {
		c.clearSessionID(sessionID)
	}
	if status < 200 || status >= 300 {
		return header, nil, transport.DecodeHTTPError(status, body)
	}

	rpcResp, err := decodeRPCResponse(header.Get("Content-Type"), body, rawID)
	if err != nil {
		return header, nil, err
	}
	if rpcResp.Error != nil {
		return header, nil, mapRPCErrorToTransportError(rpcResp.Error)
	}
	return header, rpcResp.Result, nil
}

func decodeRPCResponse(contentType string, body []byte, wantID json.RawMessage) (*RPCResponse, error) {
	mediaType := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(mediaType, ';'); semi >= 0 {
		mediaType = strings.TrimSpace(mediaType[:semi])
	}
	if mediaType != "text/event-stream" {
		var rpcResp RPCResponse
		if err := json.Unmarshal(body, &rpcResp); err != nil {
			return nil, fmt.Errorf("%w: decoding JSON-RPC response: %w", transport.ErrInvalidRequest, err)
		}
		return &rpcResp, nil
	}

	// Parse SSE events (MCP Streamable HTTP allows text/event-stream responses).
	var (
		dataLines []string
		matched   *RPCResponse
		lastValid *RPCResponse
	)
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if payload == "" || payload == "[DONE]" {
			return
		}
		var cand RPCResponse
		if err := json.Unmarshal([]byte(payload), &cand); err != nil {
			return
		}
		if len(cand.Result) == 0 && cand.Error == nil {
			return
		}
		cp := cand
		lastValid = &cp
		if len(wantID) > 0 && bytes.Equal(bytes.TrimSpace(cand.ID), bytes.TrimSpace(wantID)) {
			matched = &cp
		}
	}

	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 4096), len(body)+64)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "data:"); ok {
			rest = strings.TrimPrefix(rest, " ")
			dataLines = append(dataLines, rest)
		}
	}
	flush()

	if matched != nil {
		return matched, nil
	}
	if lastValid != nil {
		return lastValid, nil
	}
	return nil, fmt.Errorf("%w: SSE stream contained no JSON-RPC response", transport.ErrInvalidRequest)
}

func mapRPCErrorToTransportError(rpcErr *RPCError) error {
	if rpcErr == nil {
		return nil
	}
	var cause error
	status := http.StatusInternalServerError
	switch rpcErr.Code {
	case CodeAppNotFound:
		cause = transport.ErrNotFound
		status = http.StatusNotFound
	case CodeAppUnauthorized:
		cause = transport.ErrUnauthorized
		status = http.StatusUnauthorized
	case CodeAppSessionLock:
		cause = transport.ErrSessionLocked
		status = http.StatusConflict
	case CodeAppConflict:
		cause = transport.ErrConflict
		status = http.StatusConflict
	case CodeInvalidParams, CodeInvalidRequest, CodeParseError, CodeMethodNotFound, CodeAppBadRequest:
		cause = transport.ErrInvalidRequest
		status = http.StatusBadRequest
	}
	return transport.NewStatusError(status, fmt.Sprintf("rpc_%d", rpcErr.Code), rpcErr.Message, cause)
}

func mergeIDArgs(id string, req any) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling arguments: %w", transport.ErrInvalidRequest, err)
	}
	obj := make(map[string]json.RawMessage)
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("%w: arguments must be JSON object: %w", transport.ErrInvalidRequest, err)
	}
	idJSON, _ := json.Marshal(id)
	obj["id"] = idJSON
	return obj, nil
}
