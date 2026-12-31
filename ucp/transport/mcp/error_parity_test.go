package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
)

type errorInjectingCheckoutService struct {
	err error
}

func (s *errorInjectingCheckoutService) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return nil, s.err
}

func (s *errorInjectingCheckoutService) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, s.err
}

func (s *errorInjectingCheckoutService) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, s.err
}

func (s *errorInjectingCheckoutService) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, s.err
}

func (s *errorInjectingCheckoutService) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return nil, s.err
}

func TestMCPRPCErrorDataParityAndWireFormat(t *testing.T) {
	t.Parallel()

	svc := &errorInjectingCheckoutService{}
	handler := mcp.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		mcp.WithRequireSession(false),
		mcp.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)

	client, err := mcp.NewClient(
		srv.URL,
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAllowPrivateNetworks(true),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	cases := []struct {
		name           string
		injectErr      error
		wantRPCCode    int
		wantHTTPStatus int
		wantDataCode   string
		wantSentinel   error
	}{
		{
			name:           "unprocessable entity",
			injectErr:      fmt.Errorf("%w: mandate rejected", transport.ErrUnprocessable),
			wantRPCCode:    mcp.CodeAppUnprocessable,
			wantHTTPStatus: http.StatusUnprocessableEntity,
			wantDataCode:   "unprocessable_entity",
			wantSentinel:   transport.ErrUnprocessable,
		},
		{
			name:           "version mismatch 422",
			injectErr:      fmt.Errorf("%w: unsupported 2025-01-01", negotiate.ErrVersionMismatch),
			wantRPCCode:    mcp.CodeAppUnprocessable,
			wantHTTPStatus: http.StatusUnprocessableEntity,
			wantDataCode:   "version_unsupported",
			wantSentinel:   transport.ErrUnprocessable,
		},
		{
			name:           "ap2 budget exceeded 422",
			injectErr:      verify.ErrBudgetExceeded,
			wantRPCCode:    mcp.CodeAppUnprocessable,
			wantHTTPStatus: http.StatusUnprocessableEntity,
			wantDataCode:   "unprocessable_entity",
			wantSentinel:   transport.ErrUnprocessable,
		},
		{
			name:           "idempotency mismatch 409",
			injectErr:      fmt.Errorf("%w: body digest changed", transport.ErrIdempotencyMismatch),
			wantRPCCode:    mcp.CodeAppConflict,
			wantHTTPStatus: http.StatusConflict,
			wantDataCode:   "idempotency_mismatch",
			wantSentinel:   transport.ErrIdempotencyMismatch,
		},
		{
			name:           "unsupported capability 400",
			injectErr:      fmt.Errorf("%w: missing discounts", transport.ErrUnsupportedCapability),
			wantRPCCode:    mcp.CodeInvalidParams,
			wantHTTPStatus: http.StatusBadRequest,
			wantDataCode:   "unsupported_capability",
			wantSentinel:   transport.ErrUnsupportedCapability,
		},
		{
			name:           "ap2 session state unknown 409",
			injectErr:      transport.ErrAP2SessionStateUnknown,
			wantRPCCode:    mcp.CodeAppSessionLock,
			wantHTTPStatus: http.StatusConflict,
			wantDataCode:   "ap2_session_state_unknown",
			wantSentinel:   transport.ErrAP2SessionStateUnknown,
		},
		{
			name:           "ap2 session lock violation 409",
			injectErr:      transport.ErrSessionLocked,
			wantRPCCode:    mcp.CodeAppSessionLock,
			wantHTTPStatus: http.StatusConflict,
			wantDataCode:   "ap2_session_lock_violation",
			wantSentinel:   transport.ErrSessionLocked,
		},
		{
			name:           "invalid token 401",
			injectErr:      fmt.Errorf("%w: token expired", identity.ErrInvalidToken),
			wantRPCCode:    mcp.CodeAppUnauthorized,
			wantHTTPStatus: http.StatusUnauthorized,
			wantDataCode:   "invalid_token",
			wantSentinel:   identity.ErrInvalidToken,
		},
		{
			name:           "insufficient scope 403",
			injectErr:      fmt.Errorf("%w: missing checkout:manage", identity.ErrInsufficientScope),
			wantRPCCode:    mcp.CodeAppForbidden,
			wantHTTPStatus: http.StatusForbidden,
			wantDataCode:   "insufficient_scope",
			wantSentinel:   identity.ErrInsufficientScope,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc.err = tc.injectErr

			// 1. Verify raw JSON-RPC wire payload carries numeric code and RPCErrorData.
			rawReq := httptest.NewRequest(
				http.MethodPost,
				"https://merchant.example/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_1"}}}`),
			)
			rawReq.Header.Set("Content-Type", "application/json")
			rawReq.Header.Set("Accept", "application/json, text/event-stream")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, rawReq)

			var wireResp mcp.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &wireResp); err != nil {
				t.Fatalf("unmarshal wire RPC response (%s): %v", rec.Body.String(), err)
			}
			if wireResp.Error == nil {
				t.Fatalf("expected RPC error, got body=%s", rec.Body.String())
			}
			if wireResp.Error.Code != tc.wantRPCCode {
				t.Fatalf("wire error.code = %d, want %d", wireResp.Error.Code, tc.wantRPCCode)
			}
			var data mcp.RPCErrorData
			if err := json.Unmarshal(wireResp.Error.Data, &data); err != nil {
				t.Fatalf("unmarshal error.data (%s): %v", string(wireResp.Error.Data), err)
			}
			if data.HTTPStatus != tc.wantHTTPStatus || data.Code != tc.wantDataCode {
				t.Fatalf("wire error.data = %+v, want {HTTPStatus:%d Code:%q}", data, tc.wantHTTPStatus, tc.wantDataCode)
			}

			// 2. Verify MCP client decodes exact HTTP status, canonical code, and sentinel.
			_, clientErr := client.GetCheckout(t.Context(), "chk_1")
			if !errors.Is(clientErr, tc.wantSentinel) {
				t.Fatalf("client err = %v, want errors.Is(_, %v)", clientErr, tc.wantSentinel)
			}
			var stErr *transport.StatusError
			if !errors.As(clientErr, &stErr) {
				t.Fatalf("client err = %T, want *transport.StatusError", clientErr)
			}
			if stErr.StatusCode != tc.wantHTTPStatus {
				t.Fatalf("StatusError.StatusCode = %d, want %d", stErr.StatusCode, tc.wantHTTPStatus)
			}
			if stErr.Code != tc.wantDataCode {
				t.Fatalf("StatusError.Code = %q, want %q", stErr.Code, tc.wantDataCode)
			}
		})
	}
}

func TestMCPClientFallbackWithoutErrorDataAndStatusValidation(t *testing.T) {
	t.Parallel()

	var nextRPCResp mcp.RPCResponse
	fakePeer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(mcp.HeaderProtocolVersion, mcp.ProtocolVersion)
		if req.Method == mcp.MethodInitialize {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": mcp.ProtocolVersion,
					"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
					"serverInfo":      map[string]any{"name": "fake-peer", "version": "0.1.0"},
				},
			})
			return
		}
		if req.Method == mcp.MethodNotificationsInitialized {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		resp := nextRPCResp
		resp.JSONRPC = mcp.JSONRPCVersion
		resp.ID = req.ID
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(fakePeer.Close)

	client, err := mcp.NewClient(
		fakePeer.URL,
		mcp.WithHTTPClient(fakePeer.Client()),
		mcp.WithAllowPrivateNetworks(true),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// 1. Peer omits error.data and emits CodeAppUnprocessable (-31007) -> HTTP 422 + ErrUnprocessable.
	nextRPCResp = mcp.RPCResponse{
		Error: &mcp.RPCError{
			Code:    mcp.CodeAppUnprocessable,
			Message: "unprocessable without data",
		},
	}
	_, err = client.GetCheckout(t.Context(), "chk_1")
	if !errors.Is(err, transport.ErrUnprocessable) {
		t.Fatalf("CodeAppUnprocessable without data err = %v, want ErrUnprocessable", err)
	}
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("CodeAppUnprocessable without data StatusError = %+v, want 422", stErr)
	}

	// 2. Untrusted peer tries to spoof out-of-range http_status values (200, 302, 600, -1).
	for _, badStatus := range []int{200, 302, 600, -1} {
		nextRPCResp = mcp.RPCResponse{
			Error: &mcp.RPCError{
				Code:    mcp.CodeAppNotFound,
				Message: "not found",
				Data:    json.RawMessage(fmt.Sprintf(`{"http_status":%d,"code":"spoofed_ok"}`, badStatus)),
			},
		}
		_, err = client.GetCheckout(t.Context(), "chk_1")
		if !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("bad http_status=%d err = %v, want fallback ErrNotFound", badStatus, err)
		}
		stErr = nil
		if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusNotFound {
			t.Fatalf("bad http_status=%d StatusError = %+v, want 404", badStatus, stErr)
		}
		if stErr.Code == "spoofed_ok" {
			t.Fatalf("bad http_status=%d should reject untrusted error.data, got code=%q", badStatus, stErr.Code)
		}
	}
}

func TestMCPRPCErrorDataSanitizesPIITokensAndStackTraces(t *testing.T) {
	t.Parallel()

	leaks := []struct {
		name      string
		err       error
		forbidden []string
	}{
		{
			name: "email and PAN in status error code and message",
			err: transport.NewStatusError(
				http.StatusUnprocessableEntity,
				"alice@example.com 4111-1111-1111-1111",
				"buyer alice@example.com card 4111-1111-1111-1111 declined",
				transport.ErrUnprocessable,
			),
			forbidden: []string{"alice@example.com", "4111-1111-1111-1111"},
		},
		{
			name: "raw bearer token and stack trace in status error code",
			err: transport.NewStatusError(
				http.StatusUnauthorized,
				"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123\ngoroutine 1 [running]:",
				"token rejected",
				identity.ErrInvalidToken,
			),
			forbidden: []string{"eyJhbGciOiJIUzI1NiJ9", "goroutine", "Bearer"},
		},
		{
			name: "oversized code rejected",
			err: transport.NewStatusError(
				http.StatusBadRequest,
				strings.Repeat("a", 128),
				"bad request",
				transport.ErrInvalidRequest,
			),
			forbidden: []string{strings.Repeat("a", 65)},
		},
	}

	for _, tc := range leaks {
		t.Run(tc.name, func(t *testing.T) {
			rpcErr := mcp.BuildRPCError(tc.err)
			if rpcErr == nil {
				t.Fatal("BuildRPCError returned nil")
			}
			for _, bad := range tc.forbidden {
				if bytes.Contains(rpcErr.Data, []byte(bad)) {
					t.Fatalf("error.data leaked %q: %s", bad, string(rpcErr.Data))
				}
			}
			var data mcp.RPCErrorData
			if err := json.Unmarshal(rpcErr.Data, &data); err != nil {
				t.Fatalf("unmarshal error.data: %v", err)
			}
			if data.HTTPStatus < 400 || data.HTTPStatus > 599 {
				t.Fatalf("unexpected http_status = %d", data.HTTPStatus)
			}
			if data.Code == "" {
				t.Fatalf("expected fallback canonical code, got empty data=%+v", data)
			}
		})
	}
}
