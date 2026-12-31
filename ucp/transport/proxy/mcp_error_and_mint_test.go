package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/proxy"
)

type failingMCPSessionStore struct {
	createErr error
}

func (s *failingMCPSessionStore) Create(context.Context, mcp.SessionRecord, time.Duration) error {
	return s.createErr
}

func (s *failingMCPSessionStore) ValidateAndTouch(context.Context, string, string, time.Duration) error {
	return transport.ErrNotFound
}

func (s *failingMCPSessionStore) Delete(context.Context, string, string) error {
	return nil
}

func TestMCPProxySessionMintFailsClosedUnsignedAndSigned(t *testing.T) {
	t.Parallel()

	respKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	modes := []struct {
		name         string
		upstreamSSE  bool
		signResponse bool
	}{
		{name: "unsigned_json", upstreamSSE: false, signResponse: false},
		{name: "unsigned_sse", upstreamSSE: true, signResponse: false},
		{name: "signed_json", upstreamSSE: false, signResponse: true},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(mcp.HeaderSessionID, "upstream-sid-should-be-cleared")
				w.Header().Set("Content-Encoding", "br")
				w.Header().Set("Content-Digest", "sha-256=:dGVzdA==:")
				w.Header().Set("Signature", "sig1=:dGVzdA==:")
				w.Header().Set("Signature-Input", `sig1=("@status");keyid="up-k1"`)
				if tc.upstreamSSE {
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\"}}\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","upstream_sentinel":"MUST_NOT_LEAK"}}`)
			}))
			t.Cleanup(upstream.Close)

			opts := []proxy.Option{
				proxy.WithHTTPClient(upstream.Client()),
				proxy.WithAllowPrivateNetworks(true),
				proxy.WithRequireSignatures(false),
				proxy.WithRequireMCPSession(true),
				proxy.WithMCPSessionStore(&failingMCPSessionStore{
					createErr: transport.ErrCapacityExceeded,
				}),
			}
			if tc.signResponse {
				opts = append(opts, proxy.WithSignResponses(signing.SignOptions{
					KeyID:      "proxy-resp-k1",
					PrivateKey: respKey,
				}))
			}

			h, err := proxy.NewMCPProxyHandler(upstream.URL, opts...)
			if err != nil {
				t.Fatalf("NewMCPProxyHandler: %v", err)
			}

			req := httptest.NewRequest(
				http.MethodPost,
				"https://gateway.example/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}`),
			)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
			}
			for _, forbiddenHdr := range []string{
				mcp.HeaderSessionID,
				"Content-Encoding",
				"Content-Digest",
				"Signature",
				"Signature-Input",
			} {
				if got := rec.Header().Get(forbiddenHdr); got != "" {
					t.Fatalf("header %s = %q, want cleared", forbiddenHdr, got)
				}
			}
			if bytes.Contains(rec.Body.Bytes(), []byte("MUST_NOT_LEAK")) || bytes.Contains(rec.Body.Bytes(), []byte("protocolVersion")) {
				t.Fatalf("upstream 200 payload leaked into 503 body: %s", rec.Body.String())
			}

			var rpcResp mcp.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
				t.Fatalf("unmarshal 503 RPC response (%s): %v", rec.Body.String(), err)
			}
			if rpcResp.Error == nil || rpcResp.Error.Code != mcp.CodeAppCapacityExceeded {
				t.Fatalf("rpcResp.Error = %+v, want CodeAppCapacityExceeded (%d)", rpcResp.Error, mcp.CodeAppCapacityExceeded)
			}
			var data mcp.RPCErrorData
			if err := json.Unmarshal(rpcResp.Error.Data, &data); err != nil {
				t.Fatalf("unmarshal error.data (%s): %v", string(rpcResp.Error.Data), err)
			}
			if data.HTTPStatus != http.StatusServiceUnavailable || data.Code != "capacity_exceeded" {
				t.Fatalf("error.data = %+v, want {HTTPStatus:503 Code:capacity_exceeded}", data)
			}
		})
	}
}

func TestMCPProxyEmitsStructuredErrorDataForJSONAndSSE(t *testing.T) {
	t.Parallel()

	t.Run("json_422_and_fine_grained_sentinels", func(t *testing.T) {
		var upstreamStatus int
		var upstreamBody string
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req mcp.RPCRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			if req.Method == mcp.MethodInitialize {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"up","version":"0.1.0"}}}`)
				return
			}
			w.WriteHeader(upstreamStatus)
			_, _ = io.WriteString(w, upstreamBody)
		}))
		t.Cleanup(upstream.Close)

		verifier := identity.TokenVerifierFunc(func(_ context.Context, tok string) (*identity.LinkedIdentity, error) {
			if tok == "bad-scope" {
				return &identity.LinkedIdentity{
					Subject: "usr_1",
					Scopes:  []string{identity.ScopeOrderRead},
				}, nil
			}
			return nil, identity.ErrInvalidToken
		})

		agentSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ucp":{"version":"2020-01-01","services":{},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2020-01-01"}]}}}`)
		}))
		t.Cleanup(agentSrv.Close)

		agentFetcher := discovery.NewFetcher(
			discovery.WithHTTPClient(agentSrv.Client()),
			discovery.WithAllowPrivateNetworks(true),
		)

		var merchantProf discovery.Profile
		if err := json.Unmarshal([]byte(`{"ucp":{"version":"2026-08-25","services":{},"capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-08-25"}]}}}`), &merchantProf); err != nil {
			t.Fatalf("unmarshal merchantProf: %v", err)
		}

		h, err := proxy.NewMCPProxyHandler(
			upstream.URL,
			proxy.WithHTTPClient(upstream.Client()),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireSignatures(false),
			proxy.WithRequireMCPSession(false),
			proxy.WithTokenVerifier(verifier),
			proxy.WithRequireLinkedIdentity(transport.OpCreateCheckout),
			proxy.WithWrapperOptions(
				transport.WithRequireUCPAgent(false),
				transport.WithMerchantProfile(&merchantProf),
				transport.WithProfileFetcher(agentFetcher),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}

		// 1. Missing token on create_checkout -> 401 with invalid_token in error.data.
		req1 := httptest.NewRequest(
			http.MethodPost,
			"https://gateway.example/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}}}`),
		)
		req1.Header.Set("Content-Type", "application/json")
		rec1 := httptest.NewRecorder()
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusUnauthorized {
			t.Fatalf("missing token status = %d, want 401; body=%s", rec1.Code, rec1.Body.String())
		}
		var rpc1 mcp.RPCResponse
		if err := json.Unmarshal(rec1.Body.Bytes(), &rpc1); err != nil || rpc1.Error == nil {
			t.Fatalf("unmarshal 401 RPC response (%s): %v", rec1.Body.String(), err)
		}
		var data1 mcp.RPCErrorData
		if err := json.Unmarshal(rpc1.Error.Data, &data1); err != nil {
			t.Fatalf("unmarshal 401 error.data: %v", err)
		}
		if data1.HTTPStatus != http.StatusUnauthorized || data1.Code != "invalid_token" {
			t.Fatalf("401 error.data = %+v, want {HTTPStatus:401 Code:invalid_token}", data1)
		}

		// 2. Insufficient scope on create_checkout -> 403 with insufficient_scope in error.data.
		req2 := httptest.NewRequest(
			http.MethodPost,
			"https://gateway.example/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}}}`),
		)
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set("Authorization", "Bearer bad-scope")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("insufficient scope status = %d, want 403; body=%s", rec2.Code, rec2.Body.String())
		}
		var rpc2 mcp.RPCResponse
		if err := json.Unmarshal(rec2.Body.Bytes(), &rpc2); err != nil || rpc2.Error == nil {
			t.Fatalf("unmarshal 403 RPC response (%s): %v", rec2.Body.String(), err)
		}
		var data2 mcp.RPCErrorData
		if err := json.Unmarshal(rpc2.Error.Data, &data2); err != nil {
			t.Fatalf("unmarshal 403 error.data: %v", err)
		}
		if data2.HTTPStatus != http.StatusForbidden || data2.Code != "insufficient_scope" {
			t.Fatalf("403 error.data = %+v, want {HTTPStatus:403 Code:insufficient_scope}", data2)
		}

		// 3. Unsupported version negotiation on get_checkout -> 422 with CodeAppUnprocessable and version_unsupported.
		upstreamStatus = http.StatusOK
		upstreamBody = `{}`
		req3 := httptest.NewRequest(
			http.MethodPost,
			"https://gateway.example/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_1","meta":{"ucp-agent":{"profile":"`+agentSrv.URL+`/.well-known/ucp","version":"2020-01-01"}}}}}`),
		)
		req3.Header.Set("Content-Type", "application/json")
		rec3 := httptest.NewRecorder()
		h.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusUnprocessableEntity {
			t.Fatalf("version mismatch status = %d, want 422; body=%s", rec3.Code, rec3.Body.String())
		}
		var rpc3 mcp.RPCResponse
		if err := json.Unmarshal(rec3.Body.Bytes(), &rpc3); err != nil || rpc3.Error == nil {
			t.Fatalf("unmarshal 422 RPC response (%s): %v", rec3.Body.String(), err)
		}
		if rpc3.Error.Code != mcp.CodeAppUnprocessable {
			t.Fatalf("422 error.code = %d, want CodeAppUnprocessable (%d)", rpc3.Error.Code, mcp.CodeAppUnprocessable)
		}
		var data3 mcp.RPCErrorData
		if err := json.Unmarshal(rpc3.Error.Data, &data3); err != nil {
			t.Fatalf("unmarshal 422 error.data: %v", err)
		}
		if data3.HTTPStatus != http.StatusUnprocessableEntity || data3.Code != "version_unsupported" {
			t.Fatalf("422 error.data = %+v, want {HTTPStatus:422 Code:version_unsupported}", data3)
		}
	})

	t.Run("sse_error_frame_carries_error_data", func(t *testing.T) {
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			// Emit a non-JSON progress frame first so SSE headers are flushed, then a checkout
			// with an invalid continue_url so proxy emits writeMCPSSEErrorFrameFromErr.
			_, _ = io.WriteString(w, "data: progress\n\n")
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"structuredContent\":{\"id\":\"chk_1\",\"status\":\"requires_escalation\",\"continue_url\":\"http://evil.example/steal\"}}}\n\n")
		}))
		t.Cleanup(upstream.Close)

		h, err := proxy.NewMCPProxyHandler(
			upstream.URL,
			proxy.WithHTTPClient(upstream.Client()),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireSignatures(false),
			proxy.WithRequireMCPSession(false),
			proxy.WithWrapperOptions(
				transport.WithRequireUCPAgent(false),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}

		req := httptest.NewRequest(
			http.MethodPost,
			"https://gateway.example/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_1"}}}`),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		var foundRPCError *mcp.RPCError
		for line := range strings.SplitSeq(rec.Body.String(), "\n") {
			if !strings.HasPrefix(line, "data: {") {
				continue
			}
			var rpcResp mcp.RPCResponse
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &rpcResp); err == nil && rpcResp.Error != nil {
				foundRPCError = rpcResp.Error
				break
			}
		}
		if foundRPCError == nil {
			t.Fatalf("expected SSE JSON-RPC error frame, got body=%s", rec.Body.String())
		}
		var data mcp.RPCErrorData
		if err := json.Unmarshal(foundRPCError.Data, &data); err != nil {
			t.Fatalf("unmarshal SSE error.data (%s): %v", string(foundRPCError.Data), err)
		}
		if data.HTTPStatus != http.StatusBadRequest || data.Code != "invalid_continue_url" {
			t.Fatalf("SSE error.data = %+v, want {HTTPStatus:400 Code:invalid_continue_url}", data)
		}
	})
}
