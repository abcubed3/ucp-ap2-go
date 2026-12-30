package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func TestEmbeddedSecurityHardening(t *testing.T) {
	// 1. DefaultSessionID binds lifecycle state so untrusted frame session_id cannot fork it.
	r := NewHostRouter(Handlers{},
		WithAllowedOrigins("https://merchant.example"),
		WithDescriptor(&transport.EmbeddedHandoffDescriptor{
			ContinueURL:    "https://merchant.example/checkout",
			AllowedOrigins: []string{"https://merchant.example"},
			SessionID:      "bound_sess_1",
		}),
	)
	if _, err := r.Dispatch(context.Background(), "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"attacker_fork"}}`)); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}
	if r.State("bound_sess_1") != StateReady {
		t.Fatalf("bound session state = %s, want ready", r.State("bound_sess_1"))
	}
	if r.State("attacker_fork") != StateReady {
		t.Fatalf("resolveSessionKey did not bind to defaultSessionID")
	}

	// 2. MethodError enforces lifecycle state machine.
	r2 := NewHostRouter(Handlers{}, WithAllowedOrigins("https://merchant.example"))
	if _, err := r2.Dispatch(context.Background(), "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":2,"method":"ec.ready","params":{"session_id":"s1"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Dispatch(context.Background(), "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":3,"method":"ec.error","params":{"session_id":"s1","code":"fatal","fatal":true}}`)); err != nil {
		t.Fatal(err)
	}
	if r2.State("s1") != StateError {
		t.Fatalf("state = %s, want error", r2.State("s1"))
	}

	// 3. ReconcileActionOutcome rejects mismatched checkout IDs.
	_, err := ReconcileActionOutcome(context.Background(), func(context.Context, string) (*schema.Checkout, error) {
		return &schema.Checkout{ID: "chk_other", Status: "completed"}, nil
	}, "chk_expected", "", ActionTriggerError, ReconcileConfig{})
	if !errors.Is(err, ErrInvalidReconcileInput) {
		t.Fatalf("expected ErrInvalidReconcileInput for mismatched checkout ID, got %v", err)
	}

	// 4. VerifyEmbeddedCompletion never falls back to untrusted frame order_id.
	res, err := VerifyEmbeddedCompletion(context.Background(), CompletionVerificationInput{
		Complete: CompleteParams{CheckoutID: "chk_1", OrderID: "spoofed_order"},
		CheckoutFetcher: checkoutFetcherFunc(func(context.Context, string) (*schema.Checkout, error) {
			return &schema.Checkout{ID: "chk_1", Status: "completed"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("VerifyEmbeddedCompletion: %v", err)
	}
	if res.OrderID != "" {
		t.Fatalf("untrusted frame order_id leaked into verified result: %q", res.OrderID)
	}
}

func TestWindowOpenRequestURLValidation(t *testing.T) {
	t.Run("ValidateAndValidateWithOptions", func(t *testing.T) {
		var nilParams *WindowOpenRequestParams
		if err := nilParams.Validate(); err == nil {
			t.Fatal("expected error for nil WindowOpenRequestParams")
		}

		invalidCases := []struct {
			name string
			url  string
			opts discovery.URLValidationOptions
		}{
			{name: "empty", url: ""},
			{name: "whitespace_only", url: "   "},
			{name: "padded_whitespace", url: " https://merchant.example/3ds "},
			{name: "javascript_scheme", url: "javascript:void(0)"},
			{name: "data_scheme", url: "data:text/html,inert-marker"},
			{name: "file_scheme", url: "file:///etc/passwd"},
			{name: "non_loopback_http", url: "http://untrusted.example/redirect"},
			{name: "non_loopback_http_even_with_loopback_opt", url: "http://untrusted.example/redirect", opts: discovery.URLValidationOptions{AllowInsecureLoopback: true}},
			{name: "loopback_http_without_opt", url: "http://127.0.0.1:8080/3ds"},
			{name: "userinfo_credentials", url: "https://user:pass@merchant.example/3ds"},
			{name: "malformed_host", url: "https://bad host/3ds"},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				p := &WindowOpenRequestParams{URL: tc.url}
				if err := p.ValidateWithOptions(tc.opts); err == nil {
					t.Fatalf("ValidateWithOptions(%q, %+v) = nil, want error", tc.url, tc.opts)
				}
			})
		}

		validCases := []struct {
			name string
			url  string
			opts discovery.URLValidationOptions
		}{
			{name: "https_default", url: "https://merchant.example/3ds"},
			{name: "loopback_http_with_opt", url: "http://127.0.0.1:8080/3ds", opts: discovery.URLValidationOptions{AllowInsecureLoopback: true}},
			{name: "localhost_http_with_opt", url: "http://localhost:8080/3ds", opts: discovery.URLValidationOptions{AllowInsecureLoopback: true}},
		}
		for _, tc := range validCases {
			t.Run(tc.name, func(t *testing.T) {
				p := &WindowOpenRequestParams{URL: tc.url}
				if err := p.ValidateWithOptions(tc.opts); err != nil {
					t.Fatalf("ValidateWithOptions(%q, %+v) = %v, want nil", tc.url, tc.opts, err)
				}
			})
		}
	})

	unsafeURLs := []struct {
		name string
		url  string
	}{
		{name: "javascript", url: "javascript:void(0)"},
		{name: "data", url: "data:text/html,inert-marker"},
		{name: "http_untrusted", url: "http://untrusted.example/redirect"},
		{name: "userinfo", url: "https://user:pass@merchant.example/3ds"},
	}

	makeWindowOpenPayload := func(t *testing.T, id int, rawURL string) []byte {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  MethodWindowOpenRequest,
			"params": map[string]any{
				"session_id":  "s1",
				"checkout_id": "chk_1",
				"url":         rawURL,
			},
		})
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		return payload
	}

	t.Run("DispatchRejectsUnsafeURLs", func(t *testing.T) {
		ctx := t.Context()
		var called []string
		router := NewHostRouter(
			Handlers{
				OnWindowOpenRequest: func(_ context.Context, p WindowOpenRequestParams) (*WindowOpenResult, error) {
					called = append(called, p.URL)
					return &WindowOpenResult{Opened: true}, nil
				},
			},
			WithAllowedOrigins("https://merchant.example"),
		)

		ready := []byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"s1","checkout_id":"chk_1"}}`)
		if _, err := router.Dispatch(ctx, "https://merchant.example", ready); err != nil {
			t.Fatalf("ec.ready: %v", err)
		}

		for i, tc := range unsafeURLs {
			t.Run(tc.name, func(t *testing.T) {
				resp, err := router.Dispatch(ctx, "https://merchant.example", makeWindowOpenPayload(t, i+2, tc.url))
				if err == nil {
					t.Fatalf("Dispatch(%q) succeeded with resp=%+v, want error", tc.url, resp)
				}
				var rpcErr *RPCError
				if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidParams {
					t.Fatalf("Dispatch(%q) err = %v, want RPCError with CodeInvalidParams (%d)", tc.url, err, CodeInvalidParams)
				}
				if resp == nil || resp.Error == nil || resp.Error.Code != CodeInvalidParams {
					t.Fatalf("Dispatch(%q) response = %+v, want JSON-RPC error CodeInvalidParams", tc.url, resp)
				}
			})
		}

		if len(called) != 0 {
			t.Fatalf("OnWindowOpenRequest was unexpectedly invoked with unsafe URLs: %v", called)
		}

		// Valid HTTPS URL succeeds by default.
		resp, err := router.Dispatch(ctx, "https://merchant.example", makeWindowOpenPayload(t, 100, "https://merchant.example/3ds"))
		if err != nil {
			t.Fatalf("Dispatch valid HTTPS URL: %v", err)
		}
		if resp == nil || resp.Error != nil {
			t.Fatalf("Dispatch valid HTTPS URL resp = %+v, want success", resp)
		}
		if len(called) != 1 || called[0] != "https://merchant.example/3ds" {
			t.Fatalf("OnWindowOpenRequest called = %v, want [https://merchant.example/3ds]", called)
		}
	})

	t.Run("HTTPHandlerRejectsUnsafeURLs", func(t *testing.T) {
		var called []string
		router := NewHostRouter(
			Handlers{
				OnWindowOpenRequest: func(_ context.Context, p WindowOpenRequestParams) (*WindowOpenResult, error) {
					called = append(called, p.URL)
					return &WindowOpenResult{Opened: true}, nil
				},
			},
			WithAllowedOrigins("https://merchant.example"),
		)
		handler := router.HTTPHandler()

		postRPC := func(body []byte) *Response {
			req := httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(body))
			req.Header.Set("Origin", "https://merchant.example")
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			var rpcResp Response
			if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
				t.Fatalf("unmarshal JSON-RPC response: %v (body=%s)", err, rec.Body.String())
			}
			return &rpcResp
		}

		readyResp := postRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"s1","checkout_id":"chk_1"}}`))
		if readyResp.Error != nil {
			t.Fatalf("ec.ready error: %+v", readyResp.Error)
		}

		for i, tc := range unsafeURLs {
			t.Run(tc.name, func(t *testing.T) {
				rpcResp := postRPC(makeWindowOpenPayload(t, i+2, tc.url))
				if rpcResp.Error == nil || rpcResp.Error.Code != CodeInvalidParams {
					t.Fatalf("HTTPHandler(%q) response = %+v, want JSON-RPC error CodeInvalidParams (%d)", tc.url, rpcResp, CodeInvalidParams)
				}
			})
		}

		if len(called) != 0 {
			t.Fatalf("OnWindowOpenRequest was unexpectedly invoked via HTTPHandler: %v", called)
		}

		okResp := postRPC(makeWindowOpenPayload(t, 100, "https://merchant.example/3ds"))
		if okResp.Error != nil {
			t.Fatalf("HTTPHandler valid HTTPS URL error: %+v", okResp.Error)
		}
		if len(called) != 1 || called[0] != "https://merchant.example/3ds" {
			t.Fatalf("OnWindowOpenRequest called = %v, want [https://merchant.example/3ds]", called)
		}
	})

	t.Run("AllowInsecureLoopbackPolicy", func(t *testing.T) {
		ctx := t.Context()
		loopbackURL := "http://127.0.0.1:8080/3ds"

		// Default router rejects http://127.0.0.1:8080/3ds.
		var defaultCalled int
		defaultRouter := NewHostRouter(
			Handlers{
				OnWindowOpenRequest: func(_ context.Context, _ WindowOpenRequestParams) (*WindowOpenResult, error) {
					defaultCalled++
					return &WindowOpenResult{Opened: true}, nil
				},
			},
			WithAllowedOrigins("https://merchant.example"),
		)
		if _, err := defaultRouter.Dispatch(ctx, "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"s1"}}`)); err != nil {
			t.Fatalf("default ec.ready: %v", err)
		}
		if _, err := defaultRouter.Dispatch(ctx, "https://merchant.example", makeWindowOpenPayload(t, 2, loopbackURL)); err == nil {
			t.Fatal("expected default router to reject loopback HTTP URL")
		} else {
			var rpcErr *RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidParams {
				t.Fatalf("default router loopback err = %v, want CodeInvalidParams", err)
			}
		}
		if defaultCalled != 0 {
			t.Fatalf("default router called OnWindowOpenRequest %d times, want 0", defaultCalled)
		}

		// Router with AllowInsecureLoopback accepts http://127.0.0.1:8080/3ds
		// while still rejecting non-loopback HTTP URLs.
		var loopbackCalled []string
		loopbackRouter := NewHostRouter(
			Handlers{
				OnWindowOpenRequest: func(_ context.Context, p WindowOpenRequestParams) (*WindowOpenResult, error) {
					loopbackCalled = append(loopbackCalled, p.URL)
					return &WindowOpenResult{Opened: true}, nil
				},
			},
			WithAllowedOrigins("http://127.0.0.1:8080"),
			WithOriginOptions(OriginOptions{AllowInsecureLoopback: true}),
		)
		if _, err := loopbackRouter.Dispatch(ctx, "http://127.0.0.1:8080", []byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"s1"}}`)); err != nil {
			t.Fatalf("loopback ec.ready: %v", err)
		}
		if _, err := loopbackRouter.Dispatch(ctx, "http://127.0.0.1:8080", makeWindowOpenPayload(t, 2, "http://untrusted.example/redirect")); err == nil {
			t.Fatal("expected loopback router to reject non-loopback HTTP URL")
		} else {
			var rpcErr *RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidParams {
				t.Fatalf("loopback router non-loopback err = %v, want CodeInvalidParams", err)
			}
		}
		if _, err := loopbackRouter.Dispatch(ctx, "http://127.0.0.1:8080", makeWindowOpenPayload(t, 3, loopbackURL)); err != nil {
			t.Fatalf("loopback router valid loopback URL: %v", err)
		}
		if len(loopbackCalled) != 1 || loopbackCalled[0] != loopbackURL {
			t.Fatalf("loopback router OnWindowOpenRequest called = %v, want [%s]", loopbackCalled, loopbackURL)
		}
	})
}
