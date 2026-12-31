package examples_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	connectucp "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/a2agrpc"
	"ucp.abcubed3.dev/connect/backend"
	"ucp.abcubed3.dev/connect/ucprpc"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/proxy"
	"ucp.abcubed3.dev/transport/rest"
)

type conformanceCatalogSvc struct{}

func (conformanceCatalogSvc) SearchCatalog(_ context.Context, _ *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	return &schema.CatalogSearchResponse{
		Items: []schema.CatalogItem{
			{ID: "sku_1", Title: "Conformance Widget", Price: schema.Money{Amount: 1000, Currency: "USD"}},
		},
		Total: 1,
	}, nil
}

func (conformanceCatalogSvc) LookupCatalog(_ context.Context, _ *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	return &schema.CatalogLookupResponse{}, nil
}

func (conformanceCatalogSvc) GetProduct(_ context.Context, id string) (*schema.CatalogItem, error) {
	return &schema.CatalogItem{ID: id, Title: "Conformance Widget", Price: schema.Money{Amount: 1000, Currency: "USD"}}, nil
}

func (conformanceCatalogSvc) LookupCatalogItem(_ context.Context, id string) (*schema.CatalogItem, error) {
	return &schema.CatalogItem{ID: id, Title: "Conformance Widget", Price: schema.Money{Amount: 1000, Currency: "USD"}}, nil
}

type noopTokenVerifier struct{}

func (noopTokenVerifier) VerifyAccessToken(_ context.Context, _ string) (*identity.LinkedIdentity, error) {
	return &identity.LinkedIdentity{Subject: "sub-1"}, nil
}

type transportHarness struct {
	name            string
	build           func(t *testing.T, mode harnessMode, resolver signing.KeyResolver, clock func() time.Time) http.Handler
	postReq         func(t *testing.T) *http.Request
	emptyMethodReqs func(t *testing.T) []*http.Request
	expectOKStatus  int
}

type harnessMode int

const (
	modeVerifyOnly harnessMode = iota
	modeVerifyThenDisable
	modeVerifyAllowMissingDigest
)

func signConformanceRequest(t *testing.T, req *http.Request, priv *ecdsa.PrivateKey, clock func() time.Time, includeDigest bool) {
	t.Helper()
	opts := signing.SignOptions{
		KeyID:      "agent-k1",
		PrivateKey: priv,
		Clock:      clock,
	}
	if !includeDigest {
		opts.CoveredComponents = []string{"@method", "@authority", "@path"}
	}
	if err := signing.SignRequest(req, opts); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if !includeDigest {
		req.Header.Del("Content-Digest")
	}
}

func TestServerOptionConformanceAcrossAllSevenTransports(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return fixedNow }
	resolver := signing.StaticKeyResolver("agent-k1", &priv.PublicKey)

	handlers := transport.Handlers{Catalog: conformanceCatalogSvc{}}
	baseWrapperOpts := []transport.WrapperOption{
		transport.WithRequireUCPAgent(false),
		transport.WithClock(clock),
	}

	// Upstream REST server for the reverse-proxy harness.
	upstreamREST := httptest.NewServer(rest.NewHandlerFromHandlers(
		handlers,
		rest.WithWrapperOptions(baseWrapperOpts...),
	))
	t.Cleanup(upstreamREST.Close)

	makeVerifyOpts := func(mode harnessMode, r signing.KeyResolver) signing.VerifyOptions {
		opts := signing.VerifyOptions{Resolver: r}
		if mode == modeVerifyAllowMissingDigest {
			opts.AllowMissingContentDigest = true
		}
		return opts
	}

	harnesses := []transportHarness{
		{
			name: "rest",
			build: func(_ *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []rest.ServerOption{
					rest.WithWrapperOptions(baseWrapperOpts...),
					rest.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, rest.WithRequireSignatures(false))
				}
				return rest.NewHandlerFromHandlers(handlers, opts...)
			},
			postReq: func(_ *testing.T) *http.Request {
				req := httptest.NewRequest(http.MethodPost, "https://shop.example/catalog/search", bytes.NewReader([]byte(`{"query":"widget"}`)))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			emptyMethodReqs: func(_ *testing.T) []*http.Request {
				var out []*http.Request
				for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
					req := httptest.NewRequest(m, "https://shop.example/catalog/items/sku_1", nil)
					req.Host = "shop.example"
					out = append(out, req)
				}
				return out
			},
			expectOKStatus: http.StatusOK,
		},
		{
			name: "mcp",
			build: func(_ *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []mcp.ServerOption{
					mcp.WithWrapperOptions(baseWrapperOpts...),
					mcp.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, mcp.WithRequireSignatures(false))
				}
				return mcp.NewHandlerFromHandlers(handlers, opts...)
			},
			postReq: func(_ *testing.T) *http.Request {
				body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`
				req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", strings.NewReader(body))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				return req
			},
			emptyMethodReqs: func(_ *testing.T) []*http.Request {
				var out []*http.Request
				for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
					req := httptest.NewRequest(m, "https://shop.example/mcp", nil)
					req.Host = "shop.example"
					out = append(out, req)
				}
				return out
			},
			expectOKStatus: http.StatusOK,
		},
		{
			name: "a2a",
			build: func(_ *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []a2a.ServerOption{
					a2a.WithWrapperOptions(baseWrapperOpts...),
					a2a.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, a2a.WithRequireSignatures(false))
				}
				return a2a.NewHandlerFromHandlers(handlers, opts...)
			},
			postReq: func(_ *testing.T) *http.Request {
				body := `{"jsonrpc":"2.0","id":"1","method":"message/send","params":{"message":{"messageId":"m1","role":"user","parts":[{"kind":"data","data":{"a2a.ucp.action":"search_catalog","a2a.ucp.catalog.search":{"query":"widget"}}}]}}}`
				req := httptest.NewRequest(http.MethodPost, "https://shop.example/", strings.NewReader(body))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			expectOKStatus: http.StatusOK,
		},
		{
			name: "proxy",
			build: func(t *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []proxy.Option{
					proxy.WithAllowInsecureLoopback(true),
					proxy.WithAllowPrivateNetworks(true),
					proxy.WithWrapperOptions(baseWrapperOpts...),
					proxy.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, proxy.WithRequireSignatures(false))
				}
				h, err := proxy.NewRESTProxyHandler(upstreamREST.URL, opts...)
				if err != nil {
					t.Fatalf("NewRESTProxyHandler: %v", err)
				}
				return h
			},
			postReq: func(_ *testing.T) *http.Request {
				req := httptest.NewRequest(http.MethodPost, "https://shop.example/catalog/search", bytes.NewReader([]byte(`{"query":"widget"}`)))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			emptyMethodReqs: func(_ *testing.T) []*http.Request {
				var out []*http.Request
				for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
					req := httptest.NewRequest(m, "https://shop.example/catalog/items/sku_1", nil)
					req.Host = "shop.example"
					out = append(out, req)
				}
				return out
			},
			expectOKStatus: http.StatusOK,
		},
		{
			name: "connect/ucprpc",
			build: func(_ *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []ucprpc.ServerOption{
					ucprpc.WithWrapperOptions(baseWrapperOpts...),
					ucprpc.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, ucprpc.WithRequireSignatures(false))
				}
				_, h := ucprpc.NewHandlerFromHandlers(handlers, opts...)
				return h
			},
			postReq: func(_ *testing.T) *http.Request {
				rawB64 := base64.StdEncoding.EncodeToString([]byte(`{"query":"widget"}`))
				req := httptest.NewRequest(http.MethodPost, "https://shop.example"+ucprpc.ProcedureSearchCatalog, strings.NewReader(`{"rawJson":"`+rawB64+`"}`))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			expectOKStatus: http.StatusOK,
		},
		{
			name: "connect/a2agrpc",
			build: func(_ *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []a2agrpc.ServerOption{
					a2agrpc.WithWrapperOptions(baseWrapperOpts...),
					a2agrpc.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, a2agrpc.WithRequireSignatures(false))
				}
				_, h := a2agrpc.NewHandlerFromHandlers(handlers, opts...)
				return h
			},
			postReq: func(t *testing.T) *http.Request {
				t.Helper()
				part := a2a.Part{
					Kind: a2a.PartKindData,
					Data: map[string]json.RawMessage{
						a2a.DataKeyAction:        json.RawMessage(`"search_catalog"`),
						"a2a.ucp.catalog.search": json.RawMessage(`{"query":"widget"}`),
					},
				}
				pb := a2agrpc.SendMessageParamsToProto(a2a.SendMessageParams{
					Message: a2a.Message{
						MessageID: "m1",
						Role:      "user",
						Parts:     []a2a.Part{part},
					},
				})
				body, err := protojson.Marshal(pb)
				if err != nil {
					t.Fatalf("protojson.Marshal: %v", err)
				}
				req := httptest.NewRequest(http.MethodPost, "https://shop.example"+a2agrpc.ProcedureSendMessage, bytes.NewReader(body))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			expectOKStatus: http.StatusOK,
		},
		{
			name: "connect/backend",
			build: func(_ *testing.T, mode harnessMode, r signing.KeyResolver, _ func() time.Time) http.Handler {
				opts := []backend.ServerOption{
					backend.WithWrapperOptions(baseWrapperOpts...),
					backend.WithVerifySignatures(makeVerifyOpts(mode, r)),
				}
				if mode == modeVerifyThenDisable {
					opts = append(opts, backend.WithRequireSignatures(false))
				}
				_, h := backend.NewServer(handlers, opts...)
				return h
			},
			postReq: func(_ *testing.T) *http.Request {
				rawB64 := base64.StdEncoding.EncodeToString([]byte(`{"query":"widget"}`))
				req := httptest.NewRequest(http.MethodPost, "https://shop.example"+ucprpc.ProcedureSearchCatalog, strings.NewReader(`{"rawJson":"`+rawB64+`"}`))
				req.Host = "shop.example"
				req.Header.Set("Content-Type", "application/json")
				return req
			},
			expectOKStatus: http.StatusOK,
		},
	}

	for _, tc := range harnesses {
		t.Run(tc.name, func(t *testing.T) {
			verifyHandler := tc.build(t, modeVerifyOnly, resolver, clock)

			// 1. Unsigned POST must be rejected.
			t.Run("rejects_unsigned_POST", func(t *testing.T) {
				rec := httptest.NewRecorder()
				verifyHandler.ServeHTTP(rec, tc.postReq(t))
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("unsigned POST status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
				}
			})

			// 2. Signed POST missing Content-Digest must be rejected (preserves default RequireContentDigest).
			t.Run("rejects_POST_missing_Content-Digest", func(t *testing.T) {
				req := tc.postReq(t)
				signConformanceRequest(t, req, priv, clock, false)
				rec := httptest.NewRecorder()
				verifyHandler.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("signed POST without Content-Digest status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
				}
			})

			// 3. Properly signed POST with Content-Digest succeeds.
			t.Run("accepts_signed_POST_with_Content-Digest", func(t *testing.T) {
				req := tc.postReq(t)
				signConformanceRequest(t, req, priv, clock, true)
				rec := httptest.NewRecorder()
				verifyHandler.ServeHTTP(rec, req)
				if rec.Code != tc.expectOKStatus {
					t.Fatalf("signed POST status = %d, want %d (body=%s)", rec.Code, tc.expectOKStatus, rec.Body.String())
				}
			})

			// 4. Explicit AllowMissingContentDigest opt-out accepts signed POST without Content-Digest.
			t.Run("allows_missing_Content-Digest_when_opted_out", func(t *testing.T) {
				optOutHandler := tc.build(t, modeVerifyAllowMissingDigest, resolver, clock)
				req := tc.postReq(t)
				signConformanceRequest(t, req, priv, clock, false)
				rec := httptest.NewRecorder()
				optOutHandler.ServeHTTP(rec, req)
				if rec.Code != tc.expectOKStatus {
					t.Fatalf("opt-out POST status = %d, want %d (body=%s)", rec.Code, tc.expectOKStatus, rec.Body.String())
				}
			})

			// 5. WithVerifySignatures followed by WithRequireSignatures(false) disables verification.
			t.Run("WithRequireSignatures_false_disables_verification", func(t *testing.T) {
				disabledHandler := tc.build(t, modeVerifyThenDisable, resolver, clock)
				rec := httptest.NewRecorder()
				disabledHandler.ServeHTTP(rec, tc.postReq(t))
				if rec.Code != tc.expectOKStatus {
					t.Fatalf("unsigned POST after WithRequireSignatures(false) status = %d, want %d (body=%s)", rec.Code, tc.expectOKStatus, rec.Body.String())
				}
			})

			// 6. Empty GET, HEAD, DELETE without Content-Digest pass signature verification.
			if tc.emptyMethodReqs != nil {
				t.Run("accepts_empty_GET_HEAD_DELETE_without_Content-Digest", func(t *testing.T) {
					for _, req := range tc.emptyMethodReqs(t) {
						signConformanceRequest(t, req, priv, clock, false)
						rec := httptest.NewRecorder()
						verifyHandler.ServeHTTP(rec, req)
						if rec.Code == http.StatusUnauthorized {
							t.Fatalf("signed empty %s without Content-Digest was rejected with 401 (body=%s)", req.Method, rec.Body.String())
						}
					}
				})
			}
		})
	}

	// Verify empty GET/HEAD/DELETE without Content-Digest also pass ConnectRPC middleware and A2A VerifyHTTPRequest.
	t.Run("connect_and_a2a_empty_GET_HEAD_DELETE_pass_signature_verification", func(t *testing.T) {
		wrapped := connectucp.WrapServerHandler(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			connectucp.ServerMiddlewareOptions{
				VerifyOptions:     &signing.VerifyOptions{Resolver: resolver},
				RequireSignatures: true,
				Clock:             clock,
			},
		)
		a2aSrv := a2a.NewHandlerFromHandlers(
			handlers,
			a2a.WithWrapperOptions(baseWrapperOpts...),
			a2a.WithVerifySignatures(signing.VerifyOptions{Resolver: resolver}),
		).(*a2a.Server)

		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
			req := httptest.NewRequest(method, "https://shop.example/probe", nil)
			req.Host = "shop.example"
			signConformanceRequest(t, req, priv, clock, false)

			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("connect WrapServerHandler %s without Content-Digest status = %d, want 200", method, rec.Code)
			}

			reqA2A := httptest.NewRequest(method, "https://shop.example/probe", nil)
			reqA2A.Host = "shop.example"
			signConformanceRequest(t, reqA2A, priv, clock, false)
			if _, _, err := a2aSrv.VerifyHTTPRequest(reqA2A); err != nil {
				t.Fatalf("a2a VerifyHTTPRequest %s without Content-Digest err = %v", method, err)
			}
		}
	})
}

func TestMCPWithBasePathAndSignatures(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return fixedNow }
	resolver := signing.StaticKeyResolver("agent-k1", &priv.PublicKey)

	h := mcp.NewHandlerFromHandlers(
		transport.Handlers{Catalog: conformanceCatalogSvc{}},
		mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false), transport.WithClock(clock)),
		mcp.WithBasePath("/mcp"),
		mcp.WithVerifySignatures(signing.VerifyOptions{Resolver: resolver}),
	)

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`

	// Non-matching paths must return 404.
	for _, p := range []string{"/", "/other", "/mcp/extra"} {
		req := httptest.NewRequest(http.MethodPost, "https://shop.example"+p, strings.NewReader(initBody))
		req.Host = "shop.example"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		signConformanceRequest(t, req, priv, clock, true)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST %s status = %d, want 404", p, rec.Code)
		}
	}

	// Matching path /mcp signed over /mcp succeeds.
	okReq := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", strings.NewReader(initBody))
	okReq.Host = "shop.example"
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("Accept", "application/json, text/event-stream")
	signConformanceRequest(t, okReq, priv, clock, true)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, okReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /mcp status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	// Request arriving at /mcp but signed over "/" must fail signature verification.
	mismatchReq := httptest.NewRequest(http.MethodPost, "https://shop.example/", strings.NewReader(initBody))
	mismatchReq.Host = "shop.example"
	mismatchReq.Header.Set("Content-Type", "application/json")
	mismatchReq.Header.Set("Accept", "application/json, text/event-stream")
	signConformanceRequest(t, mismatchReq, priv, clock, true)
	mismatchReq.URL.Path = "/mcp"
	recMismatch := httptest.NewRecorder()
	h.ServeHTTP(recMismatch, mismatchReq)
	if recMismatch.Code != http.StatusUnauthorized {
		t.Fatalf("POST /mcp signed over / status = %d, want 401", recMismatch.Code)
	}
}

func TestMCPAndA2AWithSignResponses(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return fixedNow }
	signOpts := signing.SignOptions{
		KeyID:      "merchant-resp-k1",
		PrivateKey: priv,
		Clock:      clock,
	}
	handlers := transport.Handlers{Catalog: conformanceCatalogSvc{}}
	wrapperOpts := []transport.WrapperOption{transport.WithRequireUCPAgent(false), transport.WithClock(clock)}

	t.Run("mcp_signs_JSON_responses", func(t *testing.T) {
		h := mcp.NewHandlerFromHandlers(
			handlers,
			mcp.WithWrapperOptions(wrapperOpts...),
			mcp.WithSignResponses(signOpts),
		)
		initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", strings.NewReader(initBody))
		req.Host = "shop.example"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP status = %d, want 200 (body=%s)", resp.StatusCode, rec.Body.String())
		}
		if resp.Header.Get("Signature") == "" || resp.Header.Get("Signature-Input") == "" || resp.Header.Get("Content-Digest") == "" {
			t.Fatalf("expected Signature, Signature-Input, Content-Digest headers, got %v", resp.Header)
		}
		if _, err := signing.VerifyResponse(resp, req, signing.VerifyOptions{
			Resolver: signing.StaticKeyResolver("merchant-resp-k1", &priv.PublicKey),
			Clock:    clock,
		}); err != nil {
			t.Fatalf("VerifyResponse(MCP): %v", err)
		}
	})

	t.Run("mcp_invalid_sign_options_fails_closed", func(t *testing.T) {
		h := mcp.NewHandlerFromHandlers(
			handlers,
			mcp.WithWrapperOptions(wrapperOpts...),
			mcp.WithSignResponses(signing.SignOptions{KeyID: "missing-key"}),
		)
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("MCP invalid WithSignResponses status = %d, want 500", rec.Code)
		}
	})

	t.Run("a2a_signs_JSON_responses", func(t *testing.T) {
		h := a2a.NewHandlerFromHandlers(
			handlers,
			a2a.WithWrapperOptions(wrapperOpts...),
			a2a.WithSignResponses(signOpts),
		)
		body := `{"jsonrpc":"2.0","id":"1","method":"message/send","params":{"message":{"messageId":"m1","role":"user","parts":[{"kind":"data","data":{"a2a.ucp.catalog.search":{"query":"widget"}}}]}}}`
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/", strings.NewReader(body))
		req.Host = "shop.example"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("A2A status = %d, want 200 (body=%s)", resp.StatusCode, rec.Body.String())
		}
		if resp.Header.Get("Signature") == "" || resp.Header.Get("Signature-Input") == "" || resp.Header.Get("Content-Digest") == "" {
			t.Fatalf("expected Signature, Signature-Input, Content-Digest headers, got %v", resp.Header)
		}
		if _, err := signing.VerifyResponse(resp, req, signing.VerifyOptions{
			Resolver: signing.StaticKeyResolver("merchant-resp-k1", &priv.PublicKey),
			Clock:    clock,
		}); err != nil {
			t.Fatalf("VerifyResponse(A2A): %v", err)
		}
	})

	t.Run("a2a_invalid_sign_options_fails_closed", func(t *testing.T) {
		h := a2a.NewHandlerFromHandlers(
			handlers,
			a2a.WithWrapperOptions(wrapperOpts...),
			a2a.WithSignResponses(signing.SignOptions{KeyID: "missing-key"}),
		)
		req := httptest.NewRequest(http.MethodPost, "https://shop.example/", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("A2A invalid WithSignResponses status = %d, want 500", rec.Code)
		}
	})
}

func TestRESTAndMCPNewHandlerFromWrapperFailClosedOnWrapperOptions(t *testing.T) {
	wrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{Catalog: conformanceCatalogSvc{}},
		transport.WithRequireUCPAgent(false),
	)

	restCases := []struct {
		name string
		opt  rest.ServerOption
	}{
		{"WithWrapperOptions", rest.WithWrapperOptions(transport.WithRequireUCPAgent(true))},
		{"WithTokenVerifier", rest.WithTokenVerifier(noopTokenVerifier{})},
		{"WithRequireLinkedIdentity", rest.WithRequireLinkedIdentity()},
	}
	for _, tc := range restCases {
		t.Run("rest_"+tc.name, func(t *testing.T) {
			h := rest.NewHandlerFromWrapper(wrapper, tc.opt)
			req := httptest.NewRequest(http.MethodPost, "https://shop.example/catalog/search", strings.NewReader(`{"query":"widget"}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("rest.NewHandlerFromWrapper(%s) status = %d, want 500", tc.name, rec.Code)
			}
			var payload map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["code"] != "internal_error" {
				t.Fatalf("unexpected error body: %s", rec.Body.String())
			}
		})
	}

	mcpCases := []struct {
		name string
		opt  mcp.ServerOption
	}{
		{"WithWrapperOptions", mcp.WithWrapperOptions(transport.WithRequireUCPAgent(true))},
		{"WithTokenVerifier", mcp.WithTokenVerifier(noopTokenVerifier{})},
		{"WithRequireLinkedIdentity", mcp.WithRequireLinkedIdentity()},
	}
	for _, tc := range mcpCases {
		t.Run("mcp_"+tc.name, func(t *testing.T) {
			h := mcp.NewHandlerFromWrapper(wrapper, tc.opt)
			req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("mcp.NewHandlerFromWrapper(%s) status = %d, want 500", tc.name, rec.Code)
			}
		})
	}
}
