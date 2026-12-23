package a2a_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

type a2aCaptureHandler struct {
	mu      sync.Mutex
	records []map[string]any
}

func (h *a2aCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *a2aCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	m := map[string]any{"level": r.Level, "msg": r.Message}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, m)
	h.mu.Unlock()
	return nil
}
func (h *a2aCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *a2aCaptureHandler) WithGroup(string) slog.Handler      { return h }

type a2aSpyHook struct {
	telemetry.NopHook
	mu    sync.Mutex
	count int
}

func (s *a2aSpyHook) OnTransportCall(context.Context, telemetry.TransportEvent) {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
}

func TestA2AServerEchoesRequestIDOnAllResponses(t *testing.T) {
	var srvLogs a2aCaptureHandler
	merchant := ucpcheck.NewMerchant("http://127.0.0.1:8080", nil)
	h := a2a.NewHandler(merchant,
		a2a.WithBasePath("/a2a"),
		a2a.WithServerLogger(slog.New(&srvLogs)),
		a2a.WithServerDebugLogging(true),
		a2a.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)

	// 1. 404 Not Found echoes supplied valid Request-Id.
	req404 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/unknown", nil)
	req404.Header.Set(transport.HeaderRequestID, "a2a-404-req")
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec404.Code)
	}
	if got := rec404.Header().Get(transport.HeaderRequestID); got != "a2a-404-req" {
		t.Fatalf("404 echoed Request-Id = %q, want a2a-404-req", got)
	}

	// 2. 405 Method Not Allowed generates a valid Request-Id when none supplied.
	req405 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/a2a", nil)
	rec405 := httptest.NewRecorder()
	h.ServeHTTP(rec405, req405)
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec405.Code)
	}
	if got := rec405.Header().Get(transport.HeaderRequestID); !transport.ValidateRequestID(got) {
		t.Fatalf("405 generated invalid Request-Id: %q", got)
	}

	// 3. Invalid supplied Request-Id is replaced with a fresh valid one on error response.
	reqBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/a2a", strings.NewReader(`{not-json`))
	reqBad.Header.Set(transport.HeaderRequestID, "bad value with spaces")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", recBad.Code)
	}
	if got := recBad.Header().Get(transport.HeaderRequestID); !transport.ValidateRequestID(got) || got == "bad value with spaces" {
		t.Fatalf("400 replaced Request-Id = %q, want fresh valid ID", got)
	}
}

func TestA2AClientRequestIDStatusErrorRPCErrorResponseMetaAndLogger(t *testing.T) {
	mode := "rpc_error"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "http_error":
			w.Header().Set(transport.HeaderRequestID, "a2a-http-err-500")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"internal_error","message":"backend down"}`))
		case "rpc_error":
			w.Header().Set(transport.HeaderRequestID, "a2a-rpc-err-42")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"task not found"}}`))
		case "success":
			w.Header().Set(transport.HeaderRequestID, "a2a-ok-99")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"id":"task-1","status":{"state":"completed"},"artifacts":[{"parts":[{"kind":"data","data":{"a2a.ucp.catalog":{"id":"item-1","title":"Espresso"}}}]}]}}`))
		}
	}))
	defer srv.Close()

	var logCap a2aCaptureHandler
	spy := &a2aSpyHook{}
	client, err := a2a.NewClient(srv.URL,
		a2a.WithAllowInsecureLoopback(true),
		a2a.WithAllowPrivateNetworks(true),
		a2a.WithTelemetryHook(spy),
		a2a.WithLogger(slog.New(&logCap)),
		a2a.WithDebugLogging(true),
	)
	if err != nil {
		t.Fatalf("a2a.NewClient: %v", err)
	}

	// 1. JSON-RPC error populates RPCError.RequestID and ResponseMeta.
	mode = "rpc_error"
	var rpcMeta transport.ResponseMeta
	_, err = client.LookupCatalogItem(transport.WithResponseMeta(t.Context(), &rpcMeta), "item-1")
	var rpcErr *a2a.RPCError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *a2a.RPCError, got %T (%v)", err, err)
	}
	if rpcErr.RequestID != "a2a-rpc-err-42" {
		t.Fatalf("RPCError.RequestID = %q, want a2a-rpc-err-42", rpcErr.RequestID)
	}
	if !strings.Contains(rpcErr.Error(), "(request_id=a2a-rpc-err-42)") {
		t.Fatalf("RPCError.Error() = %q, want request_id included", rpcErr.Error())
	}
	if rpcMeta.StatusCode != http.StatusOK || rpcMeta.RequestID != "a2a-rpc-err-42" {
		t.Fatalf("rpcMeta = %+v, want {RequestID:a2a-rpc-err-42 StatusCode:200}", rpcMeta)
	}

	// 2. Non-2xx HTTP error returns *transport.StatusError with RequestID.
	mode = "http_error"
	var httpMeta transport.ResponseMeta
	_, err = client.LookupCatalogItem(transport.WithResponseMeta(t.Context(), &httpMeta), "item-1")
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) {
		t.Fatalf("expected *transport.StatusError, got %T (%v)", err, err)
	}
	if stErr.RequestID != "a2a-http-err-500" {
		t.Fatalf("StatusError.RequestID = %q, want a2a-http-err-500", stErr.RequestID)
	}
	if httpMeta.StatusCode != http.StatusInternalServerError || httpMeta.RequestID != "a2a-http-err-500" {
		t.Fatalf("httpMeta = %+v, want {RequestID:a2a-http-err-500 StatusCode:500}", httpMeta)
	}

	// 3. Successful call captures ResponseMeta.
	mode = "success"
	var okMeta transport.ResponseMeta
	item, err := client.LookupCatalogItem(transport.WithResponseMeta(t.Context(), &okMeta), "item-1")
	if err != nil {
		t.Fatalf("LookupCatalogItem(success): %v", err)
	}
	if item.ID != "item-1" {
		t.Fatalf("item.ID = %q, want item-1", item.ID)
	}
	if okMeta.StatusCode != http.StatusOK || okMeta.RequestID != "a2a-ok-99" {
		t.Fatalf("okMeta = %+v, want {RequestID:a2a-ok-99 StatusCode:200}", okMeta)
	}

	if spy.count != 3 || len(logCap.records) != 3 {
		t.Fatalf("composition counts = (spy=%d, slog=%d), want (3, 3)", spy.count, len(logCap.records))
	}
}
