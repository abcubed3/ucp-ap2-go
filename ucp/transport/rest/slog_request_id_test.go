package rest_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type restCaptureHandler struct {
	mu      sync.Mutex
	records []map[string]any
}

func (h *restCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *restCaptureHandler) Handle(_ context.Context, r slog.Record) error {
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
func (h *restCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *restCaptureHandler) WithGroup(string) slog.Handler      { return h }

type restSpyHook struct {
	telemetry.NopHook
	mu    sync.Mutex
	count int
}

func (s *restSpyHook) OnTransportCall(context.Context, telemetry.TransportEvent) {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
}

func TestRESTClientRequestIDResponseMetaStatusErrorAndLogger(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog/items/ok-1":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(transport.HeaderRequestID, "rest-ok-req-1")
			_ = json.NewEncoder(w).Encode(&schema.CatalogItem{ID: "ok-1", Title: "Espresso"})
		case "/catalog/items/missing":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(transport.HeaderRequestID, "rest-err-req-404")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","message":"item missing"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(transport.HeaderRequestID, "bad\r\ninjected")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"invalid_request","message":"bad id"}`))
		}
	}))
	defer srv.Close()

	var logCap restCaptureHandler
	spy := &restSpyHook{}
	client, err := rest.NewClient(srv.URL,
		rest.WithAllowInsecureLoopback(true),
		rest.WithAllowPrivateNetworks(true),
		rest.WithTelemetryHook(spy),
		rest.WithLogger(slog.New(&logCap)),
		rest.WithDebugLogging(true),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}

	// 1. Successful call captures ResponseMeta and logs to both slog and custom hook.
	var okMeta transport.ResponseMeta
	ctx := transport.WithResponseMeta(t.Context(), &okMeta)
	item, err := client.LookupCatalogItem(ctx, "ok-1")
	if err != nil {
		t.Fatalf("LookupCatalogItem(ok-1): %v", err)
	}
	if item.ID != "ok-1" {
		t.Fatalf("item.ID = %q, want ok-1", item.ID)
	}
	if okMeta.StatusCode != http.StatusOK || okMeta.RequestID != "rest-ok-req-1" {
		t.Fatalf("okMeta = %+v, want {RequestID:rest-ok-req-1 StatusCode:200}", okMeta)
	}

	// 2. Non-2xx call populates StatusError.RequestID and ResponseMeta.
	var errMeta transport.ResponseMeta
	errCtx := transport.WithResponseMeta(t.Context(), &errMeta)
	_, err = client.LookupCatalogItem(errCtx, "missing")
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) {
		t.Fatalf("expected *transport.StatusError, got %T (%v)", err, err)
	}
	if stErr.RequestID != "rest-err-req-404" {
		t.Fatalf("StatusError.RequestID = %q, want rest-err-req-404", stErr.RequestID)
	}
	if !strings.Contains(stErr.Error(), "rest-err-req-404") {
		t.Fatalf("StatusError.Error() = %q, want request_id included", stErr.Error())
	}
	if errMeta.StatusCode != http.StatusNotFound || errMeta.RequestID != "rest-err-req-404" {
		t.Fatalf("errMeta = %+v, want {RequestID:rest-err-req-404 StatusCode:404}", errMeta)
	}

	// 3. Invalid Request-Id header is rejected on both StatusError and ResponseMeta.
	var badMeta transport.ResponseMeta
	_, err = client.LookupCatalogItem(transport.WithResponseMeta(t.Context(), &badMeta), "bad")
	var stErr2 *transport.StatusError
	if !errors.As(err, &stErr2) {
		t.Fatalf("expected *transport.StatusError, got %T (%v)", err, err)
	}
	if stErr2.RequestID != "" || badMeta.RequestID != "" {
		t.Fatalf("invalid Request-Id leaked: stErr=%q meta=%q", stErr2.RequestID, badMeta.RequestID)
	}

	if spy.count != 3 {
		t.Fatalf("spy hook count = %d, want 3", spy.count)
	}
	if len(logCap.records) != 3 {
		t.Fatalf("slog record count = %d, want 3", len(logCap.records))
	}
	first := logCap.records[0]
	if first["operation"] != transport.OpLookupCatalogItem ||
		first["transport"] != string(transport.TransportREST) ||
		first["status_code"] != int64(http.StatusOK) {
		t.Fatalf("unexpected first slog record: %+v", first)
	}
	if _, hasDur := first["duration"]; !hasDur {
		t.Fatalf("missing duration attr in slog record: %+v", first)
	}
	if _, hasReqID := first["request_id"]; !hasReqID {
		t.Fatalf("missing request_id attr in slog record: %+v", first)
	}
}

func TestRESTServerWithServerLogger(t *testing.T) {
	var logCap restCaptureHandler
	h := rest.NewHandler(nil,
		rest.WithServerLogger(slog.New(&logCap)),
		rest.WithServerDebugLogging(true),
	)
	if h == nil {
		t.Fatal("rest.NewHandler returned nil")
	}
}
