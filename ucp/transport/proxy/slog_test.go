package proxy_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
)

type proxyCaptureHandler struct {
	mu      sync.Mutex
	records []map[string]any
}

func (h *proxyCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *proxyCaptureHandler) Handle(_ context.Context, r slog.Record) error {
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
func (h *proxyCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *proxyCaptureHandler) WithGroup(string) slog.Handler      { return h }

type proxySpyHook struct {
	telemetry.NopHook
	mu    sync.Mutex
	count int
}

func (s *proxySpyHook) OnTransportCall(context.Context, telemetry.TransportEvent) {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
}

func TestProxyWithLoggerAndDebugLoggingComposesWithTelemetryHook(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"item-1","title":"Espresso"}`))
	}))
	defer upstream.Close()

	var logCap proxyCaptureHandler
	spy := &proxySpyHook{}
	h, err := proxy.NewRESTProxyHandler(upstream.URL,
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithLogger(slog.New(&logCap)),
		proxy.WithDebugLogging(true),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
			transport.WithTelemetryHook(spy),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/catalog/items/item-1", nil)
	req.Header.Set(transport.HeaderRequestID, "proxy-req-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxy status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get(transport.HeaderRequestID); got != "proxy-req-1" {
		t.Fatalf("proxy echoed Request-Id = %q, want proxy-req-1", got)
	}
	if spy.count == 0 || len(logCap.records) == 0 {
		t.Fatalf("expected both spy hook and slog logger to receive proxy events: spy=%d slog=%d", spy.count, len(logCap.records))
	}
}
