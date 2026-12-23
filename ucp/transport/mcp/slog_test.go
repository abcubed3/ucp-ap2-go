package mcp_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

type mcpCaptureHandler struct {
	mu      sync.Mutex
	records []map[string]any
}

func (h *mcpCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *mcpCaptureHandler) Handle(_ context.Context, r slog.Record) error {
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
func (h *mcpCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *mcpCaptureHandler) WithGroup(string) slog.Handler      { return h }

type mcpSpyHook struct {
	telemetry.NopHook
	mu    sync.Mutex
	count int
}

func (s *mcpSpyHook) OnTransportCall(context.Context, telemetry.TransportEvent) {
	s.mu.Lock()
	s.count++
	s.mu.Unlock()
}

func TestMCPClientAndServerWithLoggerAndResponseMeta(t *testing.T) {
	var srvLogs mcpCaptureHandler
	var cliLogs mcpCaptureHandler
	spy := &mcpSpyHook{}

	merchant := ucpcheck.NewMerchant("http://127.0.0.1:8080", nil)
	handler := mcp.NewHandler(merchant,
		mcp.WithServerLogger(slog.New(&srvLogs)),
		mcp.WithServerDebugLogging(true),
		mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	client, err := mcp.NewClient(srv.URL,
		mcp.WithAllowInsecureLoopback(true),
		mcp.WithAllowPrivateNetworks(true),
		mcp.WithTelemetryHook(spy),
		mcp.WithLogger(slog.New(&cliLogs)),
		mcp.WithDebugLogging(true),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	var meta transport.ResponseMeta
	ctx := transport.ContextWithRequestID(t.Context(), "mcp-corr-123")
	ctx = transport.WithResponseMeta(ctx, &meta)
	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) == 0 {
		t.Fatal("expected non-empty MCP tools list")
	}
	if meta.StatusCode != http.StatusOK || meta.RequestID != "mcp-corr-123" {
		t.Fatalf("MCP ResponseMeta = %+v, want {RequestID:mcp-corr-123 StatusCode:200}", meta)
	}
	if spy.count == 0 || len(cliLogs.records) == 0 {
		t.Fatalf("expected both spy hook and slog logger to receive MCP events: spy=%d slog=%d", spy.count, len(cliLogs.records))
	}
}
