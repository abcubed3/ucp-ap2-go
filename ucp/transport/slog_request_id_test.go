package transport_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type slogMemHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *slogMemHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *slogMemHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *slogMemHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *slogMemHandler) WithGroup(string) slog.Handler      { return h }

func TestDecodeHTTPErrorWithHeaderAndStatusErrorFormatting(t *testing.T) {
	hdr := http.Header{
		transport.HeaderRequestID: []string{"req-err-404"},
	}
	err := transport.DecodeHTTPErrorWithHeader(http.StatusNotFound, hdr, []byte(`{"code":"not_found","message":"missing item"}`))
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) {
		t.Fatalf("expected *StatusError, got %T", err)
	}
	if stErr.RequestID != "req-err-404" {
		t.Fatalf("StatusError.RequestID = %q, want req-err-404", stErr.RequestID)
	}
	if !strings.Contains(stErr.Error(), "(request_id=req-err-404)") {
		t.Fatalf("StatusError.Error() = %q, want request_id included", stErr.Error())
	}

	// Invalid Request-Id header is rejected.
	badHdr := http.Header{
		transport.HeaderRequestID: []string{"bad\r\nheader"},
	}
	err2 := transport.DecodeHTTPErrorWithHeader(http.StatusBadRequest, badHdr, []byte(`{"code":"invalid_request","message":"bad"}`))
	var stErr2 *transport.StatusError
	if !errors.As(err2, &stErr2) {
		t.Fatalf("expected *StatusError, got %T", err2)
	}
	if stErr2.RequestID != "" {
		t.Fatalf("invalid Request-Id was not rejected: %q", stErr2.RequestID)
	}
	if strings.Contains(stErr2.Error(), "request_id=") {
		t.Fatalf("StatusError.Error() should omit empty request_id: %q", stErr2.Error())
	}

	// Backward-compatible DecodeHTTPError works identically.
	legacyErr := transport.DecodeHTTPError(http.StatusInternalServerError, []byte(`{"code":"internal","message":"boom"}`))
	if legacyErr.Error() != "transport HTTP 500 [internal]: boom" {
		t.Fatalf("DecodeHTTPError() = %q, want exact legacy format", legacyErr.Error())
	}
}

func TestWithResponseMetaAndLoggerComposition(t *testing.T) {
	var recHandler slogMemHandler
	customHook := &captureTransportHook{}

	cfg := &transport.HTTPClientConfig{
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header: http.Header{
						"Content-Type":            []string{"application/json"},
						transport.HeaderRequestID: []string{"echoed-id-77"},
					},
					Body: io.NopCloser(bytes.NewReader([]byte(`{"ok":true}`))),
				}, nil
			}),
		},
		AllowPrivateNetworks: true,
		TelemetryHook:        customHook,
		Logger:               slog.New(&recHandler),
	}
	cfg.Normalize()
	// Calling Normalize twice must not double-wrap SlogHook.
	cfg.Normalize()

	var meta transport.ResponseMeta
	ctx := transport.WithResponseMeta(t.Context(), &meta)
	status, _, _, err := transport.DoHTTPWithRetry(ctx, cfg, transport.TransportREST, transport.OpSearchCatalog, func(reqCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(reqCtx, http.MethodPost, "https://merchant.example/catalog/search", bytes.NewReader([]byte(`{}`)))
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("DoHTTPWithRetry = (%d, %v), want (200, nil)", status, err)
	}
	if meta.StatusCode != http.StatusOK || meta.RequestID != "echoed-id-77" {
		t.Fatalf("ResponseMeta = %+v, want {RequestID:echoed-id-77 StatusCode:200}", meta)
	}
	if len(customHook.events) != 1 {
		t.Fatalf("customHook received %d events, want 1", len(customHook.events))
	}
	if len(recHandler.records) != 1 {
		t.Fatalf("slog logger received %d records, want 1", len(recHandler.records))
	}

	// Silent no-op when no logger is configured.
	silentCfg := &transport.HTTPClientConfig{AllowPrivateNetworks: true}
	silentCfg.Normalize()
	if _, ok := silentCfg.TelemetryHook.(telemetry.NopHook); !ok {
		t.Fatalf("silent HTTPClientConfig.TelemetryHook = %T, want telemetry.NopHook", silentCfg.TelemetryHook)
	}

	// Wrapper silent no-op and logger composition.
	silentWrapper := transport.NewEnvelopeWrapper(nil)
	if _, ok := silentWrapper.TelemetryHook().(telemetry.NopHook); !ok {
		t.Fatalf("silent wrapper TelemetryHook = %T, want telemetry.NopHook", silentWrapper.TelemetryHook())
	}

	var wrapRec slogMemHandler
	wrapCustom := &captureTransportHook{}
	loggedWrapper := transport.NewEnvelopeWrapper(nil,
		transport.WithTelemetryHook(wrapCustom),
		transport.WithLogger(slog.New(&wrapRec)),
		transport.WithDebugLogging(true),
	)
	loggedWrapper.TelemetryHook().OnTransportCall(t.Context(), telemetry.TransportEvent{
		Role:       "server",
		Transport:  "rest",
		Operation:  "get_checkout",
		RequestID:  "wrap-1",
		StatusCode: http.StatusOK,
	})
	if len(wrapCustom.events) != 1 || len(wrapRec.records) != 1 {
		t.Fatalf("wrapper composition counts = (custom=%d, slog=%d), want (1, 1)", len(wrapCustom.events), len(wrapRec.records))
	}
}
