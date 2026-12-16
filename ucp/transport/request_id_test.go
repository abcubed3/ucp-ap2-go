package transport_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type captureTransportHook struct {
	telemetry.NopHook
	events []telemetry.TransportEvent
}

func (h *captureTransportHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	h.events = append(h.events, ev)
}

func TestRequestIDValidationAndGeneration(t *testing.T) {
	valid := []string{
		"req-123",
		"abc_DEF.012-999",
		strings.Repeat("a", transport.MaxRequestIDLength),
	}
	for _, id := range valid {
		if !transport.ValidateRequestID(id) {
			t.Fatalf("ValidateRequestID(%q) = false, want true", id)
		}
		if got := transport.SanitizeRequestID(id); got != id {
			t.Fatalf("SanitizeRequestID(%q) = %q, want %q", id, got, id)
		}
	}

	invalid := []string{
		"",
		strings.Repeat("a", transport.MaxRequestIDLength+1),
		"req\r\nX-Injected: evil",
		"req with space",
		"req/slash",
		"req;semi",
		"req\x00null",
		"req-é",
	}
	for _, id := range invalid {
		if transport.ValidateRequestID(id) {
			t.Fatalf("ValidateRequestID(%q) = true, want false", id)
		}
		if got := transport.SanitizeRequestID(id); got != "" {
			t.Fatalf("SanitizeRequestID(%q) = %q, want empty", id, got)
		}
	}

	id1, err := transport.GenerateRequestID()
	if err != nil {
		t.Fatalf("GenerateRequestID: %v", err)
	}
	id2, err := transport.GenerateRequestID()
	if err != nil {
		t.Fatalf("GenerateRequestID(2): %v", err)
	}
	if !transport.ValidateRequestID(id1) || !transport.ValidateRequestID(id2) || id1 == id2 {
		t.Fatalf("unexpected generated Request-Ids: %q, %q", id1, id2)
	}

	// ContextWithRequestID ignores invalid IDs.
	ctx := transport.ContextWithRequestID(t.Context(), "bad\r\nid")
	if got := transport.RequestIDFromContext(ctx); got != "" {
		t.Fatalf("RequestIDFromContext(invalid) = %q, want empty", got)
	}
	ctx = transport.ContextWithRequestID(t.Context(), "corr-42")
	if got := transport.RequestIDFromContext(ctx); got != "corr-42" {
		t.Fatalf("RequestIDFromContext(valid) = %q, want corr-42", got)
	}
}

func TestDoHTTPWithRetryRequestIDGenerationAndPropagation(t *testing.T) {
	hook := &captureTransportHook{}
	var seenIDs []string
	attempt := 0
	cfg := &transport.HTTPClientConfig{
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempt++
				seenIDs = append(seenIDs, r.Header.Get(transport.HeaderRequestID))
				status := http.StatusOK
				if attempt == 1 {
					status = http.StatusServiceUnavailable
				}
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader([]byte(`{"ok":true}`))),
				}, nil
			}),
		},
		AllowPrivateNetworks: true,
		RetryBackoffs:        []time.Duration{0},
		TelemetryHook:        hook,
	}
	cfg.Normalize()

	// 1. Auto-generates Request-Id and keeps it stable across retries.
	status, _, _, err := transport.DoHTTPWithRetry(t.Context(), cfg, transport.TransportREST, transport.OpSearchCatalog, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/catalog/search", bytes.NewReader([]byte(`{}`)))
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("DoHTTPWithRetry(auto) = (%d, %v), want (200, nil)", status, err)
	}
	if len(seenIDs) != 2 || !transport.ValidateRequestID(seenIDs[0]) || seenIDs[0] != seenIDs[1] {
		t.Fatalf("retry Request-Ids = %v, want 2 identical valid IDs", seenIDs)
	}
	if len(hook.events) != 1 || hook.events[0].RequestID != seenIDs[0] {
		t.Fatalf("telemetry RequestID = %+v, want %q", hook.events, seenIDs[0])
	}

	// 2. Preserves validated Request-Id from context.
	seenIDs = nil
	attempt = 1 // skip 503
	ctx := transport.ContextWithRequestID(t.Context(), "caller-trace-99")
	_, _, _, err = transport.DoHTTPWithRetry(ctx, cfg, transport.TransportREST, transport.OpSearchCatalog, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/catalog/search", bytes.NewReader([]byte(`{}`)))
	})
	if err != nil {
		t.Fatalf("DoHTTPWithRetry(ctx): %v", err)
	}
	if len(seenIDs) != 1 || seenIDs[0] != "caller-trace-99" {
		t.Fatalf("propagated Request-Id = %v, want [caller-trace-99]", seenIDs)
	}

	// 3. Replaces invalid caller-supplied Request-Id header.
	seenIDs = nil
	_, _, _, err = transport.DoHTTPWithRetry(t.Context(), cfg, transport.TransportREST, transport.OpSearchCatalog, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/catalog/search", bytes.NewReader([]byte(`{}`)))
		if err != nil {
			return nil, err
		}
		req.Header.Set(transport.HeaderRequestID, "bad value with spaces")
		return req, nil
	})
	if err != nil {
		t.Fatalf("DoHTTPWithRetry(invalid header): %v", err)
	}
	if len(seenIDs) != 1 || !transport.ValidateRequestID(seenIDs[0]) || seenIDs[0] == "bad value with spaces" {
		t.Fatalf("sanitized Request-Id = %v, want freshly generated valid ID", seenIDs)
	}
}

func TestAgentProfileHandlerEchoesRequestID(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	h, err := transport.AgentProfileHandler(signing.AgentProfileConfig{
		PublicKeys: map[string]*ecdsa.PublicKey{"agent-1": &priv.PublicKey},
	})
	if err != nil {
		t.Fatalf("AgentProfileHandler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://agent.example"+signing.WellKnownAgentProfilePath, nil)
	req.Header.Set(transport.HeaderRequestID, "agent-prof-req-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get(transport.HeaderRequestID); got != "agent-prof-req-1" {
		t.Fatalf("echoed Request-Id = %q, want agent-prof-req-1", got)
	}
}
