package transport_test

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

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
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

func makeTestDiscoveryProfile(version, endpoint string) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: version,
			Services: map[string][]discovery.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   version,
					Spec:      "https://ucp.dev/" + version + "/specification/overview",
					Transport: "rest",
					Endpoint:  endpoint,
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}
}

func TestServiceWrapperDiscoveryHandler(t *testing.T) {
	profNew := makeTestDiscoveryProfile("2026-08-25", "https://merchant.example/ucp")
	profOld := makeTestDiscoveryProfile("2026-01-11", "https://merchant.example/v1/ucp")

	// 1. Nil wrapper and unconfigured wrapper return errors.
	var nilWrapper *transport.ServiceWrapper
	if _, err := nilWrapper.DiscoveryHandler(); err == nil {
		t.Fatal("expected error for nil ServiceWrapper.DiscoveryHandler")
	}
	emptyWrapper := transport.NewServiceWrapperFromHandlers(transport.Handlers{})
	if _, err := emptyWrapper.DiscoveryHandler(); err == nil {
		t.Fatal("expected error for ServiceWrapper without profiles")
	}

	// 2. WithMerchantProfile echoes Request-Id and serves profile.
	singleWrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{},
		transport.WithMerchantProfile(profNew),
	)
	singleH, err := singleWrapper.DiscoveryHandler()
	if err != nil {
		t.Fatalf("DiscoveryHandler(single): %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil)
	req.Header.Set(transport.HeaderRequestID, "disc-req-1")
	rec := httptest.NewRecorder()
	singleH.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("single GET status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get(transport.HeaderRequestID); got != "disc-req-1" {
		t.Fatalf("echoed Request-Id = %q, want disc-req-1", got)
	}
	var decoded discovery.Profile
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal single profile: %v", err)
	}
	if decoded.UCP.Version != "2026-08-25" {
		t.Fatalf("decoded version = %q, want 2026-08-25", decoded.UCP.Version)
	}

	// 3. WithServerProfiles serves multi-version profiles + options.
	multiWrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{},
		transport.WithServerProfiles(profNew, profOld),
	)
	multiH, err := multiWrapper.DiscoveryHandler(
		transport.WithDiscoveryCacheMaxAge(time.Minute),
		transport.WithDiscoveryStrictVersion(true),
	)
	if err != nil {
		t.Fatalf("DiscoveryHandler(multi): %v", err)
	}
	recOld := httptest.NewRecorder()
	multiH.ServeHTTP(recOld, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath+"?version=2026-01-11", nil))
	if recOld.Code != http.StatusOK {
		t.Fatalf("multi ?version=2026-01-11 status = %d, want 200", recOld.Code)
	}
	if !transport.ValidateRequestID(recOld.Header().Get(transport.HeaderRequestID)) {
		t.Fatalf("expected generated valid Request-Id, got %q", recOld.Header().Get(transport.HeaderRequestID))
	}
	if got := recOld.Header().Get("Cache-Control"); got != "public, max-age=60" {
		t.Fatalf("Cache-Control = %q, want %q", got, "public, max-age=60")
	}
	var decodedOld discovery.Profile
	if err := json.Unmarshal(recOld.Body.Bytes(), &decodedOld); err != nil {
		t.Fatalf("unmarshal old profile: %v", err)
	}
	if decodedOld.UCP.Version != "2026-01-11" {
		t.Fatalf("decoded old version = %q, want 2026-01-11", decodedOld.UCP.Version)
	}
	recMissing := httptest.NewRecorder()
	multiH.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath+"?version=2000-01-01", nil))
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("strict unmatched status = %d, want 404", recMissing.Code)
	}

	// 4. WithMerchantProfileResolver dynamically resolves profiles per request.
	profTenantA := makeTestDiscoveryProfile("2026-08-25", "https://tenant-a.example/ucp")
	profTenantB := makeTestDiscoveryProfile("2026-08-25", "https://tenant-b.example/ucp")
	dynWrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{},
		transport.WithMerchantProfileResolver(func(_ context.Context, headers http.Header, meta transport.RequestMeta) ([]*discovery.Profile, string, error) {
			if meta.RequestID == "" {
				t.Errorf("expected RequestID in RequestMeta")
			}
			if headers.Get("X-Tenant") == "b" {
				return []*discovery.Profile{profTenantB}, "https://tenant-b.example", nil
			}
			return []*discovery.Profile{profTenantA}, "https://tenant-a.example", nil
		}),
	)
	dynH, err := dynWrapper.DiscoveryHandler()
	if err != nil {
		t.Fatalf("DiscoveryHandler(resolver): %v", err)
	}
	reqB := httptest.NewRequest(http.MethodGet, "https://gateway.example"+discovery.WellKnownPath, nil)
	reqB.Header.Set("X-Tenant", "b")
	reqB.Header.Set(transport.HeaderRequestID, "tenant-b-req-7")
	recB := httptest.NewRecorder()
	dynH.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("resolver tenant B status = %d, want 200", recB.Code)
	}
	if got := recB.Header().Get(transport.HeaderRequestID); got != "tenant-b-req-7" {
		t.Fatalf("resolver Request-Id = %q, want tenant-b-req-7", got)
	}
	var decodedB discovery.Profile
	if err := json.Unmarshal(recB.Body.Bytes(), &decodedB); err != nil {
		t.Fatalf("unmarshal tenant B profile: %v", err)
	}
	if ep := decodedB.UCP.Services["dev.ucp.shopping"][0].Endpoint; ep != "https://tenant-b.example/ucp" {
		t.Fatalf("tenant B endpoint = %q, want https://tenant-b.example/ucp", ep)
	}
}
