package connect_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ucpconnect "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
)

type connectRejectSpy struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.SignatureRejectEvent
}

func (s *connectRejectSpy) OnSignatureReject(_ context.Context, ev telemetry.SignatureRejectEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *connectRejectSpy) reset() {
	s.mu.Lock()
	s.events = nil
	s.mu.Unlock()
}

func (s *connectRejectSpy) snapshot() []telemetry.SignatureRejectEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.SignatureRejectEvent, len(s.events))
	copy(out, s.events)
	return out
}

func TestConnectLazyProfileResolution(t *testing.T) {
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(1): %v", err)
	}
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(2): %v", err)
	}
	jwk1, err := signing.ECDSAPublicKeyToJWK("agent-k1", &priv1.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(1): %v", err)
	}
	jwk2, err := signing.ECDSAPublicKeyToJWK("agent-k2", &priv2.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(2): %v", err)
	}

	merchantProf, err := transport.BuildMerchantProfile("https://merchant.example", schema.SpecVersion, transport.Handlers{})
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	merchantProf.UCP.Capabilities = map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{
			Version: schema.SpecVersion,
			Spec:    "https://ucp.dev/specification/checkout",
			Schema:  "https://ucp.dev/schemas/shopping/checkout.json",
		}},
	}

	var (
		mu      sync.Mutex
		curKeys = []discovery.SigningKey{jwk1}
		fetches atomic.Int64
	)
	profSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		switch r.URL.Path {
		case "/unsupported/.well-known/ucp":
			badUCP := merchantProf.UCP
			badUCP.Version = "2099-01-01"
			b, _ := json.Marshal(&discovery.Profile{UCP: badUCP, Keys: []discovery.SigningKey{jwk1}})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
			return
		case "/upstream-500/.well-known/ucp":
			http.Error(w, "upstream boom", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		keys := append([]discovery.SigningKey(nil), curKeys...)
		mu.Unlock()
		b, _ := json.Marshal(&discovery.Profile{UCP: merchantProf.UCP, Keys: keys})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer profSrv.Close()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	spy := &connectRejectSpy{}
	fetcher := discovery.NewFetcher(
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithHTTPClient(profSrv.Client()),
		discovery.WithClock(clock),
	)
	engine := transport.NewEnvelopeEngine(
		nil,
		transport.WithMerchantProfile(merchantProf),
		transport.WithProfileFetcher(fetcher),
		transport.WithAllowInsecureLoopback(true),
		transport.WithClock(clock),
		transport.WithTelemetryHook(spy),
	)

	var (
		ctxMu        sync.Mutex
		lastAgentURL string
		lastProf     *discovery.Profile
		lastKeyID    string
		lastOK       bool
		lastRes      *signing.VerifyResult
	)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, kid, _, ok := transport.VerifiedAgentFromContext(r.Context())
		res := transport.VerifyResultFromContext(r.Context())
		ctxMu.Lock()
		lastAgentURL = u
		lastProf = p
		lastKeyID = kid
		lastOK = ok
		lastRes = res
		ctxMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	h := ucpconnect.WrapServerHandler(inner, ucpconnect.ServerMiddlewareOptions{
		Engine:            engine,
		TransportKind:     transport.TransportConnect,
		RequireSignatures: true,
		Clock:             clock,
		TelemetryHook:     spy,
	})

	body := []byte(`{"currency":"USD"}`)
	newBaseReq := func(agentURL string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp.rpc.v1.UCPService/CreateCheckout", bytes.NewReader(body))
		req.Host = "merchant.example"
		req.Header.Set("Content-Type", "application/json")
		if agentURL != "" {
			req.Header.Set("UCP-Agent", fmt.Sprintf("profile=%q", agentURL))
		}
		return req
	}

	// 1. Local rejections must trigger 0 outbound profile fetches.
	t.Run("local_rejections_zero_fetches", func(t *testing.T) {
		cases := []struct {
			name       string
			build      func(agentURL string) *http.Request
			wantStatus int
		}{
			{
				name:       "missing_signature",
				build:      newBaseReq,
				wantStatus: http.StatusUnauthorized,
			},
			{
				name: "malformed_signature_input",
				build: func(agentURL string) *http.Request {
					req := newBaseReq(agentURL)
					req.Header.Set("Signature-Input", "sig1=(broken")
					req.Header.Set("Signature", "sig1=:AAAA:")
					return req
				},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name: "expired_timestamp",
				build: func(agentURL string) *http.Request {
					req := newBaseReq(agentURL)
					_ = signing.SignRequest(req, signing.SignOptions{
						KeyID:      "agent-k1",
						PrivateKey: priv1,
						Clock:      func() time.Time { return now.Add(-15 * time.Minute) },
					})
					return req
				},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name: "missing_covered_component",
				build: func(agentURL string) *http.Request {
					req := newBaseReq(agentURL)
					_ = signing.SignRequest(req, signing.SignOptions{
						KeyID:             "agent-k1",
						PrivateKey:        priv1,
						Clock:             clock,
						CoveredComponents: []string{"@method", "@authority", "@path"},
					})
					return req
				},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name: "invalid_content_digest",
				build: func(agentURL string) *http.Request {
					req := newBaseReq(agentURL)
					_ = signing.SignRequest(req, signing.SignOptions{
						KeyID:      "agent-k1",
						PrivateKey: priv1,
						Clock:      clock,
					})
					req.Body = io.NopCloser(bytes.NewReader([]byte(`{"currency":"EUR"}`)))
					return req
				},
				wantStatus: http.StatusBadRequest,
			},
		}

		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fetches.Store(0)
				spy.reset()
				agentURL := fmt.Sprintf("%s/reject-%d/.well-known/ucp", profSrv.URL, i)
				req := tc.build(agentURL)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
				}
				if got := fetches.Load(); got != 0 {
					t.Fatalf("outbound profile fetches = %d, want 0", got)
				}
				if evs := spy.snapshot(); len(evs) != 1 {
					t.Fatalf("telemetry reject events = %d, want 1", len(evs))
				}
			})
		}
	})

	// 2. Valid signed request on cache miss triggers 1 fetch and populates both VerifiedAgentFromContext and VerifyResultFromContext.
	t.Run("valid_cache_miss_single_fetch", func(t *testing.T) {
		fetches.Store(0)
		spy.reset()
		agentURL := profSrv.URL + "/valid-1/.well-known/ucp"
		req := newBaseReq(agentURL)
		if err := signing.SignRequest(req, signing.SignOptions{
			KeyID:      "agent-k1",
			PrivateKey: priv1,
			Clock:      clock,
		}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := fetches.Load(); got != 1 {
			t.Fatalf("outbound fetches = %d, want 1", got)
		}
		if !lastOK || lastAgentURL != agentURL || lastProf == nil || lastKeyID != "agent-k1" {
			t.Fatalf("VerifiedAgentFromContext = (ok=%v, url=%q, prof=%v, kid=%q)", lastOK, lastAgentURL, lastProf != nil, lastKeyID)
		}
		if lastRes == nil || lastRes.KeyID != "agent-k1" {
			t.Fatalf("VerifyResultFromContext = %+v, want KeyID=agent-k1", lastRes)
		}
		if evs := spy.snapshot(); len(evs) != 0 {
			t.Fatalf("unexpected reject telemetry events: %+v", evs)
		}
	})

	// 3. Multi-label Signature-Input triggers at most 1 fetch.
	t.Run("multi_label_memoized_single_fetch", func(t *testing.T) {
		fetches.Store(0)
		spy.reset()
		agentURL := profSrv.URL + "/multilabel/.well-known/ucp"
		req := newBaseReq(agentURL)
		if err := signing.SignRequest(req, signing.SignOptions{
			Label:      "proxy",
			KeyID:      "unknown-proxy-kid",
			PrivateKey: priv2,
			Clock:      clock,
		}); err != nil {
			t.Fatalf("SignRequest(proxy): %v", err)
		}
		proxyIn := req.Header.Get("Signature-Input")
		proxySig := req.Header.Get("Signature")
		if err := signing.SignRequest(req, signing.SignOptions{
			Label:      "sig1",
			KeyID:      "agent-k1",
			PrivateKey: priv1,
			Clock:      clock,
		}); err != nil {
			t.Fatalf("SignRequest(sig1): %v", err)
		}
		req.Header.Set("Signature-Input", proxyIn+", "+req.Header.Get("Signature-Input"))
		req.Header.Set("Signature", proxySig+", "+req.Header.Get("Signature"))

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := fetches.Load(); got != 1 {
			t.Fatalf("multi-label outbound fetches = %d, want 1", got)
		}
	})

	// 4. Rotated kid triggers 1 initial fetch + 1 refresh fetch and succeeds with 0 reject events.
	t.Run("key_rotation_refresh_no_reject_telemetry", func(t *testing.T) {
		fetches.Store(0)
		spy.reset()
		agentURL := profSrv.URL + "/rotate/.well-known/ucp"

		warmReq := newBaseReq(agentURL)
		if err := signing.SignRequest(warmReq, signing.SignOptions{
			KeyID:      "agent-k1",
			PrivateKey: priv1,
			Clock:      clock,
		}); err != nil {
			t.Fatalf("SignRequest(warm): %v", err)
		}
		warmRec := httptest.NewRecorder()
		h.ServeHTTP(warmRec, warmReq)
		if warmRec.Code != http.StatusOK {
			t.Fatalf("warm status = %d, want 200 (body=%s)", warmRec.Code, warmRec.Body.String())
		}
		if got := fetches.Load(); got != 1 {
			t.Fatalf("warm fetches = %d, want 1", got)
		}

		mu.Lock()
		curKeys = []discovery.SigningKey{jwk1, jwk2}
		mu.Unlock()
		now = now.Add(2 * time.Minute)

		rotReq := newBaseReq(agentURL)
		if err := signing.SignRequest(rotReq, signing.SignOptions{
			KeyID:      "agent-k2",
			PrivateKey: priv2,
			Clock:      clock,
		}); err != nil {
			t.Fatalf("SignRequest(rot): %v", err)
		}
		rotRec := httptest.NewRecorder()
		h.ServeHTTP(rotRec, rotReq)
		if rotRec.Code != http.StatusOK {
			t.Fatalf("rotated status = %d, want 200 (body=%s)", rotRec.Code, rotRec.Body.String())
		}
		if got := fetches.Load(); got != 2 {
			t.Fatalf("total fetches after rotation = %d, want 2", got)
		}
		if evs := spy.snapshot(); len(evs) != 0 {
			t.Fatalf("expected 0 reject telemetry events on successful rotation, got %+v", evs)
		}
	})

	// 5. Profile-resolution failures return original unwrapped errors, HTTP statuses, and telemetry codes.
	t.Run("profile_resolution_errors_unwrapped", func(t *testing.T) {
		errCases := []struct {
			name              string
			ucpAgentHeader    string
			wantHTTPStatus    int
			wantErrHTTPStatus int
			wantReasonCode    string
		}{
			{
				name:              "missing_ucp_agent",
				ucpAgentHeader:    "",
				wantHTTPStatus:    http.StatusBadRequest,
				wantErrHTTPStatus: http.StatusBadRequest,
				wantReasonCode:    "signing_error",
			},
			{
				name:              "malformed_ucp_agent",
				ucpAgentHeader:    "not-a-valid-sfv=(",
				wantHTTPStatus:    http.StatusBadRequest,
				wantErrHTTPStatus: http.StatusBadRequest,
				wantReasonCode:    "malformed_ucp_agent",
			},
			{
				name:              "unsupported_version_422",
				ucpAgentHeader:    fmt.Sprintf("profile=%q", profSrv.URL+"/unsupported/.well-known/ucp"),
				wantHTTPStatus:    http.StatusBadRequest, // ConnectRPC maps CodeFailedPrecondition to HTTP 400
				wantErrHTTPStatus: http.StatusUnprocessableEntity,
				wantReasonCode:    "signing_error",
			},
			{
				name:              "upstream_fetch_error",
				ucpAgentHeader:    fmt.Sprintf("profile=%q", profSrv.URL+"/upstream-500/.well-known/ucp"),
				wantHTTPStatus:    http.StatusBadRequest,
				wantErrHTTPStatus: http.StatusBadRequest,
				wantReasonCode:    "signing_error",
			},
		}
		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				spy.reset()
				req := newBaseReq("")
				if tc.ucpAgentHeader != "" {
					req.Header.Set("UCP-Agent", tc.ucpAgentHeader)
				}
				if err := signing.SignRequest(req, signing.SignOptions{
					KeyID:      "agent-k1",
					PrivateKey: priv1,
					Clock:      clock,
				}); err != nil {
					t.Fatalf("SignRequest: %v", err)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != tc.wantHTTPStatus {
					t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantHTTPStatus, rec.Body.String())
				}
				evs := spy.snapshot()
				if len(evs) != 1 {
					t.Fatalf("telemetry events = %d, want 1", len(evs))
				}
				if evs[0].ReasonCode != tc.wantReasonCode {
					t.Fatalf("telemetry ReasonCode = %q, want %q (err=%v)", evs[0].ReasonCode, tc.wantReasonCode, evs[0].Err)
				}
				if got := transport.HTTPStatusForError(evs[0].Err); got != tc.wantErrHTTPStatus {
					t.Fatalf("HTTPStatusForError(telemetry.Err) = %d, want %d (err=%v)", got, tc.wantErrHTTPStatus, evs[0].Err)
				}
			})
		}
	})
}
