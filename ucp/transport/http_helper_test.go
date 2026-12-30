package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
)

type rejectTelemetrySpy struct {
	telemetry.NopHook
	events []telemetry.SignatureRejectEvent
}

func (s *rejectTelemetrySpy) OnSignatureReject(_ context.Context, ev telemetry.SignatureRejectEvent) {
	s.events = append(s.events, ev)
}

func TestVerifyInboundHTTPRequestWithTelemetryMultiLabelKeyID(t *testing.T) {
	proxyPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proxy): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	body := []byte(`{"id":"chk_1"}`)
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", bytes.NewReader(body))
	req.Host = "merchant.example"

	if err := signing.SignRequest(req, signing.SignOptions{
		Label:      "proxy",
		KeyID:      "proxy-k1",
		PrivateKey: proxyPriv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(proxy): %v", err)
	}
	proxyIn := req.Header.Get("Signature-Input")
	proxySig := req.Header.Get("Signature")

	if err := signing.SignRequest(req, signing.SignOptions{
		Label:      "sig1",
		KeyID:      "agent-k1",
		PrivateKey: agentPriv,
		Clock:      clock,
	}); err != nil {
		t.Fatalf("SignRequest(sig1): %v", err)
	}
	agentIn := req.Header.Get("Signature-Input")
	// Corrupt agent signature so proxy fails with ErrKeyNotFound and sig1 fails with ErrInvalidSignature.
	corruptSig := "sig1=:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 64)) + ":"

	req.Header.Set("Signature-Input", proxyIn+", "+agentIn)
	req.Header.Set("Signature", proxySig+", "+corruptSig)

	spy := &rejectTelemetrySpy{}
	_, verifyErr := VerifyInboundHTTPRequestWithTelemetry(
		req,
		&signing.VerifyOptions{
			Resolver: signing.StaticKeyResolver("agent-k1", &agentPriv.PublicKey),
			Clock:    clock,
		},
		nil,
		TransportREST,
		OpCreateCheckout,
		spy,
	)
	if !errors.Is(verifyErr, signing.ErrInvalidSignature) {
		t.Fatalf("VerifyInboundHTTPRequestWithTelemetry err = %v, want ErrInvalidSignature", verifyErr)
	}
	if len(spy.events) != 1 {
		t.Fatalf("reject telemetry events = %d, want 1", len(spy.events))
	}
	if spy.events[0].KeyID != "agent-k1" {
		t.Fatalf("telemetry KeyID = %q, want agent-k1", spy.events[0].KeyID)
	}
	if spy.events[0].ReasonCode != "invalid_signature" {
		t.Fatalf("telemetry ReasonCode = %q, want invalid_signature", spy.events[0].ReasonCode)
	}

	// Explicit VerifyOptions.Label should report that label's keyID on rejection.
	spy2 := &rejectTelemetrySpy{}
	_, verifyErr2 := VerifyInboundHTTPRequestWithTelemetry(
		req,
		&signing.VerifyOptions{
			Label:    "proxy",
			Resolver: signing.StaticKeyResolver("agent-k1", &agentPriv.PublicKey),
			Clock:    clock,
		},
		nil,
		TransportREST,
		OpCreateCheckout,
		spy2,
	)
	if !errors.Is(verifyErr2, signing.ErrKeyNotFound) {
		t.Fatalf("VerifyInboundHTTPRequestWithTelemetry(Label=proxy) err = %v, want ErrKeyNotFound", verifyErr2)
	}
	if len(spy2.events) != 1 || spy2.events[0].KeyID != "proxy-k1" {
		t.Fatalf("telemetry events = %+v, want KeyID=proxy-k1", spy2.events)
	}
}

type stubInboundProfileResolver struct {
	resolveCalls atomic.Int32
	refreshCalls atomic.Int32
	resolveFn    func(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, string, error)
	refreshFn    func(ctx context.Context, agentURL string) (*discovery.Profile, bool, error)
}

func (s *stubInboundProfileResolver) ResolveAgentProfileWithVersion(ctx context.Context, meta RequestMeta) (string, *discovery.Profile, string, error) {
	s.resolveCalls.Add(1)
	if s.resolveFn != nil {
		return s.resolveFn(ctx, meta)
	}
	return "", nil, "", ErrMissingUCPAgent
}

func (s *stubInboundProfileResolver) RefreshAgentProfile(ctx context.Context, agentURL string) (*discovery.Profile, bool, error) {
	s.refreshCalls.Add(1)
	if s.refreshFn != nil {
		return s.refreshFn(ctx, agentURL)
	}
	return nil, false, nil
}

func TestVerifyInboundHTTPRequestLazyLocalRejectionsZeroResolve(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	body := []byte(`{"currency":"USD"}`)

	newReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader(body))
		r.Host = "merchant.example"
		r.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp"`)
		return r
	}

	cases := []struct {
		name       string
		build      func() *http.Request
		wantErr    error
		wantReason string
	}{
		{
			name:       "missing_signature",
			build:      newReq,
			wantErr:    signing.ErrMissingSignature,
			wantReason: "missing_signature",
		},
		{
			name: "malformed_signature_input",
			build: func() *http.Request {
				r := newReq()
				r.Header.Set("Signature-Input", "sig1=(broken")
				r.Header.Set("Signature", "sig1=:AAAA:")
				return r
			},
			wantErr:    signing.ErrInvalidSignature,
			wantReason: "invalid_signature",
		},
		{
			name: "expired_timestamp",
			build: func() *http.Request {
				r := newReq()
				_ = signing.SignRequest(r, signing.SignOptions{
					KeyID:      "agent-k1",
					PrivateKey: priv,
					Clock:      func() time.Time { return now.Add(-15 * time.Minute) },
				})
				return r
			},
			wantErr:    signing.ErrSignatureExpired,
			wantReason: "signature_expired",
		},
		{
			name: "unsupported_algorithm",
			build: func() *http.Request {
				r := newReq()
				r.Header.Set("Signature-Input", `sig1=("@method" "@authority" "@path" "content-digest" "ucp-agent");created=1787659200;keyid="agent-k1";alg="rsa-pss-sha512"`)
				r.Header.Set("Signature", "sig1=:AAAA:")
				return r
			},
			wantErr:    signing.ErrUnsupportedAlgorithm,
			wantReason: "unsupported_algorithm",
		},
		{
			name: "missing_covered_component",
			build: func() *http.Request {
				r := newReq()
				_ = signing.SignRequest(r, signing.SignOptions{
					KeyID:             "agent-k1",
					PrivateKey:        priv,
					Clock:             clock,
					CoveredComponents: []string{"@method", "@authority", "@path"},
				})
				return r
			},
			wantErr:    signing.ErrMissingComponent,
			wantReason: "missing_component",
		},
		{
			name: "invalid_content_digest",
			build: func() *http.Request {
				r := newReq()
				_ = signing.SignRequest(r, signing.SignOptions{
					KeyID:      "agent-k1",
					PrivateKey: priv,
					Clock:      clock,
				})
				r.Body = io.NopCloser(bytes.NewReader([]byte(`{"currency":"EUR"}`)))
				return r
			},
			wantErr:    signing.ErrContentDigestMismatch,
			wantReason: "content_digest_mismatch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubInboundProfileResolver{}
			spy := &rejectTelemetrySpy{}
			_, err := VerifyInboundHTTPRequestLazy(
				tc.build(),
				&signing.VerifyOptions{
					RequireContentDigest: true,
					Clock:                clock,
				},
				stub,
				TransportREST,
				OpCreateCheckout,
				spy,
			)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if got := stub.resolveCalls.Load(); got != 0 {
				t.Fatalf("ResolveAgentProfileWithVersion calls = %d, want 0", got)
			}
			if got := stub.refreshCalls.Load(); got != 0 {
				t.Fatalf("RefreshAgentProfile calls = %d, want 0", got)
			}
			if len(spy.events) != 1 || spy.events[0].ReasonCode != tc.wantReason || !errors.Is(spy.events[0].Err, tc.wantErr) {
				t.Fatalf("telemetry events = %+v, want 1 event with ReasonCode=%q", spy.events, tc.wantReason)
			}
		})
	}
}

func TestVerifyInboundHTTPRequestLazyMultiLabelMemoizationAndKeyRotation(t *testing.T) {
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
	prof1 := &discovery.Profile{Keys: []discovery.SigningKey{jwk1}}
	prof2 := &discovery.Profile{Keys: []discovery.SigningKey{jwk1, jwk2}}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Multi-label memoization: 2 labels both pass local checks, resolver must run only once.
	t.Run("multi_label_memoized", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"id":"1"}`)))
		req.Host = "merchant.example"
		req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp"`)
		if err := signing.SignRequest(req, signing.SignOptions{Label: "proxy", KeyID: "unknown-k", PrivateKey: priv2, Clock: clock}); err != nil {
			t.Fatalf("SignRequest(proxy): %v", err)
		}
		pIn, pSig := req.Header.Get("Signature-Input"), req.Header.Get("Signature")
		if err := signing.SignRequest(req, signing.SignOptions{Label: "sig1", KeyID: "agent-k1", PrivateKey: priv1, Clock: clock}); err != nil {
			t.Fatalf("SignRequest(sig1): %v", err)
		}
		req.Header.Set("Signature-Input", pIn+", "+req.Header.Get("Signature-Input"))
		req.Header.Set("Signature", pSig+", "+req.Header.Get("Signature"))

		stub := &stubInboundProfileResolver{
			resolveFn: func(context.Context, RequestMeta) (string, *discovery.Profile, string, error) {
				return "https://agent.example/.well-known/ucp", prof1, "2026-08-25", nil
			},
		}
		spy := &rejectTelemetrySpy{}
		out, err := VerifyInboundHTTPRequestLazy(req, &signing.VerifyOptions{RequireContentDigest: true, Clock: clock}, stub, TransportREST, "", spy)
		if err != nil {
			t.Fatalf("VerifyInboundHTTPRequestLazy: %v", err)
		}
		if got := stub.resolveCalls.Load(); got != 1 {
			t.Fatalf("resolveCalls = %d, want 1", got)
		}
		if out == nil || out.VerifyResult == nil || out.VerifyResult.KeyID != "agent-k1" || out.AgentProfile != prof1 || out.RequestVer != "2026-08-25" {
			t.Fatalf("unexpected result: %+v", out)
		}
		if len(spy.events) != 0 {
			t.Fatalf("expected 0 telemetry reject events, got %+v", spy.events)
		}
	})

	// Rotated kid: 1 initial resolve + 1 refresh, succeeds with 0 reject telemetry events.
	t.Run("key_rotation_refresh", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"id":"2"}`)))
		req.Host = "merchant.example"
		req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp"`)
		if err := signing.SignRequest(req, signing.SignOptions{KeyID: "agent-k2", PrivateKey: priv2, Clock: clock}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}

		stub := &stubInboundProfileResolver{
			resolveFn: func(context.Context, RequestMeta) (string, *discovery.Profile, string, error) {
				return "https://agent.example/.well-known/ucp", prof1, "", nil
			},
			refreshFn: func(context.Context, string) (*discovery.Profile, bool, error) {
				return prof2, true, nil
			},
		}
		spy := &rejectTelemetrySpy{}
		out, err := VerifyInboundHTTPRequestLazy(req, &signing.VerifyOptions{RequireContentDigest: true, Clock: clock}, stub, TransportMCP, "", spy)
		if err != nil {
			t.Fatalf("VerifyInboundHTTPRequestLazy(rotation): %v", err)
		}
		if stub.resolveCalls.Load() != 1 || stub.refreshCalls.Load() != 1 {
			t.Fatalf("resolveCalls=%d refreshCalls=%d, want 1 and 1", stub.resolveCalls.Load(), stub.refreshCalls.Load())
		}
		if out == nil || out.AgentProfile != prof2 || out.VerifyResult.KeyID != "agent-k2" {
			t.Fatalf("unexpected rotated result: %+v", out)
		}
		if len(spy.events) != 0 {
			t.Fatalf("expected 0 reject telemetry events on successful refresh, got %+v", spy.events)
		}
	})
}

func TestVerifyInboundHTTPRequestLazyProfileResolutionErrorsUnwrapped(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	errCases := []struct {
		name           string
		resolveErr     error
		wantStatus     int
		wantReasonCode string
	}{
		{
			name:           "missing_ucp_agent",
			resolveErr:     ErrMissingUCPAgent,
			wantStatus:     http.StatusBadRequest,
			wantReasonCode: "signing_error",
		},
		{
			name:           "malformed_ucp_agent",
			resolveErr:     signing.ErrMalformedUCPAgent,
			wantStatus:     http.StatusBadRequest,
			wantReasonCode: "malformed_ucp_agent",
		},
		{
			name:           "unsupported_version_422",
			resolveErr:     NewStatusError(http.StatusUnprocessableEntity, "version_unsupported", "unsupported version", negotiate.ErrVersionMismatch),
			wantStatus:     http.StatusUnprocessableEntity,
			wantReasonCode: "signing_error",
		},
		{
			name:           "upstream_fetch_error",
			resolveErr:     ErrInvalidRequest,
			wantStatus:     http.StatusBadRequest,
			wantReasonCode: "signing_error",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"id":"3"}`)))
			req.Host = "merchant.example"
			if err := signing.SignRequest(req, signing.SignOptions{KeyID: "agent-k1", PrivateKey: priv, Clock: clock}); err != nil {
				t.Fatalf("SignRequest: %v", err)
			}
			stub := &stubInboundProfileResolver{
				resolveFn: func(context.Context, RequestMeta) (string, *discovery.Profile, string, error) {
					return "", nil, "", tc.resolveErr
				},
			}
			spy := &rejectTelemetrySpy{}
			_, err := VerifyInboundHTTPRequestLazy(req, &signing.VerifyOptions{RequireContentDigest: true, Clock: clock}, stub, TransportREST, "", spy)
			if !errors.Is(err, tc.resolveErr) {
				t.Fatalf("err = %v, want %v", err, tc.resolveErr)
			}
			if errors.Is(err, signing.ErrKeyNotFound) {
				t.Fatalf("resolveErr was masked by ErrKeyNotFound: %v", err)
			}
			if got := HTTPStatusForError(err); got != tc.wantStatus {
				t.Fatalf("HTTPStatusForError(%v) = %d, want %d", err, got, tc.wantStatus)
			}
			if len(spy.events) != 1 || spy.events[0].ReasonCode != tc.wantReasonCode || !errors.Is(spy.events[0].Err, tc.resolveErr) {
				t.Fatalf("telemetry events = %+v, want ReasonCode=%q Err=%v", spy.events, tc.wantReasonCode, tc.resolveErr)
			}
			if stub.refreshCalls.Load() != 0 {
				t.Fatalf("refreshCalls = %d, want 0", stub.refreshCalls.Load())
			}
		})
	}
}

func TestVerifyInboundHTTPRequestLazyStaticKeyPrecedenceAndTypedNil(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/checkout-sessions", bytes.NewReader([]byte(`{"id":"4"}`)))
	req.Host = "merchant.example"
	if err := signing.SignRequest(req, signing.SignOptions{KeyID: "static-k1", PrivateKey: priv, Clock: clock}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	stub := &stubInboundProfileResolver{}
	out, err := VerifyInboundHTTPRequestLazy(
		req,
		&signing.VerifyOptions{
			PublicKey:            &priv.PublicKey,
			RequireContentDigest: true,
			Clock:                clock,
		},
		stub,
		TransportREST,
		"",
		nil,
	)
	if err != nil {
		t.Fatalf("static PublicKey verify failed: %v", err)
	}
	if stub.resolveCalls.Load() != 0 {
		t.Fatalf("static PublicKey invoked resolver %d times, want 0", stub.resolveCalls.Load())
	}
	if out == nil || out.VerifyResult == nil || out.VerifyResult.KeyID != "static-k1" {
		t.Fatalf("unexpected static result: %+v", out)
	}

	// Typed-nil *EnvelopeEngine must behave as nil resolver (ErrKeyNotFound, not ErrInvalidRequest).
	var nilEngine *EnvelopeEngine
	_, err = VerifyInboundHTTPRequestLazy(
		req,
		&signing.VerifyOptions{
			RequireContentDigest: true,
			Clock:                clock,
		},
		nilEngine,
		TransportA2A,
		"",
		nil,
	)
	if !errors.Is(err, signing.ErrKeyNotFound) {
		t.Fatalf("typed-nil *EnvelopeEngine err = %v, want ErrKeyNotFound", err)
	}
}

type wrappingTransport struct {
	base http.RoundTripper
}

func (w wrappingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return w.base.RoundTrip(req)
}

func TestBuildSafeHTTPClientHardensCustomDialerAndWrappedRoundTripper(t *testing.T) {
	customTr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	c1 := BuildSafeHTTPClientWithOptions(&http.Client{Transport: customTr}, false, false)
	if _, err := c1.Get("https://169.254.169.254/latest/meta-data/"); !errors.Is(err, discovery.ErrSSRFBlocked) {
		t.Fatalf("custom DialContext err = %v, want ErrSSRFBlocked", err)
	}

	c2 := BuildSafeHTTPClientWithOptions(&http.Client{Transport: wrappingTransport{base: http.DefaultTransport}}, false, false)
	if _, err := c2.Get("https://127.0.0.1:1/"); !errors.Is(err, discovery.ErrSSRFBlocked) {
		t.Fatalf("wrapped RoundTripper err = %v, want ErrSSRFBlocked", err)
	}
}
