package connect_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	ucpconnect "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
)

func TestErrorHardeningAndWWWAuthenticate(t *testing.T) {
	t.Parallel()

	// F-11: unclassified CodeInternal hides internal details.
	cerr := ucpconnect.ErrorFromTransport(errors.New("postgres password=secret failed"))
	if cerr.Code() != connect.CodeInternal || cerr.Message() != "internal server error" {
		t.Fatalf("unexpected CodeInternal error: code=%v msg=%q", cerr.Code(), cerr.Message())
	}

	// F-11: existing *connect.Error is sanitized for PII and internal details.
	rawConnect := connect.NewError(connect.CodeInvalidArgument, errors.New("buyer alice@example.com bad"))
	rawConnect.Meta().Set(ucpconnect.HeaderUCPErrorCode, "bad\r\ncode")
	sanitized := ucpconnect.ErrorFromTransport(rawConnect)
	if strings.Contains(sanitized.Message(), "alice@example.com") {
		t.Fatalf("PII not scrubbed from existing *connect.Error: %q", sanitized.Message())
	}
	if sanitized.Meta().Get(ucpconnect.HeaderUCPErrorCode) != "" {
		t.Fatalf("expected invalid control-char code stripped, got %q", sanitized.Meta().Get(ucpconnect.HeaderUCPErrorCode))
	}

	// F-11: WWW-Authenticate attached for OAuth errors.
	tokErr := ucpconnect.ErrorFromTransport(identity.ErrInvalidToken)
	if tokErr.Meta().Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate metadata for ErrInvalidToken")
	}
	scopeErr := ucpconnect.ErrorFromTransport(identity.ErrInsufficientScope)
	if scopeErr.Meta().Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate metadata for ErrInsufficientScope")
	}

	// F-11: spoofed X-UCP-Error-Code mismatched with Connect code is ignored.
	spoofed := connect.NewError(connect.CodeInvalidArgument, errors.New("bad input"))
	spoofed.Meta().Set(ucpconnect.HeaderUCPErrorCode, "task_not_found")
	rtErr := ucpconnect.TransportErrorFromConnect(spoofed)
	if !errors.Is(rtErr, transport.ErrInvalidRequest) || errors.Is(rtErr, transport.ErrNotFound) {
		t.Fatalf("expected ErrInvalidRequest for mismatched code, got %v", rtErr)
	}

	// F-11: new lossless sentinel mappings.
	for _, tc := range []struct {
		err     error
		wantIs  error
		wantUCP string
	}{
		{transport.ErrInvalidContinueURL, transport.ErrInvalidContinueURL, "invalid_continue_url"},
		{transport.ErrMissingUCPAgent, transport.ErrMissingUCPAgent, "invalid_ucp_agent"},
		{negotiate.ErrVersionMismatch, negotiate.ErrVersionMismatch, "version_mismatch"},
		{transport.ErrInvalidResponse, transport.ErrInvalidResponse, "invalid_response"},
	} {
		c := ucpconnect.ErrorFromTransport(tc.err)
		if got := c.Meta().Get(ucpconnect.HeaderUCPErrorCode); got != tc.wantUCP {
			t.Fatalf("ucpCode(%v) = %q, want %q", tc.err, got, tc.wantUCP)
		}
		if back := ucpconnect.TransportErrorFromConnect(c); !errors.Is(back, tc.wantIs) {
			t.Fatalf("round-trip(%v) = %v, want %v", tc.err, back, tc.wantIs)
		}
	}
}

func TestFrameOverheadSaturationAndRequestIDDeduplication(t *testing.T) {
	t.Parallel()

	// F-12: saturating addition prevents int64 wrap-around disabling WithReadMaxBytes.
	if got := ucpconnect.ReadMaxBytesWithOverhead(math.MaxInt64); got != math.MaxInt {
		t.Fatalf("ReadMaxBytesWithOverhead(MaxInt64) = %d, want MaxInt (%d)", got, math.MaxInt)
	}
	if got := ucpconnect.AddFrameOverheadInt64(math.MaxInt64 - 1); got != math.MaxInt64 {
		t.Fatalf("AddFrameOverheadInt64 overflowed: %d", got)
	}
	if got := ucpconnect.ReadMaxBytesWithOverhead(0); got != 0 {
		t.Fatalf("ReadMaxBytesWithOverhead(0) = %d, want 0", got)
	}

	// F-12: WrapServerHandler enforces MaxBytesReader even when signatures are off.
	var bodyTooLarge atomic.Bool
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			bodyTooLarge.Store(true)
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	h := ucpconnect.WrapServerHandler(inner, ucpconnect.ServerMiddlewareOptions{MaxBodyBytes: 16})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/test", bytes.NewReader(bytes.Repeat([]byte("a"), 64)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !bodyTooLarge.Load() {
		t.Fatal("expected MaxBytesReader to reject oversized unsigned request body")
	}

	// F-12: WriteServerError does not duplicate Request-Id.
	rw := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test", nil)
	rw.Header().Set(transport.HeaderRequestID, "req_existing")
	cerr := connect.NewError(connect.CodeInvalidArgument, errors.New("bad"))
	cerr.Meta().Set(transport.HeaderRequestID, "req_existing")
	ucpconnect.WriteServerError(connect.NewErrorWriter(), rw, r, cerr)
	if vals := rw.Header().Values(transport.HeaderRequestID); len(vals) != 1 || vals[0] != "req_existing" {
		t.Fatalf("Request-Id header duplicated: %v", vals)
	}
}

func TestKeyRotationRefreshRetryAndResponseVerification(t *testing.T) {
	t.Parallel()

	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey old: %v", err)
	}
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey new: %v", err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey srv: %v", err)
	}
	var (
		clockMu sync.Mutex
		nowTime = time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return nowTime
	}

	makeProfile := func(kid string, pub *ecdsa.PublicKey) *discovery.Profile {
		jwk, jErr := signing.ECDSAPublicKeyToJWK(kid, pub)
		if jErr != nil {
			t.Fatalf("ECDSAPublicKeyToJWK: %v", jErr)
		}
		return &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:         "2026-08-25",
				Services:        map[string][]discovery.ServiceBinding{},
				Capabilities:    map[string][]discovery.CapabilityEntry{},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
			Keys: []discovery.SigningKey{jwk},
		}
	}

	var rotated atomic.Bool
	profSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var p *discovery.Profile
		if rotated.Load() {
			p = makeProfile("agent-k2", &newKey.PublicKey)
		} else {
			p = makeProfile("agent-k1", &oldKey.PublicKey)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	}))
	defer profSrv.Close()

	fetcher := discovery.NewFetcher(
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithClock(nowFn),
	)
	engine := transport.NewEnvelopeEngine(nil,
		transport.WithProfileFetcher(fetcher),
		transport.WithAllowInsecureLoopback(true),
		transport.WithClock(nowFn),
	)

	// Pre-warm cache with oldKey.
	if _, err := fetcher.FetchProfileURL(t.Context(), profSrv.URL); err != nil {
		t.Fatalf("pre-warm fetch: %v", err)
	}
	// Rotate key on agent profile server and advance clock past refresh cooldown.
	rotated.Store(true)
	clockMu.Lock()
	nowTime = nowTime.Add(2 * time.Minute)
	clockMu.Unlock()

	h := ucpconnect.WrapServerHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := transport.VerifyResultFromContext(r.Context())
		if res == nil || res.KeyID != "agent-k2" {
			http.Error(w, "missing keyid", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}), ucpconnect.ServerMiddlewareOptions{
		Engine:            engine,
		RequireSignatures: true,
		SignResponses: &signing.SignOptions{
			KeyID:      "srv-k1",
			PrivateKey: srvKey,
			Clock:      nowFn,
		},
		Clock: nowFn,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// F-08 + F-20: signed request with rotated key succeeds and verifies signed response.
	cli := ucpconnect.NewClientHTTPClientWithOptions(&transport.HTTPClientConfig{
		AllowPrivateNetworks:  true,
		AllowInsecureLoopback: true,
		AgentProfileURL:       profSrv.URL,
		SigningKeyID:          "agent-k2",
		SigningKey:            newKey,
		Clock:                 nowFn,
	}, ucpconnect.ClientTransportOptions{
		VerifyResponses: &signing.VerifyOptions{
			PublicKey:            &srvKey.PublicKey,
			RequireContentDigest: true,
			Clock:                nowFn,
		},
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/rpc", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("signed request after key rotation failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// F-07: signing on streaming/gRPC content-type fails closed.
	grpcReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/rpc", bytes.NewReader([]byte(`{}`)))
	grpcReq.Header.Set("Content-Type", "application/grpc+proto")
	if r2, err := cli.Do(grpcReq); err == nil {
		_ = r2.Body.Close()
		t.Fatal("expected RFC 9421 signing on application/grpc+proto to fail closed")
	} else if !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest, got %v", err)
	}

	// F-20: DoWithRetry retries transient CodeUnavailable.
	var attempts atomic.Int32
	val, err := ucpconnect.DoWithRetry(t.Context(), []time.Duration{time.Millisecond}, true, func(_ context.Context) (string, error) {
		if attempts.Add(1) == 1 {
			return "", connect.NewError(connect.CodeUnavailable, errors.New("busy"))
		}
		return "ok", nil
	})
	if err != nil || val != "ok" || attempts.Load() != 2 {
		t.Fatalf("DoWithRetry = (%q, %v), attempts=%d", val, err, attempts.Load())
	}
}

func TestVerifyResponsesFailsClosedOnUnsupportedMediaTypes(t *testing.T) {
	t.Parallel()

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	mediaTypes := []string{
		"application/grpc",
		"application/grpc+proto",
		"application/grpc-web+proto",
		"application/connect+proto",
	}

	for _, ct := range mediaTypes {
		t.Run(ct, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", ct)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("payload"))
			}))
			defer srv.Close()

			cli := ucpconnect.NewClientHTTPClientWithOptions(&transport.HTTPClientConfig{
				AllowPrivateNetworks:  true,
				AllowInsecureLoopback: true,
			}, ucpconnect.ClientTransportOptions{
				VerifyResponses: &signing.VerifyOptions{
					PublicKey: &srvKey.PublicKey,
				},
			})

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/rpc", bytes.NewReader([]byte(`{}`)))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")

			resp, err := cli.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				t.Fatalf("expected response verification on %q to fail closed", ct)
			}
			if !errors.Is(err, transport.ErrUnauthorized) {
				t.Fatalf("expected errors.Is(err, transport.ErrUnauthorized) for %q, got %v", ct, err)
			}
		})
	}
}
