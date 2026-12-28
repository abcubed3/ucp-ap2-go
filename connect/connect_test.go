package connect_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

func TestErrorRoundTripAndPIISanitization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		err      error
		wantCode connect.Code
		wantUCP  string
		wantIs   error
	}{
		{"task_not_found", a2a.ErrTaskNotFound, connect.CodeNotFound, "task_not_found", a2a.ErrTaskNotFound},
		{"task_not_cancelable", a2a.ErrTaskNotCancelable, connect.CodeFailedPrecondition, "task_not_cancelable", a2a.ErrTaskNotCancelable},
		{"missing_extension", a2a.ErrMissingExtension, connect.CodeInvalidArgument, "missing_extension", a2a.ErrMissingExtension},
		{"invalid_data_part", a2a.ErrInvalidDataPart, connect.CodeInvalidArgument, "invalid_data_part", a2a.ErrInvalidDataPart},
		{"session_locked", negotiate.ErrAP2SessionLockViolation, connect.CodeAborted, "ap2_session_lock_violation", transport.ErrSessionLocked},
		{"session_unknown", negotiate.ErrAP2SessionStateUnknown, connect.CodeAborted, "ap2_session_state_unknown", transport.ErrAP2SessionStateUnknown},
		{"idempotency_mismatch", transport.ErrIdempotencyMismatch, connect.CodeAborted, "idempotency_mismatch", transport.ErrIdempotencyMismatch},
		{"unsupported_capability", transport.ErrUnsupportedCapability, connect.CodeUnimplemented, "unsupported_capability", transport.ErrUnsupportedCapability},
		{"insufficient_scope", identity.ErrInsufficientScope, connect.CodePermissionDenied, "insufficient_scope", identity.ErrInsufficientScope},
		{"invalid_token", identity.ErrInvalidToken, connect.CodeUnauthenticated, "invalid_token", identity.ErrInvalidToken},
		{"capacity_exceeded", transport.ErrCapacityExceeded, connect.CodeUnavailable, "capacity_exceeded", transport.ErrCapacityExceeded},
		{"not_found", transport.ErrNotFound, connect.CodeNotFound, "not_found", transport.ErrNotFound},
		{"conflict", transport.ErrConflict, connect.CodeAborted, "conflict", transport.ErrConflict},
		{"unauthorized", transport.ErrUnauthorized, connect.CodeUnauthenticated, "unauthorized", transport.ErrUnauthorized},
		{"forbidden", transport.ErrForbidden, connect.CodePermissionDenied, "forbidden", transport.ErrForbidden},
		{"unprocessable", transport.ErrUnprocessable, connect.CodeFailedPrecondition, "unprocessable", transport.ErrUnprocessable},
		{"invalid_request", transport.ErrInvalidRequest, connect.CodeInvalidArgument, "invalid_request", transport.ErrInvalidRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cerr := ucpconnect.ErrorFromTransport(tc.err)
			if cerr.Code() != tc.wantCode {
				t.Fatalf("code = %v, want %v", cerr.Code(), tc.wantCode)
			}
			if got := cerr.Meta().Get(ucpconnect.HeaderUCPErrorCode); got != tc.wantUCP {
				t.Fatalf("ucp code = %q, want %q", got, tc.wantUCP)
			}
			roundTripped := ucpconnect.TransportErrorFromConnect(cerr)
			if !errors.Is(roundTripped, tc.wantIs) {
				t.Fatalf("TransportErrorFromConnect(%v) = %v, want errors.Is(%v)", cerr, roundTripped, tc.wantIs)
			}
		})
	}

	// Verify PII redaction and Request-Id preservation.
	stErr := &transport.StatusError{
		StatusCode: http.StatusBadRequest,
		Code:       "invalid_request",
		Message:    "buyer alice@example.com failed",
		RequestID:  "req_abc-123",
		Err:        transport.ErrInvalidRequest,
	}
	cerr := ucpconnect.ErrorFromTransport(stErr)
	if strings.Contains(cerr.Message(), "alice@example.com") {
		t.Fatalf("expected PII to be redacted from Connect error message: %q", cerr.Message())
	}
	if got := cerr.Meta().Get(transport.HeaderRequestID); got != "req_abc-123" {
		t.Fatalf("Request-Id meta = %q, want req_abc-123", got)
	}
	rtErr := ucpconnect.TransportErrorFromConnect(cerr)
	var outStatus *transport.StatusError
	if !errors.As(rtErr, &outStatus) || outStatus.RequestID != "req_abc-123" {
		t.Fatalf("expected preserved Request-Id on StatusError, got %+v", rtErr)
	}
}

func TestIsGRPCContentTypeAndProtocolOptions(t *testing.T) {
	t.Parallel()

	for _, ct := range []string{
		"application/grpc",
		"application/grpc+proto",
		"application/grpc+json; charset=utf-8",
		"application/grpc-web",
		"application/grpc-web+proto",
	} {
		if !ucpconnect.IsGRPCContentType(ct) {
			t.Fatalf("expected IsGRPCContentType(%q) = true", ct)
		}
	}
	for _, ct := range []string{
		"",
		"application/json",
		"application/proto",
		"application/connect+proto",
		"application/connect+json",
	} {
		if ucpconnect.IsGRPCContentType(ct) {
			t.Fatalf("expected IsGRPCContentType(%q) = false", ct)
		}
	}

	if got := ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolConnect); len(got) != 0 {
		t.Fatalf("expected no options for ProtocolConnect, got %d", len(got))
	}
	if got := ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC); len(got) != 1 {
		t.Fatalf("expected 1 option for ProtocolGRPC, got %d", len(got))
	}
	if got := ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPCWeb); len(got) != 1 {
		t.Fatalf("expected 1 option for ProtocolGRPCWeb, got %d", len(got))
	}
}

func TestConnectUnaryAndGRPCWithH2CAndSigning(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	unary := connect.NewUnaryHandler(
		"/a2a.v1.A2AService/GetTask",
		func(_ context.Context, req *connect.Request[a2av1.GetTaskRequest]) (*connect.Response[a2av1.Task], error) {
			return connect.NewResponse(&a2av1.Task{
				Id: req.Msg.GetId(),
				Status: &a2av1.TaskStatus{
					State: a2av1.TaskState_TASK_STATE_COMPLETED,
				},
			}), nil
		},
	)

	wrapped := ucpconnect.WrapServerHandler(unary, ucpconnect.ServerMiddlewareOptions{
		TransportKind:     transport.TransportA2A,
		RequireSignatures: true,
		VerifyOptions: &signing.VerifyOptions{
			PublicKey:            &key.PublicKey,
			RequireContentDigest: true,
			Clock:                func() time.Time { return fixedNow },
		},
		SignResponses: &signing.SignOptions{
			KeyID:      "srv-k1",
			PrivateKey: key,
			Clock:      func() time.Time { return fixedNow },
		},
		Clock: func() time.Time { return fixedNow },
	})

	mux := http.NewServeMux()
	mux.Handle("/a2a.v1.A2AService/GetTask", wrapped)

	srv := httptest.NewUnstartedServer(mux)
	ucpconnect.ConfigureH2CServer(srv.Config)
	srv.Start()
	defer srv.Close()

	// 1. Connect unary signed request + signed response over h2c.
	cliHTTP := ucpconnect.NewClientHTTPClient(&transport.HTTPClientConfig{
		AllowInsecureLoopback: true,
		SigningKeyID:          "cli-k1",
		SigningKey:            key,
		Clock:                 func() time.Time { return fixedNow },
	}, true)
	cli := connect.NewClient[a2av1.GetTaskRequest, a2av1.Task](cliHTTP, srv.URL+"/a2a.v1.A2AService/GetTask")

	var meta transport.ResponseMeta
	res, err := cli.CallUnary(transport.WithResponseMeta(ctx, &meta), connect.NewRequest(&a2av1.GetTaskRequest{Id: "t_123"}))
	if err != nil {
		t.Fatalf("CallUnary Connect: %v", err)
	}
	if res.Msg.GetId() != "t_123" || res.Msg.GetStatus().GetState() != a2av1.TaskState_TASK_STATE_COMPLETED {
		t.Fatalf("unexpected task response: %+v", res.Msg)
	}
	if meta.RequestID == "" {
		t.Fatalf("expected echoed Request-Id in ResponseMeta")
	}
	if res.Header().Get("Signature") == "" || res.Header().Get("Content-Digest") == "" {
		t.Fatalf("expected signed Connect unary response headers, got %+v", res.Header())
	}

	// 2. Unsigned gRPC request fails closed when RequireSignatures is true.
	grpcHTTP := ucpconnect.NewGRPCClientHTTPClient(nil, false, true, true)
	grpcCli := connect.NewClient[a2av1.GetTaskRequest, a2av1.Task](
		grpcHTTP,
		srv.URL+"/a2a.v1.A2AService/GetTask",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	if _, err := grpcCli.CallUnary(ctx, connect.NewRequest(&a2av1.GetTaskRequest{Id: "t_unsigned"})); err == nil {
		t.Fatalf("expected unsigned gRPC request to fail closed")
	} else {
		var cerr *connect.Error
		if !errors.As(err, &cerr) || cerr.Code() != connect.CodeUnauthenticated {
			t.Fatalf("expected CodeUnauthenticated for unsigned gRPC request, got %v", err)
		}
	}

	// 3. Ed25519 signing key is rejected by NewClientHTTPClient.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	badHTTP := ucpconnect.NewClientHTTPClient(&transport.HTTPClientConfig{
		AllowInsecureLoopback: true,
		SigningKeyID:          "ed-k1",
		SigningSigner:         edPriv,
	}, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/a2a.v1.A2AService/GetTask", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if resp, err := badHTTP.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("expected Ed25519 signer to be rejected")
	}

	// 4. gRPC protocol works end-to-end over h2c when signatures are not required.
	unsignedMux := http.NewServeMux()
	unsignedMux.Handle("/a2a.v1.A2AService/GetTask", ucpconnect.WrapServerHandler(unary, ucpconnect.ServerMiddlewareOptions{
		TransportKind: transport.TransportA2A,
	}))
	unsignedSrv := httptest.NewUnstartedServer(unsignedMux)
	ucpconnect.ConfigureH2CServer(unsignedSrv.Config)
	unsignedSrv.Start()
	defer unsignedSrv.Close()

	okGRPCCli := connect.NewClient[a2av1.GetTaskRequest, a2av1.Task](
		ucpconnect.NewGRPCClientHTTPClientWithConfig(&transport.HTTPClientConfig{AllowInsecureLoopback: true}, true),
		unsignedSrv.URL+"/a2a.v1.A2AService/GetTask",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	grpcRes, err := okGRPCCli.CallUnary(ctx, connect.NewRequest(&a2av1.GetTaskRequest{Id: "t_grpc"}))
	if err != nil {
		t.Fatalf("CallUnary gRPC over h2c: %v", err)
	}
	if grpcRes.Msg.GetId() != "t_grpc" {
		t.Fatalf("unexpected gRPC response: %+v", grpcRes.Msg)
	}
}
