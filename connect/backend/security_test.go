package backend_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	ucpconnect "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/backend"
	ucprpcv1 "ucp.abcubed3.dev/connect/gen/ucprpcv1"
	"ucp.abcubed3.dev/identity"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
)

type identityCapturingCheckout struct {
	stubCheckout
	ctxID  *identity.LinkedIdentity
	callID *identity.LinkedIdentity
}

func (c *identityCapturingCheckout) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	if idVal, ok := identity.FromContext(ctx); ok && idVal != nil {
		c.ctxID = idVal.Clone()
	} else {
		c.ctxID = nil
	}
	if call, ok := transport.CallFromContext(ctx); ok && call != nil && call.Identity != nil {
		c.callID = call.Identity.Clone()
	} else {
		c.callID = nil
	}
	return c.stubCheckout.GetCheckout(ctx, id)
}

func TestForwardedIdentityFailClosedByDefault(t *testing.T) {
	t.Parallel()

	svc := &identityCapturingCheckout{}
	pat, h := backend.NewServer(transport.Handlers{Checkout: svc})
	srv := startH2CServer(t, pat, h)

	cli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		ucpconnect.NewGRPCClientHTTPClient(nil, false, true, true),
		srv.URL+"/ucp.rpc.v1.UCPService/GetCheckout",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	req := connect.NewRequest(&ucprpcv1.OperationRequest{
		Operation:  transport.OpGetCheckout,
		ResourceId: "chk_1",
	})
	req.Header().Set(backend.HeaderIdentitySubject, "spoofed-user")
	req.Header().Set(backend.HeaderIdentityIssuer, "https://evil.example")
	req.Header().Set(backend.HeaderIdentityScopes, identity.ScopeCheckoutManage)
	req.Header().Set(backend.HeaderIdentityClientID, "spoofed-client")

	if _, err := cli.CallUnary(t.Context(), req); err != nil {
		t.Fatalf("CallUnary: %v", err)
	}
	if svc.ctxID != nil || svc.callID != nil {
		t.Fatalf("expected spoofed UCP-Identity-* headers to be ignored by default, got ctx=%+v call=%+v", svc.ctxID, svc.callID)
	}
}

func TestForwardedIdentityTrustedModeAndOptInForwarding(t *testing.T) {
	t.Parallel()

	svc := &identityCapturingCheckout{}
	pat, h := backend.NewServer(
		transport.Handlers{Checkout: svc},
		backend.WithTrustForwardedIdentity(true),
	)
	srv := startH2CServer(t, pat, h)

	linked := &identity.LinkedIdentity{
		Subject:  "buyer-123",
		Issuer:   "https://idp.example",
		ClientID: "agent-client",
		Scopes:   []string{identity.ScopeCheckoutManage, identity.ScopeOrderRead},
	}
	ctx := identity.ContextWithIdentity(t.Context(), linked)

	// 1. Default client does NOT forward identity headers.
	noFwd, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService noFwd: %v", err)
	}
	if _, err := noFwd.GetCheckout(ctx, "chk_1"); err != nil {
		t.Fatalf("GetCheckout noFwd: %v", err)
	}
	if svc.ctxID != nil || svc.callID != nil {
		t.Fatalf("expected no identity forwarded by default, got ctx=%+v call=%+v", svc.ctxID, svc.callID)
	}

	// 2. Opt-in client forwards identity headers cleanly.
	fwd, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
		backend.WithForwardIdentityHeaders(true),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService fwd: %v", err)
	}
	if _, err := fwd.GetCheckout(ctx, "chk_1"); err != nil {
		t.Fatalf("GetCheckout fwd: %v", err)
	}
	for name, got := range map[string]*identity.LinkedIdentity{"ctx": svc.ctxID, "call": svc.callID} {
		if got == nil {
			t.Fatalf("expected %s identity to be reconstructed", name)
		}
		if got.Subject != linked.Subject || got.Issuer != linked.Issuer || got.ClientID != linked.ClientID {
			t.Fatalf("unexpected %s identity: %+v", name, got)
		}
		if !slices.Equal(got.Scopes, linked.Scopes) {
			t.Fatalf("%s scopes = %v, want %v", name, got.Scopes, linked.Scopes)
		}
	}

	// 3. EnvelopeHandler never copies untrusted inbound UCP-Identity-* headers blindly.
	envHandler, err := backend.NewEnvelopeHandler(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
		backend.WithForwardIdentityHeaders(true),
	)
	if err != nil {
		t.Fatalf("NewEnvelopeHandler: %v", err)
	}
	spoofHdr := http.Header{}
	spoofHdr.Set(backend.HeaderIdentitySubject, "header-spoof")
	if _, err := envHandler.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpGetCheckout,
		ResourceID: "chk_1",
		Meta:       transport.RequestMeta{Headers: spoofHdr},
	}); err != nil {
		t.Fatalf("HandleEnvelope spoof check: %v", err)
	}
	if svc.ctxID != nil || svc.callID != nil {
		t.Fatalf("expected EnvelopeHandler not to blindly forward raw UCP-Identity-* headers, got ctx=%+v call=%+v", svc.ctxID, svc.callID)
	}
}

func TestForwardedIdentityDoesNotOverrideTokenVerifier(t *testing.T) {
	t.Parallel()

	svc := &identityCapturingCheckout{}
	verified := &identity.LinkedIdentity{
		Subject: "verified-token-sub",
		Issuer:  "https://auth.example",
		Scopes:  []string{identity.ScopeCheckoutManage},
	}
	pat, h := backend.NewServer(
		transport.Handlers{Checkout: svc},
		backend.WithTrustForwardedIdentity(true),
		backend.WithWrapperOptions(
			transport.WithTokenVerifier(identity.TokenVerifierFunc(func(_ context.Context, tok string) (*identity.LinkedIdentity, error) {
				if tok == "good-tok" {
					return verified, nil
				}
				return nil, identity.ErrInvalidToken
			})),
		),
	)
	srv := startH2CServer(t, pat, h)

	cli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		ucpconnect.NewGRPCClientHTTPClient(nil, false, true, true),
		srv.URL+"/ucp.rpc.v1.UCPService/GetCheckout",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	req := connect.NewRequest(&ucprpcv1.OperationRequest{
		Operation:  transport.OpGetCheckout,
		ResourceId: "chk_1",
	})
	req.Header().Set("Authorization", "Bearer good-tok")
	req.Header().Set(backend.HeaderIdentitySubject, "spoofed-forwarded-sub")

	if _, err := cli.CallUnary(t.Context(), req); err != nil {
		t.Fatalf("CallUnary: %v", err)
	}
	if svc.callID == nil || svc.callID.Subject != "verified-token-sub" {
		t.Fatalf("expected token-verified identity to win on CallContext, got %+v", svc.callID)
	}
	if svc.ctxID == nil || svc.ctxID.Subject != "verified-token-sub" {
		t.Fatalf("expected token-verified identity to win on ctx, got %+v", svc.ctxID)
	}
}

func TestSSRFAndEndpointValidation(t *testing.T) {
	t.Parallel()

	// 1. Plain http:// rejected without opt-in.
	if _, err := backend.NewCheckoutService("http://127.0.0.1:8080"); err == nil {
		t.Fatalf("expected http://127.0.0.1 rejected without WithAllowInsecureLoopback")
	}
	if _, err := backend.NewCheckoutService("http://10.0.0.1:8080", backend.WithAllowInsecureLoopback(true)); err == nil {
		t.Fatalf("expected http://10.0.0.1 rejected without WithAllowPrivateNetworks")
	}

	// 2. Userinfo, query, fragment, trailing slash rejected even with AllowPrivateNetworks.
	for _, bad := range []string{
		"https://user:pass@10.0.0.1:8443",
		"https://10.0.0.1:8443?x=1",
		"https://10.0.0.1:8443#frag",
		"https://10.0.0.1:8443/",
	} {
		if _, err := backend.NewCheckoutService(bad, backend.WithAllowPrivateNetworks(true)); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", bad)
		}
	}

	// 3. Private IP dial blocked by SSRFDialControl without WithAllowPrivateNetworks.
	svc, err := backend.NewCheckoutService("https://10.255.255.1:8443")
	if err != nil {
		t.Fatalf("NewCheckoutService https private: %v", err)
	}
	_, err = svc.GetCheckout(t.Context(), "chk_1")
	if err == nil {
		t.Fatalf("expected dial to private IP 10.255.255.1 to be blocked")
	}
}

func TestUnimplementedCapabilityAndErrorMapping(t *testing.T) {
	t.Parallel()

	chkSvc := &stubCheckout{}
	pat, h := backend.NewServer(transport.Handlers{Checkout: chkSvc})
	srv := startH2CServer(t, pat, h)

	// 1. Missing capability returns CodeUnimplemented / ErrUnsupportedCapability.
	cli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		ucpconnect.NewGRPCClientHTTPClient(nil, false, true, true),
		srv.URL+"/ucp.rpc.v1.UCPService/GetOrder",
		ucpconnect.ClientOptionsForProtocol(ucpconnect.ProtocolGRPC)...,
	)
	_, err := cli.CallUnary(t.Context(), connect.NewRequest(&ucprpcv1.OperationRequest{
		Operation:  transport.OpGetOrder,
		ResourceId: "ord_1",
	}))
	var cerr *connect.Error
	if !errors.As(err, &cerr) || cerr.Code() != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented for missing Order capability, got %v", err)
	}
	if rtErr := ucpconnect.TransportErrorFromConnect(cerr); !errors.Is(rtErr, transport.ErrUnsupportedCapability) {
		t.Fatalf("expected ErrUnsupportedCapability after round-trip, got %v", rtErr)
	}

	// 2. Typed client preserves ErrorFromTransport / TransportErrorFromConnect sentinels + PII scrubbing.
	chkClient, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService: %v", err)
	}
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"not_found", transport.ErrNotFound, transport.ErrNotFound},
		{"conflict", transport.ErrConflict, transport.ErrConflict},
		{"session_locked", transport.ErrSessionLocked, transport.ErrSessionLocked},
		{"unprocessable", transport.ErrUnprocessable, transport.ErrUnprocessable},
	} {
		chkSvc.failErr = tc.err
		_, gotErr := chkClient.GetCheckout(t.Context(), "chk_1")
		if !errors.Is(gotErr, tc.want) {
			t.Fatalf("%s: got %v, want errors.Is(%v)", tc.name, gotErr, tc.want)
		}
	}

	chkSvc.failErr = transport.NewStatusError(http.StatusBadRequest, "invalid_request", "bad email bob@example.com", transport.ErrInvalidRequest)
	_, piiErr := chkClient.GetCheckout(t.Context(), "chk_1")
	if !errors.Is(piiErr, transport.ErrInvalidRequest) || strings.Contains(piiErr.Error(), "bob@example.com") {
		t.Fatalf("expected sanitized ErrInvalidRequest, got %v", piiErr)
	}
}

func TestRecoverableContinueURLValidation(t *testing.T) {
	t.Parallel()

	invokeHandler := connect.NewUnaryHandler(
		"/ucp.rpc.v1.UCPService/GetCheckout",
		func(_ context.Context, _ *connect.Request[ucprpcv1.OperationRequest]) (*connect.Response[ucprpcv1.OperationResponse], error) {
			return connect.NewResponse(&ucprpcv1.OperationResponse{
				StatusCode: http.StatusOK,
				RecoverableError: &ucprpcv1.RecoverableError{
					Code:        "needs_input",
					Severity:    "requires_buyer_input",
					Message:     "Continue in browser",
					ContinueUrl: "http://127.0.0.1:9999/continue",
				},
			}), nil
		},
	)
	srv := startH2CServer(t, "/ucp.rpc.v1.UCPService/GetCheckout", invokeHandler)

	// Rejected without WithAllowInsecureLoopback.
	strictCli, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowPrivateNetworks(true),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService strictCli: %v", err)
	}
	if _, err := strictCli.GetCheckout(t.Context(), "chk_1"); !errors.Is(err, transport.ErrInvalidContinueURL) {
		t.Fatalf("expected ErrInvalidContinueURL for http continue_url without loopback opt-in, got %v", err)
	}

	// Accepted with WithAllowInsecureLoopback(true).
	loopCli, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService loopCli: %v", err)
	}
	_, err = loopCli.GetCheckout(t.Context(), "chk_1")
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) || recErr.ContinueURL != "http://127.0.0.1:9999/continue" {
		t.Fatalf("expected recoverable error with loopback continue_url, got %v", err)
	}
}

func TestVerifyResponsesFailClosed(t *testing.T) {
	t.Parallel()

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	verifyOpts := signing.VerifyOptions{
		PublicKey: &srvKey.PublicKey,
	}

	// Default protocol (ProtocolGRPC) must be rejected with ErrInvalidRequest.
	if _, err := backend.NewCheckoutService(
		"https://backend.example",
		backend.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("default ProtocolGRPC with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// Explicit ProtocolGRPCWeb must be rejected with ErrInvalidRequest.
	if _, err := backend.NewCheckoutService(
		"https://backend.example",
		backend.WithProtocol(ucpconnect.ProtocolGRPCWeb),
		backend.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("ProtocolGRPCWeb with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// ProtocolConnect succeeds construction and rejects unsigned responses.
	pat, h := backend.NewServer(transport.Handlers{Checkout: &stubCheckout{}})
	mux := http.NewServeMux()
	mux.Handle(pat, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithProtocol(ucpconnect.ProtocolConnect),
		backend.WithAllowInsecureLoopback(true),
		backend.WithVerifyResponses(verifyOpts),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService ProtocolConnect with WithVerifyResponses: %v", err)
	}
	if _, err := cli.GetCheckout(t.Context(), "chk_1"); err == nil {
		t.Fatal("expected unsigned Connect response to be rejected when WithVerifyResponses is enabled")
	}
}
