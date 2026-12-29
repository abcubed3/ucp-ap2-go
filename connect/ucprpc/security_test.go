package ucprpc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"

	ucpconnect "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/gen/ucprpcv1"
	"ucp.abcubed3.dev/connect/ucprpc"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
)

func TestSecurityHardening(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// Reject plain HTTP endpoint without WithAllowInsecureLoopback.
	if _, err := ucprpc.NewClient("http://127.0.0.1:8080"); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("expected ErrInsecureScheme for http:// endpoint, got %v", err)
	}

	// Reject userinfo in endpoint URL.
	if _, err := ucprpc.NewClient("https://user:pass@merchant.example"); !errors.Is(err, discovery.ErrUserinfoDisallowed) {
		t.Fatalf("expected ErrUserinfoDisallowed for userinfo endpoint, got %v", err)
	}

	// Reject Ed25519 signer (RFC 9421 requires ECDSA P-256).
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := ucprpc.NewClient("https://merchant.example", ucprpc.WithSigner("ed-k1", edPriv)); err == nil {
		t.Fatalf("expected Ed25519 signer to be rejected")
	}

	// Enforce SSRF dial control on loopback/private targets when flags are off.
	svc := newFakeMerchant()
	srv := startTestServer(t, svc)
	// Use https scheme validation check via non-private client on private IP.
	ssrfCli, err := ucprpc.NewClient("https://127.0.0.1:1")
	if err != nil {
		t.Fatalf("NewClient https://127.0.0.1:1: %v", err)
	}
	if _, err := ssrfCli.LookupCatalogItem(ctx, "item_1"); err == nil {
		t.Fatalf("expected SSRF dial block on loopback address")
	}

	// Reject invalid resource IDs on client and server.
	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := cli.GetCheckout(ctx, "../admin"); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for traversal id, got %v", err)
	}

	rawCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		srv.Client(),
		srv.URL+ucprpc.ProcedureGetCheckout,
	)
	if _, err := rawCli.CallUnary(ctx, connect.NewRequest(&ucprpcv1.OperationRequest{
		ResourceId: "chk%2Fbad",
	})); err == nil {
		t.Fatalf("expected server to reject percent-encoded resource_id")
	}

	// Reject conflicting Idempotency-Key header vs message field.
	req := connect.NewRequest(&ucprpcv1.OperationRequest{
		Operation:      transport.OpCreateCheckout,
		IdempotencyKey: "k1",
		RawJson:        []byte(`{"currency":"USD"}`),
	})
	req.Header().Set("Idempotency-Key", "k2")
	createCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		srv.Client(),
		srv.URL+ucprpc.ProcedureCreateCheckout,
	)
	if _, err := createCli.CallUnary(ctx, req); err == nil {
		t.Fatalf("expected server to reject conflicting Idempotency-Key")
	}

	// Reject oversized raw_json payload on server.
	tinyPath, tinyH := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		ucprpc.WithMaxBodyBytes(16),
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	tinyMux := http.NewServeMux()
	tinyMux.Handle(tinyPath, tinyH)
	tinySrv := httptest.NewServer(tinyMux)
	defer tinySrv.Close()

	tinyCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		tinySrv.Client(),
		tinySrv.URL+ucprpc.ProcedureCreateCheckout,
	)
	if _, err := tinyCli.CallUnary(ctx, connect.NewRequest(&ucprpcv1.OperationRequest{
		RawJson: []byte(`{"currency":"USD","extra":"too-long"}`),
	})); err == nil {
		t.Fatalf("expected oversized raw_json rejection")
	}

	// Verify PII scrubbing in non-recoverable errors returned by server.
	piiPath, piiH := ucprpc.NewHandlerFromEngine(transport.NewEnvelopeEngine(
		envelopeHandlerFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			return nil, transport.NewStatusError(http.StatusBadRequest, "invalid_request", "bad email alice@example.com phone +1-415-555-0199", transport.ErrInvalidRequest)
		}),
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	))
	piiMux := http.NewServeMux()
	piiMux.Handle(piiPath, piiH)
	piiSrv := httptest.NewServer(piiMux)
	defer piiSrv.Close()

	piiCli, err := ucprpc.NewClient(piiSrv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient pii: %v", err)
	}
	_, err = piiCli.Invoke(ctx, transport.OpGetCheckout, "chk_1", json.RawMessage(`{}`))
	if err == nil {
		t.Fatalf("expected error from pii server")
	}
	if strings.Contains(err.Error(), "alice@example.com") {
		t.Fatalf("expected PII email redacted, got %q", err.Error())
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

	// ProtocolGRPC must be rejected with ErrInvalidRequest.
	if _, err := ucprpc.NewClient(
		"https://merchant.example",
		ucprpc.WithProtocol(ucpconnect.ProtocolGRPC),
		ucprpc.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("ProtocolGRPC with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// ProtocolGRPCWeb must be rejected with ErrInvalidRequest.
	if _, err := ucprpc.NewClient(
		"https://merchant.example",
		ucprpc.WithProtocol(ucpconnect.ProtocolGRPCWeb),
		ucprpc.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("ProtocolGRPCWeb with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// WithUseStreaming(true) must be rejected with ErrInvalidRequest.
	if _, err := ucprpc.NewClient(
		"https://merchant.example",
		ucprpc.WithProtocol(ucpconnect.ProtocolConnect),
		ucprpc.WithUseStreaming(true),
		ucprpc.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("WithUseStreaming(true) with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// gRPC-only discovery profile must be rejected with ErrInvalidRequest.
	grpcOnlyProfile, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: newFakeMerchant()},
		transport.WithProfileGRPCEndpoint("https://merchant.example/grpc"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	if _, err := ucprpc.NewClientFromProfile(
		grpcOnlyProfile,
		ucprpc.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("NewClientFromProfile gRPC-only with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}
}
