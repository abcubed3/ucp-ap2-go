package a2agrpc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ucpconnect "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/a2agrpc"
	"ucp.abcubed3.dev/connect/gen/a2av1"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
)

type recoverableCheckoutService struct {
	err error
}

func (s *recoverableCheckoutService) CreateCheckout(_ context.Context, _ *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return nil, s.err
}
func (s *recoverableCheckoutService) GetCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	return nil, transport.ErrNotFound
}
func (s *recoverableCheckoutService) UpdateCheckout(_ context.Context, _ string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrUnsupportedCapability
}
func (s *recoverableCheckoutService) CompleteCheckout(_ context.Context, _ string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, transport.ErrUnsupportedCapability
}
func (s *recoverableCheckoutService) CancelCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	return nil, transport.ErrUnsupportedCapability
}

func TestSSRFBlocksPrivateIPByDefault(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	path, h := a2agrpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	// 1. Default client without WithAllowPrivateNetworks(true) must block 127.0.0.1.
	client, err := a2agrpc.NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); err == nil || !strings.Contains(err.Error(), "SSRF target address blocked") {
		t.Fatalf("expected SSRF block for loopback address without WithAllowPrivateNetworks(true), got %v", err)
	}

	// 2. Custom client with a cloned http.DefaultTransport (no custom DialContext)
	// must still enforce SSRF dial controls.
	clonedTR := http.DefaultTransport.(*http.Transport).Clone()
	customClient, err := a2agrpc.NewClient(srv.URL, a2agrpc.WithHTTPClient(&http.Client{Transport: clonedTR}))
	if err != nil {
		t.Fatalf("NewClient custom: %v", err)
	}
	if _, err := customClient.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); err == nil || !strings.Contains(err.Error(), "SSRF target address blocked") {
		t.Fatalf("expected SSRF block for custom client with default DialContext, got %v", err)
	}

	// 3. Plain HTTP loopback without WithAllowInsecureLoopback(true) must be rejected.
	if _, err := a2agrpc.NewClient("http://127.0.0.1:8080"); err == nil {
		t.Fatal("expected plain HTTP loopback URL to be rejected without WithAllowInsecureLoopback(true)")
	}
}

func TestRecoverableErrorAndPIIScrubbing(t *testing.T) {
	t.Parallel()

	svc := &recoverableCheckoutService{
		err: &schema.RecoverableError{
			Code:        "requires_buyer_review",
			Severity:    "recoverable",
			Message:     "contact buyer alice@example.com for review",
			ContinueURL: "https://merchant.example/continue/123",
		},
	}
	path, h := a2agrpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := startH2CTestServer(t, mux)

	client, err := a2agrpc.NewClient(
		srv.URL,
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
	var recErr *schema.RecoverableError
	if !errors.As(err, &recErr) {
		t.Fatalf("expected *schema.RecoverableError, got %T: %v", err, err)
	}
	if recErr.Code != "requires_buyer_review" {
		t.Fatalf("code = %q, want requires_buyer_review", recErr.Code)
	}
	if strings.Contains(recErr.Error(), "alice@example.com") {
		t.Fatalf("expected PII to be scrubbed from RecoverableError: %q", recErr.Error())
	}
	if recErr.ContinueURL != "https://merchant.example/continue/123" {
		t.Fatalf("continue_url = %q, want https://merchant.example/continue/123", recErr.ContinueURL)
	}
}

func TestCorruptRawJSONFailsClosed(t *testing.T) {
	t.Parallel()

	_, err := a2agrpc.ProtoToPart(&a2av1.Part{
		RawJson: map[string][]byte{
			a2a.DataKeyCheckout: []byte(`{invalid-json`),
		},
	})
	if !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("expected ErrInvalidDataPart for corrupt raw_json, got %v", err)
	}
}

func TestRequireExtensionHeader(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	path, h := a2agrpc.NewHandler(
		svc,
		a2agrpc.WithRequireExtensionHeader(true),
		a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := startH2CTestServer(t, mux)

	// Empty extension URI omits X-A2A-Extensions header; server must reject.
	badClient, err := a2agrpc.NewClient(
		srv.URL,
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithExtensionURI("https://wrong.example/ext"),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := badClient.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); !errors.Is(err, a2a.ErrMissingExtension) {
		t.Fatalf("expected ErrMissingExtension, got %v", err)
	}
}

func TestRFC9421ConnectUnaryAndTaskOwnerIsolation(t *testing.T) {
	t.Parallel()

	keyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey A: %v", err)
	}
	keyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey B: %v", err)
	}
	respKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey resp: %v", err)
	}

	resolver := signing.KeyResolver(func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
		switch keyID {
		case "agent-a":
			return &keyA.PublicKey, nil
		case "agent-b":
			return &keyB.PublicKey, nil
		default:
			return nil, signing.ErrInvalidSignature
		}
	})

	svc := newFakeMerchantService()
	path, h := a2agrpc.NewHandler(
		svc,
		a2agrpc.WithBasePath("/a2a"),
		a2agrpc.WithTaskStore(a2a.NewMemoryTaskStore(32, time.Now)),
		a2agrpc.WithVerifySignatures(signing.VerifyOptions{
			Resolver:             resolver,
			RequireContentDigest: true,
		}),
		a2agrpc.WithSignResponses(signing.SignOptions{
			KeyID:  "merchant-1",
			Signer: respKey,
		}),
		a2agrpc.WithWrapperOptions(transport.WithWireValidationMode(transport.WireValidationDisabled), transport.WithRequireUCPAgent(false)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Unsigned request must fail closed.
	unsignedClient, err := a2agrpc.NewClient(
		srv.URL+"/a2a",
		a2agrpc.WithProtocol(ucpconnect.ProtocolConnect),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClient unsigned: %v", err)
	}
	if _, err := unsignedClient.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); err == nil {
		t.Fatal("expected unsigned Connect request to be rejected")
	}

	// Signed request from agent-a succeeds (and basePath preserves @path verification).
	var respSigSeen bool
	sigObserver := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := http.DefaultTransport.RoundTrip(r)
			if err == nil && resp.Header.Get("Signature") != "" && resp.Header.Get("Signature-Input") != "" {
				respSigSeen = true
			}
			return resp, err
		}),
	}
	clientA, err := a2agrpc.NewClient(
		srv.URL+"/a2a",
		a2agrpc.WithProtocol(ucpconnect.ProtocolConnect),
		a2agrpc.WithHTTPClient(sigObserver),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithSigningKey("agent-a", keyA),
	)
	if err != nil {
		t.Fatalf("NewClient A: %v", err)
	}
	chk, err := clientA.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("agent-a CreateCheckout: %v", err)
	}
	if !respSigSeen {
		t.Fatal("expected RFC 9421 Signature and Signature-Input headers on Connect unary response")
	}

	// agent-a can read its own task.
	taskID := "ucp-checkout-" + chk.ID
	if _, err := clientA.GetTask(t.Context(), taskID); err != nil {
		t.Fatalf("agent-a GetTask: %v", err)
	}

	// agent-b must NOT be allowed to read agent-a's task.
	clientB, err := a2agrpc.NewClient(
		srv.URL+"/a2a",
		a2agrpc.WithProtocol(ucpconnect.ProtocolConnect),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithSigningKey("agent-b", keyB),
	)
	if err != nil {
		t.Fatalf("NewClient B: %v", err)
	}
	if _, err := clientB.GetTask(t.Context(), taskID); !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("agent-b GetTask err = %v, want ErrUnauthorized", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestVerifyResponsesFailClosed(t *testing.T) {
	t.Parallel()

	respKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	verifyOpts := signing.VerifyOptions{
		PublicKey:            &respKey.PublicKey,
		RequireContentDigest: true,
	}

	// Default protocol (ProtocolGRPC) must be rejected with ErrInvalidRequest.
	if _, err := a2agrpc.NewClient(
		"https://merchant.example",
		a2agrpc.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("default ProtocolGRPC with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// Explicit ProtocolGRPCWeb must be rejected with ErrInvalidRequest.
	if _, err := a2agrpc.NewClient(
		"https://merchant.example",
		a2agrpc.WithProtocol(ucpconnect.ProtocolGRPCWeb),
		a2agrpc.WithVerifyResponses(verifyOpts),
	); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("ProtocolGRPCWeb with WithVerifyResponses err = %v, want ErrInvalidRequest", err)
	}

	// ProtocolConnect succeeds on signed unary responses and fails closed on
	// SendStreamingMessage (application/connect+proto).
	svc := newFakeMerchantService()
	path, h := a2agrpc.NewHandler(
		svc,
		a2agrpc.WithSignResponses(signing.SignOptions{
			KeyID:  "merchant-1",
			Signer: respKey,
		}),
		a2agrpc.WithWrapperOptions(
			transport.WithWireValidationMode(transport.WireValidationDisabled),
			transport.WithRequireUCPAgent(false),
		),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := a2agrpc.NewClient(
		srv.URL,
		a2agrpc.WithProtocol(ucpconnect.ProtocolConnect),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithVerifyResponses(verifyOpts),
	)
	if err != nil {
		t.Fatalf("NewClient ProtocolConnect with WithVerifyResponses: %v", err)
	}

	// Signed unary response succeeds.
	if _, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil {
		t.Fatalf("CreateCheckout with verified Connect unary response failed: %v", err)
	}

	// Streaming response (application/connect+proto) must fail closed.
	actionPart, err := a2a.EncodeUCPActionPart(transport.OpCreateCheckout, "", json.RawMessage(`{"currency":"USD"}`), nil, a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPActionPart: %v", err)
	}
	var streamErr error
	var eventCount int
	for _, err := range client.SendStreamingMessage(t.Context(), a2a.SendMessageParams{
		Message: a2a.Message{
			Role:      a2a.RoleUser,
			MessageID: "msg-stream-fail-closed",
			Parts:     []a2a.Part{actionPart},
		},
	}) {
		if err != nil {
			streamErr = err
			break
		}
		eventCount++
	}
	if streamErr == nil {
		t.Fatalf("expected SendStreamingMessage to fail closed when WithVerifyResponses is enabled, got %d events with nil error", eventCount)
	}
	if eventCount != 0 {
		t.Fatalf("expected 0 stream events before fail-closed error, got %d", eventCount)
	}
}
