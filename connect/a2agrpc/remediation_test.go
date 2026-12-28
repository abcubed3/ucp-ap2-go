package a2agrpc_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/a2agrpc"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

func TestA2AGRPCFailClosedOptionsAndMuxProtection(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	a2aSrv := a2a.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		a2a.WithWrapperOptions(transport.WithRequireUCPAgent(false), transport.WithWireValidationMode(transport.WireValidationDisabled)),
	).(*a2a.Server)

	// F-01: NewHandlerFromA2AServer fails closed if a2aOpts are supplied.
	path, badH := a2agrpc.NewHandlerFromA2AServer(a2aSrv, a2agrpc.WithRequireLinkedIdentity())
	muxBad := http.NewServeMux()
	muxBad.Handle(path, badH)
	badSrv := httptest.NewServer(muxBad)
	defer badSrv.Close()
	badCli, err := a2agrpc.NewClient(badSrv.URL, a2agrpc.WithProtocol(ucpconnect.ProtocolConnect), a2agrpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := badCli.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); err == nil {
		t.Fatal("expected NewHandlerFromA2AServer with WithRequireLinkedIdentity to fail closed")
	}

	// F-01 + F-02: NewMuxHandler with WithVerifySignatures protects "/" JSON-RPC
	// AND preserves task owner isolation with Resolver when a2a.Server is unsigned.
	keyA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyB, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resolver := signing.KeyResolver(func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
		switch keyID {
		case "agent-a":
			return &keyA.PublicKey, nil
		case "agent-b":
			return &keyB.PublicKey, nil
		default:
			return nil, signing.ErrKeyNotFound
		}
	})
	unsignedSrv := a2a.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		a2a.WithTaskStore(a2a.NewMemoryTaskStore(32, time.Now)),
		a2a.WithWrapperOptions(transport.WithRequireUCPAgent(false), transport.WithWireValidationMode(transport.WireValidationDisabled)),
	).(*a2a.Server)
	mux := a2agrpc.NewMuxHandler(unsignedSrv, a2agrpc.WithVerifySignatures(signing.VerifyOptions{
		Resolver:             resolver,
		RequireContentDigest: true,
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Unsigned JSON-RPC POST "/" must be rejected (cannot bypass gRPC auth).
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":"1","method":"tasks/get","params":{"id":"ucp-checkout-1"}}`)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("JSON-RPC POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned JSON-RPC POST / status = %d, want 401", resp.StatusCode)
	}

	// F-02: Agent A creates a task via Connect unary with Resolver; Agent B cannot read or cancel it.
	cliA, err := a2agrpc.NewClient(srv.URL, a2agrpc.WithProtocol(ucpconnect.ProtocolConnect), a2agrpc.WithAllowInsecureLoopback(true), a2agrpc.WithSigningKey("agent-a", keyA))
	if err != nil {
		t.Fatalf("NewClient A: %v", err)
	}
	cliB, err := a2agrpc.NewClient(srv.URL, a2agrpc.WithProtocol(ucpconnect.ProtocolConnect), a2agrpc.WithAllowInsecureLoopback(true), a2agrpc.WithSigningKey("agent-b", keyB))
	if err != nil {
		t.Fatalf("NewClient B: %v", err)
	}
	chk, err := cliA.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("cliA CreateCheckout: %v", err)
	}
	taskID := "ucp-checkout-" + chk.ID
	if _, err := cliA.GetTask(t.Context(), taskID); err != nil {
		t.Fatalf("cliA GetTask: %v", err)
	}
	if _, err := cliB.GetTask(t.Context(), taskID); !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("cliB GetTask err = %v, want ErrUnauthorized", err)
	}
	if _, err := cliB.CancelTask(t.Context(), taskID); !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("cliB CancelTask err = %v, want ErrUnauthorized", err)
	}
}

func TestA2AGRPCProtoHardeningAndClientGuards(t *testing.T) {
	t.Parallel()

	// F-13: duplicate JSON keys rejected.
	if _, err := a2agrpc.ProtoToPart(&a2av1.Part{
		RawJson: map[string][]byte{a2a.DataKeyCheckout: []byte(`{"amount":100,"amount":999}`)},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("expected ErrInvalidDataPart on duplicate JSON keys, got %v", err)
	}

	// F-13: whitespace-only RawJson rejected.
	if _, err := a2agrpc.ProtoToPart(&a2av1.Part{
		RawJson: map[string][]byte{a2a.DataKeyCheckout: []byte("   \t\n  ")},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("expected ErrInvalidDataPart on whitespace raw_json, got %v", err)
	}

	// F-13: conflicting Data vs RawJson rejected.
	st, err := structpb.NewStruct(map[string]any{a2a.DataKeyCheckout: map[string]any{"amount": float64(100)}})
	if err != nil {
		t.Fatalf("NewStruct: %v", err)
	}
	if _, err := a2agrpc.ProtoToPart(&a2av1.Part{
		Content: &a2av1.Part_Data{Data: structpb.NewStructValue(st)},
		RawJson: map[string][]byte{a2a.DataKeyCheckout: []byte(`{"amount":9999}`)},
	}); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("expected ErrInvalidDataPart on conflicting Data/RawJson, got %v", err)
	}

	// F-14: userinfo credentials scrubbed from NewClient errors.
	_, err = a2agrpc.NewClient("https://user:supersecretpass@merchant.example")
	if err == nil || strings.Contains(err.Error(), "supersecretpass") {
		t.Fatalf("expected scrubbed userinfo error, got %v", err)
	}

	// F-07: signing with gRPC or gRPC-Web fails fast.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := a2agrpc.NewClient("https://merchant.example", a2agrpc.WithProtocol(ucpconnect.ProtocolGRPC), a2agrpc.WithSigningKey("k1", key)); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for gRPC+signing, got %v", err)
	}

	// F-17: invalid protocol rejected.
	if _, err := a2agrpc.NewClient("https://merchant.example", a2agrpc.WithProtocol("bogus")); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for invalid protocol, got %v", err)
	}

	// F-03: default MaxResponseBytes caps oversized responses (>4 MiB + 64 KiB).
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/proto")
		_, _ = w.Write(bytes.Repeat([]byte("x"), 5<<20))
	}))
	defer bigSrv.Close()
	bigCli, err := a2agrpc.NewClient(bigSrv.URL, a2agrpc.WithProtocol(ucpconnect.ProtocolConnect), a2agrpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient big: %v", err)
	}
	if _, err := bigCli.GetTask(t.Context(), "task_1"); err == nil {
		t.Fatal("expected default response size cap to reject 5 MiB response")
	}

	// F-04: ValidateResourceID enforced on client methods.
	if _, err := bigCli.GetCheckout(t.Context(), "../admin"); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for traversal checkout id, got %v", err)
	}
	if _, err := bigCli.GetTask(t.Context(), "../admin"); !errors.Is(err, transport.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for traversal task id, got %v", err)
	}
}

func TestA2AGRPCV1ExtendedRPCs(t *testing.T) {
	t.Parallel()

	svc := newFakeMerchantService()
	card, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Endpoint:              "https://merchant.example/a2a",
		GRPCEndpoint:          "https://merchant.example/grpc",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}
	if !card.Capabilities.Streaming {
		t.Fatal("expected BuildAgentCard to set Capabilities.Streaming=true when GRPCEndpoint is set")
	}

	path, h := a2agrpc.NewHandler(
		svc,
		a2agrpc.WithAgentCard(card),
		a2agrpc.WithWrapperOptions(transport.WithRequireUCPAgent(false), transport.WithWireValidationMode(transport.WireValidationDisabled)),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	listCli := connect.NewClient[a2av1.ListTasksRequest, a2av1.ListTasksResponse](srv.Client(), srv.URL+a2agrpc.ProcedureListTasks)
	if _, err := listCli.CallUnary(t.Context(), connect.NewRequest(&a2av1.ListTasksRequest{})); err == nil {
		t.Fatal("expected CodeUnimplemented for ListTasks")
	} else if cerr, ok := errors.AsType[*connect.Error](err); !ok || cerr.Code() != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented, got %v", err)
	}

	cardCli := connect.NewClient[a2av1.GetExtendedAgentCardRequest, a2av1.AgentCard](srv.Client(), srv.URL+a2agrpc.ProcedureGetExtendedAgentCard)
	gotCard, err := cardCli.CallUnary(t.Context(), connect.NewRequest(&a2av1.GetExtendedAgentCardRequest{}))
	if err != nil {
		t.Fatalf("GetExtendedAgentCard: %v", err)
	}
	if !gotCard.Msg.GetCapabilities().GetStreaming() {
		t.Fatal("expected extended AgentCard to advertise streaming=true")
	}
}
