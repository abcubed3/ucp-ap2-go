package a2a_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

func TestAgentCardGRPCEndpointAndBindingResolution(t *testing.T) {
	t.Parallel()

	// Without GRPCEndpoint, behavior stays JSON-RPC only.
	cardJSONOnly, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Name:     "Test Merchant",
		Version:  "1.0.0",
		Endpoint: "https://merchant.example/a2a",
	})
	if err != nil {
		t.Fatalf("BuildAgentCard JSON-only: %v", err)
	}
	if len(cardJSONOnly.SupportedInterfaces) != 1 || cardJSONOnly.SupportedInterfaces[0].ProtocolBinding != a2a.ProtocolBindingJSONRPC {
		t.Fatalf("unexpected supportedInterfaces: %+v", cardJSONOnly.SupportedInterfaces)
	}
	if !cardJSONOnly.SupportsProtocolBinding("jsonrpc") {
		t.Fatalf("expected SupportsProtocolBinding(jsonrpc) to be true")
	}
	if cardJSONOnly.SupportsProtocolBinding(a2a.ProtocolBindingGRPC) {
		t.Fatalf("expected SupportsProtocolBinding(GRPC) to be false")
	}
	if got, ok, err := cardJSONOnly.ResolveEndpointForBinding("GRPC", discovery.URLValidationOptions{}); err != nil || ok || got != "" {
		t.Fatalf("expected absent GRPC binding, got (%q, %v, %v)", got, ok, err)
	}

	// With GRPCEndpoint, both JSONRPC and GRPC are advertised.
	cardDual, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Name:         "Dual Merchant",
		Version:      "1.0.0",
		Endpoint:     "https://merchant.example/a2a",
		GRPCEndpoint: "https://merchant.example/grpc",
	})
	if err != nil {
		t.Fatalf("BuildAgentCard dual: %v", err)
	}
	if len(cardDual.SupportedInterfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %d", len(cardDual.SupportedInterfaces))
	}
	if !cardDual.SupportsProtocolBinding("gRpC") {
		t.Fatalf("expected case-insensitive SupportsProtocolBinding for GRPC")
	}
	grpcURL, ok, err := cardDual.ResolveEndpointForBinding("grpc", discovery.URLValidationOptions{})
	if err != nil || !ok || grpcURL != "https://merchant.example/grpc" {
		t.Fatalf("unexpected ResolveEndpointForBinding(grpc): (%q, %v, %v)", grpcURL, ok, err)
	}

	// Invalid GRPCEndpoint is rejected.
	if _, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Name:         "Bad GRPC",
		Version:      "1.0.0",
		Endpoint:     "https://merchant.example/a2a",
		GRPCEndpoint: "http://merchant.example/grpc",
	}); !errors.Is(err, a2a.ErrInvalidAgentCard) {
		t.Fatalf("expected ErrInvalidAgentCard for insecure GRPCEndpoint, got %v", err)
	}

	// ResolveEndpointForBinding returns error when present interface URL is invalid.
	badCard := &a2a.AgentCard{
		SupportedInterfaces: []a2a.AgentInterface{
			{URL: "http://merchant.example/grpc", ProtocolBinding: a2a.ProtocolBindingGRPC},
		},
	}
	if _, ok, err := badCard.ResolveEndpointForBinding(a2a.ProtocolBindingGRPC, discovery.URLValidationOptions{}); !ok || !errors.Is(err, a2a.ErrInvalidAgentCard) {
		t.Fatalf("expected (ok=true, ErrInvalidAgentCard), got (ok=%v, err=%v)", ok, err)
	}
	if (*a2a.AgentCard)(nil).SupportsProtocolBinding(a2a.ProtocolBindingGRPC) {
		t.Fatalf("nil card should not support any binding")
	}
}

func TestServerDirectDispatchMethodsAndAccessors(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	profile := &schema.Profile{}
	profile.UCP.Version = schema.SpecVersion
	profile.UCP.Capabilities = map[string][]schema.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
	}

	svc := newStubA2AMerchant()
	ops := map[string]bool{
		transport.OpCreateCheckout: true,
		transport.OpGetCheckout:    true,
		transport.OpCancelCheckout: true,
	}
	h := a2a.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		a2a.WithSupportedOperations(ops),
		a2a.WithRequireExtensionHeader(true),
		a2a.WithRequireSignatures(true),
		a2a.WithMaxBodyBytes(2048),
		a2a.WithTaskStore(a2a.NewMemoryTaskStore(16, nil)),
		a2a.WithWrapperOptions(
			transport.WithWireValidationMode(transport.WireValidationDisabled),
			transport.WithRequireUCPAgent(false),
		),
	)
	srv, ok := h.(*a2a.Server)
	if !ok {
		t.Fatalf("expected *a2a.Server, got %T", h)
	}

	if srv.ExtensionURI() != a2a.DefaultExtensionURI {
		t.Fatalf("unexpected ExtensionURI: %q", srv.ExtensionURI())
	}
	if !srv.RequireExtensionHeader() {
		t.Fatalf("expected RequireExtensionHeader=true")
	}
	if !srv.RequireSignatures() {
		t.Fatalf("expected RequireSignatures=true")
	}
	if srv.MaxBodyBytes() != 2048 {
		t.Fatalf("expected MaxBodyBytes=2048, got %d", srv.MaxBodyBytes())
	}
	if srv.Engine() == nil {
		t.Fatalf("expected non-nil Engine()")
	}
	gotOps := srv.SupportedOperations()
	gotOps[transport.OpAsk] = true
	if srv.SupportedOperations()[transport.OpAsk] {
		t.Fatalf("SupportedOperations should return a defensive clone")
	}

	// Missing extension header returns ErrMissingExtension.
	actionPart, err := a2a.EncodeUCPDataPart(a2a.DataKeyAction, json.RawMessage(`{"operation":"create_checkout"}`), a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPDataPart action: %v", err)
	}
	payloadPart, err := a2a.EncodeUCPDataPart(a2a.DataKeyCheckout, json.RawMessage(`{"currency":"USD"}`), a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPDataPart checkout: %v", err)
	}
	sendParams := a2a.SendMessageParams{
		Message: a2a.Message{
			Kind:  a2a.EntityKindMessage,
			Role:  a2a.RoleUser,
			Parts: []a2a.Part{actionPart, payloadPart},
		},
	}
	if _, _, err := srv.SendMessage(ctx, http.Header{}, nil, sendParams); !errors.Is(err, a2a.ErrMissingExtension) {
		t.Fatalf("expected ErrMissingExtension, got %v", err)
	}

	hdr := make(http.Header)
	hdr.Set(a2a.HeaderA2AExtensions, a2a.DefaultExtensionURI)
	task, extHdr, err := srv.SendMessage(ctx, hdr, nil, sendParams)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if extHdr != a2a.DefaultExtensionURI {
		t.Fatalf("unexpected extHdr: %q", extHdr)
	}
	if task == nil || task.ID == "" {
		t.Fatalf("unexpected task: %+v", task)
	}

	// Unsupported operation wraps transport.ErrUnsupportedCapability.
	badActionPart, _ := a2a.EncodeUCPDataPart(a2a.DataKeyAction, json.RawMessage(`{"operation":"ask"}`), a2a.DefaultExtensionURI)
	if _, _, err := srv.SendMessage(ctx, hdr, nil, a2a.SendMessageParams{
		Message: a2a.Message{Kind: a2a.EntityKindMessage, Role: a2a.RoleUser, Parts: []a2a.Part{badActionPart}},
	}); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("expected ErrUnsupportedCapability, got %v", err)
	}

	// GetTask works and returns ErrTaskNotFound for unknown IDs.
	gotTask, _, err := srv.GetTask(ctx, hdr, nil, a2a.TaskQueryParams{ID: task.ID})
	if err != nil || gotTask.ID != task.ID {
		t.Fatalf("GetTask: (%+v, %v)", gotTask, err)
	}
	if _, _, err := srv.GetTask(ctx, hdr, nil, a2a.TaskQueryParams{ID: "nonexistent"}); !errors.Is(err, a2a.ErrTaskNotFound) {
		t.Fatalf("expected ErrTaskNotFound, got %v", err)
	}

	// CancelTask returns ErrTaskNotCancelable for non-checkout task ID.
	if _, _, err := srv.CancelTask(ctx, hdr, nil, a2a.TaskQueryParams{ID: "task_abc"}); !errors.Is(err, a2a.ErrTaskNotCancelable) {
		t.Fatalf("expected ErrTaskNotCancelable, got %v", err)
	}

	// CancelTask cancels checkout task.
	canceled, _, err := srv.CancelTask(ctx, hdr, nil, a2a.TaskQueryParams{ID: task.ID})
	if err != nil || canceled.Status.State != a2a.TaskStateCanceled {
		t.Fatalf("CancelTask: (%+v, %v)", canceled, err)
	}
}
