package a2a_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
)

func TestA2APostTTLTaskOwnerIsolationAndResourceIDTraversal(t *testing.T) {
	t.Parallel()

	// F-21: after TaskTTL expiry, Agent B cannot fall through to stateless
	// checkoutIDFromTaskID to read or cancel Agent A's checkout.
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		var getCalls, cancelCalls int
		engine := transport.NewEnvelopeEngine(
			rawEnvelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
				switch env.Operation {
				case transport.OpCreateCheckout:
					return &transport.RawCallResult{
						StatusCode: http.StatusCreated,
						RawBody:    []byte(`{"id":"chk_secret_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
					}, nil
				case transport.OpGetCheckout:
					getCalls++
					return &transport.RawCallResult{
						StatusCode: http.StatusOK,
						RawBody:    []byte(`{"id":"chk_secret_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
					}, nil
				case transport.OpCancelCheckout:
					cancelCalls++
					return &transport.RawCallResult{
						StatusCode: http.StatusOK,
						RawBody:    []byte(`{"id":"chk_secret_1","status":"canceled","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
					}, nil
				default:
					return nil, transport.ErrNotFound
				}
			}),
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		)

		store := a2a.NewMemoryTaskStore(16, time.Now)
		srv := a2a.NewServer(engine, a2a.WithTaskStore(store), a2a.WithTaskTTL(5*time.Second)).(*a2a.Server)

		actionPart, err := a2a.EncodeUCPActionPart(transport.OpCreateCheckout, "", []byte(`{"currency":"USD"}`), nil, a2a.DefaultExtensionURI)
		if err != nil {
			t.Fatalf("EncodeUCPActionPart: %v", err)
		}
		resA := &signing.VerifyResult{KeyID: "agent-A"}
		resB := &signing.VerifyResult{KeyID: "agent-B"}

		task, _, err := srv.SendMessage(ctx, make(http.Header), resA, a2a.SendMessageParams{
			Message: a2a.Message{Role: a2a.RoleUser, MessageID: "m1", Parts: []a2a.Part{actionPart}},
		})
		if err != nil {
			t.Fatalf("SendMessage: %v", err)
		}

		// Expire the task record.
		time.Sleep(6 * time.Second)

		if _, _, err := srv.GetTask(ctx, make(http.Header), resB, a2a.TaskQueryParams{ID: task.ID}); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("post-TTL GetTask err = %v, want ErrTaskNotFound", err)
		}
		if _, _, err := srv.CancelTask(ctx, make(http.Header), resB, a2a.TaskQueryParams{ID: task.ID}); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("post-TTL CancelTask err = %v, want ErrTaskNotFound", err)
		}
		if getCalls != 0 || cancelCalls != 0 {
			t.Fatalf("expected zero stateless fallback calls after TTL, got get=%d cancel=%d", getCalls, cancelCalls)
		}

		// F-04: path-traversal checkout task IDs rejected server-side.
		if _, _, err := srv.GetTask(ctx, make(http.Header), resA, a2a.TaskQueryParams{ID: "ucp-checkout-../../etc/passwd"}); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("traversal GetTask err = %v, want ErrInvalidRequest", err)
		}
		if _, _, err := srv.CancelTask(ctx, make(http.Header), resA, a2a.TaskQueryParams{ID: "ucp-checkout-../../admin"}); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("traversal CancelTask err = %v, want ErrInvalidRequest", err)
		}
	})
}

func TestA2AAgentCardURLScrubbingAndWrapperFailClosed(t *testing.T) {
	t.Parallel()

	// F-14: userinfo secrets must be scrubbed in BuildAgentCard and ResolveEndpointForBinding errors.
	_, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Endpoint: "https://user:supersecretpass@merchant.example/a2a",
	})
	if err == nil || strings.Contains(err.Error(), "supersecretpass") {
		t.Fatalf("expected scrubbed BuildAgentCard endpoint error, got %v", err)
	}
	_, err = a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Endpoint:     "https://merchant.example/a2a",
		GRPCEndpoint: "https://user:grpcsecretpass@merchant.example/grpc",
	})
	if err == nil || strings.Contains(err.Error(), "grpcsecretpass") {
		t.Fatalf("expected scrubbed BuildAgentCard grpc endpoint error, got %v", err)
	}
	badCard := &a2a.AgentCard{
		SupportedInterfaces: []a2a.AgentInterface{{
			URL:             "https://user:ifacesecret@merchant.example/grpc",
			ProtocolBinding: a2a.ProtocolBindingGRPC,
		}},
	}
	if _, _, err := badCard.ResolveEndpointForBinding(a2a.ProtocolBindingGRPC, discovery.URLValidationOptions{}); err == nil || strings.Contains(err.Error(), "ifacesecret") {
		t.Fatalf("expected scrubbed ResolveEndpointForBinding error, got %v", err)
	}

	// F-01: NewHandlerFromWrapper with WithRequireLinkedIdentity fails closed.
	wrapper := transport.NewServiceWrapper(nil, transport.WithRequireUCPAgent(false))
	srv := a2a.NewHandlerFromWrapper(wrapper, a2a.WithRequireLinkedIdentity()).(*a2a.Server)
	if _, _, err := srv.GetTask(t.Context(), make(http.Header), nil, a2a.TaskQueryParams{ID: "t1"}); err == nil {
		t.Fatal("expected NewHandlerFromWrapper(WithRequireLinkedIdentity) to fail closed")
	}

	// F-10: EnableStreaming sets Capabilities.Streaming=true even without GRPCEndpoint.
	card, err := a2a.BuildAgentCard(nil, a2a.AgentCardOptions{
		Endpoint:        "https://merchant.example/a2a",
		EnableStreaming: true,
	})
	if err != nil || !card.Capabilities.Streaming {
		t.Fatalf("expected Capabilities.Streaming=true, got card=%+v err=%v", card, err)
	}
}
