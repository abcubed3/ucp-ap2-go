package embedded

import (
	"context"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

func TestEmbeddedSecurityHardening(t *testing.T) {
	// 1. DefaultSessionID binds lifecycle state so untrusted frame session_id cannot fork it.
	r := NewHostRouter(Handlers{},
		WithAllowedOrigins("https://merchant.example"),
		WithDescriptor(&transport.EmbeddedHandoffDescriptor{
			ContinueURL:    "https://merchant.example/checkout",
			AllowedOrigins: []string{"https://merchant.example"},
			SessionID:      "bound_sess_1",
		}),
	)
	if _, err := r.Dispatch(context.Background(), "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"attacker_fork"}}`)); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}
	if r.State("bound_sess_1") != StateReady {
		t.Fatalf("bound session state = %s, want ready", r.State("bound_sess_1"))
	}
	if r.State("attacker_fork") != StateReady {
		t.Fatalf("resolveSessionKey did not bind to defaultSessionID")
	}

	// 2. MethodError enforces lifecycle state machine.
	r2 := NewHostRouter(Handlers{}, WithAllowedOrigins("https://merchant.example"))
	if _, err := r2.Dispatch(context.Background(), "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":2,"method":"ec.ready","params":{"session_id":"s1"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Dispatch(context.Background(), "https://merchant.example", []byte(`{"jsonrpc":"2.0","id":3,"method":"ec.error","params":{"session_id":"s1","code":"fatal","fatal":true}}`)); err != nil {
		t.Fatal(err)
	}
	if r2.State("s1") != StateError {
		t.Fatalf("state = %s, want error", r2.State("s1"))
	}

	// 3. ReconcileActionOutcome rejects mismatched checkout IDs.
	_, err := ReconcileActionOutcome(context.Background(), func(context.Context, string) (*schema.Checkout, error) {
		return &schema.Checkout{ID: "chk_other", Status: "completed"}, nil
	}, "chk_expected", "", ActionTriggerError, ReconcileConfig{})
	if !errors.Is(err, ErrInvalidReconcileInput) {
		t.Fatalf("expected ErrInvalidReconcileInput for mismatched checkout ID, got %v", err)
	}

	// 4. VerifyEmbeddedCompletion never falls back to untrusted frame order_id.
	res, err := VerifyEmbeddedCompletion(context.Background(), CompletionVerificationInput{
		Complete: CompleteParams{CheckoutID: "chk_1", OrderID: "spoofed_order"},
		CheckoutFetcher: checkoutFetcherFunc(func(context.Context, string) (*schema.Checkout, error) {
			return &schema.Checkout{ID: "chk_1", Status: "completed"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("VerifyEmbeddedCompletion: %v", err)
	}
	if res.OrderID != "" {
		t.Fatalf("untrusted frame order_id leaked into verified result: %q", res.OrderID)
	}
}
