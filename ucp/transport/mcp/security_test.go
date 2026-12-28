package mcp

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

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type stubMCPCheckout struct{}

func (stubMCPCheckout) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "incomplete", Currency: "USD"}, nil
}
func (stubMCPCheckout) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "incomplete", Currency: "USD"}, nil
}
func (stubMCPCheckout) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "incomplete", Currency: "USD"}, nil
}
func (stubMCPCheckout) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "completed", Currency: "USD"}, nil
}
func (stubMCPCheckout) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "canceled", Currency: "USD"}, nil
}

func TestMCPSecurityHardening(t *testing.T) {
	// 1. Case-folding duplicate JSON-RPC protocol keys rejected.
	h := NewHandlerFromHandlers(transport.Handlers{Checkout: stubMCPCheckout{}})
	req := httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate protocol key status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options: nosniff header")
	}

	// 2. Bad signature returns 401 with id: null (no body peeking) and nosniff.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hSig := NewHandlerFromHandlers(
		transport.Handlers{Checkout: stubMCPCheckout{}},
		WithVerifySignatures(signing.VerifyOptions{PublicKey: &priv.PublicKey}),
	)
	req = httptest.NewRequest(http.MethodPost, "https://shop.example/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":"should-not-echo","method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	hSig.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned request status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "should-not-echo") {
		t.Fatalf("unauthenticated request ID echoed in 401 response: %s", rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff on 401 response")
	}

	// 3. Invalid resource IDs rejected in extractRequiredID / dispatchTool.
	wrapper := transport.NewServiceWrapperFromHandlers(transport.Handlers{Checkout: stubMCPCheckout{}})
	if _, err := dispatchTool(context.Background(), wrapper, transport.RequestMeta{Transport: transport.TransportMCP}, ToolGetCheckout, []byte(`{"id":"../admin"}`)); err == nil {
		t.Fatal("expected error for traversal resource id")
	}
	if _, err := dispatchTool(context.Background(), wrapper, transport.RequestMeta{Transport: transport.TransportMCP}, ToolGetCheckout, []byte(`{"id":"a/b"}`)); err == nil {
		t.Fatal("expected error for slash in resource id")
	}

	// 4. Colliding Create returns ErrConflict and per-owner cap enforces limit.
	store := NewMemorySessionStore(16, time.Now)
	if err := store.Create(context.Background(), SessionRecord{ID: "s1", Owner: "agentA"}, time.Minute); err != nil {
		t.Fatalf("Create(s1): %v", err)
	}
	if err := store.Create(context.Background(), SessionRecord{ID: "s1", Owner: "agentB"}, time.Minute); !errors.Is(err, transport.ErrConflict) {
		t.Fatalf("colliding Create(s1) = %v, want ErrConflict", err)
	}
	for _, id := range []string{"s2", "s3", "s4"} {
		if err := store.Create(context.Background(), SessionRecord{ID: id, Owner: "agentA"}, time.Minute); err != nil {
			t.Fatalf("Create(%s): %v", id, err)
		}
	}
	if err := store.Create(context.Background(), SessionRecord{ID: "s5", Owner: "agentA"}, time.Minute); !errors.Is(err, transport.ErrCapacityExceeded) {
		t.Fatalf("per-owner cap Create(s5) = %v, want ErrCapacityExceeded", err)
	}
}
