package a2a

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type stubA2ACheckout struct{}

func (stubA2ACheckout) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_a2a_1", Status: "incomplete", Currency: "USD"}, nil
}
func (stubA2ACheckout) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_a2a_1", Status: "incomplete", Currency: "USD"}, nil
}
func (stubA2ACheckout) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_a2a_1", Status: "incomplete", Currency: "USD"}, nil
}
func (stubA2ACheckout) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_a2a_1", Status: "completed", Currency: "USD"}, nil
}
func (stubA2ACheckout) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_a2a_1", Status: "canceled", Currency: "USD"}, nil
}

func TestA2ASecurityHardening(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerFromHandlers(
		transport.Handlers{Checkout: stubA2ACheckout{}},
		WithVerifySignatures(signing.VerifyOptions{PublicKey: &priv.PublicKey}),
	)

	// 1. Bad signature returns 401 without echoing untrusted request ID, with nosniff.
	req := httptest.NewRequest(http.MethodPost, "https://shop.example/", bytes.NewBufferString(`{"jsonrpc":"2.0","id":"unauth-echo","method":"tasks/get","params":{"id":"t1"}}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "unauth-echo") {
		t.Fatalf("unauthenticated id echoed: %s", rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}

	// 2. Duplicate JSON key rejected by strict jsonv2 decoder.
	hOpen := NewHandlerFromHandlers(transport.Handlers{Checkout: stubA2ACheckout{}})
	reqDup := httptest.NewRequest(http.MethodPost, "https://shop.example/", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","method":"tasks/cancel","params":{"id":"t1"}}`))
	recDup := httptest.NewRecorder()
	hOpen.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusBadRequest {
		t.Fatalf("duplicate key status = %d, want 400 (body=%s)", recDup.Code, recDup.Body.String())
	}

	// 3. taskOwner includes linked identity subject.
	idCtx := identity.ContextWithIdentity(context.Background(), &identity.LinkedIdentity{
		Issuer:  "https://idp.example",
		Subject: "user_42",
	})
	reqID := httptest.NewRequest(http.MethodPost, "https://shop.example/", nil).WithContext(idCtx)
	if got := taskOwner(reqID, nil); got != "sub:https://idp.example|user_42" {
		t.Fatalf("taskOwner = %q, want sub:https://idp.example|user_42", got)
	}

	// 4. isAP2DataPart rejects explicit false/nil metadata.
	pFalse := Part{
		Kind:     PartKindData,
		Data:     map[string]json.RawMessage{"mandate_bundle": json.RawMessage(`{}`)},
		Metadata: map[string]any{AP2ExtensionURI: false},
	}
	if isAP2DataPart(pFalse, "mandate_bundle") {
		t.Fatal("expected explicit false AP2 extension metadata to be rejected")
	}
}
