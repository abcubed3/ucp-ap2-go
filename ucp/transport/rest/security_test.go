package rest_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type noopCheckoutSvc struct{}

func (noopCheckoutSvc) CreateCheckout(context.Context, *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "incomplete", Currency: "USD"}, nil
}
func (noopCheckoutSvc) GetCheckout(context.Context, string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "incomplete", Currency: "USD"}, nil
}
func (noopCheckoutSvc) UpdateCheckout(context.Context, string, *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "incomplete", Currency: "USD"}, nil
}
func (noopCheckoutSvc) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "completed", Currency: "USD"}, nil
}
func (noopCheckoutSvc) CancelCheckout(context.Context, string) (*schema.Checkout, error) {
	return &schema.Checkout{ID: "chk_1", Status: "canceled", Currency: "USD"}, nil
}

func TestRESTServerSecurityHardening(t *testing.T) {
	h := rest.NewHandlerFromHandlers(transport.Handlers{
		Checkout: noopCheckoutSvc{},
	})

	// Reject disallowed resource IDs (percent-encoded slash).
	req := httptest.NewRequest(http.MethodGet, "https://shop.example/checkout-sessions/chk%2Fbad", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad resource id status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// Reject non-JSON Content-Type on non-empty POST.
	req = httptest.NewRequest(http.MethodPost, "https://shop.example/checkout-sessions", bytes.NewBufferString("currency=USD"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-json content-type status = %d, want 415 (body=%s)", rec.Code, rec.Body.String())
	}

	// Reject conflicting duplicate Idempotency-Key headers.
	req = httptest.NewRequest(http.MethodPost, "https://shop.example/checkout-sessions", bytes.NewBufferString(`{"currency":"USD"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("Idempotency-Key", "k1")
	req.Header.Add("Idempotency-Key", "k2")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("conflicting idempotency-key status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Idempotency-Key") {
		t.Fatalf("unexpected error body: %s", rec.Body.String())
	}
}

func TestRESTClientRejectsInvalidResourceID(t *testing.T) {
	cli, err := rest.NewClient("https://merchant.example/ucp", rest.WithAllowPrivateNetworks(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.GetCheckout(context.Background(), "../admin"); err == nil {
		t.Fatal("expected error for traversal checkout id")
	}
}
