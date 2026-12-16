package rest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type identityRecordingCheckout struct {
	mu       sync.Mutex
	lastCall *transport.CallContext
}

func (s *identityRecordingCheckout) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if call, ok := transport.CallFromContext(ctx); ok {
		s.mu.Lock()
		cp := *call
		s.lastCall = &cp
		s.mu.Unlock()
	}
	return &schema.Checkout{
		ID:       "chk_id_1",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{
			{
				ID:         "li_1",
				ItemID:     "sku_1",
				Title:      "Coffee",
				Quantity:   1,
				UnitPrice:  schema.Money{Amount: 1200, Currency: "USD"},
				TotalPrice: schema.Money{Amount: 1200, Currency: "USD"},
			},
		},
		Totals: []schema.Total{{Type: "total", Amount: 1200}},
	}, nil
}

func (s *identityRecordingCheckout) GetCheckout(ctx context.Context, _ string) (*schema.Checkout, error) {
	return s.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
}

func (s *identityRecordingCheckout) UpdateCheckout(ctx context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return s.GetCheckout(ctx, id)
}

func (s *identityRecordingCheckout) CompleteCheckout(ctx context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return s.GetCheckout(ctx, id)
}

func (s *identityRecordingCheckout) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.GetCheckout(ctx, id)
}

func (s *identityRecordingCheckout) capturedIdentity() *identity.LinkedIdentity {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastCall == nil {
		return nil
	}
	return s.lastCall.Identity
}

type captureTransportHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TransportEvent
}

func (h *captureTransportHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *captureTransportHook) snapshot() []telemetry.TransportEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]telemetry.TransportEvent, len(h.events))
	copy(out, h.events)
	return out
}

func TestRESTIdentityLinkingVerificationScopesAndNoSecretLeakage(t *testing.T) {
	t.Parallel()

	fixedNow := time.Unix(1750000000, 0).UTC()
	const (
		validToken   = "tok_rest_valid_secret_111"
		expiredToken = "tok_rest_expired_secret_222"
		wrongScopeTk = "tok_rest_wrong_scope_333"
		badToken     = "tok_rest_unknown_secret_444"
	)

	verifier := identity.TokenVerifierFunc(func(_ context.Context, token string) (*identity.LinkedIdentity, error) {
		switch token {
		case validToken:
			return &identity.LinkedIdentity{
				Subject:   "usr_alice_42",
				Issuer:    "https://auth.example",
				ClientID:  "agent_01",
				Scopes:    []string{identity.ScopeCheckoutManage},
				ExpiresAt: fixedNow.Add(10 * time.Minute),
				Claims:    map[string]any{"email": "alice@example.com"},
			}, nil
		case expiredToken:
			return &identity.LinkedIdentity{
				Subject:   "usr_alice_42",
				Issuer:    "https://auth.example",
				Scopes:    []string{identity.ScopeCheckoutManage},
				ExpiresAt: fixedNow.Add(-1 * time.Minute),
			}, nil
		case wrongScopeTk:
			return &identity.LinkedIdentity{
				Subject:   "usr_alice_42",
				Issuer:    "https://auth.example",
				Scopes:    []string{identity.ScopeOrderRead},
				ExpiresAt: fixedNow.Add(10 * time.Minute),
			}, nil
		default:
			// Intentionally echo the raw token from a buggy verifier to assert EnvelopeEngine scrubs it!
			return nil, fmt.Errorf("rejected Bearer %s (%s) for alice@example.com", token, token)
		}
	})

	hook := &captureTransportHook{}
	svc := &identityRecordingCheckout{}
	handler := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		rest.WithTokenVerifier(verifier),
		rest.WithRequireLinkedIdentity(transport.OpCreateCheckout),
		rest.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithClock(func() time.Time { return fixedNow }),
			transport.WithTelemetryHook(hook),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)

	srv := httptest.NewTestServer(t, handler)
	reqBody := &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{ItemID: "sku_1", Quantity: 1},
		},
	}

	// 1. Missing token -> 401 Unauthorized + WWW-Authenticate: Bearer.
	rawPayload, _ := json.Marshal(reqBody)
	httpReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/checkout-sessions", strings.NewReader(string(rawPayload)))
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(httpReq)
	if err != nil {
		t.Fatalf("missing token request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("missing token WWW-Authenticate = %q, want Bearer", got)
	}

	// 2. Expired token -> 401 Unauthorized + WWW-Authenticate: Bearer error="invalid_token".
	expiredClient, err := rest.NewClient(
		"https://merchant.example",
		rest.WithHTTPClient(srv.Client()),
		rest.WithBearerToken(expiredToken),
	)
	if err != nil {
		t.Fatalf("NewClient(expired): %v", err)
	}
	_, err = expiredClient.CreateCheckout(t.Context(), reqBody)
	if !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("expired token err = %v, want identity.ErrInvalidToken", err)
	}
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired token StatusError = %+v, want 401", stErr)
	}

	// 3. Unknown/invalid token -> 401 and raw token MUST NOT appear in response or telemetry.
	rawReqBad, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/checkout-sessions", strings.NewReader(string(rawPayload)))
	rawReqBad.Header.Set("Content-Type", "application/json")
	rawReqBad.Header.Set("Authorization", "Bearer "+badToken)
	respBad, err := srv.Client().Do(rawReqBad)
	if err != nil {
		t.Fatalf("bad token request failed: %v", err)
	}
	var badBody map[string]any
	_ = json.NewDecoder(respBad.Body).Decode(&badBody)
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d, want 401", respBad.StatusCode)
	}
	badBodyBytes, _ := json.Marshal(badBody)
	if strings.Contains(string(badBodyBytes), badToken) || strings.Contains(string(badBodyBytes), "alice@example.com") {
		t.Fatalf("WriteJSONError leaked secret/PII: %s", string(badBodyBytes))
	}

	// 4. Wrong scope -> 403 Forbidden + WWW-Authenticate: Bearer error="insufficient_scope".
	rawReqScope, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/checkout-sessions", strings.NewReader(string(rawPayload)))
	rawReqScope.Header.Set("Content-Type", "application/json")
	rawReqScope.Header.Set("Authorization", "Bearer "+wrongScopeTk)
	respScope, err := srv.Client().Do(rawReqScope)
	if err != nil {
		t.Fatalf("wrong scope request failed: %v", err)
	}
	_ = respScope.Body.Close()
	if respScope.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong scope status = %d, want 403", respScope.StatusCode)
	}
	if wwwAuth := respScope.Header.Get("WWW-Authenticate"); !strings.Contains(wwwAuth, `error="insufficient_scope"`) || !strings.Contains(wwwAuth, identity.ScopeCheckoutManage) {
		t.Fatalf("wrong scope WWW-Authenticate = %q", wwwAuth)
	}

	// 5. Valid token via WithTokenSource -> 201 Created and CallContext.Identity populated.
	clientHook := &captureTransportHook{}
	validClient, err := rest.NewClient(
		"https://merchant.example",
		rest.WithHTTPClient(srv.Client()),
		rest.WithTokenSource(identity.TokenSourceFunc(func(context.Context) (string, error) {
			return validToken, nil
		})),
		rest.WithTelemetryHook(clientHook),
	)
	if err != nil {
		t.Fatalf("NewClient(valid): %v", err)
	}
	chk, err := validClient.CreateCheckout(t.Context(), reqBody)
	if err != nil {
		t.Fatalf("CreateCheckout(valid token): %v", err)
	}
	if chk.ID != "chk_id_1" {
		t.Fatalf("checkout ID = %q, want chk_id_1", chk.ID)
	}
	gotID := svc.capturedIdentity()
	if gotID == nil || gotID.Subject != "usr_alice_42" || !gotID.HasScope(identity.ScopeCheckoutManage) {
		t.Fatalf("captured CallContext.Identity = %+v, want usr_alice_42 with checkout:manage", gotID)
	}

	// 6. Per-request context override via identity.WithBearerToken.
	noTokClient, err := rest.NewClient("https://merchant.example", rest.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewClient(noTok): %v", err)
	}
	if _, err := noTokClient.CreateCheckout(identity.WithBearerToken(t.Context(), validToken), reqBody); err != nil {
		t.Fatalf("CreateCheckout(context bearer token): %v", err)
	}

	// 7. Security audit: no TransportEvent.Err or attributes contain any raw Bearer token or email PII.
	allEvents := append(hook.snapshot(), clientHook.snapshot()...)
	for _, ev := range allEvents {
		if ev.Err != nil {
			msg := ev.Err.Error()
			for _, secret := range []string{validToken, expiredToken, wrongScopeTk, badToken, "alice@example.com"} {
				if strings.Contains(msg, secret) {
					t.Fatalf("TransportEvent.Err leaked sensitive value %q: %s", secret, msg)
				}
			}
		}
	}
	// Verify server telemetry recorded expected bounded AuthOutcome values.
	var sawMissing, sawExpired, sawInvalid, sawScope, sawAuth bool
	for _, ev := range hook.snapshot() {
		switch ev.AuthOutcome {
		case telemetry.AuthOutcomeMissingToken:
			sawMissing = true
		case telemetry.AuthOutcomeExpiredToken:
			sawExpired = true
		case telemetry.AuthOutcomeInvalidToken:
			sawInvalid = true
		case telemetry.AuthOutcomeInsufficientScope:
			sawScope = true
		case telemetry.AuthOutcomeAuthenticated:
			sawAuth = true
			if !ev.IdentityLinked {
				t.Fatal("expected IdentityLinked=true when AuthOutcome=authenticated")
			}
		}
	}
	if !sawMissing || !sawExpired || !sawInvalid || !sawScope || !sawAuth {
		t.Fatalf("missing expected telemetry auth outcomes: missing=%v expired=%v invalid=%v scope=%v auth=%v",
			sawMissing, sawExpired, sawInvalid, sawScope, sawAuth)
	}
}
