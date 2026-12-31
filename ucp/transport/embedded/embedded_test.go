package embedded_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/embedded"
)

type spyTelemetryHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TransportEvent
}

func (s *spyTelemetryHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *spyTelemetryHook) snapshot() []telemetry.TransportEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

type stubCheckoutFetcher struct {
	chk *schema.Checkout
	err error
}

func (s *stubCheckoutFetcher) GetCheckout(_ context.Context, _ string) (*schema.Checkout, error) {
	return s.chk, s.err
}

func TestBuildAndParseHandoffURLRoundTrip(t *testing.T) {
	base := &transport.EmbeddedHandoffDescriptor{
		ContinueURL:    "https://shop.merchant.example/embedded/checkout?session=abc&theme=dark+mode",
		AllowedOrigins: []string{"https://host.platform.example"},
		SessionID:      "sess_1",
		ECVersion:      schema.SpecVersion,
		Delegate:       []string{embedded.DelegatePaymentCredential, embedded.DelegateBuyerAddress},
		DelegateConfig: map[string]any{
			"payment": map[string]any{"handlers": []any{"com.google.pay"}},
			"address": map[string]any{"countries": []any{"US", "CA"}},
		},
	}

	built, err := embedded.BuildContinueURL(base)
	if err != nil {
		t.Fatalf("BuildContinueURL: %v", err)
	}

	u, err := url.Parse(built)
	if err != nil {
		t.Fatalf("url.Parse(built): %v", err)
	}
	q := u.Query()
	if q.Get("session") != "abc" || q.Get("theme") != "dark mode" {
		t.Fatalf("merchant query parameters not preserved without double encoding: %v", q)
	}
	if q.Get("ec_version") != schema.SpecVersion {
		t.Fatalf("ec_version = %q, want %q", q.Get("ec_version"), schema.SpecVersion)
	}
	if q.Get("ec_delegate") != "payment.credential,buyer.address" {
		t.Fatalf("ec_delegate = %q", q.Get("ec_delegate"))
	}
	if q.Get("config.delegate") == "" {
		t.Fatal("expected config.delegate query parameter")
	}

	parsed, err := embedded.ParseHandoffURL(built)
	if err != nil {
		t.Fatalf("ParseHandoffURL: %v", err)
	}
	if parsed.ECVersion != base.ECVersion {
		t.Fatalf("parsed.ECVersion = %q, want %q", parsed.ECVersion, base.ECVersion)
	}
	if !slices.Equal(parsed.Delegate, base.Delegate) {
		t.Fatalf("parsed.Delegate = %v, want %v", parsed.Delegate, base.Delegate)
	}
	if parsed.DelegateConfig == nil {
		t.Fatal("expected non-nil parsed.DelegateConfig")
	}
	parsedBaseU, err := url.Parse(parsed.ContinueURL)
	if err != nil {
		t.Fatalf("url.Parse(parsed.ContinueURL): %v", err)
	}
	if parsedBaseU.Query().Get("session") != "abc" || parsedBaseU.Query().Get("theme") != "dark mode" {
		t.Fatalf("parsed ContinueURL lost merchant params: %q", parsed.ContinueURL)
	}
	if parsedBaseU.Query().Has("ec_version") || parsedBaseU.Query().Has("ec_delegate") || parsedBaseU.Query().Has("config.delegate") {
		t.Fatalf("parsed ContinueURL retained ECP params: %q", parsed.ContinueURL)
	}

	// Re-building from parsed produces the exact same canonical URL (idempotent).
	rebuilt, err := embedded.BuildContinueURL(parsed)
	if err != nil {
		t.Fatalf("BuildContinueURL(parsed): %v", err)
	}
	if rebuilt != built {
		t.Fatalf("round-trip mismatch:\ngot:  %s\nwant: %s", rebuilt, built)
	}
}

func TestParseHandoffURLFormatsAndRejections(t *testing.T) {
	// Repeated ec_delegate params + raw JSON config.delegate.
	rawJSONCfg := url.QueryEscape(`{"payment":{"threeds":true}}`)
	repeated := "https://merchant.example/ec?foo=bar&ec_version=2026-08-25&ec_delegate=payment.credential&ec_delegate=buyer.address&config.delegate=" + rawJSONCfg
	parsed, err := embedded.ParseHandoffURL(repeated)
	if err != nil {
		t.Fatalf("ParseHandoffURL(repeated+rawJSON): %v", err)
	}
	if !slices.Equal(parsed.Delegate, []string{"payment.credential", "buyer.address"}) {
		t.Fatalf("Delegate = %v", parsed.Delegate)
	}
	if parsed.DelegateConfig["payment"] == nil {
		t.Fatalf("expected payment in DelegateConfig: %+v", parsed.DelegateConfig)
	}

	// Top-level config query param carrying nested delegate object (base64url).
	topCfg := base64.RawURLEncoding.EncodeToString([]byte(`{"delegate":{"buyer":{"email":true}}}`))
	parsedTop, err := embedded.ParseHandoffURL("https://merchant.example/ec?config=" + topCfg)
	if err != nil {
		t.Fatalf("ParseHandoffURL(config): %v", err)
	}
	if parsedTop.DelegateConfig["buyer"] == nil {
		t.Fatalf("expected nested delegate extracted: %+v", parsedTop.DelegateConfig)
	}
	if strings.Contains(parsedTop.ContinueURL, "config=") {
		t.Fatalf("expected config param stripped from ContinueURL, got %q", parsedTop.ContinueURL)
	}

	// Reject insecure http, userinfo, and malformed config.delegate.
	for _, bad := range []string{
		"http://merchant.example/ec?ec_version=2026-08-25",
		"https://alice:secret@merchant.example/ec?ec_version=2026-08-25",
		"https://merchant.example/ec?config.delegate=!!!not-valid-base64!!!",
		"https://merchant.example/ec?config.delegate=" + base64.RawURLEncoding.EncodeToString([]byte(`["not-an-object"]`)),
	} {
		if _, err := embedded.ParseHandoffURL(bad); err == nil {
			t.Fatalf("ParseHandoffURL(%q) succeeded, want error", bad)
		}
	}

	// Loopback HTTP allowed only when opted in.
	loopURL := "http://127.0.0.1:8080/ec?ec_version=2026-08-25&ec_delegate=payment.credential"
	if _, err := embedded.ParseHandoffURL(loopURL); err == nil {
		t.Fatal("expected loopback http rejected by default")
	}
	loopDesc, err := embedded.ParseHandoffURL(loopURL, embedded.WithAllowInsecureLoopback(true))
	if err != nil || loopDesc.ECVersion != "2026-08-25" {
		t.Fatalf("ParseHandoffURL(loopback opted-in) = (%+v, %v)", loopDesc, err)
	}
}

func TestExtractBindingConfig(t *testing.T) {
	// Array delegate form.
	bArr := &schema.ServiceBinding{
		Version:   schema.SpecVersion,
		Transport: "embedded",
		Config:    json.RawMessage(`{"ec_version":"2026-08-25","delegate":["payment.credential","buyer.address"],"delegate_config":{"threeds":true}}`),
	}
	cfg, err := embedded.ExtractBindingConfig(bArr)
	if err != nil {
		t.Fatalf("ExtractBindingConfig(array): %v", err)
	}
	if cfg.ECVersion != "2026-08-25" || !slices.Equal(cfg.Delegate, []string{"payment.credential", "buyer.address"}) || cfg.DelegateConfig["threeds"] != true {
		t.Fatalf("unexpected array binding config: %+v", cfg)
	}

	// Object delegate form (false entries excluded).
	bObj := &schema.ServiceBinding{
		Version:   schema.SpecVersion,
		Transport: "embedded",
		Config:    json.RawMessage(`{"delegate":{"payment.credential":true,"buyer.address":{"countries":["US"]},"buyer.contact":false}}`),
	}
	cfgObj, err := embedded.ExtractBindingConfig(bObj)
	if err != nil {
		t.Fatalf("ExtractBindingConfig(object): %v", err)
	}
	if !slices.Equal(cfgObj.Delegate, []string{"buyer.address", "payment.credential"}) {
		t.Fatalf("object Delegate = %v, want [buyer.address payment.credential]", cfgObj.Delegate)
	}
	if cfgObj.DelegateConfig["buyer.address"] == nil {
		t.Fatalf("expected object DelegateConfig populated: %+v", cfgObj.DelegateConfig)
	}
}

func TestMatchAllowedOriginStrictValidation(t *testing.T) {
	tests := []struct {
		name    string
		origin  string
		allowed []string
		opts    embedded.OriginOptions
		wantErr bool
	}{
		{
			name:    "exact HTTPS match",
			origin:  "https://platform.example",
			allowed: []string{"https://platform.example"},
		},
		{
			name:    "case-insensitive host and default port 443 canonicalization",
			origin:  "https://PLATFORM.EXAMPLE:443",
			allowed: []string{"https://platform.example"},
		},
		{
			name:    "allowed entry with explicit 443 matches bare https origin",
			origin:  "https://platform.example",
			allowed: []string{"https://platform.example:443"},
		},
		{
			name:    "non-default port exact match",
			origin:  "https://platform.example:8443",
			allowed: []string{"https://platform.example:8443"},
		},
		{
			name:    "port mismatch rejected",
			origin:  "https://platform.example:8443",
			allowed: []string{"https://platform.example"},
			wantErr: true,
		},
		{
			name:    "wildcard subdomain in origin rejected",
			origin:  "https://*.example.com",
			allowed: []string{"https://app.example.com"},
			wantErr: true,
		},
		{
			name:    "wildcard in allowlist fails closed",
			origin:  "https://app.example.com",
			allowed: []string{"https://*.example.com"},
			wantErr: true,
		},
		{
			name:    "star wildcard in allowlist fails closed",
			origin:  "https://app.example.com",
			allowed: []string{"*"},
			wantErr: true,
		},
		{
			name:    "null origin rejected",
			origin:  "null",
			allowed: []string{"https://app.example.com"},
			wantErr: true,
		},
		{
			name:    "NULL origin rejected",
			origin:  "NULL",
			allowed: []string{"null"},
			wantErr: true,
		},
		{
			name:    "http non-loopback rejected",
			origin:  "http://platform.example",
			allowed: []string{"http://platform.example"},
			opts:    embedded.OriginOptions{AllowInsecureLoopback: true},
			wantErr: true,
		},
		{
			name:    "http loopback rejected without option",
			origin:  "http://localhost:3000",
			allowed: []string{"http://localhost:3000"},
			wantErr: true,
		},
		{
			name:    "http loopback allowed with option and port 80 canonicalized",
			origin:  "http://localhost:80",
			allowed: []string{"http://localhost"},
			opts:    embedded.OriginOptions{AllowInsecureLoopback: true},
		},
		{
			name:    "userinfo in origin rejected",
			origin:  "https://user@platform.example",
			allowed: []string{"https://platform.example"},
			wantErr: true,
		},
		{
			name:    "path suffix rejected",
			origin:  "https://platform.example/path",
			allowed: []string{"https://platform.example"},
			wantErr: true,
		},
		{
			name:    "trailing slash rejected",
			origin:  "https://platform.example/",
			allowed: []string{"https://platform.example"},
			wantErr: true,
		},
		{
			name:    "query rejected",
			origin:  "https://platform.example?x=1",
			allowed: []string{"https://platform.example"},
			wantErr: true,
		},
		{
			name:    "fragment rejected",
			origin:  "https://platform.example#frag",
			allowed: []string{"https://platform.example"},
			wantErr: true,
		},
		{
			name:    "empty allowlist fails closed",
			origin:  "https://platform.example",
			allowed: nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := embedded.MatchAllowedOrigin(tt.origin, tt.allowed, tt.opts)
			if (err != nil) != tt.wantErr {
				t.Fatalf("MatchAllowedOrigin(%q, %v) err = %v, wantErr=%v", tt.origin, tt.allowed, err, tt.wantErr)
			}
			if tt.wantErr && !errors.Is(err, embedded.ErrOriginMismatch) {
				t.Fatalf("expected ErrOriginMismatch, got %v", err)
			}
		})
	}

	// CSP frame-ancestors helper.
	csp, err := embedded.FrameAncestorsDirective([]string{"https://HOST.Example:443", "https://partner.example:8443", "https://host.example"}, embedded.OriginOptions{})
	if err != nil {
		t.Fatalf("FrameAncestorsDirective: %v", err)
	}
	if csp != "frame-ancestors https://host.example https://partner.example:8443" {
		t.Fatalf("CSP = %q", csp)
	}
	cspNone, err := embedded.FrameAncestorsDirective(nil, embedded.OriginOptions{})
	if err != nil || cspNone != "frame-ancestors 'none'" {
		t.Fatalf("FrameAncestorsDirective(nil) = (%q, %v)", cspNone, err)
	}
}

func TestJSONRPC20StrictParsingAndEncoding(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		opts     embedded.DecodeOptions
		wantCode int
		wantErr  error
	}{
		{
			name:     "missing jsonrpc field",
			raw:      `{"id":1,"method":"ec.ready"}`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "wrong jsonrpc version",
			raw:      `{"jsonrpc":"1.0","id":1,"method":"ec.ready"}`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "float id 1.5 rejected",
			raw:      `{"jsonrpc":"2.0","id":1.5,"method":"ec.ready"}`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "fractional integer 1.0 rejected",
			raw:      `{"jsonrpc":"2.0","id":1.0,"method":"ec.ready"}`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "null id on request rejected",
			raw:      `{"jsonrpc":"2.0","id":null,"method":"ec.ready"}`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "boolean id rejected",
			raw:      `{"jsonrpc":"2.0","id":true,"method":"ec.ready"}`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "trailing garbage JSON rejected",
			raw:      `{"jsonrpc":"2.0","id":1,"method":"ec.ready"} {"extra":true}`,
			wantCode: embedded.CodeParseError,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "duplicate JSON keys rejected",
			raw:      `{"jsonrpc":"2.0","id":1,"method":"ec.ready","method":"ec.start"}`,
			wantCode: embedded.CodeParseError,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "primitive params rejected",
			raw:      `{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":"bad"}`,
			wantCode: embedded.CodeInvalidParams,
			wantErr:  embedded.ErrInvalidEnvelope,
		},
		{
			name:     "oversized payload rejected",
			raw:      `{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"` + strings.Repeat("a", 200) + `"}}`,
			opts:     embedded.DecodeOptions{MaxBytes: 64},
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrPayloadTooLarge,
		},
		{
			name:     "batch array rejected by default",
			raw:      `[{"jsonrpc":"2.0","id":1,"method":"ec.ready"}]`,
			wantCode: embedded.CodeInvalidRequest,
			wantErr:  embedded.ErrBatchDisallowed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := embedded.DecodeRequestWithOptions([]byte(tt.raw), tt.opts)
			if err == nil {
				t.Fatalf("DecodeRequestWithOptions(%s) succeeded, want error", tt.raw)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			var rpcErr *embedded.RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != tt.wantCode {
				t.Fatalf("rpcErr = %+v, want code %d", rpcErr, tt.wantCode)
			}
		})
	}

	// Valid string ID, integer ID, and notification round-trips.
	rawStr, err := embedded.EncodeRequest("req-1", embedded.MethodReady, embedded.ReadyParams{SessionID: "s1"})
	if err != nil {
		t.Fatalf("EncodeRequest(string id): %v", err)
	}
	reqStr, err := embedded.DecodeRequest(rawStr)
	if err != nil || reqStr.IsNotification() || string(reqStr.ID) != `"req-1"` || reqStr.Method != embedded.MethodReady {
		t.Fatalf("DecodeRequest(string id) = (%+v, %v)", reqStr, err)
	}

	rawNotif, err := embedded.EncodeRequest(nil, embedded.MethodResize, embedded.ResizeParams{Width: 400, Height: 600})
	if err != nil {
		t.Fatalf("EncodeRequest(notification): %v", err)
	}
	reqNotif, err := embedded.DecodeRequest(rawNotif)
	if err != nil || !reqNotif.IsNotification() {
		t.Fatalf("DecodeRequest(notification) = (%+v, %v)", reqNotif, err)
	}

	// Bounded batch decoding when AllowBatch is true (and rejection over limit).
	batchRaw := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ec.ready"},{"jsonrpc":"2.0","method":"ec.resize","params":{"height":500}}]`)
	reqs, isBatch, err := embedded.DecodeRequestsWithOptions(batchRaw, embedded.DecodeOptions{AllowBatch: true})
	if err != nil || !isBatch || len(reqs) != 2 {
		t.Fatalf("DecodeRequestsWithOptions(batch) = (%d, %v, %v)", len(reqs), isBatch, err)
	}
	if _, _, err := embedded.DecodeRequestsWithOptions(batchRaw, embedded.DecodeOptions{AllowBatch: true, MaxBatchSize: 1}); err == nil {
		t.Fatal("expected batch > MaxBatchSize to fail")
	}

	// Response encode/decode validation.
	respBytes, err := embedded.EncodeResponse(json.RawMessage(`42`), embedded.ResizeResult{Accepted: true, Height: 500}, nil)
	if err != nil {
		t.Fatalf("EncodeResponse: %v", err)
	}
	resp, err := embedded.DecodeResponse(respBytes)
	if err != nil || string(resp.ID) != "42" || resp.Error != nil {
		t.Fatalf("DecodeResponse = (%+v, %v)", resp, err)
	}
	if _, err := embedded.DecodeResponse([]byte(`{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32600,"message":"both"}}`)); err == nil {
		t.Fatal("expected response with both result and error to be rejected")
	}
}

func TestHostRouterDelegationLifecyclePIIScrubbingAndTelemetry(t *testing.T) {
	ctx := t.Context()
	hook := &spyTelemetryHook{}
	var receivedErr embedded.ErrorParams
	credHandlerCalled := false

	// Grant ONLY buyer.address (NOT payment.credential).
	router := embedded.NewHostRouter(
		embedded.Handlers{
			OnPaymentCredentialRequest: func(_ context.Context, _ embedded.PaymentCredentialRequestParams) (*embedded.PaymentCredentialResponse, error) {
				credHandlerCalled = true
				return nil, nil
			},
			OnFulfillmentAddressChangeRequest: func(_ context.Context, p embedded.FulfillmentAddressChangeParams) (*embedded.FulfillmentAddressChangeResult, error) {
				return &embedded.FulfillmentAddressChangeResult{Address: p.Address, Updated: true}, nil
			},
			OnError: func(_ context.Context, p embedded.ErrorParams) (*embedded.ErrorResult, error) {
				receivedErr = p
				return &embedded.ErrorResult{Acknowledged: true, Action: "retry"}, nil
			},
		},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithDelegatedCapabilities(embedded.DelegateBuyerAddress),
		embedded.WithTelemetryHook(hook),
	)

	// 1. Origin mismatch rejected before handler execution.
	reqReady, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{SessionID: "sess_1", CheckoutID: "chk_1"})
	respBadOrigin, err := router.Dispatch(ctx, "https://evil.example", reqReady)
	if !errors.Is(err, embedded.ErrOriginMismatch) || respBadOrigin.Error == nil || respBadOrigin.Error.Code != embedded.CodeOriginMismatch {
		t.Fatalf("bad origin Dispatch = (%+v, %v)", respBadOrigin, err)
	}

	// 2. Lifecycle enforcement: ec.start before ec.ready must fail.
	reqStart, _ := embedded.EncodeRequest(2, embedded.MethodStart, embedded.StartParams{SessionID: "sess_1", CheckoutID: "chk_1"})
	respEarlyStart, err := router.Dispatch(ctx, "https://merchant.example", reqStart)
	if !errors.Is(err, embedded.ErrInvalidLifecycleState) || respEarlyStart.Error.Code != embedded.CodeInvalidState {
		t.Fatalf("early ec.start = (%+v, %v)", respEarlyStart, err)
	}

	// 3. Unknown method -> -32601 AND bounded telemetry "unknown" (never raw attacker string).
	reqUnknown, _ := embedded.EncodeRequest(3, "ec.attacker.high_cardinality_9f8e7d6c", nil)
	respUnknown, err := router.Dispatch(ctx, "https://merchant.example", reqUnknown)
	if !errors.Is(err, embedded.ErrMethodNotFound) || respUnknown.Error.Code != embedded.CodeMethodNotFound {
		t.Fatalf("unknown method = (%+v, %v)", respUnknown, err)
	}

	// 4. Complete handshake ec.ready -> ec.start.
	if _, err := router.Dispatch(ctx, "https://merchant.example:443", reqReady); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}
	if router.State("sess_1") != embedded.StateReady {
		t.Fatalf("State = %q, want ready", router.State("sess_1"))
	}
	if _, err := router.Dispatch(ctx, "https://merchant.example", reqStart); err != nil {
		t.Fatalf("ec.start: %v", err)
	}
	if router.State("sess_1") != embedded.StateStarted {
		t.Fatalf("State = %q, want started", router.State("sess_1"))
	}

	// 5. Undelegated ec.payment.credential_request rejected before handler is invoked.
	reqCred, _ := embedded.EncodeRequest(4, embedded.MethodPaymentCredentialRequest, embedded.PaymentCredentialRequestParams{
		SessionID:  "sess_1",
		CheckoutID: "chk_1",
		Amount:     &schema.Money{Amount: 2500, Currency: "USD"},
	})
	respDenied, err := router.Dispatch(ctx, "https://merchant.example", reqCred)
	if !errors.Is(err, embedded.ErrDelegationDenied) || respDenied.Error.Code != embedded.CodeDelegationDenied {
		t.Fatalf("undelegated credential_request = (%+v, %v)", respDenied, err)
	}
	if credHandlerCalled {
		t.Fatal("OnPaymentCredentialRequest must not be called when payment.credential is not delegated")
	}

	// 6. Delegated ec.fulfillment.address_change_request succeeds.
	reqAddr, _ := embedded.EncodeRequest(5, embedded.MethodFulfillmentAddressChangeRequest, embedded.FulfillmentAddressChangeParams{
		SessionID:  "sess_1",
		CheckoutID: "chk_1",
		Address:    &schema.PostalAddress{StreetAddress: "123 Main St", Locality: "Austin", Region: "TX", PostalCode: "78701", Country: "US"},
	})
	respAddr, err := router.Dispatch(ctx, "https://merchant.example", reqAddr)
	if err != nil || respAddr.Error != nil {
		t.Fatalf("address_change_request = (%+v, %v)", respAddr, err)
	}

	// 7. ec.error scrubs PII (email, phone, Luhn PAN, Bearer token) before handler sees it.
	reqErr, _ := embedded.EncodeRequest(6, embedded.MethodError, embedded.ErrorParams{
		SessionID: "sess_1",
		Code:      "payment_declined",
		Message:   "Declined card 4111-1111-1111-1111 for ada@example.com phone 555-867-5309 Bearer secret_tok_123",
		Retryable: true,
	})
	if _, err := router.Dispatch(ctx, "https://merchant.example", reqErr); err != nil {
		t.Fatalf("ec.error: %v", err)
	}
	for _, secret := range []string{"4111-1111-1111-1111", "ada@example.com", "555-867-5309", "secret_tok_123"} {
		if strings.Contains(receivedErr.Message, secret) {
			t.Fatalf("ec.error leaked sensitive data %q: %q", secret, receivedErr.Message)
		}
	}

	// 8. Verify telemetry attributes use bounded method whitelist and Transport="embedded".
	events := hook.snapshot()
	if len(events) == 0 {
		t.Fatal("expected telemetry events")
	}
	for _, ev := range events {
		if ev.Transport != string(transport.TransportEmbedded) {
			t.Fatalf("Telemetry Transport = %q, want embedded", ev.Transport)
		}
		if strings.Contains(ev.Operation, "attacker") {
			t.Fatalf("unbounded attacker method leaked into telemetry Operation: %q", ev.Operation)
		}
	}
}

func TestHostRouterAP2LockEnforcementAndCompletionVerification(t *testing.T) {
	ctx := t.Context()
	store := transport.NewMemoryCheckoutSessionStore(16, time.Hour, time.Now)
	merchantID := "https://merchant.example"
	if err := store.UpsertAndLock(ctx, transport.SessionKey{MerchantID: merchantID, CheckoutID: "chk_ap2_1"}, transport.CheckoutSessionRecord{
		AP2Locked:   true,
		TotalAmount: 4200,
		Currency:    "USD",
	}); err != nil {
		t.Fatalf("UpsertAndLock: %v", err)
	}

	// Case A: AP2-locked ec.payment.credential_request WITHOUT AP2 mandates must fail closed!
	var returnAP2 *ap2bridge.AP2CheckoutBlock
	var returnInst *schema.PaymentInstrument
	fetcher := &stubCheckoutFetcher{
		chk: &schema.Checkout{
			ID:       "chk_ap2_1",
			Status:   "requires_escalation",
			Currency: "USD",
		},
	}

	router := embedded.NewHostRouter(
		embedded.Handlers{
			OnPaymentCredentialRequest: func(_ context.Context, _ embedded.PaymentCredentialRequestParams) (*embedded.PaymentCredentialResponse, error) {
				return &embedded.PaymentCredentialResponse{
					Instrument: returnInst,
					AP2:        returnAP2,
				}, nil
			},
		},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithDelegatedCapabilities(embedded.DelegatePaymentCredential),
		embedded.WithCheckoutSessionStore(store, merchantID),
		embedded.WithCompletionVerifier(func(ctx context.Context, p embedded.CompleteParams) (*embedded.CompletionVerificationResult, error) {
			return embedded.VerifyEmbeddedCompletion(ctx, embedded.CompletionVerificationInput{
				Complete:        p,
				CheckoutFetcher: fetcher,
				SessionStore:    store,
				MerchantID:      merchantID,
			})
		}),
	)

	readyReq, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{SessionID: "chk_ap2_1", CheckoutID: "chk_ap2_1"})
	if _, err := router.Dispatch(ctx, "https://merchant.example", readyReq); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}

	// A1: Raw PAN in credential response is rejected.
	returnInst = &schema.PaymentInstrument{
		ID:         "pi_pan",
		HandlerID:  "card",
		Type:       "card",
		Credential: json.RawMessage(`{"token":"4111111111111111"}`),
	}
	credReq, _ := embedded.EncodeRequest(2, embedded.MethodPaymentCredentialRequest, embedded.PaymentCredentialRequestParams{
		SessionID:  "chk_ap2_1",
		CheckoutID: "chk_ap2_1",
		Amount:     &schema.Money{Amount: 4200, Currency: "USD"},
	})
	respPAN, err := router.Dispatch(ctx, "https://merchant.example", credReq)
	if !errors.Is(err, payment.ErrRawPANDetected) || respPAN.Error.Code != embedded.CodePaymentRejected {
		t.Fatalf("raw PAN credential response = (%+v, %v), want ErrRawPANDetected", respPAN, err)
	}

	// A2: Valid tokenized NetworkTokenCredential WITHOUT AP2 mandates on AP2-locked session -> ErrAP2SessionLockViolation!
	tokRaw, err := payment.MarshalCredential(payment.NetworkTokenCredential{
		Token:       "ntok_99887766",
		Cryptogram:  "crypto_abc",
		ExpiryMonth: 12,
		ExpiryYear:  2029,
		Last4:       "4242",
	})
	if err != nil {
		t.Fatalf("MarshalCredential: %v", err)
	}
	returnInst = &schema.PaymentInstrument{
		ID:         "pi_tok",
		HandlerID:  payment.HandlerGooglePay,
		Type:       "tokenized_card",
		Credential: tokRaw,
	}
	returnAP2 = nil
	respNoAP2, err := router.Dispatch(ctx, "https://merchant.example", credReq)
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) || respNoAP2.Error.Code != embedded.CodeAP2LockViolation {
		t.Fatalf("missing AP2 mandates on locked session = (%+v, %v), want ErrAP2SessionLockViolation", respNoAP2, err)
	}

	// A3: Adding AP2 CheckoutMandate + PaymentMandate succeeds.
	returnAP2 = &ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: "hdr.payload.sig_cc",
		PaymentMandate:  "hdr.payload.sig_cp",
	}
	respWithAP2, err := router.Dispatch(ctx, "https://merchant.example", credReq)
	if err != nil || respWithAP2.Error != nil {
		t.Fatalf("AP2 credential delegation failed: (%+v, %v)", respWithAP2, err)
	}

	// Case B: Client-spoofed ec.complete while server checkout is still requires_escalation MUST fail closed!
	compReq, _ := embedded.EncodeRequest(3, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  "chk_ap2_1",
		CheckoutID: "chk_ap2_1",
		Status:     "completed",
		OrderID:    "ord_spoofed",
	})
	respSpoof, err := router.Dispatch(ctx, "https://merchant.example", compReq)
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) || respSpoof.Error.Code != embedded.CodeAP2LockViolation {
		t.Fatalf("spoofed ec.complete on AP2 session = (%+v, %v), want ErrAP2SessionLockViolation", respSpoof, err)
	}
	if router.State("chk_ap2_1") == embedded.StateCompleted {
		t.Fatal("spoofed ec.complete must not transition session state to completed")
	}

	// Case C: Server checkout marked completed WITHOUT authoritative ap2 block -> STILL rejected!
	fetcher.chk = &schema.Checkout{
		ID:       "chk_ap2_1",
		Status:   "completed",
		OrderID:  "ord_real",
		Currency: "USD",
	}
	// C1: Conflicting spoofed order_id rejected with ErrCompletionNotVerified.
	if respMismatch, err := router.Dispatch(ctx, "https://merchant.example", compReq); !errors.Is(err, embedded.ErrCompletionNotVerified) || respMismatch.Error.Code != embedded.CodeInvalidState {
		t.Fatalf("mismatched order_id completion = (%+v, %v), want ErrCompletionNotVerified", respMismatch, err)
	}
	// C2: Matching order_id without authoritative ap2 block -> ErrAP2SessionLockViolation!
	compRealReq, _ := embedded.EncodeRequest(4, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  "chk_ap2_1",
		CheckoutID: "chk_ap2_1",
		Status:     "completed",
		OrderID:    "ord_real",
	})
	respDowngraded, err := router.Dispatch(ctx, "https://merchant.example", compRealReq)
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) || respDowngraded.Error.Code != embedded.CodeAP2LockViolation {
		t.Fatalf("downgraded AP2 completion = (%+v, %v), want ErrAP2SessionLockViolation", respDowngraded, err)
	}

	// Case D: Authoritative server checkout completed WITH AP2 receipts and matching order_id succeeds!
	fetcher.chk = &schema.Checkout{
		ID:       "chk_ap2_1",
		Status:   "completed",
		OrderID:  "ord_real",
		Currency: "USD",
		Extensions: map[string]json.RawMessage{
			"ap2": json.RawMessage(`{"checkout_receipt":"cr.jws.sig","payment_receipt":"pr.jws.sig"}`),
		},
	}
	respReal, err := router.Dispatch(ctx, "https://merchant.example", compRealReq)
	if err != nil || respReal.Error != nil {
		t.Fatalf("verified AP2 ec.complete = (%+v, %v)", respReal, err)
	}
	var compRes embedded.CompleteResult
	if err := json.Unmarshal(respReal.Result, &compRes); err != nil {
		t.Fatalf("Unmarshal CompleteResult: %v", err)
	}
	if !compRes.Verified || compRes.OrderID != "ord_real" || compRes.Status != "completed" {
		t.Fatalf("unexpected CompleteResult: %+v", compRes)
	}
	if router.State("chk_ap2_1") != embedded.StateCompleted {
		t.Fatalf("State = %q, want completed", router.State("chk_ap2_1"))
	}

	// Case E: AP2-locked HostRouter WITHOUT a CompletionVerifier fails closed on ec.complete!
	unverifiedRouter := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithAP2Locked(true),
	)
	_, _ = unverifiedRouter.Dispatch(ctx, "https://merchant.example", readyReq)
	if _, err := unverifiedRouter.Dispatch(ctx, "https://merchant.example", compRealReq); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("AP2 router without verifier ec.complete err = %v, want ErrAP2SessionLockViolation", err)
	}
}

func TestHostRouterHTTPHandlerAndBatch(t *testing.T) {
	router := embedded.NewHostRouter(
		embedded.Handlers{
			OnCartGet: func(_ context.Context, p embedded.CartGetParams) (*embedded.CartGetResult, error) {
				return &embedded.CartGetResult{
					Cart: &schema.Cart{ID: p.CartID, Status: "active", Currency: "USD", LineItems: []schema.LineItem{}, Totals: []schema.Total{}},
				}, nil
			},
			OnCartUpdate: func(_ context.Context, p embedded.CartUpdateParams) (*embedded.CartUpdateResult, error) {
				return &embedded.CartUpdateResult{
					Cart: &schema.Cart{ID: p.CartID, Status: "active", Currency: "USD", LineItems: []schema.LineItem{}, Totals: []schema.Total{}},
				}, nil
			},
		},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithDecodeOptions(embedded.DecodeOptions{MaxBytes: 4096, AllowBatch: true}),
	)

	h := router.HTTPHandler()

	// GET rejected with 405.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ecp", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}

	// Invalid Origin -> 403 + JSON-RPC CodeOriginMismatch.
	body, _ := embedded.EncodeRequest(1, embedded.MethodCartGet, embedded.CartGetParams{CartID: "cart_1"})
	req := httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(body))
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad origin status = %d, want 403", rec.Code)
	}

	// Valid POST ep.cart.get -> 200.
	req = httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(body))
	req.Header.Set("Origin", "https://merchant.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cart.get status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp, err := embedded.DecodeResponse(rec.Body.Bytes())
	if err != nil || resp.Error != nil {
		t.Fatalf("DecodeResponse = (%+v, %v)", resp, err)
	}

	// Notification -> 204 No Content.
	notifBody, _ := embedded.EncodeRequest(nil, embedded.MethodResize, embedded.ResizeParams{Width: 360, Height: 640})
	req = httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(notifBody))
	req.Header.Set("Origin", "https://merchant.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("notification status = %d, want 204", rec.Code)
	}

	// Bounded batch when AllowBatch is true -> 200 JSON array omitting notification.
	batchBody := []byte(`[{"jsonrpc":"2.0","id":10,"method":"ep.cart.get","params":{"cart_id":"cart_1"}},{"jsonrpc":"2.0","method":"ec.resize","params":{"height":420}}]`)
	req = httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(batchBody))
	req.Header.Set("Origin", "https://merchant.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var batchResp []embedded.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &batchResp); err != nil || len(batchResp) != 1 || string(batchResp[0].ID) != "10" {
		t.Fatalf("unexpected batch response: %s (err=%v)", rec.Body.String(), err)
	}

	// Oversized body -> 413 Request Entity Too Large.
	big := bytes.Repeat([]byte("a"), 5000)
	req = httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(big))
	req.Header.Set("Origin", "https://merchant.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", rec.Code)
	}
}

func TestHostRouter3DS2InstrumentsCheckoutUpdateFatalErrorAndConcurrency(t *testing.T) {
	ctx := t.Context()

	ddcAction, err := payment.NewDeviceDataCollectionAction("act_ddc_1", "pi_3ds", "https://acs.bank.example/3ds/method")
	if err != nil {
		t.Fatalf("NewDeviceDataCollectionAction: %v", err)
	}

	desc := &transport.EmbeddedHandoffDescriptor{
		ContinueURL:    "https://merchant.example/embedded/checkout?session=s_3ds",
		AllowedOrigins: []string{"https://merchant.example"},
		SessionID:      "s_3ds",
		ECVersion:      schema.SpecVersion,
		Delegate: []string{
			embedded.DelegatePaymentCredential,
			embedded.DelegatePaymentInstruments,
		},
	}

	router := embedded.NewHostRouter(
		embedded.Handlers{
			OnCheckoutUpdate: func(_ context.Context, p embedded.CheckoutUpdateParams) (*embedded.CheckoutUpdateResult, error) {
				return &embedded.CheckoutUpdateResult{Checkout: p.Checkout, Acknowledged: true}, nil
			},
			OnPaymentInstrumentsChangeRequest: func(_ context.Context, p embedded.PaymentInstrumentsChangeParams) (*embedded.PaymentInstrumentsChangeResult, error) {
				return &embedded.PaymentInstrumentsChangeResult{
					SelectedInstrumentID: p.SelectedInstrumentID,
					Updated:              true,
				}, nil
			},
			OnPaymentCredentialRequest: func(_ context.Context, _ embedded.PaymentCredentialRequestParams) (*embedded.PaymentCredentialResponse, error) {
				tok, mErr := payment.MarshalCredential(payment.NetworkTokenCredential{
					Token:       "ntok_3ds_ok",
					Cryptogram:  "crypto_3ds",
					ExpiryMonth: 10,
					ExpiryYear:  2030,
					Last4:       "4242",
				})
				if mErr != nil {
					return nil, mErr
				}
				return &embedded.PaymentCredentialResponse{
					Instrument: &schema.PaymentInstrument{
						ID:         "pi_3ds",
						HandlerID:  payment.HandlerGooglePay,
						Type:       "tokenized_card",
						Credential: tok,
					},
				}, nil
			},
		},
		embedded.WithDescriptor(desc),
	)

	// Handshake.
	readyRaw, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{SessionID: "s_3ds", CheckoutID: "chk_3ds"})
	if _, err := router.Dispatch(ctx, "https://merchant.example", readyRaw); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}

	// Invalid resize bounds rejected.
	badResize, _ := embedded.EncodeRequest(2, embedded.MethodResize, embedded.ResizeParams{Width: -1, Height: 100})
	if resp, err := router.Dispatch(ctx, "https://merchant.example", badResize); err == nil || resp.Error.Code != embedded.CodeInvalidParams {
		t.Fatalf("negative resize = (%+v, %v), want CodeInvalidParams", resp, err)
	}
	hugeResize, _ := embedded.EncodeRequest(3, embedded.MethodResize, embedded.ResizeParams{Width: 100, Height: 99999})
	if resp, err := router.Dispatch(ctx, "https://merchant.example", hugeResize); err == nil || resp.Error.Code != embedded.CodeInvalidParams {
		t.Fatalf("oversized resize = (%+v, %v), want CodeInvalidParams", resp, err)
	}

	// ec.checkout.update succeeds.
	updRaw, _ := embedded.EncodeRequest(4, embedded.MethodCheckoutUpdate, embedded.CheckoutUpdateParams{
		SessionID:  "s_3ds",
		CheckoutID: "chk_3ds",
		Changes:    []string{"fulfillment"},
	})
	if resp, err := router.Dispatch(ctx, "https://merchant.example", updRaw); err != nil || resp.Error != nil {
		t.Fatalf("ec.checkout.update = (%+v, %v)", resp, err)
	}

	// ec.payment.instruments_change_request rejects raw PAN and succeeds for tokenized instrument.
	panInstRaw, _ := embedded.EncodeRequest(5, embedded.MethodPaymentInstrumentsChangeRequest, embedded.PaymentInstrumentsChangeParams{
		SessionID:  "s_3ds",
		CheckoutID: "chk_3ds",
		Instruments: []schema.PaymentInstrument{{
			ID:        "pi_bad",
			HandlerID: "card",
			Type:      "card",
			Token:     "4111111111111111",
		}},
	})
	if resp, err := router.Dispatch(ctx, "https://merchant.example", panInstRaw); !errors.Is(err, payment.ErrRawPANDetected) || resp.Error.Code != embedded.CodePaymentRejected {
		t.Fatalf("raw PAN instruments_change_request = (%+v, %v)", resp, err)
	}
	okInstRaw, _ := embedded.EncodeRequest(6, embedded.MethodPaymentInstrumentsChangeRequest, embedded.PaymentInstrumentsChangeParams{
		SessionID:            "s_3ds",
		CheckoutID:           "chk_3ds",
		SelectedInstrumentID: "pi_3ds",
	})
	if resp, err := router.Dispatch(ctx, "https://merchant.example", okInstRaw); err != nil || resp.Error != nil {
		t.Fatalf("ok instruments_change_request = (%+v, %v)", resp, err)
	}

	// ec.payment.credential_request with 3DS2 action succeeds.
	credRaw, _ := embedded.EncodeRequest(7, embedded.MethodPaymentCredentialRequest, embedded.PaymentCredentialRequestParams{
		SessionID:            "s_3ds",
		CheckoutID:           "chk_3ds",
		Amount:               &schema.Money{Amount: 1500, Currency: "USD"},
		Currency:             "USD",
		AuthenticationAction: &ddcAction,
	})
	credResp, err := router.Dispatch(ctx, "https://merchant.example", credRaw)
	if err != nil || credResp.Error != nil {
		t.Fatalf("3DS2 credential_request = (%+v, %v)", credResp, err)
	}

	// Fatal ec.error transitions state to StateError and blocks subsequent updates.
	fatalErrRaw, _ := embedded.EncodeRequest(8, embedded.MethodError, embedded.ErrorParams{
		SessionID: "s_3ds",
		Code:      "session_aborted",
		Message:   "Fatal failure for bob@example.com",
		Fatal:     true,
	})
	if _, err := router.Dispatch(ctx, "https://merchant.example", fatalErrRaw); err != nil {
		t.Fatalf("fatal ec.error: %v", err)
	}
	if router.State("s_3ds") != embedded.StateError {
		t.Fatalf("State = %q, want error", router.State("s_3ds"))
	}
	if _, err := router.Dispatch(ctx, "https://merchant.example", updRaw); !errors.Is(err, embedded.ErrInvalidLifecycleState) {
		t.Fatalf("update after fatal error err = %v, want ErrInvalidLifecycleState", err)
	}

	// Concurrent multi-session safety under -race (on a non-descriptor-pinned router).
	concRouter := embedded.NewHostRouter(embedded.Handlers{}, embedded.WithAllowedOrigins("https://merchant.example"))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			sid := "conc_" + string(rune('a'+i))
			r1, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{SessionID: sid, CheckoutID: sid})
			r2, _ := embedded.EncodeRequest(2, embedded.MethodStart, embedded.StartParams{SessionID: sid, CheckoutID: sid})
			if _, dErr := concRouter.Dispatch(ctx, "https://merchant.example", r1); dErr != nil {
				t.Errorf("concurrent ready(%s): %v", sid, dErr)
			}
			if _, dErr := concRouter.Dispatch(ctx, "https://merchant.example", r2); dErr != nil {
				t.Errorf("concurrent start(%s): %v", sid, dErr)
			}
		})
	}
	wg.Wait()
}

func TestMerchantBridgePrepareHandoffAndFrameAncestors(t *testing.T) {
	ctx := t.Context()
	bridge := embedded.NewMerchantBridge(
		nil,
		embedded.WithBridgeBaseContinueURL("https://shop.merchant.example/embedded/checkout?store=us"),
		embedded.WithBridgeAllowedOrigins("https://host.platform.example:443", "https://partner.example:8443"),
		embedded.WithBridgeECVersion(schema.SpecVersion),
		embedded.WithBridgeDelegate(embedded.DelegatePaymentCredential, embedded.DelegateBuyerAddress),
		embedded.WithBridgeDelegateConfig(map[string]any{"threeds": true}),
	)

	desc, handoffURL, err := bridge.PrepareHandoff(ctx, &schema.Checkout{
		ID:          "chk_bridge_1",
		Status:      "requires_escalation",
		ContinueURL: "https://shop.merchant.example/embedded/checkout?session=chk_bridge_1",
	})
	if err != nil {
		t.Fatalf("PrepareHandoff: %v", err)
	}
	if desc.SessionID != "chk_bridge_1" || desc.ECVersion != schema.SpecVersion {
		t.Fatalf("unexpected desc: %+v", desc)
	}
	parsed, err := embedded.ParseHandoffURL(handoffURL)
	if err != nil {
		t.Fatalf("ParseHandoffURL: %v", err)
	}
	if parsed.ContinueURL != "https://shop.merchant.example/embedded/checkout?session=chk_bridge_1" {
		t.Fatalf("parsed.ContinueURL = %q", parsed.ContinueURL)
	}
	csp, err := bridge.FrameAncestorsHeader()
	if err != nil {
		t.Fatalf("FrameAncestorsHeader: %v", err)
	}
	if csp != "frame-ancestors https://host.platform.example https://partner.example:8443" {
		t.Fatalf("CSP = %q", csp)
	}
}

type failingReader struct {
	err error
}

func (f failingReader) Read(_ []byte) (int, error) {
	return 0, f.err
}

func TestHostRouterHTTPHandlerReadErrorVsOversized(t *testing.T) {
	router := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithDecodeOptions(embedded.DecodeOptions{MaxBytes: 128}),
	)
	h := router.HTTPHandler()

	// Failing body reader -> HTTP 400 + CodeParseError + nosniff (not 413).
	req := httptest.NewRequest(http.MethodPost, "/ecp", io.NopCloser(failingReader{err: io.ErrUnexpectedEOF}))
	req.Header.Set("Origin", "https://merchant.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("body read error status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	resp, err := embedded.DecodeResponse(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("DecodeResponse(400): %v", err)
	}
	if resp.Error == nil || resp.Error.Code != embedded.CodeParseError {
		t.Fatalf("400 response error = %+v, want CodeParseError (%d)", resp.Error, embedded.CodeParseError)
	}

	// Oversized body -> HTTP 413 + CodeInvalidRequest + ErrPayloadTooLarge message + nosniff.
	big := bytes.Repeat([]byte("x"), 256)
	req = httptest.NewRequest(http.MethodPost, "/ecp", bytes.NewReader(big))
	req.Header.Set("Origin", "https://merchant.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	resp, err = embedded.DecodeResponse(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("DecodeResponse(413): %v", err)
	}
	if resp.Error == nil || resp.Error.Code != embedded.CodeInvalidRequest || !strings.Contains(resp.Error.Message, "maximum size") {
		t.Fatalf("413 response error = %+v, want CodeInvalidRequest with maximum size message", resp.Error)
	}
}

func TestHostRouterBoundedLRUSessionCacheAndTTL(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	router := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithClock(clock),
		embedded.WithMaxSessions(2),
		embedded.WithSessionTTL(10*time.Minute),
		embedded.WithAllowUnverifiedComplete(true),
	)

	sendReady := func(sid string) {
		t.Helper()
		raw, err := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{SessionID: sid, CheckoutID: sid})
		if err != nil {
			t.Fatalf("EncodeRequest(ready %s): %v", sid, err)
		}
		if _, err := router.Dispatch(ctx, "https://merchant.example", raw); err != nil {
			t.Fatalf("Dispatch(ready %s): %v", sid, err)
		}
	}

	// Fill cache to capacity (s1, s2).
	sendReady("s1")
	sendReady("s2")
	if router.State("s1") != embedded.StateReady || router.State("s2") != embedded.StateReady {
		t.Fatalf("unexpected initial states: s1=%q s2=%q", router.State("s1"), router.State("s2"))
	}

	// Touch s1 so s2 becomes the least recently used entry, then insert s3.
	if got := router.State("s1"); got != embedded.StateReady {
		t.Fatalf("State(s1) = %q, want ready", got)
	}
	sendReady("s3")
	if got := router.State("s2"); got != embedded.StateInit {
		t.Fatalf("evicted State(s2) = %q, want init", got)
	}
	if router.State("s1") != embedded.StateReady || router.State("s3") != embedded.StateReady {
		t.Fatalf("remaining states: s1=%q s3=%q, want both ready", router.State("s1"), router.State("s3"))
	}

	// Complete s1 and verify terminal state blocks immediate replays until TTL expires.
	compRaw, _ := embedded.EncodeRequest(2, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  "s1",
		CheckoutID: "s1",
		Status:     "completed",
	})
	if _, err := router.Dispatch(ctx, "https://merchant.example", compRaw); err != nil {
		t.Fatalf("Dispatch(complete s1): %v", err)
	}
	if got := router.State("s1"); got != embedded.StateCompleted {
		t.Fatalf("State(s1) = %q, want completed", got)
	}
	if _, err := router.Dispatch(ctx, "https://merchant.example", compRaw); !errors.Is(err, embedded.ErrInvalidLifecycleState) {
		t.Fatalf("immediate replay ec.complete err = %v, want ErrInvalidLifecycleState", err)
	}

	// Advance clock just before TTL: entries are still active/terminal.
	now = now.Add(9*time.Minute + 59*time.Second)
	if got := router.State("s1"); got != embedded.StateCompleted {
		t.Fatalf("before-TTL State(s1) = %q, want completed", got)
	}
	if got := router.State("s3"); got != embedded.StateReady {
		t.Fatalf("before-TTL State(s3) = %q, want ready", got)
	}

	// Advance clock past TTL: both State and checkLifecycle treat expired entries as StateInit.
	now = now.Add(2 * time.Second)
	startS3Raw, _ := embedded.EncodeRequest(3, embedded.MethodStart, embedded.StartParams{SessionID: "s3", CheckoutID: "s3"})
	if _, err := router.Dispatch(ctx, "https://merchant.example", startS3Raw); !errors.Is(err, embedded.ErrInvalidLifecycleState) {
		t.Fatalf("ec.start on expired session err = %v, want ErrInvalidLifecycleState", err)
	}
	if got := router.State("s1"); got != embedded.StateInit {
		t.Fatalf("expired State(s1) = %q, want init", got)
	}
	if got := router.State("s3"); got != embedded.StateInit {
		t.Fatalf("expired State(s3) = %q, want init", got)
	}
	// Expired terminal session can now start a fresh lifecycle via ec.ready.
	sendReady("s1")
	if got := router.State("s1"); got != embedded.StateReady {
		t.Fatalf("re-initialized State(s1) = %q, want ready", got)
	}
}

func TestHostRouterFailClosedUnverifiedComplete(t *testing.T) {
	ctx := t.Context()

	readyRaw, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{SessionID: "s_plain", CheckoutID: "chk_plain"})
	startRaw, _ := embedded.EncodeRequest(2, embedded.MethodStart, embedded.StartParams{SessionID: "s_plain", CheckoutID: "chk_plain"})
	compRaw, _ := embedded.EncodeRequest(3, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  "s_plain",
		CheckoutID: "chk_plain",
		Status:     "completed",
		OrderID:    "ord_plain",
	})

	// 1. Default non-AP2 router without CompletionVerifier rejects ec.complete and preserves state.
	onCompleteCalled := false
	strictRouter := embedded.NewHostRouter(
		embedded.Handlers{
			OnComplete: func(_ context.Context, p embedded.CompleteParams) (*embedded.CompleteResult, error) {
				onCompleteCalled = true
				return &embedded.CompleteResult{CheckoutID: p.CheckoutID, Status: "completed"}, nil
			},
		},
		embedded.WithAllowedOrigins("https://merchant.example"),
	)
	if _, err := strictRouter.Dispatch(ctx, "https://merchant.example", readyRaw); err != nil {
		t.Fatalf("strict ec.ready: %v", err)
	}
	if _, err := strictRouter.Dispatch(ctx, "https://merchant.example", startRaw); err != nil {
		t.Fatalf("strict ec.start: %v", err)
	}
	resp, err := strictRouter.Dispatch(ctx, "https://merchant.example", compRaw)
	if !errors.Is(err, embedded.ErrCompletionNotVerified) || resp == nil || resp.Error == nil || resp.Error.Code != embedded.CodeInvalidState {
		t.Fatalf("strict non-AP2 ec.complete = (%+v, %v), want ErrCompletionNotVerified / CodeInvalidState", resp, err)
	}
	if onCompleteCalled {
		t.Fatal("OnComplete must not be called when unverified completion is rejected")
	}
	if got := strictRouter.State("s_plain"); got != embedded.StateStarted {
		t.Fatalf("State after rejected ec.complete = %q, want started", got)
	}

	// 2. WithAllowUnverifiedComplete(true) permits non-AP2 ec.complete.
	optInRouter := embedded.NewHostRouter(
		embedded.Handlers{
			OnComplete: func(_ context.Context, p embedded.CompleteParams) (*embedded.CompleteResult, error) {
				onCompleteCalled = true
				return &embedded.CompleteResult{CheckoutID: p.CheckoutID, SessionID: p.SessionID, Status: p.Status, OrderID: p.OrderID}, nil
			},
		},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithAllowUnverifiedComplete(true),
	)
	if _, err := optInRouter.Dispatch(ctx, "https://merchant.example", readyRaw); err != nil {
		t.Fatalf("opt-in ec.ready: %v", err)
	}
	if _, err := optInRouter.Dispatch(ctx, "https://merchant.example", startRaw); err != nil {
		t.Fatalf("opt-in ec.start: %v", err)
	}
	optInResp, err := optInRouter.Dispatch(ctx, "https://merchant.example", compRaw)
	if err != nil || optInResp == nil || optInResp.Error != nil {
		t.Fatalf("opt-in non-AP2 ec.complete = (%+v, %v)", optInResp, err)
	}
	if !onCompleteCalled {
		t.Fatal("expected OnComplete to be called with WithAllowUnverifiedComplete(true)")
	}
	var compRes embedded.CompleteResult
	if err := json.Unmarshal(optInResp.Result, &compRes); err != nil {
		t.Fatalf("Unmarshal CompleteResult: %v", err)
	}
	if compRes.Verified {
		t.Fatalf("expected Verified=false for unverified opt-in completion: %+v", compRes)
	}
	if got := optInRouter.State("s_plain"); got != embedded.StateCompleted {
		t.Fatalf("State after opt-in ec.complete = %q, want completed", got)
	}

	// 3. WithAllowUnverifiedComplete(true) MUST NOT bypass AP2 lock enforcement (static or store-backed).
	ap2StaticRouter := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithAP2Locked(true),
		embedded.WithAllowUnverifiedComplete(true),
	)
	if _, err := ap2StaticRouter.Dispatch(ctx, "https://merchant.example", readyRaw); err != nil {
		t.Fatalf("ap2 static ec.ready: %v", err)
	}
	ap2Resp, err := ap2StaticRouter.Dispatch(ctx, "https://merchant.example", compRaw)
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) || ap2Resp == nil || ap2Resp.Error == nil || ap2Resp.Error.Code != embedded.CodeAP2LockViolation {
		t.Fatalf("ap2 static ec.complete with opt-in = (%+v, %v), want ErrAP2SessionLockViolation / CodeAP2LockViolation", ap2Resp, err)
	}
	if got := ap2StaticRouter.State("s_plain"); got != embedded.StateReady {
		t.Fatalf("ap2 static State = %q, want ready", got)
	}

	store := transport.NewMemoryCheckoutSessionStore(16, time.Hour, time.Now)
	if err := store.UpsertAndLock(ctx, transport.SessionKey{MerchantID: "https://merchant.example", CheckoutID: "chk_plain"}, transport.CheckoutSessionRecord{
		AP2Locked: true,
	}); err != nil {
		t.Fatalf("UpsertAndLock: %v", err)
	}
	ap2StoreRouter := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithCheckoutSessionStore(store, "https://merchant.example"),
		embedded.WithAllowUnverifiedComplete(true),
	)
	if _, err := ap2StoreRouter.Dispatch(ctx, "https://merchant.example", readyRaw); err != nil {
		t.Fatalf("ap2 store ec.ready: %v", err)
	}
	ap2StoreResp, err := ap2StoreRouter.Dispatch(ctx, "https://merchant.example", compRaw)
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) || ap2StoreResp == nil || ap2StoreResp.Error == nil || ap2StoreResp.Error.Code != embedded.CodeAP2LockViolation {
		t.Fatalf("ap2 store ec.complete with opt-in = (%+v, %v), want ErrAP2SessionLockViolation / CodeAP2LockViolation", ap2StoreResp, err)
	}
	if got := ap2StoreRouter.State("s_plain"); got != embedded.StateReady {
		t.Fatalf("ap2 store State = %q, want ready", got)
	}
}

func TestEmbedded20260825FulfillmentChangeAuthWindowAndCartEvents(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	if !embedded.IsMethodDelegated(embedded.MethodFulfillmentAddressChangeRequest, []string{embedded.DelegateFulfillmentAddressChange}) {
		t.Fatal("expected fulfillment.address_change to authorize ec.fulfillment.address_change_request")
	}

	var gotFulChange, gotAuth, gotWindow, gotCart bool
	router := embedded.NewHostRouter(
		embedded.Handlers{
			OnAuth: func(_ context.Context, p embedded.AuthParams) (*embedded.AuthResult, error) {
				gotAuth = p.Type == "oauth"
				return &embedded.AuthResult{Credential: "tok_123", Accepted: true}, nil
			},
			OnFulfillmentChange: func(_ context.Context, p embedded.CheckoutChangeParams) error {
				gotFulChange = p.Checkout != nil && p.Checkout.ID == "chk_ec_1"
				return nil
			},
			OnWindowOpenRequest: func(_ context.Context, p embedded.WindowOpenRequestParams) (*embedded.WindowOpenResult, error) {
				gotWindow = p.URL == "https://merchant.example/3ds"
				return &embedded.WindowOpenResult{Opened: true}, nil
			},
			OnCartEvent: func(_ context.Context, method string, _ embedded.CartChangeParams) error {
				gotCart = method == embedded.MethodCartReady
				return nil
			},
		},
		embedded.WithAllowedOrigins("https://merchant.example"),
		embedded.WithDelegatedCapabilities(embedded.DelegateFulfillmentAddressChange),
	)

	ready := []byte(`{"jsonrpc":"2.0","id":1,"method":"ec.ready","params":{"session_id":"s1","checkout_id":"chk_ec_1"}}`)
	if _, err := router.Dispatch(ctx, "https://merchant.example", ready); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}
	authReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"ec.auth","params":{"session_id":"s1","checkout_id":"chk_ec_1","type":"oauth"}}`)
	if _, err := router.Dispatch(ctx, "https://merchant.example", authReq); err != nil {
		t.Fatalf("ec.auth: %v", err)
	}
	fulChange := []byte(`{"jsonrpc":"2.0","id":3,"method":"ec.fulfillment.change","params":{"session_id":"s1","checkout":{"id":"chk_ec_1","status":"incomplete","currency":"USD","line_items":[],"totals":[]}}}`)
	if _, err := router.Dispatch(ctx, "https://merchant.example", fulChange); err != nil {
		t.Fatalf("ec.fulfillment.change: %v", err)
	}
	winReq := []byte(`{"jsonrpc":"2.0","id":4,"method":"ec.window.open_request","params":{"session_id":"s1","checkout_id":"chk_ec_1","url":"https://merchant.example/3ds"}}`)
	if _, err := router.Dispatch(ctx, "https://merchant.example", winReq); err != nil {
		t.Fatalf("ec.window.open_request: %v", err)
	}
	cartReady := []byte(`{"jsonrpc":"2.0","id":5,"method":"ep.cart.ready","params":{"cart_id":"cart_1"}}`)
	if _, err := router.Dispatch(ctx, "https://merchant.example", cartReady); err != nil {
		t.Fatalf("ep.cart.ready: %v", err)
	}
	if !gotAuth || !gotFulChange || !gotWindow || !gotCart {
		t.Fatalf("expected all callbacks invoked: auth=%v ful=%v win=%v cart=%v", gotAuth, gotFulChange, gotWindow, gotCart)
	}
}

type hookSessionStore struct {
	transport.CheckoutSessionStore
	getCalls atomic.Int64
	onGet    func(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error)
}

func (s *hookSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	s.getCalls.Add(1)
	if s.onGet != nil {
		return s.onGet(ctx, key)
	}
	return s.CheckoutSessionStore.Get(ctx, key)
}

type hookCheckoutFetcher struct {
	calls atomic.Int64
	onGet func(ctx context.Context, checkoutID string) (*schema.Checkout, error)
}

func (f *hookCheckoutFetcher) GetCheckout(ctx context.Context, checkoutID string) (*schema.Checkout, error) {
	f.calls.Add(1)
	return f.onGet(ctx, checkoutID)
}

func TestHostRouterVerifiedCompleteSingleParallelRPCs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	merchantID := "https://merchant.example"
	baseStore := transport.NewMemoryCheckoutSessionStore(16, time.Hour, time.Now)
	if err := baseStore.UpsertAndLock(ctx, transport.SessionKey{
		MerchantID: merchantID,
		CheckoutID: "chk_parallel_1",
	}, transport.CheckoutSessionRecord{
		AP2Locked:   true,
		TotalAmount: 2500,
		Currency:    "USD",
	}); err != nil {
		t.Fatalf("UpsertAndLock: %v", err)
	}

	storeEntered := make(chan struct{})
	fetchEntered := make(chan struct{})

	store := &hookSessionStore{
		CheckoutSessionStore: baseStore,
		onGet: func(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
			close(storeEntered)
			select {
			case <-fetchEntered:
			case <-ctx.Done():
				return transport.CheckoutSessionRecord{}, false, ctx.Err()
			case <-time.After(2 * time.Second):
				return transport.CheckoutSessionRecord{}, false, errors.New("timed out waiting for parallel GetCheckout")
			}
			return baseStore.Get(ctx, key)
		},
	}

	fetcher := &hookCheckoutFetcher{
		onGet: func(ctx context.Context, checkoutID string) (*schema.Checkout, error) {
			close(fetchEntered)
			select {
			case <-storeEntered:
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return nil, errors.New("timed out waiting for parallel SessionStore.Get")
			}
			return &schema.Checkout{
				ID:       checkoutID,
				Status:   "completed",
				OrderID:  "ord_parallel",
				Currency: "USD",
				Extensions: map[string]json.RawMessage{
					"ap2": json.RawMessage(`{"checkout_receipt":"cr.jws.sig","payment_receipt":"pr.jws.sig"}`),
				},
			}, nil
		},
	}

	router := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins(merchantID),
		embedded.WithCheckoutSessionStore(store, merchantID),
		embedded.WithCompletionVerifier(func(ctx context.Context, p embedded.CompleteParams) (*embedded.CompletionVerificationResult, error) {
			return embedded.VerifyEmbeddedCompletion(ctx, embedded.CompletionVerificationInput{
				Complete:        p,
				CheckoutFetcher: fetcher,
				SessionStore:    store,
				MerchantID:      merchantID,
			})
		}),
	)

	readyRaw, _ := embedded.EncodeRequest(1, embedded.MethodReady, embedded.ReadyParams{
		SessionID:  "chk_parallel_1",
		CheckoutID: "chk_parallel_1",
	})
	if _, err := router.Dispatch(ctx, merchantID, readyRaw); err != nil {
		t.Fatalf("ec.ready: %v", err)
	}

	compRaw, _ := embedded.EncodeRequest(2, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  "chk_parallel_1",
		CheckoutID: "chk_parallel_1",
		Status:     "completed",
		OrderID:    "ord_parallel",
	})
	resp, err := router.Dispatch(ctx, merchantID, compRaw)
	if err != nil || resp == nil || resp.Error != nil {
		t.Fatalf("verified ec.complete = (%+v, %v)", resp, err)
	}

	var compRes embedded.CompleteResult
	if err := json.Unmarshal(resp.Result, &compRes); err != nil {
		t.Fatalf("Unmarshal CompleteResult: %v", err)
	}
	if !compRes.Verified || compRes.OrderID != "ord_parallel" || compRes.Status != "completed" {
		t.Fatalf("unexpected CompleteResult: %+v", compRes)
	}
	if got := store.getCalls.Load(); got != 1 {
		t.Fatalf("SessionStore.Get calls = %d, want 1", got)
	}
	if got := fetcher.calls.Load(); got != 1 {
		t.Fatalf("CheckoutFetcher.GetCheckout calls = %d, want 1", got)
	}

	// Unverified AP2-locked router (no CompletionVerifier) still checks SessionStore.Get once and rejects with CodeAP2LockViolation.
	unverifiedStore := &hookSessionStore{CheckoutSessionStore: baseStore}
	unverifiedRouter := embedded.NewHostRouter(
		embedded.Handlers{},
		embedded.WithAllowedOrigins(merchantID),
		embedded.WithCheckoutSessionStore(unverifiedStore, merchantID),
		embedded.WithAllowUnverifiedComplete(true),
	)
	if _, err := unverifiedRouter.Dispatch(ctx, merchantID, readyRaw); err != nil {
		t.Fatalf("unverified ec.ready: %v", err)
	}
	unverifiedResp, err := unverifiedRouter.Dispatch(ctx, merchantID, compRaw)
	if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) || unverifiedResp == nil || unverifiedResp.Error == nil || unverifiedResp.Error.Code != embedded.CodeAP2LockViolation {
		t.Fatalf("unverified AP2-locked ec.complete = (%+v, %v), want ErrAP2SessionLockViolation / CodeAP2LockViolation", unverifiedResp, err)
	}
	if got := unverifiedStore.getCalls.Load(); got != 1 {
		t.Fatalf("unverified SessionStore.Get calls = %d, want 1", got)
	}
}

func TestVerifyEmbeddedCompletionConcurrencyCancellationAndPrecedence(t *testing.T) {
	t.Parallel()

	complete := embedded.CompleteParams{
		SessionID:  "sess_conc",
		CheckoutID: "chk_conc",
		Status:     "completed",
		OrderID:    "ord_conc",
	}

	t.Run("get_checkout_failure_cancels_session_store", func(t *testing.T) {
		t.Parallel()
		errFetch := errors.New("upstream checkout unavailable")
		storeEntered := make(chan struct{})
		var storeCanceled atomic.Bool

		store := &hookSessionStore{
			onGet: func(ctx context.Context, _ transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				close(storeEntered)
				<-ctx.Done()
				storeCanceled.Store(true)
				return transport.CheckoutSessionRecord{}, false, ctx.Err()
			},
		}
		fetcher := &hookCheckoutFetcher{
			onGet: func(ctx context.Context, _ string) (*schema.Checkout, error) {
				select {
				case <-storeEntered:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return nil, errFetch
			},
		}

		_, err := embedded.VerifyEmbeddedCompletion(t.Context(), embedded.CompletionVerificationInput{
			Complete:        complete,
			CheckoutFetcher: fetcher,
			SessionStore:    store,
			MerchantID:      "https://merchant.example",
		})
		if !errors.Is(err, errFetch) || !errors.Is(err, embedded.ErrCompletionNotVerified) {
			t.Fatalf("VerifyEmbeddedCompletion err = %v, want wrapped errFetch and ErrCompletionNotVerified", err)
		}
		if errors.Is(err, context.Canceled) {
			t.Fatalf("VerifyEmbeddedCompletion returned synthetic context.Canceled: %v", err)
		}
		if !storeCanceled.Load() {
			t.Fatal("expected SessionStore.Get context to be canceled when GetCheckout fails")
		}
	})

	t.Run("session_store_failure_cancels_get_checkout", func(t *testing.T) {
		t.Parallel()
		errStore := errors.New("session store outage")
		fetchEntered := make(chan struct{})
		var fetchCanceled atomic.Bool

		store := &hookSessionStore{
			onGet: func(ctx context.Context, _ transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				select {
				case <-fetchEntered:
				case <-ctx.Done():
					return transport.CheckoutSessionRecord{}, false, ctx.Err()
				}
				return transport.CheckoutSessionRecord{}, false, errStore
			},
		}
		fetcher := &hookCheckoutFetcher{
			onGet: func(ctx context.Context, _ string) (*schema.Checkout, error) {
				close(fetchEntered)
				<-ctx.Done()
				fetchCanceled.Store(true)
				return nil, ctx.Err()
			},
		}

		_, err := embedded.VerifyEmbeddedCompletion(t.Context(), embedded.CompletionVerificationInput{
			Complete:        complete,
			CheckoutFetcher: fetcher,
			SessionStore:    store,
			MerchantID:      "https://merchant.example",
		})
		if !errors.Is(err, errStore) {
			t.Fatalf("VerifyEmbeddedCompletion err = %v, want wrapped errStore", err)
		}
		if !fetchCanceled.Load() {
			t.Fatal("expected GetCheckout context to be canceled when SessionStore.Get fails")
		}
	})

	t.Run("both_fail_preserves_store_error_precedence", func(t *testing.T) {
		t.Parallel()
		errStore := errors.New("store failure")
		errFetch := errors.New("fetch failure")
		storeEntered := make(chan struct{})
		fetchEntered := make(chan struct{})

		store := &hookSessionStore{
			onGet: func(_ context.Context, _ transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				close(storeEntered)
				<-fetchEntered
				return transport.CheckoutSessionRecord{}, false, errStore
			},
		}
		fetcher := &hookCheckoutFetcher{
			onGet: func(_ context.Context, _ string) (*schema.Checkout, error) {
				close(fetchEntered)
				<-storeEntered
				return nil, errFetch
			},
		}

		_, err := embedded.VerifyEmbeddedCompletion(t.Context(), embedded.CompletionVerificationInput{
			Complete:        complete,
			CheckoutFetcher: fetcher,
			SessionStore:    store,
			MerchantID:      "https://merchant.example",
		})
		if !errors.Is(err, errStore) {
			t.Fatalf("VerifyEmbeddedCompletion err = %v, want storeErr precedence (%v)", err, errStore)
		}
	})

	t.Run("parent_context_canceled_preserves_store_error_precedence", func(t *testing.T) {
		t.Parallel()
		parentCtx, cancelParent := context.WithCancel(t.Context())
		errFetch := errors.New("fetch failure after parent cancel")
		storeEntered := make(chan struct{})
		fetchEntered := make(chan struct{})

		store := &hookSessionStore{
			onGet: func(ctx context.Context, _ transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
				close(storeEntered)
				<-ctx.Done()
				return transport.CheckoutSessionRecord{}, false, fmt.Errorf("store aborted: %w", ctx.Err())
			},
		}
		fetcher := &hookCheckoutFetcher{
			onGet: func(_ context.Context, _ string) (*schema.Checkout, error) {
				close(fetchEntered)
				<-storeEntered
				cancelParent()
				return nil, errFetch
			},
		}

		_, err := embedded.VerifyEmbeddedCompletion(parentCtx, embedded.CompletionVerificationInput{
			Complete:        complete,
			CheckoutFetcher: fetcher,
			SessionStore:    store,
			MerchantID:      "https://merchant.example",
		})
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "reading checkout session store") {
			t.Fatalf("VerifyEmbeddedCompletion err = %v, want storeErr when parent context is canceled", err)
		}
	})

	t.Run("nil_session_store_fetches_directly", func(t *testing.T) {
		t.Parallel()
		fetcher := &hookCheckoutFetcher{
			onGet: func(_ context.Context, checkoutID string) (*schema.Checkout, error) {
				return &schema.Checkout{
					ID:       checkoutID,
					Status:   "completed",
					OrderID:  "ord_conc",
					Currency: "USD",
				}, nil
			},
		}

		res, err := embedded.VerifyEmbeddedCompletion(t.Context(), embedded.CompletionVerificationInput{
			Complete:        complete,
			CheckoutFetcher: fetcher,
		})
		if err != nil {
			t.Fatalf("VerifyEmbeddedCompletion(nil store): %v", err)
		}
		if !res.Verified || res.OrderID != "ord_conc" || res.AP2Locked {
			t.Fatalf("unexpected result: %+v", res)
		}
		if got := fetcher.calls.Load(); got != 1 {
			t.Fatalf("CheckoutFetcher.GetCheckout calls = %d, want 1", got)
		}
	})
}
