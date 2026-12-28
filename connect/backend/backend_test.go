package backend_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"

	ucpconnect "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/backend"
	ucprpcv1 "github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

type stubCatalog struct {
	mu      sync.Mutex
	lastReq string
}

func (s *stubCatalog) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	s.mu.Lock()
	s.lastReq = transport.RequestIDFromContext(ctx)
	s.mu.Unlock()
	return &schema.CatalogSearchResponse{
		Items: []schema.CatalogItem{
			{ID: "prod_1", Title: "Widget " + req.Query},
		},
	}, nil
}

func (s *stubCatalog) LookupCatalog(_ context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	items := make([]schema.CatalogLookupEntry, 0, len(req.IDs))
	for _, id := range req.IDs {
		items = append(items, schema.CatalogLookupEntry{
			Product: &schema.CatalogItem{ID: id, Title: "Item " + id},
			Inputs:  []string{id},
		})
	}
	return &schema.CatalogLookupResponse{Items: items}, nil
}

func (s *stubCatalog) GetProduct(_ context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	return &schema.CatalogItem{ID: req.ID, Title: "Product " + req.ID}, nil
}

func (s *stubCatalog) LookupCatalogItem(_ context.Context, id string) (*schema.CatalogItem, error) {
	return &schema.CatalogItem{ID: id, Title: "Legacy " + id}, nil
}

type stubCheckout struct {
	mu         sync.Mutex
	lastReqID  string
	lastVer    string
	lastSessID string
	decline    *schema.RecoverableError
	failErr    error
}

func (s *stubCheckout) record(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastReqID = transport.RequestIDFromContext(ctx)
	if call, ok := transport.CallFromContext(ctx); ok && call != nil {
		if call.Session != nil {
			s.lastVer = call.Session.Version
		}
		if call.UCPMeta != nil {
			s.lastSessID = call.UCPMeta.SessionID
		}
	}
}

func (s *stubCheckout) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	s.record(ctx)
	if s.failErr != nil {
		return nil, s.failErr
	}
	return &schema.Checkout{
		ID:       "chk_1",
		Status:   "incomplete",
		Currency: req.Currency,
		Totals:   []schema.Total{{Type: "total", Amount: 9007199254740993}},
	}, nil
}

func (s *stubCheckout) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	s.record(ctx)
	if s.failErr != nil {
		return nil, s.failErr
	}
	return &schema.Checkout{
		ID:       id,
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 2500}},
	}, nil
}

func (s *stubCheckout) UpdateCheckout(ctx context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	s.record(ctx)
	return &schema.Checkout{
		ID:       id,
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 3000}},
	}, nil
}

func (s *stubCheckout) CompleteCheckout(ctx context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	s.record(ctx)
	if s.decline != nil {
		return nil, transport.NewRecoverableError(s.decline)
	}
	return &schema.Checkout{
		ID:       id,
		Status:   "completed",
		Currency: "USD",
		OrderID:  "ord_1",
		Totals:   []schema.Total{{Type: "total", Amount: 3000}},
	}, nil
}

func (s *stubCheckout) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	s.record(ctx)
	return &schema.Checkout{
		ID:       id,
		Status:   "canceled",
		Currency: "USD",
		Totals:   []schema.Total{{Type: "total", Amount: 0}},
	}, nil
}

func startH2CServer(t *testing.T, pattern string, handler http.Handler) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(pattern, handler)
	srv := httptest.NewUnstartedServer(mux)
	ucpconnect.ConfigureH2CServer(srv.Config)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

type traceCtxKey struct{}

type traceSpyHook struct {
	telemetry.NopHook
	mu       sync.Mutex
	injected []string
	received []string
}

func (h *traceSpyHook) InjectHTTP(ctx context.Context, hdr http.Header) {
	tp, _ := ctx.Value(traceCtxKey{}).(string)
	if tp != "" {
		hdr.Set("traceparent", tp)
		h.mu.Lock()
		h.injected = append(h.injected, tp)
		h.mu.Unlock()
	}
}

func (h *traceSpyHook) ExtractHTTP(ctx context.Context, hdr http.Header) context.Context {
	tp := hdr.Get("traceparent")
	if tp != "" {
		h.mu.Lock()
		h.received = append(h.received, tp)
		h.mu.Unlock()
		return context.WithValue(ctx, traceCtxKey{}, tp)
	}
	return ctx
}

func (h *traceSpyHook) ExtractMeta(ctx context.Context, _ map[string]any) context.Context {
	return ctx
}

func (h *traceSpyHook) InjectMeta(context.Context, map[string]any) {}

var _ telemetry.PropagationHook = (*traceSpyHook)(nil)

func TestSplitMicroserviceFanOutOverGRPC(t *testing.T) {
	t.Parallel()

	catSvc := &stubCatalog{}
	chkSvc := &stubCheckout{}

	catPat, catHandler := backend.NewServer(transport.Handlers{
		Catalog:       catSvc,
		CatalogLookup: catSvc,
	})
	catSrv := startH2CServer(t, catPat, catHandler)

	chkPat, chkHandler := backend.NewServer(transport.Handlers{
		Checkout: chkSvc,
	})
	chkSrv := startH2CServer(t, chkPat, chkHandler)

	handlers, err := backend.NewHandlers(backend.HandlersConfig{
		CatalogEndpoint:  catSrv.URL,
		CheckoutEndpoint: chkSrv.URL,
		ClientOptions: []backend.ClientOption{
			backend.WithProtocol(ucpconnect.ProtocolGRPC),
			backend.WithH2C(true),
			backend.WithAllowInsecureLoopback(true),
		},
	})
	if err != nil {
		t.Fatalf("NewHandlers: %v", err)
	}
	if handlers.Cart != nil || handlers.Order != nil || handlers.Location != nil || handlers.Ask != nil {
		t.Fatalf("expected unconfigured capabilities to remain nil")
	}

	gw := rest.NewHandlerFromHandlers(
		handlers,
		rest.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	gwSrv := httptest.NewServer(gw)
	t.Cleanup(gwSrv.Close)

	// 1. Catalog search routes to server A.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gwSrv.URL+"/catalog/search", bytes.NewReader([]byte(`{"query":"sprocket"}`)))
	if err != nil {
		t.Fatalf("NewRequest catalog: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(transport.HeaderRequestID, "req-cat-1")

	resp, err := gwSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("catalog search: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("catalog search status = %d, body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "Widget sprocket") {
		t.Fatalf("unexpected catalog search body: %s", body)
	}
	catSvc.mu.Lock()
	gotCatReqID := catSvc.lastReq
	catSvc.mu.Unlock()
	if gotCatReqID != "req-cat-1" {
		t.Fatalf("catalog backend Request-Id = %q, want req-cat-1", gotCatReqID)
	}

	// 2. Checkout create routes to server B and preserves int64 totals.
	chkReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gwSrv.URL+"/checkout-sessions", bytes.NewReader([]byte(`{"currency":"USD","line_items":[{"id":"li_1","item":{"id":"prod_1","title":"Widget"},"quantity":1}]}`)))
	if err != nil {
		t.Fatalf("NewRequest checkout: %v", err)
	}
	chkReq.Header.Set("Content-Type", "application/json")
	chkReq.Header.Set(transport.HeaderRequestID, "req-chk-1")

	chkResp, err := gwSrv.Client().Do(chkReq)
	if err != nil {
		t.Fatalf("create checkout: %v", err)
	}
	chkBody, _ := io.ReadAll(chkResp.Body)
	_ = chkResp.Body.Close()
	if chkResp.StatusCode != http.StatusCreated {
		t.Fatalf("create checkout status = %d, body = %s", chkResp.StatusCode, chkBody)
	}
	if !strings.Contains(string(chkBody), "9007199254740993") {
		t.Fatalf("expected int64 precision preserved in checkout body: %s", chkBody)
	}
	chkSvc.mu.Lock()
	gotChkReqID := chkSvc.lastReqID
	chkSvc.mu.Unlock()
	if gotChkReqID != "req-chk-1" {
		t.Fatalf("checkout backend Request-Id = %q, want req-chk-1", gotChkReqID)
	}

	// 3. Direct CheckoutService preserves WireJSON.
	chkDirect, err := handlers.Checkout.GetCheckout(t.Context(), "chk_wire")
	if err != nil {
		t.Fatalf("GetCheckout: %v", err)
	}
	if len(chkDirect.WireJSON()) == 0 || !strings.Contains(string(chkDirect.WireJSON()), `"id":"chk_wire"`) {
		t.Fatalf("expected WireJSON preserved on returned Checkout, got %q", string(chkDirect.WireJSON()))
	}

	// 4. Unconfigured Cart capability is omitted from REST gateway routes.
	cartReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, gwSrv.URL+"/carts/cart_1", nil)
	if err != nil {
		t.Fatalf("NewRequest cart: %v", err)
	}
	cartResp, err := gwSrv.Client().Do(cartReq)
	if err != nil {
		t.Fatalf("get cart: %v", err)
	}
	_ = cartResp.Body.Close()
	if cartResp.StatusCode != http.StatusNotFound && cartResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 404/405 for unmounted cart route, got %d", cartResp.StatusCode)
	}
}

func TestEnvelopeHandlerPreservesRawJSONAndAP2(t *testing.T) {
	t.Parallel()

	rawResp := json.RawMessage(`{"id":"chk_ap2","status":"completed","currency":"USD","custom_merchant_ext":{"sku":"X-99","amount":9007199254740993},"ap2":{"merchant_authorization":"eyJhbGciOiJFUzI1NiJ9..sig_exact_bytes"}}`)
	var seenRawReq []byte
	var seenVer, seenSess, seenIdem string

	invokeHandler := connect.NewUnaryHandler(
		"/ucp.rpc.v1.UCPService/Invoke",
		func(_ context.Context, req *connect.Request[ucprpcv1.OperationRequest]) (*connect.Response[ucprpcv1.OperationResponse], error) {
			seenRawReq = append([]byte(nil), req.Msg.GetRawJson()...)
			seenVer = req.Header().Get(backend.HeaderNegotiatedVersion)
			seenSess = req.Header().Get(backend.HeaderSessionID)
			seenIdem = req.Msg.GetIdempotencyKey()
			return connect.NewResponse(&ucprpcv1.OperationResponse{
				StatusCode: http.StatusOK,
				RawJson:    rawResp,
				Headers:    map[string]string{"X-Merchant-Tag": "alpha"},
			}), nil
		},
	)
	srv := startH2CServer(t, "/ucp.rpc.v1.UCPService/Invoke", invokeHandler)

	envHandler, err := backend.NewEnvelopeHandler(
		srv.URL,
		backend.WithProtocol(ucpconnect.ProtocolGRPC),
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewEnvelopeHandler: %v", err)
	}

	rawReq := json.RawMessage(`{ "custom_key": "exact",  "amount": 9007199254740993 }`)
	hdrs := http.Header{}
	hdrs.Set(backend.HeaderSessionID, "sess_abc")
	hdrs.Set(backend.HeaderNegotiatedVersion, "2026-08-25")

	res, err := envHandler.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:   transport.OpCompleteCheckout,
		ResourceID:  "chk_ap2",
		SpecVersion: "2026-08-25",
		RawRequest:  rawReq,
		Meta: transport.RequestMeta{
			Operation:      transport.OpCompleteCheckout,
			ResourceID:     "chk_ap2",
			IdempotencyKey: "idem-42",
			Headers:        hdrs,
		},
	})
	if err != nil {
		t.Fatalf("HandleEnvelope: %v", err)
	}
	if !bytes.Equal(seenRawReq, rawReq) {
		t.Fatalf("raw request altered: got %q, want %q", seenRawReq, rawReq)
	}
	if !bytes.Equal(res.RawBody, rawResp) {
		t.Fatalf("raw response altered: got %q, want %q", res.RawBody, rawResp)
	}
	if seenVer != "2026-08-25" || seenSess != "sess_abc" || seenIdem != "idem-42" {
		t.Fatalf("unexpected context metadata: ver=%q sess=%q idem=%q", seenVer, seenSess, seenIdem)
	}
	if res.Headers.Get("X-Merchant-Tag") != "alpha" {
		t.Fatalf("expected custom response header, got %+v", res.Headers)
	}
}

func TestRecoverableDeclinePassthrough(t *testing.T) {
	t.Parallel()

	chkSvc := &stubCheckout{
		decline: &schema.RecoverableError{
			Code:        "requires_3ds",
			Severity:    "requires_buyer_input",
			Message:     "Challenge needed for alice@example.com",
			Retryable:   true,
			ContinueURL: "https://merchant.example/challenge",
		},
	}
	pat, h := backend.NewServer(transport.Handlers{Checkout: chkSvc})
	srv := startH2CServer(t, pat, h)

	// 1. Typed CheckoutService returns PII-scrubbed *transport.RecoverableError.
	chkClient, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService: %v", err)
	}
	_, err = chkClient.CompleteCheckout(t.Context(), "chk_1", &schema.CompleteCheckoutRequest{})
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) {
		t.Fatalf("expected *transport.RecoverableError, got %v", err)
	}
	if recErr.Code != "requires_3ds" || !recErr.Retryable || recErr.ContinueURL != "https://merchant.example/challenge" {
		t.Fatalf("unexpected recoverable error: %+v", recErr)
	}
	if strings.Contains(recErr.Message, "alice@example.com") {
		t.Fatalf("expected buyer PII redacted from recoverable message, got %q", recErr.Message)
	}

	// 2. EnvelopeHandler returns Recoverable on OK RawCallResult.
	envHandler, err := backend.NewEnvelopeHandler(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewEnvelopeHandler: %v", err)
	}
	rawRes, err := envHandler.HandleEnvelope(t.Context(), &transport.OperationEnvelope{
		Operation:  transport.OpCompleteCheckout,
		ResourceID: "chk_1",
		RawRequest: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("HandleEnvelope recoverable: %v", err)
	}
	if rawRes.StatusCode != http.StatusOK || rawRes.Recoverable == nil {
		t.Fatalf("expected OK RawCallResult with Recoverable, got %+v", rawRes)
	}
	if rawRes.Recoverable.Code != "requires_3ds" || strings.Contains(rawRes.Recoverable.Message, "alice@example.com") {
		t.Fatalf("unexpected raw recoverable decline: %+v", rawRes.Recoverable)
	}
}

func TestTracePropagationGatewayToBackend(t *testing.T) {
	t.Parallel()

	const wantTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	srvHook := &traceSpyHook{}
	cliHook := &traceSpyHook{}

	pat, h := backend.NewServer(
		transport.Handlers{Checkout: &stubCheckout{}},
		backend.WithServerTelemetryHook(srvHook),
	)
	srv := startH2CServer(t, pat, h)

	ctxWithTrace := context.WithValue(t.Context(), traceCtxKey{}, wantTP)

	// 1. Typed client propagation.
	chkClient, err := backend.NewCheckoutService(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
		backend.WithTelemetryHook(cliHook),
	)
	if err != nil {
		t.Fatalf("NewCheckoutService: %v", err)
	}
	if _, err := chkClient.GetCheckout(ctxWithTrace, "chk_trace_1"); err != nil {
		t.Fatalf("GetCheckout: %v", err)
	}

	// 2. EnvelopeHandler propagation.
	envHandler, err := backend.NewEnvelopeHandler(
		srv.URL,
		backend.WithH2C(true),
		backend.WithAllowInsecureLoopback(true),
		backend.WithTelemetryHook(cliHook),
	)
	if err != nil {
		t.Fatalf("NewEnvelopeHandler: %v", err)
	}
	if _, err := envHandler.HandleEnvelope(ctxWithTrace, &transport.OperationEnvelope{
		Operation:  transport.OpGetCheckout,
		ResourceID: "chk_trace_2",
	}); err != nil {
		t.Fatalf("HandleEnvelope: %v", err)
	}

	srvHook.mu.Lock()
	received := append([]string(nil), srvHook.received...)
	srvHook.mu.Unlock()
	if len(received) < 2 {
		t.Fatalf("expected backend to receive traceparent for both calls, got %v", received)
	}
	for _, got := range received {
		if got != wantTP {
			t.Fatalf("backend traceparent = %q, want %q", got, wantTP)
		}
	}
}

func TestNewHandlersDefaultsAndBasePath(t *testing.T) {
	t.Parallel()

	if _, err := backend.NewHandlers(backend.HandlersConfig{}); err == nil {
		t.Fatalf("expected error for empty HandlersConfig")
	}

	pat, h := backend.NewServer(
		transport.Handlers{Location: &stubLocation{}, Order: &stubOrder{}},
		backend.WithBasePath("/internal"),
	)
	if pat != "/internal/ucp.rpc.v1.UCPService/" {
		t.Fatalf("unexpected base-path pattern: %q", pat)
	}
	srv := startH2CServer(t, pat, h)

	handlers, err := backend.NewHandlers(backend.HandlersConfig{
		DefaultEndpoint: srv.URL + "/internal",
		ClientOptions: []backend.ClientOption{
			backend.WithH2C(true),
			backend.WithAllowInsecureLoopback(true),
		},
	})
	if err != nil {
		t.Fatalf("NewHandlers with DefaultEndpoint: %v", err)
	}
	loc, err := handlers.Location.LookupLocation(t.Context(), "loc_1")
	if err != nil || loc.ID != "loc_1" {
		t.Fatalf("LookupLocation: loc=%+v err=%v", loc, err)
	}
	ord, err := handlers.Order.GetOrder(t.Context(), "ord_1")
	if err != nil || ord.ID != "ord_1" {
		t.Fatalf("GetOrder: ord=%+v err=%v", ord, err)
	}
}

type stubLocation struct{}

func (stubLocation) SearchLocations(_ context.Context, _ *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{}, nil
}

func (stubLocation) LookupLocation(_ context.Context, id string) (*schema.Location, error) {
	return &schema.Location{ID: id}, nil
}

func (stubLocation) LookupLocations(_ context.Context, _ *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	return &schema.LocationLookupResponse{}, nil
}

type stubOrder struct{}

func (stubOrder) GetOrder(_ context.Context, id string) (*schema.Order, error) {
	return &schema.Order{ID: id}, nil
}

func (stubOrder) UpdateOrder(_ context.Context, _ string, req *schema.Order) (*schema.Order, error) {
	return req, nil
}

func (stubOrder) CancelOrder(_ context.Context, id string) (*schema.Order, error) {
	return &schema.Order{ID: id}, nil
}
