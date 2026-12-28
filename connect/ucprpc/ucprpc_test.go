package ucprpc_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	connectucp "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/connect/ucprpc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type fakeMerchant struct {
	mu              sync.Mutex
	lastTransport   transport.TransportKind
	lastIdemKey     string
	lastLinkedSub   string
	items           []schema.CatalogItem
	locations       []schema.Location
	carts           map[string]*schema.Cart
	checkouts       map[string]*schema.Checkout
	orders          map[string]*schema.Order
	declineCheckout bool
	declineURL      string
	declineMsg      string
}

func newFakeMerchant() *fakeMerchant {
	return &fakeMerchant{
		items: []schema.CatalogItem{
			{ID: "item_1", Title: "Widget One", Price: schema.Money{Amount: 1000, Currency: "USD"}},
			{ID: "item_2", Title: "Widget Two", Price: schema.Money{Amount: 2000, Currency: "USD"}},
			{ID: "item_3", Title: "Widget Three", Price: schema.Money{Amount: 3000, Currency: "USD"}},
		},
		locations: []schema.Location{
			{ID: "loc_1", Name: "Downtown"},
			{ID: "loc_2", Name: "Airport"},
		},
		carts:     make(map[string]*schema.Cart),
		checkouts: make(map[string]*schema.Checkout),
		orders:    make(map[string]*schema.Order),
	}
}

func (m *fakeMerchant) recordCall(ctx context.Context) {
	if call, ok := transport.CallFromContext(ctx); ok {
		m.mu.Lock()
		m.lastTransport = call.Transport
		if call.IdempotencyKey != "" {
			m.lastIdemKey = call.IdempotencyKey
		}
		if call.Identity != nil {
			m.lastLinkedSub = call.Identity.Subject
		}
		m.mu.Unlock()
	}
}

func (m *fakeMerchant) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	m.recordCall(ctx)
	pageSize := 2
	start := 0
	if req != nil && req.Cursor == "p2" {
		start = 2
	}
	end := min(start+pageSize, len(m.items))
	var next string
	if end < len(m.items) {
		next = "p2"
	}
	return &schema.CatalogSearchResponse{
		Items:      m.items[start:end],
		NextCursor: next,
		Total:      int64(len(m.items)),
	}, nil
}

func (m *fakeMerchant) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	m.recordCall(ctx)
	var out []schema.CatalogLookupEntry
	for _, id := range req.IDs {
		for i := range m.items {
			if m.items[i].ID == id {
				cp := m.items[i]
				out = append(out, schema.CatalogLookupEntry{Product: &cp, Inputs: []string{id}})
			}
		}
	}
	return &schema.CatalogLookupResponse{Items: out}, nil
}

func (m *fakeMerchant) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	m.recordCall(ctx)
	for i := range m.items {
		if m.items[i].ID == req.ID {
			cp := m.items[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *fakeMerchant) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	m.recordCall(ctx)
	for i := range m.items {
		if m.items[i].ID == id {
			cp := m.items[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *fakeMerchant) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	m.recordCall(ctx)
	start := 0
	if req != nil && req.Cursor == "lp2" {
		start = 1
	}
	end := min(start+1, len(m.locations))
	var next string
	if end < len(m.locations) {
		next = "lp2"
	}
	return &schema.LocationSearchResponse{
		Locations:  m.locations[start:end],
		NextCursor: next,
	}, nil
}

func (m *fakeMerchant) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	m.recordCall(ctx)
	for i := range m.locations {
		if m.locations[i].ID == id {
			cp := m.locations[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *fakeMerchant) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	m.recordCall(ctx)
	var out []schema.Location
	for _, id := range req.IDs {
		for _, loc := range m.locations {
			if loc.ID == id {
				out = append(out, loc)
			}
		}
	}
	return &schema.LocationLookupResponse{Locations: out}, nil
}

func (m *fakeMerchant) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	m.recordCall(ctx)
	return &schema.AskResponse{
		Answer: "Yes, we stock " + req.Query,
	}, nil
}

func (m *fakeMerchant) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	c := &schema.Cart{
		ID:       "cart_1",
		Currency: req.Currency,
	}
	m.carts[c.ID] = c
	return c, nil
}

func (m *fakeMerchant) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return c, nil
}

func (m *fakeMerchant) UpdateCart(ctx context.Context, id string, _ *schema.UpdateCartRequest) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.carts[id]; !ok {
		return nil, transport.ErrNotFound
	}
	c := &schema.Cart{
		ID:       id,
		Currency: "EUR",
	}
	m.carts[id] = c
	return c, nil
}

func (m *fakeMerchant) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	delete(m.carts, id)
	return c, nil
}

func (m *fakeMerchant) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	chk := &schema.Checkout{
		ID:       "chk_1",
		Status:   "incomplete",
		Currency: req.Currency,
		Totals: []schema.Total{
			{Type: "total", Amount: 9007199254740993},
		},
	}
	m.checkouts[chk.ID] = chk
	return chk, nil
}

func (m *fakeMerchant) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.checkouts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return chk, nil
}

func (m *fakeMerchant) UpdateCheckout(ctx context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.checkouts[id]; !ok {
		return nil, transport.ErrNotFound
	}
	chk := &schema.Checkout{
		ID:       id,
		Status:   "ready_for_complete",
		Currency: "USD",
		Totals: []schema.Total{
			{Type: "total", Amount: 9007199254740993},
		},
	}
	m.checkouts[id] = chk
	return chk, nil
}

func (m *fakeMerchant) CompleteCheckout(ctx context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.declineCheckout {
		msg := m.declineMsg
		if msg == "" {
			msg = "card declined"
		}
		return nil, transport.NewRecoverableError(&schema.RecoverableError{
			Code:        "requires_action",
			Severity:    "recoverable",
			Message:     msg,
			Path:        "payment.instruments[0]",
			Retryable:   true,
			ContinueURL: m.declineURL,
		})
	}
	chk := &schema.Checkout{
		ID:       id,
		Status:   "completed",
		Currency: "USD",
		Totals: []schema.Total{
			{Type: "total", Amount: 9007199254740993},
		},
	}
	m.checkouts[id] = chk
	m.orders["ord_1"] = &schema.Order{
		ID:         "ord_1",
		CheckoutID: id,
	}
	return chk, nil
}

func (m *fakeMerchant) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	chk := &schema.Checkout{
		ID:       id,
		Status:   "canceled",
		Currency: "USD",
	}
	m.checkouts[id] = chk
	return chk, nil
}

func (m *fakeMerchant) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	ord, ok := m.orders[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return ord, nil
}

func (m *fakeMerchant) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *req
	cp.ID = id
	m.orders[id] = &cp
	return &cp, nil
}

func (m *fakeMerchant) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	ord, ok := m.orders[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	delete(m.orders, id)
	return ord, nil
}

type recordingHook struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TransportEvent
}

func (h *recordingHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *recordingHook) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.events)
}

func startTestServer(t *testing.T, svc *fakeMerchant, opts ...ucprpc.ServerOption) *httptest.Server {
	t.Helper()
	handlers := transport.Handlers{
		Catalog:  svc,
		Location: svc,
		Ask:      svc,
		Cart:     svc,
		Checkout: svc,
		Order:    svc,
	}
	serverOpts := append([]ucprpc.ServerOption{
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	}, opts...)
	path, h := ucprpc.NewHandlerFromHandlers(handlers, serverOpts...)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewUnstartedServer(mux)
	connectucp.ConfigureH2CServer(srv.Config)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestFullLifecycleAcrossAllWireModes(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name     string
		protocol connectucp.ProtocolMode
		wantKind transport.TransportKind
	}{
		{"connect", connectucp.ProtocolConnect, ucprpc.TransportConnect},
		{"grpc_h2c", connectucp.ProtocolGRPC, ucprpc.TransportGRPC},
		{"grpc_web", connectucp.ProtocolGRPCWeb, ucprpc.TransportGRPC},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			svc := newFakeMerchant()
			srv := startTestServer(t, svc)
			hook := &recordingHook{}

			cli, err := ucprpc.NewClient(
				srv.URL,
				ucprpc.WithProtocol(mode.protocol),
				ucprpc.WithH2C(true),
				ucprpc.WithAllowInsecureLoopback(true),
				ucprpc.WithTelemetryHook(hook),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			// Catalog unary pagination & lookup & product.
			var gotItems []string
			for item, err := range cli.SearchCatalog(ctx, &schema.CatalogSearchRequest{Query: "widget"}) {
				if err != nil {
					t.Fatalf("SearchCatalog: %v", err)
				}
				gotItems = append(gotItems, item.ID)
			}
			if len(gotItems) != 3 {
				t.Fatalf("SearchCatalog items = %v, want 3 items", gotItems)
			}
			svc.mu.Lock()
			gotKind := svc.lastTransport
			svc.mu.Unlock()
			if gotKind != mode.wantKind {
				t.Fatalf("server saw transport %q, want %q", gotKind, mode.wantKind)
			}

			lookupCat, err := cli.LookupCatalog(ctx, &schema.CatalogLookupRequest{IDs: []string{"item_1", "item_3"}})
			if err != nil || len(lookupCat.Items) != 2 {
				t.Fatalf("LookupCatalog = %+v, err=%v", lookupCat, err)
			}
			prod, err := cli.GetProduct(ctx, &schema.GetProductRequest{ID: "item_2"})
			if err != nil || prod.ID != "item_2" {
				t.Fatalf("GetProduct = %+v, err=%v", prod, err)
			}
			single, err := cli.LookupCatalogItem(ctx, "item_1")
			if err != nil || single.ID != "item_1" {
				t.Fatalf("LookupCatalogItem = %+v, err=%v", single, err)
			}

			// Location unary pagination & lookup.
			var gotLocs []string
			for loc, err := range cli.SearchLocations(ctx, &schema.LocationSearchRequest{}) {
				if err != nil {
					t.Fatalf("SearchLocations: %v", err)
				}
				gotLocs = append(gotLocs, loc.ID)
			}
			if len(gotLocs) != 2 {
				t.Fatalf("SearchLocations = %v, want 2", gotLocs)
			}
			loc, err := cli.LookupLocation(ctx, "loc_1")
			if err != nil || loc.Name != "Downtown" {
				t.Fatalf("LookupLocation = %+v, err=%v", loc, err)
			}
			locs, err := cli.LookupLocations(ctx, &schema.LocationLookupRequest{IDs: []string{"loc_1", "loc_2"}})
			if err != nil || len(locs.Locations) != 2 {
				t.Fatalf("LookupLocations = %+v, err=%v", locs, err)
			}

			// Ask.
			ans, err := cli.Ask(ctx, &schema.AskRequest{Query: "widgets"})
			if err != nil || !strings.Contains(ans.Answer, "widgets") {
				t.Fatalf("Ask = %+v, err=%v", ans, err)
			}

			// Cart lifecycle with explicit idempotency key.
			idemCtx := transport.WithIdempotencyKey(ctx, "idem-cart-001")
			cart, err := cli.CreateCart(idemCtx, &schema.CreateCartRequest{
				Currency: "USD",
				LineItems: []schema.LineItemInput{
					{Item: schema.ItemRefInput{ID: "item_1"}, Quantity: 1},
				},
			})
			if err != nil || cart.ID != "cart_1" {
				t.Fatalf("CreateCart = %+v, err=%v", cart, err)
			}
			svc.mu.Lock()
			gotIdem := svc.lastIdemKey
			svc.mu.Unlock()
			if gotIdem != "idem-cart-001" {
				t.Fatalf("server idempotency key = %q, want idem-cart-001", gotIdem)
			}
			if _, err := cli.GetCart(ctx, cart.ID); err != nil {
				t.Fatalf("GetCart: %v", err)
			}
			if _, err := cli.UpdateCart(ctx, cart.ID, &schema.UpdateCartRequest{}); err != nil {
				t.Fatalf("UpdateCart: %v", err)
			}
			if _, err := cli.CancelCart(ctx, cart.ID); err != nil {
				t.Fatalf("CancelCart: %v", err)
			}

			// Checkout lifecycle preserving large int64 amount and wire JSON.
			chk, err := cli.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
			if err != nil {
				t.Fatalf("CreateCheckout: %v", err)
			}
			if len(chk.Totals) != 1 || chk.Totals[0].Amount != 9007199254740993 {
				t.Fatalf("large int64 amount corrupted: %+v", chk.Totals)
			}
			if len(chk.WireJSON()) == 0 || !bytes.Contains(chk.WireJSON(), []byte("9007199254740993")) {
				t.Fatalf("expected preserved WireJSON with exact int64 amount, got %q", string(chk.WireJSON()))
			}
			if _, err := cli.GetCheckout(ctx, chk.ID); err != nil {
				t.Fatalf("GetCheckout: %v", err)
			}
			if _, err := cli.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{}); err != nil {
				t.Fatalf("UpdateCheckout: %v", err)
			}
			if _, err := cli.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{}); err != nil {
				t.Fatalf("CompleteCheckout: %v", err)
			}
			if _, err := cli.CancelCheckout(ctx, chk.ID); err != nil {
				t.Fatalf("CancelCheckout: %v", err)
			}

			// Order lifecycle.
			ord, err := cli.GetOrder(ctx, "ord_1")
			if err != nil || ord.ID != "ord_1" {
				t.Fatalf("GetOrder = %+v, err=%v", ord, err)
			}
			if _, err := cli.UpdateOrder(ctx, "ord_1", &schema.Order{
				CheckoutID: "chk_1",
				Status:     "processing",
				Currency:   "USD",
				LineItems: []schema.OrderLineItem{
					{
						ID:       "li_1",
						Item:     schema.ItemRef{ID: "item_1", Title: "Widget One", Price: 9007199254740993},
						Quantity: schema.OrderLineItemQuantity{Total: 1},
						Totals:   []schema.Total{{Type: "total", Amount: 9007199254740993}},
					},
				},
				Totals: []schema.Total{{Type: "total", Amount: 9007199254740993}},
			}); err != nil {
				t.Fatalf("UpdateOrder: %v", err)
			}
			if _, err := cli.CancelOrder(ctx, "ord_1"); err != nil {
				t.Fatalf("CancelOrder: %v", err)
			}

			// Raw Invoke.
			rawRes, err := cli.Invoke(ctx, transport.OpGetCheckout, "chk_1", nil)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if rawRes.StatusCode != http.StatusOK || !bytes.Contains(rawRes.RawBody, []byte("chk_1")) {
				t.Fatalf("unexpected Invoke result: status=%d body=%s", rawRes.StatusCode, string(rawRes.RawBody))
			}

			if hook.count() == 0 {
				t.Fatalf("expected client telemetry events")
			}
		})
	}
}

func TestStreamingSearchAndWithUseStreaming(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := newFakeMerchant()
	srv := startTestServer(t, svc)

	cli, err := ucprpc.NewClient(
		srv.URL,
		ucprpc.WithProtocol(connectucp.ProtocolGRPC),
		ucprpc.WithH2C(true),
		ucprpc.WithAllowInsecureLoopback(true),
		ucprpc.WithUseStreaming(true),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var items []string
	for it, err := range cli.SearchCatalog(ctx, &schema.CatalogSearchRequest{Query: "widget"}) {
		if err != nil {
			t.Fatalf("SearchCatalog (streaming): %v", err)
		}
		items = append(items, it.ID)
	}
	if len(items) != 3 || items[0] != "item_1" || items[2] != "item_3" {
		t.Fatalf("SearchCatalog streamed items = %v", items)
	}

	var locs []string
	for l, err := range cli.SearchLocationsStream(ctx, &schema.LocationSearchRequest{}) {
		if err != nil {
			t.Fatalf("SearchLocationsStream: %v", err)
		}
		locs = append(locs, l.ID)
	}
	if len(locs) != 2 || locs[0] != "loc_1" || locs[1] != "loc_2" {
		t.Fatalf("SearchLocationsStream = %v", locs)
	}
}

func TestCapabilityGatingReturnsUnimplemented(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := newFakeMerchant()

	path, h := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{Catalog: svc},
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if _, err := cli.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"}); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("CreateCheckout error = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := cli.Invoke(ctx, transport.OpCreateCart, "", json.RawMessage(`{"currency":"USD"}`)); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("Invoke unsupported op error = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := cli.Invoke(ctx, "unknown_op", "", nil); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("Invoke unknown op error = %v, want ErrUnsupportedCapability", err)
	}

	// Verify raw Connect code is CodeUnimplemented.
	rawCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		srv.Client(),
		srv.URL+ucprpc.ProcedureCreateCheckout,
	)
	_, err = rawCli.CallUnary(ctx, connect.NewRequest(&ucprpcv1.OperationRequest{}))
	var cerr *connect.Error
	if !errors.As(err, &cerr) || cerr.Code() != connect.CodeUnimplemented {
		t.Fatalf("raw connect error = %v, want CodeUnimplemented", err)
	}
}

func TestConnectUnaryRequestAndResponseSigning(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	svc := newFakeMerchant()
	path, h := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: svc},
		ucprpc.WithBasePath("/ucp"),
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
		ucprpc.WithVerifySignatures(signing.VerifyOptions{
			PublicKey:            &key.PublicKey,
			RequireContentDigest: true,
			Clock:                func() time.Time { return fixedNow },
		}),
		ucprpc.WithSignResponses(signing.SignOptions{
			KeyID:      "srv-k1",
			PrivateKey: key,
			Clock:      func() time.Time { return fixedNow },
		}),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Unsigned request must fail closed.
	unsignedCli, err := ucprpc.NewClient(srv.URL+"/ucp", ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient unsigned: %v", err)
	}
	if _, err := unsignedCli.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"}); !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for unsigned request, got %v", err)
	}

	// Signed request succeeds and returns signed response headers.
	signedHTTP := connectucp.NewClientHTTPClient(&transport.HTTPClientConfig{
		AllowInsecureLoopback: true,
		SigningKeyID:          "cli-k1",
		SigningKey:            key,
		Clock:                 func() time.Time { return fixedNow },
	}, false)
	rpcCli := connect.NewClient[ucprpcv1.OperationRequest, ucprpcv1.OperationResponse](
		signedHTTP,
		srv.URL+"/ucp"+ucprpc.ProcedureCreateCheckout,
	)
	var meta transport.ResponseMeta
	resp, err := rpcCli.CallUnary(
		transport.WithResponseMeta(ctx, &meta),
		connect.NewRequest(&ucprpcv1.OperationRequest{
			Operation: transport.OpCreateCheckout,
			RawJson:   []byte(`{"currency":"USD"}`),
		}),
	)
	if err != nil {
		t.Fatalf("signed CreateCheckout: %v", err)
	}
	if resp.Header().Get("Signature") == "" || resp.Header().Get("Content-Digest") == "" {
		t.Fatalf("expected signed Connect unary response headers, got %+v", resp.Header())
	}
	if meta.RequestID == "" {
		t.Fatalf("expected echoed Request-Id in ResponseMeta")
	}

	// Also confirm typed ucprpc.Client with WithSigningKey succeeds.
	typedSigned, err := ucprpc.NewClient(
		srv.URL+"/ucp",
		ucprpc.WithAllowInsecureLoopback(true),
		ucprpc.WithSigningKey("cli-k1", key),
		ucprpc.WithClock(func() time.Time { return fixedNow }),
	)
	if err != nil {
		t.Fatalf("NewClient signed: %v", err)
	}
	chk, err := typedSigned.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil || chk.ID != "chk_1" {
		t.Fatalf("typed signed CreateCheckout = %+v, err=%v", chk, err)
	}
}

func TestWireJSONPreservationAndAP2SessionLock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	customRaw := json.RawMessage(`{"id":"chk_wire","status":"incomplete","currency":"USD","totals":[{"type":"total","amount":9007199254740993}],"vendor_custom_flag":true,"nested":{"z":1,"a":2}}`)
	engine := transport.NewEnvelopeEngine(
		envelopeHandlerFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			if env.Operation == transport.OpGetCheckout {
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    customRaw,
				}, nil
			}
			return &transport.RawCallResult{StatusCode: http.StatusOK, RawBody: json.RawMessage(`{}`)}, nil
		}),
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	)

	path, h := ucprpc.NewHandlerFromEngine(engine)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	chk, err := cli.GetCheckout(ctx, "chk_wire")
	if err != nil {
		t.Fatalf("GetCheckout: %v", err)
	}
	if !bytes.Equal(chk.WireJSON(), customRaw) {
		t.Fatalf("wire JSON altered:\ngot:  %s\nwant: %s", chk.WireJSON(), customRaw)
	}
	if chk.Totals[0].Amount != 9007199254740993 {
		t.Fatalf("total amount = %d, want 9007199254740993", chk.Totals[0].Amount)
	}

	// Verify AP2 session lock violation propagates cleanly over ConnectRPC.
	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: newFakeMerchant()},
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
		transport.WithProfileAP2Mandate(),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	agentProf, err := transport.BuildMerchantProfile(
		"https://agent.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: newFakeMerchant()},
		transport.WithProfileRESTEndpoint("https://agent.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile agent: %v", err)
	}
	lockStore := transport.NewMemoryCheckoutSessionStore(16, time.Hour, time.Now)
	if err := lockStore.UpsertAndLock(ctx, transport.SessionKey{MerchantID: "https://merchant.example", CheckoutID: "chk_locked"}, transport.CheckoutSessionRecord{AP2Locked: true}); err != nil {
		t.Fatalf("UpsertAndLock merchant: %v", err)
	}
	lockPath, lockH := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: newFakeMerchant()},
		ucprpc.WithWrapperOptions(
			transport.WithServerProfiles(merchantProf),
			transport.WithMerchantURL("https://merchant.example"),
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
			transport.WithCheckoutSessionStore(lockStore),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	lockMux := http.NewServeMux()
	lockMux.Handle(lockPath, lockH)
	lockSrv := httptest.NewServer(lockMux)
	defer lockSrv.Close()

	lockCli, err := ucprpc.NewClient(
		lockSrv.URL,
		ucprpc.WithAllowInsecureLoopback(true),
		ucprpc.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("NewClient lockCli: %v", err)
	}
	_, err = lockCli.UpdateCheckout(ctx, "chk_locked", &schema.UpdateCheckoutRequest{})
	if !errors.Is(err, transport.ErrSessionLocked) {
		t.Fatalf("UpdateCheckout on AP2-locked session = %v, want ErrSessionLocked", err)
	}
}

func TestRecoverableErrorOKSemanticsAndContinueURL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := newFakeMerchant()
	svc.declineCheckout = true
	svc.declineURL = "https://auth.example/3ds?session=123"
	svc.declineMsg = "declined for alice@example.com card 4111111111111111"
	srv := startTestServer(t, svc)

	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var meta transport.ResponseMeta
	_, err = cli.CompleteCheckout(transport.WithResponseMeta(ctx, &meta), "chk_1", &schema.CompleteCheckoutRequest{})
	if !errors.Is(err, transport.ErrRecoverableDecline) {
		t.Fatalf("CompleteCheckout error = %v, want ErrRecoverableDecline", err)
	}
	if meta.StatusCode != http.StatusOK {
		t.Fatalf("HTTP status for recoverable decline = %d, want 200 OK", meta.StatusCode)
	}
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) {
		t.Fatalf("expected *transport.RecoverableError, got %T", err)
	}
	if recErr.ContinueURL != "https://auth.example/3ds?session=123" {
		t.Fatalf("ContinueURL = %q", recErr.ContinueURL)
	}
	if strings.Contains(recErr.Error(), "alice@example.com") || strings.Contains(recErr.Error(), "4111111111111111") {
		t.Fatalf("PII leaked in RecoverableError: %q", recErr.Error())
	}

	// Reject insecure continue_url on server (fails closed before response).
	svc.declineURL = "http://evil.example/phish"
	if _, err := cli.CompleteCheckout(ctx, "chk_1", &schema.CompleteCheckoutRequest{}); err == nil || !strings.Contains(err.Error(), "continue_url") {
		t.Fatalf("expected invalid continue_url error from server, got %v", err)
	}

	// Reject insecure and userinfo continue_url directly in client decoder.
	if _, err := ucprpc.ProtoToRecoverableError(&ucprpcv1.RecoverableError{
		Code:        "requires_action",
		Severity:    "recoverable",
		Message:     "verify",
		ContinueUrl: "http://evil.example/phish",
	}, discovery.URLValidationOptions{}); !errors.Is(err, transport.ErrInvalidContinueURL) && !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("expected invalid continue_url error from ProtoToRecoverableError, got %v", err)
	}
	if _, err := ucprpc.ProtoToRecoverableError(&ucprpcv1.RecoverableError{
		Code:        "requires_action",
		Severity:    "recoverable",
		Message:     "verify",
		ContinueUrl: "https://user:pass@auth.example/3ds",
	}, discovery.URLValidationOptions{}); !errors.Is(err, transport.ErrInvalidContinueURL) && !errors.Is(err, discovery.ErrUserinfoDisallowed) {
		t.Fatalf("expected userinfo continue_url error from ProtoToRecoverableError, got %v", err)
	}
}

func TestBearerTokenPropagationAndAdapterRegistration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := newFakeMerchant()
	srv := startTestServer(
		t,
		svc,
		ucprpc.WithTokenVerifier(identity.TokenVerifierFunc(func(_ context.Context, token string) (*identity.LinkedIdentity, error) {
			if token != "secret-tok" {
				return nil, identity.ErrInvalidToken
			}
			return &identity.LinkedIdentity{
				Subject: "buyer_42",
				Scopes:  []string{"dev.ucp.shopping.order:read"},
			}, nil
		})),
		ucprpc.WithRequireLinkedIdentity(transport.OpGetOrder),
	)

	cli, err := ucprpc.NewClient(
		srv.URL,
		ucprpc.WithAllowInsecureLoopback(true),
		ucprpc.WithBearerToken("secret-tok"),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	svc.orders["ord_9"] = &schema.Order{ID: "ord_9", CheckoutID: "chk_9"}
	ord, err := cli.GetOrder(ctx, "ord_9")
	if err != nil || ord.ID != "ord_9" {
		t.Fatalf("GetOrder = %+v, err=%v", ord, err)
	}
	svc.mu.Lock()
	sub := svc.lastLinkedSub
	svc.mu.Unlock()
	if sub != "buyer_42" {
		t.Fatalf("linked subject = %q, want buyer_42", sub)
	}

	// Register and resolve adapter via TransportRegistry.
	reg := transport.NewTransportRegistry()
	if err := reg.Register("", ucprpc.NewAdapter(ucprpc.TransportConnect, ucprpc.WithAllowInsecureLoopback(true))); err != nil {
		t.Fatalf("Register connect adapter: %v", err)
	}
	if err := reg.Register("", ucprpc.NewAdapter(ucprpc.TransportGRPC, ucprpc.WithH2C(true), ucprpc.WithAllowInsecureLoopback(true))); err != nil {
		t.Fatalf("Register grpc adapter: %v", err)
	}
	adapter, ok := reg.ResolveAdapter(ucprpc.TransportConnect, transport.DefaultShoppingService)
	if !ok || adapter == nil {
		t.Fatalf("expected registered connect adapter")
	}
	bound, err := adapter.Bind(ctx, transport.DefaultShoppingService, &schema.ServiceBinding{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatalf("adapter.Bind: %v", err)
	}
	if _, err := bound.LookupCatalogItem(ctx, "item_1"); err != nil {
		t.Fatalf("bound client LookupCatalogItem: %v", err)
	}
}

func TestStreamLoopAndMaxStreamPagesGuard(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	calls := 0
	engine := transport.NewEnvelopeEngine(
		envelopeHandlerFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			calls++
			body := fmt.Sprintf(`{"items":[{"id":"it_%d","title":"Item"}],"next_cursor":"c_%d"}`, calls, calls)
			return &transport.RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(body),
			}, nil
		}),
		transport.WithRequireUCPAgent(false),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
	)
	path, h := ucprpc.NewHandlerFromEngine(engine, ucprpc.WithMaxStreamPages(3))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := ucprpc.NewClient(srv.URL, ucprpc.WithAllowInsecureLoopback(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	var (
		got      int
		truncErr error
	)
	for _, err := range cli.SearchCatalogStream(ctx, &schema.CatalogSearchRequest{}) {
		if err != nil {
			truncErr = err
			break
		}
		got++
	}
	if !errors.Is(truncErr, transport.ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded on maxStreamPages truncation, got %v", truncErr)
	}
	if got != 3 || calls != 3 {
		t.Fatalf("got=%d items, calls=%d, want 3/3", got, calls)
	}
}

type envelopeHandlerFunc func(context.Context, *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f envelopeHandlerFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}
