package mcp_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
)

type stubMCPMerchant struct {
	mu           sync.Mutex
	items        []schema.CatalogItem
	locs         []schema.Location
	carts        map[string]schema.Cart
	chks         map[string]schema.Checkout
	lastCallMeta *transport.CallContext
}

func (m *stubMCPMerchant) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	if call, ok := transport.CallFromContext(ctx); ok {
		m.mu.Lock()
		m.lastCallMeta = call
		m.mu.Unlock()
	}
	offset := 0
	if req.Cursor == "c2" {
		offset = 2
	}
	end := min(offset+2, len(m.items))
	var next string
	if end < len(m.items) {
		next = "c2"
	}
	return &schema.CatalogSearchResponse{Items: m.items[offset:end], NextCursor: next, Total: int64(len(m.items))}, nil
}

func (m *stubMCPMerchant) LookupCatalogItem(_ context.Context, id string) (*schema.CatalogItem, error) {
	for i := range m.items {
		if m.items[i].ID == id {
			cp := m.items[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *stubMCPMerchant) SearchLocations(_ context.Context, _ *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{Locations: m.locs}, nil
}

func (m *stubMCPMerchant) LookupLocation(_ context.Context, id string) (*schema.Location, error) {
	for i := range m.locs {
		if m.locs[i].ID == id {
			cp := m.locs[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *stubMCPMerchant) LookupLocations(_ context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	locs := make([]schema.Location, 0, len(req.IDs))
	inputs := make([]schema.LocationLookupInput, 0, len(req.IDs))
	var unmatched []string
	for _, id := range req.IDs {
		found := false
		for i := range m.locs {
			if m.locs[i].ID == id {
				locs = append(locs, m.locs[i])
				inputs = append(inputs, schema.LocationLookupInput{ID: id, Matched: true, LocationID: id})
				found = true
				break
			}
		}
		if !found {
			inputs = append(inputs, schema.LocationLookupInput{ID: id, Matched: false})
			unmatched = append(unmatched, id)
		}
	}
	return &schema.LocationLookupResponse{
		Locations:    locs,
		Inputs:       inputs,
		UnmatchedIDs: unmatched,
	}, nil
}

func (m *stubMCPMerchant) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if call, ok := transport.CallFromContext(ctx); ok {
		m.lastCallMeta = call
	}
	c := schema.Cart{
		ID:       "cart_mcp_1",
		Status:   "active",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: req.LineItems[0].Item.ID, Title: "Beans", Price: 1850},
			Quantity: req.LineItems[0].Quantity,
			Totals:   []schema.Total{{Type: "total", Amount: 1850 * req.LineItems[0].Quantity}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1850 * req.LineItems[0].Quantity}},
	}
	m.carts[c.ID] = c
	return &c, nil
}

func (m *stubMCPMerchant) GetCart(_ context.Context, id string) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &c, nil
}

func (m *stubMCPMerchant) UpdateCart(_ context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	if len(req.LineItems) > 0 {
		c.LineItems[0].Quantity = req.LineItems[0].Quantity
	}
	m.carts[id] = c
	return &c, nil
}

func (m *stubMCPMerchant) CancelCart(_ context.Context, id string) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	c.Status = "canceled"
	m.carts[id] = c
	return &c, nil
}

func (m *stubMCPMerchant) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk := schema.Checkout{
		ID:       "chk_mcp_1",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Beans", Price: 1850},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1850}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1850}},
	}
	m.chks[chk.ID] = chk
	return &chk, nil
}

func (m *stubMCPMerchant) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &chk, nil
}

func (m *stubMCPMerchant) UpdateCheckout(_ context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	chk.Discounts = req.Discounts
	m.chks[id] = chk
	return &chk, nil
}

func (m *stubMCPMerchant) CompleteCheckout(_ context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.PaymentData != nil && req.PaymentData.Token == "tok_decline" {
		return nil, &schema.RecoverableError{
			Code:      "payment_declined",
			Severity:  "recoverable",
			Message:   "Declined for user@example.com; retry another card",
			Retryable: true,
		}
	}
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	chk.Status = "completed"
	chk.OrderID = "ord_mcp_1"
	if ap2Raw, ok := req.Extensions["ap2"]; ok {
		_ = schema.EncodeExtension(&chk.Extensions, "ap2", json.RawMessage(ap2Raw))
	}
	m.chks[id] = chk
	return &chk, nil
}

func (m *stubMCPMerchant) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	chk.Status = "canceled"
	m.chks[id] = chk
	return &chk, nil
}

type hookRecorder struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TransportEvent
}

func (h *hookRecorder) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func TestMCPStreamableHTTPAllOperationsAndSessionLock(t *testing.T) {
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:   {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				schema.CapabilityLocationID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/location"}},
				schema.CapabilityCartID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"}},
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/ap2"}},
			},
		},
	}
	agentAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-ap2-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}
	agentNoAP2 := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}

	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{
			{ID: "sku_1", Title: "Beans 1", Price: schema.Money{Amount: 1850, Currency: "USD"}},
			{ID: "sku_2", Title: "Beans 2", Price: schema.Money{Amount: 2100, Currency: "USD"}},
			{ID: "sku_3", Title: "Beans 3", Price: schema.Money{Amount: 2500, Currency: "USD"}},
		},
		locs:  []schema.Location{{ID: "loc_1", Name: "Downtown", Address: schema.PostalAddress{Country: "US"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}

	handler := mcp.NewHandler(
		svc,
		mcp.WithRequireSession(true),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
				if profileURL == "https://downgraded.example/.well-known/ucp" {
					return agentNoAP2, nil
				}
				return agentAP2, nil
			}),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	hook := &hookRecorder{}
	client, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		mcp.WithTelemetryHook(hook),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	initRes, err := client.Initialize(t.Context())
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if initRes.ProtocolVersion != mcp.ProtocolVersion || client.SessionID() == "" {
		t.Fatalf("unexpected initialize result=%+v sessionID=%q", initRes, client.SessionID())
	}

	tools, err := client.ListTools(t.Context())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 14 {
		t.Fatalf("tools/list count = %d, want 14", len(tools))
	}

	// Verify missing session ID rejected when RequireSession is true.
	reqNoSess, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"tools/list"}`))
	respNoSess, err := srv.Client().Do(reqNoSess)
	if err != nil {
		t.Fatalf("Do(no session): %v", err)
	}
	_ = respNoSess.Body.Close()
	if respNoSess.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing session status = %d, want 400", respNoSess.StatusCode)
	}

	// Paginate catalog and lookup item + location.
	var itemIDs []string
	for item, err := range client.SearchCatalog(t.Context(), &schema.CatalogSearchRequest{Limit: 2}) {
		if err != nil {
			t.Fatalf("SearchCatalog: %v", err)
		}
		itemIDs = append(itemIDs, item.ID)
	}
	if !slices.Equal(itemIDs, []string{"sku_1", "sku_2", "sku_3"}) {
		t.Fatalf("itemIDs = %v", itemIDs)
	}
	if item, err := client.LookupCatalogItem(t.Context(), "sku_2"); err != nil || item.Title != "Beans 2" {
		t.Fatalf("LookupCatalogItem = (%+v, %v)", item, err)
	}
	for loc, err := range client.SearchLocations(t.Context(), &schema.LocationSearchRequest{}) {
		if err != nil || loc.ID != "loc_1" {
			t.Fatalf("SearchLocations = (%+v, %v)", loc, err)
		}
	}
	if loc, err := client.LookupLocation(t.Context(), "loc_1"); err != nil || loc.Name != "Downtown" {
		t.Fatalf("LookupLocation = (%+v, %v)", loc, err)
	}

	// Cart lifecycle + explicit arguments.meta.idempotency-key propagation.
	idemCtx := transport.WithIdempotencyKey(t.Context(), "idem_mcp_cart_1")
	cart, err := client.CreateCart(idemCtx, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCart: %v", err)
	}
	if svc.lastCallMeta == nil || svc.lastCallMeta.IdempotencyKey != "idem_mcp_cart_1" {
		t.Fatalf("expected arguments.meta.idempotency-key propagation, got %+v", svc.lastCallMeta)
	}
	if _, err := client.GetCart(t.Context(), cart.ID); err != nil {
		t.Fatalf("GetCart: %v", err)
	}
	if _, err := client.UpdateCart(t.Context(), cart.ID, &schema.UpdateCartRequest{LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 2}}}); err != nil {
		t.Fatalf("UpdateCart: %v", err)
	}
	canceledCart, err := client.CancelCart(t.Context(), cart.ID)
	if err != nil || canceledCart.Status != "canceled" {
		t.Fatalf("CancelCart = (%+v, %v)", canceledCart, err)
	}

	// Checkout lifecycle + RecoverableError + AP2 session lock.
	chk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if _, err := client.GetCheckout(t.Context(), chk.ID); err != nil {
		t.Fatalf("GetCheckout: %v", err)
	}
	if _, err := client.UpdateCheckout(t.Context(), chk.ID, &schema.UpdateCheckoutRequest{
		Discounts: &schema.DiscountsExtension{Codes: []string{"SAVE10"}},
	}); err != nil {
		t.Fatalf("UpdateCheckout: %v", err)
	}

	// Recoverable decline returned as structured MCP tool result.
	_, err = client.CompleteCheckout(t.Context(), chk.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{HandlerID: "card", Type: "card", Token: "tok_decline"},
	})
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) || strings.Contains(recErr.Error(), "user@example.com") {
		t.Fatalf("CompleteCheckout(decline) err = %v, want PII-free RecoverableError", err)
	}

	// Downgrade attempt over MCP must violate AP2 session lock.
	downgradedClient, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("https://downgraded.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("NewClient(downgraded): %v", err)
	}
	if _, err := downgradedClient.CompleteCheckout(t.Context(), chk.ID, &schema.CompleteCheckoutRequest{}); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("CompleteCheckout(downgrade) err = %v, want ErrAP2SessionLockViolation", err)
	}

	// Complete checkout preserving ap2 extension without "id" leaking into Extensions.
	completeReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{HandlerID: "ap2_mandate", Type: "ap2_mandate", Token: "ok"},
	}
	_ = schema.EncodeExtension(&completeReq.Extensions, "ap2", map[string]string{"mandate": "sdjwt"})
	doneChk, err := client.CompleteCheckout(t.Context(), chk.ID, completeReq)
	if err != nil || doneChk.Status != "completed" {
		t.Fatalf("CompleteCheckout = (%+v, %v)", doneChk, err)
	}
	if _, leaked := doneChk.Extensions["id"]; leaked {
		t.Fatal("MCP argument \"id\" leaked into Extensions")
	}

	if _, err := client.CancelCheckout(t.Context(), chk.ID); err != nil {
		t.Fatalf("CancelCheckout: %v", err)
	}

	hook.mu.Lock()
	hasRecoverableTelemetry := slices.ContainsFunc(hook.events, func(e telemetry.TransportEvent) bool {
		return e.Transport == string(transport.TransportMCP) && e.Operation == transport.OpCompleteCheckout && e.RecoverableDecline && e.DeclineCode == "payment_declined"
	})
	hook.mu.Unlock()
	if !hasRecoverableTelemetry {
		t.Fatal("expected MCP telemetry event with RecoverableDecline=true")
	}
}

type customMCPSigner struct {
	priv *ecdsa.PrivateKey
}

func (s *customMCPSigner) Public() crypto.PublicKey { return &s.priv.PublicKey }
func (s *customMCPSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.priv.Sign(rand, digest, opts)
}

func TestMCPSessionBoundedLRUEvictionAndWithSigner(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwk, err := signing.ECDSAPublicKeyToJWK("mcp-signer-k1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
			},
		},
		Keys: []discovery.SigningKey{jwk},
	}

	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_1", Title: "Coffee", Price: schema.Money{Amount: 1000, Currency: "USD"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}
	handler := mcp.NewHandler(
		svc,
		mcp.WithRequireSession(true),
		mcp.WithRequireSignatures(true),
		mcp.WithMaxSessions(2),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(profile),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return profile, nil
			}),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	newSignedClient := func() *mcp.Client {
		t.Helper()
		c, err := mcp.NewClient(
			"https://merchant.example/mcp",
			mcp.WithHTTPClient(srv.Client()),
			mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
			mcp.WithSigner("mcp-signer-k1", &customMCPSigner{priv: priv}),
		)
		if err != nil {
			t.Fatalf("mcp.NewClient: %v", err)
		}
		return c
	}

	c1 := newSignedClient()
	if _, err := c1.Initialize(t.Context()); err != nil {
		t.Fatalf("c1.Initialize: %v", err)
	}
	sid1 := c1.SessionID()

	c2 := newSignedClient()
	if _, err := c2.Initialize(t.Context()); err != nil {
		t.Fatalf("c2.Initialize: %v", err)
	}
	sid2 := c2.SessionID()

	// Touch c1 so sid1 becomes MRU and sid2 becomes LRU.
	if _, err := c1.ListTools(t.Context()); err != nil {
		t.Fatalf("c1.ListTools: %v", err)
	}

	// Initialize c3 -> exceeds maxSessions=2, evicting sid2.
	c3 := newSignedClient()
	if _, err := c3.Initialize(t.Context()); err != nil {
		t.Fatalf("c3.Initialize: %v", err)
	}

	// c2's sid2 was evicted, so ListTools on c2 must fail with ErrNotFound.
	if _, err := c2.ListTools(t.Context()); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("evicted session ListTools(sid2=%s) err = %v, want ErrNotFound", sid2, err)
	}

	// c1 (sid1) and c3 remain active.
	if c1.SessionID() != sid1 {
		t.Fatalf("c1 session changed unexpectedly: %q vs %q", c1.SessionID(), sid1)
	}
	if _, err := c1.ListTools(t.Context()); err != nil {
		t.Fatalf("c1.ListTools after c3 init: %v", err)
	}
	if _, err := c3.ListTools(t.Context()); err != nil {
		t.Fatalf("c3.ListTools: %v", err)
	}

	// Unsigned DELETE on a signature-enforcing MCP server must be rejected (401).
	delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://merchant.example/mcp", nil)
	delReq.Header.Set(mcp.HeaderSessionID, sid1)
	delResp, err := srv.Client().Do(delReq)
	if err != nil {
		t.Fatalf("Do(unsigned DELETE): %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusUnauthorized && delResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsigned DELETE status = %d, want 401 or 400", delResp.StatusCode)
	}
	// Session sid1 must still be active after rejected unsigned DELETE.
	if _, err := c1.ListTools(t.Context()); err != nil {
		t.Fatalf("c1.ListTools after rejected DELETE: %v", err)
	}
}

func TestMCPClientSSEResponseParsing(t *testing.T) {
	sseSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcp.RPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.Method == mcp.MethodNotificationsInitialized {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		if req.Method == mcp.MethodInitialize {
			w.Header().Set(mcp.HeaderSessionID, "mcp_sse_sess_1")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, ": comment\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"sse\",\"version\":\"1\"}}}\n\n")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"tools\":[]}}\n\n")
	}))

	client, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(sseSrv.Client()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	tools, err := client.ListTools(t.Context())
	if err != nil {
		t.Fatalf("ListTools over SSE: %v", err)
	}
	if len(tools) != 0 || client.SessionID() != "mcp_sse_sess_1" {
		t.Fatalf("unexpected SSE result: tools=%v sessionID=%q", tools, client.SessionID())
	}
}

func TestOfficialSDKClientInteropAndCrossAgentSessionProtection(t *testing.T) {
	privA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	privB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(B): %v", err)
	}
	jwkA, err := signing.ECDSAPublicKeyToJWK("agent-a-k1", &privA.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(A): %v", err)
	}
	jwkB, err := signing.ECDSAPublicKeyToJWK("agent-b-k1", &privB.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(B): %v", err)
	}

	caps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
	}
	profA := &discovery.Profile{UCP: discovery.ProfileUCPMeta{Version: schema.SpecVersion, Capabilities: caps}, Keys: []discovery.SigningKey{jwkA}}
	profB := &discovery.Profile{UCP: discovery.ProfileUCPMeta{Version: schema.SpecVersion, Capabilities: caps}, Keys: []discovery.SigningKey{jwkB}}

	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_interop", Title: "Interop Roast", Price: schema.Money{Amount: 1500, Currency: "USD"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}

	// 1. Raw official modelcontextprotocol/go-sdk client interop (unsigned server).
	openHandler := mcp.NewHandler(
		svc,
		mcp.WithRequireSession(true),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(profA),
			transport.WithRequireUCPAgent(false),
		),
	)
	openSrv := httptest.NewTestServer(t, openHandler)

	rawClient := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "raw-sdk-client", Version: "1.0"}, nil)
	rawSess, err := rawClient.Connect(t.Context(), &sdkmcp.StreamableClientTransport{
		Endpoint:             "https://merchant.example/mcp",
		HTTPClient:           openSrv.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("raw sdkmcp Connect: %v", err)
	}
	defer func() { _ = rawSess.Close() }()

	if rawSess.ID() == "" {
		t.Fatal("expected non-empty MCP session ID from official SDK handshake")
	}
	listRes, err := rawSess.ListTools(t.Context(), nil)
	if err != nil || len(listRes.Tools) != 14 {
		t.Fatalf("raw sdkmcp ListTools = (%d, %v), want 14 tools", len(listRes.Tools), err)
	}
	callRes, err := rawSess.CallTool(t.Context(), &sdkmcp.CallToolParams{
		Name:      mcp.ToolLookupCatalogItem,
		Arguments: map[string]any{"id": "sku_interop"},
	})
	if err != nil || callRes.IsError {
		t.Fatalf("raw sdkmcp CallTool = (%+v, %v)", callRes, err)
	}

	// 2. Cross-agent session hijacking must be rejected (401) on POST and DELETE.
	signedHandler := mcp.NewHandler(
		svc,
		mcp.WithRequireSession(true),
		mcp.WithRequireSignatures(true),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(profA),
			transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
				if strings.Contains(u, "agent-b") {
					return profB, nil
				}
				return profA, nil
			}),
		),
	)
	signedSrv := httptest.NewTestServer(t, signedHandler)

	clientA, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(signedSrv.Client()),
		mcp.WithAgentProfileURL("https://agent-a.example/.well-known/ucp"),
		mcp.WithSigningKey("agent-a-k1", privA),
	)
	if err != nil {
		t.Fatalf("NewClient(A): %v", err)
	}
	if _, err := clientA.Initialize(t.Context()); err != nil {
		t.Fatalf("clientA.Initialize: %v", err)
	}
	sidA := clientA.SessionID()

	// Agent B signs a POST targeting Agent A's session ID -> must fail 401.
	hijackPost, _ := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"https://merchant.example/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`),
	)
	hijackPost.Host = "merchant.example"
	hijackPost.Header.Set("Content-Type", "application/json")
	hijackPost.Header.Set("Accept", "application/json, text/event-stream")
	hijackPost.Header.Set(mcp.HeaderSessionID, sidA)
	hijackPost.Header.Set("UCP-Agent", `profile="https://agent-b.example/.well-known/ucp"`)
	if err := signing.SignRequest(hijackPost, signing.SignOptions{KeyID: "agent-b-k1", PrivateKey: privB}); err != nil {
		t.Fatalf("SignRequest(hijack POST): %v", err)
	}
	respPost, err := signedSrv.Client().Do(hijackPost)
	if err != nil {
		t.Fatalf("Do(hijack POST): %v", err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-agent POST status = %d, want 401", respPost.StatusCode)
	}

	// Agent B signs a DELETE targeting Agent A's session ID -> must fail 401.
	hijackDel, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://merchant.example/mcp", nil)
	hijackDel.Host = "merchant.example"
	hijackDel.Header.Set(mcp.HeaderSessionID, sidA)
	hijackDel.Header.Set("UCP-Agent", `profile="https://agent-b.example/.well-known/ucp"`)
	if err := signing.SignRequest(hijackDel, signing.SignOptions{KeyID: "agent-b-k1", PrivateKey: privB}); err != nil {
		t.Fatalf("SignRequest(hijack DELETE): %v", err)
	}
	respDel, err := signedSrv.Client().Do(hijackDel)
	if err != nil {
		t.Fatalf("Do(hijack DELETE): %v", err)
	}
	_ = respDel.Body.Close()
	if respDel.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-agent DELETE status = %d, want 401", respDel.StatusCode)
	}

	// Agent A's session still works, and Close() terminates it cleanly.
	if _, err := clientA.ListTools(t.Context()); err != nil {
		t.Fatalf("clientA.ListTools after hijack attempts: %v", err)
	}
	if err := clientA.Close(); err != nil {
		t.Fatalf("clientA.Close: %v", err)
	}
	if clientA.SessionID() != "" {
		t.Fatalf("expected empty SessionID after Close, got %q", clientA.SessionID())
	}
}

func TestMCPClientRetryAndResignSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		jwk, err := signing.ECDSAPublicKeyToJWK("mcp-retry-k1", &priv.PublicKey)
		if err != nil {
			t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
		}
		prof := &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version: schema.SpecVersion,
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				},
			},
			Keys: []discovery.SigningKey{jwk},
		}
		svc := &stubMCPMerchant{
			items: []schema.CatalogItem{{ID: "sku_retry", Title: "Retry Roast", Price: schema.Money{Amount: 900, Currency: "USD"}}},
			carts: make(map[string]schema.Cart),
			chks:  make(map[string]schema.Checkout),
		}
		inner := mcp.NewHandler(
			svc,
			mcp.WithRequireSession(true),
			mcp.WithVerifySignatures(signing.VerifyOptions{
				Clock:                time.Now,
				RequireContentDigest: true,
			}),
			mcp.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithClock(time.Now),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return prof, nil
				}),
			),
		)

		var toolAttempts atomic.Int32
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(mcp.HeaderSessionID) != "" && r.Method == http.MethodPost {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				if strings.Contains(string(body), `"tools/call"`) && toolAttempts.Add(1) == 1 {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = io.WriteString(w, `{"code":"rate_limited","message":"slow down"}`)
					return
				}
			}
			inner.ServeHTTP(w, r)
		}))

		client, err := mcp.NewClient(
			"https://merchant.example/mcp",
			mcp.WithHTTPClient(srv.Client()),
			mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
			mcp.WithSigningKey("mcp-retry-k1", priv),
			mcp.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		start := time.Now()
		item, err := client.LookupCatalogItem(t.Context(), "sku_retry")
		if err != nil {
			t.Fatalf("LookupCatalogItem(after 429 retry): %v", err)
		}
		if item.ID != "sku_retry" {
			t.Fatalf("item.ID = %q, want sku_retry", item.ID)
		}
		if toolAttempts.Load() != 2 {
			t.Fatalf("toolAttempts = %d, want 2", toolAttempts.Load())
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("elapsed = %v, want 1s (honoring Retry-After)", elapsed)
		}
	})
}

type sharedTestSessionStore struct {
	mu      sync.Mutex
	records map[string]mcp.SessionRecord
}

func newSharedTestSessionStore() *sharedTestSessionStore {
	return &sharedTestSessionStore{records: make(map[string]mcp.SessionRecord)}
}

func (s *sharedTestSessionStore) Create(_ context.Context, rec mcp.SessionRecord, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.ID] = rec
	return nil
}

func (s *sharedTestSessionStore) ValidateAndTouch(_ context.Context, sessionID, owner string, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[sessionID]
	if !ok {
		return transport.ErrNotFound
	}
	if rec.Owner != "" && rec.Owner != owner {
		return transport.ErrUnauthorized
	}
	return nil
}

func (s *sharedTestSessionStore) Delete(_ context.Context, sessionID, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[sessionID]
	if !ok {
		return transport.ErrNotFound
	}
	if rec.Owner != "" && rec.Owner != owner {
		return transport.ErrUnauthorized
	}
	delete(s.records, sessionID)
	return nil
}

type mcpCheckoutOnlySvc struct {
	chks map[string]schema.Checkout
	err  error
}

func (m *mcpCheckoutOnlySvc) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	if m.err != nil {
		return nil, m.err
	}
	chk := schema.Checkout{
		ID:        "chk_partial_mcp_1",
		Status:    "ready_for_complete",
		Currency:  req.Currency,
		LineItems: []schema.LineItem{},
		Totals:    []schema.Total{{Type: "total", Amount: 1200}},
	}
	m.chks[chk.ID] = chk
	return &chk, nil
}
func (m *mcpCheckoutOnlySvc) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	if m.err != nil {
		return nil, m.err
	}
	c, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &c, nil
}
func (m *mcpCheckoutOnlySvc) UpdateCheckout(_ context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	if m.err != nil {
		return nil, m.err
	}
	c, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &c, nil
}
func (m *mcpCheckoutOnlySvc) CompleteCheckout(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if m.err != nil {
		return nil, m.err
	}
	c, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	c.Status = "completed"
	m.chks[id] = c
	return &c, nil
}
func (m *mcpCheckoutOnlySvc) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	if m.err != nil {
		return nil, m.err
	}
	c, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	c.Status = "canceled"
	m.chks[id] = c
	return &c, nil
}

func TestMCPTwoReplicaSessionStoreAndHijacking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		privA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		privB, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		jwkA, _ := signing.ECDSAPublicKeyToJWK("agent-a", &privA.PublicKey)
		jwkB, _ := signing.ECDSAPublicKeyToJWK("agent-b", &privB.PublicKey)

		handlers := transport.Handlers{
			Checkout: &mcpCheckoutOnlySvc{chks: make(map[string]schema.Checkout)},
		}
		merchantProf, err := transport.BuildMerchantProfile(
			"https://merchant.example",
			schema.SpecVersion,
			handlers,
			transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			}),
		)
		if err != nil {
			t.Fatalf("BuildMerchantProfile: %v", err)
		}
		profA := &discovery.Profile{UCP: merchantProf.UCP, Keys: []discovery.SigningKey{jwkA}}
		profB := &discovery.Profile{UCP: merchantProf.UCP, Keys: []discovery.SigningKey{jwkB}}

		sharedSessions := newSharedTestSessionStore()
		sharedCheckouts := transport.NewMemoryCheckoutSessionStore(64, transport.DefaultSessionTTL, time.Now)
		opts := []mcp.ServerOption{
			mcp.WithRequireSession(true),
			mcp.WithRequireSignatures(true),
			mcp.WithSessionStore(sharedSessions),
			mcp.WithWrapperOptions(
				transport.WithMerchantProfile(merchantProf),
				transport.WithCheckoutSessionStore(sharedCheckouts),
				transport.WithClock(time.Now),
				transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
					if strings.Contains(u, "agent-b") {
						return profB, nil
					}
					return profA, nil
				}),
			),
		}

		handlerA := mcp.NewHandlerFromHandlers(handlers, opts...)
		handlerB := mcp.NewHandlerFromHandlers(handlers, opts...)
		srvA := httptest.NewTestServer(t, handlerA)
		srvB := httptest.NewTestServer(t, handlerB)

		// Initialize on Replica A.
		clientA, err := mcp.NewClient(
			"https://merchant.example/mcp",
			mcp.WithHTTPClient(srvA.Client()),
			mcp.WithAgentProfileURL("https://agent-a.example/.well-known/ucp"),
			mcp.WithSigningKey("agent-a", privA),
			mcp.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient(A): %v", err)
		}
		defer func() { _ = clientA.Close() }()
		if _, err := clientA.Initialize(t.Context()); err != nil {
			t.Fatalf("clientA.Initialize: %v", err)
		}
		sid := clientA.SessionID()
		if sid == "" {
			t.Fatal("expected non-empty minted Mcp-Session-Id from Replica A")
		}

		// Agent B tries to hijack sid on Replica B -> 401 + CodeAppUnauthorized JSON-RPC error.
		hijackReq, _ := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://merchant.example/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}`),
		)
		hijackReq.Host = "merchant.example"
		hijackReq.Header.Set("Content-Type", "application/json")
		hijackReq.Header.Set("Accept", "application/json, text/event-stream")
		hijackReq.Header.Set(mcp.HeaderSessionID, sid)
		hijackReq.Header.Set("UCP-Agent", `profile="https://agent-b.example/.well-known/ucp"`)
		if err := signing.SignRequest(hijackReq, signing.SignOptions{KeyID: "agent-b", PrivateKey: privB, Clock: time.Now}); err != nil {
			t.Fatalf("SignRequest(hijack): %v", err)
		}
		hijackResp, err := srvB.Client().Do(hijackReq)
		if err != nil {
			t.Fatalf("Do(hijack on B): %v", err)
		}
		var rpcErrResp mcp.RPCResponse
		_ = json.NewDecoder(hijackResp.Body).Decode(&rpcErrResp)
		_ = hijackResp.Body.Close()
		if hijackResp.StatusCode != http.StatusUnauthorized || rpcErrResp.Error == nil || rpcErrResp.Error.Code != mcp.CodeAppUnauthorized {
			t.Fatalf("hijack on Replica B = (status=%d, rpc=%+v), want 401 / CodeAppUnauthorized", hijackResp.StatusCode, rpcErrResp.Error)
		}

		// Agent A calls tools/call on Replica B using the session minted by Replica A.
		callReq, _ := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://merchant.example/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD"}}}`),
		)
		callReq.Host = "merchant.example"
		callReq.Header.Set("Content-Type", "application/json")
		callReq.Header.Set("Accept", "application/json, text/event-stream")
		callReq.Header.Set(mcp.HeaderSessionID, sid)
		callReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		if err := signing.SignRequest(callReq, signing.SignOptions{KeyID: "agent-a", PrivateKey: privA, Clock: time.Now}); err != nil {
			t.Fatalf("SignRequest(call on B): %v", err)
		}
		callResp, err := srvB.Client().Do(callReq)
		if err != nil {
			t.Fatalf("Do(call on B): %v", err)
		}
		var rpcCallResp mcp.RPCResponse
		_ = json.NewDecoder(callResp.Body).Decode(&rpcCallResp)
		_ = callResp.Body.Close()
		if callResp.StatusCode != http.StatusOK || rpcCallResp.Error != nil {
			t.Fatalf("tools/call on Replica B = (status=%d, err=%+v)", callResp.StatusCode, rpcCallResp.Error)
		}

		// Agent A sends DELETE /mcp to Replica B -> must return 204 No Content without 404/405.
		delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://merchant.example/mcp", nil)
		delReq.Host = "merchant.example"
		delReq.Header.Set(mcp.HeaderSessionID, sid)
		delReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		if err := signing.SignRequest(delReq, signing.SignOptions{KeyID: "agent-a", PrivateKey: privA, Clock: time.Now}); err != nil {
			t.Fatalf("SignRequest(DELETE on B): %v", err)
		}
		delResp, err := srvB.Client().Do(delReq)
		if err != nil {
			t.Fatalf("Do(DELETE on B): %v", err)
		}
		_ = delResp.Body.Close()
		if delResp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE on Replica B status = %d, want 204", delResp.StatusCode)
		}
	})
}

func TestMCPPartialToolsListOmitDuplicateTextContentAndErrorParity(t *testing.T) {
	// 1. Eager Ed25519 signer rejection in mcp.NewClient.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithSigner("ed", edPriv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewClient(ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	// 2. Partial capability tools/list filtering + AP2 schema hint + WithOmitDuplicateTextContent.
	chkSvc := &mcpCheckoutOnlySvc{chks: make(map[string]schema.Checkout)}
	handlers := transport.Handlers{Checkout: chkSvc}
	merchantProf, err := transport.BuildMerchantProfile(
		"http://127.0.0.1:8080",
		schema.SpecVersion,
		handlers,
		transport.WithProfileAllowInsecureLoopback(true),
		transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
				Extends: []string{schema.CapabilityCheckoutID},
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	wrapper := transport.NewServiceWrapperFromHandlers(
		handlers,
		transport.WithAllowInsecureLoopback(true),
		transport.WithMerchantProfile(merchantProf),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return merchantProf, nil
		}),
	)
	sdkSrv := mcp.NewServerWithOptions(wrapper, mcp.WithOmitDuplicateTextContent(true))
	if sdkSrv == nil {
		t.Fatal("NewServerWithOptions returned nil")
	}

	handler := mcp.NewHandlerFromWrapper(wrapper, mcp.WithOmitDuplicateTextContent(true), mcp.WithRequireSignatures(true))
	srv := httptest.NewTestServer(t, handler)

	// Unsigned POST /mcp signature rejection returns JSON-RPC 2.0 error response (401 + CodeAppUnauthorized).
	unsignedReq, _ := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"http://127.0.0.1:8080/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":42,"method":"tools/list","params":{}}`),
	)
	unsignedReq.Header.Set("Content-Type", "application/json")
	unsignedReq.Header.Set("Accept", "application/json, text/event-stream")
	unsignedReq.Header.Set("UCP-Agent", `profile="http://127.0.0.1:9090/.well-known/ucp"`)
	unsignedResp, err := srv.Client().Do(unsignedReq)
	if err != nil {
		t.Fatalf("Do(unsigned POST /mcp): %v", err)
	}
	var sigRPC mcp.RPCResponse
	_ = json.NewDecoder(unsignedResp.Body).Decode(&sigRPC)
	_ = unsignedResp.Body.Close()
	if unsignedResp.StatusCode != http.StatusUnauthorized || sigRPC.JSONRPC != "2.0" || (len(sigRPC.ID) != 0 && string(sigRPC.ID) != "null") || sigRPC.Error == nil || sigRPC.Error.Code != mcp.CodeAppUnauthorized {
		t.Fatalf("unsigned POST /mcp = (status=%d, rpc=%+v), want 401 JSON-RPC CodeAppUnauthorized id=null", unsignedResp.StatusCode, sigRPC)
	}

	// Signed loopback client verifies tools/list filtering, AP2 hint, omitted duplicate TextContent, and AP2 error parity.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk, _ := signing.ECDSAPublicKeyToJWK("loop-k1", &priv.PublicKey)
	merchantProf.Keys = []discovery.SigningKey{jwk}

	client, err := mcp.NewClient(
		"http://127.0.0.1:8080/mcp",
		mcp.WithAllowInsecureLoopback(true),
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("http://127.0.0.1:9090/.well-known/ucp"),
		mcp.WithSigningKey("loop-k1", priv),
	)
	if err != nil {
		t.Fatalf("NewClient(loopback): %v", err)
	}
	defer func() { _ = client.Close() }()

	tools, err := client.ListTools(t.Context())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 5 {
		t.Fatalf("partial checkout-only tools/list count = %d, want 5", len(tools))
	}
	var sawCompleteAP2Hint bool
	for _, tool := range tools {
		if tool.Name == mcp.ToolCompleteCheckout && strings.Contains(string(tool.InputSchema), `"ap2"`) {
			sawCompleteAP2Hint = true
		}
	}
	if !sawCompleteAP2Hint {
		t.Fatal("expected ap2 hint in complete_checkout InputSchema")
	}

	// Direct JSON-RPC tools/call verifies Content is omitted while StructuredContent is present.
	rawCallReq, _ := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"http://127.0.0.1:8080/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD"}}}`),
	)
	rawCallReq.Host = "127.0.0.1:8080"
	rawCallReq.Header.Set("Content-Type", "application/json")
	rawCallReq.Header.Set("Accept", "application/json, text/event-stream")
	rawCallReq.Header.Set("UCP-Agent", `profile="http://127.0.0.1:9090/.well-known/ucp"`)
	if err := signing.SignRequest(rawCallReq, signing.SignOptions{KeyID: "loop-k1", PrivateKey: priv}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	rawCallResp, err := srv.Client().Do(rawCallReq)
	if err != nil {
		t.Fatalf("Do(tools/call): %v", err)
	}
	var rawRPC mcp.RPCResponse
	_ = json.NewDecoder(rawCallResp.Body).Decode(&rawRPC)
	_ = rawCallResp.Body.Close()
	var callRes struct {
		Content           []json.RawMessage `json:"content"`
		StructuredContent json.RawMessage   `json:"structuredContent"`
	}
	if err := json.Unmarshal(rawRPC.Result, &callRes); err != nil {
		t.Fatalf("Unmarshal CallToolResult: %v", err)
	}
	if len(callRes.Content) != 0 || len(callRes.StructuredContent) == 0 {
		t.Fatalf("expected omitted TextContent and non-empty StructuredContent, got %s", rawRPC.Result)
	}

	// Verify AP2 error code parity over MCP.
	chkSvc.err = verify.ErrSignatureInvalid
	if _, err := client.GetCheckout(t.Context(), "chk_1"); !errors.Is(err, transport.ErrUnauthorized) {
		t.Fatalf("verify.ErrSignatureInvalid over MCP err = %v, want ErrUnauthorized (CodeAppUnauthorized)", err)
	}
	chkSvc.err = verify.ErrBudgetExceeded
	if _, err := client.GetCheckout(t.Context(), "chk_1"); !errors.Is(err, transport.ErrUnprocessable) {
		t.Fatalf("verify.ErrBudgetExceeded over MCP err = %v, want ErrUnprocessable (CodeAppUnprocessable)", err)
	}
	chkSvc.err = transport.ErrAP2SessionStateUnknown
	if _, err := client.GetCheckout(t.Context(), "chk_1"); !errors.Is(err, transport.ErrAP2SessionStateUnknown) {
		t.Fatalf("ErrAP2SessionStateUnknown over MCP err = %v, want ErrAP2SessionStateUnknown", err)
	}
	chkSvc.err = transport.ErrCapacityExceeded
	if _, err := client.GetCheckout(t.Context(), "chk_1"); !errors.Is(err, transport.ErrCapacityExceeded) {
		t.Fatalf("ErrCapacityExceeded over MCP err = %v, want ErrCapacityExceeded (CodeAppCapacityExceeded)", err)
	}
}

func TestMCPProtocolServerLifecycleAndValidationEdgeCases(t *testing.T) {
	// 1. Protocol helpers: RPCError.Error, ToolDefinitions, NewServer.
	var nilRPC *mcp.RPCError
	if nilRPC.Error() != "<nil>" {
		t.Fatalf("nil RPCError = %q", nilRPC.Error())
	}
	rpcErr := &mcp.RPCError{Code: mcp.CodeAppBadRequest, Message: "card 4111-1111-1111-1111 failed"}
	if strings.Contains(rpcErr.Error(), "4111-1111-1111-1111") {
		t.Fatalf("RPCError leaked PAN: %q", rpcErr.Error())
	}
	allDefs := mcp.ToolDefinitions()
	if len(allDefs) != 18 {
		t.Fatalf("ToolDefinitions() len = %d, want 18 (OpenRPC shopping tools including order ops)", len(allDefs))
	}
	for _, def := range allDefs {
		if !strings.Contains(string(def.InputSchema), `"ucp-agent"`) || !strings.Contains(string(def.InputSchema), `"idempotency-key"`) {
			t.Fatalf("ToolDefinitions()[%s] inputSchema missing meta schema: %s", def.Name, def.InputSchema)
		}
	}
	if mcp.ToolDefinitionsForOperations(nil, false) != nil {
		t.Fatal("ToolDefinitionsForOperations(nil) should be nil")
	}

	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_1", Title: "Beans", Price: schema.Money{Amount: 500, Currency: "USD"}}},
		locs:  []schema.Location{{ID: "loc_1", Name: "Store", Address: schema.PostalAddress{Country: "US"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}
	wrapper := transport.NewServiceWrapper(svc, transport.WithRequireUCPAgent(false))
	if mcp.NewServer(wrapper) == nil {
		t.Fatal("NewServer returned nil")
	}

	synctest.Test(t, func(t *testing.T) {
		// 2. Session TTL expiration, GET /mcp, DELETE edge cases, PUT 405, POST malformed JSON.
		handler := mcp.NewHandler(
			svc,
			mcp.WithRequireSession(true),
			mcp.WithMaxBodyBytes(1024),
			mcp.WithSessionTimeout(5*time.Second),
			mcp.WithLocalhostProtection(false),
			mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false), transport.WithClock(time.Now)),
		)
		srv := httptest.NewTestServer(t, handler)

		client, err := mcp.NewClient(
			"https://merchant.example/mcp",
			mcp.WithHTTPClient(srv.Client()),
			mcp.WithAllowPrivateNetworks(true),
			mcp.WithNegotiatedVersion(schema.SpecVersion),
			mcp.WithRetryBackoffs([]time.Duration{5 * time.Millisecond}),
			mcp.WithRequestTimeout(2*time.Second),
			mcp.WithEnableStandaloneSSE(false),
			mcp.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		// Exercise SearchCatalogPage and SearchLocationsPage + client input validation.
		catPage, err := client.SearchCatalogPage(t.Context(), &schema.CatalogSearchRequest{Limit: 1})
		if err != nil || len(catPage.Items) != 1 {
			t.Fatalf("SearchCatalogPage = (%+v, %v)", catPage, err)
		}
		locPage, err := client.SearchLocationsPage(t.Context(), &schema.LocationSearchRequest{})
		if err != nil || len(locPage.Locations) != 1 {
			t.Fatalf("SearchLocationsPage = (%+v, %v)", locPage, err)
		}

		sid := client.SessionID()

		// GET /mcp with valid session delegates to stateless sdkHandler (returns 405 Method Not Allowed).
		getReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://merchant.example/mcp", nil)
		getReq.Header.Set(mcp.HeaderSessionID, sid)
		getResp, err := srv.Client().Do(getReq)
		if err != nil {
			t.Fatalf("Do(GET /mcp): %v", err)
		}
		_ = getResp.Body.Close()
		if getResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET /mcp status = %d, want 405", getResp.StatusCode)
		}

		// GET /mcp with unknown session returns 404.
		getBadReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://merchant.example/mcp", nil)
		getBadReq.Header.Set(mcp.HeaderSessionID, "nonexistent")
		getBadResp, _ := srv.Client().Do(getBadReq)
		_ = getBadResp.Body.Close()
		if getBadResp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /mcp(unknown sid) status = %d, want 404", getBadResp.StatusCode)
		}

		// PUT /mcp returns 405 with Allow header.
		putReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://merchant.example/mcp", nil)
		putResp, _ := srv.Client().Do(putReq)
		_ = putResp.Body.Close()
		if putResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("PUT /mcp status = %d, want 405", putResp.StatusCode)
		}

		// DELETE /mcp without session header -> 400; unknown session -> 404.
		delNoSid, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://merchant.example/mcp", nil)
		delNoSidResp, _ := srv.Client().Do(delNoSid)
		_ = delNoSidResp.Body.Close()
		if delNoSidResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("DELETE(no sid) status = %d, want 400", delNoSidResp.StatusCode)
		}
		delUnknown, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://merchant.example/mcp", nil)
		delUnknown.Header.Set(mcp.HeaderSessionID, "unknown")
		delUnknownResp, _ := srv.Client().Do(delUnknown)
		_ = delUnknownResp.Body.Close()
		if delUnknownResp.StatusCode != http.StatusNotFound {
			t.Fatalf("DELETE(unknown) status = %d, want 404", delUnknownResp.StatusCode)
		}

		// Malformed POST /mcp JSON -> 400 JSON-RPC ParseError, invalid envelope -> 400 InvalidRequest, oversized -> 413.
		for _, tc := range []struct {
			body   string
			status int
		}{
			{"", http.StatusBadRequest},
			{"{bad", http.StatusBadRequest},
			{`{"jsonrpc":"1.0","id":1,"method":""}`, http.StatusBadRequest},
			{strings.Repeat("x", 1100), http.StatusRequestEntityTooLarge},
		} {
			r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/mcp", strings.NewReader(tc.body))
			resp, _ := srv.Client().Do(r)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("POST(%q) status = %d, want %d", tc.body[:min(len(tc.body), 16)], resp.StatusCode, tc.status)
			}
		}

		// Advance clock past 5s sessionTimeout -> session expires and returns ErrNotFound.
		time.Sleep(6 * time.Second)
		if _, err := client.ListTools(t.Context()); !errors.Is(err, transport.ErrNotFound) {
			t.Fatalf("ListTools after TTL expiry err = %v, want ErrNotFound", err)
		}

		// Client argument validation checks.
		if _, err := client.LookupCatalogItem(t.Context(), ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("LookupCatalogItem('') err = %v", err)
		}
		if _, err := client.LookupLocation(t.Context(), ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("LookupLocation('') err = %v", err)
		}
		if _, err := client.CreateCart(t.Context(), nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CreateCart(nil) err = %v", err)
		}
		if _, err := client.GetCart(t.Context(), ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("GetCart('') err = %v", err)
		}
		if _, err := client.UpdateCart(t.Context(), "", nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("UpdateCart('', nil) err = %v", err)
		}
		if _, err := client.CancelCart(t.Context(), ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CancelCart('') err = %v", err)
		}
		if _, err := client.CreateCheckout(t.Context(), nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CreateCheckout(nil) err = %v", err)
		}
		if _, err := client.GetCheckout(t.Context(), ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("GetCheckout('') err = %v", err)
		}
		if _, err := client.UpdateCheckout(t.Context(), "", nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("UpdateCheckout('', nil) err = %v", err)
		}
		if _, err := client.CompleteCheckout(t.Context(), "", nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CompleteCheckout('', nil) err = %v", err)
		}
		if _, err := client.CancelCheckout(t.Context(), ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CancelCheckout('') err = %v", err)
		}

		// DELETE when requireSession is false returns 204.
		statelessHandler := mcp.NewHandler(svc, mcp.WithRequireSession(false), mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false)))
		statelessSrv := httptest.NewTestServer(t, statelessHandler)
		delStateless, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://merchant.example/mcp", nil)
		delStatelessResp, err := statelessSrv.Client().Do(delStateless)
		if err != nil {
			t.Fatalf("Do(stateless DELETE): %v", err)
		}
		_ = delStatelessResp.Body.Close()
		if delStatelessResp.StatusCode != http.StatusNoContent {
			t.Fatalf("stateless DELETE status = %d, want 204", delStatelessResp.StatusCode)
		}

		// Signed GET /mcp with missing/invalid signatures returns 401.
		signedHandler := mcp.NewHandler(svc, mcp.WithRequireSession(true), mcp.WithRequireSignatures(true), mcp.WithWrapperOptions(transport.WithRequireUCPAgent(false)))
		signedSrv := httptest.NewTestServer(t, signedHandler)
		unsignedGet, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://merchant.example/mcp", nil)
		unsignedGetResp, _ := signedSrv.Client().Do(unsignedGet)
		_ = unsignedGetResp.Body.Close()
		if unsignedGetResp.StatusCode != http.StatusBadRequest && unsignedGetResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unsigned GET /mcp status = %d, want 400 or 401", unsignedGetResp.StatusCode)
		}

		// Text-only Content tool result (no StructuredContent) is decoded cleanly by mcp.Client.
		textOnlySrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req mcp.RPCRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Method == mcp.MethodNotificationsInitialized {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if req.Method == mcp.MethodInitialize {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"t","version":"1"}}}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"content":[{"type":"text","text":"{\"id\":\"loc_text\",\"name\":\"Text Store\",\"address\":{\"country\":\"US\"}}"}]}}`)
		}))
		textClient, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(textOnlySrv.Client()))
		if err != nil {
			t.Fatalf("NewClient(textOnly): %v", err)
		}
		defer func() { _ = textClient.Close() }()
		if loc, err := textClient.LookupLocation(t.Context(), "loc_text"); err != nil || loc.ID != "loc_text" {
			t.Fatalf("text-only LookupLocation = (%+v, %v)", loc, err)
		}

		// Exercise dispatchTool invalid-argument and unknown-tool error branches via raw JSON-RPC calls.
		rawClient := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "err-probe", Version: "1.0"}, nil)
		rawSess, err := rawClient.Connect(t.Context(), &sdkmcp.StreamableClientTransport{
			Endpoint:             "https://merchant.example/mcp",
			HTTPClient:           statelessSrv.Client(),
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("rawClient.Connect: %v", err)
		}
		defer func() { _ = rawSess.Close() }()
		for _, badCall := range []struct {
			name string
			args map[string]any
		}{
			{"unknown_tool", map[string]any{}},
			{mcp.ToolLookupCatalogItem, map[string]any{}},
			{mcp.ToolLookupLocation, map[string]any{"id": ""}},
			{mcp.ToolGetCart, map[string]any{}},
			{mcp.ToolUpdateCart, map[string]any{"id": "c1", "line_items": "bad"}},
			{mcp.ToolCancelCart, map[string]any{}},
			{mcp.ToolCreateCheckout, map[string]any{"currency": 123}},
			{mcp.ToolGetCheckout, map[string]any{}},
			{mcp.ToolUpdateCheckout, map[string]any{"id": "k1", "line_items": "bad"}},
			{mcp.ToolCompleteCheckout, map[string]any{"id": "k1", "payment_data": "bad"}},
			{mcp.ToolCancelCheckout, map[string]any{}},
		} {
			if _, cErr := rawSess.CallTool(t.Context(), &sdkmcp.CallToolParams{
				Name:      badCall.name,
				Arguments: badCall.args,
			}); cErr == nil {
				t.Fatalf("expected error for bad tool call %s(%v)", badCall.name, badCall.args)
			}
		}

		// Test SearchLocations multi-page pagination & SSE recoverable decline telemetry.
		var locCalls int
		locPageSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var req mcp.RPCRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Method == mcp.MethodNotificationsInitialized {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			if req.Method == mcp.MethodInitialize {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"t","version":"1"}}}`)
				return
			}
			if req.Method != mcp.MethodToolsCall {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{}}`)
				return
			}
			locCalls++
			if locCalls == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"content":[{"type":"text","text":"{\"locations\":[{\"id\":\"loc_p1\",\"name\":\"P1\",\"address\":{\"country\":\"US\"}}],\"next_cursor\":\"p2\"}"}],"structuredContent":{"locations":[{"id":"loc_p1","name":"P1","address":{"country":"US"}}],"next_cursor":"p2"}}}`)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"structuredContent\":{\"locations\":[{\"id\":\"loc_p2\",\"name\":\"P2\",\"address\":{\"country\":\"US\"}}]}}}\n\n")
		}))
		locClient, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(locPageSrv.Client()))
		if err != nil {
			t.Fatalf("NewClient(locPage): %v", err)
		}
		defer func() { _ = locClient.Close() }()
		var locIDs []string
		for l, lErr := range locClient.SearchLocations(t.Context(), &schema.LocationSearchRequest{Limit: 1}) {
			if lErr != nil {
				t.Fatalf("SearchLocations: %v", lErr)
			}
			locIDs = append(locIDs, l.ID)
		}
		if !slices.Equal(locIDs, []string{"loc_p1", "loc_p2"}) {
			t.Fatalf("SearchLocations IDs = %v, want [loc_p1 loc_p2]", locIDs)
		}
	})
}

func TestMCPSessionIsolationAcrossMultiAgentKeyResolver(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	privA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	privB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(B): %v", err)
	}
	twoKeyResolver := func(_ context.Context, keyID string) (*ecdsa.PublicKey, error) {
		switch keyID {
		case "agent-a-k1":
			return &privA.PublicKey, nil
		case "agent-b-k1":
			return &privB.PublicKey, nil
		default:
			return nil, signing.ErrKeyNotFound
		}
	}

	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
			},
		},
	}
	stub := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_1", Title: "Coffee"}},
		carts: map[string]schema.Cart{},
		chks:  map[string]schema.Checkout{},
	}
	handler := mcp.NewHandler(
		stub,
		mcp.WithRequireSession(true),
		mcp.WithVerifySignatures(signing.VerifyOptions{
			Resolver: twoKeyResolver,
			Clock:    clock,
		}),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithRequireUCPAgent(false),
			transport.WithClock(clock),
		),
	)
	srv := httptest.NewTestServer(t, handler)
	endpoint := "https://merchant.example/mcp"
	agentAHeader := `profile="https://agent-a.example/.well-known/ucp"`

	doSigned := func(method, body, sid, keyID string, priv *ecdsa.PrivateKey, covered []string) *http.Response {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, endpoint, bodyReader)
		if err != nil {
			t.Fatalf("NewRequest(%s): %v", method, err)
		}
		req.Host = "merchant.example"
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("UCP-Agent", agentAHeader)
		if sid != "" {
			req.Header.Set(mcp.HeaderSessionID, sid)
		}
		if err := signing.SignRequest(req, signing.SignOptions{
			KeyID:             keyID,
			PrivateKey:        priv,
			Clock:             clock,
			CoveredComponents: covered,
		}); err != nil {
			t.Fatalf("SignRequest(%s, %s): %v", method, keyID, err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do(%s, %s): %v", method, keyID, err)
		}
		return resp
	}

	// 1. Agent A initializes an MCP session and receives sidA.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agent-a","version":"1.0"}}}`
	initResp := doSigned(http.MethodPost, initBody, "", "agent-a-k1", privA, nil)
	_, _ = io.ReadAll(initResp.Body)
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("Agent A initialize status = %d, want 200", initResp.StatusCode)
	}
	sidA := initResp.Header.Get(mcp.HeaderSessionID)
	if sidA == "" {
		t.Fatal("Agent A initialize did not return Mcp-Session-Id")
	}

	// 2. Agent B attempts POST, GET, and DELETE targeting sidA with Agent A's UCP-Agent header,
	// both omitting "ucp-agent" from Signature-Input and signing "ucp-agent" with Agent B's key.
	toolsListBody := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	cases := []struct {
		name    string
		method  string
		body    string
		covered []string
	}{
		{"POST unsigned ucp-agent", http.MethodPost, toolsListBody, []string{"@method", "@authority", "@path", "content-digest"}},
		{"GET unsigned ucp-agent", http.MethodGet, "", []string{"@method", "@authority", "@path"}},
		{"DELETE unsigned ucp-agent", http.MethodDelete, "", []string{"@method", "@authority", "@path"}},
		{"POST signed ucp-agent by Agent B", http.MethodPost, toolsListBody, nil},
		{"GET signed ucp-agent by Agent B", http.MethodGet, "", []string{"@method", "@authority", "@path", "ucp-agent"}},
		{"DELETE signed ucp-agent by Agent B", http.MethodDelete, "", []string{"@method", "@authority", "@path", "ucp-agent"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doSigned(tc.method, tc.body, sidA, "agent-b-k1", privB, tc.covered)
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("Agent B %s status = %d, want 401", tc.name, resp.StatusCode)
			}
		})
	}

	// 3. Agent A's session must remain active after Agent B's rejected attempts.
	followResp := doSigned(http.MethodPost, toolsListBody, sidA, "agent-a-k1", privA, nil)
	_, _ = io.ReadAll(followResp.Body)
	_ = followResp.Body.Close()
	if followResp.StatusCode != http.StatusOK {
		t.Fatalf("Agent A follow-up tools/list status = %d, want 200", followResp.StatusCode)
	}
}

func TestMCPWithSessionStoreAutoEnablesSessionEnforcement(t *testing.T) {
	t.Parallel()

	handlers := transport.Handlers{
		Checkout: &mcpCheckoutOnlySvc{chks: make(map[string]schema.Checkout)},
	}
	merchantProf, err := transport.BuildMerchantProfile("https://merchant.example", schema.SpecVersion, handlers)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	wrapperOpts := mcp.WithWrapperOptions(
		transport.WithMerchantProfile(merchantProf),
		transport.WithRequireUCPAgent(false),
	)

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agent","version":"1.0"}}}`
	toolsListBody := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`

	doReq := func(h http.Handler, method, body, sid string) *httptest.ResponseRecorder {
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req := httptest.NewRequestWithContext(t.Context(), method, "https://merchant.example/mcp", rBody)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
		} else if method == http.MethodGet {
			req.Header.Set("Accept", "text/event-stream")
		}
		if sid != "" {
			req.Header.Set(mcp.HeaderSessionID, sid)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("AutoEnabledWithoutWithRequireSession", func(t *testing.T) {
		store := newSharedTestSessionStore()
		h := mcp.NewHandlerFromHandlers(handlers, mcp.WithSessionStore(store), wrapperOpts)

		// POST tools/list without Mcp-Session-Id is rejected.
		if rec := doReq(h, http.MethodPost, toolsListBody, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("POST tools/list without session status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
		}
		// GET without Mcp-Session-Id is rejected.
		if rec := doReq(h, http.MethodGet, "", ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("GET without session status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
		}
		// DELETE without Mcp-Session-Id is rejected.
		if rec := doReq(h, http.MethodDelete, "", ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("DELETE without session status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
		}

		// Initialize mints a session persisted in store.
		initRec := doReq(h, http.MethodPost, initBody, "")
		if initRec.Code != http.StatusOK {
			t.Fatalf("POST initialize status = %d, want 200 (body=%s)", initRec.Code, initRec.Body.String())
		}
		sid := initRec.Header().Get(mcp.HeaderSessionID)
		if sid == "" {
			t.Fatal("expected non-empty Mcp-Session-Id from initialize")
		}

		// POST tools/list with valid session succeeds.
		if rec := doReq(h, http.MethodPost, toolsListBody, sid); rec.Code != http.StatusOK {
			t.Fatalf("POST tools/list with valid session status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}

		// DELETE with valid session terminates it in store.
		if rec := doReq(h, http.MethodDelete, "", sid); rec.Code != http.StatusNoContent {
			t.Fatalf("DELETE with valid session status = %d, want 204 (body=%s)", rec.Code, rec.Body.String())
		}

		// Subsequent POST and GET with deleted session are rejected.
		if rec := doReq(h, http.MethodPost, toolsListBody, sid); rec.Code != http.StatusNotFound {
			t.Fatalf("POST tools/list after DELETE status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
		}
		if rec := doReq(h, http.MethodGet, "", sid); rec.Code != http.StatusNotFound {
			t.Fatalf("GET after DELETE status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("ExplicitWithRequireSessionFalseOverrides", func(t *testing.T) {
		orders := []struct {
			name string
			opts []mcp.ServerOption
		}{
			{
				name: "StoreThenDisable",
				opts: []mcp.ServerOption{mcp.WithSessionStore(newSharedTestSessionStore()), mcp.WithRequireSession(false), wrapperOpts},
			},
			{
				name: "DisableThenStore",
				opts: []mcp.ServerOption{mcp.WithRequireSession(false), mcp.WithSessionStore(newSharedTestSessionStore()), wrapperOpts},
			},
		}
		for _, tc := range orders {
			t.Run(tc.name, func(t *testing.T) {
				h := mcp.NewHandlerFromHandlers(handlers, tc.opts...)
				if rec := doReq(h, http.MethodPost, toolsListBody, ""); rec.Code != http.StatusOK {
					t.Fatalf("POST tools/list with RequireSession(false) status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
				}
				if rec := doReq(h, http.MethodDelete, "", ""); rec.Code != http.StatusNoContent {
					t.Fatalf("DELETE with RequireSession(false) status = %d, want 204 (body=%s)", rec.Code, rec.Body.String())
				}
			})
		}
	})
}

type staticTracePropagatorHook struct {
	telemetry.NopHook
	traceparent string
	tracestate  string
}

func (h *staticTracePropagatorHook) ExtractHTTP(ctx context.Context, _ http.Header) context.Context {
	return ctx
}

func (h *staticTracePropagatorHook) InjectHTTP(_ context.Context, hdr http.Header) {
	if h.traceparent != "" {
		hdr.Set(mcp.MetaTraceparentKey, h.traceparent)
	}
	if h.tracestate != "" {
		hdr.Set(mcp.MetaTracestateKey, h.tracestate)
	}
}

func (h *staticTracePropagatorHook) ExtractMeta(ctx context.Context, _ map[string]any) context.Context {
	return ctx
}

func (h *staticTracePropagatorHook) InjectMeta(_ context.Context, meta map[string]any) {
	if h.traceparent != "" {
		meta[mcp.MetaTraceparentKey] = h.traceparent
	}
	if h.tracestate != "" {
		meta[mcp.MetaTracestateKey] = h.tracestate
	}
}

func TestMCPArgumentsMetaExtractionAndInjection(t *testing.T) {
	t.Parallel()

	// Missing meta leaves bytes untouched.
	orig := json.RawMessage(`{"id":"chk_1","com.vendor.ext":{"raw":12.50,"arr":[1,2]}}`)
	stripped, meta, err := mcp.ExtractArgumentsMeta(orig)
	if err != nil || meta != nil || string(stripped) != string(orig) {
		t.Fatalf("ExtractArgumentsMeta(no meta) = (%s, %+v, %v), want untouched", stripped, meta, err)
	}

	// Empty and null arguments.
	for _, raw := range []json.RawMessage{nil, json.RawMessage(""), json.RawMessage("null")} {
		s, m, err := mcp.ExtractArgumentsMeta(raw)
		if err != nil || m != nil || string(s) != string(raw) {
			t.Fatalf("ExtractArgumentsMeta(%q) = (%q, %+v, %v)", raw, s, m, err)
		}
	}

	// Null meta strips the "meta" key cleanly while preserving nested custom bytes.
	withNullMeta := json.RawMessage(`{"id":"chk_1","meta":null,"com.vendor.ext":{"raw":12.50}}`)
	stripped, meta, err = mcp.ExtractArgumentsMeta(withNullMeta)
	if err != nil || meta != nil {
		t.Fatalf("ExtractArgumentsMeta(meta:null) = (%s, %+v, %v)", stripped, meta, err)
	}
	if strings.Contains(string(stripped), `"meta"`) || !strings.Contains(string(stripped), `{"raw":12.50}`) {
		t.Fatalf("ExtractArgumentsMeta(meta:null) stripped = %s", stripped)
	}

	// Round-trip InjectArgumentsMeta -> ExtractArgumentsMeta preserves nested custom fields byte-for-byte.
	injected, err := mcp.InjectArgumentsMeta(orig, &mcp.ArgumentsMeta{
		UCPAgent: &mcp.ArgumentsMetaAgent{
			Profile: "https://agent.example/.well-known/ucp",
			Version: schema.SpecVersion,
		},
		IdempotencyKey: "idem-roundtrip-1",
	})
	if err != nil {
		t.Fatalf("InjectArgumentsMeta: %v", err)
	}
	if !strings.Contains(string(injected), `"ucp-agent"`) || !strings.Contains(string(injected), `"idempotency-key":"idem-roundtrip-1"`) {
		t.Fatalf("InjectArgumentsMeta output missing canonical keys: %s", injected)
	}
	if !strings.Contains(string(injected), `{"raw":12.50,"arr":[1,2]}`) {
		t.Fatalf("InjectArgumentsMeta altered nested custom bytes: %s", injected)
	}
	stripped, meta, err = mcp.ExtractArgumentsMeta(injected)
	if err != nil {
		t.Fatalf("ExtractArgumentsMeta(roundtrip): %v", err)
	}
	if meta == nil || meta.UCPAgent == nil ||
		meta.UCPAgent.Profile != "https://agent.example/.well-known/ucp" ||
		meta.UCPAgent.Version != schema.SpecVersion ||
		meta.IdempotencyKey != "idem-roundtrip-1" {
		t.Fatalf("ExtractArgumentsMeta(roundtrip) unexpected meta = %+v", meta)
	}
	if strings.Contains(string(stripped), `"meta"`) || !strings.Contains(string(stripped), `{"raw":12.50,"arr":[1,2]}`) {
		t.Fatalf("ExtractArgumentsMeta(roundtrip) stripped = %s", stripped)
	}

	// Inject into empty/null base creates object with meta.
	emptyInjected, err := mcp.InjectArgumentsMeta(nil, &mcp.ArgumentsMeta{IdempotencyKey: "idem-empty"})
	if err != nil || !strings.Contains(string(emptyInjected), `"idempotency-key":"idem-empty"`) {
		t.Fatalf("InjectArgumentsMeta(nil) = (%s, %v)", emptyInjected, err)
	}
	// Nil/empty meta returns original bytes untouched.
	noOp, err := mcp.InjectArgumentsMeta(orig, &mcp.ArgumentsMeta{})
	if err != nil || string(noOp) != string(orig) {
		t.Fatalf("InjectArgumentsMeta(empty) = (%s, %v)", noOp, err)
	}

	// Invalid arguments / non-object meta rejected.
	for _, bad := range []string{
		`{bad`,
		`[1,2,3]`,
		`{"id":"chk_1","meta":"not-an-object"}`,
		`{"id":"chk_1","meta":[]}`,
		`{"id":"chk_1","meta":{"ucp-agent":"bad-string"}}`,
	} {
		if _, _, err := mcp.ExtractArgumentsMeta(json.RawMessage(bad)); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("ExtractArgumentsMeta(%s) err = %v, want ErrInvalidRequest", bad, err)
		}
	}
}

func TestMCPClientEmitsArgumentsMetaAndTraceOnlyInUnderscoreMeta(t *testing.T) {
	t.Parallel()

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}
	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_1", Title: "Beans", Price: schema.Money{Amount: 1500, Currency: "USD"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}
	inner := mcp.NewHandler(
		svc,
		mcp.WithRequireSession(false),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)

	var (
		mu             sync.Mutex
		capturedBodies [][]byte
	)
	spyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		capturedBodies = append(capturedBodies, body)
		mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		inner.ServeHTTP(w, r)
	})
	srv := httptest.NewTestServer(t, spyHandler)

	traceHook := &staticTracePropagatorHook{
		traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		tracestate:  "vendor=1",
	}
	client, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		mcp.WithNegotiatedVersion(schema.SpecVersion),
		mcp.WithTelemetryHook(traceHook),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx := transport.WithIdempotencyKey(t.Context(), "idem-wire-check-1")
	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	// Also invoke an ID-only operation (get_checkout) to confirm "meta" is stripped
	// before strict idOnlySchema (additionalProperties: false) validation.
	if got, err := client.GetCheckout(t.Context(), chk.ID); err != nil || got.ID != chk.ID {
		t.Fatalf("GetCheckout = (%+v, %v)", got, err)
	}

	mu.Lock()
	defer mu.Unlock()

	var createCallParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      map[string]any  `json:"_meta"`
	}
	foundCreate := false
	for _, b := range capturedBodies {
		var rpc mcp.RPCRequest
		if json.Unmarshal(b, &rpc) == nil && rpc.Method == mcp.MethodToolsCall {
			if err := json.Unmarshal(rpc.Params, &createCallParams); err == nil && createCallParams.Name == mcp.ToolCreateCheckout {
				foundCreate = true
				break
			}
		}
	}
	if !foundCreate {
		t.Fatal("did not capture create_checkout tools/call JSON-RPC payload")
	}

	// params._meta must carry W3C trace context ONLY (no legacy "ucp" key).
	if _, hasLegacyUCP := createCallParams.Meta["ucp"]; hasLegacyUCP {
		t.Fatalf("params._meta must not contain legacy ucp key: %+v", createCallParams.Meta)
	}
	if createCallParams.Meta[mcp.MetaTraceparentKey] != traceHook.traceparent ||
		createCallParams.Meta[mcp.MetaTracestateKey] != traceHook.tracestate {
		t.Fatalf("params._meta missing W3C trace context: %+v", createCallParams.Meta)
	}

	// params.arguments.meta must carry canonical ucp-agent and idempotency-key.
	stripped, argsMeta, err := mcp.ExtractArgumentsMeta(createCallParams.Arguments)
	if err != nil {
		t.Fatalf("ExtractArgumentsMeta: %v", err)
	}
	if argsMeta == nil || argsMeta.UCPAgent == nil ||
		argsMeta.UCPAgent.Profile != "https://agent.example/.well-known/ucp" ||
		argsMeta.UCPAgent.Version != schema.SpecVersion ||
		argsMeta.IdempotencyKey != "idem-wire-check-1" {
		t.Fatalf("unexpected params.arguments.meta: %+v (raw=%s)", argsMeta, createCallParams.Arguments)
	}
	if strings.Contains(string(stripped), `"meta"`) {
		t.Fatalf("stripped arguments still contain meta: %s", stripped)
	}
}

func TestMCPServerRejectsConflictingAgentHeadersAndLegacyMetaOption(t *testing.T) {
	t.Parallel()

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				schema.CapabilityCartID:    {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"}},
			},
		},
	}
	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_1", Title: "Beans", Price: schema.Money{Amount: 1500, Currency: "USD"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}
	wrapperOpt := mcp.WithWrapperOptions(
		transport.WithMerchantProfile(prof),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return prof, nil
		}),
	)

	strictHandler := mcp.NewHandler(svc, mcp.WithRequireSession(false), wrapperOpt)
	legacyHandler := mcp.NewHandler(svc, mcp.WithRequireSession(false), mcp.WithAcceptLegacyMeta(true), wrapperOpt)

	postCall := func(h http.Handler, body string, headers map[string]string) mcp.RPCResponse {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://merchant.example/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var resp mcp.RPCResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Unmarshal RPC response (status=%d, body=%s): %v", rec.Code, rec.Body.String(), err)
		}
		return resp
	}

	// 1. Conflicting HTTP UCP-Agent header vs params.arguments.meta.ucp-agent.profile -> rejected.
	conflictBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_catalog","arguments":{"query":"beans","meta":{"ucp-agent":{"profile":"https://agent-b.example/.well-known/ucp"}}}}}`
	resp := postCall(strictHandler, conflictBody, map[string]string{
		"UCP-Agent": `profile="https://agent-a.example/.well-known/ucp"`,
	})
	if resp.Error == nil || resp.Error.Code != mcp.CodeInvalidParams {
		t.Fatalf("conflicting UCP-Agent vs arguments.meta resp = %+v, want invalid params error", resp)
	}

	// 2. Conflicting params.arguments.meta vs legacy params._meta.ucp -> rejected in both strict and legacy modes.
	bothConflictBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_catalog","arguments":{"query":"beans","meta":{"ucp-agent":{"profile":"https://agent-a.example/.well-known/ucp"}}},"_meta":{"ucp":{"profile":"https://agent-b.example/.well-known/ucp"}}}}`
	for name, h := range map[string]http.Handler{"strict": strictHandler, "legacy": legacyHandler} {
		r := postCall(h, bothConflictBody, nil)
		if r.Error == nil || r.Error.Code != mcp.CodeInvalidParams {
			t.Fatalf("%s: conflicting arguments.meta vs _meta.ucp resp = %+v, want invalid params error", name, r)
		}
	}

	// 3. Conflicting idempotency keys across arguments.meta and _meta.ucp -> rejected.
	idemConflictBody := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_cart","arguments":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}],"meta":{"ucp-agent":{"profile":"https://agent-a.example/.well-known/ucp"},"idempotency-key":"idem-a"}},"_meta":{"ucp":{"idempotency_key":"idem-b"}}}}`
	if r := postCall(legacyHandler, idemConflictBody, nil); r.Error == nil || r.Error.Code != mcp.CodeInvalidParams {
		t.Fatalf("conflicting idempotency-key resp = %+v, want invalid params error", r)
	}

	// 4. Legacy-only params._meta.ucp (no UCP-Agent header, no arguments.meta):
	// rejected in default strict mode, accepted when WithAcceptLegacyMeta(true).
	legacyOnlyBody := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_cart","arguments":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]},"_meta":{"ucp":{"profile":"https://agent-a.example/.well-known/ucp","idempotency_key":"idem-legacy-1"}}}}`
	if r := postCall(strictHandler, legacyOnlyBody, nil); r.Error == nil {
		t.Fatalf("strict mode should reject legacy-only _meta.ucp without UCP-Agent, got result=%s", r.Result)
	}
	if r := postCall(legacyHandler, legacyOnlyBody, nil); r.Error != nil {
		t.Fatalf("WithAcceptLegacyMeta(true) rejected legacy-only _meta.ucp: %+v", r.Error)
	}
	if svc.lastCallMeta == nil || svc.lastCallMeta.IdempotencyKey != "idem-legacy-1" {
		t.Fatalf("WithAcceptLegacyMeta(true) did not propagate legacy idempotency key: %+v", svc.lastCallMeta)
	}
}

func TestClientInitializeLeaderCancelDoesNotPoisonWaiter(t *testing.T) {
	t.Parallel()

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
			},
		},
	}
	svc := &stubMCPMerchant{
		items: []schema.CatalogItem{{ID: "sku_1", Title: "Beans", Price: schema.Money{Amount: 1500, Currency: "USD"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}
	inner := mcp.NewHandler(
		svc,
		mcp.WithRequireSession(false),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)

	var initCount atomic.Int32
	initStarted := make(chan struct{})
	releaseInit := make(chan struct{})
	var startOnce sync.Once

	spyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var rpc mcp.RPCRequest
		if json.Unmarshal(body, &rpc) == nil && rpc.Method == mcp.MethodInitialize {
			initCount.Add(1)
			startOnce.Do(func() { close(initStarted) })
			select {
			case <-releaseInit:
			case <-r.Context().Done():
				return
			}
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		inner.ServeHTTP(w, r)
	})
	srv := httptest.NewTestServer(t, spyHandler)

	client, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		mcp.WithNegotiatedVersion(schema.SpecVersion),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	defer cancelLeader()

	leaderErrCh := make(chan error, 1)
	go func() {
		_, callErr := client.ListTools(leaderCtx)
		leaderErrCh <- callErr
	}()

	select {
	case <-initStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for leader initialize handshake to start")
	}

	type waiterResult struct {
		tools []mcp.ToolDefinition
		err   error
	}
	waiterResCh := make(chan waiterResult, 1)
	go func() {
		tools, callErr := client.ListTools(t.Context())
		waiterResCh <- waiterResult{tools: tools, err: callErr}
	}()

	cancelLeader()

	select {
	case leaderErr := <-leaderErrCh:
		if !errors.Is(leaderErr, context.Canceled) {
			t.Fatalf("leader ListTools err = %v, want context.Canceled", leaderErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for canceled leader to return")
	}

	close(releaseInit)

	select {
	case res := <-waiterResCh:
		if res.err != nil {
			t.Fatalf("waiter ListTools err = %v, want nil", res.err)
		}
		if len(res.tools) == 0 {
			t.Fatal("waiter ListTools returned no tools")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for coalesced waiter to succeed")
	}

	if got := initCount.Load(); got != 1 {
		t.Fatalf("upstream initialize count = %d, want 1", got)
	}
}

func TestClientInitializePreCanceledContextSkipsHandshake(t *testing.T) {
	t.Parallel()

	var reqCount atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reqCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	client, err := mcp.NewClient(
		"https://merchant.example/mcp",
		mcp.WithHTTPClient(srv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		mcp.WithNegotiatedVersion(schema.SpecVersion),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := client.ListTools(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListTools(canceledCtx) err = %v, want context.Canceled", err)
	}
	if _, err := client.Initialize(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Initialize(canceledCtx) err = %v, want context.Canceled", err)
	}
	if got := reqCount.Load(); got != 0 {
		t.Fatalf("upstream request count = %d, want 0", got)
	}
}

func TestMCPStandaloneGETSSEDisarmsHeaderTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const reqTimeout = 50 * time.Millisecond

		getConnected := make(chan struct{})
		sendEvent := make(chan struct{})
		eventSent := make(chan error, 1)
		getDone := make(chan struct{})

		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				defer close(getDone)
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				flusher, ok := w.(http.Flusher)
				if !ok {
					eventSent <- errors.New("response writer does not implement http.Flusher")
					return
				}
				flusher.Flush()
				close(getConnected)

				select {
				case <-sendEvent:
					if err := r.Context().Err(); err != nil {
						eventSent <- err
						return
					}
					if _, err := io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"); err != nil {
						eventSent <- err
						return
					}
					flusher.Flush()
					eventSent <- nil
				case <-r.Context().Done():
					eventSent <- r.Context().Err()
					return
				}
				<-r.Context().Done()
			case http.MethodDelete:
				w.WriteHeader(http.StatusNoContent)
			case http.MethodPost:
				var req mcp.RPCRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				switch req.Method {
				case mcp.MethodNotificationsInitialized:
					w.WriteHeader(http.StatusAccepted)
				case mcp.MethodInitialize:
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set(mcp.HeaderSessionID, "sess-standalone-sse")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"sse-test","version":"1.0"}}}`)
				default:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"tools":[]}}`)
				}
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))

		cli, err := mcp.NewClient(
			"https://merchant.example/mcp",
			mcp.WithHTTPClient(srv.Client()),
			mcp.WithEnableStandaloneSSE(true),
			mcp.WithRequestTimeout(reqTimeout),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		if _, err := cli.Initialize(t.Context()); err != nil {
			t.Fatalf("Initialize: %v", err)
		}

		<-getConnected
		// Wait well past RequestTimeout to verify the header timer was disarmed.
		time.Sleep(3 * reqTimeout)
		close(sendEvent)

		if err := <-eventSent; err != nil {
			t.Fatalf("standalone GET SSE failed past header timeout: %v", err)
		}
		if tools, err := cli.ListTools(t.Context()); err != nil || len(tools) != 0 {
			t.Fatalf("ListTools after standalone SSE event = (%v, %v)", tools, err)
		}
		if err := cli.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		<-getDone
	})
}

func TestMCPPostSSEIncrementalDeliveryAndLargeStream(t *testing.T) {
	t.Run("IncrementalDeliveryBeforeEOFAndPastHeaderTimeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const reqTimeout = 50 * time.Millisecond

			releaseStream := make(chan struct{})
			streamClosed := make(chan struct{})

			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				var req mcp.RPCRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				switch req.Method {
				case mcp.MethodNotificationsInitialized:
					w.WriteHeader(http.StatusAccepted)
				case mcp.MethodInitialize:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"sse-post","version":"1.0"}}}`)
				case mcp.MethodToolsCall:
					defer close(streamClosed)
					w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
					w.WriteHeader(http.StatusOK)
					flusher, ok := w.(http.Flusher)
					if !ok {
						http.Error(w, "flusher unsupported", http.StatusInternalServerError)
						return
					}
					flusher.Flush()

					// Sleep past RequestTimeout after headers are flushed.
					time.Sleep(3 * reqTimeout)
					_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"structuredContent\":{\"id\":\"chk_stream_1\",\"status\":\"completed\",\"currency\":\"USD\",\"line_items\":[],\"totals\":[]}}}\n\n")
					flusher.Flush()

					// Hold the HTTP response stream open until the client finishes decoding.
					select {
					case <-releaseStream:
					case <-r.Context().Done():
					}
				default:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{}}`)
				}
			}))

			cli, err := mcp.NewClient(
				"https://merchant.example/mcp",
				mcp.WithHTTPClient(srv.Client()),
				mcp.WithRequestTimeout(reqTimeout),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			chk, err := cli.GetCheckout(t.Context(), "chk_stream_1")
			if err != nil {
				close(releaseStream)
				t.Fatalf("GetCheckout over streaming POST SSE: %v", err)
			}
			if chk.ID != "chk_stream_1" || chk.Status != "completed" {
				close(releaseStream)
				t.Fatalf("unexpected checkout: %+v", chk)
			}

			close(releaseStream)
			_ = cli.Close()
			<-streamClosed
		})
	})

	t.Run("ExceedsDefaultMaxResponseBytes", func(t *testing.T) {
		t.Parallel()

		// Stream > 4 MiB total across bounded SSE frames, followed by the tool result.
		paddingChunk := ": " + strings.Repeat("a", 32*1024) + "\n\n"
		repeatCount := int(transport.DefaultMaxResponseBytes/int64(len(paddingChunk))) + 8

		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			var req mcp.RPCRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			switch req.Method {
			case mcp.MethodNotificationsInitialized:
				w.WriteHeader(http.StatusAccepted)
			case mcp.MethodInitialize:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"sse-large","version":"1.0"}}}`)
			case mcp.MethodToolsCall:
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				flusher, _ := w.(http.Flusher)
				for range repeatCount {
					if _, err := io.WriteString(w, paddingChunk); err != nil {
						return
					}
					if flusher != nil {
						flusher.Flush()
					}
				}
				_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"structuredContent\":{\"id\":\"chk_large_sse\",\"status\":\"completed\",\"currency\":\"USD\",\"line_items\":[],\"totals\":[]}}}\n\n")
				if flusher != nil {
					flusher.Flush()
				}
			default:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{}}`)
			}
		}))

		cli, err := mcp.NewClient("https://merchant.example/mcp", mcp.WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = cli.Close() }()

		chk, err := cli.GetCheckout(t.Context(), "chk_large_sse")
		if err != nil {
			t.Fatalf("GetCheckout over >4 MiB POST SSE failed: %v", err)
		}
		if chk.ID != "chk_large_sse" {
			t.Fatalf("chk.ID = %q, want chk_large_sse", chk.ID)
		}
	})
}

type timeoutEventSpy struct {
	telemetry.NopHook
	mu     sync.Mutex
	events []telemetry.TransportEvent
}

func (s *timeoutEventSpy) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func TestMCPNonSSEStillEnforcesHeaderAndBodyTimeout(t *testing.T) {
	t.Run("HeaderTimeoutMapsToDeadlineExceeded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const reqTimeout = 50 * time.Millisecond
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(5 * reqTimeout):
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
				case <-r.Context().Done():
				}
			}))

			spy := &timeoutEventSpy{}
			cli, err := mcp.NewClient(
				"https://merchant.example/mcp",
				mcp.WithHTTPClient(srv.Client()),
				mcp.WithRequestTimeout(reqTimeout),
				mcp.WithTelemetryHook(spy),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if _, err = cli.Initialize(t.Context()); err == nil {
				t.Fatal("expected Initialize header timeout error, got nil")
			}
			spy.mu.Lock()
			defer spy.mu.Unlock()
			if len(spy.events) == 0 {
				t.Fatal("expected telemetry event for timed-out request")
			}
			rtErr := spy.events[0].Err
			if !errors.Is(rtErr, context.DeadlineExceeded) {
				t.Fatalf("round-trip header timeout err = %v, want context.DeadlineExceeded", rtErr)
			}
			if errors.Is(rtErr, context.Canceled) {
				t.Fatalf("round-trip header timeout err should not wrap context.Canceled: %v", rtErr)
			}
		})
	})

	t.Run("BodyTimeoutMapsToDeadlineExceeded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const reqTimeout = 50 * time.Millisecond
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0",`)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				select {
				case <-time.After(5 * reqTimeout):
				case <-r.Context().Done():
					panic(http.ErrAbortHandler)
				}
			}))

			spy := &timeoutEventSpy{}
			cli, err := mcp.NewClient(
				"https://merchant.example/mcp",
				mcp.WithHTTPClient(srv.Client()),
				mcp.WithRequestTimeout(reqTimeout),
				mcp.WithTelemetryHook(spy),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if _, err = cli.Initialize(t.Context()); err == nil {
				t.Fatal("expected Initialize body timeout error, got nil")
			}
			spy.mu.Lock()
			defer spy.mu.Unlock()
			if len(spy.events) == 0 {
				t.Fatal("expected telemetry event for timed-out request")
			}
			rtErr := spy.events[0].Err
			if !errors.Is(rtErr, context.DeadlineExceeded) {
				t.Fatalf("round-trip body timeout err = %v, want context.DeadlineExceeded", rtErr)
			}
			if errors.Is(rtErr, context.Canceled) {
				t.Fatalf("round-trip body timeout err should not wrap context.Canceled: %v", rtErr)
			}
		})
	})
}
