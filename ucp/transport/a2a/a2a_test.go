package a2a_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ap2a2a "ap2.abcubed3.dev/a2a"
	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
)

type stubA2AMerchant struct {
	mu            sync.Mutex
	items         []schema.CatalogItem
	locs          []schema.Location
	carts         map[string]schema.Cart
	chks          map[string]schema.Checkout
	orders        map[string]schema.Order
	nextSeq       int
	declineErr    error
	initialStatus string
	lastCall      *transport.CallContext
}

func newStubA2AMerchant() *stubA2AMerchant {
	return &stubA2AMerchant{
		items: []schema.CatalogItem{
			{ID: "sku_1", SKU: "COF-001", Title: "Espresso Beans", Price: schema.Money{Amount: 1850, Currency: "USD"}, InStock: true},
			{ID: "sku_2", SKU: "TEA-002", Title: "Matcha Tin", Price: schema.Money{Amount: 2400, Currency: "USD"}, InStock: true},
			{ID: "sku_3", SKU: "MUG-003", Title: "Ceramic Mug", Price: schema.Money{Amount: 3200, Currency: "USD"}, InStock: true},
		},
		locs: []schema.Location{
			{ID: "loc_1", Name: "Downtown Roastery", Address: schema.PostalAddress{Country: "US"}},
			{ID: "loc_2", Name: "Harbor Cafe", Address: schema.PostalAddress{Country: "US"}},
		},
		carts:         make(map[string]schema.Cart),
		chks:          make(map[string]schema.Checkout),
		orders:        make(map[string]schema.Order),
		initialStatus: "incomplete",
	}
}

func (m *stubA2AMerchant) recordCall(ctx context.Context) {
	if call, ok := transport.CallFromContext(ctx); ok {
		m.mu.Lock()
		m.lastCall = call
		m.mu.Unlock()
	}
}

func (m *stubA2AMerchant) SearchCatalog(ctx context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	m.recordCall(ctx)
	offset := 0
	if req.Cursor == "page2" {
		offset = 2
	}
	end := min(offset+2, len(m.items))
	next := ""
	if end < len(m.items) {
		next = "page2"
	}
	return &schema.CatalogSearchResponse{Items: m.items[offset:end], NextCursor: next, Total: int64(len(m.items))}, nil
}

func (m *stubA2AMerchant) LookupCatalog(ctx context.Context, req *schema.CatalogLookupRequest) (*schema.CatalogLookupResponse, error) {
	m.recordCall(ctx)
	var entries []schema.CatalogLookupEntry
	var unmatched []string
	for _, id := range req.IDs {
		found := false
		for i := range m.items {
			if m.items[i].ID == id {
				cp := m.items[i]
				entries = append(entries, schema.CatalogLookupEntry{Product: &cp, Inputs: []string{id}})
				found = true
				break
			}
		}
		if !found {
			unmatched = append(unmatched, id)
		}
	}
	return &schema.CatalogLookupResponse{Items: entries, UnmatchedIDs: unmatched}, nil
}

func (m *stubA2AMerchant) GetProduct(ctx context.Context, req *schema.GetProductRequest) (*schema.CatalogItem, error) {
	m.recordCall(ctx)
	return m.LookupCatalogItem(ctx, req.ID)
}

func (m *stubA2AMerchant) LookupCatalogItem(ctx context.Context, id string) (*schema.CatalogItem, error) {
	m.recordCall(ctx)
	for i := range m.items {
		if m.items[i].ID == id {
			cp := m.items[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *stubA2AMerchant) SearchLocations(ctx context.Context, req *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	m.recordCall(ctx)
	offset := 0
	if req.Cursor == "l2" {
		offset = 1
	}
	end := min(offset+1, len(m.locs))
	next := ""
	if end < len(m.locs) {
		next = "l2"
	}
	return &schema.LocationSearchResponse{Locations: m.locs[offset:end], NextCursor: next}, nil
}

func (m *stubA2AMerchant) LookupLocation(ctx context.Context, id string) (*schema.Location, error) {
	m.recordCall(ctx)
	for i := range m.locs {
		if m.locs[i].ID == id {
			cp := m.locs[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *stubA2AMerchant) LookupLocations(ctx context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
	m.recordCall(ctx)
	var out []schema.Location
	for _, id := range req.IDs {
		for _, loc := range m.locs {
			if loc.ID == id {
				out = append(out, loc)
			}
		}
	}
	return &schema.LocationLookupResponse{Locations: out}, nil
}

func (m *stubA2AMerchant) Ask(ctx context.Context, _ *schema.AskRequest) (*schema.AskResponse, error) {
	m.recordCall(ctx)
	return &schema.AskResponse{
		Answer: "Espresso Beans are roasted daily in small batches.",
	}, nil
}

func (m *stubA2AMerchant) CreateCart(ctx context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextSeq++
	id := "cart_a2a_" + string(rune('0'+m.nextSeq))
	cart := schema.Cart{
		ID:        id,
		Status:    "active",
		Currency:  req.Currency,
		LineItems: []schema.LineItem{{ID: "li_1", Item: schema.ItemRef{ID: "sku_1", Title: "Espresso Beans", Price: 1850}, Quantity: 1, Totals: []schema.Total{{Type: "total", Amount: 1850}}}},
		Totals:    []schema.Total{{Type: "total", Amount: 1850}},
	}
	m.carts[id] = cart
	return &cart, nil
}

func (m *stubA2AMerchant) GetCart(ctx context.Context, id string) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &c, nil
}

func (m *stubA2AMerchant) UpdateCart(ctx context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	if len(req.LineItems) > 0 {
		qty := req.LineItems[0].Quantity
		c.LineItems[0].Quantity = qty
		amt := qty * 1850
		c.LineItems[0].Totals = []schema.Total{{Type: "total", Amount: amt}}
		c.Totals = []schema.Total{{Type: "total", Amount: amt}}
	}
	m.carts[id] = c
	return &c, nil
}

func (m *stubA2AMerchant) CancelCart(ctx context.Context, id string) (*schema.Cart, error) {
	m.recordCall(ctx)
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

func (m *stubA2AMerchant) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextSeq++
	id := "chk_a2a_" + string(rune('0'+m.nextSeq))
	qty := int64(1)
	sku := "sku_1"
	if len(req.LineItems) > 0 {
		qty = int64(req.LineItems[0].Quantity)
		if req.LineItems[0].Item.ID != "" {
			sku = req.LineItems[0].Item.ID
		}
	}
	amt := qty * 1850
	status := m.initialStatus
	if status == "" {
		status = "incomplete"
	}
	chk := schema.Checkout{
		ID:       id,
		Status:   status,
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: sku, Title: "Espresso Beans", Price: 1850},
			Quantity: qty,
			Totals:   []schema.Total{{Type: "total", Amount: amt}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: amt}},
	}
	_ = schema.EncodeExtension(&chk.Extensions, "com.vendor.extra", map[string]string{"channel": "a2a"})
	m.chks[id] = chk
	return &chk, nil
}

func (m *stubA2AMerchant) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &chk, nil
}

func (m *stubA2AMerchant) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	if len(req.LineItems) > 0 {
		qty := req.LineItems[0].Quantity
		amt := qty * 1850
		chk.LineItems[0].Quantity = qty
		chk.LineItems[0].Totals = []schema.Total{{Type: "total", Amount: amt}}
		chk.Totals = []schema.Total{{Type: "total", Amount: amt}}
	}
	chk.Status = "ready_for_complete"
	chk.ClearWireJSON()
	m.chks[id] = chk
	return &chk, nil
}

func (m *stubA2AMerchant) CompleteCheckout(ctx context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.declineErr != nil {
		return nil, m.declineErr
	}
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	ordID := "ord_" + id
	ordItems := make([]schema.OrderLineItem, len(chk.LineItems))
	for i, li := range chk.LineItems {
		ordItems[i] = schema.OrderLineItem{
			ID:       li.ID,
			Item:     li.Item,
			Quantity: schema.OrderLineItemQuantity{Total: li.Quantity, Fulfilled: 0},
			Totals:   slices.Clone(li.Totals),
		}
	}
	ord := schema.Order{
		ID:         ordID,
		CheckoutID: id,
		Status:     "confirmed",
		Currency:   chk.Currency,
		LineItems:  ordItems,
		Totals:     slices.Clone(chk.Totals),
	}
	chk.Status = "completed"
	chk.OrderID = ordID
	chk.Order = &ord
	chk.ClearWireJSON()
	m.chks[id] = chk
	m.orders[ordID] = ord
	return &chk, nil
}

func (m *stubA2AMerchant) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	chk.Status = "canceled"
	chk.ClearWireJSON()
	m.chks[id] = chk
	return &chk, nil
}

func (m *stubA2AMerchant) GetOrder(ctx context.Context, id string) (*schema.Order, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	ord, ok := m.orders[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &ord, nil
}

func (m *stubA2AMerchant) UpdateOrder(ctx context.Context, id string, req *schema.Order) (*schema.Order, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orders[id]; !ok {
		return nil, transport.ErrNotFound
	}
	cp := *req
	m.orders[id] = cp
	return &cp, nil
}

func (m *stubA2AMerchant) CancelOrder(ctx context.Context, id string) (*schema.Order, error) {
	m.recordCall(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	ord, ok := m.orders[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	ord.Status = "canceled"
	m.orders[id] = ord
	return &ord, nil
}

type traceHook struct {
	telemetry.NopHook
	mu              sync.Mutex
	events          []telemetry.TransportEvent
	injectedTrace   string
	extractedTraces []string
}

func (h *traceHook) OnTransportCall(_ context.Context, ev telemetry.TransportEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *traceHook) ExtractHTTP(ctx context.Context, hdr http.Header) context.Context {
	if tp := hdr.Get("Traceparent"); tp != "" {
		h.mu.Lock()
		h.extractedTraces = append(h.extractedTraces, "http:"+tp)
		h.mu.Unlock()
	}
	return ctx
}

func (h *traceHook) InjectHTTP(_ context.Context, hdr http.Header) {
	if h.injectedTrace != "" {
		hdr.Set("Traceparent", h.injectedTrace)
	}
}

func (h *traceHook) ExtractMeta(ctx context.Context, meta map[string]any) context.Context {
	if tp, ok := meta["traceparent"].(string); ok && tp != "" {
		h.mu.Lock()
		h.extractedTraces = append(h.extractedTraces, "meta:"+tp)
		h.mu.Unlock()
	}
	return ctx
}

func (h *traceHook) InjectMeta(_ context.Context, meta map[string]any) {
	if h.injectedTrace != "" && meta != nil {
		meta["traceparent"] = h.injectedTrace
	}
}

func TestAgentCardBuildServeFetchAndSSRFProtection(t *testing.T) {
	ctx := t.Context()

	profile, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		transport.Handlers{
			Checkout: newStubA2AMerchant(),
			Cart:     newStubA2AMerchant(),
		},
		transport.WithProfileA2AEndpoint("https://merchant.example/.well-known/agent-card.json"),
		transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/ap2-mandate",
				Extends: []string{schema.CapabilityCheckoutID},
				Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	card, err := a2a.BuildAgentCard(profile, a2a.AgentCardOptions{
		Name:     "Coffee Roasters Agent",
		Endpoint: "https://merchant.example/a2a",
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}
	if _, ok := card.SupportsUCPExtension(schema.SpecVersion); !ok {
		t.Fatal("expected UCP extension URI on AgentCard")
	}
	if !card.SupportsAP2Extension() {
		t.Fatal("expected AP2 extension URI on AgentCard")
	}
	var skillIDs []string
	for _, sk := range card.Skills {
		skillIDs = append(skillIDs, sk.ID)
	}
	if !slices.Contains(skillIDs, schema.CapabilityCheckoutID) || !slices.Contains(skillIDs, schema.CapabilityCartID) {
		t.Fatalf("expected checkout and cart skills, got %v", skillIDs)
	}
	if slices.Contains(skillIDs, schema.CapabilityCatalogID) || slices.Contains(skillIDs, schema.CapabilityCatalogSearchID) {
		t.Fatalf("catalog skills must be omitted when catalog is disabled, got %v", skillIDs)
	}

	// Serve /.well-known/agent-card.json and verify ETag 304 + FetchAgentCard.
	handler := a2a.AgentCardHandler(card)
	srv := httptest.NewTestServer(t, handler)
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(srv.Client()))

	fetched, err := a2a.FetchAgentCard(ctx, fetcher, "https://merchant.example/.well-known/agent-card.json")
	if err != nil {
		t.Fatalf("FetchAgentCard: %v", err)
	}
	if fetched.Name != card.Name || fetched.URL != "https://merchant.example/a2a" {
		t.Fatalf("unexpected fetched card: %+v", fetched)
	}

	// Verify ETag 304 Not Modified and 405 on POST.
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, a2a.WellKnownAgentCardPath, nil))
	if rec1.Code != http.StatusOK || rec1.Header().Get("ETag") == "" {
		t.Fatalf("GET agent-card status=%d etag=%q", rec1.Code, rec1.Header().Get("ETag"))
	}
	req304 := httptest.NewRequest(http.MethodGet, a2a.WellKnownAgentCardPath, nil)
	req304.Header.Set("If-None-Match", rec1.Header().Get("ETag"))
	rec304 := httptest.NewRecorder()
	handler.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("conditional GET status=%d, want 304", rec304.Code)
	}
	rec405 := httptest.NewRecorder()
	handler.ServeHTTP(rec405, httptest.NewRequest(http.MethodPost, a2a.WellKnownAgentCardPath, nil))
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST agent-card status=%d, want 405", rec405.Code)
	}

	// SSRF protection: reject link-local metadata IP over both http:// and https://, userinfo, and redirects.
	strictFetcher := discovery.NewFetcher()
	if _, err := a2a.FetchAgentCard(ctx, strictFetcher, "http://169.254.169.254/.well-known/agent-card.json"); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("http metadata URL err = %v, want ErrInsecureScheme", err)
	}
	if _, err := a2a.FetchAgentCard(ctx, strictFetcher, "https://169.254.169.254/.well-known/agent-card.json"); !errors.Is(err, discovery.ErrSSRFBlocked) {
		t.Fatalf("https metadata URL err = %v, want ErrSSRFBlocked", err)
	}
	if _, err := a2a.FetchAgentCard(ctx, strictFetcher, "https://alice:secret@merchant.example/.well-known/agent-card.json"); !errors.Is(err, discovery.ErrUserinfoDisallowed) {
		t.Fatalf("userinfo URL err = %v, want ErrUserinfoDisallowed", err)
	}

	redirSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/agent-card.json", http.StatusFound)
	}))
	redirFetcher := discovery.NewFetcher(discovery.WithHTTPClient(redirSrv.Client()))
	if _, err := a2a.FetchAgentCard(ctx, redirFetcher, "https://merchant.example/.well-known/agent-card.json"); !errors.Is(err, discovery.ErrRedirectBlocked) {
		t.Fatalf("redirect agent card err = %v, want ErrRedirectBlocked", err)
	}
}

func TestDataPartCompatibilityAndWireIntegrity(t *testing.T) {
	rawCheckout := json.RawMessage(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","com.vendor.extra":{"b":2,"a":1}}`)
	part, err := a2a.EncodeUCPDataPart(a2a.DataKeyCheckout, rawCheckout, "")
	if err != nil {
		t.Fatalf("EncodeUCPDataPart: %v", err)
	}
	if part.Kind != a2a.PartKindData || part.Type != "" {
		t.Fatalf("expected canonical kind=%q and empty type, got kind=%q type=%q", a2a.PartKindData, part.Kind, part.Type)
	}
	gotRaw, ok, err := a2a.DecodeUCPDataPart(part, a2a.DataKeyCheckout)
	if err != nil || !ok {
		t.Fatalf("DecodeUCPDataPart: ok=%v err=%v", ok, err)
	}
	if string(gotRaw) != string(rawCheckout) {
		t.Fatalf("wire bytes altered:\ngot:  %s\nwant: %s", gotRaw, rawCheckout)
	}

	// Legacy "type": "data" discriminator and unprefixed ucp.checkout alias must decode cleanly.
	var legacyPart a2a.Part
	legacyJSON := `{"type":"data","data":{"ucp.checkout":{"id":"chk_legacy","status":"incomplete"}}}`
	if err := json.Unmarshal([]byte(legacyJSON), &legacyPart); err != nil {
		t.Fatalf("Unmarshal legacy part: %v", err)
	}
	legacyRaw, ok, err := a2a.DecodeUCPDataPart(legacyPart, a2a.DataKeyCheckout)
	if err != nil || !ok || !strings.Contains(string(legacyRaw), "chk_legacy") {
		t.Fatalf("DecodeUCPDataPart(legacy) = (%s, %v, %v)", legacyRaw, ok, err)
	}

	// Conflicting kind and type must fail closed.
	badPart := a2a.Part{Kind: a2a.PartKindData, Type: a2a.PartKindText}
	if _, _, err := a2a.DecodeUCPDataPart(badPart, a2a.DataKeyCheckout); !errors.Is(err, a2a.ErrInvalidDataPart) {
		t.Fatalf("conflicting kind/type err = %v, want ErrInvalidDataPart", err)
	}

	// Raw ap2/a2a.EmbedMandateBundle JSON ("type":"data") must decode through ExtractAP2MandateBundle.
	ap2Part, err := ap2a2a.EmbedMandateBundle(ap2a2a.MandateBundle{
		Mode:                  "direct",
		ClosedCheckoutMandate: "cc.token.sig",
		ClosedPaymentMandate:  "cp.token.sig",
	})
	if err != nil {
		t.Fatalf("ap2a2a.EmbedMandateBundle: %v", err)
	}
	rawAP2Part, err := json.Marshal(ap2Part)
	if err != nil {
		t.Fatalf("Marshal ap2Part: %v", err)
	}
	var decodedPart a2a.Part
	if err := json.Unmarshal(rawAP2Part, &decodedPart); err != nil {
		t.Fatalf("Unmarshal raw ap2Part into a2a.Part: %v", err)
	}
	bundle, found, err := a2a.ExtractAP2MandateBundle([]a2a.Part{decodedPart})
	if err != nil || !found || bundle.ClosedCheckoutMandate != "cc.token.sig" || bundle.ClosedPaymentMandate != "cp.token.sig" {
		t.Fatalf("ExtractAP2MandateBundle = (%+v, %v, %v)", bundle, found, err)
	}
}

func TestA2AFullLifecycleWithAP2MandatesReceiptsAndSignatures(t *testing.T) {
	ctx := t.Context()

	// Generate P-256 keys for merchant, agent, user, and processor.
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}
	processorPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}

	merchantJWK, err := signing.ECDSAPublicKeyToJWK("merchant-k1", &merchantPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(merchant): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(agent): %v", err)
	}
	userVDCJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}

	stub := newStubA2AMerchant()
	sharedSessions := transport.NewMemoryCheckoutSessionStore(64, transport.DefaultSessionTTL, time.Now)
	wrappedCheckout, err := ap2bridge.WrapCheckoutService(stub, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                merchantPriv,
		MerchantKeyID:                 "merchant-k1",
		ExpectedMerchantID:            "https://merchant.example",
		CheckoutSessionStore:          sharedSessions,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userVDCJWK, nil, nil
		},
		IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			var chk schema.Checkout
			if err := json.Unmarshal(rawCompleted, &chk); err != nil {
				return "", "", err
			}
			now := time.Now().UTC().Unix()
			chkRec, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       "https://merchant.example",
				IAT:       now,
				Reference: summary.ClosedCheckoutReference,
				OrderID:   chk.OrderID,
			}, receipt.WithKeyID("merchant-k1"))
			if err != nil {
				return "", "", err
			}
			payRec, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "proc.example",
				IAT:                   now,
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "pay_" + chk.OrderID,
				PSPConfirmationID:     "psp_" + chk.OrderID,
				NetworkConfirmationID: "net_" + chk.OrderID,
			}, receipt.WithKeyID("proc-k1"))
			if err != nil {
				return "", "", err
			}
			return chkRec, payRec, nil
		},
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}

	handlers := transport.Handlers{
		Catalog:       stub,
		CatalogSearch: stub,
		CatalogLookup: stub,
		Location:      stub,
		Ask:           stub,
		Cart:          stub,
		Checkout:      wrappedCheckout,
		Order:         stub,
	}

	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		handlers,
		transport.WithProfileA2AEndpoint("https://merchant.example/.well-known/agent-card.json"),
		transport.WithProfileSigningKeys(merchantJWK),
		transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/" + schema.SpecVersion + "/specification/ap2-mandate",
				Extends: []string{schema.CapabilityCheckoutID},
				Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			Capabilities:    negotiate.CloneCapabilityMap(merchantProf.UCP.Capabilities),
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}
	agentNoAP2Prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: merchantProf.UCP.Capabilities[schema.CapabilityCheckoutID],
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	srvHook := &traceHook{}
	cliHook := &traceHook{injectedTrace: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}

	a2aHandler := a2a.NewHandlerFromHandlers(
		handlers,
		a2a.WithBasePath("/a2a"),
		a2a.WithRequireSignatures(true),
		a2a.WithRequireExtensionHeader(true),
		a2a.WithAgentCardProfile(merchantProf, a2a.AgentCardOptions{
			Name:     "A2A Merchant",
			Endpoint: "https://merchant.example/a2a",
		}),
		a2a.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithMerchantURL("https://merchant.example"),
			transport.WithCheckoutSessionStore(sharedSessions),
			transport.WithTelemetryHook(srvHook),
			transport.WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
				if strings.Contains(profileURL, "downgrade") {
					return agentNoAP2Prof, nil
				}
				return agentProf, nil
			}),
		),
	)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(merchantProf)
	})
	mux.Handle(a2a.WellKnownAgentCardPath, a2aHandler)
	mux.Handle("/a2a", a2aHandler)

	testSrv := httptest.NewTestServer(t, mux)

	// Curve separation: reject Ed25519 for RFC 9421 HTTP signatures.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := a2a.NewClient("https://merchant.example/a2a", a2a.WithSigner("ed-k1", edPriv)); err == nil {
		t.Fatal("expected NewClient to reject Ed25519 signer for RFC 9421")
	}

	// Discover /.well-known/ucp -> register A2A adapter -> ResolveA2A fetches Agent Card automatically!
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(testSrv.Client()))
	discoveredProf, err := fetcher.FetchProfile(ctx, "https://merchant.example")
	if err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}

	reg := transport.NewTransportRegistry()
	if err := a2a.RegisterWithRegistry(
		reg,
		"",
		a2a.WithHTTPClient(testSrv.Client()),
		a2a.WithProfileFetcher(fetcher),
		a2a.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		a2a.WithSigningKey("agent-k1", agentPriv),
		a2a.WithTelemetryHook(cliHook),
	); err != nil {
		t.Fatalf("RegisterWithRegistry: %v", err)
	}

	commerceClient, binding, err := reg.ResolveA2A(ctx, discoveredProf, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("ResolveA2A: %v", err)
	}
	if binding.Endpoint != "https://merchant.example/.well-known/agent-card.json" {
		t.Fatalf("binding.Endpoint = %q", binding.Endpoint)
	}
	client := commerceClient.(*a2a.Client)
	if client.Endpoint() != "https://merchant.example/a2a" || client.AgentCard() == nil {
		t.Fatalf("expected resolved RPC endpoint and AgentCard, got endpoint=%q card=%v", client.Endpoint(), client.AgentCard())
	}

	// Exercise catalog, location, ask, and cart operations over A2A.
	var catalogCount int
	for item, err := range client.SearchCatalog(ctx, &schema.CatalogSearchRequest{}) {
		if err != nil {
			t.Fatalf("SearchCatalog: %v", err)
		}
		if item.ID != "" {
			catalogCount++
		}
	}
	if catalogCount != 3 {
		t.Fatalf("SearchCatalog yielded %d items, want 3", catalogCount)
	}
	lookupResp, err := client.LookupCatalog(ctx, &schema.CatalogLookupRequest{IDs: []string{"sku_1", "missing"}})
	if err != nil || len(lookupResp.Items) != 1 || len(lookupResp.UnmatchedIDs) != 1 {
		t.Fatalf("LookupCatalog = (%+v, %v)", lookupResp, err)
	}
	prod, err := client.GetProduct(ctx, &schema.GetProductRequest{ID: "sku_2"})
	if err != nil || prod.Title != "Matcha Tin" {
		t.Fatalf("GetProduct = (%+v, %v)", prod, err)
	}
	var locCount int
	for loc, err := range client.SearchLocations(ctx, &schema.LocationSearchRequest{}) {
		if err != nil {
			t.Fatalf("SearchLocations: %v", err)
		}
		if loc.ID != "" {
			locCount++
		}
	}
	if locCount != 2 {
		t.Fatalf("SearchLocations yielded %d locations, want 2", locCount)
	}
	askResp, err := client.Ask(ctx, &schema.AskRequest{Query: "How fresh are the beans?"})
	if err != nil || !strings.Contains(askResp.Answer, "roasted daily") {
		t.Fatalf("Ask = (%+v, %v)", askResp, err)
	}
	cart, err := client.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
	})
	if err != nil || cart.ID == "" {
		t.Fatalf("CreateCart = (%+v, %v)", cart, err)
	}
	if _, err := client.UpdateCart(ctx, cart.ID, &schema.UpdateCartRequest{
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 2}},
	}); err != nil {
		t.Fatalf("UpdateCart: %v", err)
	}
	if canceledCart, err := client.CancelCart(ctx, cart.ID); err != nil || canceledCart.Status != "canceled" {
		t.Fatalf("CancelCart = (%+v, %v)", canceledCart, err)
	}

	// 1. CreateCheckout -> incomplete -> A2A TaskState: input-required.
	createActionPart, err := a2a.EncodeUCPActionPart(
		transport.OpCreateCheckout,
		"",
		json.RawMessage(`{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`),
		&a2a.RequestMetaData{
			UCPAgent: &a2a.RequestMetaAgent{Profile: "https://agent.example/.well-known/ucp"},
		},
		a2a.DefaultExtensionURI,
	)
	if err != nil {
		t.Fatalf("EncodeUCPActionPart: %v", err)
	}
	createTask, err := client.SendMessage(ctx, a2a.SendMessageParams{
		Message: a2a.Message{
			Kind:  a2a.EntityKindMessage,
			Role:  a2a.RoleUser,
			Parts: []a2a.Part{createActionPart},
		},
	})
	if err != nil {
		t.Fatalf("SendMessage(create_checkout): %v", err)
	}
	if createTask.Status.State != a2a.TaskStateInputRequired {
		t.Fatalf("create_checkout TaskState = %q, want %q", createTask.Status.State, a2a.TaskStateInputRequired)
	}
	createdRaw, ok, err := a2a.DecodeUCPDataPart(createTask.Artifacts[0].Parts[0], a2a.DataKeyCheckout)
	if err != nil || !ok {
		t.Fatalf("DecodeUCPDataPart(create_checkout) = (%v, %v)", ok, err)
	}
	createdChk, err := transport.DecodeCheckoutResponse(createdRaw)
	if err != nil {
		t.Fatalf("DecodeCheckoutResponse: %v", err)
	}

	// Verify stateless tasks/get resolves the checkout task deterministically!
	fetchedTask, err := client.GetTask(ctx, createTask.ID)
	if err != nil || fetchedTask.ID != createTask.ID || fetchedTask.Status.State != a2a.TaskStateInputRequired {
		t.Fatalf("GetTask(%q) = (%+v, %v)", createTask.ID, fetchedTask, err)
	}

	// 2. UpdateCheckout -> ready_for_complete -> merchant detached JWS verified over wire bytes!
	updatedChk, err := client.UpdateCheckout(ctx, createdChk.ID, &schema.UpdateCheckoutRequest{
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 2}},
	})
	if err != nil {
		t.Fatalf("UpdateCheckout: %v", err)
	}
	if updatedChk.Status != "ready_for_complete" {
		t.Fatalf("updatedChk.Status = %q, want ready_for_complete", updatedChk.Status)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchantPriv.PublicKey, updatedChk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization failed (wire integrity broken): %v", err)
	}

	// Verify AP2 session lock downgrade rejection over A2A.
	downgradeClient, err := a2a.NewClient(
		"https://merchant.example/a2a",
		a2a.WithHTTPClient(testSrv.Client()),
		a2a.WithAgentProfileURL("https://downgrade.example/.well-known/ucp"),
		a2a.WithSigningKey("agent-k1", agentPriv),
	)
	if err != nil {
		t.Fatalf("NewClient(downgrade): %v", err)
	}
	if _, err := downgradeClient.GetCheckout(ctx, createdChk.ID); !errors.Is(err, transport.ErrSessionLocked) {
		t.Fatalf("downgrade GetCheckout err = %v, want ErrSessionLocked", err)
	}

	// 3. CompleteCheckout with AP2 MandateBundle DataPart (CheckoutMandate + PaymentMandate).
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(updatedChk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}
	now := time.Now().UTC()
	closedCheckoutToken, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       updatedChk.WireJSON(),
		MerchantPublicKey: &merchantPriv.PublicKey,
		HolderSigner:      userPriv,
		HolderKeyID:       "user-k1",
		Audience:          "https://merchant.example",
		Nonce:             updatedChk.ID,
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "https://merchant.example", Name: "A2A Merchant"}).
		PaymentAmount(mandate.Amount{Amount: 3700, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(PaymentMandate): %v", err)
	}
	closedPaymentToken, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			KeyID:        "user-k1",
			Audience:     "https://merchant.example",
			Nonce:        updatedChk.ID,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	completedChk, completedTask, err := client.CompleteCheckoutWithMandates(
		ctx,
		createdChk.ID,
		&schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				ID:        "pi_1",
				HandlerID: "card",
				Type:      "tokenized_card",
				Token:     "tok_visa_4242",
			},
		},
		ap2a2a.MandateBundle{
			Mode:                  "direct",
			ClosedCheckoutMandate: closedCheckoutToken,
			ClosedPaymentMandate:  closedPaymentToken,
		},
	)
	if err != nil {
		t.Fatalf("CompleteCheckoutWithMandates: %v", err)
	}
	if completedTask.Status.State != a2a.TaskStateCompleted {
		t.Fatalf("completedTask.Status.State = %q, want %q", completedTask.Status.State, a2a.TaskStateCompleted)
	}
	if completedChk.Status != "completed" || completedChk.Order == nil {
		t.Fatalf("unexpected completedChk: %+v", completedChk)
	}

	// Verify AP2 ReceiptBundle DataPart was embedded in the returned A2A task artifact.
	receiptBundle, foundReceipts, err := a2a.ExtractAP2ReceiptBundle(completedTask.Artifacts[0].Parts)
	if err != nil || !foundReceipts {
		t.Fatalf("ExtractAP2ReceiptBundle = (%+v, %v, %v)", receiptBundle, foundReceipts, err)
	}
	if receiptBundle.CheckoutReceipt == "" || receiptBundle.PaymentReceipt == "" {
		t.Fatalf("expected both checkout and payment receipts in DataPart, got %+v", receiptBundle)
	}
	chkRef, _ := receipt.MandateReference(closedCheckoutToken)
	payRef, _ := receipt.MandateReference(closedPaymentToken)
	verifiedReceipts, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    completedChk,
		MerchantPublicKey:           &merchantPriv.PublicKey,
		ProcessorPublicKey:          &processorPriv.PublicKey,
		ExpectedCheckoutMandateHash: chkRef,
		ExpectedPaymentMandateHash:  payRef,
	})
	if err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}
	if verifiedReceipts.Checkout.OrderID == "" || verifiedReceipts.Payment.Status != receipt.StatusSuccess {
		t.Fatalf("unexpected verified receipts: %+v", verifiedReceipts)
	}

	// Verify order operations over A2A.
	gotOrd, err := client.GetOrder(ctx, completedChk.Order.ID)
	if err != nil || gotOrd.ID != completedChk.Order.ID {
		t.Fatalf("GetOrder = (%+v, %v)", gotOrd, err)
	}
	gotOrd.Status = "fulfilled"
	if updOrd, err := client.UpdateOrder(ctx, gotOrd.ID, gotOrd); err != nil || updOrd.Status != "fulfilled" {
		t.Fatalf("UpdateOrder = (%+v, %v)", updOrd, err)
	}
	if canceledOrd, err := client.CancelOrder(ctx, gotOrd.ID); err != nil || canceledOrd.Status != "canceled" {
		t.Fatalf("CancelOrder = (%+v, %v)", canceledOrd, err)
	}

	// Verify trace context propagated over both HTTP headers and A2A message metadata.
	srvHook.mu.Lock()
	traces := slices.Clone(srvHook.extractedTraces)
	srvHook.mu.Unlock()
	if !slices.Contains(traces, "http:"+cliHook.injectedTrace) || !slices.Contains(traces, "meta:"+cliHook.injectedTrace) {
		t.Fatalf("expected W3C traceparent in both HTTP and A2A metadata, got %v", traces)
	}
}

func TestA2ASupportedOperationsGating(t *testing.T) {
	ctx := t.Context()
	stub := newStubA2AMerchant()

	// Mount Checkout-only handler (Catalog disabled).
	handlers := transport.Handlers{
		Checkout: stub,
	}
	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		handlers,
		transport.WithProfileA2AEndpoint("https://merchant.example/a2a"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	h := a2a.NewHandlerFromHandlers(
		handlers,
		a2a.WithAgentCardProfile(merchantProf, a2a.AgentCardOptions{
			Name:     "Checkout Only Agent",
			Endpoint: "https://merchant.example/a2a",
		}),
		a2a.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithRequireUCPAgent(false),
		),
	)

	srv := httptest.NewTestServer(t, h)
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(srv.Client()))

	card, err := a2a.FetchAgentCard(ctx, fetcher, "https://merchant.example/.well-known/agent-card.json")
	if err != nil {
		t.Fatalf("FetchAgentCard: %v", err)
	}
	for _, sk := range card.Skills {
		if strings.Contains(sk.ID, "catalog") {
			t.Fatalf("catalog skill %q must not appear on checkout-only Agent Card", sk.ID)
		}
	}

	client, err := a2a.NewClient("https://merchant.example", a2a.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Catalog must be rejected cleanly with ErrUnsupportedCapability.
	if _, err := client.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{}); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("SearchCatalogPage on checkout-only server err = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := client.LookupCatalogItem(ctx, "sku_1"); !errors.Is(err, transport.ErrUnsupportedCapability) {
		t.Fatalf("LookupCatalogItem on checkout-only server err = %v, want ErrUnsupportedCapability", err)
	}

	// Checkout works cleanly.
	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil || chk.ID == "" {
		t.Fatalf("CreateCheckout = (%+v, %v)", chk, err)
	}
}

func TestA2APIISanitizationOnRecoverableAndHardErrors(t *testing.T) {
	ctx := t.Context()
	stub := newStubA2AMerchant()
	stub.declineErr = &schema.RecoverableError{
		Code:      "payment_declined",
		Severity:  "recoverable",
		Message:   "Card 4111-1111-1111-1111 for ada@example.com phone 555-867-5309 Bearer secretTok123 was declined",
		Retryable: true,
	}

	cliHook := &traceHook{}
	h := a2a.NewHandler(
		stub,
		a2a.WithWrapperOptions(transport.WithRequireUCPAgent(false)),
	)
	srv := httptest.NewTestServer(t, h)
	client, err := a2a.NewClient(
		"https://merchant.example",
		a2a.WithHTTPClient(srv.Client()),
		a2a.WithTelemetryHook(cliHook),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}

	// Send complete_checkout directly via SendMessage to inspect TaskStatus.Message AND via CompleteCheckout for typed RecoverableError.
	actionPart, err := a2a.EncodeUCPActionPart(transport.OpCompleteCheckout, chk.ID, json.RawMessage(`{}`), nil, a2a.DefaultExtensionURI)
	if err != nil {
		t.Fatalf("EncodeUCPActionPart: %v", err)
	}
	task, err := client.SendMessage(ctx, a2a.SendMessageParams{
		Message: a2a.Message{
			Kind:  a2a.EntityKindMessage,
			Role:  a2a.RoleUser,
			Parts: []a2a.Part{actionPart},
		},
	})
	if err != nil {
		t.Fatalf("SendMessage(decline): %v", err)
	}
	if task.Status.State != a2a.TaskStateInputRequired || task.Status.Message == nil {
		t.Fatalf("expected input-required task with status message, got %+v", task.Status)
	}
	rawTask, _ := json.Marshal(task)
	for _, secret := range []string{"ada@example.com", "555-867-5309", "4111-1111-1111-1111", "secretTok123"} {
		if strings.Contains(string(rawTask), secret) {
			t.Fatalf("PII/secret %q leaked in A2A Task payload: %s", secret, rawTask)
		}
	}

	_, err = client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if !errors.Is(err, transport.ErrRecoverableDecline) {
		t.Fatalf("CompleteCheckout err = %v, want ErrRecoverableDecline", err)
	}
	for _, secret := range []string{"ada@example.com", "555-867-5309", "4111-1111-1111-1111", "secretTok123"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("PII/secret %q leaked in RecoverableError.Error(): %q", secret, err.Error())
		}
	}

	// Verify client telemetry classified the A2A recoverable decline accurately.
	cliHook.mu.Lock()
	foundDeclineTelemetry := false
	for _, ev := range cliHook.events {
		if ev.Operation == transport.OpCompleteCheckout && ev.RecoverableDecline && ev.DeclineCode == "payment_declined" {
			foundDeclineTelemetry = true
		}
	}
	cliHook.mu.Unlock()
	if !foundDeclineTelemetry {
		t.Fatalf("expected client telemetry RecoverableDecline=true with code=payment_declined, got %+v", cliHook.events)
	}
}

type rawEnvelopeFunc func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f rawEnvelopeFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}

func TestA2ARawEnvelopeEngineTaskStoreCancelAndRetries(t *testing.T) {
	// Test MemoryTaskStore TTL expiry deterministically with testing/synctest.
	synctest.Test(t, func(t *testing.T) {
		store := a2a.NewMemoryTaskStore(2, time.Now)
		rec := a2a.TaskRecord{
			Task:  a2a.Task{ID: "t1", Status: a2a.TaskStatus{State: a2a.TaskStateWorking}},
			Owner: "agent-A",
		}
		if err := store.Put(t.Context(), rec, 5*time.Second); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if _, err := store.Get(t.Context(), "t1", "agent-B"); !errors.Is(err, transport.ErrUnauthorized) {
			t.Fatalf("cross-owner Get err = %v, want ErrUnauthorized", err)
		}
		if got, err := store.Get(t.Context(), "t1", "agent-A"); err != nil || got.Task.ID != "t1" {
			t.Fatalf("owner Get = (%+v, %v)", got, err)
		}
		time.Sleep(6 * time.Second)
		if _, err := store.Get(t.Context(), "t1", "agent-A"); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("expired Get err = %v, want ErrTaskNotFound", err)
		}
	})

	// Test NewServer directly wrapping a raw *transport.EnvelopeEngine + transient 503 retry + tasks/cancel.
	ctx := t.Context()
	rawEngine := transport.NewEnvelopeEngine(
		rawEnvelopeFunc(func(_ context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
			switch env.Operation {
			case transport.OpCreateCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusCreated,
					RawBody:    json.RawMessage(`{"id":"chk_raw_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
				}, nil
			case transport.OpCancelCheckout:
				return &transport.RawCallResult{
					StatusCode: http.StatusOK,
					RawBody:    json.RawMessage(`{"id":"chk_raw_1","status":"canceled","currency":"USD","line_items":[],"totals":[{"type":"total","amount":500}]}`),
				}, nil
			default:
				return nil, transport.ErrNotFound
			}
		}),
		transport.WithRequireUCPAgent(false),
	)

	store := a2a.NewMemoryTaskStore(16, time.Now)
	a2aSrv := a2a.NewServer(rawEngine, a2a.WithTaskStore(store))

	var attempts atomic.Int32
	flakyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"overloaded"}`))
			return
		}
		a2aSrv.ServeHTTP(w, r)
	})
	testSrv := httptest.NewTestServer(t, flakyHandler)

	client, err := a2a.NewClient(
		"https://merchant.example",
		a2a.WithHTTPClient(testSrv.Client()),
		a2a.WithRetryBackoffs([]time.Duration{time.Millisecond, time.Millisecond}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil || chk.ID != "chk_raw_1" {
		t.Fatalf("CreateCheckout(after 503 retry) = (%+v, %v)", chk, err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2", attempts.Load())
	}

	gotTask, err := client.GetTask(ctx, "ucp-checkout-chk_raw_1")
	if err != nil || gotTask.Status.State != a2a.TaskStateInputRequired {
		t.Fatalf("GetTask = (%+v, %v)", gotTask, err)
	}

	canceledTask, err := client.CancelTask(ctx, "ucp-checkout-chk_raw_1")
	if err != nil || canceledTask.Status.State != a2a.TaskStateCanceled {
		t.Fatalf("CancelTask = (%+v, %v)", canceledTask, err)
	}
}

func TestMemoryTaskStorePartitionedLRUEvictionAndTransitions(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	store := a2a.NewMemoryTaskStore(3, func() time.Time { return now })

	put := func(id, op string, ttl time.Duration) {
		t.Helper()
		if err := store.Put(ctx, a2a.TaskRecord{
			Task:      a2a.Task{ID: id, Status: a2a.TaskStatus{State: a2a.TaskStateWorking}},
			Operation: op,
		}, ttl); err != nil {
			t.Fatalf("Put(%s, %s): %v", id, op, err)
		}
	}
	assertPresent := func(id string) {
		t.Helper()
		if _, err := store.Get(ctx, id, ""); err != nil {
			t.Fatalf("Get(%s) err = %v, want present", id, err)
		}
	}
	assertMissing := func(id string) {
		t.Helper()
		if _, err := store.Get(ctx, id, ""); !errors.Is(err, a2a.ErrTaskNotFound) {
			t.Fatalf("Get(%s) err = %v, want ErrTaskNotFound", id, err)
		}
	}

	// Fill capacity=3 with 1 checkout task and 2 non-checkout tasks.
	put("c1", transport.OpCreateCheckout, time.Hour)
	put("o1", transport.OpGetOrder, time.Hour)
	put("o2", transport.OpGetOrder, time.Hour)

	// Touch o1 so o2 becomes the oldest non-checkout task.
	assertPresent("o1")

	// Inserting c2 must evict o2 (non-checkout) rather than older c1 (checkout) or touched o1.
	put("c2", transport.OpCreateCheckout, time.Hour)
	assertMissing("o2")
	assertPresent("c1")
	assertPresent("o1")
	assertPresent("c2")

	// Promote o1 from non-checkout to checkout via Put; otherLRU is now empty.
	put("o1", transport.OpUpdateCheckout, time.Hour)

	// Touch c2 and o1 so c1 is the oldest checkout task, then insert o3.
	// Since otherLRU is empty, fallback must evict oldest checkout task c1.
	assertPresent("c2")
	assertPresent("o1")
	put("o3", transport.OpGetOrder, time.Hour)
	assertMissing("c1")
	assertPresent("c2")
	assertPresent("o1")
	assertPresent("o3")

	// Demote o1 back to non-checkout via Put; otherLRU now has [o1 (front), o3 (back)].
	put("o1", transport.OpGetOrder, time.Hour)

	// Inserting c3 must evict oldest non-checkout task o3.
	put("c3", transport.OpCreateCheckout, time.Hour)
	assertMissing("o3")
	assertPresent("o1")
	assertPresent("c2")
	assertPresent("c3")

	// Expire all entries and confirm Get removes from both partitions cleanly.
	now = now.Add(2 * time.Hour)
	assertMissing("o1")
	assertMissing("c2")
	assertMissing("c3")

	// Store should now accept 3 fresh entries without evicting any.
	put("n1", transport.OpCreateCheckout, time.Hour)
	put("n2", transport.OpGetOrder, time.Hour)
	put("n3", transport.OpCreateCheckout, time.Hour)
	assertPresent("n1")
	assertPresent("n2")
	assertPresent("n3")
}
