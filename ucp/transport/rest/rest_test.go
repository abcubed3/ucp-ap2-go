package rest_test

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

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
)

func TestRetryBackoffSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}

		var mu sync.Mutex
		var attempts []time.Time
		var idemKeys []string
		statuses := []int{
			http.StatusTooManyRequests,
			http.StatusServiceUnavailable,
			http.StatusBadGateway,
			http.StatusCreated,
		}

		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := signing.VerifyRequest(r, signing.VerifyOptions{
				Resolver:             signing.StaticKeyResolver("agent-k1", &priv.PublicKey),
				Clock:                time.Now,
				RequireContentDigest: true,
				RequiredComponents:   []string{"@method", "@authority", "@path", "content-digest", "ucp-agent"},
			}); err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}

			mu.Lock()
			idx := len(attempts)
			attempts = append(attempts, time.Now())
			idemKeys = append(idemKeys, r.Header.Get("Idempotency-Key"))
			mu.Unlock()

			code := http.StatusGatewayTimeout
			if idx < len(statuses) {
				code = statuses[idx]
			}
			if code != http.StatusCreated {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"code":"transient_unavailable","message":"try again"}`))
				return
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(schema.Cart{
				ID:       "cart_retry_ok",
				Status:   "active",
				Currency: "USD",
				LineItems: []schema.LineItem{{
					ID:       "li_1",
					Item:     schema.ItemRef{ID: "sku_1", Title: "Coffee", Price: 1500},
					Quantity: 1,
					Totals:   []schema.Total{{Type: "total", Amount: 1500}},
				}},
				Totals: []schema.Total{{Type: "total", Amount: 1500}},
			})
		}))

		client, err := rest.NewClient(
			"https://merchant.example/ucp",
			rest.WithHTTPClient(srv.Client()),
			rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
			rest.WithSigningKey("agent-k1", priv),
			rest.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		start := time.Now()
		cart, err := client.CreateCart(t.Context(), &schema.CreateCartRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCart: %v", err)
		}
		if cart.ID != "cart_retry_ok" {
			t.Fatalf("cart.ID = %q, want cart_retry_ok", cart.ID)
		}
		elapsed := time.Since(start)
		if elapsed != 700*time.Millisecond {
			t.Fatalf("total elapsed = %v, want 700ms (100ms+200ms+400ms)", elapsed)
		}

		mu.Lock()
		gotAttempts := slices.Clone(attempts)
		gotKeys := slices.Clone(idemKeys)
		mu.Unlock()

		if len(gotAttempts) != 4 {
			t.Fatalf("attempt count = %d, want 4", len(gotAttempts))
		}
		wantGaps := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
		for i, wantGap := range wantGaps {
			if gap := gotAttempts[i+1].Sub(gotAttempts[i]); gap != wantGap {
				t.Fatalf("retry gap[%d] = %v, want %v", i, gap, wantGap)
			}
		}
		if gotKeys[0] == "" {
			t.Fatal("expected non-empty Idempotency-Key")
		}
		for i, k := range gotKeys {
			if k != gotKeys[0] {
				t.Fatalf("Idempotency-Key[%d] = %q, want %q", i, k, gotKeys[0])
			}
		}

		// Exhausting 4 attempts on 504 returns ErrRetryExhausted after 700ms.
		var gateCount int
		srvExhaust := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gateCount++
			w.WriteHeader(http.StatusGatewayTimeout)
		}))
		exhaustClient, err := rest.NewClient(
			"https://merchant.example/ucp",
			rest.WithHTTPClient(srvExhaust.Client()),
			rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
			rest.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient(exhaust): %v", err)
		}
		exhaustStart := time.Now()
		_, err = exhaustClient.CancelCart(t.Context(), "cart_1")
		if !errors.Is(err, transport.ErrRetryExhausted) {
			t.Fatalf("CancelCart(504) err = %v, want ErrRetryExhausted", err)
		}
		if gateCount != 4 || time.Since(exhaustStart) != 700*time.Millisecond {
			t.Fatalf("exhaust gateCount=%d elapsed=%v, want 4 / 700ms", gateCount, time.Since(exhaustStart))
		}

		// Non-retryable 400 does not retry.
		var badCount int
		srvBad := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			badCount++
			w.WriteHeader(http.StatusBadRequest)
		}))
		badClient, err := rest.NewClient(
			"https://merchant.example/ucp",
			rest.WithHTTPClient(srvBad.Client()),
			rest.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient(bad): %v", err)
		}
		badStart := time.Now()
		if _, err := badClient.GetCart(t.Context(), "cart_1"); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("GetCart(400) err = %v, want ErrInvalidRequest", err)
		}
		if badCount != 1 || time.Since(badStart) != 0 {
			t.Fatalf("badCount=%d elapsed=%v, want 1 / 0s", badCount, time.Since(badStart))
		}
	})
}

type fakeRESTMerchant struct {
	mu      sync.Mutex
	items   []schema.CatalogItem
	locs    []schema.Location
	carts   map[string]schema.Cart
	chks    map[string]schema.Checkout
	decline bool
}

func (m *fakeRESTMerchant) SearchCatalog(_ context.Context, req *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	offset := 0
	if req.Cursor == "p2" {
		offset = 2
	}
	end := min(offset+2, len(m.items))
	var next string
	if end < len(m.items) {
		next = "p2"
	}
	return &schema.CatalogSearchResponse{Items: m.items[offset:end], NextCursor: next, Total: int64(len(m.items))}, nil
}

func (m *fakeRESTMerchant) LookupCatalogItem(_ context.Context, id string) (*schema.CatalogItem, error) {
	for i := range m.items {
		if m.items[i].ID == id {
			cp := m.items[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *fakeRESTMerchant) SearchLocations(_ context.Context, _ *schema.LocationSearchRequest) (*schema.LocationSearchResponse, error) {
	return &schema.LocationSearchResponse{Locations: m.locs}, nil
}

func (m *fakeRESTMerchant) LookupLocation(_ context.Context, id string) (*schema.Location, error) {
	for i := range m.locs {
		if m.locs[i].ID == id {
			cp := m.locs[i]
			return &cp, nil
		}
	}
	return nil, transport.ErrNotFound
}

func (m *fakeRESTMerchant) LookupLocations(_ context.Context, req *schema.LocationLookupRequest) (*schema.LocationLookupResponse, error) {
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

func (m *fakeRESTMerchant) CreateCart(_ context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := schema.Cart{
		ID:       "cart_1",
		Status:   "active",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: req.LineItems[0].Item.ID, Title: "Item", Price: 1000},
			Quantity: req.LineItems[0].Quantity,
			Totals:   []schema.Total{{Type: "total", Amount: 1000 * req.LineItems[0].Quantity}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1000 * req.LineItems[0].Quantity}},
	}
	m.carts[c.ID] = c
	return &c, nil
}

func (m *fakeRESTMerchant) GetCart(_ context.Context, id string) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.carts[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &c, nil
}

func (m *fakeRESTMerchant) UpdateCart(_ context.Context, id string, req *schema.UpdateCartRequest) (*schema.Cart, error) {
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

func (m *fakeRESTMerchant) CancelCart(_ context.Context, id string) (*schema.Cart, error) {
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

func (m *fakeRESTMerchant) CreateCheckout(_ context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk := schema.Checkout{
		ID:       "chk_1",
		Status:   "ready_for_complete",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_1", Title: "Item", Price: 1000},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1000}},
		}},
		Totals: []schema.Total{{Type: "total", Amount: 1000}},
	}
	m.chks[chk.ID] = chk
	return &chk, nil
}

func (m *fakeRESTMerchant) GetCheckout(_ context.Context, id string) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &chk, nil
}

func (m *fakeRESTMerchant) UpdateCheckout(_ context.Context, id string, _ *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	return &chk, nil
}

func (m *fakeRESTMerchant) CompleteCheckout(_ context.Context, id string, _ *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.decline {
		return nil, &schema.RecoverableError{
			Code:      "payment_declined",
			Severity:  "recoverable",
			Message:   "Declined for buyer@example.com; retry another card",
			Path:      "$.payment_data",
			Retryable: true,
		}
	}
	chk, ok := m.chks[id]
	if !ok {
		return nil, transport.ErrNotFound
	}
	chk.Status = "completed"
	chk.OrderID = "ord_1"
	m.chks[id] = chk
	return &chk, nil
}

func (m *fakeRESTMerchant) CancelCheckout(_ context.Context, id string) (*schema.Checkout, error) {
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

func TestRESTHandlerAndClientRoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwk, err := signing.ECDSAPublicKeyToJWK("agent-k1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
				schema.CapabilityCartID:     {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{jwk},
	}

	svc := &fakeRESTMerchant{
		items: []schema.CatalogItem{
			{ID: "sku_1", Title: "One", Price: schema.Money{Amount: 100, Currency: "USD"}},
			{ID: "sku_2", Title: "Two", Price: schema.Money{Amount: 200, Currency: "USD"}},
			{ID: "sku_3", Title: "Three", Price: schema.Money{Amount: 300, Currency: "USD"}},
		},
		locs:  []schema.Location{{ID: "loc_1", Name: "Flagship", Address: schema.PostalAddress{Country: "US"}}},
		carts: make(map[string]schema.Cart),
		chks:  make(map[string]schema.Checkout),
	}

	handler := rest.NewHandler(
		svc,
		rest.WithBasePath("/ucp"),
		rest.WithRequireSignatures(true),
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	client, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithHTTPClient(srv.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		rest.WithSigningKey("agent-k1", priv),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var gotIDs []string
	for item, err := range client.SearchCatalog(t.Context(), &schema.CatalogSearchRequest{Limit: 2}) {
		if err != nil {
			t.Fatalf("SearchCatalog: %v", err)
		}
		gotIDs = append(gotIDs, item.ID)
	}
	if !slices.Equal(gotIDs, []string{"sku_1", "sku_2", "sku_3"}) {
		t.Fatalf("SearchCatalog IDs = %v, want [sku_1 sku_2 sku_3]", gotIDs)
	}

	if _, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"}); err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	svc.decline = true
	_, err = client.CompleteCheckout(t.Context(), "chk_1", &schema.CompleteCheckoutRequest{})
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) {
		t.Fatalf("CompleteCheckout(decline) err = %v, want *transport.RecoverableError", err)
	}
	if strings.Contains(recErr.Error(), "buyer@example.com") {
		t.Fatalf("RecoverableError leaked PII: %q", recErr.Error())
	}

	// Verify rest.WithSigner works identically with a custom crypto.Signer.
	signerClient, err := rest.NewClient(
		"https://merchant.example/ucp",
		rest.WithHTTPClient(srv.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		rest.WithSigner("agent-k1", &restCustomSigner{priv: priv}),
	)
	if err != nil {
		t.Fatalf("NewClient(WithSigner): %v", err)
	}
	item, err := signerClient.LookupCatalogItem(t.Context(), "sku_1")
	if err != nil || item.ID != "sku_1" {
		t.Fatalf("LookupCatalogItem(WithSigner) = (%+v, %v)", item, err)
	}
}

type restCustomSigner struct {
	priv *ecdsa.PrivateKey
}

func (s *restCustomSigner) Public() crypto.PublicKey { return &s.priv.PublicKey }
func (s *restCustomSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.priv.Sign(rand, digest, opts)
}

type restSpanSpy struct {
	telemetry.NopHook
	mu              sync.Mutex
	injectedHeaders int
	extractedCount  int
	clientCalls     int
	serverCalls     int
}

func (s *restSpanSpy) StartDiscovery(ctx context.Context, _ string) (context.Context, func(telemetry.DiscoveryEvent)) {
	return ctx, func(telemetry.DiscoveryEvent) {}
}
func (s *restSpanSpy) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(telemetry.NegotiateEvent)) {
	return ctx, func(telemetry.NegotiateEvent) {}
}
func (s *restSpanSpy) StartTransportCall(ctx context.Context, role, _, _ string) (context.Context, func(telemetry.TransportEvent)) {
	s.mu.Lock()
	switch role {
	case "client":
		s.clientCalls++
	case "server":
		s.serverCalls++
	}
	s.mu.Unlock()
	return ctx, func(telemetry.TransportEvent) {}
}
func (s *restSpanSpy) StartWebhook(ctx context.Context, _, _ string) (context.Context, func(telemetry.WebhookEvent)) {
	return ctx, func(telemetry.WebhookEvent) {}
}
func (s *restSpanSpy) StartAP2Bridge(ctx context.Context, _, _ string) (context.Context, func(telemetry.AP2BridgeEvent)) {
	return ctx, func(telemetry.AP2BridgeEvent) {}
}
func (s *restSpanSpy) ExtractHTTP(ctx context.Context, h http.Header) context.Context {
	if h.Get("traceparent") != "" {
		s.mu.Lock()
		s.extractedCount++
		s.mu.Unlock()
	}
	return ctx
}
func (s *restSpanSpy) InjectHTTP(_ context.Context, h http.Header) {
	s.mu.Lock()
	s.injectedHeaders++
	s.mu.Unlock()
	h.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
}
func (s *restSpanSpy) ExtractMeta(ctx context.Context, _ map[string]any) context.Context { return ctx }
func (s *restSpanSpy) InjectMeta(context.Context, map[string]any)                        {}

func TestRESTPartialHandlersSingleProfileFetchAndEagerSignerValidation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	jwk, err := signing.ECDSAPublicKeyToJWK("agent-k1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	// Eager signer validation rejects Ed25519 and P-384 at NewClient construction.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	if _, err := rest.NewClient("https://merchant.example/ucp", rest.WithSigner("ed", edPriv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewClient(ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	if _, err := rest.NewClient("https://merchant.example/ucp", rest.WithSigningKey("p384", p384Priv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewClient(P384) err = %v, want ErrUnsupportedAlgorithm", err)
	}

	checkoutOnlySvc := &fakeRESTMerchant{
		chks: make(map[string]schema.Checkout),
	}
	handlers := transport.Handlers{Checkout: checkoutOnlySvc}
	merchantProf, err := transport.BuildMerchantProfile("https://merchant.example", schema.SpecVersion, handlers)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{jwk},
	}

	var resolveCalls atomic.Int32
	spy := &restSpanSpy{}
	handler := rest.NewHandlerFromHandlers(
		handlers,
		rest.WithRequireSignatures(true),
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithTelemetryHook(spy),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				resolveCalls.Add(1)
				return agentProf, nil
			}),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	client, err := rest.NewClient(
		"https://merchant.example",
		rest.WithHTTPClient(srv.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		rest.WithSigningKey("agent-k1", priv),
		rest.WithTelemetryHook(spy),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Checkout route succeeds and triggers only ONE ResolveAgentProfile call.
	chk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if chk.ID != "chk_1" {
		t.Fatalf("chk.ID = %q, want chk_1", chk.ID)
	}
	if got := resolveCalls.Load(); got != 1 {
		t.Fatalf("ResolveAgentProfile called %d times for one signed request, want 1", got)
	}
	if spy.injectedHeaders == 0 || spy.extractedCount == 0 || spy.clientCalls == 0 || spy.serverCalls == 0 {
		t.Fatalf("expected active span & W3C trace propagation, got %+v", spy)
	}

	// Unimplemented capability route (/carts) is not mounted and returns 404.
	_, err = client.CreateCart(t.Context(), &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
	})
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusNotFound {
		t.Fatalf("CreateCart on checkout-only server err = %v, want 404 StatusError", err)
	}
}

func TestRESTLoopbackAndPageMethods(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := &fakeRESTMerchant{
			items: []schema.CatalogItem{
				{ID: "sku_1", Title: "One", Price: schema.Money{Amount: 100, Currency: "USD"}},
				{ID: "sku_2", Title: "Two", Price: schema.Money{Amount: 200, Currency: "USD"}},
			},
			locs:  []schema.Location{{ID: "loc_1", Name: "Loopback Store", Address: schema.PostalAddress{Country: "US"}}},
			carts: make(map[string]schema.Cart),
			chks:  make(map[string]schema.Checkout),
		}
		// Attach loopback continue_url on checkout response to test DecodeCheckoutResponseWithOptions.
		loopbackSvc := &loopbackContinueCheckout{
			base:        svc,
			continueURL: "http://127.0.0.1:8080/embedded/continue",
		}

		merchantProf, err := transport.BuildMerchantProfile(
			"http://127.0.0.1:8080",
			schema.SpecVersion,
			transport.Handlers{Catalog: svc, Location: svc, Checkout: loopbackSvc},
			transport.WithProfileAllowInsecureLoopback(true),
		)
		if err != nil {
			t.Fatalf("BuildMerchantProfile(loopback): %v", err)
		}

		handler := rest.NewHandlerFromHandlers(
			transport.Handlers{Catalog: svc, Location: svc, Checkout: loopbackSvc},
			rest.WithWrapperOptions(
				transport.WithAllowInsecureLoopback(true),
				transport.WithMerchantProfile(merchantProf),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return merchantProf, nil
				}),
			),
		)
		srv := httptest.NewTestServer(t, handler)

		// Without WithAllowInsecureLoopback(true), http://127.0.0.1 endpoint must be rejected.
		if _, err := rest.NewClient("http://127.0.0.1:8080"); !errors.Is(err, discovery.ErrInsecureScheme) {
			t.Fatalf("NewClient(http://127.0.0.1 without loopback option) err = %v, want ErrInsecureScheme", err)
		}

		client, err := rest.NewClient(
			"http://127.0.0.1:8080",
			rest.WithAllowInsecureLoopback(true),
			rest.WithHTTPClient(srv.Client()),
			rest.WithAgentProfileURL("http://127.0.0.1:9999/.well-known/ucp"),
		)
		if err != nil {
			t.Fatalf("NewClient(loopback): %v", err)
		}

		catPage, err := client.SearchCatalogPage(t.Context(), &schema.CatalogSearchRequest{Limit: 2})
		if err != nil || len(catPage.Items) != 2 {
			t.Fatalf("SearchCatalogPage = (%+v, %v)", catPage, err)
		}
		locPage, err := client.SearchLocationsPage(t.Context(), &schema.LocationSearchRequest{})
		if err != nil || len(locPage.Locations) != 1 {
			t.Fatalf("SearchLocationsPage = (%+v, %v)", locPage, err)
		}
		chk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{Currency: "USD"})
		if err != nil {
			t.Fatalf("CreateCheckout(loopback continue_url): %v", err)
		}
		if chk.ContinueURL != "http://127.0.0.1:8080/embedded/continue" {
			t.Fatalf("ContinueURL = %q", chk.ContinueURL)
		}
	})
}

type loopbackContinueCheckout struct {
	base        *fakeRESTMerchant
	continueURL string
}

func (l *loopbackContinueCheckout) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := l.base.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	chk.ContinueURL = l.continueURL
	return chk, nil
}
func (l *loopbackContinueCheckout) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return l.base.GetCheckout(ctx, id)
}
func (l *loopbackContinueCheckout) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return l.base.UpdateCheckout(ctx, id, req)
}
func (l *loopbackContinueCheckout) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return l.base.CompleteCheckout(ctx, id, req)
}
func (l *loopbackContinueCheckout) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return l.base.CancelCheckout(ctx, id)
}

func TestRESTAllOperationsOptionsAndErrorPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		jwk, _ := signing.ECDSAPublicKeyToJWK("k1", &priv.PublicKey)

		svc := &fakeRESTMerchant{
			items: []schema.CatalogItem{{ID: "sku_1", Title: "One", Price: schema.Money{Amount: 100, Currency: "USD"}}},
			locs:  []schema.Location{{ID: "loc_1", Name: "Flagship", Address: schema.PostalAddress{Country: "US"}}},
			carts: make(map[string]schema.Cart),
			chks:  make(map[string]schema.Checkout),
		}
		merchantProf, err := transport.BuildMerchantProfile(
			"https://merchant.example",
			schema.SpecVersion,
			transport.Handlers{Catalog: svc, Location: svc, Cart: svc, Checkout: svc},
		)
		if err != nil {
			t.Fatalf("BuildMerchantProfile: %v", err)
		}
		agentProf := &discovery.Profile{
			UCP:  merchantProf.UCP,
			Keys: []discovery.SigningKey{jwk},
		}

		wrapper := transport.NewServiceWrapper(
			svc,
			transport.WithMerchantProfile(merchantProf),
			transport.WithClock(time.Now),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		)
		handler := rest.NewHandlerFromWrapper(
			wrapper,
			rest.WithVerifySignatures(signing.VerifyOptions{
				Clock:                time.Now,
				RequireContentDigest: true,
			}),
			rest.WithMaxBodyBytes(512),
		)
		srv := httptest.NewTestServer(t, handler)

		client, err := rest.NewClient(
			"https://merchant.example",
			rest.WithHTTPClient(srv.Client()),
			rest.WithAllowPrivateNetworks(true),
			rest.WithNegotiatedVersion(schema.SpecVersion),
			rest.WithRetryBackoffs([]time.Duration{5 * time.Millisecond}),
			rest.WithRequestTimeout(2*time.Second),
			rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
			rest.WithSigningKey("k1", priv),
			rest.WithClock(time.Now),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx := t.Context()
		// Exercise every REST operation & pagination path.
		var locCount int
		for loc, err := range client.SearchLocations(ctx, &schema.LocationSearchRequest{}) {
			if err != nil || loc.ID != "loc_1" {
				t.Fatalf("SearchLocations = (%+v, %v)", loc, err)
			}
			locCount++
		}
		if locCount != 1 {
			t.Fatalf("locCount = %d, want 1", locCount)
		}
		if loc, err := client.LookupLocation(ctx, "loc_1"); err != nil || loc.ID != "loc_1" {
			t.Fatalf("LookupLocation = (%+v, %v)", loc, err)
		}
		cart, err := client.CreateCart(ctx, &schema.CreateCartRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCart: %v", err)
		}
		if _, err := client.GetCart(ctx, cart.ID); err != nil {
			t.Fatalf("GetCart: %v", err)
		}
		if _, err := client.UpdateCart(ctx, cart.ID, &schema.UpdateCartRequest{LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_1"}, Quantity: 2}}}); err != nil {
			t.Fatalf("UpdateCart: %v", err)
		}
		if _, err := client.CancelCart(ctx, cart.ID); err != nil {
			t.Fatalf("CancelCart: %v", err)
		}

		chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{Currency: "USD"})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		if _, err := client.GetCheckout(ctx, chk.ID); err != nil {
			t.Fatalf("GetCheckout: %v", err)
		}
		if _, err := client.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{}); err != nil {
			t.Fatalf("UpdateCheckout: %v", err)
		}
		if _, err := client.CancelCheckout(ctx, chk.ID); err != nil {
			t.Fatalf("CancelCheckout: %v", err)
		}

		// Client validation errors for empty IDs and nil requests.
		if _, err := client.LookupCatalogItem(ctx, ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("LookupCatalogItem('') err = %v", err)
		}
		if _, err := client.LookupLocation(ctx, ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("LookupLocation('') err = %v", err)
		}
		if _, err := client.CreateCart(ctx, nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CreateCart(nil) err = %v", err)
		}
		if _, err := client.GetCart(ctx, ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("GetCart('') err = %v", err)
		}
		if _, err := client.UpdateCart(ctx, "", nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("UpdateCart('', nil) err = %v", err)
		}
		if _, err := client.CancelCart(ctx, ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CancelCart('') err = %v", err)
		}
		if _, err := client.CreateCheckout(ctx, nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CreateCheckout(nil) err = %v", err)
		}
		if _, err := client.GetCheckout(ctx, ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("GetCheckout('') err = %v", err)
		}
		if _, err := client.UpdateCheckout(ctx, "", nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("UpdateCheckout('', nil) err = %v", err)
		}
		if _, err := client.CompleteCheckout(ctx, "", nil); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CompleteCheckout('', nil) err = %v", err)
		}
		if _, err := client.CancelCheckout(ctx, ""); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("CancelCheckout('') err = %v", err)
		}

		// Unsigned handler exercising decodeBody error paths (empty body, bad JSON, >512 bytes).
		openHandler := rest.NewHandler(svc, rest.WithMaxBodyBytes(32), rest.WithWrapperOptions(transport.WithRequireUCPAgent(false)))
		openSrv := httptest.NewTestServer(t, openHandler)
		reqEmpty, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/carts", nil)
		respEmpty, err := openSrv.Client().Do(reqEmpty)
		if err != nil {
			t.Fatalf("Do(empty): %v", err)
		}
		_ = respEmpty.Body.Close()
		if respEmpty.StatusCode != http.StatusBadRequest {
			t.Fatalf("empty POST /carts status = %d, want 400", respEmpty.StatusCode)
		}

		reqBadJSON, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/carts", strings.NewReader(`{bad`))
		respBadJSON, err := openSrv.Client().Do(reqBadJSON)
		if err != nil {
			t.Fatalf("Do(badJSON): %v", err)
		}
		_ = respBadJSON.Body.Close()
		if respBadJSON.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad JSON POST /carts status = %d, want 400", respBadJSON.StatusCode)
		}

		reqBig, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://merchant.example/carts", strings.NewReader(strings.Repeat("a", 64)))
		respBig, err := openSrv.Client().Do(reqBig)
		if err != nil {
			t.Fatalf("Do(big): %v", err)
		}
		_ = respBig.Body.Close()
		if respBig.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized POST /carts status = %d, want 413", respBig.StatusCode)
		}
	})
}
