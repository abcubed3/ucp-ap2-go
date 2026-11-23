package rest_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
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
	"testing"
	"testing/synctest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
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
					ID: "li_1", ItemID: "sku_1", Title: "Coffee", Quantity: 1,
					UnitPrice:  schema.Money{Amount: 1500, Currency: "USD"},
					TotalPrice: schema.Money{Amount: 1500, Currency: "USD"},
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
			LineItems: []schema.LineItemInput{{ItemID: "sku_1", Quantity: 1}},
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

func (m *fakeRESTMerchant) CreateCart(_ context.Context, req *schema.CreateCartRequest) (*schema.Cart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := schema.Cart{
		ID:       "cart_1",
		Status:   "active",
		Currency: req.Currency,
		LineItems: []schema.LineItem{{
			ID: "li_1", ItemID: req.LineItems[0].ItemID, Title: "Item", Quantity: req.LineItems[0].Quantity,
			UnitPrice: schema.Money{Amount: 1000, Currency: req.Currency}, TotalPrice: schema.Money{Amount: 1000 * req.LineItems[0].Quantity, Currency: req.Currency},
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
			ID: "li_1", ItemID: "sku_1", Title: "Item", Quantity: 1,
			UnitPrice: schema.Money{Amount: 1000, Currency: req.Currency}, TotalPrice: schema.Money{Amount: 1000, Currency: req.Currency},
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
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCatalogID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"},
				{Name: schema.CapabilityCartID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/cart"},
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: merchantProf.UCP.Capabilities,
		},
		SigningKeys: []discovery.SigningKey{jwk},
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
