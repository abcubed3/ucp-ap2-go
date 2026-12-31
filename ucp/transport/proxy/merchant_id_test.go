package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/proxy"
)

type recordingProxySessionStore struct {
	mu      sync.Mutex
	inner   transport.CheckoutSessionStore
	active  map[transport.SessionKey]struct{}
	gets    []transport.SessionKey
	upserts []transport.SessionKey
	deletes []transport.SessionKey
}

func newRecordingProxySessionStore(clock func() time.Time) *recordingProxySessionStore {
	return &recordingProxySessionStore{
		inner:  transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock),
		active: make(map[transport.SessionKey]struct{}),
	}
}

func (s *recordingProxySessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	s.mu.Lock()
	s.gets = append(s.gets, key)
	s.mu.Unlock()
	return s.inner.Get(ctx, key)
}

func (s *recordingProxySessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	s.mu.Lock()
	s.upserts = append(s.upserts, key)
	s.active[key] = struct{}{}
	s.mu.Unlock()
	return s.inner.UpsertAndLock(ctx, key, rec)
}

func (s *recordingProxySessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	s.mu.Lock()
	s.deletes = append(s.deletes, key)
	delete(s.active, key)
	s.mu.Unlock()
	return s.inner.Delete(ctx, key)
}

func (s *recordingProxySessionStore) activeKeys() []transport.SessionKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]transport.SessionKey, 0, len(s.active))
	for k := range s.active {
		keys = append(keys, k)
	}
	return keys
}

func buildTenantCompleteReq(t *testing.T, fx *ap2ProxyFixture, audience, tenantMerchantID, checkoutID string, rawCheckout []byte, cpJTI string, amountMinor int64) *schema.CompleteCheckoutRequest {
	t.Helper()
	iat := fx.now.Add(time.Minute).Unix()
	exp := fx.now.Add(time.Hour).Unix()

	closedChk, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       rawCheckout,
		MerchantPublicKey: &fx.merchPriv.PublicKey,
		IssuerSigner:      fx.userPriv,
		HolderSigner:      fx.userPriv,
		Audience:          audience,
		Nonce:             checkoutID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate(%s): %v", tenantMerchantID, err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(rawCheckout, vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth(%s): %v", tenantMerchantID, err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: tenantMerchantID, Name: tenantMerchantID}).
		PaymentAmount(mandate.Amount{Amount: amountMinor, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build(%s): %v", tenantMerchantID, err)
	}
	closedPay, err := vdc.IssueDirectPaymentMandate(fx.userPriv, cp, vdc.MandateIssueOptions{
		JTI: cpJTI,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: fx.userPriv,
			Audience:     audience,
			Nonce:        checkoutID,
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate(%s): %v", tenantMerchantID, err)
	}

	req := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "card_4242",
			HandlerID: "tokenized_card",
			Type:      "tokenized_card",
			Token:     "tok_ok",
		},
	}
	_ = schema.EncodeExtension(&req.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: closedChk,
		PaymentMandate:  closedPay,
	})
	return req
}

func TestProxyMultiTenantMerchantProfileResolverIsolatesCheckoutSessions(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	clock := func() time.Time { return fx.now }

	const sharedCheckoutID = "chk_shared_tenant"
	const rawTenantA = "https://Tenant-A.Example/"
	const rawTenantB = "https://Tenant-B.Example/"
	const normTenantA = "https://tenant-a.example"
	const normTenantB = "https://tenant-b.example"

	// Upstream returns different totals per tenant for the SAME checkout ID.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		amount := "1500"
		if r.Header.Get("X-Tenant") == "B" {
			amount = "4200"
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"`+sharedCheckoutID+`","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Item","price":`+amount+`},"quantity":1,"totals":[{"type":"total","amount":`+amount+`}]}],"totals":[{"type":"total","amount":`+amount+`}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions/"+sharedCheckoutID+"/complete":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"`+sharedCheckoutID+`","status":"completed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":`+amount+`}],"order_id":"ord_`+r.Header.Get("X-Tenant")+`","order":{"id":"ord_`+r.Header.Get("X-Tenant")+`","checkout_id":"`+sharedCheckoutID+`","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":`+amount+`}]}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"not_found","message":"unknown route"}`)
		}
	}))
	defer backend.Close()

	store := newRecordingProxySessionStore(clock)
	redemptions := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock))

	const gatewayAudience = "https://gateway.example"
	ap2Cfg := fx.ap2Config(nil, redemptions, nil)
	ap2Cfg.ExpectedMerchantID = ""
	ap2Cfg.ExpectedAudience = gatewayAudience
	ap2Cfg.TenantID = ""

	h, err := proxy.NewRESTProxyHandler(
		backend.URL,
		proxy.WithHTTPClient(backend.Client()),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithAP2Config(ap2Cfg),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfileResolver(func(_ context.Context, headers http.Header, _ transport.RequestMeta) ([]*discovery.Profile, string, error) {
				if headers.Get("X-Tenant") == "B" {
					return []*discovery.Profile{fx.merchProfNew, fx.merchProfOld}, rawTenantB, nil
				}
				return []*discovery.Profile{fx.merchProfNew, fx.merchProfOld}, rawTenantA, nil
			}),
			transport.WithCheckoutSessionStore(store),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return fx.agentProfA, nil
			}),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	// 1. Create checkout for Tenant A ($15.00) and Tenant B ($42.00) with the SAME CheckoutID.
	createForTenant := func(tenant string) []byte {
		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://gateway.example/checkout-sessions",
			strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		req.Header.Set("X-Tenant", tenant)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("tenant %s create status = %d, body = %s", tenant, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}

	rawChkA := createForTenant("A")
	rawChkB := createForTenant("B")

	// Both tenants must have distinct isolated entries in CheckoutSessionStore with their own totals.
	recA, foundA, err := store.inner.Get(t.Context(), transport.SessionKey{MerchantID: normTenantA, CheckoutID: sharedCheckoutID})
	if err != nil || !foundA || recA.TotalAmount != 1500 {
		t.Fatalf("tenant A session = (%+v, found=%v, err=%v), want TotalAmount=1500", recA, foundA, err)
	}
	recB, foundB, err := store.inner.Get(t.Context(), transport.SessionKey{MerchantID: normTenantB, CheckoutID: sharedCheckoutID})
	if err != nil || !foundB || recB.TotalAmount != 4200 {
		t.Fatalf("tenant B session = (%+v, found=%v, err=%v), want TotalAmount=4200", recB, foundB, err)
	}
	if recA.CheckoutHash == recB.CheckoutHash {
		t.Fatal("expected distinct CheckoutHash values for isolated tenants")
	}

	// 2. Complete both checkouts independently; neither tenant collides with the other.
	completeForTenant := func(tenant, tenantURL string, rawChk []byte, cpJTI string, amount int64) {
		compObj := buildTenantCompleteReq(t, fx, gatewayAudience, tenantURL, sharedCheckoutID, rawChk, cpJTI, amount)
		compBody, err := json.Marshal(compObj)
		if err != nil {
			t.Fatalf("marshal complete req (%s): %v", tenant, err)
		}
		req := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://gateway.example/checkout-sessions/"+sharedCheckoutID+"/complete",
			bytes.NewReader(compBody),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		req.Header.Set("X-Tenant", tenant)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("tenant %s complete status = %d, body = %s", tenant, rec.Code, rec.Body.String())
		}
	}

	completeForTenant("A", normTenantA, rawChkA, "jti_tenant_a_1", 1500)
	// Tenant B's session must still be intact after Tenant A completes.
	if _, stillB, err := store.inner.Get(t.Context(), transport.SessionKey{MerchantID: normTenantB, CheckoutID: sharedCheckoutID}); err != nil || !stillB {
		t.Fatalf("tenant B session missing after tenant A completion: found=%v err=%v", stillB, err)
	}

	completeForTenant("B", normTenantB, rawChkB, "jti_tenant_b_1", 4200)

	// Zero active or orphan entries remain, and empty MerchantID was never touched.
	if active := store.activeKeys(); len(active) != 0 {
		t.Fatalf("expected zero remaining sessions in store, got %+v", active)
	}
	for _, k := range append(append(store.gets, store.upserts...), store.deletes...) {
		if k.MerchantID == "" {
			t.Fatalf("unexpected empty MerchantID key accessed: %+v", k)
		}
	}
}

func TestProxyUnnormalizedMerchantURLUsesSingleNormalizedSessionKey(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	clock := func() time.Time { return fx.now }

	const unnormalizedURL = "https://Merchant.Example/"
	const normalizedURL = "https://merchant.example"
	const checkoutID = "chk_norm_1"

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"`+checkoutID+`","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions/"+checkoutID+"/complete":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"`+checkoutID+`","status":"completed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}],"order_id":"ord_norm_1","order":{"id":"ord_norm_1","checkout_id":"`+checkoutID+`","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}]}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"not_found","message":"unknown route"}`)
		}
	}))
	defer backend.Close()

	store := newRecordingProxySessionStore(clock)
	redemptions := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock))

	ap2Cfg := fx.ap2Config(nil, redemptions, nil)
	ap2Cfg.ExpectedMerchantID = unnormalizedURL
	ap2Cfg.ExpectedAudience = unnormalizedURL
	ap2Cfg.TenantID = ""

	h, err := proxy.NewRESTProxyHandler(
		backend.URL,
		proxy.WithHTTPClient(backend.Client()),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithAP2Config(ap2Cfg),
		proxy.WithWrapperOptions(
			transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
			transport.WithMerchantURL(unnormalizedURL),
			transport.WithCheckoutSessionStore(store),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return fx.agentProfA, nil
			}),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	// 1. Create checkout.
	createReq := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"https://gateway.example/checkout-sessions",
		strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
	)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", createRec.Code, createRec.Body.String())
	}

	// 2. Complete checkout (mandate carries unnormalizedURL matching ExpectedMerchantID/ExpectedAudience).
	compObj := buildTenantCompleteReq(t, fx, unnormalizedURL, unnormalizedURL, checkoutID, createRec.Body.Bytes(), "jti_norm_1", 3500)
	compBody, err := json.Marshal(compObj)
	if err != nil {
		t.Fatalf("marshal complete req: %v", err)
	}
	compReq := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"https://gateway.example/checkout-sessions/"+checkoutID+"/complete",
		bytes.NewReader(compBody),
	)
	compReq.Header.Set("Content-Type", "application/json")
	compReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	compRec := httptest.NewRecorder()
	h.ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete status = %d, body = %s", compRec.Code, compRec.Body.String())
	}

	wantKey := transport.SessionKey{MerchantID: normalizedURL, CheckoutID: checkoutID}
	allKeys := append(append(store.gets, store.upserts...), store.deletes...)
	if len(allKeys) == 0 {
		t.Fatal("expected CheckoutSessionStore operations to be recorded")
	}
	for _, k := range allKeys {
		if k != wantKey {
			t.Fatalf("observed non-normalized or divergent SessionKey %+v, want only %+v", k, wantKey)
		}
	}
	if active := store.activeKeys(); len(active) != 0 {
		t.Fatalf("expected zero orphan entries in CheckoutSessionStore, got %+v", active)
	}
}
