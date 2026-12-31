package proxy_test

import (
	"bufio"
	"bytes"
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
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/proxy"
)

type spyHook struct {
	telemetry.NopHook
	mu         sync.Mutex
	rejects    []telemetry.SignatureRejectEvent
	mcpEvents  []telemetry.MCPSessionEvent
	transports []telemetry.TransportEvent
}

func (h *spyHook) StartDiscovery(ctx context.Context, _ string) (context.Context, func(telemetry.DiscoveryEvent)) {
	return ctx, func(telemetry.DiscoveryEvent) {}
}
func (h *spyHook) StartNegotiate(ctx context.Context, _, _ string) (context.Context, func(telemetry.NegotiateEvent)) {
	return ctx, func(telemetry.NegotiateEvent) {}
}
func (h *spyHook) StartTransportCall(ctx context.Context, _, _, _ string) (context.Context, func(telemetry.TransportEvent)) {
	return ctx, func(ev telemetry.TransportEvent) {
		h.mu.Lock()
		h.transports = append(h.transports, ev)
		h.mu.Unlock()
	}
}
func (h *spyHook) StartWebhook(ctx context.Context, _, _ string) (context.Context, func(telemetry.WebhookEvent)) {
	return ctx, func(telemetry.WebhookEvent) {}
}
func (h *spyHook) StartAP2Bridge(ctx context.Context, _, _ string) (context.Context, func(telemetry.AP2BridgeEvent)) {
	return ctx, func(telemetry.AP2BridgeEvent) {}
}
func (h *spyHook) ExtractHTTP(ctx context.Context, hdr http.Header) context.Context {
	if tp := hdr.Get("traceparent"); tp != "" {
		return context.WithValue(ctx, traceContextKey{}, tp)
	}
	return ctx
}
func (h *spyHook) InjectHTTP(ctx context.Context, hdr http.Header) {
	if tp, ok := ctx.Value(traceContextKey{}).(string); ok && tp != "" {
		hdr.Set("traceparent", tp)
	}
}
func (h *spyHook) ExtractMeta(ctx context.Context, meta map[string]any) context.Context {
	if tp, ok := meta["traceparent"].(string); ok && tp != "" {
		return context.WithValue(ctx, traceContextKey{}, tp)
	}
	return ctx
}
func (h *spyHook) InjectMeta(ctx context.Context, meta map[string]any) {
	if tp, ok := ctx.Value(traceContextKey{}).(string); ok && tp != "" {
		meta["traceparent"] = tp
	}
}
func (h *spyHook) OnSignatureReject(_ context.Context, ev telemetry.SignatureRejectEvent) {
	h.mu.Lock()
	h.rejects = append(h.rejects, ev)
	h.mu.Unlock()
}
func (h *spyHook) OnMCPSession(_ context.Context, ev telemetry.MCPSessionEvent) {
	h.mu.Lock()
	h.mcpEvents = append(h.mcpEvents, ev)
	h.mu.Unlock()
}
func (h *spyHook) OnAP2Bridge(context.Context, telemetry.AP2BridgeEvent) {}

type traceContextKey struct{}

type sharedTestMCPSessionStore struct {
	mu      sync.Mutex
	records map[string]mcp.SessionRecord
}

func newSharedTestMCPSessionStore() *sharedTestMCPSessionStore {
	return &sharedTestMCPSessionStore{records: make(map[string]mcp.SessionRecord)}
}

func (s *sharedTestMCPSessionStore) Create(_ context.Context, rec mcp.SessionRecord, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.ID] = rec
	return nil
}

func (s *sharedTestMCPSessionStore) ValidateAndTouch(_ context.Context, sessionID, owner string, _ time.Duration) error {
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

func (s *sharedTestMCPSessionStore) Delete(_ context.Context, sessionID, owner string) error {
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

type ap2ProxyFixture struct {
	now          time.Time
	merchantID   string
	userPriv     *ecdsa.PrivateKey
	userJWK      *vdc.JWK
	agentAP2Priv ed25519.PrivateKey
	agentAP2JWK  *vdc.JWK
	merchPriv    *ecdsa.PrivateKey
	procPriv     ed25519.PrivateKey
	procPub      crypto.PublicKey

	agentAHTTPPriv *ecdsa.PrivateKey
	agentBHTTPPriv *ecdsa.PrivateKey

	merchProfNew  *discovery.Profile
	merchProfOld  *discovery.Profile
	agentProfA    *discovery.Profile
	agentProfAAlt *discovery.Profile
	agentProfB    *discovery.Profile

	openChk string
	openPay string
}

func newAP2ProxyFixture(t *testing.T) *ap2ProxyFixture {
	t.Helper()
	now := time.Unix(1750000000, 0)
	merchantID := "shop.example.com"

	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)

	_, agentAP2Priv, _ := ed25519.GenerateKey(rand.Reader)
	agentAP2JWK, _ := vdc.JWKFromPublicKey(agentAP2Priv.Public())

	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	procPub, procPriv, _ := ed25519.GenerateKey(rand.Reader)

	agentAHTTPPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentBHTTPPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwkA, _ := signing.ECDSAPublicKeyToJWK("agent-a-k1", &agentAHTTPPriv.PublicKey)
	jwkB, _ := signing.ECDSAPublicKeyToJWK("agent-b-k1", &agentBHTTPPriv.PublicKey)

	openChk := ""
	openPay := ""

	capsFor := func(ver string, withAP2 bool) map[string][]discovery.CapabilityEntry {
		caps := map[string][]discovery.CapabilityEntry{
			schema.CapabilityCatalogID:  {{Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/catalog"}},
			schema.CapabilityLocationID: {{Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/location"}},
			schema.CapabilityCartID:     {{Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/cart"}},
			schema.CapabilityCheckoutID: {{Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/checkout"}},
		}
		if withAP2 {
			caps[ap2bridge.ExtensionID] = []discovery.CapabilityEntry{{
				Version: ver,
				Spec:    "https://ucp.dev/" + ver + "/specification/ap2",
				Extends: []string{schema.CapabilityCheckoutID},
				Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
			}}
		}
		return caps
	}

	merchProfNew := &discovery.Profile{UCP: discovery.ProfileUCPMeta{Version: "2026-11-15", Capabilities: capsFor("2026-11-15", true)}}
	merchProfOld := &discovery.Profile{UCP: discovery.ProfileUCPMeta{Version: schema.SpecVersion, Capabilities: capsFor(schema.SpecVersion, true)}}

	agentProfA := &discovery.Profile{
		UCP:  discovery.ProfileUCPMeta{Version: schema.SpecVersion, Capabilities: capsFor(schema.SpecVersion, true)},
		Keys: []discovery.SigningKey{jwkA},
	}
	agentProfAAlt := &discovery.Profile{
		UCP:  discovery.ProfileUCPMeta{Version: "2026-11-15", Capabilities: capsFor("2026-11-15", true)},
		Keys: []discovery.SigningKey{jwkA},
	}
	agentProfB := &discovery.Profile{
		UCP:  discovery.ProfileUCPMeta{Version: schema.SpecVersion, Capabilities: capsFor(schema.SpecVersion, false)},
		Keys: []discovery.SigningKey{jwkB},
	}

	return &ap2ProxyFixture{
		now:            now,
		merchantID:     merchantID,
		userPriv:       userPriv,
		userJWK:        userJWK,
		agentAP2Priv:   agentAP2Priv,
		agentAP2JWK:    agentAP2JWK,
		merchPriv:      merchPriv,
		procPriv:       procPriv,
		procPub:        procPub,
		agentAHTTPPriv: agentAHTTPPriv,
		agentBHTTPPriv: agentBHTTPPriv,
		merchProfNew:   merchProfNew,
		merchProfOld:   merchProfOld,
		agentProfA:     agentProfA,
		agentProfAAlt:  agentProfAAlt,
		agentProfB:     agentProfB,
		openChk:        openChk,
		openPay:        openPay,
	}
}

func (f *ap2ProxyFixture) buildCompleteReq(t *testing.T, checkoutID string, rawCheckout []byte, _, cpJTI string, amountMinor int64) *schema.CompleteCheckoutRequest {
	t.Helper()
	iat := f.now.Add(time.Minute).Unix()
	exp := f.now.Add(time.Hour).Unix()

	closedChk, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       rawCheckout,
		MerchantPublicKey: &f.merchPriv.PublicKey,
		IssuerSigner:      f.userPriv,
		HolderSigner:      f.userPriv,
		Audience:          f.merchantID,
		Nonce:             checkoutID,
		IssuedAt:          iat,
		ExpiresAt:         exp,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(rawCheckout, vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: f.merchantID, Name: f.merchantID}).
		PaymentAmount(mandate.Amount{Amount: amountMinor, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_4242", Type: "tokenized_card"}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("PaymentMandate Build: %v", err)
	}
	closedPay, err := vdc.IssueDirectPaymentMandate(f.userPriv, cp, vdc.MandateIssueOptions{
		JTI: cpJTI,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: f.userPriv,
			Audience:     f.merchantID,
			Nonce:        checkoutID,
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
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

func (f *ap2ProxyFixture) ap2Config(sessions transport.CheckoutSessionStore, redemptions ap2bridge.RedemptionStore, hook telemetry.Hook) ap2bridge.CheckoutMiddlewareConfig {
	return ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                f.merchPriv,
		MerchantKeyID:                 "merch-proxy-k1",
		ExpectedMerchantID:            f.merchantID,
		ExpectedAudience:              f.merchantID,
		TenantID:                      f.merchantID,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return f.userJWK, f.agentAP2JWK, nil
		},
		IssueReceipts: func(_ context.Context, _ []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			chkRcpt, err := receipt.SignCheckoutReceipt(f.merchPriv, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       f.merchantID,
				IAT:       f.now.Add(2 * time.Minute).Unix(),
				Reference: summary.ClosedCheckoutReference,
				OrderID:   "ord_py_1",
			}, receipt.WithKeyID("merch-proxy-k1"))
			if err != nil {
				return "", "", err
			}
			payRcpt, err := receipt.SignPaymentReceipt(f.procPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "proc.example",
				IAT:                   f.now.Add(2 * time.Minute).Unix(),
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "pay_ord_py_1",
				PSPConfirmationID:     "psp_ord_py_1",
				NetworkConfirmationID: "net_ord_py_1",
			}, receipt.WithKeyID("proc-proxy-k1"))
			return chkRcpt, payRcpt, err
		},
		RedemptionStore:      redemptions,
		CheckoutSessionStore: sessions,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return f.now.Add(time.Minute) },
		},
		Telemetry: hook,
	}
}

func mustRef(t *testing.T, mandateTokenOrChain string) string {
	t.Helper()
	ref, err := receipt.MandateReference(mandateTokenOrChain)
	if err != nil {
		t.Fatalf("receipt.MandateReference: %v", err)
	}
	return ref
}

func TestProxyConstructorValidation(t *testing.T) {
	t.Parallel()

	badURLs := []string{
		"",
		"http://merchant.example/ucp",
		"http://10.0.0.1:8080/ucp",
		"https://user:pass@merchant.example/ucp",
		"https://merchant.example/ucp/",
		"https://merchant.example/ucp?x=1",
	}
	for _, u := range badURLs {
		if _, err := proxy.NewRESTProxyHandler(u, proxy.WithAllowInsecureLoopback(true)); err == nil {
			t.Fatalf("NewRESTProxyHandler(%q) expected error", u)
		}
		if _, err := proxy.NewMCPProxyHandler(u, proxy.WithAllowInsecureLoopback(true)); err == nil {
			t.Fatalf("NewMCPProxyHandler(%q) expected error", u)
		}
	}

	// Plain http://127.0.0.1 is rejected unless WithAllowInsecureLoopback(true).
	if _, err := proxy.NewRESTProxyHandler("http://127.0.0.1:8080"); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("NewRESTProxyHandler(http loopback without option) = %v, want ErrInsecureScheme", err)
	}

	// Unsupported P-224 signer in AP2Config fails eagerly at proxy construction.
	p224Priv, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := proxy.NewRESTProxyHandler("http://127.0.0.1:8080",
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{MerchantSigner: p224Priv}),
	); !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("NewRESTProxyHandler(P-224) = %v, want ErrAlgDisallowed", err)
	}
	if _, err := proxy.NewMCPProxyHandler("http://127.0.0.1:8080",
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{MerchantSigner: p224Priv}),
	); !errors.Is(err, vdc.ErrAlgDisallowed) {
		t.Fatalf("NewMCPProxyHandler(P-224) = %v, want ErrAlgDisallowed", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRESTProxyTwoPodsNonGoBackendCrossVersionAP2AndRollback(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	hook := &spyHook{}

	var (
		mu             sync.Mutex
		sawSigHeader   bool
		sawTraceHeader string
		sawNegVersions []string
		sawSessionIDs  []string
		fail502        atomic.Bool
		declineNext    atomic.Bool
	)

	// Mock non-Go Python/Node REST backend returning custom JSON keys and stale Content-Length/Content-Digest/ETag.
	backend := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Signature") != "" || r.Header.Get("Signature-Input") != "" {
			sawSigHeader = true
		}
		if tp := r.Header.Get("traceparent"); tp != "" {
			sawTraceHeader = tp
		}
		if nv := r.Header.Get("UCP-Negotiated-Version"); nv != "" {
			sawNegVersions = append(sawNegVersions, nv)
		}
		if sid := r.Header.Get("UCP-Session-Id"); sid != "" {
			sawSessionIDs = append(sawSessionIDs, sid)
		}
		mu.Unlock()

		writeWithDigestHeaders := func(status int, payload string) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Digest", "sha-256=:dGVzdA==:")
			w.Header().Set("ETag", `"py-etag-v1"`)
			w.Header().Set("X-Backend", "python-stub")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, payload)
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/checkout-sessions":
			writeWithDigestHeaders(http.StatusCreated, `{"id":"chk_py_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}],"messages":[{"type":"info","message":"Support contact: support@shop.example.com"}],"com.merchant.loyalty_tier":"platinum","custom_score":99.5}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/checkout-sessions/chk_py_1":
			writeWithDigestHeaders(http.StatusOK, `{"id":"chk_py_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}],"com.merchant.loyalty_tier":"platinum"}`)
		case r.Method == http.MethodPut && r.URL.Path == "/api/checkout-sessions/chk_py_1":
			writeWithDigestHeaders(http.StatusOK, `{"id":"chk_py_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}],"com.merchant.loyalty_tier":"platinum","updated_flag":true}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/checkout-sessions/chk_py_1/complete":
			if fail502.Load() {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(w, `{"code":"bad_gateway","message":"upstream python worker crashed"}`)
				return
			}
			if declineNext.Load() {
				declineNext.Store(false)
				writeWithDigestHeaders(http.StatusOK, `{"code":"card_declined","severity":"recoverable","message":"Card 4111-1111-1111-1111 declined for buyer@example.com","retryable":true,"custom_decline_reason":"insufficient_funds"}`)
				return
			}
			writeWithDigestHeaders(http.StatusOK, `{"id":"chk_py_1","status":"completed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}],"order_id":"ord_py_1","order":{"id":"ord_py_1","checkout_id":"chk_py_1","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}]},"com.merchant.loyalty_tier":"platinum"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/checkout-sessions/chk_py_1/cancel":
			writeWithDigestHeaders(http.StatusOK, `{"id":"chk_py_1","status":"canceled","currency":"USD","totals":[{"type":"total","amount":3500}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/catalog/search":
			writeWithDigestHeaders(http.StatusOK, `{"items":[{"id":"SKU-1","title":"Espresso","price":{"amount":3500,"currency":"USD"}}],"total":1,"com.merchant.facet":"beans"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/catalog/items/SKU-1":
			writeWithDigestHeaders(http.StatusOK, `{"id":"SKU-1","title":"Espresso","price":{"amount":3500,"currency":"USD"}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/locations/search":
			writeWithDigestHeaders(http.StatusOK, `{"locations":[{"id":"loc_1","name":"Roastery","address":{"country":"US"}}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/locations/loc_1":
			writeWithDigestHeaders(http.StatusOK, `{"id":"loc_1","name":"Roastery","address":{"country":"US"}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/carts":
			writeWithDigestHeaders(http.StatusCreated, `{"id":"cart_py_1","status":"active","currency":"USD","totals":[{"type":"total","amount":3500}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"not_found","message":"unknown route"}`)
		}
	}))

	sharedSessions := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fx.now })
	sharedIdem := transport.NewMemoryIdempotencyStore(64, func() time.Time { return fx.now })
	sharedRedemption := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return fx.now }))

	agentResolver := func(_ context.Context, u string) (*discovery.Profile, error) {
		switch {
		case strings.Contains(u, "agent-a-new"):
			return fx.agentProfAAlt, nil
		case strings.Contains(u, "agent-b"):
			return fx.agentProfB, nil
		default:
			return fx.agentProfA, nil
		}
	}

	opts := []proxy.Option{
		proxy.WithHTTPClient(backend.Client()),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithBasePath("/gw"),
		proxy.WithRequireSignatures(true),
		proxy.WithMaxBodyBytes(1 << 16),
		proxy.WithMaxResponseBytes(1 << 20),
		proxy.WithAP2Config(fx.ap2Config(sharedSessions, sharedRedemption, hook)),
		proxy.WithWrapperOptions(
			transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
			transport.WithMerchantURL(fx.merchantID),
			transport.WithCheckoutSessionStore(sharedSessions),
			transport.WithIdempotencyStore(sharedIdem),
			transport.WithTelemetryHook(hook),
			transport.WithClock(func() time.Time { return fx.now }),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	}

	handlerA, err := proxy.NewRESTProxyHandler("https://backend.example/api", opts...)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler(A): %v", err)
	}
	handlerB, err := proxy.NewRESTProxyHandler("https://backend.example/api", opts...)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler(B): %v", err)
	}
	podA := httptest.NewTestServer(t, handlerA)
	podB := httptest.NewTestServer(t, handlerB)

	// 1. Unsigned REST request is rejected with 401.
	unsignedReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://pod-a.example/gw/catalog/items/SKU-1", nil)
	unsignedReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	unsignedResp, err := podA.Client().Do(unsignedReq)
	if err != nil {
		t.Fatalf("unsigned GET: %v", err)
	}
	_ = unsignedResp.Body.Close()
	if unsignedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned GET status = %d, want 401", unsignedResp.StatusCode)
	}

	// Helper to send signed REST requests with W3C traceparent and optional version hint.
	doSignedREST := func(srv *httptest.Server, method, path, agentURL, versionHint, idemKey string, keyID string, priv *ecdsa.PrivateKey, body []byte) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader = http.NoBody
		if len(body) > 0 {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, "https://gateway.example/gw"+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		ucpAgent, err := signing.FormatUCPAgentWithOptions(agentURL, versionHint, true)
		if err != nil {
			t.Fatalf("FormatUCPAgentWithOptions: %v", err)
		}
		req.Header.Set("UCP-Agent", ucpAgent)
		req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		if err := signing.SignRequest(req, signing.SignOptions{KeyID: keyID, PrivateKey: priv, Clock: func() time.Time { return fx.now }}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, path, err)
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, respBytes
	}

	// 2. Non-checkout catalog/location/cart ops + multi-version UCP-Agent ("2026-11-15").
	catResp, catBody := doSignedREST(podA, http.MethodPost, "/catalog/search", "https://agent-a-new.example/.well-known/ucp", "2026-11-15", "", "agent-a-k1", fx.agentAHTTPPriv, []byte(`{"query":"espresso"}`))
	if catResp.StatusCode != http.StatusOK || !bytes.Contains(catBody, []byte(`"com.merchant.facet":"beans"`)) {
		t.Fatalf("catalog search = (%d, %s)", catResp.StatusCode, catBody)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodGet, "/catalog/items/SKU-1", nil},
		{http.MethodPost, "/locations/search", []byte(`{}`)},
		{http.MethodGet, "/locations/loc_1", nil},
		{http.MethodPost, "/carts", []byte(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`)},
	} {
		r, _ := doSignedREST(podB, tc.method, tc.path, "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "", "agent-a-k1", fx.agentAHTTPPriv, tc.body)
		if r.StatusCode >= 300 {
			t.Fatalf("%s %s status = %d", tc.method, tc.path, r.StatusCode)
		}
	}

	// 3. Cross-pod CreateCheckout on Pod A (2026-08-25) -> verify "ucp" spliced, PII in messages scrubbed BEFORE signing, ap2.merchant_authorization valid, custom keys preserved, headers stripped.
	createResp, createBody := doSignedREST(podA, http.MethodPost, "/checkout-sessions", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_create_1", "agent-a-k1", fx.agentAHTTPPriv, []byte(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`))
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateCheckout status = %d, body = %s", createResp.StatusCode, createBody)
	}
	if createResp.Header.Get("Content-Digest") != "" || createResp.Header.Get("ETag") != "" {
		t.Fatalf("expected invalidated Content-Digest and ETag stripped, got Content-Digest=%q ETag=%q", createResp.Header.Get("Content-Digest"), createResp.Header.Get("ETag"))
	}
	if createResp.Header.Get("X-Backend") != "python-stub" {
		t.Fatalf("expected custom response header preserved, got %q", createResp.Header.Get("X-Backend"))
	}
	if !bytes.Contains(createBody, []byte(`"com.merchant.loyalty_tier":"platinum"`)) || !bytes.Contains(createBody, []byte(`"custom_score":99.5`)) {
		t.Fatalf("expected custom JSON keys preserved byte-for-byte, got %s", createBody)
	}
	if bytes.Contains(createBody, []byte("support@shop.example.com")) {
		t.Fatalf("expected PII scrubbed from checkout messages, got %s", createBody)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchPriv.PublicKey, createBody); err != nil {
		t.Fatalf("ap2.merchant_authorization invalid after ucp splicing: %v\nbody=%s", err, createBody)
	}
	topCreate, err := schema.ParseTopLevelEnvelope(createBody)
	if err != nil || len(topCreate["ucp"]) == 0 {
		t.Fatalf("expected top-level ucp block spliced: err=%v body=%s", err, createBody)
	}

	// 4. GetCheckout & UpdateCheckout on Pod B; non-AP2 Agent B cannot downgrade AP2-locked session.
	getResp, getBody := doSignedREST(podB, http.MethodGet, "/checkout-sessions/chk_py_1", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "", "agent-a-k1", fx.agentAHTTPPriv, nil)
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GetCheckout on Pod B = %d %s", getResp.StatusCode, getBody)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchPriv.PublicKey, getBody); err != nil {
		t.Fatalf("GetCheckout VerifyMerchantAuthorizationRaw: %v", err)
	}
	updResp, updBody := doSignedREST(podB, http.MethodPut, "/checkout-sessions/chk_py_1", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_upd_1", "agent-a-k1", fx.agentAHTTPPriv, []byte(`{"currency":"USD"}`))
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("UpdateCheckout on Pod B = %d %s", updResp.StatusCode, updBody)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchPriv.PublicKey, updBody); err != nil {
		t.Fatalf("UpdateCheckout VerifyMerchantAuthorizationRaw: %v", err)
	}

	downgradeResp, _ := doSignedREST(podB, http.MethodPost, "/checkout-sessions/chk_py_1/complete", "https://agent-b.example/.well-known/ucp", schema.SpecVersion, "", "agent-b-k1", fx.agentBHTTPPriv, []byte(`{}`))
	if downgradeResp.StatusCode != http.StatusConflict {
		t.Fatalf("AP2 downgrade on Pod B status = %d, want 409", downgradeResp.StatusCode)
	}

	compReq := fx.buildCompleteReq(t, "chk_py_1", updBody, "jti_rest_cc_1", "jti_rest_cp_1", 3500)
	compBytes, _ := json.Marshal(compReq)

	// 5. Recoverable decline with PII on Pod B -> 200 OK, PII scrubbed, ucp spliced, RedemptionStore rolled back!
	declineNext.Store(true)
	declResp, declBody := doSignedREST(podB, http.MethodPost, "/checkout-sessions/chk_py_1/complete", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_decl_1", "agent-a-k1", fx.agentAHTTPPriv, compBytes)
	if declResp.StatusCode != http.StatusOK {
		t.Fatalf("recoverable decline status = %d, body = %s", declResp.StatusCode, declBody)
	}
	if bytes.Contains(declBody, []byte("4111-1111-1111-1111")) || bytes.Contains(declBody, []byte("buyer@example.com")) {
		t.Fatalf("recoverable error leaked PII: %s", declBody)
	}
	if !bytes.Contains(declBody, []byte(`"custom_decline_reason":"insufficient_funds"`)) || !bytes.Contains(declBody, []byte(`"ucp"`)) {
		t.Fatalf("recoverable error missing custom key or ucp block: %s", declBody)
	}
	if declResp.Header.Get("Content-Digest") != "" || declResp.Header.Get("ETag") != "" {
		t.Fatalf("expected invalidated headers stripped on recoverable response")
	}

	// 6. Upstream 502 on Pod B rolls back RedemptionStore lease, so retry with same mandate succeeds!
	fail502.Store(true)
	err502Resp, _ := doSignedREST(podB, http.MethodPost, "/checkout-sessions/chk_py_1/complete", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_comp_1", "agent-a-k1", fx.agentAHTTPPriv, compBytes)
	if err502Resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream 502 status = %d, want 502", err502Resp.StatusCode)
	}

	fail502.Store(false)
	okResp, okBody := doSignedREST(podB, http.MethodPost, "/checkout-sessions/chk_py_1/complete", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_comp_1", "agent-a-k1", fx.agentAHTTPPriv, compBytes)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("retry CompleteCheckout status = %d, body = %s", okResp.StatusCode, okBody)
	}
	if okResp.Header.Get("Content-Digest") != "" || okResp.Header.Get("ETag") != "" {
		t.Fatalf("expected invalidated headers stripped on CompleteCheckout")
	}
	if !bytes.Contains(okBody, []byte(`"com.merchant.loyalty_tier":"platinum"`)) {
		t.Fatalf("expected custom key preserved on CompleteCheckout: %s", okBody)
	}
	var compBlock ap2bridge.AP2CheckoutBlock
	_, _ = schema.DecodeExtension(compReq.Extensions, ap2bridge.AP2BlockKey, &compBlock)
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), okBody, ap2bridge.VerifyReceiptsInput{
		MerchantPublicKey:           &fx.merchPriv.PublicKey,
		ProcessorPublicKey:          fx.procPub,
		ExpectedCheckoutMandateHash: mustRef(t, compBlock.CheckoutMandate),
		ExpectedPaymentMandateHash:  mustRef(t, compBlock.PaymentMandate),
	}); err != nil {
		t.Fatalf("VerifyReceiptsRaw failed: %v\nbody=%s", err, okBody)
	}

	// Idempotent replay of CreateCheckout on Pod B hits IdempotencyStore without calling upstream.
	replayCreateResp, replayCreateBody := doSignedREST(podB, http.MethodPost, "/checkout-sessions", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_create_1", "agent-a-k1", fx.agentAHTTPPriv, []byte(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`))
	if replayCreateResp.StatusCode != http.StatusCreated || !bytes.Equal(replayCreateBody, createBody) {
		t.Fatalf("idempotent CreateCheckout replay mismatch: status=%d", replayCreateResp.StatusCode)
	}

	// Re-submitting CompleteCheckout after terminal session deletion fails closed with 409 ErrAP2SessionStateUnknown.
	afterCompResp, _ := doSignedREST(podA, http.MethodPost, "/checkout-sessions/chk_py_1/complete", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "idem_rest_comp_1", "agent-a-k1", fx.agentAHTTPPriv, compBytes)
	if afterCompResp.StatusCode != http.StatusConflict {
		t.Fatalf("post-completion CompleteCheckout status = %d, want 409", afterCompResp.StatusCode)
	}

	// CancelCheckout path + oversized body (413).
	cancelResp, _ := doSignedREST(podA, http.MethodPost, "/checkout-sessions/chk_py_1/cancel", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "", "agent-a-k1", fx.agentAHTTPPriv, nil)
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("CancelCheckout status = %d, want 200", cancelResp.StatusCode)
	}
	bigBody := bytes.Repeat([]byte("a"), (1<<16)+64)
	bigResp, _ := doSignedREST(podA, http.MethodPost, "/carts", "https://agent-a.example/.well-known/ucp", schema.SpecVersion, "", "agent-a-k1", fx.agentAHTTPPriv, bigBody)
	if bigResp.StatusCode != http.StatusBadRequest && bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized REST body status = %d", bigResp.StatusCode)
	}

	// Verify upstream assertions: verified Signature/Signature-Input stripped, W3C traceparent, UCP-Negotiated-Version, UCP-Session-Id injected.
	mu.Lock()
	defer mu.Unlock()
	if sawSigHeader {
		t.Fatal("upstream backend observed Signature/Signature-Input header that should have been stripped")
	}
	if sawTraceHeader == "" {
		t.Fatal("upstream backend did not receive W3C traceparent header")
	}
	if !slices.Contains(sawNegVersions, "2026-11-15") || !slices.Contains(sawNegVersions, schema.SpecVersion) {
		t.Fatalf("expected multi-version UCP-Negotiated-Version headers, got %v", sawNegVersions)
	}
	if !slices.Contains(sawSessionIDs, "chk_py_1") {
		t.Fatalf("expected UCP-Session-Id=chk_py_1 forwarded upstream, got %v", sawSessionIDs)
	}
}

func TestMCPProxyTwoPodsJSONAndSessionStoreAndRollback(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	hook := &spyHook{}

	var (
		mu             sync.Mutex
		sawSigHeader   bool
		sawTraceHeader string
		fail502        atomic.Bool
		declineNext    atomic.Bool
		upstreamCalls  atomic.Int32
	)

	// Mock non-Go MCP backend supporting initialize, tools/list, and checkout tools/call with custom keys + Content-Digest/ETag.
	backend := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Signature") != "" || r.Header.Get("Signature-Input") != "" {
			sawSigHeader = true
		}
		if tp := r.Header.Get("traceparent"); tp != "" {
			sawTraceHeader = tp
		}
		mu.Unlock()

		var req mcp.RPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.Method == mcp.MethodNotificationsInitialized {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Digest", "sha-256=:bWNw:")
		w.Header().Set("ETag", `"mcp-etag-1"`)

		switch req.Method {
		case mcp.MethodInitialize:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"py-mcp","version":"1"}}}`)
		case mcp.MethodToolsList:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"tools":[{"name":"create_checkout","description":"create","inputSchema":{"type":"object"}}]}}`)
		case mcp.MethodToolsCall:
			upstreamCalls.Add(1)
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &params)
			writeTool := func(innerJSON string) {
				txtJSON, _ := json.Marshal(innerJSON)
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"content":[{"type":"text","text":`+string(txtJSON)+`}],"structuredContent":`+innerJSON+`,"custom_result_meta":"ok"}}`)
			}
			switch params.Name {
			case mcp.ToolCreateCheckout, mcp.ToolGetCheckout, mcp.ToolUpdateCheckout:
				writeTool(`{"id":"chk_mcp_py_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":4200},"quantity":1,"totals":[{"type":"total","amount":4200}]}],"totals":[{"type":"total","amount":4200}],"com.merchant.mcp_tag":"vip"}`)
			case mcp.ToolCompleteCheckout:
				if fail502.Load() {
					w.WriteHeader(http.StatusBadGateway)
					_, _ = io.WriteString(w, `{"code":"bad_gateway","message":"mcp backend unavailable"}`)
					return
				}
				if declineNext.Load() {
					declineNext.Store(false)
					writeTool(`{"code":"card_declined","severity":"recoverable","message":"Card 4111-1111-1111-1111 failed for alice@example.com","retryable":true,"custom_decline":"retry"}`)
					return
				}
				writeTool(`{"id":"chk_mcp_py_1","status":"completed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":4200}],"order_id":"ord_py_1","order":{"id":"ord_py_1","checkout_id":"chk_mcp_py_1","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":4200}]},"com.merchant.mcp_tag":"vip"}`)
			case mcp.ToolCancelCheckout:
				writeTool(`{"id":"chk_mcp_py_1","status":"canceled","currency":"USD","totals":[{"type":"total","amount":4200}]}`)
			default:
				writeTool(`{"items":[],"total":0}`)
			}
		}
	}))

	sharedMCPSessions := newSharedTestMCPSessionStore()
	sharedCheckouts := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fx.now })
	sharedIdem := transport.NewMemoryIdempotencyStore(64, func() time.Time { return fx.now })
	sharedRedemption := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return fx.now }))

	opts := []proxy.Option{
		proxy.WithHTTPClient(backend.Client()),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithRequireSignatures(true),
		proxy.WithMCPSessionStore(sharedMCPSessions),
		proxy.WithSessionTimeout(5 * time.Minute),
		proxy.WithMaxSessions(16),
		proxy.WithAP2Config(fx.ap2Config(sharedCheckouts, sharedRedemption, hook)),
		proxy.WithWrapperOptions(
			transport.WithServerProfiles(fx.merchProfOld, fx.merchProfNew),
			transport.WithMerchantURL(fx.merchantID),
			transport.WithCheckoutSessionStore(sharedCheckouts),
			transport.WithIdempotencyStore(sharedIdem),
			transport.WithTelemetryHook(hook),
			transport.WithClock(func() time.Time { return fx.now }),
			transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
				if strings.Contains(u, "agent-b") {
					return fx.agentProfB, nil
				}
				return fx.agentProfA, nil
			}),
		),
	}

	handlerA, err := proxy.NewMCPProxyHandler("https://backend.example/mcp", opts...)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler(A): %v", err)
	}
	handlerB, err := proxy.NewMCPProxyHandler("https://backend.example/mcp", opts...)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler(B): %v", err)
	}
	podA := httptest.NewTestServer(t, handlerA)
	podB := httptest.NewTestServer(t, handlerB)

	// Unsigned POST /mcp rejected with JSON-RPC 401 CodeAppUnauthorized.
	unsigReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":77,"method":"tools/list"}`))
	unsigReq.Header.Set("Content-Type", "application/json")
	unsigReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	unsigResp, err := podA.Client().Do(unsigReq)
	if err != nil {
		t.Fatalf("unsigned POST /mcp: %v", err)
	}
	var unsigRPC mcp.RPCResponse
	_ = json.NewDecoder(unsigResp.Body).Decode(&unsigRPC)
	_ = unsigResp.Body.Close()
	if unsigResp.StatusCode != http.StatusUnauthorized || unsigRPC.Error == nil || unsigRPC.Error.Code != mcp.CodeAppUnauthorized {
		t.Fatalf("unsigned POST /mcp = (%d, %+v), want 401 CodeAppUnauthorized", unsigResp.StatusCode, unsigRPC.Error)
	}

	// Initialize on Pod A via mcp.Client.
	clientA, err := mcp.NewClient(
		"https://gateway.example/mcp",
		mcp.WithHTTPClient(podA.Client()),
		mcp.WithAllowInsecureLoopback(true),
		mcp.WithAllowPrivateNetworks(true),
		mcp.WithAgentProfileURL("https://agent-a.example/.well-known/ucp"),
		mcp.WithNegotiatedVersion(schema.SpecVersion),
		mcp.WithSigningKey("agent-a-k1", fx.agentAHTTPPriv),
		mcp.WithClock(func() time.Time { return fx.now }),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient(A): %v", err)
	}
	if _, err := clientA.Initialize(t.Context()); err != nil {
		t.Fatalf("clientA.Initialize: %v", err)
	}
	sid := clientA.SessionID()
	if sid == "" {
		t.Fatal("expected non-empty Mcp-Session-Id from Pod A")
	}

	// Agent B attempting to hijack sid on Pod B fails with 401 JSON-RPC CodeAppUnauthorized.
	hijackReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{}}`))
	hijackReq.Header.Set("Content-Type", "application/json")
	hijackReq.Header.Set(mcp.HeaderSessionID, sid)
	hijackReq.Header.Set("UCP-Agent", `profile="https://agent-b.example/.well-known/ucp"`)
	_ = signing.SignRequest(hijackReq, signing.SignOptions{KeyID: "agent-b-k1", PrivateKey: fx.agentBHTTPPriv, Clock: func() time.Time { return fx.now }})
	hijackResp, err := podB.Client().Do(hijackReq)
	if err != nil {
		t.Fatalf("hijack POST: %v", err)
	}
	var hijackRPC mcp.RPCResponse
	_ = json.NewDecoder(hijackResp.Body).Decode(&hijackRPC)
	_ = hijackResp.Body.Close()
	if hijackResp.StatusCode != http.StatusUnauthorized || hijackRPC.Error == nil || hijackRPC.Error.Code != mcp.CodeAppUnauthorized {
		t.Fatalf("hijack on Pod B = (%d, %+v), want 401 CodeAppUnauthorized", hijackResp.StatusCode, hijackRPC.Error)
	}

	ucpAgentA, _ := signing.FormatUCPAgentWithOptions("https://agent-a.example/.well-known/ucp", schema.SpecVersion, true)

	// Helper for signed POST /mcp calls targeting Pod A or Pod B directly (checking raw structuredContent + content[0].text + stripped headers).
	postMCP := func(srv *httptest.Server, body string) (*http.Response, []byte) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set(mcp.HeaderSessionID, sid)
		req.Header.Set("UCP-Agent", ucpAgentA)
		req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		if err := signing.SignRequest(req, signing.SignOptions{KeyID: "agent-a-k1", PrivateKey: fx.agentAHTTPPriv, Clock: func() time.Time { return fx.now }}); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do(POST /mcp): %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// CreateCheckout on Pod A -> structuredContent AND content[0].text updated with ucp + ap2.merchant_authorization; Content-Digest/ETag stripped!
	createResp, createRaw := postMCP(podA, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","meta":{"ucp-agent":{"profile":"https://agent-a.example/.well-known/ucp"},"idempotency-key":"idem_mcp_create_1"}}}}`)
	if createResp.StatusCode != http.StatusOK {
		t.Fatalf("MCP CreateCheckout status = %d body=%s", createResp.StatusCode, createRaw)
	}
	if createResp.Header.Get("Content-Digest") != "" || createResp.Header.Get("ETag") != "" {
		t.Fatalf("expected invalidated Content-Digest/ETag stripped, got Digest=%q ETag=%q", createResp.Header.Get("Content-Digest"), createResp.Header.Get("ETag"))
	}
	var createRPC mcp.RPCResponse
	if err := json.Unmarshal(createRaw, &createRPC); err != nil || createRPC.Error != nil {
		t.Fatalf("CreateCheckout RPC = (%v, %+v)", err, createRPC.Error)
	}
	var createRes struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		CustomResultMeta string `json:"custom_result_meta"`
	}
	if err := json.Unmarshal(createRPC.Result, &createRes); err != nil {
		t.Fatalf("Unmarshal result: %v", err)
	}
	if createRes.CustomResultMeta != "ok" || len(createRes.Content) == 0 || createRes.Content[0].Text != string(createRes.StructuredContent) {
		t.Fatalf("expected structuredContent and content[0].text updated consistently and custom_result_meta preserved, got %s", createRPC.Result)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchPriv.PublicKey, createRes.StructuredContent); err != nil {
		t.Fatalf("MCP CreateCheckout VerifyMerchantAuthorizationRaw: %v", err)
	}

	// GetCheckout & UpdateCheckout on Pod B.
	getResp, getRaw := postMCP(podB, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_mcp_py_1"}}}`)
	if getResp.StatusCode != http.StatusOK || !bytes.Contains(getRaw, []byte("merchant_authorization")) {
		t.Fatalf("MCP GetCheckout on Pod B = (%d, %s)", getResp.StatusCode, getRaw)
	}

	compReq := fx.buildCompleteReq(t, "chk_mcp_py_1", createRes.StructuredContent, "jti_mcp_cc_1", "jti_mcp_cp_1", 4200)
	var compBlock ap2bridge.AP2CheckoutBlock
	_, _ = schema.DecodeExtension(compReq.Extensions, ap2bridge.AP2BlockKey, &compBlock)
	compArgs, _ := json.Marshal(map[string]any{
		"id":           "chk_mcp_py_1",
		"payment_data": compReq.PaymentData,
		"ap2":          compBlock,
	})
	compArgsWithMeta, _ := json.Marshal(map[string]any{
		"id":           "chk_mcp_py_1",
		"payment_data": compReq.PaymentData,
		"ap2":          compBlock,
		"meta": map[string]any{
			"idempotency-key": "idem_mcp_comp_1",
		},
	})
	compRPCReq := `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"complete_checkout","arguments":` + string(compArgsWithMeta) + `}}`

	// Recoverable PII error over MCP releases RedemptionLease and scrubs PII.
	declineNext.Store(true)
	declResp, declRaw := postMCP(podB, `{"jsonrpc":"2.0","id":119,"method":"tools/call","params":{"name":"complete_checkout","arguments":`+string(compArgs)+`}}`)
	if declResp.StatusCode != http.StatusOK || bytes.Contains(declRaw, []byte("alice@example.com")) || bytes.Contains(declRaw, []byte("4111-1111-1111-1111")) {
		t.Fatalf("MCP recoverable decline leaked PII or failed: (%d, %s)", declResp.StatusCode, declRaw)
	}

	// Upstream 502 on Pod B rolls back RedemptionStore lease so retry succeeds!
	fail502.Store(true)
	errResp, errRaw := postMCP(podB, compRPCReq)
	if errResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("MCP upstream 502 status = %d, want 502 (body=%s)", errResp.StatusCode, errRaw)
	}

	fail502.Store(false)
	okResp, okRaw := postMCP(podB, compRPCReq)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("MCP retry CompleteCheckout status = %d, body = %s", okResp.StatusCode, okRaw)
	}
	var okRPC mcp.RPCResponse
	_ = json.Unmarshal(okRaw, &okRPC)
	var okToolRes struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	_ = json.Unmarshal(okRPC.Result, &okToolRes)
	if okToolRes.Content[0].Text != string(okToolRes.StructuredContent) {
		t.Fatalf("expected content[0].text to match spliced structuredContent")
	}
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), okToolRes.StructuredContent, ap2bridge.VerifyReceiptsInput{
		MerchantPublicKey:           &fx.merchPriv.PublicKey,
		ProcessorPublicKey:          fx.procPub,
		ExpectedCheckoutMandateHash: mustRef(t, compBlock.CheckoutMandate),
		ExpectedPaymentMandateHash:  mustRef(t, compBlock.PaymentMandate),
	}); err != nil {
		t.Fatalf("MCP VerifyReceiptsRaw failed: %v", err)
	}

	// Idempotent replay of CreateCheckout on Pod B hits IdempotencyStore without calling upstream again.
	callsBefore := upstreamCalls.Load()
	repResp, repRaw := postMCP(podB, `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","meta":{"ucp-agent":{"profile":"https://agent-a.example/.well-known/ucp"},"idempotency-key":"idem_mcp_create_1"}}}}`)
	if repResp.StatusCode != http.StatusOK || upstreamCalls.Load() != callsBefore || !bytes.Contains(repRaw, []byte("merchant_authorization")) {
		t.Fatalf("MCP idempotent CreateCheckout replay unexpected: status=%d callsBefore=%d callsAfter=%d body=%s", repResp.StatusCode, callsBefore, upstreamCalls.Load(), repRaw)
	}

	// Post-completion CompleteCheckout without CheckoutStateResolver fails closed with 409 CodeAppSessionLock.
	postCompResp, _ := postMCP(podA, `{"jsonrpc":"2.0","id":113,"method":"tools/call","params":{"name":"complete_checkout","arguments":`+string(compArgsWithMeta)+`}}`)
	if postCompResp.StatusCode != http.StatusConflict {
		t.Fatalf("MCP post-completion CompleteCheckout status = %d, want 409", postCompResp.StatusCode)
	}

	// DELETE /mcp on Pod B deletes session in shared SessionStore -> 204, then subsequent POST returns 404.
	delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://gateway.example/mcp", nil)
	delReq.Header.Set(mcp.HeaderSessionID, sid)
	delReq.Header.Set("UCP-Agent", ucpAgentA)
	_ = signing.SignRequest(delReq, signing.SignOptions{KeyID: "agent-a-k1", PrivateKey: fx.agentAHTTPPriv, Clock: func() time.Time { return fx.now }})
	delResp, err := podB.Client().Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /mcp: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /mcp status = %d, want 204", delResp.StatusCode)
	}
	afterDelResp, _ := postMCP(podA, `{"jsonrpc":"2.0","id":14,"method":"tools/list"}`)
	if afterDelResp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST after DELETE status = %d, want 404", afterDelResp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if sawSigHeader {
		t.Fatal("upstream MCP backend saw Signature header")
	}
	if sawTraceHeader == "" {
		t.Fatal("upstream MCP backend did not receive W3C traceparent")
	}
}

func TestMCPProxySSECheckoutFrameTransformAndUnbufferedGetStreaming(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	sharedCheckouts := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, func() time.Time { return fx.now })
	sharedRedemption := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(func() time.Time { return fx.now }))

	getFrame1Sent := make(chan struct{})
	getProceedFrame2 := make(chan struct{})
	postNonChkProceed := make(chan struct{})
	postChkProceed := make(chan struct{})
	var failComplete502 atomic.Bool

	backend := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: notification\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\",\"params\":{\"seq\":1}}\n\n")
			flusher.Flush()
			close(getFrame1Sent)
			select {
			case <-getProceedFrame2:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "event: notification\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\",\"params\":{\"seq\":2}}\n\n")
			flusher.Flush()
			return
		}

		var req mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == mcp.MethodToolsList {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"step\":1}}\n\n")
			flusher.Flush()
			select {
			case <-postNonChkProceed:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"tools\":[]}}\n\n")
			flusher.Flush()
			return
		}

		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &params)
		if params.Name == mcp.ToolCompleteCheckout && failComplete502.Load() {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"code":"bad_gateway","message":"sse upstream 502"}`)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Digest", "sha-256=:c3Nl:")
		w.Header().Set("ETag", `"sse-etag"`)
		w.WriteHeader(http.StatusOK)

		// Emit progress notification frame FIRST and block until client reads it, proving line-by-line flushing!
		_, _ = io.WriteString(w, ": keepalive\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n")
		flusher.Flush()

		if params.Name == mcp.ToolCreateCheckout {
			select {
			case <-postChkProceed:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"structuredContent\":{\"id\":\"chk_sse_1\",\"status\":\"ready_for_complete\",\"currency\":\"USD\",\"line_items\":[{\"id\":\"li_1\",\"item\":{\"id\":\"SKU-1\",\"title\":\"Espresso\",\"price\":2900},\"quantity\":1,\"totals\":[{\"type\":\"total\",\"amount\":2900}]}],\"totals\":[{\"type\":\"total\",\"amount\":2900}],\"com.vendor.sse\":true}}}\n\n")
			flusher.Flush()
			return
		}

		// CompleteCheckout SSE response with trailing [DONE] marker.
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"id\\\":\\\"chk_sse_1\\\",\\\"status\\\":\\\"completed\\\",\\\"currency\\\":\\\"USD\\\",\\\"line_items\\\":[],\\\"totals\\\":[{\\\"type\\\":\\\"total\\\",\\\"amount\\\":2900}]}\"}],\"structuredContent\":{\"id\":\"chk_sse_1\",\"status\":\"completed\",\"currency\":\"USD\",\"line_items\":[],\"totals\":[{\"type\":\"total\",\"amount\":2900}],\"order_id\":\"ord_py_1\",\"order\":{\"id\":\"ord_py_1\",\"checkout_id\":\"chk_sse_1\",\"status\":\"confirmed\",\"currency\":\"USD\",\"line_items\":[],\"totals\":[{\"type\":\"total\",\"amount\":2900}]},\"com.vendor.sse\":true}}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))

	handler, err := proxy.NewMCPProxyHandler(
		"https://backend.example/mcp",
		proxy.WithHTTPClient(backend.Client()),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithBasePath("/gw"),
		proxy.WithAP2Config(fx.ap2Config(sharedCheckouts, sharedRedemption, nil)),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(fx.merchProfOld),
			transport.WithMerchantURL(fx.merchantID),
			transport.WithCheckoutSessionStore(sharedCheckouts),
			transport.WithClock(func() time.Time { return fx.now }),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return fx.agentProfA, nil
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}
	srv := httptest.NewTestServer(t, handler)

	// 1. Unbuffered GET /mcp SSE frame flushing (receive Frame 1 BEFORE backend sends Frame 2!).
	getCtx, cancelGet := context.WithCancel(t.Context())
	defer cancelGet()
	getReq, _ := http.NewRequestWithContext(getCtx, http.MethodGet, "https://gateway.example/gw/mcp", nil)
	getResp, err := srv.Client().Do(getReq)
	if err != nil {
		t.Fatalf("GET /gw/mcp: %v", err)
	}
	defer func() { _ = getResp.Body.Close() }()
	<-getFrame1Sent
	getReader := bufio.NewReader(getResp.Body)
	var firstChunk strings.Builder
	for {
		line, err := getReader.ReadString('\n')
		if err != nil {
			t.Fatalf("reading GET SSE frame 1: %v", err)
		}
		firstChunk.WriteString(line)
		if line == "\n" {
			break
		}
	}
	if !strings.Contains(firstChunk.String(), `"seq":1`) {
		t.Fatalf("expected seq:1 flushed before frame 2, got %q", firstChunk.String())
	}
	close(getProceedFrame2)
	var secondChunk strings.Builder
	for {
		line, err := getReader.ReadString('\n')
		if err != nil {
			break
		}
		secondChunk.WriteString(line)
		if line == "\n" {
			break
		}
	}
	if !strings.Contains(secondChunk.String(), `"seq":2`) {
		t.Fatalf("expected seq:2 on GET SSE stream, got %q", secondChunk.String())
	}

	// 2. Non-checkout POST /mcp SSE stream flushes chunks without buffering full stream.
	nonChkReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/gw/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	nonChkReq.Header.Set("Content-Type", "application/json")
	nonChkResp, err := srv.Client().Do(nonChkReq)
	if err != nil {
		t.Fatalf("POST tools/list SSE: %v", err)
	}
	defer func() { _ = nonChkResp.Body.Close() }()
	nonChkReader := bufio.NewReader(nonChkResp.Body)
	line1, err := nonChkReader.ReadString('\n')
	if err != nil || !strings.Contains(line1, `"notifications/progress"`) {
		t.Fatalf("expected non-checkout SSE progress frame flushed immediately, got (%q, %v)", line1, err)
	}
	close(postNonChkProceed)
	restNonChk, _ := io.ReadAll(nonChkReader)
	if !strings.Contains(string(restNonChk), `"tools":[]`) {
		t.Fatalf("expected tools/list result after unblock, got %s", restNonChk)
	}

	// 3. Checkout POST /mcp SSE stream: progress frame flushed immediately, then CreateCheckout result data: frame spliced with ucp + ap2!
	chkReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/gw/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD"}}}`))
	chkReq.Header.Set("Content-Type", "application/json")
	chkReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	chkResp, err := srv.Client().Do(chkReq)
	if err != nil {
		t.Fatalf("POST create_checkout SSE: %v", err)
	}
	defer func() { _ = chkResp.Body.Close() }()
	if chkResp.Header.Get("Content-Digest") != "" || chkResp.Header.Get("ETag") != "" {
		t.Fatalf("expected invalidated headers stripped on checkout SSE")
	}
	chkReader := bufio.NewReader(chkResp.Body)
	var progBuf strings.Builder
	for {
		line, err := chkReader.ReadString('\n')
		if err != nil {
			t.Fatalf("reading checkout SSE progress frame: %v", err)
		}
		progBuf.WriteString(line)
		if line == "\n" {
			break
		}
	}
	if !strings.Contains(progBuf.String(), `"progress":50`) {
		t.Fatalf("expected progress frame flushed before result, got %q", progBuf.String())
	}
	close(postChkProceed)

	var resultFrameData []byte
	for {
		line, err := chkReader.ReadString('\n')
		if len(line) > 0 {
			if rest, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), "data:"); ok {
				resultFrameData = []byte(strings.TrimSpace(rest))
			}
		}
		if err != nil {
			break
		}
	}
	var createSSERPC mcp.RPCResponse
	if err := json.Unmarshal(resultFrameData, &createSSERPC); err != nil {
		t.Fatalf("unmarshal SSE result data frame: %v (%s)", err, resultFrameData)
	}
	var createSSETool struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	_ = json.Unmarshal(createSSERPC.Result, &createSSETool)
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&fx.merchPriv.PublicKey, createSSETool.StructuredContent); err != nil {
		t.Fatalf("SSE CreateCheckout VerifyMerchantAuthorizationRaw: %v", err)
	}
	if !bytes.Contains(createSSETool.StructuredContent, []byte(`"com.vendor.sse":true`)) {
		t.Fatalf("SSE CreateCheckout lost custom field: %s", createSSETool.StructuredContent)
	}

	// 4. CompleteCheckout over SSE with 502 RedemptionStore rollback and retry!
	compReq := fx.buildCompleteReq(t, "chk_sse_1", createSSETool.StructuredContent, "jti_sse_cc_1", "jti_sse_cp_1", 2900)
	var compBlock ap2bridge.AP2CheckoutBlock
	_, _ = schema.DecodeExtension(compReq.Extensions, ap2bridge.AP2BlockKey, &compBlock)
	compArgs, _ := json.Marshal(map[string]any{"id": "chk_sse_1", "ap2": compBlock})
	compRPC := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"complete_checkout","arguments":` + string(compArgs) + `}}`

	failComplete502.Store(true)
	failReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/gw/mcp", strings.NewReader(compRPC))
	failReq.Header.Set("Content-Type", "application/json")
	failReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	failResp, _ := srv.Client().Do(failReq)
	_ = failResp.Body.Close()
	if failResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("SSE CompleteCheckout 502 status = %d, want 502", failResp.StatusCode)
	}

	failComplete502.Store(false)
	okReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/gw/mcp", strings.NewReader(compRPC))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
	okResp, err := srv.Client().Do(okReq)
	if err != nil {
		t.Fatalf("SSE CompleteCheckout retry: %v", err)
	}
	okBody, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if !bytes.Contains(okBody, []byte("data: [DONE]")) {
		t.Fatalf("expected trailing [DONE] frame in SSE output, got %s", okBody)
	}
	// Extract the JSON-RPC result data: frame and verify AP2 receipts.
	var okResultData []byte
	sc := bufio.NewScanner(bytes.NewReader(okBody))
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "data:"); ok {
			trimmed := strings.TrimSpace(rest)
			if strings.Contains(trimmed, `"result"`) {
				okResultData = []byte(trimmed)
			}
		}
	}
	var compSSERPC mcp.RPCResponse
	if err := json.Unmarshal(okResultData, &compSSERPC); err != nil {
		t.Fatalf("unmarshal SSE CompleteCheckout result: %v (%s)", err, okResultData)
	}
	var compSSETool struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	_ = json.Unmarshal(compSSERPC.Result, &compSSETool)
	if compSSETool.Content[0].Text != string(compSSETool.StructuredContent) {
		t.Fatalf("expected SSE content[0].text updated to match structuredContent")
	}
	if _, err := ap2bridge.VerifyReceiptsRaw(t.Context(), compSSETool.StructuredContent, ap2bridge.VerifyReceiptsInput{
		MerchantPublicKey:           &fx.merchPriv.PublicKey,
		ProcessorPublicKey:          fx.procPub,
		ExpectedCheckoutMandateHash: mustRef(t, compBlock.CheckoutMandate),
		ExpectedPaymentMandateHash:  mustRef(t, compBlock.PaymentMandate),
	}); err != nil {
		t.Fatalf("SSE VerifyReceiptsRaw failed: %v", err)
	}
}

func TestProxyAdditionalEdgeCasesAndRoundTripperOption(t *testing.T) {
	t.Parallel()

	rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/catalog/items/redir") {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://evil.example"}},
				Body:       http.NoBody,
			}, nil
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/mcp") {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"upstream rpc err"}}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"id":"sku_rt","title":"RT","price":{"amount":100,"currency":"USD"}}`)),
		}, nil
	})

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
			},
		},
	}

	restH, err := proxy.NewRESTProxyHandler(
		"https://upstream.example",
		proxy.WithHTTPClient(&http.Client{}),
		proxy.WithRoundTripper(rt),
		proxy.WithVerifySignatures(signing.VerifyOptions{Clock: time.Now}),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithRequireUCPAgent(false),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler(rt): %v", err)
	}
	restSrv := httptest.NewTestServer(t, restH)

	// Redirect blocked -> 502.
	rRedir, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/catalog/items/redir", nil)
	respRedir, err := restSrv.Client().Do(rRedir)
	if err != nil {
		t.Fatalf("GET redir: %v", err)
	}
	_ = respRedir.Body.Close()
	if respRedir.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream 302 status = %d, want 502", respRedir.StatusCode)
	}

	// Normal RoundTripper catalog lookup -> 200.
	rOK, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/catalog/items/sku_rt", nil)
	respOK, _ := restSrv.Client().Do(rOK)
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !bytes.Contains(bodyOK, []byte("sku_rt")) {
		t.Fatalf("RoundTripper catalog lookup = (%d, %s)", respOK.StatusCode, bodyOK)
	}

	// MCP edge cases: PUT 405, malformed JSON-RPC 400, upstream JSON-RPC error passthrough, fallback in-memory MCP SessionStore.
	mcpH, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithRoundTripper(rt),
		proxy.WithRequireMCPSession(true),
		proxy.WithSessionTimeout(time.Minute),
		proxy.WithMaxSessions(4),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithRequireUCPAgent(false),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler(rt): %v", err)
	}
	mcpSrv := httptest.NewTestServer(t, mcpH)

	putReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://gateway.example/mcp", nil)
	putResp, _ := mcpSrv.Client().Do(putReq)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /mcp status = %d, want 405", putResp.StatusCode)
	}

	// Initialize against fallback memoryMCPSessionStore, then DELETE without Mcp-Session-Id -> 400.
	initReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	initResp, _ := mcpSrv.Client().Do(initReq)
	sid := initResp.Header.Get(mcp.HeaderSessionID)
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("fallback initialize = (%d, sid=%q)", initResp.StatusCode, sid)
	}

	// Checkout call returning JSON-RPC error from upstream passes through cleanly.
	errCallReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD"}}}`))
	errCallReq.Header.Set(mcp.HeaderSessionID, sid)
	errCallResp, _ := mcpSrv.Client().Do(errCallReq)
	errCallBody, _ := io.ReadAll(errCallResp.Body)
	_ = errCallResp.Body.Close()
	if !bytes.Contains(errCallBody, []byte("upstream rpc err")) {
		t.Fatalf("expected upstream JSON-RPC error passthrough, got %s", errCallBody)
	}

	// Malformed JSON -> 400.
	badReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{bad`))
	badResp, _ := mcpSrv.Client().Do(badReq)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed POST /mcp status = %d, want 400", badResp.StatusCode)
	}

	// DELETE without session -> 400; DELETE with valid session -> 204.
	delNoSid, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://gateway.example/mcp", nil)
	delNoSidResp, _ := mcpSrv.Client().Do(delNoSid)
	_ = delNoSidResp.Body.Close()
	if delNoSidResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DELETE(no sid) status = %d, want 400", delNoSidResp.StatusCode)
	}
	delValid, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://gateway.example/mcp", nil)
	delValid.Header.Set(mcp.HeaderSessionID, sid)
	delValidResp, _ := mcpSrv.Client().Do(delValid)
	_ = delValidResp.Body.Close()
	if delValidResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE(valid sid) status = %d, want 204", delValidResp.StatusCode)
	}
}

func TestProxyCoverageAndErrorBranches(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	now := fx.now
	clock := func() time.Time { return now }

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
			},
		},
	}

	// 1. Signed GET /mcp, DELETE /mcp, fallback memoryMCPSessionStore LRU eviction + TTL expiry + owner mismatch, and stateless DELETE.
	sseGetSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: ping\n\n")
			return
		}
		var req mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == mcp.MethodInitialize {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\"}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"tools":[]}}`)
	}))

	mcpHandler, err := proxy.NewMCPProxyHandler(
		"https://backend.example",
		proxy.WithHTTPClient(sseGetSrv.Client()),
		proxy.WithBasePath("api"),
		proxy.WithRequireSignatures(true),
		proxy.WithRequireMCPSession(true),
		proxy.WithSessionTimeout(10*time.Second),
		proxy.WithMaxSessions(2),
		proxy.WithMaxBodyBytes(512),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(clock),
			transport.WithAgentProfileResolver(func(_ context.Context, u string) (*discovery.Profile, error) {
				if strings.Contains(u, "agent-b") {
					return fx.agentProfB, nil
				}
				return fx.agentProfA, nil
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}
	srv := httptest.NewTestServer(t, mcpHandler)

	doSignedMCP := func(method, path, agent string, keyID string, priv *ecdsa.PrivateKey, sid string, body string) *http.Response {
		var rdr io.Reader = http.NoBody
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(t.Context(), method, "https://gateway.example"+path, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if agent != "" {
			req.Header.Set("UCP-Agent", agent)
		}
		if sid != "" {
			req.Header.Set(mcp.HeaderSessionID, sid)
		}
		if priv != nil {
			_ = signing.SignRequest(req, signing.SignOptions{KeyID: keyID, PrivateKey: priv, Clock: clock})
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// Unsigned GET & DELETE rejected (401); wrong base path -> 404.
	if r := doSignedMCP(http.MethodGet, "/wrong/mcp", "", "", nil, "", ""); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("wrong basePath status = %d, want 404", r.StatusCode)
	}
	if r := doSignedMCP(http.MethodGet, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "", nil, "", ""); r.StatusCode != http.StatusUnauthorized {
		_ = r.Body.Close()
		t.Fatalf("unsigned GET status = %d, want 401", r.StatusCode)
	}
	if r := doSignedMCP(http.MethodDelete, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "", nil, "s1", ""); r.StatusCode != http.StatusUnauthorized {
		_ = r.Body.Close()
		t.Fatalf("unsigned DELETE status = %d, want 401", r.StatusCode)
	}

	// Initialize 3 sessions with MaxSessions=2 -> sid1 evicted by LRU.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	r1 := doSignedMCP(http.MethodPost, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, "", initBody)
	sid1 := r1.Header.Get(mcp.HeaderSessionID)
	_ = r1.Body.Close()
	r2 := doSignedMCP(http.MethodPost, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, "", initBody)
	sid2 := r2.Header.Get(mcp.HeaderSessionID)
	_ = r2.Body.Close()
	r3 := doSignedMCP(http.MethodPost, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, "", initBody)
	sid3 := r3.Header.Get(mcp.HeaderSessionID)
	_ = r3.Body.Close()
	if sid1 == "" || sid2 == "" || sid3 == "" {
		t.Fatalf("expected 3 session IDs, got %q %q %q", sid1, sid2, sid3)
	}

	// sid1 was evicted -> GET and DELETE return 404.
	if r := doSignedMCP(http.MethodGet, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, sid1, ""); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("evicted GET status = %d, want 404", r.StatusCode)
	}
	if r := doSignedMCP(http.MethodDelete, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, sid1, ""); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("evicted DELETE status = %d, want 404", r.StatusCode)
	}

	// Cross-agent DELETE on sid2 -> 401; valid GET on sid2 -> 200 SSE.
	if r := doSignedMCP(http.MethodDelete, "/api/mcp", `profile="https://agent-b.example/.well-known/ucp"`, "agent-b-k1", fx.agentBHTTPPriv, sid2, ""); r.StatusCode != http.StatusUnauthorized {
		_ = r.Body.Close()
		t.Fatalf("cross-agent DELETE status = %d, want 401", r.StatusCode)
	}
	rGetOK := doSignedMCP(http.MethodGet, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, sid2, "")
	getBody, _ := io.ReadAll(rGetOK.Body)
	_ = rGetOK.Body.Close()
	if rGetOK.StatusCode != http.StatusOK || !bytes.Contains(getBody, []byte("data: ping")) {
		t.Fatalf("signed GET SSE = (%d, %s)", rGetOK.StatusCode, getBody)
	}

	// Advance clock past SessionTimeout -> sid3 expires (404 on DELETE and GET).
	now = now.Add(20 * time.Second)
	if r := doSignedMCP(http.MethodDelete, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, sid3, ""); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("expired DELETE status = %d, want 404", r.StatusCode)
	}

	// Oversized unsigned/signed POST /mcp -> 413.
	bigRPC := `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"pad":"` + strings.Repeat("x", 600) + `"}}`
	if r := doSignedMCP(http.MethodPost, "/api/mcp", `profile="https://agent-a.example/.well-known/ucp"`, "agent-a-k1", fx.agentAHTTPPriv, sid2, bigRPC); r.StatusCode != http.StatusRequestEntityTooLarge {
		_ = r.Body.Close()
		t.Fatalf("oversized POST /mcp status = %d, want 413", r.StatusCode)
	}

	// 2. SSE edge cases + RoundTripper failure + MaxResponseBytes exceeded + splitMCPIDAndBody + stateless DELETE.
	sseMode := atomic.Int32{}
	edgeRT := roundTripperFunc(func(_ *http.Request) (*http.Response, error) {
		switch sseMode.Load() {
		case 1:
			return nil, errors.New("dial tcp refused")
		case 2:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", 2048))),
			}, nil
		case 3:
			// SSE response with non-JSON line + invalid continue_url (triggers writeMCPSSEErrorFrame after headers flushed!).
			sse := "data: ping\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"structuredContent\":{\"id\":\"chk_1\",\"status\":\"ready_for_complete\",\"currency\":\"USD\",\"continue_url\":\"http://evil.example/cb\",\"totals\":[{\"type\":\"total\",\"amount\":100}]}}}\n\n"
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(sse)),
			}, nil
		case 4:
			// SSE response ending without any JSON-RPC result.
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader("data: [DONE]\n\n")),
			}, nil
		case 5:
			// SSE response with JSON-RPC error frame.
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"boom\"}}\n\n")),
			}, nil
		case 6:
			// SSE response with 2nd trailing result frame + text-only content[0].text result (no structuredContent).
			sse := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"id\\\":\\\"chk_txt_1\\\",\\\"status\\\":\\\"ready_for_complete\\\",\\\"currency\\\":\\\"USD\\\",\\\"line_items\\\":[],\\\"totals\\\":[{\\\"type\\\":\\\"total\\\",\\\"amount\\\":100}]}\"}]}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"structuredContent\":{\"id\":\"chk_txt_2\",\"status\":\"ready_for_complete\"}}}\n\n"
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(sse)),
			}, nil
		case 7:
			// Upstream tool isError: true plain text passthrough.
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"not found"}]}}`)),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":100}]}`)),
			}, nil
		}
	})

	edgeMCP, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithRoundTripper(edgeRT),
		proxy.WithRequireMCPSession(false),
		proxy.WithMaxBodyBytes(512),
		proxy.WithMaxResponseBytes(512),
		proxy.WithWrapperOptions(transport.WithMerchantProfile(prof), transport.WithRequireUCPAgent(false)),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler(edge): %v", err)
	}
	edgeMCPSrv := httptest.NewTestServer(t, edgeMCP)

	// Stateless DELETE -> 204.
	delStateless, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://gateway.example/mcp", nil)
	if resp, _ := edgeMCPSrv.Client().Do(delStateless); resp.StatusCode != http.StatusNoContent {
		_ = resp.Body.Close()
		t.Fatalf("stateless DELETE status = %d, want 204", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}

	// Invalid RPC envelope, invalid params, missing ID on get_checkout, oversized unsigned POST.
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"jsonrpc":"1.0","id":1,"method":""}`, http.StatusBadRequest},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"bad"}`, http.StatusBadRequest},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_checkout","arguments":{}}}`, http.StatusBadRequest},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_checkout","arguments":"bad"}}`, http.StatusBadRequest},
		{strings.Repeat("y", 600), http.StatusRequestEntityTooLarge},
	} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(tc.body))
		resp, _ := edgeMCPSrv.Client().Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("POST(%s) status = %d, want %d", tc.body[:min(len(tc.body), 24)], resp.StatusCode, tc.status)
		}
	}

	callEdgeMCP := func(mode int32) (*http.Response, []byte) {
		sseMode.Store(mode)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD"}}}`))
		resp, err := edgeMCPSrv.Client().Do(req)
		if err != nil {
			t.Fatalf("edgeMCP mode %d: %v", mode, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	if r, _ := callEdgeMCP(1); r.StatusCode != http.StatusBadGateway {
		t.Fatalf("mode 1 dial error status = %d, want 502", r.StatusCode)
	}
	if r, _ := callEdgeMCP(2); r.StatusCode != http.StatusBadGateway {
		t.Fatalf("mode 2 MaxResponseBytes status = %d, want 502", r.StatusCode)
	}
	if r, b := callEdgeMCP(3); r.StatusCode != http.StatusOK || !bytes.Contains(b, []byte(`"error"`)) {
		t.Fatalf("mode 3 post-header SSE error = (%d, %s)", r.StatusCode, b)
	}
	if r, _ := callEdgeMCP(4); r.StatusCode != http.StatusOK {
		t.Fatalf("mode 4 SSE EOF without result status = %d", r.StatusCode)
	}
	if r, b := callEdgeMCP(5); r.StatusCode != http.StatusOK || !bytes.Contains(b, []byte(`"boom"`)) {
		t.Fatalf("mode 5 SSE RPC error = (%d, %s)", r.StatusCode, b)
	}
	if r, b := callEdgeMCP(6); r.StatusCode != http.StatusOK || !bytes.Contains(b, []byte("chk_txt_1")) || !bytes.Contains(b, []byte("chk_txt_2")) {
		t.Fatalf("mode 6 SSE text-only + trailing result = (%d, %s)", r.StatusCode, b)
	}
	if r, b := callEdgeMCP(7); r.StatusCode != http.StatusOK || !bytes.Contains(b, []byte(`"isError":true`)) {
		t.Fatalf("mode 7 isError passthrough = (%d, %s)", r.StatusCode, b)
	}

	// REST edge cases: MaxResponseBytes + dial error + empty required body.
	edgeREST, err := proxy.NewRESTProxyHandler(
		"https://upstream.example",
		proxy.WithRoundTripper(edgeRT),
		proxy.WithMaxBodyBytes(512),
		proxy.WithMaxResponseBytes(512),
		proxy.WithWrapperOptions(transport.WithMerchantProfile(prof), transport.WithRequireUCPAgent(false)),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler(edge): %v", err)
	}
	edgeRESTSrv := httptest.NewTestServer(t, edgeREST)
	sseMode.Store(1)
	if req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/catalog/items/1", nil); true {
		if resp, _ := edgeRESTSrv.Client().Do(req); resp.StatusCode != http.StatusBadGateway {
			_ = resp.Body.Close()
			t.Fatalf("REST dial error status = %d, want 502", resp.StatusCode)
		} else {
			_ = resp.Body.Close()
		}
	}
	sseMode.Store(2)
	if req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/catalog/items/1", nil); true {
		if resp, _ := edgeRESTSrv.Client().Do(req); resp.StatusCode != http.StatusBadGateway {
			_ = resp.Body.Close()
			t.Fatalf("REST MaxResponseBytes status = %d, want 502", resp.StatusCode)
		} else {
			_ = resp.Body.Close()
		}
	}
	if req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", nil); true {
		if resp, _ := edgeRESTSrv.Client().Do(req); resp.StatusCode != http.StatusBadRequest {
			_ = resp.Body.Close()
			t.Fatalf("REST empty required body status = %d, want 400", resp.StatusCode)
		} else {
			_ = resp.Body.Close()
		}
	}
}

func TestMCPProxyPinsEndpointPath(t *testing.T) {
	t.Parallel()

	const canaryMarker = "INTERNAL_STATUS_CANARY_SECRET"

	fx := newAP2ProxyFixture(t)
	clock := func() time.Time { return fx.now }

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
			},
		},
	}

	var internalStatusHits atomic.Int32
	var lastMCPPath atomic.Value

	upstreamMux := http.NewServeMux()
	upstreamMux.HandleFunc("/internal-status", func(w http.ResponseWriter, _ *http.Request) {
		internalStatusHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, canaryMarker)
	})
	handleUpstreamMCP := func(w http.ResponseWriter, r *http.Request) {
		lastMCPPath.Store(r.URL.Path)
		var req mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if req.Method == mcp.MethodToolsCall {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"structuredContent":{"id":"chk_pin_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":100}]}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"protocolVersion":"2025-06-18"}}`)
	}
	upstreamMux.HandleFunc("/mcp", handleUpstreamMCP)
	upstreamMux.HandleFunc("/custom/mcp", handleUpstreamMCP)

	upstream := httptest.NewServer(upstreamMux)
	t.Cleanup(upstream.Close)

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	checkoutBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD"}}}`

	t.Run("root upstream URL pins to /mcp and blocks co-hosted paths", func(t *testing.T) {
		handler, err := proxy.NewMCPProxyHandler(
			upstream.URL, // empty path
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireMCPSession(false),
			proxy.WithRequireSignatures(false),
			proxy.WithWrapperOptions(transport.WithMerchantProfile(prof), transport.WithRequireUCPAgent(false)),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}
		gw := httptest.NewServer(handler)
		t.Cleanup(gw.Close)

		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/internal-status?probe=canary", ""},
			{http.MethodPost, "/internal-status", initBody},
			{http.MethodDelete, "/internal-status", ""},
			{http.MethodPost, "/mcp/extra", initBody},
		} {
			var rdr io.Reader = http.NoBody
			if tc.body != "" {
				rdr = strings.NewReader(tc.body)
			}
			req, reqErr := http.NewRequestWithContext(t.Context(), tc.method, gw.URL+tc.path, rdr)
			if reqErr != nil {
				t.Fatalf("NewRequest(%s %s): %v", tc.method, tc.path, reqErr)
			}
			resp, doErr := gw.Client().Do(req)
			if doErr != nil {
				t.Fatalf("%s %s: %v", tc.method, tc.path, doErr)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s %s status = %d, want 404 (body=%q)", tc.method, tc.path, resp.StatusCode, body)
			}
			if bytes.Contains(body, []byte(canaryMarker)) {
				t.Fatalf("%s %s leaked canary marker from upstream", tc.method, tc.path)
			}
		}

		// Passthrough POST /mcp succeeds.
		reqInit, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.URL+"/mcp", strings.NewReader(initBody))
		reqInit.Header.Set("Content-Type", "application/json")
		respInit, err := gw.Client().Do(reqInit)
		if err != nil {
			t.Fatalf("POST /mcp (init): %v", err)
		}
		_ = respInit.Body.Close()
		if respInit.StatusCode != http.StatusOK {
			t.Fatalf("POST /mcp (init) status = %d, want 200", respInit.StatusCode)
		}
		if got, _ := lastMCPPath.Load().(string); got != "/mcp" {
			t.Fatalf("upstream path = %q, want /mcp", got)
		}

		// HandleEnvelope checkout tools/call on POST /mcp succeeds.
		reqChk, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.URL+"/mcp", strings.NewReader(checkoutBody))
		reqChk.Header.Set("Content-Type", "application/json")
		respChk, err := gw.Client().Do(reqChk)
		if err != nil {
			t.Fatalf("POST /mcp (checkout): %v", err)
		}
		chkBytes, _ := io.ReadAll(respChk.Body)
		_ = respChk.Body.Close()
		if respChk.StatusCode != http.StatusOK || !bytes.Contains(chkBytes, []byte("chk_pin_1")) {
			t.Fatalf("POST /mcp (checkout) = (%d, %s)", respChk.StatusCode, chkBytes)
		}
		if got, _ := lastMCPPath.Load().(string); got != "/mcp" {
			t.Fatalf("upstream checkout path = %q, want /mcp", got)
		}
	})

	t.Run("root upstream URL with WithBasePath(api)", func(t *testing.T) {
		handler, err := proxy.NewMCPProxyHandler(
			upstream.URL,
			proxy.WithBasePath("api"),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireMCPSession(false),
			proxy.WithRequireSignatures(false),
			proxy.WithWrapperOptions(transport.WithMerchantProfile(prof), transport.WithRequireUCPAgent(false)),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}
		gw := httptest.NewServer(handler)
		t.Cleanup(gw.Close)

		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req, _ := http.NewRequestWithContext(t.Context(), method, gw.URL+"/api/internal-status", strings.NewReader(initBody))
			resp, doErr := gw.Client().Do(req)
			if doErr != nil {
				t.Fatalf("%s /api/internal-status: %v", method, doErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s /api/internal-status status = %d, want 404", method, resp.StatusCode)
			}
		}

		reqOK, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.URL+"/api/mcp", strings.NewReader(initBody))
		reqOK.Header.Set("Content-Type", "application/json")
		respOK, err := gw.Client().Do(reqOK)
		if err != nil {
			t.Fatalf("POST /api/mcp: %v", err)
		}
		_ = respOK.Body.Close()
		if respOK.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/mcp status = %d, want 200", respOK.StatusCode)
		}
		if got, _ := lastMCPPath.Load().(string); got != "/mcp" {
			t.Fatalf("upstream path = %q, want /mcp", got)
		}
	})

	t.Run("WithBasePath(/mcp) preserves signature verification and exact mount", func(t *testing.T) {
		handler, err := proxy.NewMCPProxyHandler(
			upstream.URL,
			proxy.WithBasePath("/mcp"),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireMCPSession(false),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
			),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}
		gw := httptest.NewServer(handler)
		t.Cleanup(gw.Close)

		for _, path := range []string{"/mcp", "/mcp/"} {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.URL+path, strings.NewReader(initBody))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
			if sErr := signing.SignRequest(req, signing.SignOptions{KeyID: "agent-a-k1", PrivateKey: fx.agentAHTTPPriv, Clock: clock}); sErr != nil {
				t.Fatalf("SignRequest(%s): %v", path, sErr)
			}
			resp, doErr := gw.Client().Do(req)
			if doErr != nil {
				t.Fatalf("POST %s: %v", path, doErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("signed POST %s status = %d, want 200", path, resp.StatusCode)
			}
			if got, _ := lastMCPPath.Load().(string); got != "/mcp" {
				t.Fatalf("upstream path for %s = %q, want /mcp", path, got)
			}
		}

		reqBad, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.URL+"/mcp/internal-status", strings.NewReader(initBody))
		respBad, err := gw.Client().Do(reqBad)
		if err != nil {
			t.Fatalf("POST /mcp/internal-status: %v", err)
		}
		_ = respBad.Body.Close()
		if respBad.StatusCode != http.StatusNotFound {
			t.Fatalf("POST /mcp/internal-status status = %d, want 404", respBad.StatusCode)
		}
	})

	t.Run("explicit custom upstream path pins strictly to configured path", func(t *testing.T) {
		handler, err := proxy.NewMCPProxyHandler(
			upstream.URL+"/custom/mcp",
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireMCPSession(false),
			proxy.WithRequireSignatures(false),
			proxy.WithWrapperOptions(transport.WithMerchantProfile(prof), transport.WithRequireUCPAgent(false)),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}
		gw := httptest.NewServer(handler)
		t.Cleanup(gw.Close)

		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/internal-status"},
			{http.MethodPost, "/mcp"},
		} {
			req, _ := http.NewRequestWithContext(t.Context(), tc.method, gw.URL+tc.path, strings.NewReader(initBody))
			resp, doErr := gw.Client().Do(req)
			if doErr != nil {
				t.Fatalf("%s %s: %v", tc.method, tc.path, doErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s %s status = %d, want 404", tc.method, tc.path, resp.StatusCode)
			}
		}

		for _, path := range []string{"/custom/mcp", "/"} {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.URL+path, strings.NewReader(initBody))
			req.Header.Set("Content-Type", "application/json")
			resp, doErr := gw.Client().Do(req)
			if doErr != nil {
				t.Fatalf("POST %s: %v", path, doErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("POST %s status = %d, want 200", path, resp.StatusCode)
			}
			if got, _ := lastMCPPath.Load().(string); got != "/custom/mcp" {
				t.Fatalf("upstream path for %s = %q, want /custom/mcp", path, got)
			}
		}
	})

	if hits := internalStatusHits.Load(); hits != 0 {
		t.Fatalf("upstream /internal-status was called %d times, want 0", hits)
	}
}

func TestMCPProxySessionIsolationAcrossMultiAgentKeyResolver(t *testing.T) {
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

	upstreamRT := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    req,
			}, nil
		}
		var rpcReq mcp.RPCRequest
		_ = json.NewDecoder(req.Body).Decode(&rpcReq)
		body := `{"jsonrpc":"2.0","id":` + string(rpcReq.ID) + `,"result":{"tools":[]}}`
		if rpcReq.Method == mcp.MethodInitialize {
			body = `{"jsonrpc":"2.0","id":` + string(rpcReq.ID) + `,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"upstream","version":"1"}}}`
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/catalog"}},
			},
		},
	}
	handler, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithRoundTripper(upstreamRT),
		proxy.WithRequireMCPSession(true),
		proxy.WithVerifySignatures(signing.VerifyOptions{
			Resolver: twoKeyResolver,
			Clock:    clock,
		}),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithRequireUCPAgent(false),
			transport.WithClock(clock),
		),
	)
	if err != nil {
		t.Fatalf("proxy.NewMCPProxyHandler: %v", err)
	}
	srv := httptest.NewTestServer(t, handler)
	endpoint := "https://gateway.example/mcp"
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
		req.Host = "gateway.example"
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

func TestProxyStripsClientSuppliedUCPMetadataHeaders(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	agentResolver := func(_ context.Context, _ string) (*discovery.Profile, error) {
		return fx.agentProfA, nil
	}

	var (
		mu              sync.Mutex
		lastUpstreamHdr http.Header
	)
	captureHeader := func(r *http.Request) {
		mu.Lock()
		lastUpstreamHdr = r.Header.Clone()
		mu.Unlock()
	}
	getCapturedHeader := func() http.Header {
		mu.Lock()
		defer mu.Unlock()
		return lastUpstreamHdr.Clone()
	}

	headerValuesFold := func(h http.Header, target string) []string {
		var out []string
		for k, vals := range h {
			if strings.EqualFold(k, target) {
				out = append(out, vals...)
			}
		}
		return out
	}

	mcpBackend := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captureHeader(r)
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: notification\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n\n")
			return
		}
		var rpcReq mcp.RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&rpcReq)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if rpcReq.Method == mcp.MethodToolsList {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"id":"chk_mcp_new","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}]}}}`)
	}))

	restBackend := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captureHeader(r)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"chk_rest_new","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/checkout-sessions/chk_existing_1":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"chk_existing_1","status":"incomplete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	mcpHandler, err := proxy.NewMCPProxyHandler(
		"https://backend.example/mcp",
		proxy.WithRoundTripper(mcpBackend.Client().Transport),
		proxy.WithRequireMCPSession(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(fx.merchProfOld),
			transport.WithAgentProfileResolver(agentResolver),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	restHandler, err := proxy.NewRESTProxyHandler(
		"https://backend.example",
		proxy.WithRoundTripper(restBackend.Client().Transport),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(fx.merchProfOld),
			transport.WithAgentProfileResolver(agentResolver),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	const (
		spoofedVersion = "1999-01-01-marker"
		spoofedSession = "spoofed-marker-session"
		agentHeader    = `profile="https://agent-a.example/.well-known/ucp"`
		authHeader     = "Bearer test-token"
		mcpSessionVal  = "mcp-sess-123"
		idemKeyVal     = "idem-create-1"
	)

	addForgedHeaders := func(h http.Header) {
		h.Set("UCP-Negotiated-Version", spoofedVersion)
		h.Set("UCP-Session-Id", spoofedSession)
		// Also inject non-canonical mixed-case keys directly to test case-insensitive stripping.
		h["uCp-nEgOtIaTeD-vErSiOn"] = []string{"1999-02-02-mixed"}
		h["ucp-session-id"] = []string{"spoofed-mixed-session"}
	}

	// 1. MCP passthrough: POST /mcp tools/list.
	t.Run("MCPPassthroughToolsList", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", agentHeader)
		req.Header.Set(mcp.HeaderSessionID, mcpSessionVal)
		req.Header.Set("Authorization", authHeader)
		addForgedHeaders(req.Header)

		rec := httptest.NewRecorder()
		mcpHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /mcp tools/list status = %d, body = %s", rec.Code, rec.Body.String())
		}
		got := getCapturedHeader()
		if vals := headerValuesFold(got, "UCP-Negotiated-Version"); len(vals) != 0 {
			t.Fatalf("expected UCP-Negotiated-Version stripped on MCP tools/list, got %v", vals)
		}
		if vals := headerValuesFold(got, "UCP-Session-Id"); len(vals) != 0 {
			t.Fatalf("expected UCP-Session-Id stripped on MCP tools/list, got %v", vals)
		}
		if got.Get("UCP-Agent") != agentHeader || got.Get(mcp.HeaderSessionID) != mcpSessionVal || got.Get("Authorization") != authHeader {
			t.Fatalf("unrelated headers altered on MCP tools/list: UCP-Agent=%q Mcp-Session-Id=%q Authorization=%q",
				got.Get("UCP-Agent"), got.Get(mcp.HeaderSessionID), got.Get("Authorization"))
		}
	})

	// 2. MCP passthrough: GET /mcp.
	t.Run("MCPPassthroughGet", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/mcp", nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set(mcp.HeaderSessionID, mcpSessionVal)
		req.Header.Set("Authorization", authHeader)
		addForgedHeaders(req.Header)

		rec := httptest.NewRecorder()
		mcpHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /mcp status = %d, body = %s", rec.Code, rec.Body.String())
		}
		got := getCapturedHeader()
		if vals := headerValuesFold(got, "UCP-Negotiated-Version"); len(vals) != 0 {
			t.Fatalf("expected UCP-Negotiated-Version stripped on GET /mcp, got %v", vals)
		}
		if vals := headerValuesFold(got, "UCP-Session-Id"); len(vals) != 0 {
			t.Fatalf("expected UCP-Session-Id stripped on GET /mcp, got %v", vals)
		}
		if got.Get(mcp.HeaderSessionID) != mcpSessionVal || got.Get("Authorization") != authHeader {
			t.Fatalf("unrelated headers altered on GET /mcp: Mcp-Session-Id=%q Authorization=%q",
				got.Get(mcp.HeaderSessionID), got.Get("Authorization"))
		}
	})

	// 3. REST CreateCheckout: POST /checkout-sessions.
	t.Run("RESTCreateCheckout", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", strings.NewReader(`{"currency":"USD"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", agentHeader)
		req.Header.Set("Idempotency-Key", idemKeyVal)
		req.Header.Set("Authorization", authHeader)
		addForgedHeaders(req.Header)

		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /checkout-sessions status = %d, body = %s", rec.Code, rec.Body.String())
		}
		got := getCapturedHeader()
		if vals := headerValuesFold(got, "UCP-Negotiated-Version"); !slices.Equal(vals, []string{schema.SpecVersion}) {
			t.Fatalf("UCP-Negotiated-Version on REST create = %v, want [%s]", vals, schema.SpecVersion)
		}
		if vals := headerValuesFold(got, "UCP-Session-Id"); len(vals) != 0 {
			t.Fatalf("expected UCP-Session-Id stripped on REST create, got %v", vals)
		}
		if got.Get("UCP-Agent") != agentHeader || got.Get("Idempotency-Key") != idemKeyVal || got.Get("Authorization") != authHeader {
			t.Fatalf("unrelated headers altered on REST create: UCP-Agent=%q Idempotency-Key=%q Authorization=%q",
				got.Get("UCP-Agent"), got.Get("Idempotency-Key"), got.Get("Authorization"))
		}
	})

	// 4. MCP create_checkout: POST /mcp tools/call create_checkout.
	t.Run("MCPCreateCheckout", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","meta":{"ucp-agent":{"profile":"https://agent-a.example/.well-known/ucp"}}}}}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", agentHeader)
		req.Header.Set(mcp.HeaderSessionID, mcpSessionVal)
		req.Header.Set("Authorization", authHeader)
		addForgedHeaders(req.Header)

		rec := httptest.NewRecorder()
		mcpHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /mcp create_checkout status = %d, body = %s", rec.Code, rec.Body.String())
		}
		got := getCapturedHeader()
		if vals := headerValuesFold(got, "UCP-Negotiated-Version"); !slices.Equal(vals, []string{schema.SpecVersion}) {
			t.Fatalf("UCP-Negotiated-Version on MCP create_checkout = %v, want [%s]", vals, schema.SpecVersion)
		}
		if vals := headerValuesFold(got, "UCP-Session-Id"); len(vals) != 0 {
			t.Fatalf("expected UCP-Session-Id stripped on MCP create_checkout, got %v", vals)
		}
		if got.Get("UCP-Agent") != agentHeader || got.Get(mcp.HeaderSessionID) != mcpSessionVal || got.Get("Authorization") != authHeader {
			t.Fatalf("unrelated headers altered on MCP create_checkout: UCP-Agent=%q Mcp-Session-Id=%q Authorization=%q",
				got.Get("UCP-Agent"), got.Get(mcp.HeaderSessionID), got.Get("Authorization"))
		}
	})

	// 5. Existing checkout session: REST GET /checkout-sessions/chk_existing_1 overwrites with gateway values.
	t.Run("RESTExistingCheckoutSession", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/checkout-sessions/chk_existing_1", nil)
		req.Header.Set("UCP-Agent", agentHeader)
		addForgedHeaders(req.Header)

		rec := httptest.NewRecorder()
		restHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /checkout-sessions/chk_existing_1 status = %d, body = %s", rec.Code, rec.Body.String())
		}
		got := getCapturedHeader()
		if vals := headerValuesFold(got, "UCP-Negotiated-Version"); !slices.Equal(vals, []string{schema.SpecVersion}) {
			t.Fatalf("UCP-Negotiated-Version on REST get = %v, want [%s]", vals, schema.SpecVersion)
		}
		if vals := headerValuesFold(got, "UCP-Session-Id"); !slices.Equal(vals, []string{"chk_existing_1"}) {
			t.Fatalf("UCP-Session-Id on REST get = %v, want [chk_existing_1]", vals)
		}
	})
}

func TestProxyCheckoutSessionStoreResolution(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	clock := func() time.Time { return fx.now }

	t.Run("ConflictingStoresReturnError", func(t *testing.T) {
		storeA := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, clock)
		storeB := transport.NewMemoryCheckoutSessionStore(16, 10*time.Minute, clock)

		opts := []proxy.Option{
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
				CheckoutSessionStore: storeA,
			}),
			proxy.WithWrapperOptions(
				transport.WithCheckoutSessionStore(storeB),
			),
		}
		if _, err := proxy.NewRESTProxyHandler("http://127.0.0.1:8080", opts...); err == nil {
			t.Fatal("NewRESTProxyHandler with conflicting CheckoutSessionStore instances: expected error, got nil")
		}
		if _, err := proxy.NewMCPProxyHandler("http://127.0.0.1:8080/mcp", opts...); err == nil {
			t.Fatal("NewMCPProxyHandler with conflicting CheckoutSessionStore instances: expected error, got nil")
		}

		// Passing the exact same store instance in both places succeeds.
		sameOpts := []proxy.Option{
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
				CheckoutSessionStore: storeA,
			}),
			proxy.WithWrapperOptions(
				transport.WithCheckoutSessionStore(storeA),
			),
		}
		if _, err := proxy.NewRESTProxyHandler("http://127.0.0.1:8080", sameOpts...); err != nil {
			t.Fatalf("NewRESTProxyHandler with identical CheckoutSessionStore failed: %v", err)
		}
		if _, err := proxy.NewMCPProxyHandler("http://127.0.0.1:8080/mcp", sameOpts...); err != nil {
			t.Fatalf("NewMCPProxyHandler with identical CheckoutSessionStore failed: %v", err)
		}
	})

	t.Run("WrapperOptionsStoreSharedWithAP2Bridge", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions":
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"id":"chk_shared_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}]}`)
			case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions/chk_shared_1/complete":
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"id":"chk_shared_1","status":"completed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}],"order_id":"ord_shared_1","order":{"id":"ord_shared_1","checkout_id":"chk_shared_1","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}]}}`)
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"code":"not_found","message":"unknown route"}`)
			}
		}))
		defer backend.Close()

		sharedStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock)
		sharedRedemption := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock))

		// Configure CheckoutSessionStore ONLY via WithWrapperOptions (ap2Cfg.CheckoutSessionStore is nil).
		ap2Cfg := fx.ap2Config(nil, sharedRedemption, nil)
		opts := []proxy.Option{
			proxy.WithHTTPClient(backend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(sharedStore),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		}

		// Two independent proxy pods sharing only sharedStore via WithWrapperOptions.
		podA, err := proxy.NewRESTProxyHandler(backend.URL, opts...)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler(podA): %v", err)
		}
		podB, err := proxy.NewRESTProxyHandler(backend.URL, opts...)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler(podB): %v", err)
		}

		// 1. Create checkout on Pod A.
		createReq := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://gateway.example/checkout-sessions",
			strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`),
		)
		createReq.Header.Set("Content-Type", "application/json")
		createReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		createRec := httptest.NewRecorder()
		podA.ServeHTTP(createRec, createReq)
		if createRec.Code != http.StatusCreated {
			t.Fatalf("Pod A create status = %d, body = %s", createRec.Code, createRec.Body.String())
		}

		// Verify ap2bridge wrote CheckoutHash into sharedStore (proving it did not allocate a separate store).
		rec, found, err := sharedStore.Get(t.Context(), transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: "chk_shared_1"})
		if err != nil || !found {
			t.Fatalf("sharedStore.Get(chk_shared_1) = (%+v, %v, %v), want found=true", rec, found, err)
		}
		if rec.CheckoutHash == "" {
			t.Fatalf("expected ap2bridge to populate CheckoutHash in sharedStore, got %+v", rec)
		}

		// 2. Complete checkout on Pod B using the signed checkout digest from Pod A.
		completeReqObj := fx.buildCompleteReq(t, "chk_shared_1", createRec.Body.Bytes(), "jti_shared_cc_1", "jti_shared_cp_1", 3500)
		completeBody, err := json.Marshal(completeReqObj)
		if err != nil {
			t.Fatalf("json.Marshal(completeReq): %v", err)
		}
		completeReq := httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://gateway.example/checkout-sessions/chk_shared_1/complete",
			bytes.NewReader(completeBody),
		)
		completeReq.Header.Set("Content-Type", "application/json")
		completeReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		completeRec := httptest.NewRecorder()
		podB.ServeHTTP(completeRec, completeReq)
		if completeRec.Code != http.StatusOK {
			t.Fatalf("Pod B complete status = %d, body = %s", completeRec.Code, completeRec.Body.String())
		}

		// Verify ap2bridge deleted the session from sharedStore after completion.
		if _, stillFound, err := sharedStore.Get(t.Context(), transport.SessionKey{MerchantID: fx.merchantID, CheckoutID: "chk_shared_1"}); err != nil || stillFound {
			t.Fatalf("expected sharedStore session deleted after completion, got found=%v err=%v", stillFound, err)
		}
	})
}

func TestMCPProxyAll13UCPOperationsParity(t *testing.T) {
	t.Parallel()

	allCaps := map[string][]discovery.CapabilityEntry{
		schema.CapabilityCatalogID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
		schema.CapabilityLocationID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/location"}},
		schema.CapabilityCartID:     {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/cart"}},
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
	}
	merchProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: allCaps,
		},
	}
	fullAgentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: allCaps,
		},
	}
	checkoutOnlyAgentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
			},
		},
	}

	const (
		fullAgentURL         = "https://agent-full.example/.well-known/ucp"
		checkoutOnlyAgentURL = "https://agent-checkout-only.example/.well-known/ucp"
	)

	type recordedCall struct {
		method      string
		toolName    string
		negVersion  string
		sessionID   string
		rawReqBytes []byte
	}

	var (
		mu             sync.Mutex
		calls          []recordedCall
		cancelCartMode string // "", "empty", "text"
		sseCatalogMode bool
	)

	resetCalls := func() {
		mu.Lock()
		calls = nil
		mu.Unlock()
	}
	getCalls := func() []recordedCall {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req mcp.RPCRequest
		_ = json.Unmarshal(body, &req)

		var toolName string
		if req.Method == mcp.MethodToolsCall {
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &params)
			toolName = params.Name
		}

		mu.Lock()
		calls = append(calls, recordedCall{
			method:      req.Method,
			toolName:    toolName,
			negVersion:  r.Header.Get("UCP-Negotiated-Version"),
			sessionID:   r.Header.Get("UCP-Session-Id"),
			rawReqBytes: body,
		})
		curCancelMode := cancelCartMode
		curSSEMode := sseCatalogMode
		mu.Unlock()

		if req.Method != mcp.MethodToolsCall {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"ok":true}}`)
			return
		}

		if toolName == transport.OpSearchCatalog && curSSEMode {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "event: progress\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			firstPayload := `{"items":[{"id":"sku_1","title":"Espresso","price":{"amount":3500,"currency":"USD"}}],"x_merchant_tag":"custom_val"}`
			firstText, _ := json.Marshal(firstPayload)
			_, _ = io.WriteString(w, `data: {"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"structuredContent":`+firstPayload+`,"content":[{"type":"text","text":`+string(firstText)+`}]}}`+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			secondPayload := `{"items":[{"id":"sku_2","title":"Latte","price":{"amount":4500,"currency":"USD"}}]}`
			secondText, _ := json.Marshal(secondPayload)
			_, _ = io.WriteString(w, `data: {"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"structuredContent":`+secondPayload+`,"content":[{"type":"text","text":`+string(secondText)+`}]}}`+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}

		if toolName == transport.OpCancelCart && curCancelMode == "empty" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{}}`)
			return
		}
		if toolName == transport.OpCancelCart && curCancelMode == "text" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"content":[{"type":"text","text":"Cart canceled"}]}}`)
			return
		}

		var payload string
		switch toolName {
		case transport.OpSearchCatalog:
			payload = `{"items":[{"id":"sku_1","title":"Espresso","price":{"amount":3500,"currency":"USD"}}],"x_merchant_tag":"custom_val"}`
		case transport.OpLookupCatalogItem:
			payload = `{"id":"sku_1","title":"Espresso","price":{"amount":3500,"currency":"USD"},"x_merchant_tag":"custom_val"}`
		case transport.OpSearchLocations:
			payload = `{"locations":[{"id":"loc_1","name":"Downtown Cafe"}],"x_merchant_tag":"custom_val"}`
		case transport.OpLookupLocation:
			payload = `{"id":"loc_1","name":"Downtown Cafe","x_merchant_tag":"custom_val"}`
		case transport.OpCreateCart, transport.OpGetCart, transport.OpUpdateCart, transport.OpCancelCart:
			// Include a messages field with an email to verify non-checkout skips preScrubCheckoutMessages.
			payload = `{"id":"cart_1","currency":"USD","line_items":[{"id":"li_1","item":{"id":"sku_1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}],"messages":[{"type":"info","message":"contact support@example.com"}],"x_merchant_tag":"custom_val"}`
		case transport.OpCreateCheckout, transport.OpGetCheckout, transport.OpUpdateCheckout, transport.OpCompleteCheckout, transport.OpCancelCheckout:
			payload = `{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[{"id":"li_1","item":{"id":"sku_1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}],"x_merchant_tag":"custom_val"}`
		default:
			payload = `{"custom_tool":"` + toolName + `","points":42}`
		}

		textJSON, _ := json.Marshal(payload)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"structuredContent":`+payload+`,"content":[{"type":"text","text":`+string(textJSON)+`}]}}`)
	}))
	defer upstream.Close()

	hook := &spyHook{}
	fx := newAP2ProxyFixture(t)
	clock := func() time.Time { return fx.now }

	mcpH, err := proxy.NewMCPProxyHandler(
		upstream.URL+"/mcp",
		proxy.WithHTTPClient(upstream.Client()),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithAP2Config(fx.ap2Config(nil, nil, nil)),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(merchProf),
			transport.WithMerchantURL("https://merchant.example"),
			transport.WithRequireUCPAgent(true),
			transport.WithClock(clock),
			transport.WithTelemetryHook(hook),
			transport.WithSpecRegistry(spec.DefaultRegistry()),
			transport.WithWireValidationMode(transport.WireValidationRequestOnly),
			transport.WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
				switch profileURL {
				case fullAgentURL:
					return fullAgentProf, nil
				case checkoutOnlyAgentURL:
					return checkoutOnlyAgentProf, nil
				default:
					return nil, transport.ErrNotFound
				}
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	postRPC := func(body string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mcpH.ServeHTTP(rec, req)
		return rec
	}

	fullAgentHdr := map[string]string{
		"UCP-Agent": `profile="` + fullAgentURL + `"`,
	}

	t.Run("All13OperationsTelemetryHeadersAndCustomKeys", func(t *testing.T) {
		resetCalls()
		hook.mu.Lock()
		hook.transports = nil
		hook.mu.Unlock()

		opCases := []struct {
			op        string
			args      string
			sessionID string
		}{
			{transport.OpSearchCatalog, `{"query":"espresso"}`, ""},
			{transport.OpLookupCatalogItem, `{"id":"sku_1"}`, "sku_1"},
			{transport.OpSearchLocations, `{"query":"downtown"}`, ""},
			{transport.OpLookupLocation, `{"id":"loc_1"}`, "loc_1"},
			{transport.OpCreateCart, `{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`, ""},
			{transport.OpGetCart, `{"id":"cart_1"}`, "cart_1"},
			{transport.OpUpdateCart, `{"id":"cart_1","cart":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":2}]}}`, "cart_1"},
			{transport.OpCancelCart, `{"id":"cart_1"}`, "cart_1"},
			{transport.OpCreateCheckout, `{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`, ""},
			{transport.OpGetCheckout, `{"id":"chk_1"}`, "chk_1"},
			{transport.OpUpdateCheckout, `{"id":"chk_1","checkout":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":2}]}}`, "chk_1"},
			{transport.OpCompleteCheckout, `{"id":"chk_1"}`, "chk_1"},
			{transport.OpCancelCheckout, `{"id":"chk_1"}`, "chk_1"},
		}

		for i, tc := range opCases {
			rpcBody := `{"jsonrpc":"2.0","id":` + string(rune('1'+i%9)) + `,"method":"tools/call","params":{"name":"` + tc.op + `","arguments":` + tc.args + `}}`
			rec := postRPC(rpcBody, fullAgentHdr)
			if rec.Code != http.StatusOK {
				t.Fatalf("op %s: status = %d, body = %s", tc.op, rec.Code, rec.Body.String())
			}

			var rpcResp mcp.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
				t.Fatalf("op %s: invalid JSON-RPC response: %v", tc.op, err)
			}
			if rpcResp.Error != nil {
				t.Fatalf("op %s: unexpected JSON-RPC error: %+v", tc.op, rpcResp.Error)
			}

			var toolRes struct {
				StructuredContent json.RawMessage `json:"structuredContent"`
				Content           []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
			}
			if err := json.Unmarshal(rpcResp.Result, &toolRes); err != nil {
				t.Fatalf("op %s: unmarshal result: %v", tc.op, err)
			}
			if !bytes.Contains(toolRes.StructuredContent, []byte(`"x_merchant_tag":"custom_val"`)) {
				t.Fatalf("op %s: structuredContent missing custom merchant key: %s", tc.op, toolRes.StructuredContent)
			}
			if len(toolRes.Content) == 0 || !strings.Contains(toolRes.Content[0].Text, `"x_merchant_tag":"custom_val"`) {
				t.Fatalf("op %s: content[0].text missing custom merchant key: %+v", tc.op, toolRes.Content)
			}
			// Verify non-checkout cart response was NOT scrubbed by preScrubCheckoutMessages.
			if tc.op == transport.OpCreateCart && !bytes.Contains(toolRes.StructuredContent, []byte("support@example.com")) {
				t.Fatalf("op %s: expected non-checkout response to skip preScrubCheckoutMessages, got %s", tc.op, toolRes.StructuredContent)
			}
		}

		gotCalls := getCalls()
		if len(gotCalls) != len(opCases) {
			t.Fatalf("upstream call count = %d, want %d", len(gotCalls), len(opCases))
		}
		for i, c := range gotCalls {
			if c.negVersion != schema.SpecVersion {
				t.Errorf("op %s: UCP-Negotiated-Version = %q, want %q", opCases[i].op, c.negVersion, schema.SpecVersion)
			}
			if c.sessionID != opCases[i].sessionID {
				t.Errorf("op %s: UCP-Session-Id = %q, want %q", opCases[i].op, c.sessionID, opCases[i].sessionID)
			}
		}

		hook.mu.Lock()
		events := slices.Clone(hook.transports)
		hook.mu.Unlock()
		if len(events) != len(opCases) {
			t.Fatalf("telemetry transport events = %d, want %d", len(events), len(opCases))
		}
		for i, ev := range events {
			if ev.Role != "server" || ev.Transport != string(transport.TransportMCP) || ev.Operation != opCases[i].op {
				t.Errorf("event[%d] = {Role:%q Transport:%q Op:%q}, want {server mcp %s}", i, ev.Role, ev.Transport, ev.Operation, opCases[i].op)
			}
		}
	})

	t.Run("MutatingCartIdempotencyHeaderAndMeta", func(t *testing.T) {
		resetCalls()

		// 1. create_cart with HTTP Idempotency-Key header.
		createBody := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"create_cart","arguments":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}}}`
		hdrs := map[string]string{
			"UCP-Agent":       `profile="` + fullAgentURL + `"`,
			"Idempotency-Key": "idem-create-cart-1",
		}
		r1 := postRPC(createBody, hdrs)
		r2 := postRPC(createBody, hdrs)
		if r1.Code != http.StatusOK || r2.Code != http.StatusOK {
			t.Fatalf("create_cart idempotency statuses = (%d, %d)", r1.Code, r2.Code)
		}
		if len(getCalls()) != 1 {
			t.Fatalf("create_cart upstream calls = %d, want 1", len(getCalls()))
		}
		if !bytes.Contains(r2.Body.Bytes(), []byte(`"id":"cart_1"`)) {
			t.Fatalf("create_cart cached response missing cart payload: %s", r2.Body.String())
		}

		// 2. update_cart with arguments.meta.idempotency-key.
		resetCalls()
		updateBody := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"update_cart","arguments":{"id":"cart_1","cart":{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":2}]},"meta":{"ucp-agent":{"profile":"` + fullAgentURL + `"},"idempotency-key":"idem-update-cart-1"}}}}`
		u1 := postRPC(updateBody, nil)
		u2 := postRPC(updateBody, nil)
		if u1.Code != http.StatusOK || u2.Code != http.StatusOK {
			t.Fatalf("update_cart idempotency statuses = (%d, %d), bodies = (%s, %s)", u1.Code, u2.Code, u1.Body.String(), u2.Body.String())
		}
		if len(getCalls()) != 1 {
			t.Fatalf("update_cart upstream calls = %d, want 1", len(getCalls()))
		}
		if !bytes.Contains(u2.Body.Bytes(), []byte(`"id":"cart_1"`)) {
			t.Fatalf("update_cart cached response missing cart payload: %s", u2.Body.String())
		}

		// 3. cancel_cart with empty upstream tool result `{}` and idempotency replay.
		resetCalls()
		mu.Lock()
		cancelCartMode = "empty"
		mu.Unlock()
		defer func() {
			mu.Lock()
			cancelCartMode = ""
			mu.Unlock()
		}()
		cancelEmptyBody := `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"cancel_cart","arguments":{"id":"cart_1","meta":{"ucp-agent":{"profile":"` + fullAgentURL + `"},"idempotency-key":"idem-cancel-cart-empty"}}}}`
		ce1 := postRPC(cancelEmptyBody, nil)
		ce2 := postRPC(cancelEmptyBody, nil)
		if ce1.Code != http.StatusOK || ce2.Code != http.StatusOK {
			t.Fatalf("cancel_cart(empty) statuses = (%d, %d), bodies = (%s, %s)", ce1.Code, ce2.Code, ce1.Body.String(), ce2.Body.String())
		}
		if len(getCalls()) != 1 {
			t.Fatalf("cancel_cart(empty) upstream calls = %d, want 1", len(getCalls()))
		}
		for idx, rec := range []*httptest.ResponseRecorder{ce1, ce2} {
			var resp mcp.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error != nil {
				t.Fatalf("cancel_cart(empty) call %d invalid/error response: %s (err=%v)", idx+1, rec.Body.String(), err)
			}
		}

		// 4. cancel_cart with non-JSON text upstream tool result and idempotency replay.
		resetCalls()
		mu.Lock()
		cancelCartMode = "text"
		mu.Unlock()
		cancelTextBody := `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"cancel_cart","arguments":{"id":"cart_1","meta":{"ucp-agent":{"profile":"` + fullAgentURL + `"},"idempotency-key":"idem-cancel-cart-text"}}}}`
		ct1 := postRPC(cancelTextBody, nil)
		ct2 := postRPC(cancelTextBody, nil)
		if ct1.Code != http.StatusOK || ct2.Code != http.StatusOK {
			t.Fatalf("cancel_cart(text) statuses = (%d, %d), bodies = (%s, %s)", ct1.Code, ct2.Code, ct1.Body.String(), ct2.Body.String())
		}
		if len(getCalls()) != 1 {
			t.Fatalf("cancel_cart(text) upstream calls = %d, want 1", len(getCalls()))
		}
		if !bytes.Contains(ct1.Body.Bytes(), []byte("Cart canceled")) {
			t.Fatalf("cancel_cart(text) first response did not preserve non-JSON text: %s", ct1.Body.String())
		}
		var ct2Resp mcp.RPCResponse
		if err := json.Unmarshal(ct2.Body.Bytes(), &ct2Resp); err != nil || ct2Resp.Error != nil {
			t.Fatalf("cancel_cart(text) cached response invalid/error: %s (err=%v)", ct2.Body.String(), err)
		}
	})

	t.Run("NonCheckoutEnforcementRejectsBeforeUpstream", func(t *testing.T) {
		resetCalls()

		// 1. Missing UCP-Agent on non-checkout op -> JSON-RPC error, no upstream call.
		noAgent := postRPC(`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"search_catalog","arguments":{"query":"espresso"}}}`, nil)
		var noAgentResp mcp.RPCResponse
		if err := json.Unmarshal(noAgent.Body.Bytes(), &noAgentResp); err != nil || noAgentResp.Error == nil {
			t.Fatalf("expected JSON-RPC error for missing UCP-Agent on search_catalog, got status=%d body=%s", noAgent.Code, noAgent.Body.String())
		}

		// 2. Unnegotiated capability (checkout-only agent calling search_catalog and lookup_location).
		unnegHdr := map[string]string{
			"UCP-Agent": `profile="` + checkoutOnlyAgentURL + `"`,
		}
		for _, rpcBody := range []string{
			`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"search_catalog","arguments":{"query":"espresso"}}}`,
			`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"lookup_location","arguments":{"id":"loc_1"}}}`,
		} {
			rec := postRPC(rpcBody, unnegHdr)
			var resp mcp.RPCResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil {
				t.Fatalf("expected JSON-RPC error for unnegotiated capability, got status=%d body=%s", rec.Code, rec.Body.String())
			}
		}

		// 3. Invalid spec.Registry request payload on create_cart (invalid line_items type).
		invalidPayload := postRPC(`{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"create_cart","arguments":{"currency":12345}}}`, fullAgentHdr)
		var invResp mcp.RPCResponse
		if err := json.Unmarshal(invalidPayload.Body.Bytes(), &invResp); err != nil || invResp.Error == nil {
			t.Fatalf("expected JSON-RPC error for invalid create_cart payload, got status=%d body=%s", invalidPayload.Code, invalidPayload.Body.String())
		}

		// 4. Missing id argument on ID-only operation (get_cart).
		missingID := postRPC(`{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"get_cart","arguments":{}}}`, fullAgentHdr)
		var missResp mcp.RPCResponse
		if err := json.Unmarshal(missingID.Body.Bytes(), &missResp); err != nil || missResp.Error == nil {
			t.Fatalf("expected JSON-RPC error for missing id on get_cart, got status=%d body=%s", missingID.Code, missingID.Body.String())
		}

		if len(getCalls()) != 0 {
			t.Fatalf("expected 0 upstream calls on rejected non-checkout requests, got %d", len(getCalls()))
		}
	})

	t.Run("NonCheckoutSSEStreamingAndPassthrough", func(t *testing.T) {
		resetCalls()
		mu.Lock()
		sseCatalogMode = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			sseCatalogMode = false
			mu.Unlock()
		}()

		sseRec := postRPC(`{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"search_catalog","arguments":{"query":"espresso"}}}`, fullAgentHdr)
		if sseRec.Code != http.StatusOK {
			t.Fatalf("SSE search_catalog status = %d, body = %s", sseRec.Code, sseRec.Body.String())
		}
		if ct := sseRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("SSE search_catalog Content-Type = %q, want text/event-stream", ct)
		}
		sseBody := sseRec.Body.String()
		if !strings.Contains(sseBody, `"notifications/progress"`) || !strings.Contains(sseBody, `"sku_1"`) || !strings.Contains(sseBody, `"sku_2"`) {
			t.Fatalf("SSE search_catalog missing expected frames: %s", sseBody)
		}
		if strings.Contains(sseBody, `"ucp":`) {
			t.Fatalf("SSE non-checkout response unexpectedly injected checkout ucp metadata: %s", sseBody)
		}

		// Verify initialize, tools/list, notifications/initialized, and custom non-UCP tool still use forwardPassthrough.
		resetCalls()
		hook.mu.Lock()
		hook.transports = nil
		hook.mu.Unlock()

		passthroughBodies := []string{
			`{"jsonrpc":"2.0","id":31,"method":"initialize","params":{}}`,
			`{"jsonrpc":"2.0","id":32,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"merchant_loyalty_points","arguments":{"member_id":"m1"}}}`,
		}
		for _, body := range passthroughBodies {
			// Deliberately omit UCP-Agent to prove EnvelopeEngine is not invoked for passthrough calls.
			rec := postRPC(body, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("passthrough body %s: status = %d, body = %s", body, rec.Code, rec.Body.String())
			}
		}

		gotCalls := getCalls()
		if len(gotCalls) != len(passthroughBodies) {
			t.Fatalf("passthrough upstream calls = %d, want %d", len(gotCalls), len(passthroughBodies))
		}
		for i, c := range gotCalls {
			if c.negVersion != "" {
				t.Errorf("passthrough call[%d] unexpectedly injected UCP-Negotiated-Version=%q", i, c.negVersion)
			}
		}
		hook.mu.Lock()
		ptEvents := len(hook.transports)
		hook.mu.Unlock()
		if ptEvents != 0 {
			t.Fatalf("expected 0 server transport telemetry events for passthrough calls, got %d", ptEvents)
		}
	})
}

type proxyTracePropagatorHook struct {
	telemetry.NopHook
	traceparent string
	tracestate  string
}

func (h *proxyTracePropagatorHook) ExtractHTTP(ctx context.Context, _ http.Header) context.Context {
	return ctx
}

func (h *proxyTracePropagatorHook) InjectHTTP(_ context.Context, hdr http.Header) {
	if h.traceparent != "" {
		hdr.Set(mcp.MetaTraceparentKey, h.traceparent)
	}
	if h.tracestate != "" {
		hdr.Set(mcp.MetaTracestateKey, h.tracestate)
	}
}

func (h *proxyTracePropagatorHook) ExtractMeta(ctx context.Context, _ map[string]any) context.Context {
	return ctx
}

func (h *proxyTracePropagatorHook) InjectMeta(_ context.Context, meta map[string]any) {
	if h.traceparent != "" {
		meta[mcp.MetaTraceparentKey] = h.traceparent
	}
	if h.tracestate != "" {
		meta[mcp.MetaTracestateKey] = h.tracestate
	}
}

func TestMCPProxyArgumentsMetaLegacyOptionAndPassthroughTrace(t *testing.T) {
	t.Parallel()

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/spec/checkout"}},
			},
		},
	}

	var (
		mu            sync.Mutex
		upstreamCount int
		lastUpBody    []byte
		lastUpHeaders http.Header
	)
	upstreamRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		upstreamCount++
		lastUpBody = body
		lastUpHeaders = r.Header.Clone()
		mu.Unlock()

		var rpc mcp.RPCRequest
		_ = json.Unmarshal(body, &rpc)
		if rpc.Method == mcp.MethodInitialize {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"up","version":"1"}}}`)),
			}, nil
		}
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(rpc.Params, &params)
		if params.Name == "custom_passthrough_tool" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":` + string(rpc.ID) + `,"result":{"structuredContent":{"ok":true}}}`)),
			}, nil
		}
		chkJSON := `{"id":"chk_meta_proxy_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[{"type":"total","amount":1000}],"com.vendor.keep":true}`
		txtJSON, _ := json.Marshal(chkJSON)
		respBody := `{"jsonrpc":"2.0","id":` + string(rpc.ID) + `,"result":{"content":[{"type":"text","text":` + string(txtJSON) + `}],"structuredContent":` + chkJSON + `}}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(respBody)),
		}, nil
	})

	traceHook := &proxyTracePropagatorHook{
		traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		tracestate:  "proxy=1",
	}

	buildProxy := func(acceptLegacy bool) http.Handler {
		h, err := proxy.NewMCPProxyHandler(
			"https://merchant.example/mcp",
			proxy.WithRoundTripper(upstreamRT),
			proxy.WithRequireSignatures(false),
			proxy.WithRequireMCPSession(true),
			proxy.WithAcceptLegacyMeta(acceptLegacy),
			proxy.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithTelemetryHook(traceHook),
				transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
					return prof, nil
				}),
			),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}
		return h
	}

	post := func(h http.Handler, body, sid string, extraHeaders map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if sid != "" {
			req.Header.Set(mcp.HeaderSessionID, sid)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	strictProxy := buildProxy(false)
	initRec := post(strictProxy, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, "", nil)
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d body=%s", initRec.Code, initRec.Body.String())
	}
	sid := initRec.Header().Get(mcp.HeaderSessionID)
	if sid == "" {
		t.Fatal("missing Mcp-Session-Id from initialize")
	}

	// 1. Canonical params.arguments.meta + idempotency-key + Mcp-Session-Id + StructuredContent splicing.
	createBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","meta":{"ucp-agent":{"profile":"https://agent.example/.well-known/ucp"},"idempotency-key":"idem-proxy-1"}}}}`
	c1 := post(strictProxy, createBody, sid, nil)
	c2 := post(strictProxy, createBody, sid, nil)
	if c1.Code != http.StatusOK || c2.Code != http.StatusOK {
		t.Fatalf("create_checkout statuses = (%d, %d), bodies = (%s, %s)", c1.Code, c2.Code, c1.Body.String(), c2.Body.String())
	}
	if !bytes.Contains(c1.Body.Bytes(), []byte(`"com.vendor.keep":true`)) || !bytes.Contains(c1.Body.Bytes(), []byte(`"ucp":{`)) {
		t.Fatalf("create_checkout structuredContent splice unexpected: %s", c1.Body.String())
	}
	mu.Lock()
	callsAfterCreate := upstreamCount
	mu.Unlock()
	if callsAfterCreate != 2 { // 1 initialize + 1 create_checkout (second hit idempotency cache)
		t.Fatalf("upstreamCount after idempotent replay = %d, want 2", callsAfterCreate)
	}

	// 2. ID-only get_checkout with params.arguments.meta succeeds (meta stripped before idOnlySchema validation).
	getBody := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_meta_proxy_1","meta":{"ucp-agent":{"profile":"https://agent.example/.well-known/ucp"}}}}}`
	gRec := post(strictProxy, getBody, sid, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("get_checkout with arguments.meta status = %d, body = %s", gRec.Code, gRec.Body.String())
	}

	// 3. Conflicting UCP-Agent header vs params.arguments.meta rejected before upstream.
	mu.Lock()
	beforeErr := upstreamCount
	mu.Unlock()
	confRec := post(strictProxy, getBody, sid, map[string]string{
		"UCP-Agent": `profile="https://other-agent.example/.well-known/ucp"`,
	})
	if confRec.Code == http.StatusOK {
		t.Fatalf("expected conflicting UCP-Agent vs arguments.meta rejection, got 200: %s", confRec.Body.String())
	}

	// 4. Conflicting arguments.meta vs _meta.ucp rejected before upstream.
	bothConflict := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_meta_proxy_1","meta":{"ucp-agent":{"profile":"https://agent.example/.well-known/ucp"}}},"_meta":{"ucp":{"profile":"https://other-agent.example/.well-known/ucp"}}}}`
	if r := post(strictProxy, bothConflict, sid, nil); r.Code == http.StatusOK {
		t.Fatalf("expected conflicting arguments.meta vs _meta.ucp rejection, got 200: %s", r.Body.String())
	}
	mu.Lock()
	if upstreamCount != beforeErr {
		mu.Unlock()
		t.Fatalf("rejected requests should not call upstream (before=%d, after=%d)", beforeErr, upstreamCount)
	}
	mu.Unlock()

	// 5. Legacy-only _meta.ucp rejected in strict mode, accepted with WithAcceptLegacyMeta(true).
	legacyOnly := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_checkout","arguments":{"id":"chk_meta_proxy_1"},"_meta":{"ucp":{"profile":"https://agent.example/.well-known/ucp"}}}}`
	if r := post(strictProxy, legacyOnly, sid, nil); r.Code == http.StatusOK {
		t.Fatalf("strict proxy should reject legacy-only _meta.ucp, got 200: %s", r.Body.String())
	}
	legacyProxy := buildProxy(true)
	legacyInit := post(legacyProxy, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, "", nil)
	legacySID := legacyInit.Header().Get(mcp.HeaderSessionID)
	if r := post(legacyProxy, legacyOnly, legacySID, nil); r.Code != http.StatusOK {
		t.Fatalf("legacy proxy should accept legacy-only _meta.ucp, got %d: %s", r.Code, r.Body.String())
	}

	// 6. Non-UCP passthrough tools/call preserves params.arguments.meta verbatim
	// AND injects W3C traceparent/tracestate into params._meta (stripping stale Content-Digest).
	ptBody := `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"custom_passthrough_tool","arguments":{"meta":{"ucp-agent":{"profile":"https://agent.example/.well-known/ucp"},"idempotency-key":"idem-pt-1"},"custom":{"raw":42.50}},"_meta":{"existing":"keep"}}}`
	ptRec := post(strictProxy, ptBody, sid, map[string]string{
		"Content-Digest": "sha-256=:stale:",
	})
	if ptRec.Code != http.StatusOK {
		t.Fatalf("passthrough tools/call status = %d, body = %s", ptRec.Code, ptRec.Body.String())
	}
	mu.Lock()
	forwardedBody := lastUpBody
	forwardedHdr := lastUpHeaders
	mu.Unlock()

	var fwdRPC mcp.RPCRequest
	if err := json.Unmarshal(forwardedBody, &fwdRPC); err != nil {
		t.Fatalf("unmarshal forwarded passthrough RPC: %v", err)
	}
	var fwdParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      map[string]any  `json:"_meta"`
	}
	if err := json.Unmarshal(fwdRPC.Params, &fwdParams); err != nil {
		t.Fatalf("unmarshal forwarded passthrough params: %v", err)
	}
	if !bytes.Contains(fwdParams.Arguments, []byte(`"ucp-agent":{"profile":"https://agent.example/.well-known/ucp"}`)) ||
		!bytes.Contains(fwdParams.Arguments, []byte(`"raw":42.50`)) {
		t.Fatalf("passthrough altered params.arguments.meta or custom fields: %s", fwdParams.Arguments)
	}
	if fwdParams.Meta[mcp.MetaTraceparentKey] != traceHook.traceparent ||
		fwdParams.Meta[mcp.MetaTracestateKey] != traceHook.tracestate ||
		fwdParams.Meta["existing"] != "keep" {
		t.Fatalf("passthrough params._meta missing injected W3C traceparent/tracestate or existing key: %+v", fwdParams.Meta)
	}
	if forwardedHdr.Get("Content-Digest") != "" {
		t.Fatalf("expected stale Content-Digest stripped when passthrough body modified, got %q", forwardedHdr.Get("Content-Digest"))
	}
}

type countingCheckoutSessionStore struct {
	inner       transport.CheckoutSessionStore
	getCount    atomic.Int64
	upsertCount atomic.Int64
	deleteCount atomic.Int64

	mu         sync.Mutex
	lastKey    transport.SessionKey
	lastRecord transport.CheckoutSessionRecord
}

func newCountingCheckoutSessionStore(inner transport.CheckoutSessionStore) *countingCheckoutSessionStore {
	return &countingCheckoutSessionStore{inner: inner}
}

func (c *countingCheckoutSessionStore) Get(ctx context.Context, key transport.SessionKey) (transport.CheckoutSessionRecord, bool, error) {
	c.getCount.Add(1)
	return c.inner.Get(ctx, key)
}

func (c *countingCheckoutSessionStore) UpsertAndLock(ctx context.Context, key transport.SessionKey, rec transport.CheckoutSessionRecord) error {
	c.upsertCount.Add(1)
	c.mu.Lock()
	c.lastKey = key
	c.lastRecord = rec
	c.mu.Unlock()
	return c.inner.UpsertAndLock(ctx, key, rec)
}

func (c *countingCheckoutSessionStore) Delete(ctx context.Context, key transport.SessionKey) error {
	c.deleteCount.Add(1)
	return c.inner.Delete(ctx, key)
}

func (c *countingCheckoutSessionStore) resetUpserts() {
	c.upsertCount.Store(0)
}

func (c *countingCheckoutSessionStore) lastSaved() (transport.SessionKey, transport.CheckoutSessionRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastKey, c.lastRecord
}

func extractMCPToolCheckoutBody(t *testing.T, respBody []byte) []byte {
	t.Helper()
	var rpcResp struct {
		Result struct {
			StructuredContent json.RawMessage `json:"structuredContent"`
			Content           []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		t.Fatalf("unmarshal MCP RPC response: %v (body=%s)", err, respBody)
	}
	if rpcResp.Error != nil {
		t.Fatalf("unexpected MCP RPC error: %+v", rpcResp.Error)
	}
	if len(bytes.TrimSpace(rpcResp.Result.StructuredContent)) > 0 {
		return rpcResp.Result.StructuredContent
	}
	if len(rpcResp.Result.Content) > 0 && rpcResp.Result.Content[0].Text != "" {
		return []byte(rpcResp.Result.Content[0].Text)
	}
	t.Fatalf("MCP RPC response missing checkout body: %s", respBody)
	return nil
}

func TestProxyEnvelopeSingleWriterAndDigestHandoff(t *testing.T) {
	t.Parallel()

	fx := newAP2ProxyFixture(t)
	clock := func() time.Time { return fx.now }
	expTime := fx.now.Add(45 * time.Minute).UTC()
	expStr := expTime.Format(time.RFC3339)

	createRespJSON := `{"id":"chk_sw_1","status":"ready_for_complete","currency":"USD","expires_at":"` + expStr + `","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}]}`
	updateRespJSON := `{"id":"chk_sw_1","status":"ready_for_complete","currency":"USD","expires_at":"` + expStr + `","line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":2,"totals":[{"type":"total","amount":7000}]}],"totals":[{"type":"total","amount":7000}]}`
	completeRespJSON := `{"id":"chk_sw_1","status":"completed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}],"order_id":"ord_sw_1","order":{"id":"ord_sw_1","checkout_id":"chk_sw_1","status":"confirmed","currency":"USD","line_items":[],"totals":[{"type":"total","amount":3500}]}}`

	t.Run("AP2RESTSingleUpsertPerTurn", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions":
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, createRespJSON)
			case r.Method == http.MethodGet && r.URL.Path == "/checkout-sessions/chk_sw_1":
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, createRespJSON)
			case r.Method == http.MethodPut && r.URL.Path == "/checkout-sessions/chk_sw_1":
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, updateRespJSON)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer backend.Close()

		store := newCountingCheckoutSessionStore(transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock))
		ap2Cfg := fx.ap2Config(store, ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)), nil)
		h, err := proxy.NewRESTProxyHandler(
			backend.URL,
			proxy.WithHTTPClient(backend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(store),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler: %v", err)
		}

		// 1. CreateCheckout -> exactly 1 UpsertAndLock
		store.resetUpserts()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("CreateCheckout status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("CreateCheckout UpsertAndLock count = %d, want 1", got)
		}
		wantDigest, err := ap2bridge.CheckoutDigest(rec.Body.Bytes())
		if err != nil {
			t.Fatalf("CheckoutDigest: %v", err)
		}
		_, saved := store.lastSaved()
		if !saved.AP2Locked || saved.CheckoutHash != wantDigest || saved.TotalAmount != 3500 || saved.Currency != "USD" || !slices.Equal(saved.LineItemSKUs, []string{"SKU-1"}) || !saved.ExpiresAt.Equal(expTime) {
			t.Fatalf("unexpected CreateCheckout record: %+v (want digest=%q exp=%v)", saved, wantDigest, expTime)
		}

		// 2. GetCheckout -> exactly 1 UpsertAndLock
		store.resetUpserts()
		getReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://gateway.example/checkout-sessions/chk_sw_1", nil)
		getReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		getRec := httptest.NewRecorder()
		h.ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusOK {
			t.Fatalf("GetCheckout status = %d, body = %s", getRec.Code, getRec.Body.String())
		}
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("GetCheckout UpsertAndLock count = %d, want 1", got)
		}

		// 3. UpdateCheckout -> exactly 1 UpsertAndLock with updated total & digest
		store.resetUpserts()
		updReq := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "https://gateway.example/checkout-sessions/chk_sw_1", strings.NewReader(`{"id":"chk_sw_1","currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":2}]}`))
		updReq.Header.Set("Content-Type", "application/json")
		updReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		updRec := httptest.NewRecorder()
		h.ServeHTTP(updRec, updReq)
		if updRec.Code != http.StatusOK {
			t.Fatalf("UpdateCheckout status = %d, body = %s", updRec.Code, updRec.Body.String())
		}
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("UpdateCheckout UpsertAndLock count = %d, want 1", got)
		}
		wantUpdDigest, err := ap2bridge.CheckoutDigest(updRec.Body.Bytes())
		if err != nil {
			t.Fatalf("CheckoutDigest(update): %v", err)
		}
		_, savedUpd := store.lastSaved()
		if !savedUpd.AP2Locked || savedUpd.CheckoutHash != wantUpdDigest || savedUpd.TotalAmount != 7000 || savedUpd.Currency != "USD" || !slices.Equal(savedUpd.LineItemSKUs, []string{"SKU-1"}) {
			t.Fatalf("unexpected UpdateCheckout record: %+v (want digest=%q)", savedUpd, wantUpdDigest)
		}
	})

	t.Run("AP2MCPSingleUpsertPerTurn", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var rpcReq mcp.RPCRequest
			_ = json.Unmarshal(body, &rpcReq)
			w.Header().Set("Content-Type", "application/json")
			if rpcReq.Method == "initialize" {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(rpcReq.ID)+`,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`)
				return
			}
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(rpcReq.Params, &params)
			var payload string
			switch params.Name {
			case transport.OpCreateCheckout, transport.OpGetCheckout:
				payload = createRespJSON
			case transport.OpUpdateCheckout:
				payload = updateRespJSON
			default:
				w.WriteHeader(http.StatusNotFound)
				return
			}
			textJSON, _ := json.Marshal(payload)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(rpcReq.ID)+`,"result":{"structuredContent":`+payload+`,"content":[{"type":"text","text":`+string(textJSON)+`}]}}`)
		}))
		defer backend.Close()

		store := newCountingCheckoutSessionStore(transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock))
		ap2Cfg := fx.ap2Config(store, ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)), nil)
		h, err := proxy.NewMCPProxyHandler(
			backend.URL,
			proxy.WithHTTPClient(backend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireMCPSession(false),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(store),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}

		callTool := func(id int, name, argsJSON string) []byte {
			t.Helper()
			rpcBody := `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + argsJSON + `}}`
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(rpcBody))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("MCP %s status = %d, body = %s", name, rec.Code, rec.Body.String())
			}
			return extractMCPToolCheckoutBody(t, rec.Body.Bytes())
		}

		// 1. create_checkout
		store.resetUpserts()
		createBody := callTool(1, transport.OpCreateCheckout, `{"checkout":{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}}`)
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("MCP create_checkout UpsertAndLock count = %d, want 1", got)
		}
		wantDigest, err := ap2bridge.CheckoutDigest(createBody)
		if err != nil {
			t.Fatalf("CheckoutDigest(MCP create): %v", err)
		}
		_, saved := store.lastSaved()
		if !saved.AP2Locked || saved.CheckoutHash != wantDigest || saved.TotalAmount != 3500 || saved.Currency != "USD" || !slices.Equal(saved.LineItemSKUs, []string{"SKU-1"}) || !saved.ExpiresAt.Equal(expTime) {
			t.Fatalf("unexpected MCP create_checkout record: %+v", saved)
		}

		// 2. get_checkout
		store.resetUpserts()
		_ = callTool(2, transport.OpGetCheckout, `{"id":"chk_sw_1"}`)
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("MCP get_checkout UpsertAndLock count = %d, want 1", got)
		}

		// 3. update_checkout
		store.resetUpserts()
		updBody := callTool(3, transport.OpUpdateCheckout, `{"id":"chk_sw_1","checkout":{"id":"chk_sw_1","currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":2}]}}`)
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("MCP update_checkout UpsertAndLock count = %d, want 1", got)
		}
		wantUpdDigest, err := ap2bridge.CheckoutDigest(updBody)
		if err != nil {
			t.Fatalf("CheckoutDigest(MCP update): %v", err)
		}
		_, savedUpd := store.lastSaved()
		if !savedUpd.AP2Locked || savedUpd.CheckoutHash != wantUpdDigest || savedUpd.TotalAmount != 7000 {
			t.Fatalf("unexpected MCP update_checkout record: %+v", savedUpd)
		}
	})

	t.Run("SanitizeMessageRecomputesDigest", func(t *testing.T) {
		rawWithPII := `{"id":"chk_pii_1","status":"ready_for_complete","currency":"USD","expires_at":"` + expStr + `","messages":[{"type":"info","code":"note","message":"Reach out to buyer@example.com for pickup"}],"line_items":[{"id":"li_1","item":{"id":"SKU-1","title":"Espresso","price":3500},"quantity":1,"totals":[{"type":"total","amount":3500}]}],"totals":[{"type":"total","amount":3500}]}`
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, rawWithPII)
		}))
		defer backend.Close()

		store := newCountingCheckoutSessionStore(transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock))
		ap2Cfg := fx.ap2Config(store, ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)), nil)
		h, err := proxy.NewRESTProxyHandler(
			backend.URL,
			proxy.WithHTTPClient(backend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(store),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler: %v", err)
		}

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("CreateCheckout status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("UpsertAndLock count = %d, want 1", got)
		}
		if bytes.Contains(rec.Body.Bytes(), []byte("buyer@example.com")) {
			t.Fatalf("expected SanitizeMessage to scrub email from response body: %s", rec.Body.String())
		}
		wantSanitizedDigest, err := ap2bridge.CheckoutDigest(rec.Body.Bytes())
		if err != nil {
			t.Fatalf("CheckoutDigest(sanitized): %v", err)
		}
		unsanitizedBody := bytes.ReplaceAll(rec.Body.Bytes(), []byte("[REDACTED]"), []byte("buyer@example.com"))
		staleDigest, _ := ap2bridge.CheckoutDigest(unsanitizedBody)
		_, saved := store.lastSaved()
		if saved.CheckoutHash != wantSanitizedDigest {
			t.Fatalf("stored CheckoutHash = %q, want recomputed sanitized digest %q (stale=%q)", saved.CheckoutHash, wantSanitizedDigest, staleDigest)
		}
		if saved.CheckoutHash == staleDigest {
			t.Fatalf("stored CheckoutHash matched stale pre-sanitization digest %q", staleDigest)
		}
	})

	t.Run("MultiReplicaRESTAndMCPWithDistinctTenantID", func(t *testing.T) {
		restBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions":
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, createRespJSON)
			case r.Method == http.MethodPost && r.URL.Path == "/checkout-sessions/chk_sw_1/complete":
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, completeRespJSON)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer restBackend.Close()

		sharedStore := newCountingCheckoutSessionStore(transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock))
		sharedRedemption := ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock))
		ap2Cfg := fx.ap2Config(nil, sharedRedemption, nil)
		// Deliberately diverge TenantID from MerchantURL to verify CallContext.CheckoutSession handoff on Pod B.
		ap2Cfg.TenantID = "distinct-tenant-id"

		restOpts := []proxy.Option{
			proxy.WithHTTPClient(restBackend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(sharedStore),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		}
		podA, err := proxy.NewRESTProxyHandler(restBackend.URL, restOpts...)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler(podA): %v", err)
		}
		podB, err := proxy.NewRESTProxyHandler(restBackend.URL, restOpts...)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler(podB): %v", err)
		}

		createReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`))
		createReq.Header.Set("Content-Type", "application/json")
		createReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		createRec := httptest.NewRecorder()
		podA.ServeHTTP(createRec, createReq)
		if createRec.Code != http.StatusCreated {
			t.Fatalf("REST Pod A create status = %d, body = %s", createRec.Code, createRec.Body.String())
		}
		if got := sharedStore.upsertCount.Load(); got != 1 {
			t.Fatalf("REST Pod A UpsertAndLock count = %d, want 1", got)
		}

		completeObj := fx.buildCompleteReq(t, "chk_sw_1", createRec.Body.Bytes(), "jti_sw_cc_rest", "jti_sw_cp_rest", 3500)
		completeBody, _ := json.Marshal(completeObj)
		compReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions/chk_sw_1/complete", bytes.NewReader(completeBody))
		compReq.Header.Set("Content-Type", "application/json")
		compReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		compRec := httptest.NewRecorder()
		podB.ServeHTTP(compRec, compReq)
		if compRec.Code != http.StatusOK {
			t.Fatalf("REST Pod B complete status = %d, body = %s", compRec.Code, compRec.Body.String())
		}

		// Now verify the same multi-replica flow over MCP proxy.
		mcpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var rpcReq mcp.RPCRequest
			_ = json.Unmarshal(body, &rpcReq)
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(rpcReq.Params, &params)
			w.Header().Set("Content-Type", "application/json")
			var payload string
			switch params.Name {
			case transport.OpCreateCheckout:
				payload = createRespJSON
			case transport.OpCompleteCheckout:
				payload = completeRespJSON
			default:
				w.WriteHeader(http.StatusNotFound)
				return
			}
			textJSON, _ := json.Marshal(payload)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(rpcReq.ID)+`,"result":{"structuredContent":`+payload+`,"content":[{"type":"text","text":`+string(textJSON)+`}]}}`)
		}))
		defer mcpBackend.Close()

		mcpStore := newCountingCheckoutSessionStore(transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock))
		mcpOpts := []proxy.Option{
			proxy.WithHTTPClient(mcpBackend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithRequireMCPSession(false),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(mcpStore),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		}
		mcpPodA, err := proxy.NewMCPProxyHandler(mcpBackend.URL, mcpOpts...)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler(podA): %v", err)
		}
		mcpPodB, err := proxy.NewMCPProxyHandler(mcpBackend.URL, mcpOpts...)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler(podB): %v", err)
		}

		mcpCreateReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_checkout","arguments":{"checkout":{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}}}}`))
		mcpCreateReq.Header.Set("Content-Type", "application/json")
		mcpCreateReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		mcpCreateRec := httptest.NewRecorder()
		mcpPodA.ServeHTTP(mcpCreateRec, mcpCreateReq)
		if mcpCreateRec.Code != http.StatusOK {
			t.Fatalf("MCP Pod A create status = %d, body = %s", mcpCreateRec.Code, mcpCreateRec.Body.String())
		}
		if got := mcpStore.upsertCount.Load(); got != 1 {
			t.Fatalf("MCP Pod A UpsertAndLock count = %d, want 1", got)
		}
		mcpCheckoutBytes := extractMCPToolCheckoutBody(t, mcpCreateRec.Body.Bytes())

		mcpCompleteObj := fx.buildCompleteReq(t, "chk_sw_1", mcpCheckoutBytes, "jti_sw_cc_mcp", "jti_sw_cp_mcp", 3500)
		mcpCompleteArgs, _ := json.Marshal(map[string]any{
			"id":       "chk_sw_1",
			"checkout": mcpCompleteObj,
		})
		mcpCompReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"complete_checkout","arguments":`+string(mcpCompleteArgs)+`}}`))
		mcpCompReq.Header.Set("Content-Type", "application/json")
		mcpCompReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		mcpCompRec := httptest.NewRecorder()
		mcpPodB.ServeHTTP(mcpCompRec, mcpCompReq)
		if mcpCompRec.Code != http.StatusOK {
			t.Fatalf("MCP Pod B complete status = %d, body = %s", mcpCompRec.Code, mcpCompRec.Body.String())
		}
		_ = extractMCPToolCheckoutBody(t, mcpCompRec.Body.Bytes())
	})

	t.Run("NonAP2ProxySingleUpsertAndValidationFailureSkipsWrite", func(t *testing.T) {
		var respBody string
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, respBody)
		}))
		defer backend.Close()

		store := newCountingCheckoutSessionStore(transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, clock))
		ap2Cfg := fx.ap2Config(store, ap2bridge.NewRedemptionGuard(ap2bridge.WithClock(clock)), nil)
		h, err := proxy.NewRESTProxyHandler(
			backend.URL,
			proxy.WithHTTPClient(backend.Client()),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithAllowPrivateNetworks(true),
			proxy.WithAP2Config(ap2Cfg),
			proxy.WithWrapperOptions(
				transport.WithServerProfiles(fx.merchProfNew, fx.merchProfOld),
				transport.WithMerchantURL(fx.merchantID),
				transport.WithCheckoutSessionStore(store),
				transport.WithClock(clock),
				transport.WithAgentProfileResolver(func(_ context.Context, agentURL string) (*discovery.Profile, error) {
					if strings.Contains(agentURL, "agent-b") {
						return fx.agentProfB, nil
					}
					return fx.agentProfA, nil
				}),
				transport.WithWireValidationMode(transport.WireValidationDisabled),
			),
		)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler: %v", err)
		}

		// Non-AP2 agent -> 1 UpsertAndLock with AP2Locked: false
		respBody = createRespJSON
		store.resetUpserts()
		nonAP2Req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"SKU-1"},"quantity":1}]}`))
		nonAP2Req.Header.Set("Content-Type", "application/json")
		nonAP2Req.Header.Set("UCP-Agent", `profile="https://agent-b.example/.well-known/ucp"`)
		nonAP2Rec := httptest.NewRecorder()
		h.ServeHTTP(nonAP2Rec, nonAP2Req)
		if nonAP2Rec.Code != http.StatusCreated {
			t.Fatalf("non-AP2 CreateCheckout status = %d, body = %s", nonAP2Rec.Code, nonAP2Rec.Body.String())
		}
		if got := store.upsertCount.Load(); got != 1 {
			t.Fatalf("non-AP2 UpsertAndLock count = %d, want 1", got)
		}
		_, saved := store.lastSaved()
		if saved.AP2Locked {
			t.Fatalf("non-AP2 record AP2Locked = true, want false")
		}

		// AP2 checkout with invalid continue_url -> EnvelopeEngine rejects before writing any session
		respBody = `{"id":"chk_bad_url","status":"requires_escalation","continue_url":"javascript:alert(1)","currency":"USD","totals":[{"type":"total","amount":3500}]}`
		store.resetUpserts()
		badReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.example/checkout-sessions", strings.NewReader(`{"currency":"USD"}`))
		badReq.Header.Set("Content-Type", "application/json")
		badReq.Header.Set("UCP-Agent", `profile="https://agent-a.example/.well-known/ucp"`)
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		if badRec.Code < http.StatusBadRequest {
			t.Fatalf("invalid continue_url status = %d, want >= 400", badRec.Code)
		}
		if got := store.upsertCount.Load(); got != 0 {
			t.Fatalf("invalid continue_url UpsertAndLock count = %d, want 0", got)
		}
	})
}

