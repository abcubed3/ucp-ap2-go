package google

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func testGooglePayHandler(env GooglePayEnvironment) *GooglePayHandler {
	return NewGatewayGooglePayHandler(
		"gpay_1",
		env,
		GooglePayMerchantInfo{
			MerchantID:     "BCR2DN4T12345678",
			MerchantName:   "Example Coffee Co.",
			MerchantOrigin: "shop.example.com",
		},
		"stripe",
		"acct_test_123",
		[]string{"VISA", "MASTERCARD"},
	)
}

func TestBuildAndMarshalProfileVersions(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	m := ucpcheck.NewMerchant("https://shop.example.com", nil)

	prof, err := BuildProfile(MerchantConfig{
		BaseURL:      "https://shop.example.com",
		Mode:         ModeFull,
		Version:      Version20260825,
		RESTBasePath: "/ucp",
		EnableMCP:    true,
		Handlers: transport.Handlers{
			Cart:     m,
			Checkout: m,
		},
		GooglePay:    testGooglePayHandler(GooglePayEnvProduction),
		SigningKeyID: "shop-k1",
		SigningKey:   priv,
		SupportedVersions: map[string]string{
			Version20260408: "https://shop.example.com/.well-known/ucp?version=2026-04-08",
		},
	})
	if err != nil {
		t.Fatalf("BuildProfile: %v", err)
	}
	if len(prof.Keys) != 1 || prof.Keys[0].Kid != "shop-k1" {
		t.Fatalf("expected auto-published signing key shop-k1, got %+v", prof.Keys)
	}
	if len(prof.UCP.PaymentHandlers[GooglePayHandlerName]) != 1 {
		t.Fatalf("expected com.google.pay payment handler in profile, got %+v", prof.UCP.PaymentHandlers)
	}
	if len(prof.UCP.Capabilities[schema.CapabilityOrderID]) != 1 {
		t.Fatalf("expected dev.ucp.shopping.order capability for native checkout, got %+v", prof.UCP.Capabilities)
	}

	// Marshal for 2026-08-25, 2026-04-08, 2026-01-23, and 2026-01-11.
	for _, ver := range []string{Version20260825, Version20260408, Version20260123, Version20260111} {
		raw, err := MarshalProfile(prof, ver)
		if err != nil {
			t.Fatalf("MarshalProfile(%s): %v", ver, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("Unmarshal(%s): %v", ver, err)
		}
		ucpBlock, ok := doc["ucp"].(map[string]any)
		if !ok || ucpBlock["version"] != ver {
			t.Fatalf("MarshalProfile(%s) ucp.version = %v", ver, ucpBlock["version"])
		}
		switch ver {
		case Version20260111:
			if _, hasSigningKeys := doc["signing_keys"]; !hasSigningKeys {
				t.Errorf("MarshalProfile(%s): expected top-level signing_keys", ver)
			}
			if _, isArr := ucpBlock["capabilities"].([]any); !isArr {
				t.Errorf("MarshalProfile(%s): expected array capabilities", ver)
			}
		case Version20260123:
			if _, hasSigningKeys := doc["signing_keys"]; !hasSigningKeys {
				t.Errorf("MarshalProfile(%s): expected top-level signing_keys", ver)
			}
			if _, hasKeys := doc["keys"]; !hasKeys {
				t.Errorf("MarshalProfile(%s): expected top-level keys retained alongside signing_keys", ver)
			}
			if _, isMap := ucpBlock["capabilities"].(map[string]any); !isMap {
				t.Errorf("MarshalProfile(%s): expected map capabilities", ver)
			}
			if _, isMap := ucpBlock["payment_handlers"].(map[string]any); !isMap {
				t.Errorf("MarshalProfile(%s): expected map payment_handlers", ver)
			}
		default:
			if _, hasKeys := doc["keys"]; !hasKeys {
				t.Errorf("MarshalProfile(%s): expected top-level keys", ver)
			}
		}

		// Verify MarshalProfile rewrote dev.ucp.* entry versions & URLs while keeping com.google.pay pinned at 2026-01-23.
		if ver == Version20260408 {
			var p408 schema.Profile
			if err := json.Unmarshal(raw, &p408); err != nil {
				t.Fatalf("unmarshal 2026-04-08 profile: %v", err)
			}
			for _, b := range p408.UCP.Services[transport.DefaultShoppingService] {
				if b.Version != Version20260408 || !strings.Contains(b.Spec, "/2026-04-08/") {
					t.Errorf("2026-04-08 service binding not rewritten: %+v", b)
				}
			}
			for _, e := range p408.UCP.Capabilities[schema.CapabilityCheckoutID] {
				if e.Version != Version20260408 || !strings.Contains(e.Spec, "/2026-04-08/") {
					t.Errorf("2026-04-08 checkout capability not rewritten: %+v", e)
				}
			}
			for _, ph := range p408.UCP.PaymentHandlers[GooglePayHandlerName] {
				if ph.Version != GooglePaySpecVersion {
					t.Errorf("com.google.pay version should stay pinned at %s, got %s", GooglePaySpecVersion, ph.Version)
				}
			}
		}

		// ValidateProfileJSON must succeed across ALL versions!
		rep := ValidateProfileJSON(raw, WithValidateMode(ModeFull))
		if !rep.OK() {
			t.Errorf("ValidateProfileJSON(%s) failed: %+v", ver, rep.Checks)
		}
	}

	// Negative test: 2026-08-25 profile with forbidden legacy "signing_keys" MUST fail ValidateProfileJSON.
	bad20260825 := `{
		"ucp": {
			"version": "2026-08-25",
			"services": {"dev.ucp.shopping": [{"version": "2026-08-25", "spec": "https://ucp.dev/2026-08-25/specification/overview", "transport": "rest", "endpoint": "https://shop.example.com/ucp"}]},
			"capabilities": {"dev.ucp.shopping.cart": [{"version": "2026-08-25", "spec": "https://ucp.dev/2026-08-25/specification/cart"}]},
			"payment_handlers": {}
		},
		"signing_keys": [{"kty": "EC", "crv": "P-256", "kid": "k1"}]
	}`
	if badRep := ValidateProfileJSON([]byte(bad20260825), WithValidateMode(ModeCart)); badRep.OK() {
		t.Fatal("expected ValidateProfileJSON to reject 2026-08-25 profile containing forbidden signing_keys")
	}
}

func TestMerchantMuxEndToEndAndValidateEndpoint(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	baseURL := "https://shop.example.com"
	m := ucpcheck.NewMerchant(baseURL, nil)

	oauthMeta := &identity.AuthorizationServerMetadata{
		Issuer:                baseURL,
		AuthorizationEndpoint: baseURL + "/oauth/authorize",
		TokenEndpoint:         baseURL + "/oauth/token",
		ScopesSupported:       []string{identity.ScopeCheckoutManage},
	}

	merchantSrv, err := NewMerchantMux(MerchantConfig{
		BaseURL:       baseURL,
		Mode:          ModeFull,
		Version:       Version20260825,
		RESTBasePath:  "/ucp",
		EnableMCP:     true,
		Handlers:      transport.Handlers{Cart: m, Checkout: m},
		GooglePay:     testGooglePayHandler(GooglePayEnvTest),
		SigningKeyID:  "shop-k1",
		SigningKey:    priv,
		APIKey:        "merchant-secret-key",
		OAuthMetadata: oauthMeta,
		WrapperOptions: []transport.WrapperOption{
			transport.WithRequireUCPAgent(false),
		},
	})
	if err != nil {
		t.Fatalf("NewMerchantMux: %v", err)
	}

	client := handlerHTTPClient(merchantSrv)

	// 1. /.well-known/ucp is public (no API key) and supports ETag/304/HEAD/405/?version=.
	resp, err := client.Get(baseURL + discovery.WellKnownPath)
	if err != nil {
		t.Fatalf("GET /.well-known/ucp: %v", err)
	}
	etag := resp.Header.Get("ETag")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || etag == "" {
		t.Fatalf("GET /.well-known/ucp status=%d etag=%q", resp.StatusCode, etag)
	}

	req304, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+discovery.WellKnownPath, nil)
	req304.Header.Set("If-None-Match", etag)
	resp304, err := client.Do(req304)
	if err != nil {
		t.Fatalf("GET If-None-Match: %v", err)
	}
	_ = resp304.Body.Close()
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", resp304.StatusCode)
	}

	reqPostWK, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+discovery.WellKnownPath, nil)
	respPostWK, err := client.Do(reqPostWK)
	if err != nil {
		t.Fatalf("POST /.well-known/ucp: %v", err)
	}
	_ = respPostWK.Body.Close()
	if respPostWK.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed on POST /.well-known/ucp, got %d", respPostWK.StatusCode)
	}

	// ?version=2026-04-08 serves 2026-04-08 profile.
	respV408, err := client.Get(baseURL + discovery.WellKnownPath + "?version=2026-04-08")
	if err != nil {
		t.Fatalf("GET ?version=2026-04-08: %v", err)
	}
	var docV408 map[string]any
	if err := json.NewDecoder(respV408.Body).Decode(&docV408); err != nil {
		t.Fatalf("decode ?version=2026-04-08: %v", err)
	}
	_ = respV408.Body.Close()
	if ucpObj, _ := docV408["ucp"].(map[string]any); ucpObj["version"] != Version20260408 {
		t.Fatalf("expected version 2026-04-08, got %v", ucpObj["version"])
	}

	// 2. /.well-known/oauth-authorization-server is public without API key.
	respOAuth, err := client.Get(baseURL + identity.WellKnownOAuthPath)
	if err != nil {
		t.Fatalf("GET oauth metadata: %v", err)
	}
	_ = respOAuth.Body.Close()
	if respOAuth.StatusCode != http.StatusOK {
		t.Fatalf("GET oauth metadata status = %d, want 200", respOAuth.StatusCode)
	}

	// 3. REST /ucp/checkout-sessions requires X-API-Key and injects com.google.pay into payment.handlers.
	createBody := `{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`
	unauthReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/ucp/checkout-sessions", strings.NewReader(createBody))
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		t.Fatalf("POST checkout (unauth): %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated checkout status = %d, want 401", unauthResp.StatusCode)
	}

	authReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/ucp/checkout-sessions", strings.NewReader(createBody))
	authReq.Header.Set("Content-Type", "application/json")
	authReq.Header.Set(DefaultAPIKeyHeader, "merchant-secret-key")
	authResp, err := client.Do(authReq)
	if err != nil {
		t.Fatalf("POST checkout (auth): %v", err)
	}
	var chk schema.Checkout
	if err := json.NewDecoder(authResp.Body).Decode(&chk); err != nil {
		t.Fatalf("decode checkout: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusCreated {
		t.Fatalf("authenticated checkout status = %d, want 201", authResp.StatusCode)
	}
	foundGPay := false
	if chk.Payment != nil {
		for _, h := range chk.Payment.Handlers {
			if h.Name == GooglePayHandlerName && h.ID == "gpay_1" {
				foundGPay = true
				break
			}
		}
	}
	if !foundGPay {
		t.Fatalf("expected com.google.pay handler injected into checkout.payment.handlers, got %+v", chk.Payment)
	}

	// 4. ValidateEndpoint with smoke test + OAuth metadata check passes with warning for TEST Google Pay env.
	report, err := ValidateEndpoint(
		t.Context(),
		baseURL,
		WithValidateMode(ModeFull),
		WithSmokeTest(true),
		WithValidateHTTPClient(client),
		WithValidateAllowPrivateNetworks(true),
	)
	if err != nil {
		t.Fatalf("ValidateEndpoint: %v", err)
	}
	if !report.OK() {
		t.Fatalf("expected ValidateEndpoint OK(), got failures: %+v", report.Checks)
	}
	if report.WarnCount() != 1 {
		t.Fatalf("expected 1 warning (TEST Google Pay env), got %d: %+v", report.WarnCount(), report.Checks)
	}
	hasOAuthPass := false
	hasSmokePass := false
	for _, c := range report.Checks {
		if c.Name == "oauth_metadata" && c.Severity == SeverityPass {
			hasOAuthPass = true
		}
		if c.Name == "live_smoke" && c.Severity == SeverityPass {
			hasSmokePass = true
		}
	}
	if !hasOAuthPass || !hasSmokePass {
		t.Fatalf("expected oauth_metadata and live_smoke passes, got %+v", report.Checks)
	}
}

func TestValidateEndpointAuthWalledWellKnownFails(t *testing.T) {
	client := handlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))

	report, err := ValidateEndpoint(
		t.Context(),
		"https://shop.example.com",
		WithValidateHTTPClient(client),
		WithValidateAllowPrivateNetworks(true),
	)
	if err != nil {
		t.Fatalf("ValidateEndpoint: %v", err)
	}
	if report.OK() {
		t.Fatal("expected failure when /.well-known/ucp returns 401")
	}
	found := false
	for _, c := range report.Checks {
		if c.Name == "well_known_public" && c.Severity == SeverityFail && strings.Contains(c.Message, "HTTP 401") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected well_known_public HTTP 401 fail check, got %+v", report.Checks)
	}
}

func TestValidateProfileMissingRequirements(t *testing.T) {
	// Missing signing keys, missing Google Pay, missing order capability.
	prof := &schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version: Version20260825,
			Services: map[string][]schema.ServiceBinding{
				transport.DefaultShoppingService: {{
					Version:   Version20260825,
					Spec:      "https://ucp.dev/2026-08-25/specification/overview",
					Transport: "rest",
					Endpoint:  "https://shop.example.com/ucp",
				}},
			},
			Capabilities: map[string][]schema.CapabilityEntry{
				schema.CapabilityCartID: {{
					Version: Version20260825,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
				}},
			},
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{},
		},
	}

	// Native Checkout mode fails on missing checkout, order, google_pay, signing_keys.
	nativeRep := ValidateProfile(prof, WithValidateMode(ModeNativeCheckout))
	if nativeRep.OK() {
		t.Fatal("expected Native Checkout validation to fail")
	}
	failed := make(map[string]bool)
	for _, c := range nativeRep.Checks {
		if c.Severity == SeverityFail {
			failed[c.Name] = true
		}
	}
	for _, want := range []string{"signing_keys", "capability_checkout", "capability_order", "google_pay_handler"} {
		if !failed[want] {
			t.Errorf("expected failed check %q in %+v", want, nativeRep.Checks)
		}
	}

	// Cart mode only fails on missing signing_keys (does not require Google Pay or checkout).
	cartRep := ValidateProfile(prof, WithValidateMode(ModeCart))
	if cartRep.FailCount() != 1 {
		t.Fatalf("expected only 1 failure (signing_keys) in Cart mode, got %+v", cartRep.Checks)
	}
}

func TestMerchantServerMCPMounted(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	m := ucpcheck.NewMerchant("http://127.0.0.1:8080", nil)

	ms, err := NewMerchantMux(MerchantConfig{
		BaseURL:               "http://127.0.0.1:8080",
		Mode:                  ModeCart,
		EnableMCP:             true,
		MCPPath:               "/mcp",
		Handlers:              transport.Handlers{Cart: m},
		SigningKeyID:          "k1",
		SigningKey:            priv,
		APIKey:                "secret",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewMerchantMux: %v", err)
	}
	if ms.MCP == nil || ms.REST == nil || ms.Wrapper == nil || ms.Profile == nil {
		t.Fatal("expected non-nil MCP, REST, Wrapper, and Profile")
	}

	// MCP endpoint protected by API key.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/mcp", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	ms.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("MCP without API key status = %d, want 401", rec.Code)
	}
}

type businessErrorCheckoutSvc struct {
	next transport.CheckoutService
}

func (s *businessErrorCheckoutSvc) CreateCheckout(ctx context.Context, req *schema.CreateCheckoutRequest) (*schema.Checkout, error) {
	chk, err := s.next.CreateCheckout(ctx, req)
	if err != nil {
		return nil, err
	}
	chk.Messages = []schema.Message{
		NewRecoverableError(ErrCodePaymentDeclined, "Card declined for alice@example.com", "$.payment"),
		NewDiscountWarning(WarnCodeDiscountCodeExpired, "Code expired for alice@example.com"),
	}
	return chk, nil
}
func (s *businessErrorCheckoutSvc) GetCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.next.GetCheckout(ctx, id)
}
func (s *businessErrorCheckoutSvc) UpdateCheckout(ctx context.Context, id string, req *schema.UpdateCheckoutRequest) (*schema.Checkout, error) {
	return s.next.UpdateCheckout(ctx, id, req)
}
func (s *businessErrorCheckoutSvc) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return s.next.CompleteCheckout(ctx, id, req)
}
func (s *businessErrorCheckoutSvc) CancelCheckout(ctx context.Context, id string) (*schema.Checkout, error) {
	return s.next.CancelCheckout(ctx, id)
}

func TestMerchantMuxLegacy20260408NegotiationAndAP2GooglePay(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("google-agent-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	const baseURL = "https://shop.example.com"
	m := ucpcheck.NewMerchant(baseURL, nil)

	// 1. Test 2026-04-08 agent negotiating against a 2026-08-25 NewMerchantMux + HTTP 200 business errors.
	agent408Profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: Version20260408,
			Services: map[string][]discovery.ServiceBinding{
				transport.DefaultShoppingService: {{
					Version:   Version20260408,
					Spec:      "https://ucp.dev/2026-04-08/specification/overview",
					Transport: "rest",
				}},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: Version20260408,
					Spec:    "https://ucp.dev/2026-04-08/specification/checkout",
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	ms408, err := NewMerchantMux(MerchantConfig{
		BaseURL:      baseURL,
		Mode:         ModeNativeCheckout,
		Version:      Version20260825,
		RESTBasePath: "/ucp",
		Handlers:     transport.Handlers{Checkout: &businessErrorCheckoutSvc{next: m}},
		GooglePay:    testGooglePayHandler(GooglePayEnvProduction),
		SigningKeyID: "shop-k1",
		SigningKey:   priv,
		WrapperOptions: []transport.WrapperOption{
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agent408Profile, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewMerchantMux(408): %v", err)
	}

	client408 := handlerHTTPClient(ms408)
	createReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/ucp/checkout-sessions",
		strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("UCP-Agent", `profile="https://ucp.goog/.well-known/2026-04-08/ucp.json", version="2026-04-08"`)
	resp408, err := client408.Do(createReq)
	if err != nil {
		t.Fatalf("POST 2026-04-08 checkout: %v", err)
	}
	var chk408 schema.Checkout
	if err := json.NewDecoder(resp408.Body).Decode(&chk408); err != nil {
		t.Fatalf("decode 2026-04-08 checkout: %v", err)
	}
	_ = resp408.Body.Close()
	if resp408.StatusCode != http.StatusCreated {
		t.Fatalf("2026-04-08 checkout status = %d, want 201", resp408.StatusCode)
	}
	if chk408.UCP == nil || chk408.UCP.Version != Version20260408 {
		t.Fatalf("expected negotiated version 2026-04-08, got %+v", chk408.UCP)
	}
	if len(chk408.Messages) != 2 || strings.Contains(chk408.Messages[0].Message, "alice@example.com") {
		t.Fatalf("expected 2 sanitized business messages, got %+v", chk408.Messages)
	}

	// 2. Test AP2Config + GooglePay together: ap2.merchant_authorization must verify
	// over the exact checkout JSON INCLUDING the injected com.google.pay handler.
	agentAP2Profile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: Version20260825,
			Services: map[string][]discovery.ServiceBinding{
				transport.DefaultShoppingService: {{
					Version:   Version20260825,
					Spec:      "https://ucp.dev/2026-08-25/specification/overview",
					Transport: "rest",
				}},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{
					Version: Version20260825,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				}},
				schema.AP2MandateExtensionID: {{
					Version: Version20260825,
					Spec:    "https://ucp.dev/2026-08-25/specification/payment/extensions/ap2-mandates",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	msAP2, err := NewMerchantMux(MerchantConfig{
		BaseURL:      baseURL,
		Mode:         ModeNativeCheckout,
		Version:      Version20260825,
		RESTBasePath: "/ucp",
		Handlers:     transport.Handlers{Checkout: m},
		GooglePay:    testGooglePayHandler(GooglePayEnvProduction),
		SigningKeyID: "shop-k1",
		SigningKey:   priv,
		AP2Config: &ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner: priv,
			MerchantKeyID:  "shop-k1",
		},
		WrapperOptions: []transport.WrapperOption{
			transport.WithAgentProfileResolver(func(_ context.Context, _ string) (*discovery.Profile, error) {
				return agentAP2Profile, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewMerchantMux(AP2): %v", err)
	}

	clientAP2 := handlerHTTPClient(msAP2)
	ap2Req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/ucp/checkout-sessions",
		strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	ap2Req.Header.Set("Content-Type", "application/json")
	ap2Req.Header.Set("UCP-Agent", `profile="https://ucp.goog/.well-known/ucp.json"`)
	ap2Resp, err := clientAP2.Do(ap2Req)
	if err != nil {
		t.Fatalf("POST AP2 checkout: %v", err)
	}
	var rawBuf bytes.Buffer
	_, _ = rawBuf.ReadFrom(ap2Resp.Body)
	_ = ap2Resp.Body.Close()
	if ap2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("AP2 checkout status = %d, want 201 (body=%s)", ap2Resp.StatusCode, rawBuf.String())
	}
	rawAP2Bytes := rawBuf.Bytes()
	if !bytes.Contains(rawAP2Bytes, []byte(GooglePayHandlerName)) {
		t.Fatalf("expected com.google.pay in AP2 checkout response: %s", rawAP2Bytes)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&priv.PublicKey, rawAP2Bytes); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw failed after GooglePay injection: %v", err)
	}
}

func TestMerchantMuxRealAgentFetcherKeyRotationAnd20260123(t *testing.T) {
	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPriv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPriv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk1, err := signing.ECDSAPublicKeyToJWK("agent-k1", &agentPriv1.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk2, err := signing.ECDSAPublicKeyToJWK("agent-k2", &agentPriv2.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	var (
		servedKeys = []schema.SigningKey{jwk1}
		fetchCount int
	)
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchCount++
		prof := map[string]any{
			"ucp": map[string]any{
				"version":  Version20260123,
				"services": map[string]any{},
				"capabilities": map[string]any{
					schema.CapabilityCheckoutID: []map[string]any{
						{"version": Version20260123, "spec": "https://ucp.dev/2026-01-23/specification/checkout", "schema": "https://ucp.dev/2026-01-23/schemas/shopping/checkout.json"},
					},
				},
				"payment_handlers": map[string]any{},
			},
			"signing_keys": servedKeys,
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=3600")
		_ = json.NewEncoder(w).Encode(prof)
	}))
	defer agentSrv.Close()

	sharedStore := transport.NewMemoryCheckoutSessionStore(64, 0, nil)
	refMerchant := ucpcheck.NewMerchant("http://127.0.0.1:8080", nil)
	ms, err := NewMerchantMux(MerchantConfig{
		BaseURL:               "http://127.0.0.1:8080",
		Mode:                  ModeNativeCheckout,
		Version:               Version20260825,
		RESTBasePath:          "/",
		Handlers:              transport.Handlers{Checkout: refMerchant},
		GooglePay:             testGooglePayHandler(GooglePayEnvTest),
		SigningKeyID:          "m-k1",
		SigningKey:            merchantPriv,
		SignResponses:         true,
		RequireSignatures:     true,
		CheckoutSessionStore:  sharedStore,
		AllowInsecureLoopback: true,
		OAuthMetadata: &identity.AuthorizationServerMetadata{
			Issuer:                "http://127.0.0.1:8080/oauth",
			AuthorizationEndpoint: "http://127.0.0.1:8080/oauth/authorize",
			TokenEndpoint:         "http://127.0.0.1:8080/oauth/token",
		},
	})
	if err != nil {
		t.Fatalf("NewMerchantMux: %v", err)
	}

	// HEAD /.well-known/ucp works publicly.
	headReq := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "http://127.0.0.1:8080/.well-known/ucp", nil)
	headRec := httptest.NewRecorder()
	ms.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD /.well-known/ucp status = %d, want 200", headRec.Code)
	}

	// OAuth metadata mounted at RFC 8414 issuer-path URL.
	oauthReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-authorization-server/oauth", nil)
	oauthRec := httptest.NewRecorder()
	ms.ServeHTTP(oauthRec, oauthReq)
	if oauthRec.Code != http.StatusOK {
		t.Fatalf("GET issuer-path OAuth metadata status = %d, want 200", oauthRec.Code)
	}

	merchantSrv := httptest.NewServer(ms)
	defer merchantSrv.Close()
	client := &http.Client{}

	makeSignedPost := func(kid string, key *ecdsa.PrivateKey) *http.Request {
		body := []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, merchantSrv.URL+"/checkout-sessions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("UCP-Agent", `profile="`+agentSrv.URL+`"`)
		if err := signing.SignRequest(req, signing.SignOptions{KeyID: kid, PrivateKey: key}); err != nil {
			t.Fatalf("SignRequest(%s): %v", kid, err)
		}
		return req
	}

	// 1. Signed 2026-01-23 request succeeds using real NewGoogleAgentFetcher + legacy codec.
	resp1, err := client.Do(makeSignedPost("agent-k1", agentPriv1))
	if err != nil {
		t.Fatalf("POST k1: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("POST k1 status = %d, want 201", resp1.StatusCode)
	}
	if resp1.Header.Get("Signature") == "" || resp1.Header.Get("Signature-Input") == "" {
		t.Fatal("expected RFC 9421 response signature headers when SignResponses is true")
	}
	if fetchCount != 1 {
		t.Fatalf("expected 1 agent profile fetch, got %d", fetchCount)
	}

	// 2. Rotate key to agent-k2 while cached profile still has only agent-k1:
	//    rest middleware automatically refreshes on ErrKeyNotFound and verifies k2!
	servedKeys = []schema.SigningKey{jwk1, jwk2}
	resp2, err := client.Do(makeSignedPost("agent-k2", agentPriv2))
	if err != nil {
		t.Fatalf("POST k2: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("POST k2 after key rotation status = %d, want 201", resp2.StatusCode)
	}
	if fetchCount != 2 {
		t.Fatalf("expected automatic refresh fetch (count=2), got %d", fetchCount)
	}

	// 3. Unknown key k3 within cooldown window does NOT trigger a third fetch.
	agentPriv3, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resp3, err := client.Do(makeSignedPost("agent-k3", agentPriv3))
	if err != nil {
		t.Fatalf("POST k3: %v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST unknown k3 status = %d, want 401", resp3.StatusCode)
	}
	if fetchCount != 2 {
		t.Fatalf("expected cooldown to block extra refresh (count=2), got %d", fetchCount)
	}
}

func TestValidateProfileAndSmokeHardening(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, _ := signing.ECDSAPublicKeyToJWK("dup-k1", &priv.PublicKey)

	// Duplicate kid & unsupported alg rejected by checkSigningKeys.
	badAlgJWK := jwk
	badAlgJWK.Kid = "rs-k1"
	badAlgJWK.Alg = "RS256"
	prof, err := BuildProfile(MerchantConfig{
		BaseURL:     "https://shop.example.com",
		Mode:        ModeNativeCheckout,
		Version:     Version20260825,
		Handlers:    transport.Handlers{Checkout: ucpcheck.NewMerchant("https://shop.example.com", nil)},
		GooglePay:   testGooglePayHandler(GooglePayEnvProduction),
		SigningKeys: []schema.SigningKey{jwk, jwk, badAlgJWK},
	})
	if err != nil {
		t.Fatalf("BuildProfile: %v", err)
	}
	rep := ValidateProfile(prof, WithValidateMode(ModeNativeCheckout))
	if rep.OK() {
		t.Fatal("expected signing_keys failure for duplicate kid and RS256 alg")
	}

	// Down-level 2026-04-08 profile with missing required schema fields is rejected.
	invalidDownLevel := []byte(`{"ucp":{"version":"2026-04-08","services":{"dev.ucp.shopping":"not-an-array"}}}`)
	if r := ValidateProfileJSON(invalidDownLevel); r.OK() {
		t.Fatal("expected invalid 2026-04-08 profile schema validation failure")
	}

	// Live --smoke on 2026-04-08 actually probes REST endpoint and fails on 503.
	rawProfile := []byte(`{
		"ucp": {
			"version": "2026-04-08",
			"services": {
				"dev.ucp.shopping": [
					{"version":"2026-04-08","transport":"rest","endpoint":"http://127.0.0.1:0/ucp/v1","spec":"https://ucp.dev/2026-04-08/services/shopping/openapi.json"}
				]
			},
			"capabilities": {
				"dev.ucp.shopping.checkout": [{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/checkout"}],
				"dev.ucp.shopping.order": [{"version":"2026-04-08","spec":"https://ucp.dev/2026-04-08/specification/order"}]
			},
			"payment_handlers": {}
		},
		"keys": []
	}`)
	var probed bool
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == discovery.WellKnownPath {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.ReplaceAll(rawProfile, []byte("http://127.0.0.1:0"), []byte("http://"+r.Host)))
			return
		}
		probed = true
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv503.Close()
	smokeRep, err := ValidateEndpoint(t.Context(), srv503.URL, WithValidateAllowInsecureLoopback(true), WithSmokeTest(true))
	if err != nil {
		t.Fatalf("ValidateEndpoint: %v", err)
	}
	if !probed {
		t.Fatal("expected ValidateEndpoint --smoke on 2026-04-08 to actually probe REST endpoint")
	}
	var sawSmokeFail bool
	for _, c := range smokeRep.Checks {
		if c.Name == "live_smoke" && c.Severity == SeverityFail {
			sawSmokeFail = true
		}
	}
	if !sawSmokeFail {
		t.Fatalf("expected live_smoke FAIL on 503, got %+v", smokeRep.Checks)
	}
}
