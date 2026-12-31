package ucpcheck_test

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
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/spec"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/embedded"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/proxy"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
)

func setupConformanceHarness(t *testing.T) (*ucpcheck.Server, *discovery.Profile, *ecdsa.PrivateKey, *http.Client) {
	t.Helper()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-conf-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:             {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.CapabilityCartID:                 {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/cart"}},
				schema.CapabilityCatalogID:              {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityLocationID:             {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/location"}},
				schema.CapabilityOrderID:                {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/order"}},
				schema.DiscountExtensionID:              {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/discount", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.LoyaltyExtensionID:               {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/loyalty", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.PaymentAuthenticationExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/payment-authentication", Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	var merchantSrv *ucpcheck.Server
	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agentProfile)
	})

	testSrv := httptest.NewTestServer(t, rootMux)
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(testSrv.Client()))

	merchantSrv, err = ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithProfileFetcher(fetcher),
		ucpcheck.WithRequireSignatures(true),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	rootMux.Handle("/", merchantSrv)

	discovered, err := fetcher.FetchProfile(t.Context(), "https://merchant.example")
	if err != nil {
		t.Fatalf("FetchProfile(merchant): %v", err)
	}
	sess, err := negotiate.Intersect(discovered, agentProfile)
	if err != nil {
		t.Fatalf("negotiate.Intersect: %v", err)
	}
	if !sess.HasCapability(schema.DiscountExtensionID) || !sess.HasCapability(schema.LoyaltyExtensionID) {
		t.Fatalf("expected Discounts and Loyalty negotiated, got %v", sess.ActiveNames())
	}

	return merchantSrv, discovered, agentKey, testSrv.Client()
}

func TestTransportConformanceREST(t *testing.T) {
	_, prof, agentKey, httpClient := setupConformanceHarness(t)
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}
	client, err := rest.NewClient(
		bindings[transport.TransportREST].Endpoint,
		rest.WithHTTPClient(httpClient),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	out := ucpcheck.RunConformanceSuite(t, client, prof)
	if out.CompletedStatus != "completed" || out.OrderStatus != "confirmed" {
		t.Fatalf("unexpected REST conformance outcome: %+v", out)
	}
}

func TestTransportConformanceMCP(t *testing.T) {
	_, prof, agentKey, httpClient := setupConformanceHarness(t)
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}
	mcpClient, err := mcp.NewClient(
		bindings[transport.TransportMCP].Endpoint,
		mcp.WithHTTPClient(httpClient),
		mcp.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		mcp.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	tools, err := mcpClient.ListTools(t.Context())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 20 {
		t.Fatalf("MCP tools count = %d, want 20", len(tools))
	}
	mcpOut := ucpcheck.RunConformanceSuite(t, mcpClient, prof)

	// Run REST against an identically seeded server to verify strict cross-transport parity.
	_, profREST, agentKeyREST, httpClientREST := setupConformanceHarness(t)
	bindingsREST, err := transport.DiscoverServiceBindings(profREST, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings(REST): %v", err)
	}
	restClient, err := rest.NewClient(
		bindingsREST[transport.TransportREST].Endpoint,
		rest.WithHTTPClient(httpClientREST),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-conf-k1", agentKeyREST),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(parity): %v", err)
	}
	restOut := ucpcheck.RunConformanceSuite(t, restClient, profREST)
	ucpcheck.AssertOutcomesEqual(t, restOut, mcpOut)
}

type kmsTestSigner struct {
	priv        *ecdsa.PrivateKey
	publicCalls atomic.Int32
}

func (k *kmsTestSigner) Public() crypto.PublicKey {
	k.publicCalls.Add(1)
	return &k.priv.PublicKey
}

func (k *kmsTestSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.priv.Sign(r, digest, opts)
}

func TestServerWithSignerKMS(t *testing.T) {
	t.Parallel()

	merchKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	kms := &kmsTestSigner{priv: merchKey}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-kms-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:             {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.CapabilityCartID:                 {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/cart"}},
				schema.CapabilityCatalogID:              {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityLocationID:             {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/location"}},
				schema.DiscountExtensionID:              {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/discount", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.LoyaltyExtensionID:               {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/loyalty", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.PaymentAuthenticationExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/payment-authentication", Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agentProfile)
	})
	testSrv := httptest.NewTestServer(t, rootMux)
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(testSrv.Client()))

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithSigner("kms-merch-k1", kms),
		ucpcheck.WithProfileFetcher(fetcher),
		ucpcheck.WithRequireSignatures(true),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer(WithSigner): %v", err)
	}
	rootMux.Handle("/", srv)

	if srv.SigningKey() != nil {
		t.Fatalf("expected SigningKey() == nil for KMS signer, got %v", srv.SigningKey())
	}
	if srv.SigningPublicKey() == nil || !srv.SigningPublicKey().Equal(&merchKey.PublicKey) {
		t.Fatalf("SigningPublicKey() mismatch")
	}
	if srv.Signer() == nil || srv.SigningKeyID() != "kms-merch-k1" {
		t.Fatalf("unexpected Signer/KeyID: (%v, %q)", srv.Signer(), srv.SigningKeyID())
	}
	if got := kms.publicCalls.Load(); got != 1 {
		t.Fatalf("expected ValidateP256Signer to cache public key after 1 Public() call, got %d", got)
	}
	prof := srv.Profile()
	if len(prof.Keys) != 1 || prof.Keys[0].Kid != "kms-merch-k1" {
		t.Fatalf("unexpected advertised JWK: %+v", prof.Keys)
	}

	// Verify REST conformance runs cleanly against KMS-backed server.
	restClient, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(testSrv.Client()),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-kms-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	out := ucpcheck.RunConformanceSuite(t, restClient, prof)
	if out.CompletedStatus != "completed" {
		t.Fatalf("CompletedStatus = %q, want completed", out.CompletedStatus)
	}

	// Verify eager rejection of non-P-256 and nil signers.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519): %v", err)
	}
	if _, err := ucpcheck.NewServer(ucpcheck.WithSigner("ed-k1", edPriv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewServer(Ed25519) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	if _, err := ucpcheck.NewServer(ucpcheck.WithSigner("p384-k1", p384Priv)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewServer(P384) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := ucpcheck.NewServer(ucpcheck.WithSigner("nil-k1", nil)); !errors.Is(err, signing.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewServer(nil signer) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, err := ucpcheck.NewServer(ucpcheck.WithBaseURL("http://remote.example")); err == nil {
		t.Fatal("expected error for non-HTTPS remote baseURL")
	}
}

func TestMultiVersionNegotiation(t *testing.T) {
	t.Parallel()

	const v1 = schema.SpecVersion
	const v2 = "2026-11-15"

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-mv-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	makeAgentProfile := func(ver string) *discovery.Profile {
		return &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:  ver,
				Services: map[string][]discovery.ServiceBinding{},
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityCheckoutID: {{Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/checkout"}},
					schema.CapabilityCatalogID:  {{Version: ver, Spec: "https://ucp.dev/" + ver + "/specification/catalog"}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
			Keys: []discovery.SigningKey{agentJWK},
		}
	}

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /agent/v1/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(makeAgentProfile(v1))
	})
	rootMux.HandleFunc("GET /agent/v2/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(makeAgentProfile(v2))
	})
	testSrv := httptest.NewTestServer(t, rootMux)
	profileSchemaBytes, err := os.ReadFile("../spec/2026-08-25/schemas/profile.schema.json")
	if err != nil {
		t.Fatalf("ReadFile(profile.schema.json): %v", err)
	}
	multiReg := spec.NewRegistry()
	for _, ver := range []string{v1, v2} {
		if err := multiReg.Register(spec.Bundle{
			Version: ver,
			Schemas: map[string][]byte{"profile": profileSchemaBytes},
		}); err != nil {
			t.Fatalf("Register(%s): %v", ver, err)
		}
	}
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(testSrv.Client()),
		discovery.WithSpecRegistry(multiReg),
	)

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithSupportedVersions(v1, v2, v1),
		ucpcheck.WithProfileFetcher(fetcher),
		ucpcheck.WithRequireSignatures(true),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer(WithSupportedVersions): %v", err)
	}
	rootMux.Handle("/", srv)

	if got := srv.SupportedVersions(); !slices.Equal(got, []string{v1, v2}) {
		t.Fatalf("SupportedVersions() = %v, want [%s %s]", got, v1, v2)
	}
	if len(srv.Profiles()) != 2 || srv.Profiles()[1].UCP.Version != v2 {
		t.Fatalf("unexpected Profiles(): %+v", srv.Profiles())
	}

	// Verify /.well-known/ucp?version=v2 and ETag 304 behavior.
	wkReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://merchant.example/.well-known/ucp?version="+v2, nil)
	wkResp, err := testSrv.Client().Do(wkReq)
	if err != nil {
		t.Fatalf("GET /.well-known/ucp?version=%s: %v", v2, err)
	}
	var gotProf discovery.Profile
	if err := json.NewDecoder(wkResp.Body).Decode(&gotProf); err != nil {
		t.Fatalf("decode profile: %v", err)
	}
	_ = wkResp.Body.Close()
	if gotProf.UCP.Version != v2 {
		t.Fatalf("queried profile version = %q, want %q", gotProf.UCP.Version, v2)
	}
	etag := wkResp.Header.Get("ETag")
	condReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://merchant.example/.well-known/ucp?version="+v2, nil)
	condReq.Header.Set("If-None-Match", etag)
	condResp, err := testSrv.Client().Do(condReq)
	if err != nil {
		t.Fatalf("conditional GET /.well-known/ucp: %v", err)
	}
	_ = condResp.Body.Close()
	if condResp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match status = %d, want 304", condResp.StatusCode)
	}

	// Negotiate v2 over REST and v1 over MCP against the same server.
	restV2, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(testSrv.Client()),
		rest.WithAgentProfileURL("https://agent.example/agent/v2/.well-known/ucp"),
		rest.WithNegotiatedVersion(v2),
		rest.WithSigningKey("agent-mv-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(v2): %v", err)
	}
	chkV2, err := restV2.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout(v2): %v", err)
	}
	if chkV2.UCP == nil || chkV2.UCP.Version != v2 {
		t.Fatalf("expected negotiated version %q on checkout, got %+v", v2, chkV2.UCP)
	}

	mcpV1, err := mcp.NewClient(
		srv.MCPEndpoint(),
		mcp.WithHTTPClient(testSrv.Client()),
		mcp.WithAgentProfileURL("https://agent.example/agent/v1/.well-known/ucp"),
		mcp.WithNegotiatedVersion(v1),
		mcp.WithSigningKey("agent-mv-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient(v1): %v", err)
	}
	chkV1, err := mcpV1.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("MCP CreateCheckout(v1): %v", err)
	}
	if chkV1.UCP == nil || chkV1.UCP.Version != v1 {
		t.Fatalf("expected negotiated version %q on MCP checkout, got %+v", v1, chkV1.UCP)
	}

	// Unsupported version hint must fail negotiation.
	restBadVer, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(testSrv.Client()),
		rest.WithAgentProfileURL("https://agent.example/agent/v1/.well-known/ucp"),
		rest.WithNegotiatedVersion("2099-01-01"),
		rest.WithSigningKey("agent-mv-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(bad ver): %v", err)
	}
	_, err = restBadVer.SearchCatalogPage(t.Context(), &schema.CatalogSearchRequest{Limit: 1})
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusUnprocessableEntity || stErr.Code != "version_unsupported" {
		t.Fatalf("unsupported version err = %v, want HTTP 422 version_unsupported", err)
	}
}

func TestPartialCapabilityConformance(t *testing.T) {
	t.Parallel()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-part-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.CapabilityCartID:          {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/cart"}},
				schema.CapabilityCatalogID:       {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityCatalogSearchID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityCatalogLookupID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.CapabilityLocationID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/location"}},
				schema.CapabilityOrderID:         {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/order"}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	cases := []struct {
		name string
		opts []ucpcheck.Option
		want []string
	}{
		{
			name: "checkout_only",
			opts: []ucpcheck.Option{ucpcheck.WithCapabilities(schema.CapabilityCheckoutID)},
			want: []string{
				transport.OpCancelCheckout,
				transport.OpCompleteCheckout,
				transport.OpCreateCheckout,
				transport.OpGetCheckout,
				transport.OpUpdateCheckout,
			},
		},
		{
			name: "catalog_and_location",
			opts: []ucpcheck.Option{ucpcheck.WithCapabilities(schema.CapabilityCatalogID, schema.CapabilityLocationID)},
			want: []string{
				transport.OpGetProduct,
				transport.OpLookupCatalog,
				transport.OpLookupCatalogItem,
				transport.OpLookupLocation,
				transport.OpLookupLocations,
				transport.OpSearchCatalog,
				transport.OpSearchLocations,
			},
		},
		{
			name: "catalog_search_only",
			opts: []ucpcheck.Option{ucpcheck.WithCapabilities(schema.CapabilityCatalogSearchID)},
			want: []string{
				transport.OpSearchCatalog,
			},
		},
		{
			name: "catalog_lookup_only",
			opts: []ucpcheck.Option{ucpcheck.WithCapabilities(schema.CapabilityCatalogLookupID)},
			want: []string{
				transport.OpGetProduct,
				transport.OpLookupCatalog,
			},
		},
		{
			name: "cart_and_checkout_handlers",
			opts: []ucpcheck.Option{
				ucpcheck.WithHandlers(transport.Handlers{
					Cart:     ucpcheck.NewMerchant("https://merchant.example", nil),
					Checkout: ucpcheck.NewMerchant("https://merchant.example", nil),
				}),
			},
			want: []string{
				transport.OpCancelCart,
				transport.OpCancelCheckout,
				transport.OpCompleteCheckout,
				transport.OpCreateCart,
				transport.OpCreateCheckout,
				transport.OpGetCart,
				transport.OpGetCheckout,
				transport.OpUpdateCart,
				transport.OpUpdateCheckout,
			},
		},
		{
			name: "checkout_and_order",
			opts: []ucpcheck.Option{ucpcheck.WithCapabilities(schema.CapabilityCheckoutID, schema.CapabilityOrderID)},
			want: []string{
				transport.OpCancelCheckout,
				transport.OpCancelOrder,
				transport.OpCompleteCheckout,
				transport.OpCreateCheckout,
				transport.OpGetCheckout,
				transport.OpGetOrder,
				transport.OpUpdateCheckout,
				transport.OpUpdateOrder,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rootMux := http.NewServeMux()
			rootMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(agentProfile)
			})
			testSrv := httptest.NewTestServer(t, rootMux)
			fetcher := discovery.NewFetcher(discovery.WithHTTPClient(testSrv.Client()))

			srvOpts := append([]ucpcheck.Option{
				ucpcheck.WithBaseURL("https://merchant.example"),
				ucpcheck.WithProfileFetcher(fetcher),
				ucpcheck.WithRequireSignatures(true),
			}, tc.opts...)
			srv, err := ucpcheck.NewServer(srvOpts...)
			if err != nil {
				t.Fatalf("NewServer(%s): %v", tc.name, err)
			}
			rootMux.Handle("/", srv)

			prof, err := fetcher.FetchProfile(t.Context(), "https://merchant.example")
			if err != nil {
				t.Fatalf("FetchProfile: %v", err)
			}
			if gotOps := ucpcheck.ExpectedOperationsForProfile(prof); !slices.Equal(gotOps, tc.want) {
				t.Fatalf("ExpectedOperationsForProfile = %v, want %v", gotOps, tc.want)
			}

			restClient, err := rest.NewClient(
				srv.RESTEndpoint(),
				rest.WithHTTPClient(testSrv.Client()),
				rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
				rest.WithSigningKey("agent-part-k1", agentKey),
			)
			if err != nil {
				t.Fatalf("rest.NewClient: %v", err)
			}
			mcpClient, err := mcp.NewClient(
				srv.MCPEndpoint(),
				mcp.WithHTTPClient(testSrv.Client()),
				mcp.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
				mcp.WithSigningKey("agent-part-k1", agentKey),
			)
			if err != nil {
				t.Fatalf("mcp.NewClient: %v", err)
			}

			ucpcheck.AssertPartialCapabilityConformance(t, prof, restClient, mcpClient)
		})
	}
}

func TestServerWithAP2CompletionAndEdgePaths(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	kms := &kmsTestSigner{priv: merchPriv}

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	userJWK.Kid = "user-ap2-k1"

	_, procPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proc): %v", err)
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-ap2-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(agent): %v", err)
	}

	ap2AgentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:  schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.CapabilityCatalogID:   {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
				schema.DiscountExtensionID:   {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/discount", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.LoyaltyExtensionID:    {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/loyalty", Extends: []string{schema.CapabilityCheckoutID}}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/ap2-mandate", Extends: []string{schema.CapabilityCheckoutID}}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ap2AgentProf)
	})
	testSrv := httptest.NewTestServer(t, rootMux)
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(testSrv.Client()))

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithSigner("merch-ap2-k1", kms),
		ucpcheck.WithClock(fixedClock),
		ucpcheck.WithProfileFetcher(fetcher),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			ExpectedMerchantID: "https://merchant.example",
			ExpectedAudience:   "https://merchant.example",
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, nil, nil
			},
			IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
				var chk schema.Checkout
				_ = json.Unmarshal(rawCompleted, &chk)
				chkRcpt, err := receipt.SignCheckoutReceipt(kms, receipt.CheckoutReceipt{
					Status:    receipt.StatusSuccess,
					ISS:       "https://merchant.example",
					IAT:       now.Unix(),
					Reference: summary.ClosedCheckoutReference,
					OrderID:   chk.OrderID,
				}, receipt.WithKeyID("merch-ap2-k1"))
				if err != nil {
					return "", "", err
				}
				payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
					Status:                receipt.StatusSuccess,
					ISS:                   "proc.example",
					IAT:                   now.Unix(),
					Reference:             summary.ClosedPaymentReference,
					PaymentID:             "pay_" + chk.OrderID,
					PSPConfirmationID:     "psp_" + chk.OrderID,
					NetworkConfirmationID: "net_" + chk.OrderID,
				}, receipt.WithKeyID("proc-k1"))
				return chkRcpt, payRcpt, err
			},
			VerifyPaymentMandateInProcess: true,
			AllowLegacyAP2PaymentMandate:  true,
		}),
	)
	if err != nil {
		t.Fatalf("NewServer(WithAP2Config): %v", err)
	}
	rootMux.Handle("/", srv)

	if srv.RESTHandler() == nil || srv.MCPHandler() == nil || srv.Wrapper() == nil || srv.Merchant() == nil {
		t.Fatal("expected non-nil Server accessors")
	}

	client, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(testSrv.Client()),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-ap2-k1", agentKey),
		rest.WithClock(fixedClock),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}

	// CreateCheckout returns merchant_authorization signed by KMS signer.
	chk, err := client.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}},
		Discounts: &schema.DiscountsExtension{Codes: []string{"SAVE500"}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout(AP2): %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(srv.SigningPublicKey(), chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization: %v", err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}
	totalMoney, err := ap2bridge.ToAP2Money(schema.Money{Amount: 3200, Currency: "USD"})
	if err != nil {
		t.Fatalf("ToAP2Money: %v", err)
	}
	chkMandate, err := ap2bridge.MintUCPCheckoutMandate(t.Context(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantPublicKey: srv.SigningPublicKey(),
		HolderSigner:      userPriv,
		HolderKeyID:       "user-ap2-k1",
		Audience:          "https://merchant.example",
		Nonce:             chk.ID,
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "https://merchant.example", Name: "Merchant Example"}).
		PaymentAmount(totalMoney).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(PaymentMandate): %v", err)
	}
	payMandate, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyID: "user-ap2-k1",
		KeyBinding: &vdc.KeyBindingOptions{
			Audience:     "https://merchant.example",
			Nonce:        chk.ID,
			IssuedAt:     now.Unix(),
			KeyID:        "user-ap2-k1",
			HolderSigner: userPriv,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	compReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{ID: "card_1", HandlerID: "ap2_mandate", Type: "card", Token: "tok_ap2"},
	}
	_ = schema.EncodeExtension(&compReq.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: chkMandate,
		PaymentMandate:  payMandate,
	})
	completed, err := client.CompleteCheckout(t.Context(), chk.ID, compReq)
	if err != nil {
		t.Fatalf("CompleteCheckout(AP2): %v", err)
	}
	if _, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:           completed,
		Order:              completed.Order,
		MerchantPublicKey:  srv.SigningPublicKey(),
		ProcessorPublicKey: procPriv.Public(),
	}); err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}

	// Exercise remaining Merchant branches (recoverable declines, fulfillment, not-found/conflict, RunLiveSmoke).
	m := srv.Merchant()
	if _, err := m.LookupCatalogItem(t.Context(), "missing"); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("LookupCatalogItem(missing) = %v", err)
	}
	if _, err := m.LookupLocation(t.Context(), "missing"); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("LookupLocation(missing) = %v", err)
	}
	if _, err := m.GetCart(t.Context(), "missing"); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("GetCart(missing) = %v", err)
	}
	if _, err := m.CancelCart(t.Context(), "missing"); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("CancelCart(missing) = %v", err)
	}
	if _, err := m.GetCheckout(t.Context(), "missing"); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("GetCheckout(missing) = %v", err)
	}
	if _, err := m.UpdateCheckout(t.Context(), "missing", &schema.UpdateCheckoutRequest{}); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("UpdateCheckout(missing) = %v", err)
	}
	if _, err := m.CancelCheckout(t.Context(), "missing"); !errors.Is(err, transport.ErrNotFound) {
		t.Fatalf("CancelCheckout(missing) = %v", err)
	}

	// TokenDeclineRecoverable, Token3DSChallenge, TokenRequiresEscalation.
	chk2, err := m.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency:    "USD",
		LineItems:   []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
		Fulfillment: &schema.Fulfillment{SelectedOptionID: "ship_std"},
		Discounts:   &schema.DiscountsExtension{Codes: []string{"COFFEE20"}},
		Loyalty: &schema.LoyaltyExtension{
			Account:     &schema.LoyaltyAccount{ProgramID: ucpcheck.DefaultLoyaltyProgramID, MemberID: "new_mem", PointsBalance: 10},
			Redemptions: []schema.LoyaltyRedemption{{ProgramID: ucpcheck.DefaultLoyaltyProgramID, PointsToRedeem: 999}},
		},
	})
	if err != nil {
		t.Fatalf("Merchant.CreateCheckout(edge): %v", err)
	}
	if _, err := m.CompleteCheckout(t.Context(), chk2.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{Token: ucpcheck.TokenDeclineRecoverable},
	}); err == nil {
		t.Fatal("expected error for TokenDeclineRecoverable")
	}

	// Canonical 3DS2 payment.authentication actions[] out-of-band flow.
	chalChk, err := m.CompleteCheckout(t.Context(), chk2.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{ID: "pi_chal", Token: ucpcheck.Token3DSChallenge},
	})
	if err != nil || chalChk.Status != "complete_in_progress" {
		t.Fatalf("Token3DSChallenge = (%+v, %v), want complete_in_progress with 3DS2 action", chalChk, err)
	}
	chalActions := chalChk.Actions[payment.ActionThreeDSChallenge]
	if len(chalActions) != 1 || chalActions[0].Config.URL == "" || chalActions[0].Config.PaymentInstrumentID != "pi_chal" {
		t.Fatalf("Token3DSChallenge actions = %+v", chalChk.Actions)
	}

	chk3, err := m.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("Merchant.CreateCheckout(esc): %v", err)
	}
	esc, err := m.CompleteCheckout(t.Context(), chk3.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{Token: ucpcheck.TokenRequiresEscalation},
	})
	if err != nil || esc.Status != "requires_escalation" {
		t.Fatalf("TokenRequiresEscalation = (%+v, %v)", esc, err)
	}
	if esc.ContinueURL == "" {
		t.Fatalf("TokenRequiresEscalation missing ContinueURL: %+v", esc)
	}
	if len(esc.Messages) != 1 || esc.Messages[0].Presentation != schema.MessagePresentationDisclosure || esc.Messages[0].Path != "$.line_items[0]" {
		t.Fatalf("TokenRequiresEscalation messages = %+v", esc.Messages)
	}

	if err := ucpcheck.RunLiveSmoke(t.Context(), "http://insecure.example"); err == nil {
		t.Fatal("expected RunLiveSmoke error for insecure URL")
	}
}

func TestRunLiveSmokeLoopback(t *testing.T) {
	t.Parallel()

	var srvHandler http.Handler
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHandler.ServeHTTP(w, r)
	}))
	defer httpSrv.Close()

	ucpSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(httpSrv.URL),
		ucpcheck.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	srvHandler = ucpSrv

	// Default RunLiveSmoke must still reject plain HTTP loopback URLs.
	if err := ucpcheck.RunLiveSmoke(t.Context(), httpSrv.URL); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("RunLiveSmoke(%q) without loopback option = %v, want discovery.ErrInsecureScheme", httpSrv.URL, err)
	}

	// Passing discovery.WithAllowInsecureLoopback(true) must allow local loopback HTTP.
	if err := ucpcheck.RunLiveSmoke(t.Context(), httpSrv.URL, discovery.WithAllowInsecureLoopback(true)); err != nil {
		t.Fatalf("RunLiveSmoke(%q, WithAllowInsecureLoopback(true)) = %v, want nil", httpSrv.URL, err)
	}

	// Non-loopback plain HTTP URLs must remain rejected even with WithAllowInsecureLoopback(true).
	if err := ucpcheck.RunLiveSmoke(t.Context(), "http://insecure.example", discovery.WithAllowInsecureLoopback(true)); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("RunLiveSmoke(non-loopback) = %v, want discovery.ErrInsecureScheme", err)
	}
}

func TestCatalogBatchLookupVariantsMediaAndBuyerContext(t *testing.T) {
	t.Parallel()

	_, prof, agentKey, httpClient := setupConformanceHarness(t)
	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}

	restClient, err := rest.NewClient(
		bindings[transport.TransportREST].Endpoint,
		rest.WithHTTPClient(httpClient),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	mcpClient, err := mcp.NewClient(
		bindings[transport.TransportMCP].Endpoint,
		mcp.WithHTTPClient(httpClient),
		mcp.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		mcp.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}
	defer func() { _ = mcpClient.Close() }()

	clients := []struct {
		name   string
		client transport.CatalogClient
	}{
		{"rest", restClient},
		{"mcp", mcpClient},
	}

	for _, tc := range clients {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			// Batch lookup with duplicate product ID, SKU alias, variant ID, and missing SKU.
			lookup, err := tc.client.LookupCatalog(ctx, &schema.CatalogLookupRequest{
				IDs: []string{"sku_espresso", "sku_espresso", "COF-ESP-001", "var_mug_16oz_cream", "missing_sku"},
				Context: &schema.BuyerContext{
					AddressCountry: "DE",
					PostalCode:     "10115",
					Currency:       "EUR",
					Locale:         "de-DE",
				},
			})
			if err != nil {
				t.Fatalf("%s LookupCatalog: %v", tc.name, err)
			}
			if len(lookup.Items) != 2 {
				t.Fatalf("%s LookupCatalog items = %d, want 2", tc.name, len(lookup.Items))
			}
			if !slices.Equal(lookup.Items[0].Inputs, []string{"sku_espresso", "COF-ESP-001"}) {
				t.Fatalf("%s items[0].inputs = %v, want [sku_espresso COF-ESP-001]", tc.name, lookup.Items[0].Inputs)
			}
			if lookup.Items[0].Product == nil || lookup.Items[0].Product.Price.Currency != "EUR" {
				t.Fatalf("%s items[0].product price = %+v, want EUR", tc.name, lookup.Items[0].Product)
			}
			if lookup.Items[1].Variant == nil || lookup.Items[1].Variant.ID != "var_mug_16oz_cream" {
				t.Fatalf("%s items[1].variant = %+v, want var_mug_16oz_cream", tc.name, lookup.Items[1].Variant)
			}
			if !slices.Equal(lookup.UnmatchedIDs, []string{"missing_sku"}) {
				t.Fatalf("%s unmatched_ids = %v, want [missing_sku]", tc.name, lookup.UnmatchedIDs)
			}

			// GetProduct option filtering (?option[size]=12oz) + provisional BuyerContext availability.
			mug, err := tc.client.GetProduct(ctx, &schema.GetProductRequest{
				ID:      "sku_mug",
				Options: map[string]string{"size": "12oz"},
				Context: &schema.BuyerContext{
					AddressCountry: "GB",
					Currency:       "GBP",
					LocationID:     "loc_chi",
				},
			})
			if err != nil {
				t.Fatalf("%s GetProduct(sku_mug): %v", tc.name, err)
			}
			if len(mug.Variants) != 1 || mug.Variants[0].ID != "var_mug_12oz_matte" {
				t.Fatalf("%s GetProduct variants = %+v, want [var_mug_12oz_matte]", tc.name, mug.Variants)
			}
			if mug.Price.Currency != "GBP" || mug.Variants[0].Price.Currency != "GBP" {
				t.Fatalf("%s GetProduct currency = (%s, %s), want GBP", tc.name, mug.Price.Currency, mug.Variants[0].Price.Currency)
			}
			if mug.Availability == nil || mug.Availability.Available || mug.Availability.Status != "out_of_stock" {
				t.Fatalf("%s GetProduct availability at loc_chi = %+v, want out_of_stock", tc.name, mug.Availability)
			}
			if len(mug.Media) != 2 || mug.Media[0].Type != "image" || mug.Media[1].Type != "model_3d" {
				t.Fatalf("%s GetProduct media = %+v, want [image, model_3d]", tc.name, mug.Media)
			}

			// SearchCatalog with BuyerContext.
			searchResp, err := tc.client.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{
				Context: &schema.BuyerContext{
					LocationID: "loc_chi",
					Currency:   "CAD",
				},
			})
			if err != nil {
				t.Fatalf("%s SearchCatalogPage(context): %v", tc.name, err)
			}
			if len(searchResp.Items) != 1 || searchResp.Items[0].ID != "sku_filters" || searchResp.Items[0].Price.Currency != "CAD" {
				t.Fatalf("%s SearchCatalogPage(loc_chi, CAD) = %+v, want [sku_filters in CAD]", tc.name, searchResp.Items)
			}
		})
	}
}

func TestThreeDS2ActionsLoopAndPlan10Extensions(t *testing.T) {
	t.Parallel()

	srv, prof, agentKey, httpClient := setupConformanceHarness(t)
	ctx := t.Context()

	// Verify profile advertises Plan 10 extensions and ordered payment handlers.
	for _, capID := range []string{
		schema.FulfillmentExtensionID,
		schema.BuyerConsentExtensionID,
		schema.PaymentAuthenticationExtensionID,
		schema.LoyaltyExtensionID,
	} {
		if len(prof.UCP.Capabilities[capID]) == 0 {
			t.Fatalf("merchant profile missing capability %q", capID)
		}
	}
	matchedHandlers := payment.NegotiatePaymentHandlers(prof, []string{"com.example.card", payment.HandlerGooglePay})
	if len(matchedHandlers) != 2 || matchedHandlers[0].ID != "google_pay" || matchedHandlers[1].ID != "card" {
		t.Fatalf("NegotiatePaymentHandlers = %+v, want [google_pay, card] per map_order", matchedHandlers)
	}
	_ = srv

	bindings, err := transport.DiscoverServiceBindings(prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}
	restClient, err := rest.NewClient(bindings[transport.TransportREST].Endpoint,
		rest.WithHTTPClient(httpClient),
		rest.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	mcpClient, err := mcp.NewClient(bindings[transport.TransportMCP].Endpoint,
		mcp.WithHTTPClient(httpClient),
		mcp.WithAgentProfileURL("https://agent.example/agent/.well-known/ucp"),
		mcp.WithSigningKey("agent-conf-k1", agentKey),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}

	transports := []struct {
		name   string
		client transport.CommerceClient
	}{
		{"REST", restClient},
		{"MCP", mcpClient},
	}

	for _, tc := range transports {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Reverse-domain loyalty on Catalog Lookup.
			lookup, err := tc.client.LookupCatalog(ctx, &schema.CatalogLookupRequest{IDs: []string{"sku_espresso"}})
			if err != nil {
				t.Fatalf("%s LookupCatalog: %v", tc.name, err)
			}
			if len(lookup.Items) != 1 || lookup.Items[0].Loyalty == nil {
				t.Fatalf("%s LookupCatalog missing loyalty extension: %+v", tc.name, lookup.Items)
			}
			prog, ok := lookup.Items[0].Loyalty.Programs[ucpcheck.DefaultLoyaltyReverseDomainID]
			if !ok || prog.MemberPrice == nil || prog.MemberPrice.Amount != 1650 {
				t.Fatalf("%s LookupCatalog loyalty program = (%+v, %v)", tc.name, prog, ok)
			}

			// 2. Cart with buyer_consent and reverse-domain loyalty -> Checkout conversion.
			cart, err := tc.client.CreateCart(ctx, &schema.CreateCartRequest{
				Currency: "USD",
				LineItems: []schema.LineItemInput{
					{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}, // 3700
					{Item: schema.ItemRefInput{ID: "sku_mug"}, Quantity: 1},      // 3200 -> subtotal 6900
				},
				Buyer: &schema.Buyer{
					FirstName: "Grace",
					LastName:  "Hopper",
					Email:     "grace@example.com",
					Consent: &schema.BuyerConsentExtension{
						Granted:     true,
						Source:      "platform",
						Description: "Receive merchant updates via email",
						Segments: map[string]schema.ConsentSegmentState{
							schema.ConsentMarketingEmail: {Granted: true},
							schema.ConsentMarketingSMS:   {Granted: false},
						},
					},
				},
				Loyalty: &schema.LoyaltyExtension{
					Programs: map[string]schema.LoyaltyProgramEntry{
						ucpcheck.DefaultLoyaltyReverseDomainID: {MemberID: ucpcheck.DefaultLoyaltyMemberID},
					},
				},
			})
			if err != nil {
				t.Fatalf("%s CreateCart: %v", tc.name, err)
			}
			bc, ok, err := cart.BuyerConsent()
			if err != nil || !ok || !bc.Granted || bc.Source != "platform" {
				t.Fatalf("%s cart.BuyerConsent() = (%+v, %v, %v)", tc.name, bc, ok, err)
			}

			// 3. Checkout with multi-group fulfillment (shipping 500 + pickup 0) + deposit payment terms.
			chk, err := tc.client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
				CartID:   cart.ID,
				Currency: "USD",
				Fulfillment: &schema.Fulfillment{
					Methods: []string{"shipping", "pickup"},
					Groups: []schema.FulfillmentGroup{
						{
							ID:          "grp_ship",
							Method:      "shipping",
							LineItemIDs: []string{"li_1"},
							Destination: &schema.PostalAddress{Country: "US", PostalCode: "10012"},
						},
						{
							ID:          "grp_pickup",
							Method:      "pickup",
							LineItemIDs: []string{"li_2"},
							LocationID:  "loc_nyc",
							TimeWindow: &schema.FulfillmentTimeWindow{
								Start: "2026-09-01T14:00:00Z",
								End:   "2026-09-01T16:00:00Z",
							},
						},
					},
				},
				Payment: &schema.PaymentBlock{
					Terms: &schema.PaymentTerms{
						Mode:       "deposit",
						Deposit:    &schema.Money{Amount: 2000, Currency: "USD"},
						ScheduleID: "sched_dep_1",
					},
				},
			})
			if err != nil {
				t.Fatalf("%s CreateCheckout: %v", tc.name, err)
			}
			// Buyer consent inherited from cart.
			chkBC, ok, err := chk.BuyerConsent()
			if err != nil || !ok || !chkBC.Granted {
				t.Fatalf("%s checkout did not inherit buyer consent: (%+v, %v, %v)", tc.name, chkBC, ok, err)
			}
			// Total: subtotal 6900 + shipping 500 + pickup 0 = 7400.
			var gotTotal int64
			for _, tot := range chk.Totals {
				if tot.Type == "total" {
					gotTotal = tot.Amount
				}
			}
			if gotTotal != 7400 {
				t.Fatalf("%s checkout total = %d, want 7400", tc.name, gotTotal)
			}

			// 4. Full out-of-band 3DS2 payment.authentication loop: DDC -> Challenge -> Completed order via SimulateThreeDSAction + GetCheckout!
			splitInstruments := []schema.PaymentInstrument{
				{
					ID:         "inst_card",
					HandlerID:  "card",
					Type:       "card",
					Token:      ucpcheck.Token3DSDeviceData,
					Amount:     &schema.Money{Amount: 1200, Currency: "USD"},
					ScheduleID: "sched_dep_1",
				},
				{
					ID:         "inst_gpay",
					HandlerID:  "google_pay",
					Type:       payment.HandlerGooglePay,
					Token:      "gpay_tok_split_ok",
					Amount:     &schema.Money{Amount: 800, Currency: "USD"},
					ScheduleID: "sched_dep_1",
				},
			}

			// Turn 1: triggers dev.ucp.common.payment.device_data_collection action in complete_in_progress.
			ddcChk, err := tc.client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{
				Instruments: splitInstruments,
			})
			if err != nil || ddcChk.Status != "complete_in_progress" {
				t.Fatalf("%s 3DS2 DDC turn = (%+v, %v), want complete_in_progress", tc.name, ddcChk, err)
			}
			authActions := payment.FindAuthenticationActions(ddcChk.Actions)
			if len(authActions[payment.ActionDeviceDataCollection]) != 1 || authActions[payment.ActionDeviceDataCollection][0].Config.PaymentInstrumentID != "inst_card" {
				t.Fatalf("%s DDC actions = %+v", tc.name, ddcChk.Actions)
			}

			// Verify UpdateCheckout and repeat CompleteCheckout fail closed with 409 Conflict while complete_in_progress.
			if _, updErr := tc.client.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{}); !errors.Is(updErr, transport.ErrConflict) {
				t.Fatalf("%s UpdateCheckout while complete_in_progress err = %v, want ErrConflict", tc.name, updErr)
			}
			if _, compErr := tc.client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{
				Instruments: splitInstruments,
			}); !errors.Is(compErr, transport.ErrConflict) {
				t.Fatalf("%s repeat CompleteCheckout while complete_in_progress err = %v, want ErrConflict", tc.name, compErr)
			}

			// Simulate out-of-band DDC method completion -> transitions to three_ds_challenge.
			if _, err := srv.Merchant().SimulateThreeDSAction(ctx, chk.ID, "method_completed"); err != nil {
				t.Fatalf("%s SimulateThreeDSAction(method_completed): %v", tc.name, err)
			}
			chalChk, err := tc.client.GetCheckout(ctx, chk.ID)
			if err != nil || chalChk.Status != "complete_in_progress" {
				t.Fatalf("%s GetCheckout(challenge) = (%+v, %v), want complete_in_progress", tc.name, chalChk, err)
			}
			chalActions := payment.FindAuthenticationActions(chalChk.Actions)
			if len(chalActions[payment.ActionThreeDSChallenge]) != 1 || chalActions[payment.ActionThreeDSChallenge][0].Config.PaymentInstrumentID != "inst_card" {
				t.Fatalf("%s challenge actions = %+v", tc.name, chalChk.Actions)
			}

			// Simulate out-of-band 3DS challenge authentication -> GetCheckout reconciles to completed order!
			if _, err := srv.Merchant().SimulateThreeDSAction(ctx, chk.ID, "authenticated"); err != nil {
				t.Fatalf("%s SimulateThreeDSAction(authenticated): %v", tc.name, err)
			}
			reconcileOut, err := embedded.ReconcileActionOutcome(
				ctx,
				tc.client.GetCheckout,
				chk.ID,
				chalActions[payment.ActionThreeDSChallenge][0].ID,
				embedded.ActionTriggerDone,
				embedded.ReconcileConfig{PollInterval: 5 * time.Millisecond, MaxWait: time.Second},
			)
			if err != nil {
				t.Fatalf("%s ReconcileActionOutcome: %v", tc.name, err)
			}
			doneChk := reconcileOut.Checkout
			if !reconcileOut.Completed || doneChk == nil || doneChk.Status != "completed" || doneChk.Order == nil || doneChk.Order.Status != "confirmed" {
				t.Fatalf("%s completed checkout = %+v", tc.name, reconcileOut)
			}
			if doneChk.Order.Payment == nil || len(doneChk.Order.Payment.Instruments) != 2 {
				t.Fatalf("%s completed order payment = %+v", tc.name, doneChk.Order.Payment)
			}
		})
	}
}

type proxyRTFunc func(*http.Request) (*http.Response, error)

func (f proxyRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAP2V02NegotiationErrorMappingAndProxy3DSConformance(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	// 1. ErrAgentMissingKey & vp_formats_supported intersection in AP2 v0.2 negotiation.
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	merchJWK, err := signing.ECDSAPublicKeyToJWK("m-k1", &merchPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	merchProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"]}}}`),
				}},
				schema.PaymentAuthenticationExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/payment-authentication",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			},
		},
		Keys: []discovery.SigningKey{merchJWK},
	}

	agentNoKeys := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.AP2MandateExtensionID: merchProf.UCP.Capabilities[schema.AP2MandateExtensionID],
			},
		},
	}
	if _, err := negotiate.Intersect(merchProf, agentNoKeys); !errors.Is(err, negotiate.ErrAgentMissingKey) {
		t.Fatalf("negotiate without agent signing key err = %v, want ErrAgentMissingKey", err)
	}

	// 2. Verify all 7 canonical AP2 failure codes & sentinels map distinctly via ap2bridge.MapVerificationError.
	wantCodes := []string{
		ap2bridge.CodeMandateRequired,
		ap2bridge.CodeAgentMissingKey,
		ap2bridge.CodeMandateInvalidSignature,
		ap2bridge.CodeMandateExpired,
		ap2bridge.CodeMandateScopeMismatch,
		ap2bridge.CodeMerchantAuthorizationInvalid,
		ap2bridge.CodeMerchantAuthorizationMissing,
	}
	if len(slices.Compact(slices.Clone(wantCodes))) != 7 {
		t.Fatalf("expected 7 distinct AP2 error codes, got %v", wantCodes)
	}
	for _, sentinel := range []error{
		ap2bridge.ErrMandateRequired,
		negotiate.ErrAgentMissingKey,
		ap2bridge.ErrMandateInvalidSignature,
		ap2bridge.ErrMandateExpired,
		ap2bridge.ErrMandateScopeMismatch,
		ap2bridge.ErrMerchantAuthorizationInvalid,
		ap2bridge.ErrMerchantAuthorizationMissing,
		verify.ErrCheckoutDigestMismatch,
		ap2bridge.ErrReplayDetected,
	} {
		mapped := ap2bridge.MapVerificationError(sentinel)
		if mapped == nil || transport.HTTPStatusForError(mapped) < 400 {
			t.Fatalf("MapVerificationError(%v) = %v, expected 4xx error", sentinel, mapped)
		}
	}

	// 3. Reverse Proxy AP2 + payment.authentication 3DS complete_in_progress -> 409 freeze -> GetCheckout reconciliation.
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-proxy-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities:    merchProf.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	agentFetcher := discovery.NewFetcher(discovery.WithHTTPClient(&http.Client{
		Transport: proxyRTFunc(func(_ *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rec).Encode(agentProf)
			return rec.Result(), nil
		}),
	}))
	backend, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://backend.example"),
		ucpcheck.WithProfileFetcher(agentFetcher),
		ucpcheck.WithAP2(false),
	)
	if err != nil {
		t.Fatalf("NewServer(backend): %v", err)
	}

	sessStore := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	proxyHandler, err := proxy.NewRESTProxyHandler(
		backend.RESTEndpoint(),
		proxy.WithRoundTripper(proxyRTFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			backend.RESTHandler().ServeHTTP(rec, r)
			return rec.Result(), nil
		})),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithWrapperOptions(
			transport.WithServerProfiles(merchProf),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
			transport.WithCheckoutSessionStore(sessStore),
		),
		proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			TenantID:             "https://merchant.example",
			MerchantSigner:       merchPriv,
			MerchantKeyID:        "m-k1",
			MerchantProfile:      merchProf,
			CheckoutSessionStore: sessStore,
			ExpectedMerchantID:   "https://merchant.example",
			ExpectedAudience:     "https://merchant.example",
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, nil, nil
			},
			IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
				var chk schema.Checkout
				_ = json.Unmarshal(rawCompleted, &chk)
				r, rErr := receipt.SignCheckoutReceipt(merchPriv, receipt.CheckoutReceipt{
					Status:    receipt.StatusSuccess,
					ISS:       "https://merchant.example",
					IAT:       time.Now().Unix(),
					Reference: summary.ClosedCheckoutReference,
					OrderID:   chk.OrderID,
				}, receipt.WithKeyID("m-k1"))
				return r, "", rErr
			},
		}),
	)
	if err != nil {
		t.Fatalf("proxy.NewRESTProxyHandler: %v", err)
	}

	proxyHTTPClient := &http.Client{
		Transport: proxyRTFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			proxyHandler.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
	restClient, err := rest.NewClient(
		"https://merchant.example",
		rest.WithHTTPClient(proxyHTTPClient),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	chk, err := restClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("proxy CreateCheckout: %v", err)
	}
	nowUnix := time.Now().Unix()
	cmTok, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantPublicKey: &merchPriv.PublicKey,
		HolderSigner:      userPriv,
		Audience:          "https://merchant.example",
		Nonce:             chk.ID,
		IssuedAt:          nowUnix,
		ExpiresAt:         nowUnix + 300,
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	compReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{ID: "pi_proxy_chal", HandlerID: "card", Type: "card", Token: ucpcheck.Token3DSChallenge},
	}
	_ = schema.EncodeExtension(&compReq.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{CheckoutMandate: cmTok})
	inProg, err := restClient.CompleteCheckout(ctx, chk.ID, compReq)
	if err != nil || inProg.Status != "complete_in_progress" {
		t.Fatalf("proxy CompleteCheckout = (%+v, %v), want complete_in_progress", inProg, err)
	}
	if _, updErr := restClient.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{}); !errors.Is(updErr, transport.ErrConflict) {
		t.Fatalf("proxy UpdateCheckout while complete_in_progress = %v, want ErrConflict", updErr)
	}
	if _, err := backend.Merchant().SimulateThreeDSAction(ctx, chk.ID, "authenticated"); err != nil {
		t.Fatalf("SimulateThreeDSAction(authenticated): %v", err)
	}
	finalChk, err := restClient.GetCheckout(ctx, chk.ID)
	if err != nil || finalChk.Status != "completed" {
		t.Fatalf("proxy GetCheckout = (%+v, %v), want completed", finalChk, err)
	}
	blk, ok, _ := ap2bridge.ExtractAP2Block(finalChk)
	if !ok || blk == nil || blk.CheckoutReceipt == "" {
		t.Fatalf("expected CheckoutReceipt from proxy GetCheckout reconciliation, got %+v", blk)
	}
}

func TestUCPCheck20260825CatalogFulfillmentConsentMapAndPropagation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	srv, err := ucpcheck.NewServer(ucpcheck.WithBaseURL("https://merchant.example"))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	m := srv.Merchant()

	// 1. Profile advertises fulfillment config and buyer_consent extending cart + checkout.
	prof := srv.Profile()
	fulCfg, err := schema.ParseBusinessFulfillmentConfig(prof.UCP.Capabilities[schema.FulfillmentExtensionID][0])
	if err != nil || len(fulCfg.MultiDestination) == 0 || len(fulCfg.MethodCombinations) == 0 {
		t.Fatalf("ParseBusinessFulfillmentConfig = (%+v, %v)", fulCfg, err)
	}
	if !slices.Contains(prof.UCP.Capabilities[schema.BuyerConsentExtensionID][0].Extends, schema.CapabilityCartID) {
		t.Fatalf("expected buyer_consent to extend cart, got %v", prof.UCP.Capabilities[schema.BuyerConsentExtensionID][0].Extends)
	}

	// 2. Catalog search returns enriched variant fulfillment and honors filters.methods.
	var sr schema.CatalogSearchRequest
	if err := sr.SetFulfillmentFilters(&schema.FulfillmentDestinationFilter{AddressCountry: "US"}, []string{"shipping"}); err != nil {
		t.Fatalf("SetFulfillmentFilters: %v", err)
	}
	sResp, err := m.SearchCatalog(ctx, &sr)
	if err != nil || len(sResp.Items) == 0 {
		t.Fatalf("SearchCatalog = (%+v, %v)", sResp, err)
	}
	if sResp.Items[0].Fulfillment == nil || len(sResp.Items[0].Fulfillment.Methods) == 0 {
		t.Fatalf("expected enriched CatalogFulfillment on SearchCatalog item: %+v", sResp.Items[0])
	}

	// 3. Canonical 2026-08-25 buyer.consent purpose map + context + attribution + policies propagate Cart -> Checkout -> Order.
	bc, err := schema.NewBuyerConsent(map[string]schema.ConsentEntry{
		schema.ConsentPurposeMarketing: {
			Granted: false,
			Source:  "business",
			Segments: map[string]schema.ConsentSegmentState{
				schema.ConsentMarketingEmail: {Granted: true, Source: "platform"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewBuyerConsent: %v", err)
	}
	cart, err := m.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:    "USD",
		LineItems:   []schema.LineItemInput{{Item: schema.ItemRefInput{ID: sResp.Items[0].ID}, Quantity: 1}},
		Buyer:       &schema.Buyer{Email: "buyer@example.com", Consent: bc},
		Context:     &schema.BuyerContext{AddressCountry: "US", Language: "en"},
		Attribution: map[string]string{"utm_source": "agent"},
	})
	if err != nil {
		t.Fatalf("CreateCart: %v", err)
	}
	if gotBC, ok, _ := cart.BuyerConsent(); !ok || gotBC.ValidateResponse() != nil {
		t.Fatalf("expected merchant to enrich descriptions for ValidateResponse: ok=%v err=%v", ok, gotBC.ValidateResponse())
	}
	if len(cart.Policies) == 0 || cart.Attribution["utm_source"] != "agent" || cart.Context == nil {
		t.Fatalf("missing cart policies/attribution/context: %+v", cart)
	}

	chk, err := m.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		CartID:      cart.ID,
		Fulfillment: &schema.Fulfillment{Methods: []string{"shipping"}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if chk.Fulfillment == nil || len(chk.Fulfillment.AvailableMethods) == 0 {
		t.Fatalf("expected Fulfillment.AvailableMethods on checkout: %+v", chk.Fulfillment)
	}
	if len(chk.Policies) == 0 || chk.Attribution["utm_source"] != "agent" || chk.Context == nil {
		t.Fatalf("checkout did not inherit policies/attribution/context: %+v", chk)
	}

	// Update consent on CompleteCheckoutRequest.
	compBC, _ := schema.NewBuyerConsent(map[string]schema.ConsentEntry{
		schema.ConsentPurposeAnalytics: {Granted: true, Source: "platform"},
	})
	compReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{ID: "pi_1", HandlerID: "card", Type: "card", Token: "tok_ok"},
	}
	compReq.SetBuyerConsent(compBC)
	done, err := m.CompleteCheckout(ctx, chk.ID, compReq)
	if err != nil || done.Order == nil {
		t.Fatalf("CompleteCheckout = (%+v, %v)", done, err)
	}
	if g, found := done.Buyer.Consent.IsGranted(schema.ConsentPurposeAnalytics); !found || !g {
		t.Fatalf("expected analytics consent applied at CompleteCheckout, got (%v, %v)", g, found)
	}
	if len(done.Order.Policies) == 0 || done.Order.Attribution["utm_source"] != "agent" {
		t.Fatalf("order did not inherit policies/attribution: %+v", done.Order)
	}
}
