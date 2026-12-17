package ucp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
	"github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func loadVectorFile(t *testing.T, name string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", name))
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", name, err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("Unmarshal(%s): %v", name, err)
	}
}

type rfc9421RequestVector struct {
	Name                   string            `json:"name"`
	CreatedUnix            int64             `json:"created_unix"`
	Method                 string            `json:"method"`
	URL                    string            `json:"url"`
	Host                   string            `json:"host"`
	Headers                map[string]string `json:"headers"`
	Body                   string            `json:"body"`
	ExpectedContentDigest  string            `json:"expected_content_digest"`
	ExpectedSignatureInput string            `json:"expected_signature_input"`
	ExpectedSignature      string            `json:"expected_signature"`
	ExpectedSignatureBase  string            `json:"expected_signature_base"`
	RequiredComponents     []string          `json:"required_components"`
}

type rfc9421VectorsDoc struct {
	SpecVersion          string               `json:"spec_version"`
	AgentJWK             discovery.SigningKey `json:"agent_jwk"`
	MerchantJWK          discovery.SigningKey `json:"merchant_jwk"`
	ContentDigestVectors []struct {
		Name                  string `json:"name"`
		Body                  string `json:"body"`
		ExpectedContentDigest string `json:"expected_content_digest"`
	} `json:"content_digest_vectors"`
	UCPAgentVectors []struct {
		Name                  string `json:"name"`
		Header                string `json:"header"`
		AllowInsecureLoopback bool   `json:"allow_insecure_loopback"`
		ExpectedProfile       string `json:"expected_profile"`
		ExpectedVersion       string `json:"expected_version"`
		ExtraMemberKey        string `json:"extra_member_key"`
		ExtraMemberValue      string `json:"extra_member_value"`
		ExpectError           bool   `json:"expect_error"`
	} `json:"ucp_agent_vectors"`
	HTTPRequestVector rfc9421RequestVector `json:"http_request_vector"`
	WebhookVector     rfc9421RequestVector `json:"webhook_vector"`
}

func TestGoldenRFC9421Vectors(t *testing.T) {
	t.Parallel()

	var doc rfc9421VectorsDoc
	loadVectorFile(t, "rfc9421_vectors.json", &doc)

	if doc.SpecVersion != ucp.SpecVersion {
		t.Fatalf("spec_version = %q, want %q", doc.SpecVersion, ucp.SpecVersion)
	}

	agentPub, err := signing.JWKToECDSAPublicKey(doc.AgentJWK)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey(agent): %v", err)
	}
	merchPub, err := signing.JWKToECDSAPublicKey(doc.MerchantJWK)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey(merchant): %v", err)
	}

	for _, cd := range doc.ContentDigestVectors {
		got := signing.ComputeContentDigest([]byte(cd.Body))
		if got != cd.ExpectedContentDigest {
			t.Fatalf("%s: ComputeContentDigest = %q, want %q", cd.Name, got, cd.ExpectedContentDigest)
		}
		if err := signing.VerifyContentDigest(cd.ExpectedContentDigest, []byte(cd.Body)); err != nil {
			t.Fatalf("%s: VerifyContentDigest: %v", cd.Name, err)
		}
		if err := signing.VerifyContentDigest(cd.ExpectedContentDigest, []byte(cd.Body+"tampered")); err == nil {
			t.Fatalf("%s: VerifyContentDigest accepted tampered body", cd.Name)
		}
	}

	for _, ua := range doc.UCPAgentVectors {
		parsed, err := signing.ParseUCPAgentWithOptions(ua.Header, ua.AllowInsecureLoopback)
		if ua.ExpectError {
			if err == nil {
				t.Fatalf("%s: expected error for %q", ua.Name, ua.Header)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: ParseUCPAgentWithOptions(%q): %v", ua.Name, ua.Header, err)
		}
		if parsed.Profile != ua.ExpectedProfile || parsed.Version != ua.ExpectedVersion {
			t.Fatalf("%s: parsed = (%q, %q), want (%q, %q)", ua.Name, parsed.Profile, parsed.Version, ua.ExpectedProfile, ua.ExpectedVersion)
		}
		if ua.ExtraMemberKey != "" {
			if mem, ok := parsed.Members[ua.ExtraMemberKey]; !ok || mem.Item.Str != ua.ExtraMemberValue {
				t.Fatalf("%s: extra member %q = %+v, want %q", ua.Name, ua.ExtraMemberKey, mem, ua.ExtraMemberValue)
			}
		}
	}

	verifyReqVector := func(vec rfc9421RequestVector, keyID string, pub *signing.VerifyOptions) {
		t.Helper()
		req := httptest.NewRequest(vec.Method, vec.URL, strings.NewReader(vec.Body))
		req.Host = vec.Host
		for k, v := range vec.Headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Digest", vec.ExpectedContentDigest)
		req.Header.Set("Signature-Input", vec.ExpectedSignatureInput)
		req.Header.Set("Signature", vec.ExpectedSignature)

		if gotBase := rebuildVectorSignatureBase(req, vec.RequiredComponents, vec.ExpectedSignatureInput); gotBase != vec.ExpectedSignatureBase {
			t.Fatalf("%s: signature base mismatch:\ngot:\n%s\nwant:\n%s", vec.Name, gotBase, vec.ExpectedSignatureBase)
		}

		res, err := signing.VerifyRequest(req, *pub)
		if err != nil {
			t.Fatalf("%s: VerifyRequest: %v", vec.Name, err)
		}
		if res.KeyID != keyID || res.Algorithm != signing.AlgECDSAP256SHA256 {
			t.Fatalf("%s: unexpected VerifyResult: %+v", vec.Name, res)
		}

		// Tampering body must fail verification.
		tampered := httptest.NewRequest(vec.Method, vec.URL, strings.NewReader(vec.Body+" "))
		tampered.Host = vec.Host
		tampered.Header = req.Header.Clone()
		if _, err := signing.VerifyRequest(tampered, *pub); err == nil {
			t.Fatalf("%s: VerifyRequest accepted tampered body", vec.Name)
		}
	}

	verifyReqVector(doc.HTTPRequestVector, doc.AgentJWK.Kid, &signing.VerifyOptions{
		Resolver:             signing.StaticKeyResolver(doc.AgentJWK.Kid, agentPub),
		Clock:                func() time.Time { return time.Unix(doc.HTTPRequestVector.CreatedUnix+30, 0).UTC() },
		RequiredComponents:   doc.HTTPRequestVector.RequiredComponents,
		RequireContentDigest: true,
	})
	verifyReqVector(doc.WebhookVector, doc.MerchantJWK.Kid, &signing.VerifyOptions{
		Resolver:             signing.StaticKeyResolver(doc.MerchantJWK.Kid, merchPub),
		Clock:                func() time.Time { return time.Unix(doc.WebhookVector.CreatedUnix+30, 0).UTC() },
		RequiredComponents:   doc.WebhookVector.RequiredComponents,
		RequireContentDigest: true,
	})
}

func rebuildVectorSignatureBase(req *http.Request, comps []string, sigInputHeader string) string {
	_, params, _ := strings.Cut(sigInputHeader, "=")
	var b strings.Builder
	for _, c := range comps {
		var val string
		switch c {
		case "@method":
			val = req.Method
		case "@authority":
			val = strings.ToLower(req.Host)
		case "@path":
			val = req.URL.Path
		default:
			val = req.Header.Get(c)
		}
		b.WriteString(`"` + c + `": ` + val + "\n")
	}
	b.WriteString(`"@signature-params": ` + params)
	return b.String()
}

type ucpCheckoutVectorsDoc struct {
	SpecVersion        string               `json:"spec_version"`
	MerchantJWK        discovery.SigningKey `json:"merchant_jwk"`
	DiscoveryProfile   json.RawMessage      `json:"discovery_profile"`
	CatalogItem        json.RawMessage      `json:"catalog_item"`
	Cart               json.RawMessage      `json:"cart"`
	CheckoutWithAP2    json.RawMessage      `json:"checkout_with_ap2"`
	CheckoutJCSDigest  string               `json:"checkout_jcs_digest"`
	DiscountExtension  json.RawMessage      `json:"discount_extension"`
	LoyaltyExtension   json.RawMessage      `json:"loyalty_extension"`
	RecoverableDecline json.RawMessage      `json:"recoverable_decline"`
}

func TestGoldenUCPCheckoutVectors(t *testing.T) {
	t.Parallel()

	var doc ucpCheckoutVectorsDoc
	loadVectorFile(t, "ucp_checkout_vectors.json", &doc)

	reg := spec.DefaultRegistry()
	if !slices.Contains(ucp.SupportedSpecVersions(), doc.SpecVersion) {
		t.Fatalf("SupportedSpecVersions() = %v missing %q", ucp.SupportedSpecVersions(), doc.SpecVersion)
	}

	checks := []struct {
		schemaRef string
		raw       json.RawMessage
	}{
		{"profile", doc.DiscoveryProfile},
		{"catalog", doc.CatalogItem},
		{"cart", doc.Cart},
		{"checkout", doc.CheckoutWithAP2},
		{"discount", doc.DiscountExtension},
		{"loyalty", doc.LoyaltyExtension},
		{"error", doc.RecoverableDecline},
	}
	for _, c := range checks {
		if err := reg.ValidateWirePayload(doc.SpecVersion, c.schemaRef, c.raw); err != nil {
			t.Fatalf("ValidateWirePayload(%s): %v", c.schemaRef, err)
		}
	}

	var prof discovery.Profile
	if err := json.Unmarshal(doc.DiscoveryProfile, &prof); err != nil {
		t.Fatalf("Unmarshal(discovery_profile): %v", err)
	}
	if err := discovery.VerifyProfileAuthorities(&prof); err != nil {
		t.Fatalf("VerifyProfileAuthorities: %v", err)
	}

	var item schema.CatalogItem
	if err := json.Unmarshal(doc.CatalogItem, &item); err != nil || item.Validate() != nil {
		t.Fatalf("CatalogItem decode/validate: %v / %v", err, item.Validate())
	}
	var cart schema.Cart
	if err := json.Unmarshal(doc.Cart, &cart); err != nil || cart.Validate() != nil {
		t.Fatalf("Cart decode/validate: %v / %v", err, cart.Validate())
	}
	var chk schema.Checkout
	if err := json.Unmarshal(doc.CheckoutWithAP2, &chk); err != nil || chk.Validate() != nil {
		t.Fatalf("Checkout decode/validate: %v / %v", err, chk.Validate())
	}

	merchPub, err := signing.JWKToECDSAPublicKey(doc.MerchantJWK)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchPub, doc.CheckoutWithAP2, ap2bridge.WithProfile(&prof)); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw: %v", err)
	}
	gotDigest, err := ap2bridge.CheckoutDigest(doc.CheckoutWithAP2)
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	if gotDigest != doc.CheckoutJCSDigest {
		t.Fatalf("CheckoutDigest = %q, want %q", gotDigest, doc.CheckoutJCSDigest)
	}

	// Verify recoverable decline PII scrubbing (including Luhn-valid PAN redaction).
	recErr, ok, err := transport.TryDecodeRecoverableError(doc.RecoverableDecline)
	if err != nil || !ok || recErr == nil {
		t.Fatalf("TryDecodeRecoverableError = (%+v, %v, %v)", recErr, ok, err)
	}
	for _, pii := range []string{"4111-1111-1111-1111", "alice@example.com", "555-867-5309"} {
		if strings.Contains(recErr.Error(), pii) || strings.Contains(recErr.Message, pii) {
			t.Fatalf("recoverable decline leaked %q: %s", pii, recErr.Error())
		}
	}

	// Forward checkout vector through proxy.NewRESTProxyHandler and verify custom keys + ap2 survive intact.
	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(doc.CheckoutWithAP2)),
		}, nil
	})
	restProxy, err := proxy.NewRESTProxyHandler(
		"https://merchant.example",
		proxy.WithRoundTripper(rt),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(&prof),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return &prof, nil
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}
	proxyReq := httptest.NewRequest(http.MethodGet, "/checkout-sessions/chk_vec_1", nil)
	proxyReq.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`)
	proxyRec := httptest.NewRecorder()
	restProxy.ServeHTTP(proxyRec, proxyReq)
	if proxyRec.Code != http.StatusOK {
		t.Fatalf("proxy GET status = %d, body = %s", proxyRec.Code, proxyRec.Body.String())
	}
	if !bytes.Contains(proxyRec.Body.Bytes(), []byte(`"com.vendor.note"`)) {
		t.Fatalf("proxy dropped custom vendor extension key: %s", proxyRec.Body.String())
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(merchPub, proxyRec.Body.Bytes()); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw after proxy: %v", err)
	}
}

type mcpToolVectorsDoc struct {
	ProtocolVersion          string          `json:"protocol_version"`
	InitializeRequest        mcp.RPCRequest  `json:"initialize_request"`
	InitializeResponse       mcp.RPCResponse `json:"initialize_response"`
	ToolsListRequest         mcp.RPCRequest  `json:"tools_list_request"`
	ToolsListResponse        mcp.RPCResponse `json:"tools_list_response"`
	PartialToolsListResponse mcp.RPCResponse `json:"partial_tools_list_response"`
	ToolsCallRequest         mcp.RPCRequest  `json:"tools_call_request"`
	ToolsCallResponse        mcp.RPCResponse `json:"tools_call_response"`
	ToolsCallDeclineResponse mcp.RPCResponse `json:"tools_call_decline_response"`
}

type traceExtractSpy struct {
	telemetry.NopHook
	extractedMeta map[string]any
}

func (s *traceExtractSpy) ExtractHTTP(ctx context.Context, _ http.Header) context.Context {
	return ctx
}

func (s *traceExtractSpy) InjectHTTP(_ context.Context, _ http.Header) {}

func (s *traceExtractSpy) ExtractMeta(ctx context.Context, meta map[string]any) context.Context {
	s.extractedMeta = meta
	return ctx
}

func (s *traceExtractSpy) InjectMeta(_ context.Context, _ map[string]any) {}

func TestGoldenMCPToolVectors(t *testing.T) {
	t.Parallel()

	var doc mcpToolVectorsDoc
	loadVectorFile(t, "mcp_tool_vectors.json", &doc)

	if doc.ProtocolVersion != mcp.ProtocolVersion {
		t.Fatalf("protocol_version = %q, want %q", doc.ProtocolVersion, mcp.ProtocolVersion)
	}

	var initRes mcp.InitializeResult
	if err := json.Unmarshal(doc.InitializeResponse.Result, &initRes); err != nil {
		t.Fatalf("Unmarshal(initialize_response): %v", err)
	}
	if initRes.ProtocolVersion != mcp.ProtocolVersion || initRes.ServerInfo.Version != mcp.SDKImplementationVersion {
		t.Fatalf("unexpected InitializeResult: %+v", initRes)
	}

	var fullList struct {
		Tools []mcp.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(doc.ToolsListResponse.Result, &fullList); err != nil {
		t.Fatalf("Unmarshal(tools_list_response): %v", err)
	}
	wantFullTools := mcp.ToolDefinitions()
	if len(fullList.Tools) != len(wantFullTools) {
		t.Fatalf("tools_list_response count = %d, want %d", len(fullList.Tools), len(wantFullTools))
	}
	for i, want := range wantFullTools {
		got := fullList.Tools[i]
		if got.Name != want.Name || got.Description != want.Description {
			t.Fatalf("tools_list_response[%d] = (%q, %q), want (%q, %q)", i, got.Name, got.Description, want.Name, want.Description)
		}
		assertEqualJSON(t, "tools_list_response["+want.Name+"].inputSchema", got.InputSchema, want.InputSchema)
	}

	var partialList struct {
		Tools []mcp.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(doc.PartialToolsListResponse.Result, &partialList); err != nil {
		t.Fatalf("Unmarshal(partial_tools_list_response): %v", err)
	}
	wantPartialTools := mcp.ToolDefinitionsForOperations(map[string]bool{
		mcp.ToolCreateCheckout:   true,
		mcp.ToolGetCheckout:      true,
		mcp.ToolUpdateCheckout:   true,
		mcp.ToolCompleteCheckout: true,
		mcp.ToolCancelCheckout:   true,
	}, true)
	if len(partialList.Tools) != len(wantPartialTools) {
		t.Fatalf("partial_tools_list_response count = %d, want %d", len(partialList.Tools), len(wantPartialTools))
	}
	for i, want := range wantPartialTools {
		got := partialList.Tools[i]
		if got.Name != want.Name || got.Description != want.Description {
			t.Fatalf("partial_tools_list_response[%d] = (%q, %q), want (%q, %q)", i, got.Name, got.Description, want.Name, want.Description)
		}
		assertEqualJSON(t, "partial_tools_list_response["+want.Name+"].inputSchema", got.InputSchema, want.InputSchema)
	}

	// Verify params._meta W3C traceparent/tracestate carrier extraction (no legacy _meta.ucp)
	// and canonical params.arguments.meta extraction/stripping.
	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      map[string]any  `json:"_meta"`
	}
	if err := json.Unmarshal(doc.ToolsCallRequest.Params, &callParams); err != nil {
		t.Fatalf("Unmarshal(tools_call_request.params): %v", err)
	}
	if callParams.Name != mcp.ToolCreateCheckout {
		t.Fatalf("tools_call_request name = %q, want %q", callParams.Name, mcp.ToolCreateCheckout)
	}
	if _, hasLegacyUCP := callParams.Meta["ucp"]; hasLegacyUCP {
		t.Fatalf("tools_call_request params._meta must not contain legacy ucp key: %+v", callParams.Meta)
	}
	strippedArgs, argsMeta, err := mcp.ExtractArgumentsMeta(callParams.Arguments)
	if err != nil {
		t.Fatalf("ExtractArgumentsMeta(tools_call_request): %v", err)
	}
	if argsMeta == nil || argsMeta.UCPAgent == nil || argsMeta.UCPAgent.Profile != "https://agent.example/.well-known/ucp" || argsMeta.IdempotencyKey != "idem-vec-1" {
		t.Fatalf("unexpected extracted arguments.meta: %+v", argsMeta)
	}
	if bytes.Contains(strippedArgs, []byte(`"meta"`)) {
		t.Fatalf("stripped arguments still contain meta: %s", strippedArgs)
	}
	spy := &traceExtractSpy{}
	_ = telemetry.ExtractMeta(t.Context(), spy, callParams.Meta)
	if gotTP, _ := spy.extractedMeta[mcp.MetaTraceparentKey].(string); gotTP == "" {
		t.Fatalf("expected traceparent in extracted _meta, got %+v", spy.extractedMeta)
	}
	if gotTS, _ := spy.extractedMeta[mcp.MetaTracestateKey].(string); gotTS == "" {
		t.Fatalf("expected tracestate in extracted _meta, got %+v", spy.extractedMeta)
	}

	// Verify MCP proxy handles the golden tools/call request and response envelopes.
	var checkoutDoc ucpCheckoutVectorsDoc
	loadVectorFile(t, "ucp_checkout_vectors.json", &checkoutDoc)
	var prof discovery.Profile
	_ = json.Unmarshal(checkoutDoc.DiscoveryProfile, &prof)

	rawReqBytes, err := json.Marshal(doc.ToolsCallRequest)
	if err != nil {
		t.Fatalf("Marshal(tools_call_request): %v", err)
	}
	rawRespBytes, err := json.Marshal(doc.ToolsCallResponse)
	if err != nil {
		t.Fatalf("Marshal(tools_call_response): %v", err)
	}

	mcpProxy, err := proxy.NewMCPProxyHandler(
		"https://merchant.example/mcp",
		proxy.WithRoundTripper(roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(rawRespBytes)),
			}, nil
		})),
		proxy.WithRequireSignatures(false),
		proxy.WithRequireMCPSession(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(&prof),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return &prof, nil
			}),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	httpReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(rawReqBytes))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`)
	httpRec := httptest.NewRecorder()
	mcpProxy.ServeHTTP(httpRec, httpReq)
	if httpRec.Code != http.StatusOK {
		t.Fatalf("MCP proxy status = %d, body = %s", httpRec.Code, httpRec.Body.String())
	}

	var gotRPC mcp.RPCResponse
	if err := json.Unmarshal(httpRec.Body.Bytes(), &gotRPC); err != nil {
		t.Fatalf("Unmarshal(proxy MCP response): %v", err)
	}
	if gotRPC.Error != nil {
		t.Fatalf("unexpected MCP RPC error: %+v", gotRPC.Error)
	}
	if !bytes.Contains(gotRPC.Result, []byte(`"com.vendor.note"`)) {
		t.Fatalf("MCP proxy dropped custom vendor field: %s", gotRPC.Result)
	}

	// Verify recoverable decline MCP vector carries recoverable error payload.
	var declineCall struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(doc.ToolsCallDeclineResponse.Result, &declineCall); err != nil {
		t.Fatalf("Unmarshal(tools_call_decline_response): %v", err)
	}
	if rec, ok, err := transport.TryDecodeRecoverableError(declineCall.StructuredContent); err != nil || !ok || rec.Code != "payment_declined" {
		t.Fatalf("TryDecodeRecoverableError(MCP decline) = (%+v, %v, %v)", rec, ok, err)
	}
}

func assertEqualJSON(t *testing.T, label string, got, want json.RawMessage) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("%s: unmarshal got JSON: %v", label, err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("%s: unmarshal want JSON: %v", label, err)
	}
	gb, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("%s: marshal got JSON: %v", label, err)
	}
	wb, err := json.Marshal(w)
	if err != nil {
		t.Fatalf("%s: marshal want JSON: %v", label, err)
	}
	if !bytes.Equal(gb, wb) {
		t.Fatalf("%s mismatch:\ngot:  %s\nwant: %s", label, gb, wb)
	}
}

type ap2PaymentAuthVectorsDoc struct {
	SpecVersion        string          `json:"spec_version"`
	UpstreamAP2Commit  string          `json:"upstream_ap2_commit"`
	DiscoveryProfile   json.RawMessage `json:"discovery_profile"`
	PaymentAuthResps   []struct {
		Name       string          `json:"name"`
		Version    string          `json:"version"`
		Extensions []string        `json:"extensions"`
		Payload    json.RawMessage `json:"payload"`
	} `json:"payment_auth_responses"`
	DirectionalRejections []struct {
		Name       string          `json:"name"`
		Version    string          `json:"version"`
		Op         string          `json:"op"`
		Extensions []string        `json:"extensions"`
		Payload    json.RawMessage `json:"payload"`
	} `json:"directional_rejections"`
	EmbeddedActionFrames struct {
		ActionReadyRequest       string `json:"action_ready_request"`
		ActionReadyResponse      string `json:"action_ready_response"`
		ActionDoneRequest        string `json:"action_done_request"`
		ActionDoneResponse       string `json:"action_done_response"`
		ActionErrorFailedRequest string `json:"action_error_failed_request"`
		ActionErrorCustomRequest string `json:"action_error_custom_request"`
	} `json:"embedded_action_frames"`
}

func TestConformanceVectors(t *testing.T) {
	t.Parallel()

	var doc ap2PaymentAuthVectorsDoc
	loadVectorFile(t, "ap2_payment_auth_vectors.json", &doc)

	if doc.SpecVersion != ucp.SpecVersion {
		t.Fatalf("spec_version = %q, want %q", doc.SpecVersion, ucp.SpecVersion)
	}
	if doc.UpstreamAP2Commit == "" {
		t.Fatal("upstream_ap2_commit must be documented")
	}

	reg := spec.NewRegistry(spec.WithIncludeDraft(true))

	t.Run("discovery_profile_vp_formats_supported", func(t *testing.T) {
		t.Parallel()
		if err := reg.ValidateWirePayload(spec.BuiltinVersion20260825, "profile.schema.json", doc.DiscoveryProfile); err != nil {
			t.Fatalf("ValidateWirePayload(profile): %v", err)
		}
		var prof discovery.Profile
		if err := json.Unmarshal(doc.DiscoveryProfile, &prof); err != nil {
			t.Fatalf("Unmarshal(profile): %v", err)
		}
		entries := prof.UCP.Capabilities[schema.AP2MandateExtensionID]
		if len(entries) == 0 || !bytes.Contains(entries[0].Config, []byte(`"vp_formats_supported"`)) || !bytes.Contains(entries[0].Config, []byte(`"dc+sd-jwt"`)) {
			t.Fatalf("expected dev.ucp.common.payment.ap2_mandate to advertise vp_formats_supported dc+sd-jwt: %+v", entries)
		}
	})

	t.Run("payment_auth_responses_and_directional_rejections", func(t *testing.T) {
		t.Parallel()
		for _, tc := range doc.PaymentAuthResps {
			if err := reg.ValidateSessionOperationResponse(tc.Version, "complete_checkout", tc.Extensions, tc.Payload); err != nil {
				t.Fatalf("ValidateSessionOperationResponse(%s): %v", tc.Name, err)
			}
			var chk schema.Checkout
			if err := json.Unmarshal(tc.Payload, &chk); err != nil {
				t.Fatalf("Unmarshal(%s): %v", tc.Name, err)
			}
			if len(chk.Actions) == 0 {
				t.Fatalf("%s expected populated Actions map", tc.Name)
			}
		}
		for _, tc := range doc.DirectionalRejections {
			if err := reg.ValidateSessionOperationRequest(tc.Version, tc.Op, tc.Extensions, tc.Payload); err == nil {
				t.Fatalf("expected directional rejection for %s (%s %s), got nil", tc.Name, tc.Version, tc.Op)
			}
		}
	})

	t.Run("ap2_seven_normative_error_codes", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			code       string
			err        error
			wantStatus int
		}{
			{ap2bridge.CodeMandateRequired, ap2bridge.ErrMandateRequired, http.StatusBadRequest},
			{ap2bridge.CodeAgentMissingKey, negotiate.ErrAgentMissingKey, http.StatusUnauthorized},
			{ap2bridge.CodeMandateInvalidSignature, vdc.ErrSignatureInvalid, http.StatusUnauthorized},
			{ap2bridge.CodeMandateExpired, vdc.ErrExpired, http.StatusUnauthorized},
			{ap2bridge.CodeMandateScopeMismatch, ap2bridge.ErrMandateScopeMismatch, http.StatusUnprocessableEntity},
			{ap2bridge.CodeMerchantAuthorizationInvalid, ap2bridge.ErrMerchantAuthorizationInvalid, http.StatusUnauthorized},
			{ap2bridge.CodeMerchantAuthorizationMissing, ap2bridge.ErrMerchantAuthorizationMissing, http.StatusBadRequest},
		}
		for _, tc := range cases {
			mapped := ap2bridge.MapVerificationError(tc.err)
			if gotStatus := transport.HTTPStatusForError(mapped); gotStatus != tc.wantStatus {
				t.Fatalf("%s HTTP status = %d, want %d", tc.code, gotStatus, tc.wantStatus)
			}
			var se *transport.StatusError
			if !errors.As(mapped, &se) || se.Code != tc.code {
				t.Fatalf("%s mapped StatusError = %+v, want code %q", tc.code, se, tc.code)
			}
		}
	})

	t.Run("ap2_nested_checkout_merchant_auth_and_rejection_receipt", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
		merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		// Sign merchant_authorization detached JWS over JCS excluding "ap2".
		checkoutObj := &schema.Checkout{
			ID:       "chk_ap2_conformance_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_1", Title: "Coffee Beans", Price: 2500},
				Quantity: 1,
				Totals:   []schema.Total{{Type: "total", Amount: 2500}},
			}},
			Totals: []schema.Total{{Type: "total", Amount: 2500}},
		}
		_, err = ap2bridge.SignCheckout(merchPriv, checkoutObj, ap2bridge.WithKeyID("merch-1"))
		if err != nil {
			t.Fatalf("SignCheckout: %v", err)
		}
		if _, err := ap2bridge.VerifyMerchantAuthorization(&merchPriv.PublicKey, checkoutObj); err != nil {
			t.Fatalf("VerifyMerchantAuthorization: %v", err)
		}

		// Prepare signed Checkout response including merchant_authorization to embed in CheckoutJWT.
		nestedMap := map[string]any{}
		_ = json.Unmarshal(checkoutObj.WireJSON(), &nestedMap)
		chkJWT, chkHash, err := vdc.SignCheckoutJWT(merchPriv, nestedMap, vdc.CheckoutJWTConfig{KeyID: "merch-1"})
		if err != nil {
			t.Fatalf("SignCheckoutJWT: %v", err)
		}
		closedChk, err := mandate.NewCheckoutMandateBuilder().
			CheckoutJWT(chkJWT).
			CheckoutHash(chkHash).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatal(err)
		}
		chkToken, err := vdc.IssueDirectCheckoutMandate(userPriv, closedChk, vdc.MandateIssueOptions{KeyID: "user-1"})
		if err != nil {
			t.Fatal(err)
		}
		closedPay, err := mandate.NewPaymentMandateBuilder().
			TransactionID(chkHash).
			Payee(mandate.Merchant{ID: "merch_1", Name: "Vector Store"}).
			PaymentAmount(mandate.Amount{Currency: "USD", Amount: 2500}).
			PaymentInstrument(mandate.PaymentInstrument{ID: "pm_card_4242", Type: "card"}).
			IssuedAt(now.Unix()).
			ExpiresAt(now.Add(15 * time.Minute).Unix()).
			Build()
		if err != nil {
			t.Fatal(err)
		}
		payToken, err := vdc.IssueDirectPaymentMandate(userPriv, closedPay, vdc.MandateIssueOptions{KeyID: "user-1"})
		if err != nil {
			t.Fatal(err)
		}

		// Validate complete_checkout request and response payloads against session schema.
		reqJSON, err := json.Marshal(map[string]any{
			"payment_data": map[string]any{
				"handler_id": "card",
				"type":       "card",
				"token":      "tok_composite",
				"credential": map[string]any{"type": "token", "token": payToken},
			},
			"ap2": map[string]any{"checkout_mandate": chkToken},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.ValidateSessionOperationRequest(spec.BuiltinVersion20260825, "complete_checkout", []string{schema.AP2MandateExtensionID}, reqJSON); err != nil {
			t.Fatalf("ValidateSessionOperationRequest(complete_checkout ap2): %v", err)
		}

		completedCheckout := *checkoutObj
		completedCheckout.Status = "completed"
		completedCheckout.Order = &schema.Order{
			ID:           "ord_vec_1",
			CheckoutID:   checkoutObj.ID,
			Status:       "confirmed",
			Currency:     "USD",
			PermalinkURL: "https://merchant.example/orders/ord_vec_1",
			LineItems:    schema.OrderLineItemsFromCheckout(checkoutObj.LineItems),
			Totals:       checkoutObj.Totals,
		}
		if _, err := ap2bridge.SignCheckout(merchPriv, &completedCheckout, ap2bridge.WithKeyID("merch-1")); err != nil {
			t.Fatal(err)
		}
		if err := reg.ValidateSessionOperationResponse(spec.BuiltinVersion20260825, "complete_checkout", []string{schema.AP2MandateExtensionID}, completedCheckout.WireJSON()); err != nil {
			t.Fatalf("ValidateSessionOperationResponse(complete_checkout ap2): %v", err)
		}

		// Rejection CheckoutReceipt signed & verified over the closed checkout mandate.
		rejJWT, err := receipt.IssueCheckoutRejectionReceipt(merchPriv, "https://merchant.example", receipt.ErrCodeUnresolvedConstraint, "budget exceeded", chkToken, receipt.WithKeyID("merch-1"), receipt.WithIssuedAt(now.Unix()))
		if err != nil {
			t.Fatal(err)
		}
		closedJWT, err := vdc.ClosedMandateJWT(chkToken)
		if err != nil {
			t.Fatal(err)
		}
		chkRef := vdc.DigestToken(closedJWT)
		rejParsed, err := receipt.VerifyCheckoutReceipt(&merchPriv.PublicKey, rejJWT, chkRef)
		if err != nil || rejParsed.Status != receipt.StatusError || rejParsed.Error != receipt.ErrCodeUnresolvedConstraint {
			t.Fatalf("VerifyCheckoutReceipt(rejection) = (%+v, %v)", rejParsed, err)
		}
		_ = procPriv
	})

	t.Run("complete_in_progress_409_freeze_and_embedded_action_frames", func(t *testing.T) {
		t.Parallel()
		srv, err := ucpcheck.NewServer(
			ucpcheck.WithBaseURL("https://merchant.example"),
			ucpcheck.WithRequireSignatures(false),
			ucpcheck.WithRequireUCPAgent(false),
		)
		if err != nil {
			t.Fatalf("ucpcheck.NewServer: %v", err)
		}
		merch := srv.Merchant()
		created, err := merch.CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
			Currency: "USD",
			LineItems: []schema.LineItemInput{{
				Item:     schema.ItemRefInput{ID: "sku_espresso"},
				Quantity: 1,
			}},
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		progressed, err := merch.CompleteCheckout(t.Context(), created.ID, &schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				HandlerID: "card",
				Type:      "card",
				ID:        "pm_card_4242",
				Token:     ucpcheck.Token3DSChallenge,
			},
		})
		if err != nil {
			t.Fatalf("CompleteCheckout(3DS): %v", err)
		}
		if progressed.Status != "complete_in_progress" {
			t.Fatalf("status = %q, want complete_in_progress", progressed.Status)
		}
		if _, err := merch.UpdateCheckout(t.Context(), created.ID, &schema.UpdateCheckoutRequest{}); transport.HTTPStatusForError(err) != http.StatusConflict {
			t.Fatalf("UpdateCheckout while complete_in_progress status = %d, want 409 (err=%v)", transport.HTTPStatusForError(err), err)
		}

		// Embedded Action JSON-RPC 2.0 frame handshake + open-set error handling.
		session, err := embedded.NewActionHostSession(embedded.ActionHostConfig{
			ActionID:  "act_3ds_1",
			ActionURL: "https://acs.merchant.example/3ds/challenge",
			FrameID:   "frame-3ds-1",
		})
		if err != nil {
			t.Fatalf("NewActionHostSession: %v", err)
		}
		readyResp, accepted, err := session.HandleFrame("frame-3ds-1", "https://acs.merchant.example", []byte(doc.EmbeddedActionFrames.ActionReadyRequest))
		if err != nil || !accepted {
			t.Fatalf("action.ready failed: accepted=%v err=%v", accepted, err)
		}
		assertEqualJSON(t, "action.ready.response", readyResp, json.RawMessage(doc.EmbeddedActionFrames.ActionReadyResponse))

		doneResp, accepted, err := session.HandleFrame("frame-3ds-1", "https://acs.merchant.example", []byte(doc.EmbeddedActionFrames.ActionDoneRequest))
		if err != nil || !accepted {
			t.Fatalf("action.done failed: accepted=%v err=%v", accepted, err)
		}
		assertEqualJSON(t, "action.done.response", doneResp, json.RawMessage(doc.EmbeddedActionFrames.ActionDoneResponse))
		if session.State() != embedded.ActionStateReconcilingDone {
			t.Fatalf("state after action.done = %q, want %q", session.State(), embedded.ActionStateReconcilingDone)
		}

		// Verify open-set custom action.error frame transitions cleanly into reconciling_error.
		errSession, err := embedded.NewActionHostSession(embedded.ActionHostConfig{
			ActionID:  "act_3ds_1",
			ActionURL: "https://acs.merchant.example/3ds/challenge",
			FrameID:   "frame-3ds-2",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := errSession.HandleFrame("frame-3ds-2", "https://acs.merchant.example", []byte(doc.EmbeddedActionFrames.ActionReadyRequest)); err != nil {
			t.Fatal(err)
		}
		if _, accepted, err := errSession.HandleFrame("frame-3ds-2", "https://acs.merchant.example", []byte(doc.EmbeddedActionFrames.ActionErrorCustomRequest)); err != nil || !accepted {
			t.Fatalf("custom action.error failed: accepted=%v err=%v", accepted, err)
		}
		if lastErr, ok := errSession.LastError(); !ok || lastErr.Code != "issuer_acs_custom_99" {
			t.Fatalf("LastError = (%+v, %v), want code issuer_acs_custom_99", lastErr, ok)
		}
	})
}
