package examples_test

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
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/examples/agent"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestEndToEndAutonomousCheckoutRESTAndMCP(t *testing.T) {
	t.Parallel()

	results := make(map[transport.TransportKind]*agent.CheckoutResult, 2)
	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		t.Run(string(kind), func(t *testing.T) {
			results[kind] = runE2EForTransport(t, kind)
		})
	}

	restRes := results[transport.TransportREST]
	mcpRes := results[transport.TransportMCP]
	if restRes == nil || mcpRes == nil {
		t.Fatal("missing REST or MCP result for parity check")
	}
	if restRes.CompletedCheckout.ID == "" || mcpRes.CompletedCheckout.ID == "" {
		t.Fatal("missing completed checkout id")
	}
	if totalByType(restRes.CompletedCheckout.Totals, "total") != totalByType(mcpRes.CompletedCheckout.Totals, "total") {
		t.Fatalf("REST/MCP checkout total mismatch: %+v vs %+v",
			restRes.CompletedCheckout.Totals, mcpRes.CompletedCheckout.Totals)
	}
	if restRes.CompletedCheckout.Loyalty.PointsEarned != mcpRes.CompletedCheckout.Loyalty.PointsEarned {
		t.Fatalf("REST/MCP loyalty points earned mismatch: %d vs %d",
			restRes.CompletedCheckout.Loyalty.PointsEarned, mcpRes.CompletedCheckout.Loyalty.PointsEarned)
	}
}

func runE2EForTransport(t *testing.T, kind transport.TransportKind) *agent.CheckoutResult {
	t.Helper()

	const (
		merchantURL = "https://merchant.example"
		agentURL    = "https://agent.example"
	)

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(t.Context()) })

	ap2Obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
	)
	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	var merchantHandler http.Handler
	var agentHandler http.Handler
	testSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "merchant.example":
			merchantHandler.ServeHTTP(w, r)
		case "agent.example":
			agentHandler.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	httpClient := testSrv.Client()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}

	var discMu sync.Mutex
	discNow := time.Now().UTC().Add(-65 * time.Second)
	discClock := func() time.Time {
		discMu.Lock()
		defer discMu.Unlock()
		return discNow
	}

	runner, err := agent.NewRunner(
		agent.WithBaseURL(agentURL),
		agent.WithHTTPClient(httpClient),
		agent.WithUCPHook(ucpHook),
		agent.WithDiscoveryClock(discClock),
	)
	if err != nil {
		t.Fatalf("agent.NewRunner: %v", err)
	}
	agentHandler = runner

	mFetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(httpClient),
		discovery.WithTelemetryHook(ucpHook),
	)
	mSrv, err := merchant.NewServer(
		merchant.WithBaseURL(merchantURL),
		merchant.WithUserPublicKey(userJWK),
		merchant.WithAgentPublicKey(runner.AP2PublicJWK()),
		merchant.WithProfileFetcher(mFetcher),
		merchant.WithHTTPClient(httpClient),
		merchant.WithAP2Observer(ap2Obs),
		merchant.WithUCPHook(ucpHook),
		merchant.WithRequireSignatures(true),
	)
	if err != nil {
		t.Fatalf("merchant.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = mSrv.Close() })
	merchantHandler = mSrv

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:e2e-shopper",
		PayerID:            "usr_alice_01",
		MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
		AllowedMerchants:   []string{mSrv.MerchantID()},
		AllowedSKUs:        []string{"COF-ESP-001", "sku_espresso"},
		AllowedInstruments: []string{"tokenized_card", "card_visa_4242"},
		IssuedAt:           now.Unix(),
		NotBefore:          now.Unix(),
		ExpiresAt:          now.Add(1 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("DelegateOpenMandates: %v", err)
	}

	res, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
		MerchantURL:        merchantURL,
		MerchantID:         mSrv.MerchantID(),
		Transport:          kind,
		OpenCheckoutVDC:    delegated.OpenCheckoutVDC,
		OpenPaymentVDC:     delegated.OpenPaymentVDC,
		ProcessorPublicKey: mSrv.ProcessorPublicKey(),
		ItemID:             "sku_espresso",
		Quantity:           4,
		DiscountCodes:      []string{"SAVE10"},
		BeforeRevalidate: func() {
			discMu.Lock()
			discNow = time.Now().UTC()
			discMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("RunAutonomousCheckout(%s): %v", kind, err)
	}

	// Flush async order.created webhook delivery before inspecting acks, events, and spans.
	if err := mSrv.FlushWebhooks(t.Context()); err != nil {
		t.Fatalf("mSrv.FlushWebhooks: %v", err)
	}

	// 1. Verify discovery + ETag 304 caching hit count (cold + warm hit + 304 = 2 HTTP hits).
	if hits := mSrv.WellKnownHits(); hits != 2 {
		t.Fatalf("WellKnownHits = %d, want 2 (cold + 304 revalidation)", hits)
	}

	// 2. Verify capability, Discounts, Loyalty, and AP2 lock negotiation.
	if !res.NegotiatedSession.AP2Locked ||
		!res.NegotiatedSession.HasCapability(schema.DiscountExtensionID) ||
		!res.NegotiatedSession.HasCapability(schema.LoyaltyExtensionID) ||
		!res.NegotiatedSession.HasCapability(schema.CapabilityOrderID) {
		t.Fatalf("unexpected negotiated capabilities: %v", res.NegotiatedSession.ActiveNames())
	}

	// 3. Verify Cart + Discounts (SAVE10 = 740) + Loyalty (500 pts) = 6160 USD.
	if got := totalByType(res.SignedCheckout.Totals, "total"); got != 6160 {
		t.Fatalf("SignedCheckout total = %d, want 6160", got)
	}
	if res.SignedCheckout.Discounts == nil || len(res.SignedCheckout.Discounts.Applied) != 1 || res.SignedCheckout.Discounts.Applied[0].Amount != 740 {
		t.Fatalf("unexpected applied discounts: %+v", res.SignedCheckout.Discounts)
	}
	if res.SignedCheckout.Loyalty == nil || len(res.SignedCheckout.Loyalty.Redemptions) != 1 || res.SignedCheckout.Loyalty.Redemptions[0].Status != "applied" {
		t.Fatalf("unexpected loyalty state: %+v", res.SignedCheckout.Loyalty)
	}

	// 4. Verify MerchantAuthorization JWS and completed Order + Receipts.
	if res.MerchantAuth == nil || res.MerchantAuth.Header.Alg != "ES256" {
		t.Fatalf("unexpected MerchantAuth: %+v", res.MerchantAuth)
	}
	if res.CompletedCheckout.Status != "completed" || res.CompletedCheckout.Order == nil || res.CompletedCheckout.Order.Status != "confirmed" {
		t.Fatalf("unexpected CompletedCheckout: %+v", res.CompletedCheckout)
	}
	if res.CompletedCheckout.Loyalty.PointsEarned != 61 || res.CompletedCheckout.Loyalty.Account.PointsBalance != 4561 {
		t.Fatalf("unexpected loyalty points after completion: %+v", res.CompletedCheckout.Loyalty)
	}
	if res.VerifiedReceipts.Checkout.OrderID != res.CompletedCheckout.Order.ID ||
		totalByType(res.CompletedCheckout.Totals, "total") != 6160 ||
		res.VerifiedReceipts.Checkout.Status != receipt.StatusSuccess ||
		res.VerifiedReceipts.Payment.Status != receipt.StatusSuccess {
		t.Fatalf("unexpected VerifiedReceipts: %+v", res.VerifiedReceipts)
	}

	// 5. Verify signed order.created webhook delivery and acknowledgment.
	acks := mSrv.WebhookAcks()
	if len(acks) != 1 || acks[0].Status != "accepted" || acks[0].Duplicate {
		t.Fatalf("unexpected merchant WebhookAcks: %+v", acks)
	}
	whEvents := runner.ReceivedWebhooks()
	if len(whEvents) != 1 {
		t.Fatalf("received webhook count = %d, want 1", len(whEvents))
	}
	wh := whEvents[0]
	if wh.EventType != webhooks.EventOrderCreated ||
		wh.OrderID != res.CompletedCheckout.Order.ID ||
		wh.CheckoutID != res.CompletedCheckout.ID ||
		wh.Order == nil {
		t.Fatalf("unexpected webhook event: %+v", wh)
	}
	if _, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Order:                       wh.Order,
		MerchantPublicKey:           mSrv.MerchantPublicKey(),
		ProcessorPublicKey:          mSrv.ProcessorPublicKey(),
		ExpectedCheckoutMandateHash: res.ClosedCheckoutMandateHash,
		ExpectedPaymentMandateHash:  res.ClosedPaymentMandateHash,
	}); err != nil {
		t.Fatalf("verifying receipts attached to webhook order failed: %v", err)
	}

	// 6. Verify OpenTelemetry spans and metrics recorded via tracetest + ManualReader.
	assertTelemetryRecorded(t, kind, merchantURL, spanExporter.GetSpans(), metricReader)

	// 7. Verify RedemptionGuard rejects closed mandate replay even with a fresh Idempotency-Key.
	assertReplayRejected(t, kind, runner, res)

	return res
}

func TestEndToEndProxyFrontingMerchantRESTMCPAndSSE(t *testing.T) {
	t.Parallel()

	const (
		merchantURL = "https://merchant.example"
		proxyURL    = "https://proxy.example"
		agentURL    = "https://agent.example"
	)

	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		t.Run(string(kind), func(t *testing.T) {
			var merchantHandler http.Handler
			var proxyHandler http.Handler
			var agentHandler http.Handler
			testSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Host {
				case "merchant.example":
					merchantHandler.ServeHTTP(w, r)
				case "proxy.example":
					proxyHandler.ServeHTTP(w, r)
				case "agent.example":
					agentHandler.ServeHTTP(w, r)
				default:
					http.NotFound(w, r)
				}
			}))
			httpClient := testSrv.Client()

			userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(user): %v", err)
			}
			userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
			if err != nil {
				t.Fatalf("JWKFromPublicKey(user): %v", err)
			}

			runner, err := agent.NewRunner(
				agent.WithBaseURL(agentURL),
				agent.WithHTTPClient(httpClient),
			)
			if err != nil {
				t.Fatalf("agent.NewRunner: %v", err)
			}
			agentHandler = runner

			mFetcher := discovery.NewFetcher(discovery.WithHTTPClient(httpClient))
			mSrv, err := merchant.NewServer(
				merchant.WithBaseURL(merchantURL),
				merchant.WithUserPublicKey(userJWK),
				merchant.WithAgentPublicKey(runner.AP2PublicJWK()),
				merchant.WithProfileFetcher(mFetcher),
				merchant.WithHTTPClient(httpClient),
				merchant.WithRequireSignatures(false),
			)
			if err != nil {
				t.Fatalf("merchant.NewServer: %v", err)
			}
			t.Cleanup(func() { _ = mSrv.Close() })
			merchantHandler = wrapMerchantMCPWithOptionalSSE(mSrv)

			pFetcher := discovery.NewFetcher(discovery.WithHTTPClient(httpClient))
			ap2ProxyCfg := ap2bridge.CheckoutMiddlewareConfig{
				ExpectedMerchantID: mSrv.MerchantID(),
				ExpectedAudience:   mSrv.MerchantID(),
				TenantID:           mSrv.MerchantID(),
				ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
					return userJWK, runner.AP2PublicJWK(), nil
				},
			}
			restProxy, err := proxy.NewRESTProxyHandler(
				mSrv.RESTEndpoint(),
				proxy.WithBasePath("/ucp"),
				proxy.WithHTTPClient(httpClient),
				proxy.WithRequireSignatures(true),
				proxy.WithAP2Config(ap2ProxyCfg),
				proxy.WithWrapperOptions(
					transport.WithMerchantProfile(mSrv.Profile()),
					transport.WithMerchantURL(proxyURL),
					transport.WithProfileFetcher(pFetcher),
				),
			)
			if err != nil {
				t.Fatalf("NewRESTProxyHandler: %v", err)
			}
			mcpProxy, err := proxy.NewMCPProxyHandler(
				mSrv.MCPEndpoint(),
				proxy.WithHTTPClient(httpClient),
				proxy.WithRequireSignatures(true),
				proxy.WithRequireMCPSession(true),
				proxy.WithAP2Config(ap2ProxyCfg),
				proxy.WithWrapperOptions(
					transport.WithMerchantProfile(mSrv.Profile()),
					transport.WithMerchantURL(proxyURL),
					transport.WithProfileFetcher(pFetcher),
				),
			)
			if err != nil {
				t.Fatalf("NewMCPProxyHandler: %v", err)
			}

			proxyProf := mSrv.Profile()
			bindings := slices.Clone(proxyProf.UCP.Services[transport.DefaultShoppingService])
			for i := range bindings {
				switch bindings[i].Transport {
				case "rest":
					bindings[i].Endpoint = proxyURL + "/ucp"
				case "mcp":
					bindings[i].Endpoint = proxyURL + "/mcp"
				}
			}
			proxyProf.UCP.Services[transport.DefaultShoppingService] = bindings

			pMux := http.NewServeMux()
			pMux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "max-age=60")
				_ = json.NewEncoder(w).Encode(proxyProf)
			})
			pMux.Handle("/ucp/", restProxy)
			pMux.Handle("/mcp", mcpProxy)
			proxyHandler = pMux

			now := time.Now().UTC()
			delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
				Issuer:             "did:web:buyer.example",
				Subject:            "agent:proxy-e2e",
				PayerID:            "usr_alice_01",
				MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
				AllowedMerchants:   []string{mSrv.MerchantID()},
				AllowedSKUs:        []string{"COF-ESP-001", "sku_espresso"},
				AllowedInstruments: []string{"tokenized_card", "card_visa_4242"},
				IssuedAt:           now.Unix(),
				NotBefore:          now.Unix(),
				ExpiresAt:          now.Add(1 * time.Hour).Unix(),
			})
			if err != nil {
				t.Fatalf("DelegateOpenMandates: %v", err)
			}

			res, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
				MerchantURL:        proxyURL,
				MerchantID:         mSrv.MerchantID(),
				Transport:          kind,
				OpenCheckoutVDC:    delegated.OpenCheckoutVDC,
				OpenPaymentVDC:     delegated.OpenPaymentVDC,
				ProcessorPublicKey: mSrv.ProcessorPublicKey(),
			})
			if err != nil {
				t.Fatalf("RunAutonomousCheckout via proxy(%s): %v", kind, err)
			}
			if err := mSrv.FlushWebhooks(t.Context()); err != nil {
				t.Fatalf("mSrv.FlushWebhooks: %v", err)
			}
			if res.CompletedCheckout.Status != "completed" || totalByType(res.CompletedCheckout.Totals, "total") != 6160 || res.VerifiedReceipts.Checkout.Status != receipt.StatusSuccess {
				t.Fatalf("unexpected proxy checkout result: %+v", res.CompletedCheckout)
			}
			if len(mSrv.WebhookAcks()) != 1 || len(runner.ReceivedWebhooks()) != 1 {
				t.Fatalf("expected 1 webhook ack and 1 received webhook, got acks=%d events=%d",
					len(mSrv.WebhookAcks()), len(runner.ReceivedWebhooks()))
			}
		})
	}
}

func TestEndToEndProxyMCPSSEFrontingMerchant(t *testing.T) {
	t.Parallel()

	const (
		merchantURL = "https://merchant.example"
		proxyURL    = "https://proxy.example"
		agentURL    = "https://agent.example"
	)

	var merchantHandler http.Handler
	var proxyHandler http.Handler
	var agentHandler http.Handler
	testSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "merchant.example":
			merchantHandler.ServeHTTP(w, r)
		case "proxy.example":
			proxyHandler.ServeHTTP(w, r)
		case "agent.example":
			agentHandler.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	httpClient := testSrv.Client()

	agentHTTPPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent-http): %v", err)
	}
	runner, err := agent.NewRunner(
		agent.WithBaseURL(agentURL),
		agent.WithHTTPKey("agent-http-k1", agentHTTPPriv),
		agent.WithHTTPClient(httpClient),
	)
	if err != nil {
		t.Fatalf("agent.NewRunner: %v", err)
	}
	agentHandler = runner

	mFetcher := discovery.NewFetcher(discovery.WithHTTPClient(httpClient))
	mSrv, err := merchant.NewServer(
		merchant.WithBaseURL(merchantURL),
		merchant.WithProfileFetcher(mFetcher),
		merchant.WithHTTPClient(httpClient),
		merchant.WithRequireSignatures(false),
	)
	if err != nil {
		t.Fatalf("merchant.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = mSrv.Close() })
	merchantHandler = wrapMerchantMCPWithOptionalSSE(mSrv)

	pFetcher := discovery.NewFetcher(discovery.WithHTTPClient(httpClient))
	mcpProxy, err := proxy.NewMCPProxyHandler(
		mSrv.MCPEndpoint(),
		proxy.WithHTTPClient(httpClient),
		proxy.WithRequireSignatures(true),
		proxy.WithRequireMCPSession(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(mSrv.Profile()),
			transport.WithMerchantURL(proxyURL),
			transport.WithProfileFetcher(pFetcher),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}
	proxyHandler = mcpProxy

	doSignedMCP := func(sid string, streamSSE bool, body string) *http.Response {
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyURL+"/mcp", strings.NewReader(body))
		if reqErr != nil {
			t.Fatalf("NewRequest: %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("UCP-Agent", `profile="`+runner.ProfileURL()+`"`)
		if sid != "" {
			req.Header.Set(mcp.HeaderSessionID, sid)
		}
		if streamSSE {
			req.Header.Set("X-Stream-SSE", "true")
		}
		if sErr := signing.SignRequest(req, signing.SignOptions{
			KeyID:      "agent-http-k1",
			PrivateKey: agentHTTPPriv,
		}); sErr != nil {
			t.Fatalf("SignRequest: %v", sErr)
		}
		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			t.Fatalf("POST /mcp: %v", doErr)
		}
		return resp
	}

	initResp := doSignedMCP("", false, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"sse-test","version":"1.0"}}}`)
	sid := initResp.Header.Get(mcp.HeaderSessionID)
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("SSE MCP initialize = (%d, sid=%q)", initResp.StatusCode, sid)
	}

	createBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_checkout","arguments":{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":2}]}}}`
	sseResp := doSignedMCP(sid, true, createBody)
	defer func() { _ = sseResp.Body.Close() }()
	if sseResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(sseResp.Body)
		t.Fatalf("SSE create_checkout status = %d: %s", sseResp.StatusCode, b)
	}
	if !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", sseResp.Header.Get("Content-Type"))
	}
	rawSSE, err := io.ReadAll(sseResp.Body)
	if err != nil {
		t.Fatalf("reading SSE stream: %v", err)
	}
	if !bytes.Contains(rawSSE, []byte(`"notifications/progress"`)) {
		t.Fatalf("expected progress notification frame in SSE stream:\n%s", rawSSE)
	}
	if !bytes.Contains(rawSSE, []byte("data: [DONE]")) {
		t.Fatalf("expected [DONE] frame in SSE stream:\n%s", rawSSE)
	}
	var resultData []byte
	sc := bufio.NewScanner(bytes.NewReader(rawSSE))
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "data:"); ok {
			trimmed := strings.TrimSpace(rest)
			if strings.Contains(trimmed, `"structuredContent"`) {
				resultData = []byte(trimmed)
			}
		}
	}
	var rpcResp mcp.RPCResponse
	if err := json.Unmarshal(resultData, &rpcResp); err != nil {
		t.Fatalf("unmarshaling SSE result frame: %v (%s)", err, resultData)
	}
	var toolOut struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(rpcResp.Result, &toolOut); err != nil {
		t.Fatalf("unmarshaling tool result: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(mSrv.MerchantPublicKey(), toolOut.StructuredContent); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw on SSE result: %v", err)
	}
}

func TestEndToEndLocalhostLoopbackRESTAndMCP(t *testing.T) {
	t.Parallel()

	userPriv, userJWK, err := merchant.DemoUserKey()
	if err != nil {
		t.Fatalf("DemoUserKey: %v", err)
	}

	ln, merchantBaseURL, _, err := merchant.ListenLoopback(t.Context(), "127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("ListenLoopback: %v", err)
	}

	mSrv, err := merchant.NewServer(
		merchant.WithBaseURL(merchantBaseURL),
		merchant.WithUserPublicKey(userJWK),
		merchant.WithAllowInsecureLoopback(true),
		merchant.WithRequireSignatures(true),
	)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("merchant.NewServer: %v", err)
	}
	httpMerchant := &http.Server{Handler: mSrv, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpMerchant.Serve(ln) }()
	t.Cleanup(func() {
		_ = httpMerchant.Shutdown(context.Background())
		_ = mSrv.Close()
	})

	lc := net.ListenConfig{}
	agentLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("agent Listen: %v", err)
	}
	agentBaseURL := "http://" + agentLn.Addr().String()

	runner, err := agent.NewRunner(
		agent.WithBaseURL(agentBaseURL),
		agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		_ = agentLn.Close()
		t.Fatalf("agent.NewRunner: %v", err)
	}
	httpAgent := &http.Server{Handler: runner, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpAgent.Serve(agentLn) }()
	t.Cleanup(func() { _ = httpAgent.Shutdown(context.Background()) })

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:loopback-e2e",
		PayerID:            "usr_alice_01",
		MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
		AllowedMerchants:   []string{mSrv.MerchantID()},
		AllowedSKUs:        []string{"COF-ESP-001", "sku_espresso"},
		AllowedInstruments: []string{"tokenized_card", "card_visa_4242"},
		IssuedAt:           now.Unix(),
		NotBefore:          now.Unix(),
		ExpiresAt:          now.Add(1 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("DelegateOpenMandates: %v", err)
	}

	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		res, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
			MerchantURL:     merchantBaseURL,
			MerchantID:      mSrv.MerchantID(),
			Transport:       kind,
			OpenCheckoutVDC: delegated.OpenCheckoutVDC,
			OpenPaymentVDC:  delegated.OpenPaymentVDC,
		})
		if err != nil {
			t.Fatalf("loopback RunAutonomousCheckout(%s): %v", kind, err)
		}
		if res.CompletedCheckout.Status != "completed" || totalByType(res.CompletedCheckout.Totals, "total") != 6160 || res.VerifiedReceipts.Checkout.Status != receipt.StatusSuccess {
			t.Fatalf("unexpected loopback result (%s): %+v", kind, res.CompletedCheckout)
		}
	}

	if err := mSrv.FlushWebhooks(t.Context()); err != nil {
		t.Fatalf("mSrv.FlushWebhooks: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	events, err := runner.WaitForWebhooks(waitCtx, 2)
	if err != nil || len(events) != 2 {
		t.Fatalf("WaitForWebhooks = (%d events, %v), want 2", len(events), err)
	}
	if len(mSrv.WebhookAcks()) != 2 {
		t.Fatalf("WebhookAcks = %d, want 2", len(mSrv.WebhookAcks()))
	}
}

func TestMerchantWithCustomSigner(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	customSigner := &delegatingP256Signer{inner: priv}

	mSrv, err := merchant.NewServer(
		merchant.WithBaseURL("http://127.0.0.1:8080"),
		merchant.WithAllowInsecureLoopback(true),
		merchant.WithSigner("kms-es256-k1", customSigner),
	)
	if err != nil {
		t.Fatalf("merchant.NewServer(WithSigner): %v", err)
	}
	t.Cleanup(func() { _ = mSrv.Close() })
	if !mSrv.MerchantPublicKey().Equal(&priv.PublicKey) {
		t.Fatal("MerchantPublicKey did not match custom crypto.Signer public key")
	}
}

type delegatingP256Signer struct {
	inner crypto.Signer
}

func (d *delegatingP256Signer) Public() crypto.PublicKey { return d.inner.Public() }
func (d *delegatingP256Signer) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return d.inner.Sign(r, digest, opts)
}

func wrapMerchantMCPWithOptionalSSE(mSrv *merchant.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" && r.Method == http.MethodPost && r.Header.Get("X-Stream-SSE") == "true" {
			rec := httptest.NewRecorder()
			mSrv.ServeHTTP(rec, r)
			for k, vals := range rec.Header() {
				if strings.EqualFold(k, "Content-Type") || strings.EqualFold(k, "Content-Length") {
					continue
				}
				w.Header()[k] = vals
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(rec.Code)
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			_, _ = io.WriteString(w, "data: "+strings.TrimSpace(rec.Body.String())+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		mSrv.ServeHTTP(w, r)
	})
}

func assertTelemetryRecorded(
	t *testing.T,
	kind transport.TransportKind,
	merchantURL string,
	spans tracetest.SpanStubs,
	reader *sdkmetric.ManualReader,
) {
	t.Helper()

	var (
		seenAP2Chain       bool
		seenDiscRevalidate bool
		seenNegotiateAP2   bool
		seenTransport      bool
		seenWebhookOut     bool
		seenWebhookIn      bool
	)

	for _, sp := range spans {
		switch sp.Name {
		case ap2otel.SpanVerifyChain:
			if sp.Status.Code != codes.Ok {
				t.Fatalf("ap2.verify.chain span status = %v, want Ok", sp.Status.Code)
			}
			if spanHasAttr(sp.Attributes, attribute.String("ap2.mode", "autonomous")) &&
				spanHasAttr(sp.Attributes, attribute.String("ap2.outcome", "success")) {
				seenAP2Chain = true
			}
		case ucpotel.SpanDiscoveryFetch:
			if spanHasAttr(sp.Attributes, attribute.String("ucp.base_url", merchantURL)) &&
				spanHasAttr(sp.Attributes, attribute.Bool("ucp.revalidated", true)) &&
				spanHasAttr(sp.Attributes, attribute.Int("ucp.status_code", http.StatusNotModified)) {
				seenDiscRevalidate = true
			}
		case ucpotel.SpanNegotiateIntersect:
			if spanHasAttr(sp.Attributes, attribute.Bool("ucp.ap2_locked", true)) {
				seenNegotiateAP2 = true
			}
		case ucpotel.SpanTransportCall:
			if spanHasAttr(sp.Attributes, attribute.String("ucp.transport", string(kind))) &&
				spanHasAttr(sp.Attributes, attribute.String("ucp.operation", transport.OpCompleteCheckout)) {
				seenTransport = true
			}
		case ucpotel.SpanWebhookDeliver:
			if spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.event_type", webhooks.EventOrderCreated)) &&
				spanHasAttr(sp.Attributes, attribute.Int("ucp.status_code", http.StatusOK)) {
				if spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.direction", "outbound")) {
					seenWebhookOut = true
				}
				if spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.direction", "inbound")) {
					seenWebhookIn = true
				}
			}
		}
	}

	if !seenAP2Chain {
		t.Fatal("missing ap2.verify.chain autonomous success span")
	}
	if !seenDiscRevalidate {
		t.Fatal("missing ucp.discovery.fetch ETag 304 revalidation span")
	}
	if !seenNegotiateAP2 {
		t.Fatal("missing ucp.negotiate.intersect span with ucp.ap2_locked=true")
	}
	if !seenTransport {
		t.Fatalf("missing ucp.transport.call complete_checkout span for %s", kind)
	}
	if !seenWebhookOut || !seenWebhookIn {
		t.Fatalf("missing webhook spans: outbound=%v inbound=%v", seenWebhookOut, seenWebhookIn)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("metricReader.Collect: %v", err)
	}

	ap2Total, ok := findMetric(rm, ap2otel.MetricVerifyTotal)
	if !ok {
		t.Fatalf("missing metric %s", ap2otel.MetricVerifyTotal)
	}
	ap2Sum, ok := ap2Total.Data.(metricdata.Sum[int64])
	if !ok || sumInt64(ap2Sum.DataPoints) != 2 {
		t.Fatalf("unexpected %s data: %+v", ap2otel.MetricVerifyTotal, ap2Total.Data)
	}

	ap2Dur, ok := findMetric(rm, ap2otel.MetricVerifyDuration)
	if !ok || ap2Dur.Unit != "s" {
		t.Fatalf("missing or wrong unit for %s: %+v", ap2otel.MetricVerifyDuration, ap2Dur)
	}

	cacheHits, ok := findMetric(rm, ucpotel.MetricDiscoveryCacheHits)
	if !ok {
		t.Fatalf("missing metric %s", ucpotel.MetricDiscoveryCacheHits)
	}
	cacheSum, ok := cacheHits.Data.(metricdata.Sum[int64])
	if !ok || sumInt64(cacheSum.DataPoints) < 1 {
		t.Fatalf("unexpected %s sum: %+v", ucpotel.MetricDiscoveryCacheHits, cacheHits.Data)
	}
	hasRevalDP := false
	for _, dp := range cacheSum.DataPoints {
		if val, exists := dp.Attributes.Value("ucp.revalidated"); exists && val.AsBool() && dp.Value >= 1 {
			hasRevalDP = true
			break
		}
	}
	if !hasRevalDP {
		t.Fatalf("missing ucp.revalidated=true datapoint in %s", ucpotel.MetricDiscoveryCacheHits)
	}

	discRequests, ok := findMetric(rm, ucpotel.MetricDiscoveryRequests)
	if !ok {
		t.Fatalf("missing metric %s", ucpotel.MetricDiscoveryRequests)
	}
	discReqSum, ok := discRequests.Data.(metricdata.Sum[int64])
	if !ok || sumInt64(discReqSum.DataPoints) < 2 {
		t.Fatalf("unexpected %s sum: %+v", ucpotel.MetricDiscoveryRequests, discRequests.Data)
	}

	for _, metricName := range []string{ucpotel.MetricClientDuration, ucpotel.MetricServerDuration} {
		durMetric, ok := findMetric(rm, metricName)
		if !ok || durMetric.Unit != "s" {
			t.Fatalf("missing or wrong unit for %s: %+v", metricName, durMetric)
		}
		durHist, ok := durMetric.Data.(metricdata.Histogram[float64])
		if !ok {
			t.Fatalf("unexpected %s data type: %T", metricName, durMetric.Data)
		}
		hasTransportHist := false
		for _, dp := range durHist.DataPoints {
			if val, exists := dp.Attributes.Value("ucp.transport"); exists && val.AsString() == string(kind) {
				hasTransportHist = true
				break
			}
		}
		if !hasTransportHist {
			t.Fatalf("missing %s histogram datapoint for transport %s", metricName, kind)
		}
	}

	whDeliveries, ok := findMetric(rm, ucpotel.MetricWebhookDeliveries)
	if !ok {
		t.Fatalf("missing metric %s", ucpotel.MetricWebhookDeliveries)
	}
	whSum, ok := whDeliveries.Data.(metricdata.Sum[int64])
	if !ok || sumInt64(whSum.DataPoints) < 2 {
		t.Fatalf("unexpected %s sum: %+v", ucpotel.MetricWebhookDeliveries, whDeliveries.Data)
	}
}

func assertReplayRejected(
	t *testing.T,
	kind transport.TransportKind,
	runner *agent.Runner,
	res *agent.CheckoutResult,
) {
	t.Helper()

	client, err := runner.NewCommerceClient(t.Context(), res.DiscoveredProfile, kind)
	if err != nil {
		t.Fatalf("NewCommerceClient(replay): %v", err)
	}
	if closer, ok := client.(io.Closer); ok {
		defer func() { _ = closer.Close() }()
	}
	replayCtx := transport.WithIdempotencyKey(t.Context(), "replay-attempt-"+string(kind))
	_, err = client.CompleteCheckout(replayCtx, res.CompletedCheckout.ID, res.CompleteRequest)
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusConflict {
		t.Fatalf("replay CompleteCheckout(%s) err = %v, want HTTP 409 Conflict", kind, err)
	}
	if !errors.Is(err, transport.ErrConflict) &&
		!errors.Is(err, transport.ErrAP2SessionStateUnknown) &&
		!errors.Is(err, transport.ErrSessionLocked) {
		t.Fatalf("replay CompleteCheckout(%s) err = %v, want conflict/session-lock sentinel", kind, err)
	}
}

func totalByType(totals []schema.Total, typ string) int64 {
	for _, tot := range totals {
		if tot.Type == typ {
			return tot.Amount
		}
	}
	return 0
}

func spanHasAttr(attrs []attribute.KeyValue, want attribute.KeyValue) bool {
	for _, a := range attrs {
		if a == want {
			return true
		}
	}
	return false
}

func findMetric(rm metricdata.ResourceMetrics, name string) (metricdata.Metrics, bool) {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				return m, true
			}
		}
	}
	return metricdata.Metrics{}, false
}

func sumInt64(dps []metricdata.DataPoint[int64]) int64 {
	var total int64
	for _, dp := range dps {
		total += dp.Value
	}
	return total
}

func TestEndToEndTLSPEMHandoff(t *testing.T) {
	t.Parallel()

	userPriv, userJWK, err := merchant.DemoUserKey()
	if err != nil {
		t.Fatalf("DemoUserKey: %v", err)
	}

	ln, merchantBase, leafCert, err := merchant.ListenLoopback(t.Context(), "127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("ListenLoopback(tls=true): %v", err)
	}
	if leafCert == nil {
		t.Fatal("expected non-nil leaf certificate when TLS is enabled")
	}

	certPath, err := merchant.WriteCertPEM(filepath.Join(t.TempDir(), "merchant.pem"), leafCert)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("WriteCertPEM: %v", err)
	}

	mSrv, err := merchant.NewServer(
		merchant.WithBaseURL(merchantBase),
		merchant.WithUserPublicKey(userJWK),
		merchant.WithAllowInsecureLoopback(true),
		merchant.WithRequireSignatures(true),
	)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("merchant.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = mSrv.Close() })

	httpSrv := &http.Server{Handler: mSrv, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	})

	// Without trusting the PEM cert, HTTPS discovery must fail certificate verification.
	untrustedFetcher := discovery.NewFetcher(discovery.WithAllowInsecureLoopback(true))
	if _, err := untrustedFetcher.FetchProfile(t.Context(), merchantBase); err == nil {
		t.Fatalf("expected untrusted HTTPS discovery against %s to fail", merchantBase)
	}

	// Loading the exported PEM via NewTLSHTTPClientFromPEM enables full TLS 1.2+ verification
	// while keeping loopback dial controls active.
	tlsClient, err := merchant.NewTLSHTTPClientFromPEM(certPath)
	if err != nil {
		t.Fatalf("NewTLSHTTPClientFromPEM: %v", err)
	}

	lc := net.ListenConfig{}
	agentLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	agentURL := "http://" + agentLn.Addr().String()

	runner, err := agent.NewRunner(
		agent.WithBaseURL(agentURL),
		agent.WithAllowInsecureLoopback(true),
		agent.WithHTTPClient(tlsClient),
	)
	if err != nil {
		_ = agentLn.Close()
		t.Fatalf("agent.NewRunner: %v", err)
	}
	agentHTTP := &http.Server{Handler: runner, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = agentHTTP.Serve(agentLn) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = agentHTTP.Shutdown(shutdownCtx)
	})

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:tls-pem-e2e",
		PayerID:            "usr_alice_01",
		MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
		AllowedMerchants:   []string{merchantBase},
		AllowedSKUs:        []string{"COF-ESP-001", "sku_espresso"},
		Quantity:           2,
		AllowedInstruments: []string{"tokenized_card", "card_visa_4242"},
		IssuedAt:           now.Unix(),
		NotBefore:          now.Unix(),
		ExpiresAt:          now.Add(1 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("DelegateOpenMandates: %v", err)
	}

	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		res, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
			MerchantURL:     merchantBase,
			MerchantID:      merchantBase,
			Transport:       kind,
			OpenCheckoutVDC: delegated.OpenCheckoutVDC,
			OpenPaymentVDC:  delegated.OpenPaymentVDC,
			ItemID:          "sku_espresso",
			Quantity:        2,
			DiscountCodes:   []string{"SAVE10"},
		})
		if err != nil {
			t.Fatalf("RunAutonomousCheckout(%s) over TLS PEM: %v", kind, err)
		}
		if res.CompletedCheckout.Status != "completed" || res.VerifiedReceipts.Checkout == nil || res.VerifiedReceipts.Payment == nil {
			t.Fatalf("unexpected TLS checkout result(%s): %+v", kind, res.CompletedCheckout)
		}
	}
	if err := mSrv.FlushWebhooks(t.Context()); err != nil {
		t.Fatalf("FlushWebhooks: %v", err)
	}
	if got := len(runner.ReceivedWebhooks()); got != 2 {
		t.Fatalf("expected 2 webhooks over TLS PEM handoff, got %d", got)
	}
}

func TestEndToEndReverseProxyLoopback(t *testing.T) {
	t.Parallel()

	userPriv, userJWK, err := merchant.DemoUserKey()
	if err != nil {
		t.Fatalf("DemoUserKey: %v", err)
	}

	// Bind both listeners first so upstream merchant can advertise the proxy's public base URL.
	upstreamLn, upstreamBase, _, err := merchant.ListenLoopback(t.Context(), "127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("ListenLoopback(upstream): %v", err)
	}
	proxyLn, proxyBase, _, err := merchant.ListenLoopback(t.Context(), "127.0.0.1:0", false)
	if err != nil {
		_ = upstreamLn.Close()
		t.Fatalf("ListenLoopback(proxy): %v", err)
	}

	proxyPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proxy): %v", err)
	}
	proxySigner, err := vdc.NewCachedPublicKeySigner(proxyPriv)
	if err != nil {
		t.Fatalf("NewCachedPublicKeySigner: %v", err)
	}
	proxyJWK, err := signing.ECDSAPublicKeyToJWK("proxy-k1", &proxyPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	mSrv, err := merchant.NewServer(
		merchant.WithBaseURL(proxyBase),
		merchant.WithSigningKey("proxy-k1", proxyPriv),
		merchant.WithUserPublicKey(userJWK),
		merchant.WithAllowInsecureLoopback(true),
		merchant.WithRequireSignatures(false),
	)
	if err != nil {
		_ = upstreamLn.Close()
		_ = proxyLn.Close()
		t.Fatalf("merchant.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = mSrv.Close() })

	upstreamHTTP := &http.Server{Handler: mSrv, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = upstreamHTTP.Serve(upstreamLn) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = upstreamHTTP.Shutdown(shutdownCtx)
	})

	procPub, procPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proc): %v", err)
	}
	procVDCJWK, err := vdc.JWKFromPublicKey(procPub)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(proc): %v", err)
	}
	procVDCJWK.Kid = "proxy-proc-k1"
	procVDCJWK.Use = "sig"
	procSigningKey, err := ap2bridge.JWKToSigningKey(procVDCJWK)
	if err != nil {
		t.Fatalf("JWKToSigningKey: %v", err)
	}

	pFetcher := discovery.NewFetcher(discovery.WithAllowInsecureLoopback(true))
	proxyProf := discovery.CloneProfile(mSrv.Profile())
	proxyProf.Keys = append(proxyProf.Keys, proxyJWK, procSigningKey)

	sessionStore := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
	idemStore := transport.NewMemoryIdempotencyStore(0, nil)
	redemptionGuard := ap2bridge.NewRedemptionGuard()
	mcpSessionStore := mcp.NewMemorySessionStore(0, nil)

	wrapperOpts := []transport.WrapperOption{
		transport.WithServerProfiles(proxyProf),
		transport.WithMerchantURL(proxyBase),
		transport.WithProfileFetcher(pFetcher),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithIdempotencyStore(idemStore),
		transport.WithAllowInsecureLoopback(true),
	}
	ap2Cfg := ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                proxySigner,
		MerchantKeyID:                 "proxy-k1",
		ExpectedMerchantID:            proxyBase,
		ExpectedAudience:              proxyBase,
		TenantID:                      proxyBase,
		VerifyPaymentMandateInProcess: true,
		CheckoutSessionStore:          sessionStore,
		RedemptionStore:      redemptionGuard,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, nil, nil
		},
		IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			var completed schema.Checkout
			if err := json.Unmarshal(rawCompleted, &completed); err != nil {
				return "", "", err
			}
			if completed.Order == nil {
				return "", "", nil
			}
			nowUnix := time.Now().UTC().Unix()
			chkRcpt, err := receipt.SignCheckoutReceipt(proxySigner, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       proxyBase,
				IAT:       nowUnix,
				Reference: summary.ClosedCheckoutReference,
				OrderID:   completed.Order.ID,
			}, receipt.WithKeyID("proxy-k1"))
			if err != nil {
				return "", "", err
			}
			payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "proc.reverse-proxy.example",
				IAT:                   nowUnix,
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "txn_" + completed.Order.ID,
				PSPConfirmationID:     "psp_" + completed.Order.ID,
				NetworkConfirmationID: "net_" + completed.Order.ID,
			}, receipt.WithKeyID("proxy-proc-k1"))
			return chkRcpt, payRcpt, err
		},
	}

	restProxy, err := proxy.NewRESTProxyHandler(
		upstreamBase+"/ucp",
		proxy.WithBasePath("/ucp"),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(wrapperOpts...),
		proxy.WithAP2Config(ap2Cfg),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		upstreamBase+"/mcp",
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithMCPSessionStore(mcpSessionStore),
		proxy.WithWrapperOptions(wrapperOpts...),
		proxy.WithAP2Config(ap2Cfg),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	pMux := http.NewServeMux()
	pMux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=60")
		_ = json.NewEncoder(w).Encode(proxyProf)
	})
	pMux.Handle("/ucp/", restProxy)
	pMux.Handle("/mcp", mcpProxy)

	proxyHTTP := &http.Server{Handler: pMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = proxyHTTP.Serve(proxyLn) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxyHTTP.Shutdown(shutdownCtx)
	})

	lc := net.ListenConfig{}
	agentLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	agentURL := "http://" + agentLn.Addr().String()

	runner, err := agent.NewRunner(
		agent.WithBaseURL(agentURL),
		agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		_ = agentLn.Close()
		t.Fatalf("agent.NewRunner: %v", err)
	}
	agentHTTP := &http.Server{Handler: runner, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = agentHTTP.Serve(agentLn) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = agentHTTP.Shutdown(shutdownCtx)
	})

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:reverse-proxy-loopback-e2e",
		PayerID:            "usr_alice_01",
		MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
		AllowedMerchants:   []string{proxyBase},
		AllowedSKUs:        []string{"COF-ESP-001", "sku_espresso"},
		Quantity:           2,
		AllowedInstruments: []string{"tokenized_card", "card_visa_4242"},
		IssuedAt:           now.Unix(),
		NotBefore:          now.Unix(),
		ExpiresAt:          now.Add(1 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("DelegateOpenMandates: %v", err)
	}

	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		res, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
			MerchantURL:     proxyBase,
			MerchantID:      proxyBase,
			Transport:       kind,
			OpenCheckoutVDC: delegated.OpenCheckoutVDC,
			OpenPaymentVDC:  delegated.OpenPaymentVDC,
			ItemID:          "sku_espresso",
			Quantity:        2,
			DiscountCodes:   []string{"SAVE10"},
		})
		if err != nil {
			t.Fatalf("RunAutonomousCheckout(%s) via loopback reverse proxy: %v", kind, err)
		}
		if res.CompletedCheckout.Status != "completed" || res.VerifiedReceipts.Checkout == nil || res.VerifiedReceipts.Payment == nil {
			t.Fatalf("unexpected reverse-proxy checkout result(%s): %+v", kind, res.CompletedCheckout)
		}
	}
	if err := mSrv.FlushWebhooks(t.Context()); err != nil {
		t.Fatalf("FlushWebhooks: %v", err)
	}
	if got := len(runner.ReceivedWebhooks()); got != 2 {
		t.Fatalf("expected 2 webhooks via loopback reverse proxy, got %d", got)
	}
}

func TestEndToEndAP2ThreeDSEmbeddedActionsAndSevenErrorCodes(t *testing.T) {
	t.Parallel()

	const (
		merchantURL = "https://merchant.example"
		proxyURL    = "https://proxy.example"
		agentURL    = "https://agent.example"
	)

	// 1. Direct merchant REST & MCP + Reverse Proxy REST & MCP with 3DS Challenge Embedded Actions and 409 freeze check.
	for _, viaProxy := range []bool{false, true} {
		for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
			name := string(kind)
			if viaProxy {
				name = "proxy_" + name
			}
			t.Run(name, func(t *testing.T) {
				var merchantHandler http.Handler
				var proxyHandler http.Handler
				var agentHandler http.Handler
				testSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.Host {
					case "merchant.example":
						merchantHandler.ServeHTTP(w, r)
					case "proxy.example":
						proxyHandler.ServeHTTP(w, r)
					case "agent.example":
						agentHandler.ServeHTTP(w, r)
					default:
						http.NotFound(w, r)
					}
				}))
				httpClient := testSrv.Client()

				userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatalf("GenerateKey(user): %v", err)
				}
				userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
				if err != nil {
					t.Fatalf("JWKFromPublicKey(user): %v", err)
				}

				runner, err := agent.NewRunner(
					agent.WithBaseURL(agentURL),
					agent.WithHTTPClient(httpClient),
				)
				if err != nil {
					t.Fatalf("agent.NewRunner: %v", err)
				}
				agentHandler = runner

				mFetcher := discovery.NewFetcher(discovery.WithHTTPClient(httpClient))
				mSrv, err := merchant.NewServer(
					merchant.WithBaseURL(merchantURL),
					merchant.WithUserPublicKey(userJWK),
					merchant.WithAgentPublicKey(runner.AP2PublicJWK()),
					merchant.WithProfileFetcher(mFetcher),
					merchant.WithHTTPClient(httpClient),
					merchant.WithRequireSignatures(false),
				)
				if err != nil {
					t.Fatalf("merchant.NewServer: %v", err)
				}
				t.Cleanup(func() { _ = mSrv.Close() })
				merchantHandler = mSrv

				targetURL := merchantURL
				if viaProxy {
					pFetcher := discovery.NewFetcher(discovery.WithHTTPClient(httpClient))
					proxySessStore := transport.NewMemoryCheckoutSessionStore(0, 0, time.Now)
					proxyRedeem := ap2bridge.NewRedemptionGuard()
					ap2ProxyCfg := ap2bridge.CheckoutMiddlewareConfig{
						ExpectedMerchantID:   mSrv.MerchantID(),
						ExpectedAudience:     mSrv.MerchantID(),
						TenantID:             mSrv.MerchantID(),
						CheckoutSessionStore: proxySessStore,
						RedemptionStore:      proxyRedeem,
						ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
							return userJWK, runner.AP2PublicJWK(), nil
						},
					}
					restProxy, err := proxy.NewRESTProxyHandler(
						mSrv.RESTEndpoint(),
						proxy.WithBasePath("/ucp"),
						proxy.WithHTTPClient(httpClient),
						proxy.WithRequireSignatures(false),
						proxy.WithAP2Config(ap2ProxyCfg),
						proxy.WithWrapperOptions(
							transport.WithMerchantProfile(mSrv.Profile()),
							transport.WithMerchantURL(proxyURL),
							transport.WithProfileFetcher(pFetcher),
							transport.WithCheckoutSessionStore(proxySessStore),
						),
					)
					if err != nil {
						t.Fatalf("NewRESTProxyHandler: %v", err)
					}
					mcpProxy, err := proxy.NewMCPProxyHandler(
						mSrv.MCPEndpoint(),
						proxy.WithHTTPClient(httpClient),
						proxy.WithRequireSignatures(false),
						proxy.WithRequireMCPSession(true),
						proxy.WithAP2Config(ap2ProxyCfg),
						proxy.WithWrapperOptions(
							transport.WithMerchantProfile(mSrv.Profile()),
							transport.WithMerchantURL(proxyURL),
							transport.WithProfileFetcher(pFetcher),
							transport.WithCheckoutSessionStore(proxySessStore),
						),
					)
					if err != nil {
						t.Fatalf("NewMCPProxyHandler: %v", err)
					}
					pMux := http.NewServeMux()
					pMux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
						p := discovery.CloneProfile(mSrv.Profile())
						p.UCP.Services[transport.DefaultShoppingService] = []discovery.ServiceBinding{
							{
								Version:   schema.SpecVersion,
								Spec:      "https://ucp.dev/2026-08-25/specification/overview",
								Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
								Transport: "rest",
								Endpoint:  proxyURL + "/ucp",
							},
							{
								Version:   schema.SpecVersion,
								Spec:      "https://ucp.dev/2026-08-25/specification/overview",
								Schema:    "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
								Transport: "mcp",
								Endpoint:  proxyURL + "/mcp",
							},
						}
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(p)
					})
					pMux.HandleFunc("POST /3ds/simulate", func(w http.ResponseWriter, r *http.Request) {
						var b struct {
							CheckoutID string `json:"checkout_id"`
							Outcome    string `json:"outcome"`
						}
						_ = json.NewDecoder(r.Body).Decode(&b)
						chk, sErr := mSrv.SimulateThreeDSAction(r.Context(), b.CheckoutID, b.Outcome)
						if sErr != nil {
							http.Error(w, sErr.Error(), transport.HTTPStatusForError(sErr))
							return
						}
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(chk)
					})
					pMux.Handle("/ucp/", restProxy)
					pMux.Handle("/mcp", mcpProxy)
					proxyHandler = pMux
					targetURL = proxyURL
				}

				now := time.Now().UTC()
				delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
					Issuer:             "did:web:buyer.example",
					Subject:            "agent:threeds-e2e",
					PayerID:            "usr_alice_01",
					MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
					AllowedMerchants:   []string{mSrv.MerchantID()},
					AllowedSKUs:        []string{"sku_espresso"},
					Quantity:           2,
					AllowedInstruments: []string{"tokenized_card", "card_visa_4242"},
					IssuedAt:           now.Unix(),
					NotBefore:          now.Unix(),
					ExpiresAt:          now.Add(time.Hour).Unix(),
				})
				if err != nil {
					t.Fatalf("DelegateOpenMandates: %v", err)
				}

				var checked409 bool
				res, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
					MerchantURL:     targetURL,
					MerchantID:      mSrv.MerchantID(),
					Transport:       kind,
					OpenCheckoutVDC: delegated.OpenCheckoutVDC,
					OpenPaymentVDC:  delegated.OpenPaymentVDC,
					ItemID:          "sku_espresso",
					Quantity:        2,
					RequireThreeDS:  true,
					OnThreeDSAction: func(ctx context.Context, checkoutID string, _ schema.PaymentAction) error {
						// Confirm 409 Conflict mutation freeze during complete_in_progress.
						if _, uErr := mSrv.CheckoutService().UpdateCheckout(ctx, checkoutID, &schema.UpdateCheckoutRequest{}); transport.HTTPStatusForError(uErr) != http.StatusConflict {
							return errors.New("expected 409 Conflict updating complete_in_progress checkout")
						}
						checked409 = true
						_, sErr := mSrv.SimulateThreeDSAction(ctx, checkoutID, "authenticated")
						return sErr
					},
				})
				if err != nil {
					t.Fatalf("RunAutonomousCheckout(3DS): %v", err)
				}
				if !res.ThreeDSReconciled || !checked409 {
					t.Fatalf("expected 3DS reconciliation and 409 freeze verified: reconciled=%v freeze=%v", res.ThreeDSReconciled, checked409)
				}
				if res.InitialCompleteCheckout.Status != "complete_in_progress" || res.CompletedCheckout.Status != "completed" {
					t.Fatalf("unexpected statuses: initial=%q final=%q", res.InitialCompleteCheckout.Status, res.CompletedCheckout.Status)
				}
				if res.VerifiedReceipts == nil || res.VerifiedReceipts.Checkout.OrderID == "" || res.VerifiedReceipts.Payment.Status != receipt.StatusSuccess {
					t.Fatalf("unexpected verified receipts: %+v", res.VerifiedReceipts)
				}
				if !res.NegotiatedSession.HasCapability(schema.PaymentAuthenticationExtensionID) {
					t.Fatalf("expected negotiated %s capability", schema.PaymentAuthenticationExtensionID)
				}
			})
		}
	}

	// 2. Verify all 7 normative UCP AP2 error codes + HTTP status mapping.
	errCases := []struct {
		code       string
		err        error
		wantStatus int
	}{
		{ap2bridge.CodeMandateRequired, ap2bridge.ErrMandateRequired, http.StatusBadRequest},
		{ap2bridge.CodeAgentMissingKey, negotiate.ErrAgentMissingKey, http.StatusUnauthorized},
		{ap2bridge.CodeMandateInvalidSignature, verify.ErrSignatureInvalid, http.StatusUnauthorized},
		{ap2bridge.CodeMandateExpired, verify.ErrExpired, http.StatusUnauthorized},
		{ap2bridge.CodeMandateScopeMismatch, ap2bridge.ErrMandateScopeMismatch, http.StatusUnprocessableEntity},
		{ap2bridge.CodeMerchantAuthorizationInvalid, ap2bridge.ErrMerchantAuthorizationInvalid, http.StatusUnauthorized},
		{ap2bridge.CodeMerchantAuthorizationMissing, ap2bridge.ErrMerchantAuthorizationMissing, http.StatusBadRequest},
	}
	for _, tc := range errCases {
		mapped := ap2bridge.MapVerificationError(tc.err)
		if got := transport.HTTPStatusForError(mapped); got != tc.wantStatus {
			t.Fatalf("%s HTTP status = %d, want %d", tc.code, got, tc.wantStatus)
		}
		var se *transport.StatusError
		if !errors.As(mapped, &se) || se.Code != tc.code {
			t.Fatalf("%s StatusError = %+v, want %q", tc.code, se, tc.code)
		}
	}
}
