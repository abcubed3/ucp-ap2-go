package examples_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/examples/agent"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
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
	if restRes.VerifiedReceipts.Checkout.Total != mcpRes.VerifiedReceipts.Checkout.Total {
		t.Fatalf("REST/MCP checkout total mismatch: %+v vs %+v",
			restRes.VerifiedReceipts.Checkout.Total, mcpRes.VerifiedReceipts.Checkout.Total)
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
	merchantHandler = mSrv

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:e2e-shopper",
		PayerID:            "usr_alice_01",
		MaxAmount:          mandate.Money{AmountMinor: 25000, Currency: "USD"},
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
		res.VerifiedReceipts.Checkout.Total.AmountMinor != 6160 ||
		res.VerifiedReceipts.Payment.Status != receipt.StatusCaptured ||
		res.VerifiedReceipts.Payment.Amount.AmountMinor != 6160 {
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
	if !ok || sumInt64(ap2Sum.DataPoints) != 1 {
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
	if !ok || sumInt64(cacheSum.DataPoints) < 2 {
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
	replayCtx := transport.WithIdempotencyKey(t.Context(), "replay-attempt-"+string(kind))
	_, err = client.CompleteCheckout(replayCtx, res.CompletedCheckout.ID, res.CompleteRequest)
	if !errors.Is(err, transport.ErrConflict) {
		t.Fatalf("replay CompleteCheckout(%s) err = %v, want ErrConflict", kind, err)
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
