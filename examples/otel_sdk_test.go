package examples_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/examples/agent"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	"github.com/abcubed3/ucp-ap2-go/ucp/webhooks"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestAP2ObserverSpansAndMetrics(t *testing.T) {
	t.Parallel()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(t.Context()) })

	spanEnd := time.Unix(1750000500, 0).UTC()
	obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
		ap2otel.WithClock(func() time.Time { return spanEnd }),
	)

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(): %v", err)
	}

	now := time.Unix(1750000000, 0)
	iat := now.Unix()
	exp := now.Add(15 * time.Minute).Unix()
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merch): %v", err)
	}
	payload := []byte(`{"currency":"USD","id":"chk_otel_1","totals":[{"amount":2500,"type":"total"}]}`)
	chkJWT, _, err := vdc.SignCheckoutJWT(merchPriv, payload, vdc.CheckoutJWTConfig{KeyID: "m1"})
	if err != nil {
		t.Fatalf("SignCheckoutJWT: %v", err)
	}
	sum := sha256.Sum256([]byte(chkJWT))
	checkoutHash := base64.RawURLEncoding.EncodeToString(sum[:])

	cm, err := mandate.NewCheckoutMandateBuilder().
		CheckoutJWT(chkJWT).
		CheckoutHash(checkoutHash).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("Build(cm): %v", err)
	}
	ccToken, err := vdc.IssueDirectCheckoutMandate(userPriv, cm, vdc.MandateIssueOptions{
		JTI: "mnd_cc_otel",
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "chk_otel_1",
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectCheckoutMandate: %v", err)
	}

	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(checkoutHash).
		Payee(mandate.Merchant{ID: "merchant.example.com", Name: "merchant.example.com"}).
		PaymentAmount(mandate.Amount{Amount: 2500, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("Build(pm): %v", err)
	}
	cpToken, err := vdc.IssueDirectPaymentMandate(userPriv, pm, vdc.MandateIssueOptions{
		JTI: "mnd_cp_otel",
		CNF: userJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			Audience:     "merchant.example.com",
			Nonce:        "chk_otel_1",
			IssuedAt:     iat,
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	tick := 0
	clock := func() time.Time {
		tick++
		return now.Add(time.Duration(tick) * 25 * time.Millisecond)
	}

	if _, err := verify.VerifyDirectContext(t.Context(), verify.DirectV2Input{
		CheckoutMandateToken: ccToken,
		PaymentMandateToken:  cpToken,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		CheckoutPayload:   payload,
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "chk_otel_1",
		Clock:             clock,
		Observer:          obs,
	}); err != nil {
		t.Fatalf("VerifyDirectContext(valid) failed: %v", err)
	}

	// Trigger a deterministic failure (tampered checkout payload).
	if _, err := verify.VerifyDirectContext(t.Context(), verify.DirectV2Input{
		CheckoutMandateToken: ccToken,
		PaymentMandateToken:  cpToken,
	}, verify.ChainVerifyOptions{
		RootKey:           &userPriv.PublicKey,
		MerchantPublicKey: &merchPriv.PublicKey,
		CheckoutPayload:   []byte(`{"currency":"USD","id":"chk_otel_1","totals":[{"amount":9999,"type":"total"}]}`),
		ExpectedAudience:  "merchant.example.com",
		ExpectedNonce:     "chk_otel_1",
		Clock:             clock,
		Observer:          obs,
	}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("VerifyDirectContext(tampered) = %v, want ErrCheckoutDigestMismatch", err)
	}

	// Also emit an autonomous event directly to confirm mode attribute handling.
	obs.OnVerify(t.Context(), ap2telemetry.VerifyEvent{
		Mode:     ap2telemetry.ModeAutonomous,
		Outcome:  ap2telemetry.OutcomeSuccess,
		Duration: 42 * time.Millisecond,
	})

	spans := spanExporter.GetSpans()
	if len(spans) != 3 {
		t.Fatalf("recorded spans = %d, want 3", len(spans))
	}
	for _, sp := range spans {
		if sp.Name != "ap2.verify.chain" {
			t.Fatalf("span name = %q, want ap2.verify.chain", sp.Name)
		}
	}
	if spans[0].Status.Code != codes.Ok {
		t.Fatalf("first span status = %v, want Ok", spans[0].Status.Code)
	}
	if spans[1].Status.Code != codes.Error {
		t.Fatalf("second span status = %v, want Error", spans[1].Status.Code)
	}
	if !spanHasAttr(spans[1].Attributes, attribute.String("ap2.error_code", "checkout_digest_mismatch")) {
		t.Fatalf("failure span missing ap2.error_code=checkout_digest_mismatch: %+v", spans[1].Attributes)
	}
	if !spanHasAttr(spans[2].Attributes, attribute.String("ap2.mode", "autonomous")) {
		t.Fatalf("autonomous span missing ap2.mode=autonomous: %+v", spans[2].Attributes)
	}
	if !spans[2].EndTime.Equal(spanEnd) || !spans[2].StartTime.Equal(spanEnd.Add(-42*time.Millisecond)) {
		t.Fatalf("autonomous span timestamps = [%v, %v], want [%v, %v]",
			spans[2].StartTime, spans[2].EndTime, spanEnd.Add(-42*time.Millisecond), spanEnd)
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect() failed: %v", err)
	}

	totalMetric, ok := findMetric(rm, "ap2.verify.total")
	if !ok {
		t.Fatal("missing metric ap2.verify.total")
	}
	sumData, ok := totalMetric.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("ap2.verify.total data type = %T, want Sum[int64]", totalMetric.Data)
	}
	if len(sumData.DataPoints) != 3 {
		t.Fatalf("ap2.verify.total datapoints = %d, want 3", len(sumData.DataPoints))
	}
	for _, dp := range sumData.DataPoints {
		if dp.Value != 1 {
			t.Fatalf("expected datapoint value 1, got %d", dp.Value)
		}
		if !dp.Attributes.HasValue("ap2.mode") || !dp.Attributes.HasValue("ap2.outcome") || !dp.Attributes.HasValue("ap2.error_code") {
			t.Fatalf("datapoint missing required ap2.* attributes: %v", dp.Attributes)
		}
	}

	durMetric, ok := findMetric(rm, "ap2.verify.duration")
	if !ok {
		t.Fatal("missing metric ap2.verify.duration")
	}
	if durMetric.Unit != "s" {
		t.Fatalf("ap2.verify.duration unit = %q, want %q", durMetric.Unit, "s")
	}
	histData, ok := durMetric.Data.(metricdata.Histogram[float64])
	if !ok {
		t.Fatalf("ap2.verify.duration data type = %T, want Histogram[float64]", durMetric.Data)
	}
	if len(histData.DataPoints) != 3 {
		t.Fatalf("ap2.verify.duration datapoints = %d, want 3", len(histData.DataPoints))
	}
}

func TestUCPHookSpansAndMetrics(t *testing.T) {
	t.Parallel()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(t.Context()) })

	fixedHookEnd := time.Unix(1750001000, 0).UTC()
	hook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
		ucpotel.WithClock(func() time.Time { return fixedHookEnd }),
	)

	// 1. Discovery events: 1 miss + 2 cache hits (one revalidated).
	hook.OnDiscovery(t.Context(), ucptelemetry.DiscoveryEvent{
		BaseURL:    "https://shop.example.com",
		CacheHit:   false,
		StatusCode: 200,
		Duration:   15 * time.Millisecond,
	})
	hook.OnDiscovery(t.Context(), ucptelemetry.DiscoveryEvent{
		BaseURL:    "https://shop.example.com",
		CacheHit:   true,
		StatusCode: 200,
		Duration:   1 * time.Millisecond,
	})
	hook.OnDiscovery(t.Context(), ucptelemetry.DiscoveryEvent{
		BaseURL:     "https://shop.example.com",
		CacheHit:    true,
		Revalidated: true,
		StatusCode:  304,
		Duration:    5 * time.Millisecond,
	})

	// 2. Negotiate via real negotiate.IntersectContext.
	merchantProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID:  {{Version: schema.SpecVersion}},
				schema.AP2MandateExtensionID: {{Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
		Keys: []discovery.SigningKey{{
			Kty: "EC", Crv: "P-256", Kid: "agent-otel-k1", Use: "sig",
			X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
			Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		}},
	}
	if _, err := negotiate.IntersectContext(
		t.Context(),
		merchantProf,
		agentProf,
		negotiate.WithTelemetryHook(hook),
		negotiate.WithMerchantURL("https://shop.example.com"),
		negotiate.WithAgentProfileURL("https://agent.example.com/profile"),
	); err != nil {
		t.Fatalf("IntersectContext() failed: %v", err)
	}

	// 3. Transport calls (2 client calls + 1 server call).
	hook.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:       "client",
		Transport:  "rest",
		Operation:  "create_checkout",
		StatusCode: 200,
		Duration:   20 * time.Millisecond,
	})
	hook.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:               "client",
		Transport:          "mcp",
		Operation:          "complete_checkout",
		StatusCode:         200,
		RecoverableDecline: true,
		DeclineCode:        "payment_declined",
		Duration:           35 * time.Millisecond,
	})
	hook.OnTransportCall(t.Context(), ucptelemetry.TransportEvent{
		Role:       "server",
		Transport:  "rest",
		Operation:  "complete_checkout",
		StatusCode: 200,
		Duration:   50 * time.Millisecond,
	})

	// 4. Webhook deliveries (success + failure).
	hook.OnWebhook(t.Context(), ucptelemetry.WebhookEvent{
		Direction:  "outbound",
		EventID:    "evt_1",
		EventType:  "order.created",
		Attempt:    1,
		StatusCode: 200,
		Duration:   12 * time.Millisecond,
	})
	hook.OnWebhook(t.Context(), ucptelemetry.WebhookEvent{
		Direction:  "outbound",
		EventID:    "evt_2",
		EventType:  "order.updated",
		Attempt:    2,
		StatusCode: 503,
		Duration:   10 * time.Millisecond,
		Err:        errors.New("upstream unavailable"),
	})

	spans := spanExporter.GetSpans()
	if len(spans) != 9 {
		t.Fatalf("recorded spans = %d, want 9", len(spans))
	}

	spanCounts := make(map[string]int)
	for _, sp := range spans {
		spanCounts[sp.Name]++
		if !sp.EndTime.Equal(fixedHookEnd) {
			t.Fatalf("span %q EndTime = %v, want %v", sp.Name, sp.EndTime, fixedHookEnd)
		}
	}
	if !spans[0].StartTime.Equal(fixedHookEnd.Add(-15 * time.Millisecond)) {
		t.Fatalf("first discovery span StartTime = %v, want %v", spans[0].StartTime, fixedHookEnd.Add(-15*time.Millisecond))
	}
	for _, want := range []struct {
		name  string
		count int
	}{
		{"ucp.discovery.fetch", 3},
		{"ucp.negotiate.intersect", 1},
		{"ucp.transport.call", 3},
		{"ucp.webhook.deliver", 2},
	} {
		if spanCounts[want.name] != want.count {
			t.Fatalf("span %q count = %d, want %d", want.name, spanCounts[want.name], want.count)
		}
	}
	if spans[len(spans)-1].Status.Code != codes.Error {
		t.Fatalf("failed webhook span status = %v, want Error", spans[len(spans)-1].Status.Code)
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect() failed: %v", err)
	}

	cacheMetric, ok := findMetric(rm, "ucp.discovery.cache_hits")
	if !ok {
		t.Fatal("missing metric ucp.discovery.cache_hits")
	}
	cacheSum, ok := cacheMetric.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("ucp.discovery.cache_hits data type = %T, want Sum[int64]", cacheMetric.Data)
	}
	if totalHits := sumInt64(cacheSum.DataPoints); totalHits != 2 {
		t.Fatalf("ucp.discovery.cache_hits total = %d, want 2", totalHits)
	}

	durMetric, ok := findMetric(rm, ucpotel.MetricClientDuration)
	if !ok {
		t.Fatal("missing metric ucp.client.duration")
	}
	if durMetric.Unit != "s" {
		t.Fatalf("ucp.client.duration unit = %q, want %q", durMetric.Unit, "s")
	}
	durHist, ok := durMetric.Data.(metricdata.Histogram[float64])
	if !ok {
		t.Fatalf("ucp.client.duration data type = %T, want Histogram[float64]", durMetric.Data)
	}
	if len(durHist.DataPoints) != 2 {
		t.Fatalf("ucp.client.duration datapoints = %d, want 2", len(durHist.DataPoints))
	}
	for _, dp := range durHist.DataPoints {
		if dp.Count != 1 {
			t.Fatalf("ucp.client.duration datapoint count = %d, want 1", dp.Count)
		}
		if !dp.Attributes.HasValue("ucp.transport") ||
			!dp.Attributes.HasValue("ucp.operation") ||
			!dp.Attributes.HasValue("ucp.recoverable_decline") {
			t.Fatalf("ucp.client.duration missing required attributes: %v", dp.Attributes)
		}
	}

	srvDurMetric, ok := findMetric(rm, ucpotel.MetricServerDuration)
	if !ok {
		t.Fatal("missing metric ucp.server.duration")
	}
	if srvDurMetric.Unit != "s" {
		t.Fatalf("ucp.server.duration unit = %q, want %q", srvDurMetric.Unit, "s")
	}
	srvDurHist, ok := srvDurMetric.Data.(metricdata.Histogram[float64])
	if !ok {
		t.Fatalf("ucp.server.duration data type = %T, want Histogram[float64]", srvDurMetric.Data)
	}
	if len(srvDurHist.DataPoints) != 1 {
		t.Fatalf("ucp.server.duration datapoints = %d, want 1", len(srvDurHist.DataPoints))
	}
	if srvDurHist.DataPoints[0].Count != 1 {
		t.Fatalf("ucp.server.duration datapoint count = %d, want 1", srvDurHist.DataPoints[0].Count)
	}
	if !srvDurHist.DataPoints[0].Attributes.HasValue("ucp.transport") ||
		!srvDurHist.DataPoints[0].Attributes.HasValue("ucp.operation") ||
		!srvDurHist.DataPoints[0].Attributes.HasValue("ucp.recoverable_decline") {
		t.Fatalf("ucp.server.duration missing required attributes: %v", srvDurHist.DataPoints[0].Attributes)
	}

	whMetric, ok := findMetric(rm, "ucp.webhook.deliveries")
	if !ok {
		t.Fatal("missing metric ucp.webhook.deliveries")
	}
	whSum, ok := whMetric.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("ucp.webhook.deliveries data type = %T, want Sum[int64]", whMetric.Data)
	}
	if totalDeliveries := sumInt64(whSum.DataPoints); totalDeliveries != 2 {
		t.Fatalf("ucp.webhook.deliveries total = %d, want 2", totalDeliveries)
	}

	// Verify unknown webhook event_type is capped to "other" on metric attributes.
	hook.OnWebhook(t.Context(), ucptelemetry.WebhookEvent{
		Direction:  "inbound",
		EventID:    "evt_custom",
		EventType:  "untrusted.high_cardinality.12345",
		Attempt:    1,
		StatusCode: 422,
		Duration:   2 * time.Millisecond,
	})
	var rm2 metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm2); err != nil {
		t.Fatalf("Collect(2) failed: %v", err)
	}
	whMetric2, ok := findMetric(rm2, "ucp.webhook.deliveries")
	if !ok {
		t.Fatal("missing metric ucp.webhook.deliveries on second collect")
	}
	whSum2 := whMetric2.Data.(metricdata.Sum[int64])
	foundOther := false
	for _, dp := range whSum2.DataPoints {
		if v, ok := dp.Attributes.Value("ucp.webhook.event_type"); ok {
			if v.AsString() == "untrusted.high_cardinality.12345" {
				t.Fatal("untrusted high-cardinality event_type leaked into metric attributes")
			}
			if v.AsString() == "other" {
				foundOther = true
			}
		}
	}
	if !foundOther {
		t.Fatal("expected unknown webhook event_type to be bucketed as \"other\"")
	}
}

func TestTraceHierarchyAgentProxyMerchantAP2VerifyWebhook(t *testing.T) {
	t.Parallel()

	const (
		merchantURL = "https://merchant.example"
		proxyURL    = "https://proxy.example"
		agentURL    = "https://agent.example"
	)

	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		t.Run(string(kind), func(t *testing.T) {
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
				agent.WithUCPHook(ucpHook),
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
				merchant.WithRequireSignatures(false),
			)
			if err != nil {
				t.Fatalf("merchant.NewServer: %v", err)
			}
			t.Cleanup(func() { _ = mSrv.Close() })
			merchantHandler = mSrv

			pFetcher := discovery.NewFetcher(
				discovery.WithHTTPClient(httpClient),
				discovery.WithTelemetryHook(ucpHook),
			)
			ap2ProxyCfg := ap2bridge.CheckoutMiddlewareConfig{
				ExpectedMerchantID: mSrv.MerchantID(),
				ExpectedAudience:   mSrv.MerchantID(),
				TenantID:           mSrv.MerchantID(),
				ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
					return userJWK, runner.AP2PublicJWK(), nil
				},
				VerifyOptions: verify.ChainVerifyOptions{
					Observer: ap2Obs,
				},
				Telemetry: ucpHook,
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
					transport.WithTelemetryHook(ucpHook),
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
					transport.WithTelemetryHook(ucpHook),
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
				Subject:            "agent:otel-hierarchy",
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

			if _, err := runner.RunAutonomousCheckout(t.Context(), agent.CheckoutConfig{
				MerchantURL:        proxyURL,
				MerchantID:         mSrv.MerchantID(),
				Transport:          kind,
				OpenCheckoutVDC:    delegated.OpenCheckoutVDC,
				OpenPaymentVDC:     delegated.OpenPaymentVDC,
				ProcessorPublicKey: mSrv.ProcessorPublicKey(),
			}); err != nil {
				t.Fatalf("RunAutonomousCheckout(%s): %v", kind, err)
			}

			// Flush async webhook deliveries before reading exported spans.
			if err := mSrv.FlushWebhooks(t.Context()); err != nil {
				t.Fatalf("mSrv.FlushWebhooks: %v", err)
			}

			spans := spanExporter.GetSpans()
			assertUnbrokenTraceChain(t, kind, spans)
		})
	}
}

func assertUnbrokenTraceChain(t *testing.T, kind transport.TransportKind, spans tracetest.SpanStubs) {
	t.Helper()

	var agentSpan *tracetest.SpanStub
	for i := range spans {
		sp := &spans[i]
		if sp.Name == ucpotel.SpanTransportCall &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.role", "client")) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.transport", string(kind))) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.operation", transport.OpCompleteCheckout)) {
			agentSpan = sp
			break
		}
	}
	if agentSpan == nil {
		t.Fatalf("missing Agent client complete_checkout span for %s", kind)
	}
	traceID := agentSpan.SpanContext.TraceID()

	// Find Proxy and Merchant server spans.
	// On REST, Proxy injects its own span into HTTP headers so Merchant.Parent == Proxy.SpanID.
	// On MCP, mcpProxy forwards the original JSON-RPC _meta.traceparent (Agent.SpanID) alongside
	// the Proxy HTTP traceparent, and mcp.Server extracts _meta last, so Merchant may parent under
	// either Proxy.SpanID or Agent.SpanID while sharing the exact same TraceID.
	var serverSpans []*tracetest.SpanStub
	for i := range spans {
		sp := &spans[i]
		if sp.Name == ucpotel.SpanTransportCall &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.role", "server")) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.operation", transport.OpCompleteCheckout)) {
			serverSpans = append(serverSpans, sp)
		}
	}
	if len(serverSpans) < 2 {
		t.Fatalf("expected at least 2 server complete_checkout spans (Proxy + Merchant), got %d", len(serverSpans))
	}

	var proxySpan *tracetest.SpanStub
	for _, sp := range serverSpans {
		if sp.Parent.SpanID() == agentSpan.SpanContext.SpanID() && sp.SpanContext.TraceID() == traceID {
			// Prefer the span that does NOT directly parent AP2Bridge/WebhookOutbound as Proxy when both exist.
			proxySpan = sp
			break
		}
	}
	if proxySpan == nil {
		t.Fatalf("missing Proxy server complete_checkout span parented by Agent span %s", agentSpan.SpanContext.SpanID())
	}

	// Find the Merchant server span (the server span that parents the outbound webhook + AP2Bridge).
	var merchantSpan *tracetest.SpanStub
	for _, sp := range serverSpans {
		if kind == transport.TransportREST {
			if sp.Parent.SpanID() == proxySpan.SpanContext.SpanID() {
				merchantSpan = sp
				break
			}
		} else {
			// Identify whichever server span parents the outbound webhook.
			for j := range spans {
				wsp := &spans[j]
				if wsp.Name == ucpotel.SpanWebhookDeliver &&
					spanHasAttr(wsp.Attributes, attribute.String("ucp.webhook.direction", "outbound")) &&
					wsp.Parent.SpanID() == sp.SpanContext.SpanID() {
					merchantSpan = sp
					break
				}
			}
			if merchantSpan != nil {
				break
			}
		}
	}
	if merchantSpan == nil {
		t.Fatalf("missing Merchant server complete_checkout span for %s (proxy=%s)", kind, proxySpan.SpanContext.SpanID())
	}
	if merchantSpan.SpanContext.TraceID() != traceID {
		t.Fatalf("Merchant TraceID = %s, want %s", merchantSpan.SpanContext.TraceID(), traceID)
	}
	if kind == transport.TransportREST && merchantSpan.Parent.SpanID() != proxySpan.SpanContext.SpanID() {
		t.Fatalf("REST Merchant Parent.SpanID = %s, want Proxy SpanID %s", merchantSpan.Parent.SpanID(), proxySpan.SpanContext.SpanID())
	}
	if merchantSpan.Parent.SpanID() != proxySpan.SpanContext.SpanID() && merchantSpan.Parent.SpanID() != agentSpan.SpanContext.SpanID() {
		t.Fatalf("Merchant Parent.SpanID = %s, want Proxy (%s) or Agent (%s)",
			merchantSpan.Parent.SpanID(), proxySpan.SpanContext.SpanID(), agentSpan.SpanContext.SpanID())
	}
	// On MCP, if Merchant matched the first Agent-parented span, pick the other Agent-parented server span as Proxy.
	if merchantSpan == proxySpan {
		for _, sp := range serverSpans {
			if sp != merchantSpan && sp.Parent.SpanID() == agentSpan.SpanContext.SpanID() {
				proxySpan = sp
				break
			}
		}
		if merchantSpan == proxySpan {
			t.Fatalf("expected distinct Proxy and Merchant server spans for %s", kind)
		}
	}

	// Find AP2Bridge span parented by Merchant span, then AP2 Verify span parented by AP2Bridge span.
	var bridgeSpan *tracetest.SpanStub
	for i := range spans {
		sp := &spans[i]
		if sp.Name == ucpotel.SpanAP2Bridge &&
			sp.Parent.SpanID() == merchantSpan.SpanContext.SpanID() {
			bridgeSpan = sp
			break
		}
	}
	if bridgeSpan == nil {
		t.Fatalf("missing %s span parented by Merchant span %s", ucpotel.SpanAP2Bridge, merchantSpan.SpanContext.SpanID())
	}
	if bridgeSpan.SpanContext.TraceID() != traceID {
		t.Fatalf("AP2Bridge TraceID = %s, want %s", bridgeSpan.SpanContext.TraceID(), traceID)
	}

	var ap2VerifySpan *tracetest.SpanStub
	for i := range spans {
		sp := &spans[i]
		if sp.Name == ap2otel.SpanVerifyChain &&
			spanHasAttr(sp.Attributes, attribute.String("ap2.mode", "autonomous")) &&
			spanHasAttr(sp.Attributes, attribute.String("ap2.outcome", "success")) &&
			sp.Parent.SpanID() == bridgeSpan.SpanContext.SpanID() {
			ap2VerifySpan = sp
			break
		}
	}
	if ap2VerifySpan == nil {
		t.Fatalf("missing %s span parented by AP2Bridge span %s", ap2otel.SpanVerifyChain, bridgeSpan.SpanContext.SpanID())
	}
	if ap2VerifySpan.SpanContext.TraceID() != traceID {
		t.Fatalf("AP2Verify TraceID = %s, want %s", ap2VerifySpan.SpanContext.TraceID(), traceID)
	}

	// Find Outbound Webhook span parented by Merchant span, then Inbound Webhook span parented by Outbound Webhook span.
	var whOutSpan *tracetest.SpanStub
	for i := range spans {
		sp := &spans[i]
		if sp.Name == ucpotel.SpanWebhookDeliver &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.direction", "outbound")) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.event_type", webhooks.EventOrderCreated)) &&
			sp.Parent.SpanID() == merchantSpan.SpanContext.SpanID() {
			whOutSpan = sp
			break
		}
	}
	if whOutSpan == nil {
		t.Fatalf("missing outbound webhook span parented by Merchant span %s", merchantSpan.SpanContext.SpanID())
	}
	if whOutSpan.SpanContext.TraceID() != traceID {
		t.Fatalf("WebhookOutbound TraceID = %s, want %s", whOutSpan.SpanContext.TraceID(), traceID)
	}

	var whInSpan *tracetest.SpanStub
	for i := range spans {
		sp := &spans[i]
		if sp.Name == ucpotel.SpanWebhookDeliver &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.direction", "inbound")) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.webhook.event_type", webhooks.EventOrderCreated)) &&
			sp.Parent.SpanID() == whOutSpan.SpanContext.SpanID() {
			whInSpan = sp
			break
		}
	}
	if whInSpan == nil {
		t.Fatalf("missing inbound webhook span parented by Outbound Webhook span %s", whOutSpan.SpanContext.SpanID())
	}
	if whInSpan.SpanContext.TraceID() != traceID {
		t.Fatalf("WebhookInbound TraceID = %s, want %s", whInSpan.SpanContext.TraceID(), traceID)
	}
}

func TestIdentityLinkingOTelSDKAttributesAndNoSecretLeakage(t *testing.T) {
	t.Parallel()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(t.Context()) })

	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	const (
		secretBearerToken = "tok_otel_secret_value_XYZ"
		badBearerToken    = "tok_otel_bad_secret_ABC"
		buyerSubPII       = "usr_sensitive_subject_999"
	)

	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL("https://merchant.example"),
		ucpcheck.WithRequireUCPAgent(false),
		ucpcheck.WithTelemetryHook(ucpHook),
		ucpcheck.WithIdentityLinking(ucpcheck.IdentityLinkingOptions{
			RequireIdentityOps: []string{transport.OpCreateCheckout},
		}),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	srv.RegisterAccessToken(secretBearerToken, &identity.LinkedIdentity{
		Subject: buyerSubPII,
		Issuer:  "https://merchant.example",
		Scopes:  []string{identity.ScopeCheckoutManage},
		Claims:  map[string]any{"email": "buyer-pii@example.com"},
	})
	ts := httptest.NewTestServer(t, srv)

	req := &schema.CreateCheckoutRequest{
		Currency: "USD",
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1},
		},
	}

	// Authenticated call.
	authClient, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(ts.Client()),
		rest.WithBearerToken(secretBearerToken),
		rest.WithTelemetryHook(ucpHook),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(auth): %v", err)
	}
	if _, err := authClient.CreateCheckout(t.Context(), req); err != nil {
		t.Fatalf("CreateCheckout(auth): %v", err)
	}

	// Rejected invalid token call.
	badClient, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(ts.Client()),
		rest.WithBearerToken(badBearerToken),
		rest.WithTelemetryHook(ucpHook),
	)
	if err != nil {
		t.Fatalf("rest.NewClient(bad): %v", err)
	}
	if _, err := badClient.CreateCheckout(t.Context(), req); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("CreateCheckout(bad) err = %v, want identity.ErrInvalidToken", err)
	}

	spans := spanExporter.GetSpans()
	var sawAuthSpan, sawInvalidSpan bool
	for _, sp := range spans {
		if spanHasAttr(sp.Attributes, attribute.String("ucp.role", "server")) &&
			spanHasAttr(sp.Attributes, attribute.Bool("ucp.identity_linked", true)) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.auth_outcome", ucptelemetry.AuthOutcomeAuthenticated)) {
			sawAuthSpan = true
		}
		if spanHasAttr(sp.Attributes, attribute.String("ucp.role", "server")) &&
			spanHasAttr(sp.Attributes, attribute.Bool("ucp.identity_linked", false)) &&
			spanHasAttr(sp.Attributes, attribute.String("ucp.auth_outcome", ucptelemetry.AuthOutcomeInvalidToken)) {
			sawInvalidSpan = true
		}
		for _, kv := range sp.Attributes {
			val := kv.Value.String()
			for _, forbidden := range []string{secretBearerToken, badBearerToken, buyerSubPII, "buyer-pii@example.com"} {
				if strings.Contains(val, forbidden) {
					t.Fatalf("span %q leaked %q in attribute %s=%q", sp.Name, forbidden, kv.Key, val)
				}
			}
		}
		for _, forbidden := range []string{secretBearerToken, badBearerToken, buyerSubPII, "buyer-pii@example.com"} {
			if strings.Contains(sp.Status.Description, forbidden) {
				t.Fatalf("span %q leaked %q in status description %q", sp.Name, forbidden, sp.Status.Description)
			}
		}
	}
	if !sawAuthSpan || !sawInvalidSpan {
		t.Fatalf("missing expected OTel SDK identity spans: auth=%v invalid=%v", sawAuthSpan, sawInvalidSpan)
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect(): %v", err)
	}
	srvDur, ok := findMetric(rm, ucpotel.MetricServerDuration)
	if !ok {
		t.Fatal("missing ucp.server.duration metric")
	}
	hist := srvDur.Data.(metricdata.Histogram[float64])
	for _, dp := range hist.DataPoints {
		for _, kv := range dp.Attributes.ToSlice() {
			val := kv.Value.String()
			for _, forbidden := range []string{secretBearerToken, badBearerToken, buyerSubPII, "buyer-pii@example.com"} {
				if strings.Contains(val, forbidden) {
					t.Fatalf("metric leaked %q in %s=%q", forbidden, kv.Key, val)
				}
			}
		}
	}
}
