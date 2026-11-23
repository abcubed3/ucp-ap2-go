package otel_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	ap2telemetry "github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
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

	// Run real ap2/verify Direct verification (success + failure) wired to obs.
	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(): %v", err)
	}

	now := time.Unix(1750000000, 0)
	payload := []byte(`{"currency":"USD","id":"chk_otel_1","total":{"amount_minor":2500,"currency":"USD"}}`)
	sum := sha256.Sum256(payload)
	checkoutHash := base64.RawURLEncoding.EncodeToString(sum[:])

	cc, err := mandate.NewClosedCheckoutMandateBuilder().
		MandateID("mnd_cc_otel").
		CheckoutID("chk_otel_1").
		MerchantID("merchant.example.com").
		CheckoutHash(checkoutHash).
		Total(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(cc): %v", err)
	}
	ccClaims, _ := vdc.ClaimsMap(cc)
	ccClaims["exp"] = now.Add(15 * time.Minute).Unix()
	ccToken, err := vdc.IssueSDJWT(userPriv, ccClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(cc): %v", err)
	}

	cp, err := mandate.NewClosedPaymentMandateBuilder().
		MandateID("mnd_cp_otel").
		MerchantID("merchant.example.com").
		CheckoutMandateHash(vdc.DigestToken(ccToken)).
		Amount(mandate.Money{AmountMinor: 2500, Currency: "USD"}).
		Instrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("Build(cp): %v", err)
	}
	cpClaims, _ := vdc.ClaimsMap(cp)
	cpClaims["exp"] = now.Add(15 * time.Minute).Unix()
	cpToken, err := vdc.IssueSDJWT(userPriv, cpClaims, vdc.IssueOptions{})
	if err != nil {
		t.Fatalf("IssueSDJWT(cp): %v", err)
	}

	tick := 0
	clock := func() time.Time {
		tick++
		return now.Add(time.Duration(tick) * 25 * time.Millisecond)
	}

	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  ccToken,
		ClosedPaymentVDC:   cpToken,
		CheckoutPayload:    payload,
		UserPublicKey:      userJWK,
		ExpectedMerchantID: "merchant.example.com",
	}, verify.VerifyOptions{
		Clock:    clock,
		Observer: obs,
		Context:  t.Context(),
	}); err != nil {
		t.Fatalf("VerifyDirect(valid) failed: %v", err)
	}

	// Trigger a deterministic failure (tampered checkout payload).
	if _, err := verify.VerifyDirect(verify.DirectInput{
		ClosedCheckoutVDC:  ccToken,
		ClosedPaymentVDC:   cpToken,
		CheckoutPayload:    []byte(`{"currency":"USD","id":"chk_otel_1","total":{"amount_minor":9999,"currency":"USD"}}`),
		UserPublicKey:      userJWK,
		ExpectedMerchantID: "merchant.example.com",
	}, verify.VerifyOptions{
		Clock:    clock,
		Observer: obs,
		Context:  t.Context(),
	}); !errors.Is(err, verify.ErrCheckoutDigestMismatch) {
		t.Fatalf("VerifyDirect(tampered) = %v, want ErrCheckoutDigestMismatch", err)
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
	merchant := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
				{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
			},
		},
	}
	agent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: []discovery.Capability{
				{Name: schema.CapabilityCheckoutID, Version: schema.SpecVersion},
				{Name: schema.AP2MandateExtensionID, Version: schema.SpecVersion, Extends: []string{schema.CapabilityCheckoutID}},
			},
		},
	}
	if _, err := negotiate.IntersectContext(
		t.Context(),
		merchant,
		agent,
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
	// Last webhook span had Err != nil so must carry codes.Error.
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
	var totalHits int64
	for _, dp := range cacheSum.DataPoints {
		totalHits += dp.Value
	}
	if totalHits != 2 {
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
	var totalDeliveries int64
	for _, dp := range whSum.DataPoints {
		totalDeliveries += dp.Value
	}
	if totalDeliveries != 2 {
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
