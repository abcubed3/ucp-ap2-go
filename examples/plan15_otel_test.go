package examples_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type plan15RoundTripFunc func(*http.Request) (*http.Response, error)

func (f plan15RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type plan15CatalogSearchSvc struct {
	gotReqID string
}

func (s *plan15CatalogSearchSvc) SearchCatalog(ctx context.Context, _ *schema.CatalogSearchRequest) (*schema.CatalogSearchResponse, error) {
	s.gotReqID = transport.RequestIDFromContext(ctx)
	return &schema.CatalogSearchResponse{
		Items: []schema.CatalogItem{{ID: "sku_1", Title: "Sneaker", Price: schema.Money{Amount: 5000, Currency: "USD"}}},
	}, nil
}

func TestRequestIDEndToEndClientProxyServerTelemetry(t *testing.T) {
	t.Parallel()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(t.Context()) })

	otelHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	svc := &plan15CatalogSearchSvc{}
	serverHandler := rest.NewHandlerFromHandlers(
		transport.Handlers{CatalogSearch: svc},
		rest.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithTelemetryHook(otelHook),
		),
	)

	proxyHandler, err := proxy.NewRESTProxyHandler(
		"https://backend.example",
		proxy.WithRoundTripper(plan15RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			serverHandler.ServeHTTP(rec, r)
			return rec.Result(), nil
		})),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithTelemetryHook(otelHook),
		),
	)
	if err != nil {
		t.Fatalf("NewRESTProxyHandler: %v", err)
	}

	var echoedHeader string
	client, err := rest.NewClient(
		"https://edge.example",
		rest.WithAllowPrivateNetworks(true),
		rest.WithTelemetryHook(otelHook),
		rest.WithHTTPClient(&http.Client{
			Transport: plan15RoundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				proxyHandler.ServeHTTP(rec, r)
				resp := rec.Result()
				echoedHeader = resp.Header.Get(transport.HeaderRequestID)
				return resp, nil
			}),
		}),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}

	ctx := transport.ContextWithRequestID(t.Context(), "e2e-otel-req-88")
	resp, err := client.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Query: "sneaker"})
	if err != nil {
		t.Fatalf("SearchCatalogPage: %v", err)
	}
	if len(resp.Items) != 1 {
		t.Fatalf("unexpected items: %+v", resp.Items)
	}
	if svc.gotReqID != "e2e-otel-req-88" {
		t.Fatalf("server handler Request-Id = %q, want e2e-otel-req-88", svc.gotReqID)
	}
	if echoedHeader != "e2e-otel-req-88" {
		t.Fatalf("echoed proxy Request-Id = %q, want e2e-otel-req-88", echoedHeader)
	}

	// Verify client, proxy, and server spans all share the correlated ucp.request_id
	// and trace ID (W3C traceparent).
	spans := spanExporter.GetSpans()
	var transportSpans int
	var traceID string
	for _, sp := range spans {
		if sp.Name != ucpotel.SpanTransportCall {
			continue
		}
		transportSpans++
		if traceID == "" {
			traceID = sp.SpanContext.TraceID().String()
		} else if sp.SpanContext.TraceID().String() != traceID {
			t.Fatalf("span traceID = %s, want %s", sp.SpanContext.TraceID(), traceID)
		}
		var gotReqID string
		for _, attr := range sp.Attributes {
			if attr.Key == attribute.Key("ucp.request_id") {
				gotReqID = attr.Value.AsString()
			}
		}
		if gotReqID != "e2e-otel-req-88" {
			t.Fatalf("span %s ucp.request_id = %q, want e2e-otel-req-88", sp.Name, gotReqID)
		}
	}
	if transportSpans < 3 {
		t.Fatalf("expected >= 3 %s spans (client + proxy + server), got %d", ucpotel.SpanTransportCall, transportSpans)
	}

	// Verify ZERO exported metric data points contain ucp.request_id.
	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Histogram[float64]:
				for _, dp := range data.DataPoints {
					if dp.Attributes.HasValue(attribute.Key("ucp.request_id")) {
						t.Fatalf("histogram metric %s must not contain ucp.request_id attribute", m.Name)
					}
				}
			case metricdata.Sum[int64]:
				for _, dp := range data.DataPoints {
					if dp.Attributes.HasValue(attribute.Key("ucp.request_id")) {
						t.Fatalf("sum metric %s must not contain ucp.request_id attribute", m.Name)
					}
				}
			}
		}
	}
}
