// Command ucp-agent-checkout demonstrates an autonomous UCP 2026-08-25 + AP2 v0.2
// shopping agent performing cached /.well-known/ucp discovery (with ETag
// revalidation), capability + Discounts/Loyalty negotiation, cart-to-checkout
// conversion, VerifyMerchantAuthorization, AP2 Autonomous Open->Closed Mandate
// completion, CheckoutReceipt/PaymentReceipt verification, signed order.created
// webhook acknowledgment, and OpenTelemetry span/metric recording.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/examples/agent"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "ucp-agent-checkout: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	transportFlag := flag.String("transport", "both", "Transport to execute: rest, mcp, or both")
	flag.Parse()

	var kinds []transport.TransportKind
	switch *transportFlag {
	case "rest":
		kinds = []transport.TransportKind{transport.TransportREST}
	case "mcp":
		kinds = []transport.TransportKind{transport.TransportMCP}
	case "both":
		kinds = []transport.TransportKind{transport.TransportREST, transport.TransportMCP}
	default:
		return fmt.Errorf("unsupported -transport %q (expected rest, mcp, or both)", *transportFlag)
	}

	const (
		merchantURL = "https://merchant.example"
		agentURL    = "https://agent.example"
	)

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	defer func() { _ = mp.Shutdown(context.Background()) }()

	ap2Obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
	)
	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating user key: %w", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		return err
	}

	router := &hostRouter{hosts: make(map[string]http.Handler)}
	httpClient := &http.Client{Transport: router}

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
		return err
	}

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
		return err
	}

	router.hosts["merchant.example"] = mSrv
	router.hosts["agent.example"] = runner

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:autonomous-shopper",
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
		return err
	}

	for i, kind := range kinds {
		res, err := runner.RunAutonomousCheckout(ctx, agent.CheckoutConfig{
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
				if i == 0 {
					discMu.Lock()
					discNow = time.Now().UTC()
					discMu.Unlock()
				}
			},
		})
		if err != nil {
			return fmt.Errorf("%s checkout failed: %w", kind, err)
		}

		fmt.Printf(
			"Completed [%s] checkout=%s order=%s total=%d %s loyalty_earned=%d receipt_txn=%s well_known_hits=%d webhooks=%d\n",
			kind,
			res.CompletedCheckout.ID,
			res.CompletedCheckout.Order.ID,
			res.VerifiedReceipts.Checkout.Total.AmountMinor,
			res.VerifiedReceipts.Checkout.Total.Currency,
			res.CompletedCheckout.Loyalty.PointsEarned,
			res.VerifiedReceipts.Payment.TransactionID,
			mSrv.WellKnownHits(),
			len(runner.ReceivedWebhooks()),
		)
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(ctx, &rm); err != nil {
		return fmt.Errorf("collecting OpenTelemetry metrics: %w", err)
	}
	fmt.Printf("Telemetry recorded: spans=%d scope_metrics=%d\n", len(spanExporter.GetSpans()), len(rm.ScopeMetrics))
	return nil
}

type hostRouter struct {
	hosts map[string]http.Handler
}

func (hr *hostRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	h, ok := hr.hosts[req.URL.Host]
	if !ok {
		return nil, fmt.Errorf("no handler registered for host %q", req.URL.Host)
	}
	cloned := req.Clone(req.Context())
	if cloned.Host == "" {
		cloned.Host = req.URL.Host
	}
	if cloned.RequestURI == "" {
		cloned.RequestURI = req.URL.RequestURI()
	}
	rec := &responseRecorder{
		header: make(http.Header),
		status: http.StatusOK,
	}
	h.ServeHTTP(rec, cloned)
	return &http.Response{
		StatusCode: rec.status,
		Status:     fmt.Sprintf("%d %s", rec.status, http.StatusText(rec.status)),
		Header:     rec.header.Clone(),
		Body:       io.NopCloser(bytes.NewReader(rec.body.Bytes())),
		Request:    cloned,
	}, nil
}

type responseRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *responseRecorder) Header() http.Header         { return r.header }
func (r *responseRecorder) WriteHeader(statusCode int)  { r.status = statusCode }
func (r *responseRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }
