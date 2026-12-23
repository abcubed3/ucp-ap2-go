// Command ucp-agent-checkout runs an autonomous UCP 2026-08-25 + AP2 v0.2
// shopping agent against a live merchant server (defaulting to
// http://127.0.0.1:8080), performing cached /.well-known/ucp discovery (with
// ETag revalidation), capability + Discounts/Loyalty negotiation, cart-to-checkout
// conversion, VerifyMerchantAuthorization, AP2 Autonomous Open->Closed Mandate
// completion, CheckoutReceipt/PaymentReceipt verification, bounded-wait signed
// order.created webhook receipt, and OpenTelemetry stdout export.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/examples/agent"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "ucp-agent-checkout: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	var (
		merchantFlag   = flag.String("merchant", "http://"+merchant.DefaultLoopbackAddr, "Target merchant base URL")
		merchantIDFlag = flag.String("merchant-id", "", "Expected AP2 merchant ID (defaults to -merchant)")
		caCertFlag     = flag.String("ca-cert", "", "Path to PEM CA/server certificate to trust for HTTPS merchant endpoints")
		listenFlag     = flag.String("listen", "127.0.0.1:0", "Local loopback listen address for agent profile & webhook receiver")
		transportFlag  = flag.String("transport", "both", "Transport to execute: rest, mcp, or both")
		threeDSFlag    = flag.Bool("three-ds", false, "Trigger 3DS Challenge complete_in_progress + Embedded Action reconciliation")
		webhookWait    = flag.Duration("webhook-wait", 5*time.Second, "Bounded wait duration for inbound order.created webhooks")
		debugLog       = flag.Bool("debug", false, "Enable verbose debug slog diagnostics")
		enableOTel     = flag.Bool("otel", false, "Also export OpenTelemetry traces and metrics to stdout")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	merchantURL := strings.TrimSuffix(strings.TrimSpace(*merchantFlag), "/")
	if merchantURL == "" {
		return errors.New("-merchant is required")
	}
	merchantID := strings.TrimSpace(*merchantIDFlag)
	if merchantID == "" {
		merchantID = merchantURL
	}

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

	logLevel := slog.LevelInfo
	if *debugLog {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))

	var (
		ucpHook      ucptelemetry.Hook
		metricReader *sdkmetric.ManualReader
	)
	if *enableOTel {
		traceExp, err := stdouttrace.New(stdouttrace.WithWriter(os.Stdout))
		if err != nil {
			return fmt.Errorf("initializing stdout trace exporter: %w", err)
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(traceExp))
		defer func() { _ = tp.Shutdown(context.Background()) }()

		metricReader = sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
		defer func() { _ = mp.Shutdown(context.Background()) }()

		ucpHook = ucpotel.NewHook(
			ucpotel.WithTracerProvider(tp),
			ucpotel.WithMeterProvider(mp),
		)
	}

	userPriv, _, err := merchant.DemoUserKey()
	if err != nil {
		return err
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", *listenFlag)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", *listenFlag, err)
	}
	agentURL := "http://" + ln.Addr().String()

	var discMu sync.Mutex
	discNow := time.Now().UTC().Add(-65 * time.Second)
	discClock := func() time.Time {
		discMu.Lock()
		defer discMu.Unlock()
		return discNow
	}

	runnerOpts := []agent.Option{
		agent.WithBaseURL(agentURL),
		agent.WithAllowInsecureLoopback(true),
		agent.WithLogger(logger),
		agent.WithUCPHook(ucpHook),
		agent.WithDiscoveryClock(discClock),
	}
	if caCertPath := strings.TrimSpace(*caCertFlag); caCertPath != "" {
		tlsClient, tlsErr := merchant.NewTLSHTTPClientFromPEM(caCertPath)
		if tlsErr != nil {
			_ = ln.Close()
			return fmt.Errorf("loading -ca-cert: %w", tlsErr)
		}
		runnerOpts = append(runnerOpts, agent.WithHTTPClient(tlsClient))
	}

	runner, err := agent.NewRunner(runnerOpts...)
	if err != nil {
		_ = ln.Close()
		return err
	}

	agentHTTP := &http.Server{
		Handler:           runner,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	go func() {
		_ = agentHTTP.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = agentHTTP.Shutdown(shutdownCtx)
	}()

	now := time.Now().UTC()
	delegated, err := agent.DelegateOpenMandates(userPriv, runner.AP2PublicJWK(), agent.DelegationRequest{
		Issuer:             "did:web:buyer.example",
		Subject:            "agent:autonomous-shopper",
		PayerID:            "usr_alice_01",
		MaxAmount:          mandate.Amount{Amount: 25000, Currency: "USD"},
		AllowedMerchants:   []string{merchantID},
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
			MerchantURL:     merchantURL,
			MerchantID:      merchantID,
			Transport:       kind,
			OpenCheckoutVDC: delegated.OpenCheckoutVDC,
			OpenPaymentVDC:  delegated.OpenPaymentVDC,
			ItemID:          "sku_espresso",
			Quantity:        4,
			DiscountCodes:   []string{"SAVE10"},
			RequireThreeDS:  *threeDSFlag,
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
			"Completed [%s] checkout=%s order=%s order_id_rcpt=%s loyalty_earned=%d receipt_pay_id=%s three_ds=%v\n",
			kind,
			res.CompletedCheckout.ID,
			res.CompletedCheckout.Order.ID,
			res.VerifiedReceipts.Checkout.OrderID,
			res.CompletedCheckout.Loyalty.PointsEarned,
			res.VerifiedReceipts.Payment.PaymentID,
			res.ThreeDSReconciled,
		)
	}

	waitCtx, waitCancel := context.WithTimeout(ctx, *webhookWait)
	events, waitErr := runner.WaitForWebhooks(waitCtx, len(kinds))
	waitCancel()
	if waitErr != nil {
		return fmt.Errorf("waiting for %d order.created webhooks (received %d): %w", len(kinds), len(events), waitErr)
	}
	for _, ev := range events {
		fmt.Printf("Webhook received: event_id=%s type=%s order=%s checkout=%s\n",
			ev.EventID, ev.EventType, ev.OrderID, ev.CheckoutID)
	}

	if metricReader != nil {
		var rm metricdata.ResourceMetrics
		if err := metricReader.Collect(ctx, &rm); err != nil {
			return fmt.Errorf("collecting OpenTelemetry metrics: %w", err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"otel_metrics_scopes": len(rm.ScopeMetrics),
			"webhooks_received":   len(events),
		})
	}
	return nil
}
