// Command ucp-merchant-server runs a conformant UCP 2026-08-25 merchant server
// defaulting to http://127.0.0.1:8080 loopback mode (with optional -tls),
// exposing /.well-known/ucp, REST (/ucp/...), and MCP (/mcp) endpoints with
// Discounts, Loyalty, ucp/ap2bridge authorization/verification/receipts,
// OpenTelemetry stdout export (ap2otel + ucpotel), and asynchronous RFC 9421
// signed order lifecycle webhooks.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/telemetry"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	ucptelemetry "github.com/abcubed3/ucp-ap2-go/ucp/telemetry"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "ucp-merchant-server: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	var (
		addr        = flag.String("addr", merchant.DefaultLoopbackAddr, "Listen address (defaults to 127.0.0.1:8080)")
		useTLS      = flag.Bool("tls", false, "Serve over HTTPS with an ephemeral localhost TLS certificate")
		tlsCertOut  = flag.String("tls-cert-out", "", "Path to write ephemeral TLS certificate PEM when -tls is enabled (defaults to a temp file)")
		baseURL     = flag.String("base-url", "", "Public base URL (defaults to http(s)://<listen-addr>)")
		webhookURL  = flag.String("webhook-url", "", "Optional static order.created webhook receiver URL")
		userJWKJSON = flag.String("user-jwk", "", "Optional trusted buyer root public JWK JSON")
		allowPriv   = flag.Bool("allow-private", false, "Allow private network targets beyond localhost loopback")
		requireSigs = flag.Bool("require-sigs", true, "Enforce RFC 9421 request signatures on REST/MCP")
		debugLog    = flag.Bool("debug", false, "Enable verbose debug slog diagnostics")
		enableOTel  = flag.Bool("otel", false, "Also export OpenTelemetry traces and metrics to stdout")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	logLevel := slog.LevelInfo
	if *debugLog {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))

	var (
		ap2Obs       telemetry.Observer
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

		ap2Obs = ap2otel.NewObserver(
			ap2otel.WithTracerProvider(tp),
			ap2otel.WithMeterProvider(mp),
		)
		ucpHook = ucpotel.NewHook(
			ucpotel.WithTracerProvider(tp),
			ucpotel.WithMeterProvider(mp),
		)
	}

	userJWK, err := parseOrDemoUserJWK(*userJWKJSON, logger)
	if err != nil {
		return err
	}

	ln, detectedBase, leafCert, err := merchant.ListenLoopback(ctx, *addr, *useTLS)
	if err != nil {
		return err
	}

	var certPath string
	if *useTLS {
		certPath, err = merchant.WriteCertPEM(*tlsCertOut, leafCert)
		if err != nil {
			_ = ln.Close()
			return err
		}
		if strings.TrimSpace(*tlsCertOut) == "" {
			defer func() { _ = os.Remove(certPath) }()
		}
	}

	advertisedBase := strings.TrimSuffix(*baseURL, "/")
	if advertisedBase == "" {
		advertisedBase = detectedBase
	}

	fetcher := discovery.NewFetcher(
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithAllowPrivateNetworks(*allowPriv),
		discovery.WithTelemetryHook(ucptelemetry.NewMultiHook(ucpHook, ucptelemetry.NewSlogHook(logger, ucptelemetry.WithSlogDebug(*debugLog)))),
	)

	srvOpts := []merchant.Option{
		merchant.WithBaseURL(advertisedBase),
		merchant.WithUserPublicKey(userJWK),
		merchant.WithProfileFetcher(fetcher),
		merchant.WithAllowInsecureLoopback(true),
		merchant.WithAllowPrivateNetworks(*allowPriv),
		merchant.WithLogger(logger),
		merchant.WithAP2Observer(ap2Obs),
		merchant.WithUCPHook(ucpHook),
		merchant.WithRequireSignatures(*requireSigs),
	}
	if *webhookURL != "" {
		srvOpts = append(srvOpts, merchant.WithWebhookURL(*webhookURL))
	}

	mSrv, err := merchant.NewServer(srvOpts...)
	if err != nil {
		_ = ln.Close()
		return err
	}

	httpSrv := &http.Server{
		Handler:           mSrv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logArgs := []any{
			"addr", ln.Addr().String(),
			"tls", *useTLS,
			"well_known", advertisedBase + "/.well-known/ucp",
			"rest", mSrv.RESTEndpoint(),
			"mcp", mSrv.MCPEndpoint(),
		}
		if certPath != "" {
			logArgs = append(logArgs, "tls_cert", certPath)
		}
		logger.Info("ucp merchant server listening", logArgs...)
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var runErr error
	select {
	case err := <-errCh:
		runErr = err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		runErr = httpSrv.Shutdown(shutdownCtx)
	}

	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if flushErr := mSrv.FlushWebhooks(flushCtx); flushErr != nil && runErr == nil {
		runErr = flushErr
	}
	if closeErr := mSrv.Close(); closeErr != nil && runErr == nil {
		runErr = closeErr
	}

	if metricReader != nil {
		var rm metricdata.ResourceMetrics
		if err := metricReader.Collect(context.Background(), &rm); err == nil {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"otel_metrics_scopes": len(rm.ScopeMetrics),
				"well_known_hits":     mSrv.WellKnownHits(),
				"webhook_acks":        len(mSrv.WebhookAcks()),
			})
		}
	}
	return runErr
}

func parseOrDemoUserJWK(raw string, logger *slog.Logger) (*vdc.JWK, error) {
	if strings.TrimSpace(raw) != "" {
		var jwk vdc.JWK
		if err := json.Unmarshal([]byte(raw), &jwk); err != nil {
			return nil, fmt.Errorf("decoding -user-jwk: %w", err)
		}
		if _, err := jwk.PublicKey(); err != nil {
			return nil, fmt.Errorf("validating -user-jwk: %w", err)
		}
		return &jwk, nil
	}
	_, jwk, err := merchant.DemoUserKey()
	if err != nil {
		return nil, err
	}
	logger.Warn("no -user-jwk supplied; using built-in demo buyer trust anchor (pass -user-jwk for custom agents)")
	return jwk, nil
}
