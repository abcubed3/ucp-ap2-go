// Command ucp-merchant-server runs a conformant UCP 2026-08-25 merchant server
// over HTTPS exposing /.well-known/ucp, REST (/ucp/...), and MCP (/mcp)
// endpoints with Discounts, Loyalty, ap2bridge authorization/verification/receipts,
// OpenTelemetry instrumentation (ap2otel + ucpotel), and signed order lifecycle webhooks.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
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
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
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
		addr        = flag.String("addr", "127.0.0.1:8443", "HTTPS listen address")
		baseURL     = flag.String("base-url", "", "Public HTTPS base URL (defaults to https://<listen-addr>)")
		webhookURL  = flag.String("webhook-url", "", "Optional static order.created webhook receiver URL")
		userJWKJSON = flag.String("user-jwk", "", "Optional trusted buyer root public JWK JSON")
		allowPriv   = flag.Bool("allow-private", true, "Allow loopback/private network targets for local demos")
		requireSigs = flag.Bool("require-sigs", true, "Enforce RFC 9421 request signatures on REST/MCP")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()
	mp := sdkmetric.NewMeterProvider()
	defer func() { _ = mp.Shutdown(context.Background()) }()

	ap2Obs := ap2otel.NewObserver(
		ap2otel.WithTracerProvider(tp),
		ap2otel.WithMeterProvider(mp),
	)
	ucpHook := ucpotel.NewHook(
		ucpotel.WithTracerProvider(tp),
		ucpotel.WithMeterProvider(mp),
	)

	userJWK, err := parseOrGenerateUserJWK(*userJWKJSON, logger)
	if err != nil {
		return err
	}

	tlsCfg, _, err := merchant.NewLocalhostTLS("localhost")
	if err != nil {
		return err
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", *addr, err)
	}
	tlsLn := tls.NewListener(ln, tlsCfg)

	advertisedBase := strings.TrimSuffix(*baseURL, "/")
	if advertisedBase == "" {
		advertisedBase = "https://" + ln.Addr().String()
	}

	fetcher := discovery.NewFetcher(
		discovery.WithAllowPrivateNetworks(*allowPriv),
		discovery.WithTelemetryHook(ucpHook),
	)

	srvOpts := []merchant.Option{
		merchant.WithBaseURL(advertisedBase),
		merchant.WithUserPublicKey(userJWK),
		merchant.WithProfileFetcher(fetcher),
		merchant.WithAllowPrivateNetworks(*allowPriv),
		merchant.WithAP2Observer(ap2Obs),
		merchant.WithUCPHook(ucpHook),
		merchant.WithRequireSignatures(*requireSigs),
	}
	if *webhookURL != "" {
		srvOpts = append(srvOpts, merchant.WithWebhookURL(*webhookURL))
	}

	mSrv, err := merchant.NewServer(srvOpts...)
	if err != nil {
		_ = tlsLn.Close()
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
		logger.Info("ucp merchant server listening",
			"addr", ln.Addr().String(),
			"well_known", advertisedBase+"/.well-known/ucp",
			"rest", mSrv.RESTEndpoint(),
			"mcp", mSrv.MCPEndpoint(),
		)
		if err := httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}

func parseOrGenerateUserJWK(raw string, logger *slog.Logger) (*vdc.JWK, error) {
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
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral demo user key: %w", err)
	}
	jwk, err := vdc.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	logger.Warn("no -user-jwk supplied; using ephemeral trust anchor (pass -user-jwk for external agents)")
	return jwk, nil
}
