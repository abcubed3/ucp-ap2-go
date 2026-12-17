// Command ucp-reverse-proxy runs a UCP 2026-08-25 + AP2 v0.2 reverse-proxy
// gateway in front of an upstream REST and MCP backend. It serves
// /.well-known/ucp, verifies inbound RFC 9421 signatures, strips verified
// signature headers before forwarding, signs ap2.merchant_authorization,
// verifies AP2 mandates, attaches signed CheckoutReceipt/PaymentReceipt tokens,
// and emits OpenTelemetry stdout traces and metrics via ap2otel and ucpotel.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/examples/merchant"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	defaultProxyAddr      = "127.0.0.1:8081"
	proxySigningKeyID     = "proxy-k1"
	proxyProcessorKeyID   = "proxy-proc-k1"
	proxyProcessorID      = "proc.reverse-proxy.example"
	proxyWellKnownETag    = `"ucp-reverse-proxy-2026-08-25-v1"`
	upstreamFetchTimeout  = 2 * time.Second
	defaultSessionTimeout = 30 * time.Minute
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "ucp-reverse-proxy: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	var (
		addr          = flag.String("addr", defaultProxyAddr, "Listen address (defaults to 127.0.0.1:8081)")
		upstreamFlag  = flag.String("upstream", "http://"+merchant.DefaultLoopbackAddr, "Upstream backend base URL")
		baseURLFlag   = flag.String("base-url", "", "Public base URL advertised in /.well-known/ucp (defaults to http(s)://<listen-addr>)")
		merchantIDFlg = flag.String("merchant-id", "", "Expected AP2 merchant ID and audience (defaults to -base-url)")
		useTLS        = flag.Bool("tls", false, "Serve over HTTPS with an ephemeral localhost TLS certificate")
		tlsCertOut    = flag.String("tls-cert-out", "", "Path to write ephemeral TLS certificate PEM when -tls is enabled (defaults to a temp file)")
		requireSigs   = flag.Bool("require-sigs", true, "Enforce RFC 9421 request signatures on REST and MCP")
		userJWKJSON   = flag.String("user-jwk", "", "Optional trusted buyer root public JWK JSON")
		allowLoopback = flag.Bool("allow-loopback", true, "Allow plain HTTP loopback upstream and UCP-Agent profiles")
		allowPriv     = flag.Bool("allow-private", false, "Allow private network targets beyond localhost loopback")
	)
	flag.Parse()

	upstreamBase := strings.TrimSuffix(strings.TrimSpace(*upstreamFlag), "/")
	if upstreamBase == "" {
		return errors.New("-upstream is required")
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	traceExp, err := stdouttrace.New(stdouttrace.WithWriter(os.Stdout))
	if err != nil {
		return fmt.Errorf("initializing stdout trace exporter: %w", err)
	}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(traceExp))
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

	advertisedBase := strings.TrimSuffix(strings.TrimSpace(*baseURLFlag), "/")
	if advertisedBase == "" {
		advertisedBase = detectedBase
	}
	merchantID := strings.TrimSpace(*merchantIDFlg)
	if merchantID == "" {
		merchantID = advertisedBase
	}

	proxyPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("generating proxy ECDSA P-256 key: %w", err)
	}
	proxySigner, err := vdc.NewCachedPublicKeySigner(proxyPriv)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("wrapping proxy signer: %w", err)
	}
	proxyJWK, err := signing.ECDSAPublicKeyToJWK(proxySigningKeyID, &proxyPriv.PublicKey)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("encoding proxy signing JWK: %w", err)
	}

	procPub, procPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("generating proxy processor Ed25519 key: %w", err)
	}
	procVDCJWK, err := vdc.JWKFromPublicKey(procPub)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("encoding processor JWK: %w", err)
	}
	procVDCJWK.Kid = proxyProcessorKeyID
	procVDCJWK.Use = "sig"
	procSigningKey, err := ap2bridge.JWKToSigningKey(procVDCJWK)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("converting processor JWK to signing key: %w", err)
	}

	fetcher := discovery.NewFetcher(
		discovery.WithAllowInsecureLoopback(*allowLoopback),
		discovery.WithAllowPrivateNetworks(*allowPriv),
		discovery.WithTelemetryHook(ucpHook),
	)

	proxyProf := buildProxyProfile(ctx, fetcher, upstreamBase, advertisedBase, proxyJWK, procSigningKey, logger)

	sessionStore := transport.NewMemoryCheckoutSessionStore(0, 0, nil)
	idemStore := transport.NewMemoryIdempotencyStore(0, nil)
	redemptionGuard := ap2bridge.NewRedemptionGuard()
	mcpSessionStore := mcp.NewMemorySessionStore(0, nil)

	wrapperOpts := []transport.WrapperOption{
		transport.WithServerProfiles(proxyProf),
		transport.WithMerchantURL(advertisedBase),
		transport.WithProfileFetcher(fetcher),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithIdempotencyStore(idemStore),
		transport.WithTelemetryHook(ucpHook),
		transport.WithAllowInsecureLoopback(*allowLoopback),
	}

	ap2Cfg := ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:       proxySigner,
		MerchantKeyID:        proxySigningKeyID,
		ExpectedMerchantID:   merchantID,
		ExpectedAudience:     merchantID,
		TenantID:             merchantID,
		CheckoutSessionStore: sessionStore,
		RedemptionStore:      redemptionGuard,
		VerifyOptions: verify.ChainVerifyOptions{
			Observer: ap2Obs,
		},
		Telemetry: ucpHook,
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, nil, nil
		},
		IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			return issueProxyReceipts(proxySigner, procPriv, merchantID, rawCompleted, summary)
		},
	}

	upstreamREST := upstreamBase + "/ucp"
	upstreamMCP := upstreamBase + "/mcp"

	restProxy, err := proxy.NewRESTProxyHandler(
		upstreamREST,
		proxy.WithBasePath("/ucp"),
		proxy.WithAllowInsecureLoopback(*allowLoopback),
		proxy.WithAllowPrivateNetworks(*allowPriv),
		proxy.WithRequireSignatures(*requireSigs),
		proxy.WithWrapperOptions(wrapperOpts...),
		proxy.WithAP2Config(ap2Cfg),
	)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("creating REST proxy handler: %w", err)
	}

	mcpProxy, err := proxy.NewMCPProxyHandler(
		upstreamMCP,
		proxy.WithAllowInsecureLoopback(*allowLoopback),
		proxy.WithAllowPrivateNetworks(*allowPriv),
		proxy.WithRequireSignatures(*requireSigs),
		proxy.WithMCPSessionStore(mcpSessionStore),
		proxy.WithSessionTimeout(defaultSessionTimeout),
		proxy.WithWrapperOptions(wrapperOpts...),
		proxy.WithAP2Config(ap2Cfg),
	)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("creating MCP proxy handler: %w", err)
	}

	var wellKnownHits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/ucp", func(w http.ResponseWriter, r *http.Request) {
		wellKnownHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("ETag", proxyWellKnownETag)
		if r.Header.Get("If-None-Match") == proxyWellKnownETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_ = json.NewEncoder(w).Encode(proxyProf)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("/ucp/", restProxy)
	mux.Handle("/mcp", mcpProxy)

	httpSrv := &http.Server{
		Handler:           mux,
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
			"upstream", upstreamBase,
			"merchant_id", merchantID,
			"well_known", advertisedBase + "/.well-known/ucp",
			"rest", advertisedBase + "/ucp",
			"mcp", advertisedBase + "/mcp",
		}
		if certPath != "" {
			logArgs = append(logArgs, "tls_cert", certPath)
		}
		logger.Info("ucp reverse proxy listening", logArgs...)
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

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(context.Background(), &rm); err == nil {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"otel_metrics_scopes": len(rm.ScopeMetrics),
			"well_known_hits":     wellKnownHits.Load(),
		})
	}
	return runErr
}

func buildProxyProfile(
	ctx context.Context,
	fetcher *discovery.Fetcher,
	upstreamBase string,
	advertisedBase string,
	proxyJWK discovery.SigningKey,
	procSigningKey discovery.SigningKey,
	logger *slog.Logger,
) *discovery.Profile {
	fetchCtx, cancel := context.WithTimeout(ctx, upstreamFetchTimeout)
	defer cancel()

	var prof *discovery.Profile
	if upstreamProf, err := fetcher.FetchProfile(fetchCtx, upstreamBase); err == nil && upstreamProf != nil {
		prof = discovery.CloneProfile(upstreamProf)
	} else {
		logger.Warn("upstream /.well-known/ucp unavailable; advertising default UCP 2026-08-25 gateway profile",
			"upstream", upstreamBase,
			"error", err,
		)
		prof = defaultGatewayProfile(advertisedBase)
	}

	if prof.UCP.Services == nil {
		prof.UCP.Services = make(map[string][]discovery.ServiceBinding)
	}
	if prof.UCP.PaymentHandlers == nil {
		prof.UCP.PaymentHandlers = make(map[string][]discovery.PaymentHandlerEntry)
	}
	restSchema := "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json"
	mcpSchema := "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json"
	specURL := "https://ucp.dev/2026-08-25/specification/overview"
	existing := prof.UCP.Services[transport.DefaultShoppingService]
	updated := make([]discovery.ServiceBinding, 0, len(existing)+2)
	for _, b := range existing {
		if b.Spec != "" {
			specURL = b.Spec
		}
		switch b.Transport {
		case "rest":
			if b.Schema != "" {
				restSchema = b.Schema
			}
		case "mcp":
			if b.Schema != "" {
				mcpSchema = b.Schema
			}
		default:
			updated = append(updated, b)
		}
	}
	updated = append(updated,
		discovery.ServiceBinding{
			Version:   schema.SpecVersion,
			Spec:      specURL,
			Transport: "rest",
			Schema:    restSchema,
			Endpoint:  advertisedBase + "/ucp",
		},
		discovery.ServiceBinding{
			Version:   schema.SpecVersion,
			Spec:      specURL,
			Transport: "mcp",
			Schema:    mcpSchema,
			Endpoint:  advertisedBase + "/mcp",
		},
	)
	prof.UCP.Services[transport.DefaultShoppingService] = updated

	// Preserve any upstream signing keys (e.g., for upstream-signed order webhooks)
	// and append the gateway's own merchant and processor signing keys.
	prof.Keys = append(prof.Keys, proxyJWK, procSigningKey)
	return prof
}

func defaultGatewayProfile(baseURL string) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]discovery.ServiceBinding{
				transport.DefaultShoppingService: {
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json",
						Endpoint:  baseURL + "/ucp",
					},
					{
						Version:   schema.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "mcp",
						Schema:    "https://ucp.dev/2026-08-25/services/shopping/mcp.openrpc.json",
						Endpoint:  baseURL + "/mcp",
					},
				},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityCatalogSearchID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityCatalogLookupID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/catalog",
				}},
				schema.CapabilityLocationID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
				}},
				schema.CapabilityCartID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/cart",
				}},
				schema.CapabilityCheckoutID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
				}},
				schema.CapabilityOrderID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/order",
				}},
				schema.DiscountExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/discount",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.LoyaltyExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/loyalty",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
				schema.PaymentAuthenticationExtensionID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/payment/extensions/authentication/",
					Schema:  "https://ucp.dev/2026-08-25/schemas/payment_authentication.schema.json",
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}
}

func issueProxyReceipts(
	merchantSigner crypto.Signer,
	procKey ed25519.PrivateKey,
	merchantID string,
	rawCompleted []byte,
	summary *ap2bridge.VerifiedSummary,
) (string, string, error) {
	var completed schema.Checkout
	if err := json.Unmarshal(rawCompleted, &completed); err != nil {
		return "", "", fmt.Errorf("decoding completed checkout for receipts: %w", err)
	}
	if completed.Order == nil {
		return "", "", nil
	}
	orderID := completed.Order.ID
	issuedAt := time.Now().UTC().Unix()

	signedChkRcpt, err := receipt.SignCheckoutReceipt(merchantSigner, receipt.CheckoutReceipt{
		Status:    receipt.StatusSuccess,
		ISS:       merchantID,
		IAT:       issuedAt,
		Reference: summary.ClosedCheckoutReference,
		OrderID:   orderID,
	}, receipt.WithKeyID(proxySigningKeyID))
	if err != nil {
		return "", "", fmt.Errorf("signing CheckoutReceipt: %w", err)
	}

	if summary.ClosedPaymentReference == "" {
		return signedChkRcpt, "", nil
	}
	signedPayRcpt, err := receipt.SignPaymentReceipt(procKey, receipt.PaymentReceipt{
		Status:                receipt.StatusSuccess,
		ISS:                   proxyProcessorID,
		IAT:                   issuedAt,
		Reference:             summary.ClosedPaymentReference,
		PaymentID:             "pay_" + orderID,
		PSPConfirmationID:     "psp_" + orderID,
		NetworkConfirmationID: "net_" + orderID,
	}, receipt.WithKeyID(proxyProcessorKeyID))
	if err != nil {
		return "", "", fmt.Errorf("signing PaymentReceipt: %w", err)
	}
	return signedChkRcpt, signedPayRcpt, nil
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
