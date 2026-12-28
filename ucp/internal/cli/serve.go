package cli

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/google"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

const envMerchantAPIKey = "UCP_API_KEY" // #nosec G101 -- environment variable name, not a secret

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp serve [flags]

Run a local Google UCP sandbox/dev reference merchant server backed by
ucpcheck.NewMerchant and google.NewMerchantMux. Shuts down gracefully on
SIGINT/SIGTERM.

Flags:
  --addr <host:port>               Listen address (default "127.0.0.1:8080")
  --base-url <url>                 Public origin advertised in /.well-known/ucp (defaults to http://<bound-addr>)
  --mode <mode>                    Integration mode: native-checkout, cart, full (default "full")
  --ucp-version <ver>              Primary UCP profile version: 2026-04-08, 2026-08-25 (default "2026-04-08")
  --rest-path <path>               REST API base path (default "/ucp/v1")
  --mcp-path <path>                MCP Streamable HTTP path (default "/mcp"; set "" to disable)
  --api-key <key>                  Optional X-API-Key enforcement on API routes (or set UCP_API_KEY env)
  --gpay-merchant-id <id>          Google Pay merchant ID (default "TEST_MERCHANT_ID")
  --gpay-merchant-name <name>      Google Pay merchant display name (default "Local Dev Merchant")
  --gpay-gateway <name>            Google Pay gateway (default "example")
  --gpay-gateway-merchant-id <id>  Google Pay gateway merchant ID (default "exampleGatewayMerchantId")
  --key <path>                     Optional ECDSA P-256 private key PEM (auto-generates ephemeral key if omitted)
  --kid <id>                       Signing key ID (default "local-dev-key-1")
`)
	}
	fs := newFlagSet("ucp serve")

	addr := fs.String("addr", "127.0.0.1:8080", "Listen address")
	baseURLFlag := fs.String("base-url", "", "Public base URL (defaults to http://<addr>)")
	modeFlag := fs.String("mode", "full", "Integration mode: native-checkout, cart, full")
	ucpVersionFlag := fs.String("ucp-version", google.Version20260408, "Primary UCP profile version")
	restPath := fs.String("rest-path", "/ucp/v1", "REST API base path")
	mcpPath := fs.String("mcp-path", "/mcp", "MCP endpoint path (empty disables MCP)")
	apiKeyFlag := fs.String("api-key", "", "Optional X-API-Key (or UCP_API_KEY env)")
	gpayMerchantID := fs.String("gpay-merchant-id", "TEST_MERCHANT_ID", "Google Pay merchant ID")
	gpayMerchantName := fs.String("gpay-merchant-name", "Local Dev Merchant", "Google Pay merchant name")
	gpayGateway := fs.String("gpay-gateway", "example", "Google Pay gateway")
	gpayGatewayMerchantID := fs.String("gpay-gateway-merchant-id", "exampleGatewayMerchantId", "Google Pay gateway merchant ID")
	keyPath := fs.String("key", "", "Optional ECDSA P-256 private key PEM file")
	kidFlag := fs.String("kid", "local-dev-key-1", "Signing key ID")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp serve: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	mode, err := parseMode(*modeFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp serve: %v\n", err)
		return ExitUsage
	}
	ucpVer, err := parseUCPProfileVersion(*ucpVersionFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp serve: %v\n", err)
		return ExitUsage
	}
	keyID := strings.TrimSpace(*kidFlag)
	if keyID == "" {
		_, _ = fmt.Fprintln(stderr, "ucp serve: --kid must not be empty")
		return ExitUsage
	}

	var priv *ecdsa.PrivateKey
	if kp := strings.TrimSpace(*keyPath); kp != "" {
		priv, err = loadPrivateKeyPEM(kp)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp serve: %v\n", err)
			return ExitError
		}
	} else {
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp serve: generating ephemeral P-256 key: %v\n", err)
			return ExitError
		}
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", strings.TrimSpace(*addr))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp serve: listen %s: %v\n", *addr, err)
		return ExitError
	}
	defer func() { _ = ln.Close() }()

	boundAddr := ln.Addr().String()
	baseURL := strings.TrimSpace(*baseURLFlag)
	if baseURL == "" {
		baseURL = "http://" + boundAddr
	}
	allowLoopback := isLoopbackHTTPURL(baseURL)
	cleanBaseURL, host, err := normalizeDomainToBaseURL(baseURL, allowLoopback)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp serve: invalid --base-url %q: %v\n", discovery.ScrubURLForTelemetry(baseURL), err)
		return ExitUsage
	}
	merchantOrigin := host
	if parsedBase, parseErr := url.Parse(cleanBaseURL); parseErr == nil && parsedBase.Host != "" {
		merchantOrigin = parsedBase.Host
	}

	cleanREST := normalizePathFlag(*restPath, "/ucp/v1")
	cleanMCP := ""
	if strings.TrimSpace(*mcpPath) != "" {
		cleanMCP = normalizePathFlag(*mcpPath, "/mcp")
	}

	apiKey := strings.TrimSpace(*apiKeyFlag)
	if apiKey != "" {
		_, _ = fmt.Fprintf(stderr, "ucp serve: warning: --api-key exposes secrets in process listings; prefer %s environment variable\n", envMerchantAPIKey)
	} else {
		apiKey = strings.TrimSpace(os.Getenv(envMerchantAPIKey))
	}
	if apiKey == "" && !allowLoopback {
		_, _ = fmt.Fprintf(stderr, "ucp serve: warning: listening on non-loopback address without an API key configured (%s)\n", envMerchantAPIKey)
	}

	merchant := ucpcheck.NewMerchant(cleanBaseURL, nil)
	var handlers transport.Handlers
	var gpayHandler *google.GooglePayHandler
	if mode.IncludesNativeCheckout() {
		handlers.Checkout = merchant
		gpayHandler = google.NewGatewayGooglePayHandler(
			"gpay_1",
			google.GooglePayEnvTest,
			google.GooglePayMerchantInfo{
				MerchantID:     cmp.Or(strings.TrimSpace(*gpayMerchantID), "TEST_MERCHANT_ID"),
				MerchantName:   cmp.Or(strings.TrimSpace(*gpayMerchantName), "Local Dev Merchant"),
				MerchantOrigin: merchantOrigin,
			},
			cmp.Or(strings.TrimSpace(*gpayGateway), "example"),
			cmp.Or(strings.TrimSpace(*gpayGatewayMerchantID), "exampleGatewayMerchantId"),
			nil,
		)
	}
	if mode.IncludesCart() {
		handlers.Cart = merchant
	}

	merchantSrv, err := google.NewMerchantMux(google.MerchantConfig{
		BaseURL:               cleanBaseURL,
		Mode:                  mode,
		Version:               ucpVer,
		RESTBasePath:          cleanREST,
		EnableMCP:             cleanMCP != "",
		MCPPath:               cleanMCP,
		Handlers:              handlers,
		GooglePay:             gpayHandler,
		SigningKeyID:          keyID,
		SigningKey:            priv,
		APIKey:                apiKey,
		AllowInsecureLoopback: allowLoopback,
		WrapperOptions: []transport.WrapperOption{
			transport.WithRequireUCPAgent(false),
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp serve: configuring merchant server: %v\n", err)
		return ExitError
	}

	srv := &http.Server{
		Handler:           merchantSrv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	_, _ = fmt.Fprintf(stdout, "Google UCP local dev merchant server listening on %s\n", cleanBaseURL)
	_, _ = fmt.Fprintf(stdout, "  Mode:        %s\n", mode)
	_, _ = fmt.Fprintf(stdout, "  UCP version: %s\n", ucpVer)
	_, _ = fmt.Fprintf(stdout, "  Discovery:   %s%s\n", cleanBaseURL, discovery.WellKnownPath)
	_, _ = fmt.Fprintf(stdout, "  REST API:    %s\n", joinOriginAndPath(cleanBaseURL, cleanREST))
	if cleanMCP != "" {
		_, _ = fmt.Fprintf(stdout, "  MCP API:     %s%s\n", cleanBaseURL, cleanMCP)
	}
	if apiKey != "" {
		_, _ = fmt.Fprintln(stdout, "  API Key:     enabled (X-API-Key required on non-well-known routes)")
	} else {
		_, _ = fmt.Fprintln(stdout, "  API Key:     disabled (open local sandbox)")
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			_, _ = fmt.Fprintf(stderr, "ucp serve: server error: %v\n", serveErr)
			return ExitError
		}
		return ExitOK
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutErr := srv.Shutdown(shutdownCtx); shutErr != nil {
			_, _ = fmt.Fprintf(stderr, "ucp serve: shutdown error: %v\n", shutErr)
			return ExitError
		}
		if serveErr := <-errCh; serveErr != nil {
			_, _ = fmt.Fprintf(stderr, "ucp serve: server error: %v\n", serveErr)
			return ExitError
		}
		return ExitOK
	}
}
