// Command ucp-connect-quickstart runs a self-contained, zero-dependency-setup
// loopback demonstration of ucp.abcubed3.dev/connect across all three packages:
//  1. connect/ucprpc: ConnectRPC and gRPC (h2c) checkout round-trips plus
//     server-streaming catalog pagination.
//  2. connect/a2agrpc: A2A v1.0 Agent Card discovery and gRPC (h2c) checkout
//     round-trip.
//  3. connect/backend: Edge REST gateway fanning out to split internal Catalog
//     and AP2-wrapped Checkout gRPC (h2c) microservices with fail-closed
//     forwarded-identity handling (backend.WithTrustForwardedIdentity = false).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"ucp.abcubed3.dev/ap2bridge"
	connectucp "ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/a2agrpc"
	"ucp.abcubed3.dev/connect/backend"
	"ucp.abcubed3.dev/connect/ucprpc"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err := Run(ctx, os.Stdout)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ucp-connect-quickstart failed: %v\n", err)
		os.Exit(1)
	}
}

// Run executes the in-process loopback ConnectRPC and gRPC quickstart and
// writes step-by-step progress to out.
func Run(ctx context.Context, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}

	if err := runUCPRPC(ctx, out); err != nil {
		return fmt.Errorf("connect/ucprpc step: %w", err)
	}
	if err := runA2AGRPC(ctx, out); err != nil {
		return fmt.Errorf("connect/a2agrpc step: %w", err)
	}
	if err := runSplitBackend(ctx, out); err != nil {
		return fmt.Errorf("connect/backend step: %w", err)
	}

	_, err := fmt.Fprintln(out, "\nAll ConnectRPC and gRPC loopback round-trips succeeded.")
	return err
}

func startH2CServer(handler http.Handler) (string, func(context.Context) error, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	connectucp.ConfigureH2CServer(srv)

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	cleanup := func(shutdownCtx context.Context) error {
		closeErr := srv.Shutdown(shutdownCtx)
		if serveErr := <-errCh; serveErr != nil && closeErr == nil {
			closeErr = serveErr
		}
		return closeErr
	}
	return "http://" + ln.Addr().String(), cleanup, nil
}

func runUCPRPC(ctx context.Context, out io.Writer) error {
	_, _ = fmt.Fprintln(out, "=== 1. connect/ucprpc (ConnectRPC + gRPC h2c) ===")

	merch := ucpcheck.NewMerchant("https://ucprpc.local.example", time.Now)
	_, rpcHandler := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{
			Catalog:  merch,
			Checkout: merch,
		},
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)

	baseURL, cleanup, err := startH2CServer(rpcHandler)
	if err != nil {
		return fmt.Errorf("start h2c server: %w", err)
	}
	defer func() { _ = cleanup(context.Background()) }()

	// 1a. ConnectRPC checkout round-trip.
	connectClient, err := ucprpc.NewClient(
		baseURL,
		ucprpc.WithProtocol(connectucp.ProtocolConnect),
		ucprpc.WithH2C(true),
		ucprpc.WithAllowPrivateNetworks(true),
		ucprpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		return fmt.Errorf("ucprpc.NewClient(connect): %w", err)
	}

	chk, err := connectClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		return fmt.Errorf("ConnectRPC CreateCheckout: %w", err)
	}
	got, err := connectClient.GetCheckout(ctx, chk.ID)
	if err != nil {
		return fmt.Errorf("ConnectRPC GetCheckout: %w", err)
	}
	completed, err := connectClient.CompleteCheckout(ctx, got.ID, &schema.CompleteCheckoutRequest{})
	if err != nil {
		return fmt.Errorf("ConnectRPC CompleteCheckout: %w", err)
	}
	_, _ = fmt.Fprintf(out, "  [connect] checkout %s -> status=%s order_id=%s\n", completed.ID, completed.Status, completed.OrderID)

	// 1b. gRPC (h2c) server-streaming catalog pagination + checkout round-trip.
	grpcClient, err := ucprpc.NewClient(
		baseURL,
		ucprpc.WithProtocol(connectucp.ProtocolGRPC),
		ucprpc.WithH2C(true),
		ucprpc.WithAllowPrivateNetworks(true),
		ucprpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		return fmt.Errorf("ucprpc.NewClient(grpc): %w", err)
	}

	var streamedCount int
	for _, iterErr := range grpcClient.SearchCatalogStream(ctx, &schema.CatalogSearchRequest{Limit: 2}) {
		if iterErr != nil {
			return fmt.Errorf("gRPC SearchCatalogStream: %w", iterErr)
		}
		streamedCount++
	}
	grpcChk, err := grpcClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}},
	})
	if err != nil {
		return fmt.Errorf("gRPC CreateCheckout: %w", err)
	}
	grpcCompleted, err := grpcClient.CompleteCheckout(ctx, grpcChk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil {
		return fmt.Errorf("gRPC CompleteCheckout: %w", err)
	}
	_, _ = fmt.Fprintf(out, "  [grpc]    streamed_catalog_items=%d checkout=%s -> status=%s order_id=%s\n",
		streamedCount, grpcCompleted.ID, grpcCompleted.Status, grpcCompleted.OrderID)
	return nil
}

func runA2AGRPC(ctx context.Context, out io.Writer) error {
	_, _ = fmt.Fprintln(out, "\n=== 2. connect/a2agrpc (A2A v1.0 gRPC h2c) ===")

	handler := http.NotFoundHandler()
	baseURL, cleanup, err := startH2CServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	if err != nil {
		return fmt.Errorf("start a2a h2c server: %w", err)
	}
	defer func() { _ = cleanup(context.Background()) }()

	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate agent key: %w", err)
	}
	agentSigJWK, err := signing.ECDSAPublicKeyToJWK("agent-quickstart-k1", &agentPriv.PublicKey)
	if err != nil {
		return fmt.Errorf("agent JWK: %w", err)
	}
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentSigJWK},
	}

	ucpSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(baseURL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	if err != nil {
		return fmt.Errorf("ucpcheck.NewServer: %w", err)
	}
	agentProf.UCP.Capabilities = map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
	}

	card, err := a2a.BuildAgentCard(&schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: ucpSrv.Profile().UCP.Capabilities,
		},
	}, a2a.AgentCardOptions{
		Name:                  "Quickstart A2A gRPC Merchant",
		Endpoint:              baseURL,
		GRPCEndpoint:          baseURL + "/rpc",
		AllowInsecureLoopback: true,
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout:   true,
			transport.OpGetCheckout:      true,
			transport.OpUpdateCheckout:   true,
			transport.OpCompleteCheckout: true,
			transport.OpCancelCheckout:   true,
		},
	})
	if err != nil {
		return fmt.Errorf("BuildAgentCard: %w", err)
	}

	a2aSrv, ok := a2a.NewHandlerFromWrapper(ucpSrv.Wrapper(), a2a.WithAgentCard(card)).(*a2a.Server)
	if !ok {
		return errors.New("unexpected A2A handler type")
	}
	handler = a2agrpc.NewMuxHandler(a2aSrv, a2agrpc.WithBasePath("/rpc"))

	fetcher := discovery.NewFetcher(
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithAllowInsecureLoopback(true),
	)
	discoveredCard, err := a2a.FetchAgentCard(ctx, fetcher, baseURL+a2a.WellKnownAgentCardPath)
	if err != nil {
		return fmt.Errorf("FetchAgentCard: %w", err)
	}
	client, err := a2agrpc.NewClientFromAgentCard(
		discoveredCard,
		a2agrpc.WithProtocol(connectucp.ProtocolGRPC),
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithAgentProfileURL("https://agent.local.example/.well-known/ucp"),
	)
	if err != nil {
		return fmt.Errorf("NewClientFromAgentCard: %w", err)
	}

	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		return fmt.Errorf("A2A gRPC CreateCheckout: %w", err)
	}
	completed, err := client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	if err != nil {
		return fmt.Errorf("A2A gRPC CompleteCheckout: %w", err)
	}
	_, _ = fmt.Fprintf(out, "  [a2a-grpc] discovered=%s endpoint=%s checkout=%s -> status=%s order_id=%s\n",
		discoveredCard.Name, client.Endpoint(), completed.ID, completed.Status, completed.OrderID)
	return nil
}

func runSplitBackend(ctx context.Context, out io.Writer) error {
	_, _ = fmt.Fprintln(out, "\n=== 3. connect/backend (Split Catalog + AP2 Checkout Microservices) ===")

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate merchant key: %w", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate gateway agent key: %w", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("gw-agent-k1", &agentPriv.PublicKey)
	if err != nil {
		return fmt.Errorf("gateway agent JWK: %w", err)
	}

	merch := ucpcheck.NewMerchant("https://gateway.local.example", time.Now)
	gwProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
				schema.AP2MandateExtensionID: {{
					Version: schema.SpecVersion,
					Extends: []string{schema.CapabilityCheckoutID},
				}},
			},
		},
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities:    gwProfile.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{agentJWK},
	}
	agentResolver := func(context.Context, string) (*discovery.Profile, error) {
		return agentProfile, nil
	}

	// Internal Catalog gRPC microservice (backend.WithTrustForwardedIdentity stays false by default).
	_, catalogHandler := backend.NewServer(
		transport.Handlers{Catalog: merch},
		backend.WithWrapperOptions(
			transport.WithMerchantProfile(gwProfile),
			transport.WithMerchantURL("https://gateway.local.example"),
			transport.WithAgentProfileResolver(agentResolver),
		),
	)
	catalogURL, cleanupCatalog, err := startH2CServer(catalogHandler)
	if err != nil {
		return fmt.Errorf("start catalog backend: %w", err)
	}
	defer func() { _ = cleanupCatalog(context.Background()) }()

	// Internal AP2-wrapped Checkout gRPC microservice (fail-closed identity forwarding).
	wrappedCheckout, err := ap2bridge.WrapCheckoutService(merch, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:     merchPriv,
		MerchantKeyID:      "gw-ap2-k1",
		MerchantProfile:    gwProfile,
		ExpectedMerchantID: "https://gateway.local.example",
		ExpectedAudience:   "https://gateway.local.example",
	})
	if err != nil {
		return fmt.Errorf("WrapCheckoutService: %w", err)
	}
	_, checkoutHandler := backend.NewServer(
		transport.Handlers{Checkout: wrappedCheckout},
		backend.WithWrapperOptions(
			transport.WithMerchantProfile(gwProfile),
			transport.WithMerchantURL("https://gateway.local.example"),
			transport.WithAgentProfileResolver(agentResolver),
		),
	)
	checkoutURL, cleanupCheckout, err := startH2CServer(checkoutHandler)
	if err != nil {
		return fmt.Errorf("start checkout backend: %w", err)
	}
	defer func() { _ = cleanupCheckout(context.Background()) }()

	// Edge REST gateway fanning out to the split gRPC backends.
	gwHandlers, err := backend.NewHandlers(backend.HandlersConfig{
		CatalogEndpoint:  catalogURL,
		CheckoutEndpoint: checkoutURL,
		ClientOptions: []backend.ClientOption{
			backend.WithProtocol(connectucp.ProtocolGRPC),
			backend.WithH2C(true),
			backend.WithAllowPrivateNetworks(true),
			backend.WithAllowInsecureLoopback(true),
		},
	})
	if err != nil {
		return fmt.Errorf("backend.NewHandlers: %w", err)
	}

	restHandler := rest.NewHandlerFromHandlers(
		gwHandlers,
		rest.WithBasePath("/ucp"),
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(gwProfile),
			transport.WithMerchantURL("https://gateway.local.example"),
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	mux := http.NewServeMux()
	mux.Handle("/ucp/", restHandler)
	gwURL, cleanupGW, err := startH2CServer(mux)
	if err != nil {
		return fmt.Errorf("start edge gateway: %w", err)
	}
	defer func() { _ = cleanupGW(context.Background()) }()

	restClient, err := rest.NewClient(
		gwURL+"/ucp",
		rest.WithAllowPrivateNetworks(true),
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL("https://agent.local.example/.well-known/ucp"),
	)
	if err != nil {
		return fmt.Errorf("rest.NewClient: %w", err)
	}

	var catalogItems int
	for _, iterErr := range restClient.SearchCatalog(ctx, &schema.CatalogSearchRequest{Query: "espresso"}) {
		if iterErr != nil {
			return fmt.Errorf("gateway SearchCatalog: %w", iterErr)
		}
		catalogItems++
	}

	chk, err := restClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		return fmt.Errorf("gateway CreateCheckout: %w", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(&merchPriv.PublicKey, chk); err != nil {
		return fmt.Errorf("VerifyMerchantAuthorization: %w", err)
	}
	_, _ = fmt.Fprintf(out, "  [backend] catalog_matches=%d checkout=%s ap2_merchant_authorization=verified (trust_forwarded_identity=false)\n",
		catalogItems, chk.ID)
	return nil
}
