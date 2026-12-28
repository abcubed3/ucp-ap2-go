package examples_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	connectucp "github.com/abcubed3/ucp-ap2-go/connect"
	"github.com/abcubed3/ucp-ap2-go/connect/a2agrpc"
	"github.com/abcubed3/ucp-ap2-go/connect/backend"
	"github.com/abcubed3/ucp-ap2-go/connect/ucprpc"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func newH2CTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	connectucp.ConfigureH2CServer(srv.Config)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestE2EConnectA2AGRPCWithAP2AndOTel(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(t.Context()) })

	ap2Obs := ap2otel.NewObserver(ap2otel.WithTracerProvider(tp), ap2otel.WithMeterProvider(mp))
	ucpHook := ucpotel.NewHook(ucpotel.WithTracerProvider(tp), ucpotel.WithMeterProvider(mp))

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := vdc.JWKFromPublicKey(&agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(agent): %v", err)
	}
	agentSigJWK, err := signing.ECDSAPublicKeyToJWK("agent-a2agrpc-e2e-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(agent): %v", err)
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor): %v", err)
	}

	var ucpSrv *ucpcheck.Server
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentSigJWK},
	}

	httpSrv := newH2CTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	baseURL := httpSrv.URL

	ucpSrv, err = ucpcheck.NewServer(
		ucpcheck.WithBaseURL(baseURL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithTelemetryHook(ucpHook),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			Telemetry:                     ucpHook,
			VerifyPaymentMandateInProcess: true,
			VerifyOptions: verify.ChainVerifyOptions{
				Observer: ap2Obs,
			},
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, agentJWK, nil
			},
			IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
				var chk schema.Checkout
				if uErr := json.Unmarshal(rawCompleted, &chk); uErr != nil {
					return "", "", uErr
				}
				now := time.Now().UTC().Unix()
				cr, crErr := receipt.SignCheckoutReceipt(ucpSrv.SigningKey(), receipt.CheckoutReceipt{
					Status:    receipt.StatusSuccess,
					ISS:       baseURL,
					IAT:       now,
					Reference: summary.ClosedCheckoutReference,
					OrderID:   chk.OrderID,
				}, receipt.WithKeyID(ucpSrv.SigningKeyID()))
				if crErr != nil {
					return "", "", crErr
				}
				pr, prErr := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
					Status:                receipt.StatusSuccess,
					ISS:                   "proc.example",
					IAT:                   now,
					Reference:             summary.ClosedPaymentReference,
					PaymentID:             "txn_" + chk.OrderID,
					PSPConfirmationID:     "psp_" + chk.OrderID,
					NetworkConfirmationID: "net_" + chk.OrderID,
				}, receipt.WithKeyID("proc-k1"))
				if prErr != nil {
					return "", "", prErr
				}
				return cr, pr, nil
			},
		}),
		ucpcheck.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	if err != nil {
		t.Fatalf("ucpcheck.NewServer: %v", err)
	}
	agentProf.UCP.Capabilities = ucpSrv.Profile().UCP.Capabilities

	card, err := a2a.BuildAgentCard(&schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: ucpSrv.Profile().UCP.Capabilities,
		},
	}, a2a.AgentCardOptions{
		Name:                  "E2E A2A gRPC Merchant",
		Endpoint:              baseURL,
		GRPCEndpoint:          baseURL + "/rpc",
		AllowInsecureLoopback: true,
		IncludeAP2Extension:   true,
		SupportedOperations: map[string]bool{
			transport.OpCreateCheckout:   true,
			transport.OpGetCheckout:      true,
			transport.OpUpdateCheckout:   true,
			transport.OpCompleteCheckout: true,
			transport.OpCancelCheckout:   true,
		},
	})
	if err != nil {
		t.Fatalf("BuildAgentCard: %v", err)
	}
	if !card.SupportsProtocolBinding(a2a.ProtocolBindingGRPC) {
		t.Fatalf("expected AgentCard to advertise GRPC binding")
	}

	a2aSrv := a2a.NewHandlerFromWrapper(
		ucpSrv.Wrapper(),
		a2a.WithAgentCard(card),
	).(*a2a.Server)
	mux := a2agrpc.NewMuxHandler(a2aSrv, a2agrpc.WithBasePath("/rpc"))
	httpSrv.Config.Handler = mux

	// 1. Discover Agent Card over HTTP and construct client via NewClientFromAgentCard.
	fetcher := discovery.NewFetcher(
		discovery.WithAllowPrivateNetworks(true),
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithTelemetryHook(ucpHook),
	)
	discoveredCard, err := a2a.FetchAgentCard(ctx, fetcher, baseURL+a2a.WellKnownAgentCardPath)
	if err != nil {
		t.Fatalf("FetchAgentCard: %v", err)
	}
	client, err := a2agrpc.NewClientFromAgentCard(
		discoveredCard,
		a2agrpc.WithProtocol(connectucp.ProtocolGRPC),
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		a2agrpc.WithTelemetryHook(ucpHook),
	)
	if err != nil {
		t.Fatalf("NewClientFromAgentCard: %v", err)
	}

	// Also verify NewClientFromProfile discovers the Agent Card and resolves GRPC.
	grpcCardProfile := ucpSrv.Profile()
	grpcCardProfile.UCP.Services = map[string][]discovery.ServiceBinding{
		transport.DefaultShoppingService: {
			{
				Version:   schema.SpecVersion,
				Spec:      "https://ucp.dev/" + schema.SpecVersion + "/specification/overview",
				Schema:    "https://ucp.dev/" + schema.SpecVersion + "/services/shopping/a2a.openrpc.json",
				Transport: string(transport.TransportA2A),
				Endpoint:  baseURL + a2a.WellKnownAgentCardPath,
			},
		},
	}
	profClient, err := a2agrpc.NewClientFromProfile(
		ctx,
		grpcCardProfile,
		a2agrpc.WithProfileFetcher(fetcher),
		a2agrpc.WithProtocol(connectucp.ProtocolGRPC),
		a2agrpc.WithH2C(true),
		a2agrpc.WithAllowPrivateNetworks(true),
		a2agrpc.WithAllowInsecureLoopback(true),
		a2agrpc.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		a2agrpc.WithTelemetryHook(ucpHook),
	)
	if err != nil {
		t.Fatalf("NewClientFromProfile: %v", err)
	}
	if profClient.Endpoint() != baseURL+"/rpc" {
		t.Fatalf("NewClientFromProfile endpoint = %q, want %q", profClient.Endpoint(), baseURL+"/rpc")
	}

	// 2. CreateCheckout -> UpdateCheckout over A2A v1.0 gRPC (h2c).
	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(ucpSrv.SigningPublicKey(), chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(create): %v", err)
	}

	chk, err = client.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{
		LineItems: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2},
		},
	})
	if err != nil {
		t.Fatalf("UpdateCheckout: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(ucpSrv.SigningPublicKey(), chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization(update): %v", err)
	}

	// 3. Issue AP2 v0.2 autonomous mandate chain and complete checkout.
	var totalAmt int64
	for _, tot := range chk.Totals {
		if tot.Type == "total" {
			totalAmt = tot.Amount
		}
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(chk.WireJSON(), vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}
	now := time.Now().UTC()
	iat := now.Unix()
	exp := now.Add(1 * time.Hour).Unix()
	var agentJWKMap map[string]any
	if jBytes, mErr := json.Marshal(agentJWK); mErr == nil {
		_ = json.Unmarshal(jBytes, &agentJWKMap)
	}

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWKMap}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "sku_espresso", Title: "Single Origin Espresso"}},
				Quantity:        2,
			}},
		}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("NewOpenCheckoutMandateV2Builder: %v", err)
	}
	openChkToken, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		JTI:   "oc_a2agrpc_e2e_1",
		CNF:   agentJWK,
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	openChkSDHash, err := vdc.DigestTokenWithAlg(vdc.HashAlgSHA256, openChkToken)
	if err != nil {
		t.Fatalf("DigestTokenWithAlg(oc): %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWKMap}).
		Payee(mandate.Merchant{ID: baseURL, Name: baseURL}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentBudgetConstraint{Max: 10000, Currency: "USD"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: baseURL, Name: baseURL}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_visa_4242", Type: "tokenized_card"}}}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("NewOpenPaymentMandateV2Builder: %v", err)
	}
	openPayToken, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		JTI:   "op_a2agrpc_e2e_1",
		CNF:   agentJWK,
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	closedChkToken, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantPublicKey: ucpSrv.SigningPublicKey(),
		HolderSigner:      agentPriv,
		HolderKeyID:       "agent-a2agrpc-e2e-k1",
		OpenCheckoutChain: openChkToken,
		Audience:          baseURL,
		Nonce:             chk.ID,
		IssuedAt:          iat,
		ExpiresAt:         now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: baseURL, Name: baseURL}).
		PaymentAmount(mandate.Amount{Amount: totalAmt, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(iat).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("NewPaymentMandateBuilder: %v", err)
	}
	closedPayToken, err := vdc.DelegateMandate(openPayToken, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-a2agrpc-e2e-k1",
		Audience: baseURL,
		Nonce:    chk.ID,
		IssuedAt: iat,
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate(closedPay): %v", err)
	}

	completed, err := client.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{
			ID:        "pi_1",
			HandlerID: "card",
			Type:      "tokenized_card",
			Token:     "tok_visa_4242",
			Credential: json.RawMessage(mustJSON(t, map[string]any{
				"type":  "token",
				"token": closedPayToken,
			})),
		},
		Extensions: map[string]json.RawMessage{
			"ap2": json.RawMessage(mustJSON(t, map[string]any{
				"checkout_mandate": closedChkToken,
			})),
		},
	})
	if err != nil {
		t.Fatalf("CompleteCheckout: %v", err)
	}
	if completed.Status != "completed" {
		t.Fatalf("unexpected completed status %q", completed.Status)
	}

	chkRef, err := receipt.MandateReference(closedChkToken)
	if err != nil {
		t.Fatalf("MandateReference(chk): %v", err)
	}
	payRef, err := receipt.MandateReference(closedPayToken)
	if err != nil {
		t.Fatalf("MandateReference(pay): %v", err)
	}
	verified, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    completed,
		MerchantPublicKey:           ucpSrv.SigningPublicKey(),
		ProcessorPublicKey:          &procPriv.PublicKey,
		ExpectedCheckoutMandateHash: chkRef,
		ExpectedPaymentMandateHash:  payRef,
	})
	if err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}
	if verified.Checkout.OrderID != completed.OrderID || verified.Payment.Status != receipt.StatusSuccess {
		t.Fatalf("unexpected verified receipts: %+v", verified)
	}

	// 4. Verify OTel spans for A2A client, A2A server, and AP2 verification.
	spans := spanExporter.GetSpans()
	var sawClient, sawServer, sawAP2Verify bool
	for _, sp := range spans {
		switch sp.Name {
		case ucpotel.SpanTransportCall:
			if spanHasAttr(sp.Attributes, attribute.String("ucp.role", "client")) {
				sawClient = true
			}
			if spanHasAttr(sp.Attributes, attribute.String("ucp.role", "server")) {
				sawServer = true
			}
		case ap2otel.SpanVerifyChain:
			sawAP2Verify = true
		}
	}
	if !sawClient || !sawServer || !sawAP2Verify {
		t.Fatalf("expected OTel client/server/ap2 spans, got client=%v server=%v ap2=%v (total=%d)",
			sawClient, sawServer, sawAP2Verify, len(spans))
	}
}

func TestE2EConnectGatewaySplitBackendsWithTracePropagation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithSyncer(spanExporter))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	ucpHook := ucpotel.NewHook(ucpotel.WithTracerProvider(tp))

	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}
	merch := ucpcheck.NewMerchant("https://gateway.example", time.Now)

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
	gwAgentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(gwAgent): %v", err)
	}
	gwAgentJWK, err := signing.ECDSAPublicKeyToJWK("gw-agent-k1", &gwAgentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(gwAgent): %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities:    gwProfile.UCP.Capabilities,
		},
		Keys: []discovery.SigningKey{gwAgentJWK},
	}
	agentResolver := func(context.Context, string) (*discovery.Profile, error) {
		return agentProfile, nil
	}

	// Separate internal Catalog and Checkout gRPC (h2c) microservices.
	_, catalogHandler := backend.NewServer(
		transport.Handlers{Catalog: merch},
		backend.WithServerTelemetryHook(ucpHook),
		backend.WithWrapperOptions(
			transport.WithMerchantProfile(gwProfile),
			transport.WithMerchantURL("https://gateway.example"),
			transport.WithAgentProfileResolver(agentResolver),
		),
	)
	catalogSrv := newH2CTestServer(t, catalogHandler)

	wrappedCheckout, err := ap2bridge.WrapCheckoutService(merch, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:     merchPriv,
		MerchantKeyID:      "gw-ap2-k1",
		MerchantProfile:    gwProfile,
		ExpectedMerchantID: "https://gateway.example",
		ExpectedAudience:   "https://gateway.example",
		Telemetry:          ucpHook,
	})
	if err != nil {
		t.Fatalf("WrapCheckoutService: %v", err)
	}
	_, checkoutHandler := backend.NewServer(
		transport.Handlers{Checkout: wrappedCheckout},
		backend.WithServerTelemetryHook(ucpHook),
		backend.WithWrapperOptions(
			transport.WithMerchantProfile(gwProfile),
			transport.WithMerchantURL("https://gateway.example"),
			transport.WithAgentProfileResolver(agentResolver),
		),
	)
	checkoutSrv := newH2CTestServer(t, checkoutHandler)

	gwHandlers, err := backend.NewHandlers(backend.HandlersConfig{
		CatalogEndpoint:  catalogSrv.URL,
		CheckoutEndpoint: checkoutSrv.URL,
		ClientOptions: []backend.ClientOption{
			backend.WithProtocol(connectucp.ProtocolGRPC),
			backend.WithH2C(true),
			backend.WithAllowPrivateNetworks(true),
			backend.WithAllowInsecureLoopback(true),
			backend.WithTelemetryHook(ucpHook),
		},
	})
	if err != nil {
		t.Fatalf("backend.NewHandlers: %v", err)
	}

	wrapperOpts := []transport.WrapperOption{
		transport.WithMerchantProfile(gwProfile),
		transport.WithMerchantURL("https://gateway.example"),
		transport.WithRequireUCPAgent(false),
		transport.WithAgentProfileResolver(agentResolver),
		transport.WithWireValidationMode(transport.WireValidationDisabled),
		transport.WithTelemetryHook(ucpHook),
	}

	restHandler := rest.NewHandlerFromHandlers(
		gwHandlers,
		rest.WithBasePath("/ucp"),
		rest.WithWrapperOptions(wrapperOpts...),
	)
	mcpHandler := mcp.NewHandlerFromHandlers(
		gwHandlers,
		mcp.WithRequireSession(false),
		mcp.WithWrapperOptions(wrapperOpts...),
	)
	mux := http.NewServeMux()
	mux.Handle("/ucp/", restHandler)
	mux.Handle("/mcp", mcpHandler)
	gwSrv := httptest.NewServer(mux)
	t.Cleanup(gwSrv.Close)

	restClient, err := rest.NewClient(
		gwSrv.URL+"/ucp",
		rest.WithAllowPrivateNetworks(true),
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		rest.WithTelemetryHook(ucpHook),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}
	mcpClient, err := mcp.NewClient(
		gwSrv.URL+"/mcp",
		mcp.WithAllowPrivateNetworks(true),
		mcp.WithAllowInsecureLoopback(true),
		mcp.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		mcp.WithTelemetryHook(ucpHook),
	)
	if err != nil {
		t.Fatalf("mcp.NewClient: %v", err)
	}

	for _, tc := range []struct {
		name   string
		client transport.CommerceClient
	}{
		{name: "rest", client: restClient},
		{name: "mcp", client: mcpClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spanExporter.Reset()

			var items []schema.CatalogItem
			for it, iterErr := range tc.client.SearchCatalog(ctx, &schema.CatalogSearchRequest{Query: "espresso"}) {
				if iterErr != nil {
					t.Fatalf("SearchCatalog(%s): %v", tc.name, iterErr)
				}
				items = append(items, *it)
			}
			if len(items) == 0 {
				t.Fatalf("expected catalog items from %s gateway", tc.name)
			}

			chk, chkErr := tc.client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
				Currency:  "USD",
				LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
			})
			if chkErr != nil {
				t.Fatalf("CreateCheckout(%s): %v", tc.name, chkErr)
			}
			if _, verifyErr := ap2bridge.VerifyMerchantAuthorization(&merchPriv.PublicKey, chk); verifyErr != nil {
				t.Fatalf("VerifyMerchantAuthorization(%s): %v", tc.name, verifyErr)
			}

			spans := spanExporter.GetSpans()
			var clientTraceID string
			var serverSpanTraceIDs []string
			for _, sp := range spans {
				if sp.Name != ucpotel.SpanTransportCall {
					continue
				}
				if !spanHasAttr(sp.Attributes, attribute.String("ucp.operation", transport.OpCreateCheckout)) {
					continue
				}
				if spanHasAttr(sp.Attributes, attribute.String("ucp.role", "client")) &&
					spanHasAttr(sp.Attributes, attribute.String("ucp.transport", tc.name)) {
					clientTraceID = sp.SpanContext.TraceID().String()
				}
				if spanHasAttr(sp.Attributes, attribute.String("ucp.role", "server")) {
					serverSpanTraceIDs = append(serverSpanTraceIDs, sp.SpanContext.TraceID().String())
				}
			}
			if clientTraceID == "" {
				t.Fatalf("missing %s client create_checkout span (total=%d)", tc.name, len(spans))
			}
			if len(serverSpanTraceIDs) < 2 {
				t.Fatalf("expected >= 2 server create_checkout spans (gateway + backend) for %s, got %d", tc.name, len(serverSpanTraceIDs))
			}
			for _, tid := range serverSpanTraceIDs {
				if tid != clientTraceID {
					t.Fatalf("trace propagation broken on %s: backend/gateway traceID %s != client traceID %s", tc.name, tid, clientTraceID)
				}
			}
		})
	}
}

type declinableCheckout struct {
	*ucpcheck.Merchant
	decline atomic.Bool
}

func (d *declinableCheckout) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	if d.decline.Load() {
		return nil, transport.NewRecoverableError(&schema.RecoverableError{
			Code:     "payment_declined",
			Severity: "recoverable",
			Message:  "card declined for alice@example.com card 4111-1111-1111-1111",
		})
	}
	return d.Merchant.CompleteCheckout(ctx, id, req)
}

type headerCaptureRoundTripper struct {
	base    http.RoundTripper
	lastSig string
	lastIn  string
}

func (h *headerCaptureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := h.base.RoundTrip(req)
	if err == nil && resp != nil {
		h.lastSig = resp.Header.Get("Signature")
		h.lastIn = resp.Header.Get("Signature-Input")
	}
	return resp, err
}

func TestE2EConnectUCPRPCProtocolsSigningStreamingDecline(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	merch := &declinableCheckout{Merchant: ucpcheck.NewMerchant("https://ucprpc.example", time.Now)}

	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-ucprpc-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(agent): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}
	agentProfile := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:  {{Version: schema.SpecVersion}},
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	// 1. Multi-protocol h2c server (Connect, gRPC, gRPC-Web) + streaming + recoverable decline.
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
	h2cSrv := newH2CTestServer(t, rpcHandler)

	for _, mode := range []connectucp.ProtocolMode{
		connectucp.ProtocolConnect,
		connectucp.ProtocolGRPC,
		connectucp.ProtocolGRPCWeb,
	} {
		t.Run("protocol_"+string(mode), func(t *testing.T) {
			client, cErr := ucprpc.NewClient(
				h2cSrv.URL,
				ucprpc.WithProtocol(mode),
				ucprpc.WithH2C(true),
				ucprpc.WithAllowPrivateNetworks(true),
				ucprpc.WithAllowInsecureLoopback(true),
			)
			if cErr != nil {
				t.Fatalf("ucprpc.NewClient(%s): %v", mode, cErr)
			}
			chk, chkErr := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
				Currency:  "USD",
				LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
			})
			if chkErr != nil {
				t.Fatalf("CreateCheckout(%s): %v", mode, chkErr)
			}
			got, getErr := client.GetCheckout(ctx, chk.ID)
			if getErr != nil {
				t.Fatalf("GetCheckout(%s): %v", mode, getErr)
			}
			if got.ID != chk.ID {
				t.Fatalf("GetCheckout(%s) id = %q, want %q", mode, got.ID, chk.ID)
			}
		})
	}

	// 2. Server-streaming SearchCatalogStream (seeded catalog has 5 items; limit 2 streams across pages).
	streamClient, err := ucprpc.NewClient(
		h2cSrv.URL,
		ucprpc.WithProtocol(connectucp.ProtocolGRPC),
		ucprpc.WithH2C(true),
		ucprpc.WithAllowPrivateNetworks(true),
		ucprpc.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("ucprpc.NewClient(stream): %v", err)
	}
	var streamedIDs []string
	for item, sErr := range streamClient.SearchCatalogStream(ctx, &schema.CatalogSearchRequest{Limit: 2}) {
		if sErr != nil {
			t.Fatalf("SearchCatalogStream: %v", sErr)
		}
		streamedIDs = append(streamedIDs, item.ID)
	}
	if len(streamedIDs) < 3 {
		t.Fatalf("expected >= 3 streamed catalog items, got %d (%v)", len(streamedIDs), streamedIDs)
	}

	// 3. Recoverable decline returns OK RPC status with PII-scrubbed *transport.RecoverableError.
	merch.decline.Store(true)
	chk, err := streamClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout(decline): %v", err)
	}
	_, err = streamClient.CompleteCheckout(ctx, chk.ID, &schema.CompleteCheckoutRequest{})
	var recErr *transport.RecoverableError
	if !errors.As(err, &recErr) {
		t.Fatalf("expected *transport.RecoverableError, got %T (%v)", err, err)
	}
	if recErr.Code != "payment_declined" {
		t.Fatalf("unexpected RecoverableError code: %q (msg=%q)", recErr.Code, recErr.Message)
	}
	if strings.Contains(recErr.Message, "alice@example.com") || strings.Contains(recErr.Message, "4111-1111-1111-1111") {
		t.Fatalf("RecoverableError leaked PII: %q", recErr.Message)
	}
	merch.decline.Store(false)

	// 4. RFC 9421 ECDSA P-256 request and response signing on Connect unary.
	_, signedHandler := ucprpc.NewHandlerFromHandlers(
		transport.Handlers{Checkout: merch},
		ucprpc.WithRequireSignatures(true),
		ucprpc.WithSignResponses(signing.SignOptions{
			KeyID:  "merch-ucprpc-k1",
			Signer: merchPriv,
		}),
		ucprpc.WithWrapperOptions(
			transport.WithRequireUCPAgent(false),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProfile, nil
			}),
		),
	)
	signedSrv := httptest.NewServer(signedHandler)
	t.Cleanup(signedSrv.Close)

	captureRT := &headerCaptureRoundTripper{base: signedSrv.Client().Transport}
	signedClient, err := ucprpc.NewClient(
		signedSrv.URL,
		ucprpc.WithProtocol(connectucp.ProtocolConnect),
		ucprpc.WithHTTPClient(&http.Client{Transport: captureRT}),
		ucprpc.WithAllowPrivateNetworks(true),
		ucprpc.WithAllowInsecureLoopback(true),
		ucprpc.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		ucprpc.WithSigningKey("agent-ucprpc-k1", agentPriv),
	)
	if err != nil {
		t.Fatalf("ucprpc.NewClient(signed): %v", err)
	}
	if _, err := signedClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	}); err != nil {
		t.Fatalf("signed Connect unary CreateCheckout: %v", err)
	}
	if captureRT.lastSig == "" || captureRT.lastIn == "" {
		t.Fatalf("expected RFC 9421 response Signature & Signature-Input headers, got sig=%q input=%q",
			captureRT.lastSig, captureRT.lastIn)
	}
}
