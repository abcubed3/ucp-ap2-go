package examples_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	ap2a2a "github.com/abcubed3/ucp-ap2-go/ap2/a2a"
	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/otel/ap2otel"
	"github.com/abcubed3/ucp-ap2-go/otel/ucpotel"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestEndToEndA2AAutonomousAP2WithOTel(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spanExporter))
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
	agentSigJWK, err := signing.ECDSAPublicKeyToJWK("agent-a2a-e2e-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK(agent): %v", err)
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor): %v", err)
	}

	var srv *ucpcheck.Server
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentSigJWK},
	}

	srv, err = ucpcheck.NewServer(
		ucpcheck.WithTelemetryHook(ucpHook),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			Telemetry: ucpHook,
			VerifyOptions: verify.VerifyOptions{
				Observer: ap2Obs,
			},
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, agentJWK, nil
			},
			IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *verify.VerifiedSummary) (string, string, error) {
				var chk schema.Checkout
				if err := json.Unmarshal(rawCompleted, &chk); err != nil {
					return "", "", err
				}
				now := time.Now().UTC().Unix()
				cr, err := receipt.SignCheckoutReceipt(srv.SigningKey(), receipt.CheckoutReceipt{
					ReceiptID:           "cr_" + chk.OrderID,
					OrderID:             chk.OrderID,
					MerchantID:          ucpcheck.DefaultBaseURL,
					CheckoutMandateHash: summary.CheckoutMandateHash,
					Total:               summary.Amount,
					IssuedAt:            now,
				}, receipt.WithKeyID(srv.SigningKeyID()))
				if err != nil {
					return "", "", err
				}
				pr, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
					ReceiptID:           "pr_" + chk.OrderID,
					TransactionID:       "txn_" + chk.OrderID,
					ProcessorID:         "proc.example",
					PaymentMandateHash:  summary.PaymentMandateHash,
					CheckoutReceiptHash: receipt.DigestReceipt(cr),
					Amount:              summary.Amount,
					Status:              receipt.StatusCaptured,
					IssuedAt:            now,
				}, receipt.WithKeyID("proc-k1"))
				if err != nil {
					return "", "", err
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
	agentProf.UCP.Capabilities = srv.Profile().UCP.Capabilities

	ts := httptest.NewTestServer(t, srv)
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(ts.Client()),
		discovery.WithTelemetryHook(ucpHook),
	)

	// 1. Discover /.well-known/ucp and /.well-known/agent-card.json.
	prof, err := fetcher.FetchProfile(ctx, ucpcheck.DefaultBaseURL)
	if err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}
	card, err := a2a.FetchAgentCard(ctx, fetcher, srv.AgentCardURL())
	if err != nil {
		t.Fatalf("FetchAgentCard: %v", err)
	}
	if _, ok := card.SupportsUCPExtension(schema.SpecVersion); !ok || !card.SupportsAP2Extension() {
		t.Fatalf("unexpected AgentCard extensions: %+v", card.AllExtensions())
	}

	// 2. Resolve A2A client through TransportRegistry.
	reg := transport.NewTransportRegistry()
	if err := a2a.RegisterWithRegistry(
		reg,
		"",
		a2a.WithHTTPClient(ts.Client()),
		a2a.WithProfileFetcher(fetcher),
		a2a.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		a2a.WithSigningKey("agent-a2a-e2e-k1", agentPriv),
		a2a.WithTelemetryHook(ucpHook),
	); err != nil {
		t.Fatalf("RegisterWithRegistry: %v", err)
	}
	cc, _, err := reg.ResolveA2A(ctx, prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("ResolveA2A: %v", err)
	}
	client := cc.(*a2a.Client)

	// 3. Create checkout -> verify merchant_authorization JWS over wire bytes.
	chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorization(srv.SigningPublicKey(), chk); err != nil {
		t.Fatalf("VerifyMerchantAuthorization: %v", err)
	}

	// 4. Issue Autonomous AP2 mandate chain (Open + Closed) and submit via AP2 DataPart.
	var totalAmt int64
	for _, tot := range chk.Totals {
		if tot.Type == "total" {
			totalAmt = tot.Amount
		}
	}
	chkDigest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	now := time.Now().UTC()
	oc, err := mandate.NewOpenCheckoutMandateBuilder().
		MandateID("oc_a2a_e2e_1").
		Issuer("did:web:buyer.example").
		Subject("agent:a2a-shopper").
		PromptSummary("Autonomous A2A shopping delegation").
		MaxAmount(mandate.Money{AmountMinor: 10000, Currency: "USD"}).
		AllowedMerchants(ucpcheck.DefaultBaseURL).
		AllowedSKUs("sku_espresso", "COF-ESP-001").
		IssuedAt(now.Unix()).
		NotBefore(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("NewOpenCheckoutMandateBuilder: %v", err)
	}
	openChkToken, err := vdc.IssueOpenCheckoutMandate(userPriv, oc, vdc.MandateIssueOptions{
		KeyID:    "user-k1",
		JTI:      "oc_a2a_e2e_1",
		Issuer:   "did:web:buyer.example",
		Subject:  "agent:a2a-shopper",
		Audience: ucpcheck.DefaultBaseURL,
		CNF:      agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: agentPriv,
			Audience:     ucpcheck.DefaultBaseURL,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandate: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateBuilder().
		MandateID("op_a2a_e2e_1").
		Issuer("did:web:buyer.example").
		Subject("agent:a2a-shopper").
		PayerID("usr_alice").
		MaxAmount(mandate.Money{AmountMinor: 10000, Currency: "USD"}).
		AllowedMerchants(ucpcheck.DefaultBaseURL).
		AllowedInstruments("tokenized_card", "card_visa_4242").
		IssuedAt(now.Unix()).
		NotBefore(now.Unix()).
		ExpiresAt(now.Add(1 * time.Hour).Unix()).
		Build()
	if err != nil {
		t.Fatalf("NewOpenPaymentMandateBuilder: %v", err)
	}
	openPayToken, err := vdc.IssueOpenPaymentMandate(userPriv, op, vdc.MandateIssueOptions{
		KeyID:    "user-k1",
		JTI:      "op_a2a_e2e_1",
		Issuer:   "did:web:buyer.example",
		Subject:  "agent:a2a-shopper",
		Audience: ucpcheck.DefaultBaseURL,
		CNF:      agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: agentPriv,
			Audience:     ucpcheck.DefaultBaseURL,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandate: %v", err)
	}
	closedChkToken, err := vdc.IssueClosedCheckoutMandate(agentPriv, &mandate.ClosedCheckoutMandate{
		MandateType:             mandate.TypeClosedCheckout,
		MandateID:               "cc_a2a_e2e_1",
		CheckoutID:              chk.ID,
		MerchantID:              ucpcheck.DefaultBaseURL,
		CheckoutHash:            chkDigest,
		OpenCheckoutMandateHash: vdc.DigestToken(openChkToken),
		Total:                   mandate.Money{AmountMinor: totalAmt, Currency: "USD"},
		LineItems: []mandate.LineItem{{
			SKU:       "sku_espresso",
			Name:      "Single Origin Espresso",
			Quantity:  2,
			UnitPrice: mandate.Money{AmountMinor: 1850, Currency: "USD"},
		}},
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
	}, vdc.MandateIssueOptions{
		KeyID:    "agent-a2a-e2e-k1",
		JTI:      "cc_a2a_e2e_1",
		Issuer:   "agent:a2a-shopper",
		Subject:  "usr_alice",
		Audience: ucpcheck.DefaultBaseURL,
		CNF:      agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: agentPriv,
			Audience:     ucpcheck.DefaultBaseURL,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueClosedCheckoutMandate: %v", err)
	}
	closedPayToken, err := vdc.IssueClosedPaymentMandate(agentPriv, &mandate.ClosedPaymentMandate{
		MandateType:            mandate.TypeClosedPayment,
		MandateID:              "cp_a2a_e2e_1",
		MerchantID:             ucpcheck.DefaultBaseURL,
		CheckoutMandateHash:    vdc.DigestToken(closedChkToken),
		OpenPaymentMandateHash: vdc.DigestToken(openPayToken),
		Amount:                 mandate.Money{AmountMinor: totalAmt, Currency: "USD"},
		Instrument:             mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card", Token: "tok_visa_4242"},
		PayerID:                "usr_alice",
		IssuedAt:               now.Unix(),
		NotBefore:              now.Unix(),
		ExpiresAt:              now.Add(15 * time.Minute).Unix(),
	}, vdc.MandateIssueOptions{
		KeyID:    "agent-a2a-e2e-k1",
		JTI:      "cp_a2a_e2e_1",
		Issuer:   "agent:a2a-shopper",
		Subject:  "usr_alice",
		Audience: ucpcheck.DefaultBaseURL,
		CNF:      agentJWK,
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: agentPriv,
			Audience:     ucpcheck.DefaultBaseURL,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate: %v", err)
	}

	completed, task, err := client.CompleteCheckoutWithMandates(
		ctx,
		chk.ID,
		&schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				ID:        "pi_1",
				HandlerID: "card",
				Type:      "tokenized_card",
				Token:     "tok_visa_4242",
			},
		},
		ap2a2a.MandateBundle{
			Mode:                  "autonomous",
			OpenCheckoutMandate:   openChkToken,
			OpenPaymentMandate:    openPayToken,
			ClosedCheckoutMandate: closedChkToken,
			ClosedPaymentMandate:  closedPayToken,
		},
	)
	if err != nil {
		t.Fatalf("CompleteCheckoutWithMandates: %v", err)
	}
	if task.Status.State != a2a.TaskStateCompleted || completed.Status != "completed" {
		t.Fatalf("unexpected task=%q checkout=%q", task.Status.State, completed.Status)
	}

	// 5. Verify embedded AP2 receipt DataPart & cryptographic receipt chain.
	recBundle, ok, err := a2a.ExtractAP2ReceiptBundle(task.Artifacts[0].Parts)
	if err != nil || !ok || recBundle.CheckoutReceipt == "" || recBundle.PaymentReceipt == "" {
		t.Fatalf("ExtractAP2ReceiptBundle = (%+v, %v, %v)", recBundle, ok, err)
	}
	verified, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    completed,
		MerchantPublicKey:           srv.SigningPublicKey(),
		ProcessorPublicKey:          &procPriv.PublicKey,
		ExpectedCheckoutMandateHash: vdc.DigestToken(closedChkToken),
		ExpectedPaymentMandateHash:  vdc.DigestToken(closedPayToken),
	})
	if err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}
	if verified.Checkout.Total.AmountMinor != totalAmt || verified.Payment.Status != receipt.StatusCaptured {
		t.Fatalf("unexpected verified receipts: %+v", verified)
	}

	// 6. Verify OpenTelemetry recorded A2A client & server spans and metrics.
	spans := spanExporter.GetSpans()
	foundA2AClientSpan := false
	foundA2AServerSpan := false
	for _, sp := range spans {
		if sp.Name != ucpotel.SpanTransportCall {
			continue
		}
		var tr, role string
		for _, attr := range sp.Attributes {
			if attr.Key == "ucp.transport" {
				tr = attr.Value.AsString()
			}
			if attr.Key == "ucp.role" {
				role = attr.Value.AsString()
			}
		}
		if tr == "a2a" {
			if role == "client" {
				foundA2AClientSpan = true
			}
			if role == "server" {
				foundA2AServerSpan = true
			}
		}
	}
	if !foundA2AClientSpan || !foundA2AServerSpan {
		t.Fatalf("expected OTel A2A client & server spans, found client=%v server=%v (total spans=%d)", foundA2AClientSpan, foundA2AServerSpan, len(spans))
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(ctx, &rm); err != nil {
		t.Fatalf("metricReader.Collect: %v", err)
	}
	if len(rm.ScopeMetrics) == 0 {
		t.Fatal("expected recorded OpenTelemetry scope metrics for A2A + AP2 flow")
	}
}
