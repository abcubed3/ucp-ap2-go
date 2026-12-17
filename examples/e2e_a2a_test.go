package examples_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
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
			VerifyPaymentMandateInProcess: true,
			VerifyOptions: verify.ChainVerifyOptions{
				Observer: ap2Obs,
			},
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, agentJWK, nil
			},
			IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
				var chk schema.Checkout
				if err := json.Unmarshal(rawCompleted, &chk); err != nil {
					return "", "", err
				}
				now := time.Now().UTC().Unix()
				cr, err := receipt.SignCheckoutReceipt(srv.SigningKey(), receipt.CheckoutReceipt{
					Status:    receipt.StatusSuccess,
					ISS:       ucpcheck.DefaultBaseURL,
					IAT:       now,
					Reference: summary.ClosedCheckoutReference,
					OrderID:   chk.OrderID,
				}, receipt.WithKeyID(srv.SigningKeyID()))
				if err != nil {
					return "", "", err
				}
				pr, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
					Status:                receipt.StatusSuccess,
					ISS:                   "proc.example",
					IAT:                   now,
					Reference:             summary.ClosedPaymentReference,
					PaymentID:             "txn_" + chk.OrderID,
					PSPConfirmationID:     "psp_" + chk.OrderID,
					NetworkConfirmationID: "net_" + chk.OrderID,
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
		JTI:   "oc_a2a_e2e_1",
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
		Payee(mandate.Merchant{ID: ucpcheck.DefaultBaseURL, Name: ucpcheck.DefaultBaseURL}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: openChkSDHash}).
		AddConstraint(mandate.PaymentBudgetConstraint{Max: 10000, Currency: "USD"}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 10000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: ucpcheck.DefaultBaseURL, Name: ucpcheck.DefaultBaseURL}}}).
		AddConstraint(mandate.PaymentAllowedInstrumentsConstraint{Allowed: []mandate.PaymentInstrument{{ID: "card_visa_4242", Type: "tokenized_card"}}}).
		IssuedAt(iat).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("NewOpenPaymentMandateV2Builder: %v", err)
	}
	openPayToken, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		JTI:   "op_a2a_e2e_1",
		CNF:   agentJWK,
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	closedChkToken, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       chk.WireJSON(),
		MerchantPublicKey: srv.SigningPublicKey(),
		HolderSigner:      agentPriv,
		HolderKeyID:       "agent-a2a-e2e-k1",
		OpenCheckoutChain: openChkToken,
		Audience:          ucpcheck.DefaultBaseURL,
		Nonce:             chk.ID,
		IssuedAt:          iat,
		ExpiresAt:         now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	pm, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: ucpcheck.DefaultBaseURL, Name: ucpcheck.DefaultBaseURL}).
		PaymentAmount(mandate.Amount{Amount: totalAmt, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"}).
		IssuedAt(iat).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("NewPaymentMandateBuilder: %v", err)
	}
	closedPayToken, err := vdc.DelegateMandate(openPayToken, agentPriv, vdc.DelegateHopOptions{
		KeyID:    "agent-a2a-e2e-k1",
		Audience: ucpcheck.DefaultBaseURL,
		Nonce:    chk.ID,
		IssuedAt: iat,
	}, pm)
	if err != nil {
		t.Fatalf("DelegateMandate(closedPay): %v", err)
	}

	completed, err := client.CompleteCheckout(
		ctx,
		chk.ID,
		&schema.CompleteCheckoutRequest{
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
		},
	)
	if err != nil {
		t.Fatalf("CompleteCheckout: %v", err)
	}
	if completed.Status != "completed" {
		t.Fatalf("unexpected checkout=%q", completed.Status)
	}

	// 5. Verify embedded AP2 v1 DataPart interoperability & x402 DeriveMandateNonce32 binding.
	v1MandateParts, err := a2a.EmbedAP2V1MandateParts(ap2a2a.V1Mandates{
		CheckoutMandateSDJWT: closedChkToken,
		PaymentMandateSDJWT:  closedPayToken,
	})
	if err != nil || len(v1MandateParts) != 2 {
		t.Fatalf("EmbedAP2V1MandateParts = (%d parts, %v)", len(v1MandateParts), err)
	}
	extractedAP2V1Mandates, ok, err := a2a.ExtractAP2MandateBundle(v1MandateParts)
	if err != nil || !ok || extractedAP2V1Mandates.ClosedCheckoutMandate != closedChkToken {
		t.Fatalf("ExtractAP2MandateBundle(v1 DataParts) = (%+v, %v, %v)", extractedAP2V1Mandates, ok, err)
	}

	v1ReceiptsIn := ap2a2a.V1Receipts{
		CheckoutReceipt: mustRawAP2String(t, completed, "checkout_receipt"),
		PaymentReceipt:  mustRawAP2String(t, completed, "payment_receipt"),
	}
	v1ReceiptParts, err := ap2a2a.EncodeV1ReceiptDataParts(v1ReceiptsIn)
	if err != nil || len(v1ReceiptParts) != 2 {
		t.Fatalf("EncodeV1ReceiptDataParts = (%d parts, %v)", len(v1ReceiptParts), err)
	}
	roundTripV1Receipts, err := ap2a2a.ExtractReceiptsFromDataParts(v1ReceiptParts)
	if err != nil || roundTripV1Receipts.CheckoutReceipt != v1ReceiptsIn.CheckoutReceipt || roundTripV1Receipts.PaymentReceipt != v1ReceiptsIn.PaymentReceipt {
		t.Fatalf("ExtractReceiptsFromDataParts(v1) = (%+v, %v)", roundTripV1Receipts, err)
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
		MerchantPublicKey:           srv.SigningPublicKey(),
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

	// Verify DeriveMandateNonce32 x402 instrument binding (matching succeeds, mismatched fails closed).
	x402BasePM, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: ucpcheck.DefaultBaseURL, Name: ucpcheck.DefaultBaseURL}).
		PaymentAmount(mandate.Amount{Amount: totalAmt, Currency: "USD"}).
		PaymentInstrument(mandate.PaymentInstrument{
			ID:   "x402_usdc_base",
			Type: "x402",
			Extensions: rawExtMap(t, map[string]string{
				"network":       "eip155:8453",
				"asset":         "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
				"payee_address": "0x2222222222222222222222222222222222222222",
				"facilitator":   "https://facilitator.example",
			}),
		}).
		IssuedAt(iat).
		ExpiresAt(now.Add(15 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("NewPaymentMandateBuilder(x402): %v", err)
	}
	x402Chain, err := vdc.IssueDirectPaymentMandate(userPriv, x402BasePM, vdc.MandateIssueOptions{KeyID: "user-k1"})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate(x402): %v", err)
	}
	_, expectedNonceHex := mandate.DeriveMandateNonce32(x402Chain)
	boundX402Inst := mandate.PaymentInstrument{
		ID:   "x402_usdc_base",
		Type: "x402",
		Extensions: rawExtMap(t, map[string]string{
			"network":             "eip155:8453",
			"asset":               "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
			"payee_address":       "0x2222222222222222222222222222222222222222",
			"facilitator":         "https://facilitator.example",
			"authorization_nonce": expectedNonceHex,
		}),
	}
	binderReg := mandate.DefaultInstrumentBinderRegistry()
	if err := binderReg.ValidateAndBind(boundX402Inst, x402BasePM, x402Chain); err != nil {
		t.Fatalf("ValidateAndBind(x402 valid nonce): %v", err)
	}
	badNonceInst := boundX402Inst
	badNonceInst.Extensions = rawExtMap(t, map[string]string{
		"network":             "eip155:8453",
		"asset":               "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
		"payee_address":       "0x2222222222222222222222222222222222222222",
		"facilitator":         "https://facilitator.example",
		"authorization_nonce": "0x0000000000000000000000000000000000000000000000000000000000000000",
	})
	if err := binderReg.ValidateAndBind(badNonceInst, x402BasePM, x402Chain); !errors.Is(err, mandate.ErrInstrumentBindingFailed) {
		t.Fatalf("ValidateAndBind(x402 bad nonce) = %v, want ErrInstrumentBindingFailed", err)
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

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func rawExtMap(t *testing.T, kv map[string]string) map[string]json.RawMessage {
	t.Helper()
	out := make(map[string]json.RawMessage, len(kv))
	for k, v := range kv {
		b, _ := json.Marshal(v)
		out[k] = json.RawMessage(b)
	}
	return out
}

func mustRawAP2String(t *testing.T, chk *schema.Checkout, key string) string {
	t.Helper()
	blk, ok, err := ap2bridge.ExtractAP2Block(chk)
	if err != nil || !ok || blk == nil {
		t.Fatalf("ExtractAP2Block failed: ok=%v err=%v", ok, err)
	}
	switch key {
	case "checkout_receipt":
		return blk.CheckoutReceipt
	case "payment_receipt":
		return blk.PaymentReceipt
	default:
		t.Fatalf("unknown ap2 key %q", key)
		return ""
	}
}
