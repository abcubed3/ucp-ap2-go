package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev"
	"ucp.abcubed3.dev/agent"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
)

func ExampleNewClient() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }

	// Generate demo keys for the buyer, agent (HTTP P-256 + AP2 Ed25519), merchant, and processor.
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	httpKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ap2Key, _ := ed25519.GenerateKey(rand.Reader)
	merchantPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, processorPriv, _ := ed25519.GenerateKey(rand.Reader)

	srv, openChk, openPay := startExampleAP2Merchant(fixedClock, userPriv, httpKey, ap2Key, merchantPriv, processorPriv)
	defer srv.Close()

	// Configure the high-level ucp/agent client in a single constructor call.
	client, err := agent.NewClient(
		agent.WithProfileURL(srv.URL+"/agent/.well-known/ucp"),
		agent.WithHTTPKey("agent-http-k1", httpKey),
		agent.WithAP2Signer("agent-ap2-k1", ap2Key),
		agent.WithClock(fixedClock),
		agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		fmt.Println("client error:", err)
		return
	}

	// Discover /.well-known/ucp, negotiate capabilities, and open a signed REST session.
	sess, err := client.Connect(context.Background(), srv.URL, agent.WithRequireAP2(true))
	if err != nil {
		fmt.Println("connect error:", err)
		return
	}
	defer func() { _ = sess.Close() }()

	// Create a checkout, bind Open-to-Closed AP2 mandates, complete, and verify signed receipts.
	chk, err := sess.Commerce().CreateCheckout(context.Background(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		fmt.Println("create checkout error:", err)
		return
	}
	res, err := sess.CompleteAutonomousCheckout(context.Background(), chk, agent.AutonomousCompletionInput{
		MandateBindingInput: agent.MandateBindingInput{
			OpenCheckoutVDC: openChk,
			OpenPaymentVDC:  openPay,
			Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
		},
	})
	if err != nil {
		fmt.Println("complete error:", err)
		return
	}

	fmt.Printf("transport=%s ap2_locked=%v status=%s receipts=%s/%s\n",
		sess.Transport(),
		sess.NegotiatedSession().AP2Locked,
		res.CompletedCheckout.Status,
		res.VerifiedReceipts.Checkout.Status,
		res.VerifiedReceipts.Payment.Status,
	)
	// Output:
	// transport=rest ap2_locked=true status=completed receipts=Success/Success
}

func startExampleAP2Merchant(
	fixedClock func() time.Time,
	userPriv *ecdsa.PrivateKey,
	httpKey *ecdsa.PrivateKey,
	ap2Key ed25519.PrivateKey,
	merchantPriv *ecdsa.PrivateKey,
	processorPriv ed25519.PrivateKey,
) (*httptest.Server, string, string) {
	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	ap2JWK, _ := vdc.JWKFromPublicKey(ap2Key.Public())
	ap2JWK.Kid = "agent-ap2-k1"
	merchJWK, _ := vdc.JWKFromPublicKey(&merchantPriv.PublicKey)
	merchJWK.Kid = "merch-k1"
	merchSK, _ := ap2bridge.JWKToSigningKey(merchJWK)
	procJWK, _ := vdc.JWKFromPublicKey(processorPriv.Public())
	procJWK.Kid = "proc-k1"
	procSK, _ := ap2bridge.JWKToSigningKey(procJWK)
	httpSK, _ := signing.ECDSAPublicKeyToJWK("agent-http-k1", &httpKey.PublicKey)
	agentProf := agent.DefaultProfile(&httpSK)

	var mux *http.ServeMux
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r)
	}))

	m := ucpcheck.NewMerchant(srv.URL, fixedClock)
	wrapped, _ := ap2bridge.WrapCheckoutService(m, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                merchantPriv,
		MerchantKeyID:                 "merch-k1",
		ExpectedMerchantID:            srv.URL,
		ExpectedAudience:              srv.URL,
		VerifyPaymentMandateInProcess: true,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: fixedClock},
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, ap2JWK, nil
		},
		IssueReceipts: func(_ context.Context, raw []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			var chk schema.Checkout
			_ = json.Unmarshal(raw, &chk)
			orderID := chk.ID
			if chk.Order != nil && chk.Order.ID != "" {
				orderID = chk.Order.ID
			}
			chkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       srv.URL,
				IAT:       fixedClock().Unix(),
				Reference: summary.ClosedCheckoutReference,
				OrderID:   orderID,
			}, receipt.WithKeyID("merch-k1"))
			if err != nil {
				return "", "", err
			}
			payRcpt, err := receipt.SignPaymentReceipt(processorPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "https://processor.example",
				IAT:                   fixedClock().Unix(),
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "pay_1",
				PSPConfirmationID:     "psp_conf_1",
				NetworkConfirmationID: "net_conf_1",
			}, receipt.WithKeyID("proc-k1"))
			return chkRcpt, payRcpt, err
		},
	})

	handlers := transport.Handlers{Checkout: wrapped}
	prof, _ := transport.BuildMerchantProfile(
		srv.URL,
		ucp.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint(srv.URL+"/ucp"),
		transport.WithProfileSigningKeys(merchSK, procSK),
		transport.WithProfileAP2Mandate(),
		transport.WithProfilePaymentHandlers(map[string][]discovery.PaymentHandlerEntry{
			schema.AP2MandateExtensionID: {{ID: "ap2_mandate", Version: ucp.SpecVersion}},
		}),
		transport.WithProfileAllowInsecureLoopback(true),
	)
	wrapper := transport.NewServiceWrapperFromHandlers(
		handlers,
		transport.WithMerchantProfile(prof),
		transport.WithClock(fixedClock),
		transport.WithAllowInsecureLoopback(true),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)
	discHandler, _ := wrapper.DiscoveryHandler()
	mux = http.NewServeMux()
	mux.Handle(discovery.WellKnownPath, discHandler)
	mux.Handle("/ucp/", rest.NewHandlerFromWrapper(wrapper, rest.WithBasePath("/ucp"), rest.WithRequireSignatures(true)))

	now := fixedClock().Unix()
	exp := fixedClock().Add(time.Hour).Unix()
	oc, _ := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": ap2JWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "sku_espresso", Title: "Espresso"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now).ExpiresAt(exp).Build()
	openChk, _ := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{KeyID: "user-k1", JTI: "jti_oc_ex"})

	op, _ := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": ap2JWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: vdc.DigestToken(openChk)}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 50000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: srv.URL, Name: srv.URL}}}).
		IssuedAt(now).ExpiresAt(exp).Build()
	openPay, _ := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{KeyID: "user-k1", JTI: "jti_op_ex"})

	return srv, openChk, openPay
}
