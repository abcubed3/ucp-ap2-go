package agent_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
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
	"ucp.abcubed3.dev/telemetry"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
)

type customSigner struct {
	inner crypto.Signer
}

func (s customSigner) Public() crypto.PublicKey { return s.inner.Public() }

func (s customSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.inner.Sign(r, digest, opts)
}

type recordingHook struct {
	mu     sync.Mutex
	events []string
}

func (h *recordingHook) OnDiscovery(_ context.Context, _ telemetry.DiscoveryEvent) {
	h.record("discovery")
}

func (h *recordingHook) OnNegotiate(_ context.Context, _ telemetry.NegotiateEvent) {
	h.record("negotiation")
}

func (h *recordingHook) OnTransportCall(_ context.Context, _ telemetry.TransportEvent) {
	h.record("transport")
}

func (h *recordingHook) OnWebhook(_ context.Context, _ telemetry.WebhookEvent) {
	h.record("webhook")
}

func (h *recordingHook) record(name string) {
	h.mu.Lock()
	h.events = append(h.events, name)
	h.mu.Unlock()
}

func (h *recordingHook) has(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, ev := range h.events {
		if ev == name {
			return true
		}
	}
	return false
}

type testMerchantEnv struct {
	server        *httptest.Server
	merchantURL   string
	agentURL      string
	userPriv      *ecdsa.PrivateKey
	merchantPriv  *ecdsa.PrivateKey
	processorPriv ed25519.PrivateKey
	httpKey       *ecdsa.PrivateKey
	ap2Key        ed25519.PrivateKey
	clock         func() time.Time
}

func newTestMerchantEnv(t *testing.T, enableAP2 bool) *testMerchantEnv {
	t.Helper()

	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}

	merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}
	merchantJWK, err := vdc.JWKFromPublicKey(&merchantPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(merchant): %v", err)
	}
	merchantJWK.Kid = "merch-k1"
	merchantSigningKey, err := ap2bridge.JWKToSigningKey(merchantJWK)
	if err != nil {
		t.Fatalf("JWKToSigningKey(merchant): %v", err)
	}

	_, processorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(processor): %v", err)
	}
	processorJWK, err := vdc.JWKFromPublicKey(processorPriv.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(processor): %v", err)
	}
	processorJWK.Kid = "proc-k1"
	processorSigningKey, err := ap2bridge.JWKToSigningKey(processorJWK)
	if err != nil {
		t.Fatalf("JWKToSigningKey(processor): %v", err)
	}

	httpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(http): %v", err)
	}
	_, ap2Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(ap2): %v", err)
	}
	ap2JWK, err := vdc.JWKFromPublicKey(ap2Key.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey(ap2): %v", err)
	}
	ap2JWK.Kid = "agent-ap2-k1"

	httpSigningKey, err := signing.ECDSAPublicKeyToJWK("agent-http-k1", &httpKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	agentProf := agent.DefaultProfile(&httpSigningKey)

	var mux *http.ServeMux
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	baseURL := srv.URL
	m := ucpcheck.NewMerchant(baseURL, fixedClock)

	var checkoutSvc transport.CheckoutService = m
	if enableAP2 {
		wrapped, err := ap2bridge.WrapCheckoutService(m, ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner:                merchantPriv,
			MerchantKeyID:                 "merch-k1",
			ExpectedMerchantID:            baseURL,
			ExpectedAudience:              baseURL,
			VerifyPaymentMandateInProcess: true,
			VerifyOptions:                 verify.ChainVerifyOptions{Clock: fixedClock},
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, ap2JWK, nil
			},
			IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
				var chk schema.Checkout
				if err := json.Unmarshal(rawCompleted, &chk); err != nil {
					return "", "", err
				}
				orderID := chk.ID
				if chk.Order != nil && chk.Order.ID != "" {
					orderID = chk.Order.ID
				}
				chkRcpt, err := receipt.SignCheckoutReceipt(merchantPriv, receipt.CheckoutReceipt{
					Status:    receipt.StatusSuccess,
					ISS:       baseURL,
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
					PaymentID:             "pay_test_1",
					PSPConfirmationID:     "psp_conf_1",
					NetworkConfirmationID: "net_conf_1",
				}, receipt.WithKeyID("proc-k1"))
				return chkRcpt, payRcpt, err
			},
		})
		if err != nil {
			t.Fatalf("WrapCheckoutService: %v", err)
		}
		checkoutSvc = wrapped
	}

	handlers := transport.Handlers{
		Catalog:  m,
		Location: m,
		Cart:     m,
		Checkout: checkoutSvc,
	}

	profOpts := []transport.ProfileOption{
		transport.WithProfileRESTEndpoint(baseURL + "/ucp"),
		transport.WithProfileMCPEndpoint(baseURL + "/mcp"),
		transport.WithProfileSigningKeys(merchantSigningKey, processorSigningKey),
		transport.WithProfileAllowInsecureLoopback(true),
	}
	if enableAP2 {
		profOpts = append(profOpts,
			transport.WithProfileAP2Mandate(),
			transport.WithProfilePaymentHandlers(map[string][]discovery.PaymentHandlerEntry{
				schema.AP2MandateExtensionID: {{
					ID:      "ap2_mandate",
					Version: ucp.SpecVersion,
				}},
			}),
		)
	}
	merchantProf, err := transport.BuildMerchantProfile(baseURL, ucp.SpecVersion, handlers, profOpts...)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	wrapper := transport.NewServiceWrapperFromHandlers(
		handlers,
		transport.WithMerchantProfile(merchantProf),
		transport.WithClock(fixedClock),
		transport.WithAllowInsecureLoopback(true),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return agentProf, nil
		}),
	)

	restHandler := rest.NewHandlerFromWrapper(
		wrapper,
		rest.WithBasePath("/ucp"),
		rest.WithRequireSignatures(true),
	)
	mcpHandler := mcp.NewHandlerFromWrapper(
		wrapper,
		mcp.WithRequireSignatures(true),
		mcp.WithOmitDuplicateTextContent(true),
	)

	discHandler, err := wrapper.DiscoveryHandler()
	if err != nil {
		t.Fatalf("DiscoveryHandler: %v", err)
	}
	mux = http.NewServeMux()
	mux.Handle(discovery.WellKnownPath, discHandler)
	mux.Handle("/ucp/", restHandler)
	mux.Handle("/mcp", mcpHandler)

	return &testMerchantEnv{
		server:        srv,
		merchantURL:   baseURL,
		agentURL:      baseURL + "/agent/.well-known/ucp",
		userPriv:      userPriv,
		merchantPriv:  merchantPriv,
		processorPriv: processorPriv,
		httpKey:       httpKey,
		ap2Key:        ap2Key,
		clock:         fixedClock,
	}
}

func delegateOpenMandates(t *testing.T, env *testMerchantEnv, agentJWK *vdc.JWK) (string, string) {
	t.Helper()
	now := env.clock().Unix()
	exp := env.clock().Add(time.Hour).Unix()

	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.CheckoutLineItemsConstraint{
			Items: []mandate.LineItemRequirements{{
				ID:              "li_1",
				AcceptableItems: []mandate.Item{{ID: "sku_espresso", Title: "Espresso"}},
				Quantity:        1,
			}},
		}).
		IssuedAt(now).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenCheckoutMandate build: %v", err)
	}
	openChk, err := vdc.IssueOpenCheckoutMandateV2(env.userPriv, oc, vdc.MandateIssueOptions{
		KeyID: "user-root-k1",
		JTI:   "jti_open_chk_1",
	})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}

	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": agentJWK}).
		AddConstraint(mandate.PaymentReferenceConstraint{
			ConditionalTransactionID: vdc.DigestToken(openChk),
		}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{
			Currency: "USD",
			Max:      50000,
		}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{
			Allowed: []mandate.Merchant{{ID: env.merchantURL, Name: env.merchantURL}},
		}).
		IssuedAt(now).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate build: %v", err)
	}
	openPay, err := vdc.IssueOpenPaymentMandateV2(env.userPriv, op, vdc.MandateIssueOptions{
		KeyID: "user-root-k1",
		JTI:   "jti_open_pay_1",
	})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}
	return openChk, openPay
}

func TestClientEndToEndRESTAndMCP(t *testing.T) {
	t.Parallel()

	env := newTestMerchantEnv(t, true)
	hook := &recordingHook{}

	var customTransportCalls atomic.Int32
	baseRT := env.server.Client().Transport
	httpClient := &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			customTransportCalls.Add(1)
			return baseRT.RoundTrip(req)
		}),
	}

	c, err := agent.NewClient(
		agent.WithProfileURL(env.agentURL),
		agent.WithHTTPSigner("agent-http-k1", customSigner{inner: env.httpKey}),
		agent.WithAP2Signer("agent-ap2-k1", customSigner{inner: env.ap2Key}),
		agent.WithHTTPClient(httpClient),
		agent.WithTelemetryHook(hook),
		agent.WithClock(env.clock),
		agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	for _, kind := range []transport.TransportKind{transport.TransportREST, transport.TransportMCP} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()

			openChk, openPay := delegateOpenMandates(t, env, c.AP2PublicJWK())

			sess, err := c.Connect(
				t.Context(),
				env.merchantURL,
				agent.WithConnectTransport(kind),
				agent.WithRequireAP2(true),
				agent.WithVerifyMCPTools(kind == transport.TransportMCP),
			)
			if err != nil {
				t.Fatalf("Connect(%s): %v", kind, err)
			}
			defer func() { _ = sess.Close() }()

			if sess.Transport() != kind {
				t.Fatalf("Transport() = %q, want %q", sess.Transport(), kind)
			}
			if !sess.NegotiatedSession().AP2Locked {
				t.Fatal("expected AP2Locked=true")
			}

			chk, err := sess.Commerce().CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
				Currency: "USD",
				LineItems: []schema.LineItemInput{{
					Item:     schema.ItemRefInput{ID: "sku_espresso"},
					Quantity: 1,
				}},
			})
			if err != nil {
				t.Fatalf("CreateCheckout(%s): %v", kind, err)
			}

			res, err := sess.CompleteAutonomousCheckout(t.Context(), chk, agent.AutonomousCompletionInput{
				MandateBindingInput: agent.MandateBindingInput{
					OpenCheckoutVDC: openChk,
					OpenPaymentVDC:  openPay,
					Instrument: mandate.PaymentInstrument{
						ID:   "card_visa_4242",
						Type: "tokenized_card",
					},
				},
			})
			if err != nil {
				t.Fatalf("CompleteAutonomousCheckout(%s): %v", kind, err)
			}
			if res.CompletedCheckout.Status != "completed" {
				t.Fatalf("Status = %q, want completed", res.CompletedCheckout.Status)
			}
			if res.VerifiedReceipts.Checkout.Status != receipt.StatusSuccess ||
				res.VerifiedReceipts.Payment.Status != receipt.StatusSuccess {
				t.Fatalf("unexpected receipts: %+v", res.VerifiedReceipts)
			}
		})
	}

	t.Cleanup(func() {
		if customTransportCalls.Load() == 0 {
			t.Error("expected custom HTTP client to be invoked")
		}
		for _, want := range []string{"discovery", "negotiation", "transport"} {
			if !hook.has(want) {
				t.Errorf("expected telemetry hook event %q", want)
			}
		}
	})
}

func TestClientRejectsNonP256HTTPSigner(t *testing.T) {
	t.Parallel()

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(ed25519): %v", err)
	}
	if _, err := agent.NewClient(agent.WithHTTPSigner("bad-k1", edPriv)); err == nil {
		t.Fatal("expected NewClient to reject Ed25519 HTTP signer, got nil")
	}

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(p384): %v", err)
	}
	if _, err := agent.NewClient(agent.WithHTTPSigner("bad-p384", p384Priv)); err == nil {
		t.Fatal("expected NewClient to reject P-384 HTTP signer, got nil")
	}
}

func TestClientLoopbackGuardrails(t *testing.T) {
	t.Parallel()

	// Plain HTTP loopback profile URL is rejected without WithAllowInsecureLoopback(true).
	if _, err := agent.NewClient(agent.WithProfileURL("http://127.0.0.1:8080/.well-known/ucp")); err == nil {
		t.Fatal("expected http://127.0.0.1 profile URL to fail without WithAllowInsecureLoopback(true)")
	}

	// Non-loopback HTTP profile URL is rejected even with WithAllowInsecureLoopback(true).
	if _, err := agent.NewClient(
		agent.WithProfileURL("http://agent.example/.well-known/ucp"),
		agent.WithAllowInsecureLoopback(true),
	); err == nil {
		t.Fatal("expected non-loopback http:// profile URL to fail even with WithAllowInsecureLoopback(true)")
	}

	// Plain HTTP loopback merchant discovery is rejected without WithAllowInsecureLoopback(true).
	env := newTestMerchantEnv(t, false)
	c, err := agent.NewClient()
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.Connect(t.Context(), env.merchantURL); err == nil {
		t.Fatal("expected Connect to http://127.0.0.1 to fail without WithAllowInsecureLoopback(true)")
	}

	// Plain HTTP loopback succeeds with WithAllowInsecureLoopback(true).
	cLoopback, err := agent.NewClient(
		agent.WithProfileURL(env.agentURL),
		agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClient(loopback): %v", err)
	}
	sess, err := cLoopback.Connect(t.Context(), env.merchantURL)
	if err != nil {
		t.Fatalf("Connect(loopback): %v", err)
	}
	_ = sess.Close()
}

func TestClientAP2VerificationFailures(t *testing.T) {
	t.Parallel()

	t.Run("require_ap2_fails_when_merchant_lacks_ap2", func(t *testing.T) {
		t.Parallel()
		env := newTestMerchantEnv(t, false)
		c, err := agent.NewClient(
			agent.WithProfileURL(env.agentURL),
			agent.WithHTTPKey("agent-http-k1", env.httpKey),
			agent.WithAllowInsecureLoopback(true),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = c.Connect(t.Context(), env.merchantURL, agent.WithRequireAP2(true))
		if !errors.Is(err, agent.ErrAP2NotNegotiated) {
			t.Fatalf("Connect error = %v, want %v", err, agent.ErrAP2NotNegotiated)
		}
	})

	t.Run("missing_ap2_signer_fails_bind", func(t *testing.T) {
		t.Parallel()
		env := newTestMerchantEnv(t, true)
		c, err := agent.NewClient(
			agent.WithProfileURL(env.agentURL),
			agent.WithHTTPKey("agent-http-k1", env.httpKey),
			agent.WithClock(env.clock),
			agent.WithAllowInsecureLoopback(true),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sess, err := c.Connect(t.Context(), env.merchantURL, agent.WithRequireAP2(true))
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		chk, err := sess.Commerce().CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}
		_, err = sess.BindMandates(t.Context(), chk, agent.MandateBindingInput{
			OpenCheckoutVDC: "open-chk",
			OpenPaymentVDC:  "open-pay",
		})
		if !errors.Is(err, agent.ErrAP2SignerRequired) {
			t.Fatalf("BindMandates error = %v, want %v", err, agent.ErrAP2SignerRequired)
		}
	})

	t.Run("tampered_merchant_authorization_fails", func(t *testing.T) {
		t.Parallel()
		env := newTestMerchantEnv(t, true)
		c, err := agent.NewClient(
			agent.WithProfileURL(env.agentURL),
			agent.WithHTTPKey("agent-http-k1", env.httpKey),
			agent.WithAP2Signer("agent-ap2-k1", env.ap2Key),
			agent.WithClock(env.clock),
			agent.WithAllowInsecureLoopback(true),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sess, err := c.Connect(t.Context(), env.merchantURL, agent.WithRequireAP2(true))
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		chk, err := sess.Commerce().CreateCheckout(t.Context(), &schema.CreateCheckoutRequest{
			Currency:  "USD",
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
		})
		if err != nil {
			t.Fatalf("CreateCheckout: %v", err)
		}

		// Tamper with the checkout's wire JSON so the detached JWS signature fails.
		chk.SetWireJSON([]byte(`{"id":"chk_tampered","currency":"USD","totals":[{"type":"total","amount":1}]}`))
		if _, err := sess.VerifyMerchantAuthorization(chk); err == nil {
			t.Fatal("expected VerifyMerchantAuthorization to fail on tampered checkout")
		}
	})

	t.Run("missing_receipts_fails_verify", func(t *testing.T) {
		t.Parallel()
		env := newTestMerchantEnv(t, true)
		c, err := agent.NewClient(
			agent.WithProfileURL(env.agentURL),
			agent.WithHTTPKey("agent-http-k1", env.httpKey),
			agent.WithClock(env.clock),
			agent.WithAllowInsecureLoopback(true),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sess, err := c.Connect(t.Context(), env.merchantURL, agent.WithRequireAP2(true))
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		unreceipted := &schema.Checkout{ID: "chk_no_rcpt", Status: "completed"}
		if _, err := sess.VerifyReceipts(unreceipted, agent.ReceiptVerifyInput{}); err == nil {
			t.Fatal("expected VerifyReceipts to fail when receipts are missing")
		}
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type countingSigner struct {
	inner crypto.Signer
	calls atomic.Int32
}

func (s *countingSigner) Public() crypto.PublicKey { return s.inner.Public() }

func (s *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls.Add(1)
	return s.inner.Sign(r, digest, opts)
}

func TestBindMandatesTotalPresence(t *testing.T) {
	t.Parallel()

	env := newTestMerchantEnv(t, true)
	signer := &countingSigner{inner: env.ap2Key}
	c, err := agent.NewClient(
		agent.WithProfileURL(env.agentURL),
		agent.WithHTTPKey("agent-http-k1", env.httpKey),
		agent.WithAP2Signer("agent-ap2-k1", signer),
		agent.WithClock(env.clock),
		agent.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	sess, err := c.Connect(t.Context(), env.merchantURL, agent.WithRequireAP2(true))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	openChk, openPay := delegateOpenMandates(t, env, c.AP2PublicJWK())

	t.Run("missing_total_fails_locally_before_signing", func(t *testing.T) {
		beforeCalls := signer.calls.Load()
		chk := &schema.Checkout{
			ID:       "chk_missing_total",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_espresso", Title: "Espresso", Price: 450},
				Quantity: 1,
			}},
			Totals: []schema.Total{{Type: "subtotal", Amount: 450}},
		}
		if _, err := ap2bridge.SignCheckout(env.merchantPriv, chk, ap2bridge.WithKeyID("merch-k1")); err != nil {
			t.Fatalf("SignCheckout: %v", err)
		}

		_, err := sess.BindMandates(t.Context(), chk, agent.MandateBindingInput{
			OpenCheckoutVDC: openChk,
			OpenPaymentVDC:  openPay,
			Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
		})
		if !errors.Is(err, agent.ErrMissingCheckoutTotal) {
			t.Fatalf("BindMandates error = %v, want %v", err, agent.ErrMissingCheckoutTotal)
		}
		if got := signer.calls.Load(); got != beforeCalls {
			t.Fatalf("AP2 signer was invoked %d times on missing total, want 0", got-beforeCalls)
		}
	})

	t.Run("explicit_zero_total_succeeds", func(t *testing.T) {
		chk := &schema.Checkout{
			ID:       "chk_zero_total",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_espresso", Title: "Espresso", Price: 0},
				Quantity: 1,
			}},
			Totals: []schema.Total{{Type: "total", Amount: 0}},
		}
		if _, err := ap2bridge.SignCheckout(env.merchantPriv, chk, ap2bridge.WithKeyID("merch-k1")); err != nil {
			t.Fatalf("SignCheckout: %v", err)
		}

		bound, err := sess.BindMandates(t.Context(), chk, agent.MandateBindingInput{
			OpenCheckoutVDC: openChk,
			OpenPaymentVDC:  openPay,
			Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
		})
		if err != nil {
			t.Fatalf("BindMandates(explicit 0 total): %v", err)
		}
		if bound.Request == nil || bound.CheckoutMandateRef == "" || bound.PaymentMandateRef == "" {
			t.Fatalf("expected populated BoundCompletion, got %+v", bound)
		}
	})
}

func TestVerifyReceiptsPresenceAndKeyResolution(t *testing.T) {
	t.Parallel()

	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }

	newSessionWithKeys := func(t *testing.T, keys ...discovery.SigningKey) *agent.MerchantSession {
		t.Helper()
		httpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(http): %v", err)
		}
		caps := map[string][]discovery.CapabilityEntry{
			schema.CapabilityCheckoutID: {{
				Version: ucp.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
			}},
		}
		if len(keys) > 0 {
			caps[schema.AP2MandateExtensionID] = []discovery.CapabilityEntry{{
				Version: ucp.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
				Extends: []string{schema.CapabilityCheckoutID},
				Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
			}}
		}
		merchantProf := &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:         ucp.SpecVersion,
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
				Services: map[string][]discovery.ServiceBinding{
					transport.DefaultShoppingService: {{
						Version:   ucp.SpecVersion,
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Endpoint:  "https://merchant.example/ucp",
					}},
				},
				Capabilities: caps,
			},
			Keys: keys,
		}
		c, err := agent.NewClient(
			agent.WithHTTPKey("agent-http-k1", httpKey),
			agent.WithClock(fixedClock),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sess, err := c.Connect(t.Context(), "https://merchant.example", agent.WithMerchantProfile(merchantProf))
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		return sess
	}

	t.Run("missing_ap2_block_reported_before_key_lookup", func(t *testing.T) {
		t.Parallel()
		// Merchant profile intentionally has NO keys; missing AP2 block must still be reported.
		sess := newSessionWithKeys(t)
		chk := &schema.Checkout{ID: "chk_no_ap2", Status: "completed"}
		_, err := sess.VerifyReceipts(chk, agent.ReceiptVerifyInput{})
		if !errors.Is(err, ap2bridge.ErrMissingAP2Block) {
			t.Fatalf("VerifyReceipts error = %v, want %v", err, ap2bridge.ErrMissingAP2Block)
		}
	})

	t.Run("missing_checkout_receipt_reported_before_key_lookup", func(t *testing.T) {
		t.Parallel()
		sess := newSessionWithKeys(t)
		chk := &schema.Checkout{ID: "chk_no_chk_rcpt", Status: "completed"}
		if err := schema.EncodeExtension(&chk.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			PaymentReceipt: "a.b.c",
		}); err != nil {
			t.Fatalf("EncodeExtension: %v", err)
		}
		_, err := sess.VerifyReceipts(chk, agent.ReceiptVerifyInput{})
		if !errors.Is(err, ap2bridge.ErrMissingReceipt) {
			t.Fatalf("VerifyReceipts error = %v, want %v", err, ap2bridge.ErrMissingReceipt)
		}
	})

	t.Run("missing_payment_receipt_reported_before_key_lookup", func(t *testing.T) {
		t.Parallel()
		sess := newSessionWithKeys(t)
		chk := &schema.Checkout{ID: "chk_no_pay_rcpt", Status: "completed"}
		if err := schema.EncodeExtension(&chk.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutReceipt: "a.b.c",
		}); err != nil {
			t.Fatalf("EncodeExtension: %v", err)
		}
		_, err := sess.VerifyReceipts(chk, agent.ReceiptVerifyInput{})
		if !errors.Is(err, ap2bridge.ErrMissingReceipt) {
			t.Fatalf("VerifyReceipts error = %v, want %v", err, ap2bridge.ErrMissingReceipt)
		}
	})

	t.Run("kidless_ecdsa_p256_processor_key_and_order_extension", func(t *testing.T) {
		t.Parallel()
		merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(merchant): %v", err)
		}
		procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(processor P-256): %v", err)
		}
		merchJWK, err := vdc.JWKFromPublicKey(&merchPriv.PublicKey)
		if err != nil {
			t.Fatalf("JWKFromPublicKey(merchant): %v", err)
		}
		merchJWK.Kid = "merch-ec-k1"
		merchSK, err := ap2bridge.JWKToSigningKey(merchJWK)
		if err != nil {
			t.Fatalf("JWKToSigningKey(merchant): %v", err)
		}
		procJWK, err := vdc.JWKFromPublicKey(&procPriv.PublicKey)
		if err != nil {
			t.Fatalf("JWKFromPublicKey(processor): %v", err)
		}
		procSK, err := ap2bridge.JWKToSigningKey(procJWK)
		if err != nil {
			t.Fatalf("JWKToSigningKey(processor): %v", err)
		}

		// Both merchant and processor keys are ECDSA P-256 (ES256); processor receipt has no kid.
		sess := newSessionWithKeys(t, merchSK, procSK)

		chkRcpt, err := receipt.SignCheckoutReceipt(merchPriv, receipt.CheckoutReceipt{
			Status:    receipt.StatusSuccess,
			ISS:       "https://merchant.example",
			IAT:       fixedClock().Unix(),
			Reference: "chk_ref_1",
			OrderID:   "ord_ec_1",
		})
		if err != nil {
			t.Fatalf("SignCheckoutReceipt: %v", err)
		}
		payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
			Status:                receipt.StatusSuccess,
			ISS:                   "https://processor.example",
			IAT:                   fixedClock().Unix(),
			Reference:             "pay_ref_1",
			PaymentID:             "pay_ec_1",
			PSPConfirmationID:     "psp_ec_1",
			NetworkConfirmationID: "net_ec_1",
		})
		if err != nil {
			t.Fatalf("SignPaymentReceipt: %v", err)
		}

		// Place checkout_receipt on checkout and payment_receipt on embedded order extensions.
		chk := &schema.Checkout{
			ID:      "chk_ec_kidless",
			Status:  "completed",
			OrderID: "ord_ec_1",
			Order:   &schema.Order{ID: "ord_ec_1"},
		}
		if err := schema.EncodeExtension(&chk.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutReceipt: chkRcpt,
		}); err != nil {
			t.Fatalf("EncodeExtension(checkout): %v", err)
		}
		if err := schema.EncodeExtension(&chk.Order.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			PaymentReceipt: payRcpt,
		}); err != nil {
			t.Fatalf("EncodeExtension(order): %v", err)
		}

		verified, err := sess.VerifyReceipts(chk, agent.ReceiptVerifyInput{
			ExpectedCheckoutMandateHash: "chk_ref_1",
			ExpectedPaymentMandateHash:  "pay_ref_1",
		})
		if err != nil {
			t.Fatalf("VerifyReceipts(kid-less ES256): %v", err)
		}
		if verified.Checkout.OrderID != "ord_ec_1" || verified.Payment.PaymentID != "pay_ec_1" {
			t.Fatalf("unexpected verified receipts: %+v", verified)
		}
	})

	t.Run("kidless_ed25519_processor_key", func(t *testing.T) {
		t.Parallel()
		merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(merchant): %v", err)
		}
		_, procPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(processor Ed25519): %v", err)
		}
		merchJWK, err := vdc.JWKFromPublicKey(&merchPriv.PublicKey)
		if err != nil {
			t.Fatalf("JWKFromPublicKey(merchant): %v", err)
		}
		merchSK, err := ap2bridge.JWKToSigningKey(merchJWK)
		if err != nil {
			t.Fatalf("JWKToSigningKey(merchant): %v", err)
		}
		procJWK, err := vdc.JWKFromPublicKey(procPriv.Public())
		if err != nil {
			t.Fatalf("JWKFromPublicKey(processor): %v", err)
		}
		procSK, err := ap2bridge.JWKToSigningKey(procJWK)
		if err != nil {
			t.Fatalf("JWKToSigningKey(processor): %v", err)
		}

		sess := newSessionWithKeys(t, merchSK, procSK)

		chkRcpt, err := receipt.SignCheckoutReceipt(merchPriv, receipt.CheckoutReceipt{
			Status:    receipt.StatusSuccess,
			ISS:       "https://merchant.example",
			IAT:       fixedClock().Unix(),
			Reference: "chk_ref_ed",
			OrderID:   "ord_ed_1",
		})
		if err != nil {
			t.Fatalf("SignCheckoutReceipt: %v", err)
		}
		payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
			Status:                receipt.StatusSuccess,
			ISS:                   "https://processor.example",
			IAT:                   fixedClock().Unix(),
			Reference:             "pay_ref_ed",
			PaymentID:             "pay_ed_1",
			PSPConfirmationID:     "psp_ed_1",
			NetworkConfirmationID: "net_ed_1",
		})
		if err != nil {
			t.Fatalf("SignPaymentReceipt: %v", err)
		}

		chk := &schema.Checkout{
			ID:      "chk_ed_kidless",
			Status:  "completed",
			OrderID: "ord_ed_1",
		}
		if err := schema.EncodeExtension(&chk.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
			CheckoutReceipt: chkRcpt,
			PaymentReceipt:  payRcpt,
		}); err != nil {
			t.Fatalf("EncodeExtension: %v", err)
		}

		verified, err := sess.VerifyReceipts(chk, agent.ReceiptVerifyInput{
			ExpectedCheckoutMandateHash: "chk_ref_ed",
			ExpectedPaymentMandateHash:  "pay_ref_ed",
		})
		if err != nil {
			t.Fatalf("VerifyReceipts(kid-less EdDSA): %v", err)
		}
		if verified.Checkout.OrderID != "ord_ed_1" || verified.Payment.PaymentID != "pay_ed_1" {
			t.Fatalf("unexpected verified receipts: %+v", verified)
		}
	})
}

func TestCompleteAutonomousCheckoutNonCompletedAndNilGuards(t *testing.T) {
	t.Parallel()

	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }

	startStubCompleteMerchant := func(t *testing.T, completeResp *schema.Checkout) (*testMerchantEnv, *agent.Client, *agent.MerchantSession, *schema.Checkout, string, string) {
		t.Helper()

		userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(user): %v", err)
		}
		merchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(merchant): %v", err)
		}
		merchantJWK, err := vdc.JWKFromPublicKey(&merchantPriv.PublicKey)
		if err != nil {
			t.Fatalf("JWKFromPublicKey(merchant): %v", err)
		}
		merchantJWK.Kid = "merch-k1"
		merchantSK, err := ap2bridge.JWKToSigningKey(merchantJWK)
		if err != nil {
			t.Fatalf("JWKToSigningKey(merchant): %v", err)
		}
		httpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(http): %v", err)
		}
		_, ap2Key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(ap2): %v", err)
		}

		var baseURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == discovery.WellKnownPath:
				prof := &discovery.Profile{
					UCP: discovery.ProfileUCPMeta{
						Version:         ucp.SpecVersion,
						PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
						Services: map[string][]discovery.ServiceBinding{
							transport.DefaultShoppingService: {{
								Version:   ucp.SpecVersion,
								Spec:      "https://ucp.dev/2026-08-25/specification/overview",
								Transport: "rest",
								Endpoint:  baseURL + "/ucp",
							}},
						},
						Capabilities: map[string][]discovery.CapabilityEntry{
							schema.CapabilityCheckoutID: {{
								Version: ucp.SpecVersion,
								Spec:    "https://ucp.dev/2026-08-25/specification/checkout",
							}},
							schema.AP2MandateExtensionID: {{
								Version: ucp.SpecVersion,
								Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
								Extends: []string{schema.CapabilityCheckoutID},
								Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
							}},
						},
					},
					Keys: []discovery.SigningKey{merchantSK},
				}
				_ = json.NewEncoder(w).Encode(prof)
			case r.Method == http.MethodPost && r.URL.Path == "/ucp/checkout-sessions/chk_1/complete":
				_ = json.NewEncoder(w).Encode(completeResp)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		baseURL = srv.URL

		env := &testMerchantEnv{
			server:       srv,
			merchantURL:  baseURL,
			agentURL:     baseURL + "/agent/.well-known/ucp",
			userPriv:     userPriv,
			merchantPriv: merchantPriv,
			httpKey:      httpKey,
			ap2Key:       ap2Key,
			clock:        fixedClock,
		}

		c, err := agent.NewClient(
			agent.WithProfileURL(env.agentURL),
			agent.WithHTTPKey("agent-http-k1", env.httpKey),
			agent.WithAP2Signer("agent-ap2-k1", env.ap2Key),
			agent.WithClock(fixedClock),
			agent.WithAllowInsecureLoopback(true),
		)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sess, err := c.Connect(t.Context(), baseURL, agent.WithRequireAP2(true))
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		t.Cleanup(func() { _ = sess.Close() })

		initialChk := &schema.Checkout{
			ID:       "chk_1",
			Status:   "ready_for_complete",
			Currency: "USD",
			LineItems: []schema.LineItem{{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_espresso", Title: "Espresso", Price: 450},
				Quantity: 1,
			}},
			Totals: []schema.Total{{Type: "total", Amount: 450}},
		}
		if _, err := ap2bridge.SignCheckout(merchantPriv, initialChk, ap2bridge.WithKeyID("merch-k1")); err != nil {
			t.Fatalf("SignCheckout: %v", err)
		}
		openChk, openPay := delegateOpenMandates(t, env, c.AP2PublicJWK())
		return env, c, sess, initialChk, openChk, openPay
	}

	statuses := []string{"complete_in_progress", "requires_escalation", "incomplete", "canceled"}
	for _, st := range statuses {
		t.Run("status_"+st, func(t *testing.T) {
			t.Parallel()
			resp := &schema.Checkout{
				ID:          "chk_1",
				Status:      st,
				Currency:    "USD",
				ContinueURL: "https://merchant.example/continue/" + st,
				Actions: map[string][]schema.PaymentAction{
					"3ds": {{ID: "act_" + st}},
				},
				Messages: []schema.CheckoutMessage{{
					Type:    "warning",
					Code:    "needs_" + st,
					Message: "Action required for " + st,
				}},
			}
			_, _, sess, chk, openChk, openPay := startStubCompleteMerchant(t, resp)

			res, err := sess.CompleteAutonomousCheckout(t.Context(), chk, agent.AutonomousCompletionInput{
				MandateBindingInput: agent.MandateBindingInput{
					OpenCheckoutVDC: openChk,
					OpenPaymentVDC:  openPay,
					Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
				},
			})
			if res != nil {
				t.Fatalf("expected nil result for status %q, got %+v", st, res)
			}
			if !errors.Is(err, agent.ErrCheckoutNotCompleted) {
				t.Fatalf("err = %v, want %v", err, agent.ErrCheckoutNotCompleted)
			}
			if errors.Is(err, ap2bridge.ErrMissingAP2Block) || errors.Is(err, ap2bridge.ErrMissingReceipt) {
				t.Fatalf("VerifyReceipts should not have been called for status %q: %v", st, err)
			}
			var incErr *agent.IncompleteCheckoutError
			if !errors.As(err, &incErr) {
				t.Fatalf("expected *agent.IncompleteCheckoutError, got %T (%v)", err, err)
			}
			if incErr.Status != st {
				t.Fatalf("IncompleteCheckoutError.Status = %q, want %q", incErr.Status, st)
			}
			if incErr.InitialCheckout == nil || incErr.CompletedCheckout == nil {
				t.Fatalf("expected non-nil InitialCheckout and CompletedCheckout: %+v", incErr)
			}
			if incErr.CompletedCheckout.ContinueURL != resp.ContinueURL {
				t.Fatalf("ContinueURL = %q, want %q", incErr.CompletedCheckout.ContinueURL, resp.ContinueURL)
			}
			if len(incErr.CompletedCheckout.Actions["3ds"]) != 1 || incErr.CompletedCheckout.Actions["3ds"][0].ID != "act_"+st {
				t.Fatalf("Actions not preserved: %+v", incErr.CompletedCheckout.Actions)
			}
			if len(incErr.CompletedCheckout.Messages) != 1 || incErr.CompletedCheckout.Messages[0].Code != "needs_"+st {
				t.Fatalf("Messages not preserved: %+v", incErr.CompletedCheckout.Messages)
			}
			if incErr.MerchantAuth == nil || incErr.CompleteRequest == nil || incErr.CheckoutMandateRef == "" || incErr.PaymentMandateRef == "" {
				t.Fatalf("bound mandate metadata not preserved: %+v", incErr)
			}
		})
	}

	t.Run("callback_returns_nil_checkout", func(t *testing.T) {
		t.Parallel()
		resp := &schema.Checkout{
			ID:       "chk_1",
			Status:   "complete_in_progress",
			Currency: "USD",
		}
		_, _, sess, chk, openChk, openPay := startStubCompleteMerchant(t, resp)

		_, err := sess.CompleteAutonomousCheckout(t.Context(), chk, agent.AutonomousCompletionInput{
			MandateBindingInput: agent.MandateBindingInput{
				OpenCheckoutVDC: openChk,
				OpenPaymentVDC:  openPay,
				Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
			},
			OnCompleteInProgress: func(context.Context, transport.CommerceClient, *schema.Checkout, crypto.PublicKey) (*schema.Checkout, error) {
				return nil, nil
			},
		})
		if !errors.Is(err, agent.ErrNilCheckout) {
			t.Fatalf("err = %v, want %v", err, agent.ErrNilCheckout)
		}
	})

	t.Run("callback_returns_non_completed_preserves_initial_and_latest", func(t *testing.T) {
		t.Parallel()
		initialResp := &schema.Checkout{
			ID:          "chk_1",
			Status:      "complete_in_progress",
			Currency:    "USD",
			ContinueURL: "https://merchant.example/challenge",
		}
		escalatedResp := &schema.Checkout{
			ID:          "chk_1",
			Status:      "requires_escalation",
			Currency:    "USD",
			ContinueURL: "https://merchant.example/escalate",
			Messages: []schema.CheckoutMessage{{
				Type:    "error",
				Code:    "challenge_failed",
				Message: "Buyer must finish in browser",
			}},
		}
		_, _, sess, chk, openChk, openPay := startStubCompleteMerchant(t, initialResp)

		_, err := sess.CompleteAutonomousCheckout(t.Context(), chk, agent.AutonomousCompletionInput{
			MandateBindingInput: agent.MandateBindingInput{
				OpenCheckoutVDC: openChk,
				OpenPaymentVDC:  openPay,
				Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
			},
			OnCompleteInProgress: func(context.Context, transport.CommerceClient, *schema.Checkout, crypto.PublicKey) (*schema.Checkout, error) {
				return escalatedResp, nil
			},
		})
		var incErr *agent.IncompleteCheckoutError
		if !errors.As(err, &incErr) {
			t.Fatalf("expected *agent.IncompleteCheckoutError, got %v", err)
		}
		if incErr.Status != "requires_escalation" {
			t.Fatalf("Status = %q, want requires_escalation", incErr.Status)
		}
		if incErr.InitialCheckout.Status != "complete_in_progress" || incErr.InitialCheckout.ContinueURL != "https://merchant.example/challenge" {
			t.Fatalf("InitialCheckout = %+v", incErr.InitialCheckout)
		}
		if incErr.CompletedCheckout.Status != "requires_escalation" || incErr.CompletedCheckout.ContinueURL != "https://merchant.example/escalate" {
			t.Fatalf("CompletedCheckout = %+v", incErr.CompletedCheckout)
		}
		if len(incErr.CompletedCheckout.Messages) != 1 || incErr.CompletedCheckout.Messages[0].Code != "challenge_failed" {
			t.Fatalf("Messages = %+v", incErr.CompletedCheckout.Messages)
		}
	})
}
