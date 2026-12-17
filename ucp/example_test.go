package ucp_test

import (
	"bytes"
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

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func Example_checkoutOnlyHandler() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)
	handlers := transport.Handlers{Checkout: merchant}

	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		ucp.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint("https://merchant.example"),
	)
	if err != nil {
		fmt.Println("profile error:", err)
		return
	}

	handler := rest.NewHandlerFromHandlers(
		handlers,
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return merchantProf, nil
			}),
		),
	)

	cartReq := httptest.NewRequest(http.MethodPost, "/carts", bytes.NewBufferString(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	cartReq.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp"`)
	cartRec := httptest.NewRecorder()
	handler.ServeHTTP(cartRec, cartReq)

	chkReq := httptest.NewRequest(http.MethodPost, "/checkout-sessions", bytes.NewBufferString(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	chkReq.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp"`)
	chkRec := httptest.NewRecorder()
	handler.ServeHTTP(chkRec, chkReq)

	var chk schema.Checkout
	_ = json.Unmarshal(chkRec.Body.Bytes(), &chk)
	fmt.Printf("cart_status=%d checkout_status=%d id=%s state=%s\n", cartRec.Code, chkRec.Code, chk.ID, chk.Status)
	// Output:
	// cart_status=404 checkout_status=201 id=chk_1 state=ready_for_complete
}

func Example_intersectMultiContext() {
	testKey := discovery.SigningKey{
		Kty: "EC",
		Crv: "P-256",
		Kid: "agent-k1",
		Use: "sig",
		X:   "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
		Y:   "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
	}
	makeProfile := func(version string) *discovery.Profile {
		return &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version: version,
				Capabilities: map[string][]discovery.CapabilityEntry{
					schema.CapabilityCheckoutID:  {{Version: version, Spec: "https://ucp.dev/" + version + "/specification/checkout"}},
					schema.DiscountExtensionID:   {{Version: version, Spec: "https://ucp.dev/" + version + "/specification/discount", Extends: []string{schema.CapabilityCheckoutID}}},
					schema.AP2MandateExtensionID: {{Version: version, Spec: "https://ucp.dev/" + version + "/specification/ap2-mandate", Extends: []string{schema.CapabilityCheckoutID}}},
				},
			},
			Keys: []discovery.SigningKey{testKey},
		}
	}

	serverProfiles := []*discovery.Profile{
		makeProfile(ucp.SpecVersion),
		makeProfile("2026-11-15"),
	}
	agentProfile := makeProfile("2026-11-15")

	session, err := negotiate.IntersectMultiContext(
		context.Background(),
		serverProfiles,
		agentProfile,
		negotiate.WithRequestedVersion("2026-11-15"),
	)
	if err != nil {
		fmt.Println("negotiate error:", err)
		return
	}
	fmt.Printf("version=%s ap2_locked=%v caps=%v\n", session.Version, session.AP2Locked, session.ActiveNames())
	// Output:
	// version=2026-11-15 ap2_locked=true caps=[dev.ucp.common.payment.ap2_mandate dev.ucp.shopping.checkout dev.ucp.shopping.discount]
}

func Example_wrapCheckoutService() {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	merchPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	userPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, procPriv, _ := ed25519.GenerateKey(rand.Reader)

	userJWK, _ := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	userJWK.Kid = "user-k1"

	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)
	sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, fixedClock)

	wrappedCheckout, err := ap2bridge.WrapCheckoutService(merchant, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                merchPriv,
		MerchantKeyID:                 "merch-k1",
		ExpectedMerchantID:            "https://merchant.example",
		ExpectedAudience:              "https://merchant.example",
		CheckoutSessionStore:          sessionStore,
		VerifyPaymentMandateInProcess: true,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: fixedClock},
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, nil, nil
		},
		IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			var chk schema.Checkout
			_ = json.Unmarshal(rawCompleted, &chk)
			chkRcpt, err := receipt.SignCheckoutReceipt(merchPriv, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       "https://merchant.example",
				IAT:       now.Unix(),
				Reference: summary.ClosedCheckoutReference,
				OrderID:   chk.OrderID,
			}, receipt.WithKeyID("merch-k1"))
			if err != nil {
				return "", "", err
			}
			payRcpt, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
				Status:                receipt.StatusSuccess,
				ISS:                   "proc.example",
				IAT:                   now.Unix(),
				Reference:             summary.ClosedPaymentReference,
				PaymentID:             "pay_" + chk.OrderID,
				PSPConfirmationID:     "psp_" + chk.OrderID,
				NetworkConfirmationID: "net_" + chk.OrderID,
			}, receipt.WithKeyID("proc-k1"))
			return chkRcpt, payRcpt, err
		},
	})
	if err != nil {
		fmt.Println("wrap error:", err)
		return
	}

	userSigningKey, _ := ap2bridge.JWKToSigningKey(userJWK)
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: ucp.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: ucp.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
				schema.AP2MandateExtensionID: {{
					Version: ucp.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ap2-mandate",
					Extends: []string{schema.CapabilityCheckoutID},
					Config:  json.RawMessage(`{"vp_formats_supported":{"dc+sd-jwt":{}}}`),
				}},
			},
		},
		Keys: []discovery.SigningKey{userSigningKey},
	}

	wrapper := transport.NewServiceWrapperFromHandlers(
		transport.Handlers{Checkout: wrappedCheckout},
		transport.WithMerchantProfile(prof),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithClock(fixedClock),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return prof, nil
		}),
	)

	meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`}
	created, err := wrapper.CreateCheckout(context.Background(), meta, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		fmt.Println("create error:", err)
		return
	}
	chkMandate, _ := ap2bridge.MintUCPCheckoutMandate(context.Background(), ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       created.RawBody,
		MerchantPublicKey: &merchPriv.PublicKey,
		HolderSigner:      userPriv,
		HolderKeyID:       "user-k1",
		Audience:          "https://merchant.example",
		Nonce:             created.Value.ID,
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Add(10 * time.Minute).Unix(),
	})
	_, chkHash, _ := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(created.RawBody, vdc.HashAlgSHA256)
	total, _ := ap2bridge.ToAP2Money(schema.Money{Amount: 1850, Currency: "USD"})

	cp, _ := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: "https://merchant.example", Name: "Merchant"}).
		PaymentAmount(total).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(10 * time.Minute).Unix()).
		Build()
	payMandate, _ := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			KeyID:        "user-k1",
			Audience:     "https://merchant.example",
			Nonce:        created.Value.ID,
			IssuedAt:     now.Unix(),
		},
	})

	compReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{ID: "card_1", HandlerID: "ap2_mandate", Type: "card", Token: "tok_ap2"},
	}
	_ = schema.EncodeExtension(&compReq.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: chkMandate,
		PaymentMandate:  payMandate,
	})
	completed, err := wrapper.CompleteCheckout(context.Background(), meta, created.Value.ID, compReq)
	if err != nil {
		fmt.Println("complete error:", err)
		return
	}
	chkRef, _ := receipt.MandateReference(chkMandate)
	payRef, _ := receipt.MandateReference(payMandate)
	verified, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    completed.Value,
		Order:                       completed.Value.Order,
		MerchantPublicKey:           &merchPriv.PublicKey,
		ProcessorPublicKey:          procPriv.Public(),
		ExpectedCheckoutMandateHash: chkRef,
		ExpectedPaymentMandateHash:  payRef,
	})
	if err != nil {
		fmt.Println("receipt verify error:", err)
		return
	}
	fmt.Printf("status=%s order=%s receipts_valid=%v\n", completed.Value.Status, completed.Value.Order.Status, verified != nil)
	// Output:
	// status=completed order=confirmed receipts_valid=true
}

func Example_restProxyHandler() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: ucp.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: ucp.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
			},
		},
	}

	upstreamHandler := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: merchant},
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)

	var upstreamNegotiated string
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		upstreamNegotiated = req.Header.Get("UCP-Negotiated-Version")
		rec := httptest.NewRecorder()
		upstreamHandler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})

	proxyHandler, err := proxy.NewRESTProxyHandler(
		"https://merchant.example",
		proxy.WithRoundTripper(rt),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)
	if err != nil {
		fmt.Println("proxy error:", err)
		return
	}

	req := httptest.NewRequest(http.MethodPost, "/checkout-sessions", bytes.NewBufferString(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`)
	rec := httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)

	var chk schema.Checkout
	_ = json.Unmarshal(rec.Body.Bytes(), &chk)
	fmt.Printf("http=%d upstream_negotiated=%s id=%s checkout_status=%s\n",
		rec.Code,
		upstreamNegotiated,
		chk.ID,
		chk.Status,
	)
	// Output:
	// http=201 upstream_negotiated=2026-08-25 id=chk_1 checkout_status=ready_for_complete
}
