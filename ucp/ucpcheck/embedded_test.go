package ucpcheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/receipt"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ap2/verify"
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestUCPCheckEmbeddedCheckoutEndToEndFlow(t *testing.T) {
	ctx := t.Context()

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(user): %v", err)
	}
	procPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(proc): %v", err)
	}
	agentPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(agent): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-ecp-k1", &agentPriv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	var srv *ucpcheck.Server
	agentProf := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
		Keys: []discovery.SigningKey{agentJWK},
	}

	srv, err = ucpcheck.NewServer(
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
				return userJWK, nil, nil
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
					CheckoutMandateHash: summary.CheckoutMandateHash,
					MerchantID:          ucpcheck.DefaultBaseURL,
					Total:               summary.Amount,
					IssuedAt:            now,
				}, receipt.WithKeyID(srv.SigningKeyID()))
				if err != nil {
					return "", "", err
				}
				pr, err := receipt.SignPaymentReceipt(procPriv, receipt.PaymentReceipt{
					ReceiptID:           "pr_" + chk.OrderID,
					ProcessorID:         "proc.example",
					PaymentMandateHash:  summary.PaymentMandateHash,
					CheckoutReceiptHash: receipt.DigestReceipt(cr),
					Amount:              summary.Amount,
					Status:              receipt.StatusCaptured,
					TransactionID:       "txn_" + chk.OrderID,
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
	fetcher := discovery.NewFetcher(discovery.WithHTTPClient(ts.Client()))

	// 1. Discover merchant profile & create REST client.
	prof, err := fetcher.FetchProfile(ctx, ucpcheck.DefaultBaseURL)
	if err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}
	restClient, err := rest.NewClient(
		srv.RESTEndpoint(),
		rest.WithHTTPClient(ts.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		rest.WithSigningKey("agent-ecp-k1", agentPriv),
	)
	if err != nil {
		t.Fatalf("rest.NewClient: %v", err)
	}

	// 2. Create checkout and escalate to embedded handoff.
	chk, err := restClient.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	escChk, err := restClient.UpdateCheckout(ctx, chk.ID, &schema.UpdateCheckoutRequest{
		Payment: &schema.PaymentBlock{SelectedInstrumentID: ucpcheck.InstrumentEmbedded},
	})
	if err != nil {
		t.Fatalf("UpdateCheckout(embedded): %v", err)
	}
	if escChk.Status != "requires_escalation" {
		t.Fatalf("status = %q, want requires_escalation", escChk.Status)
	}

	// 3. Resolve embedded binding -> build parameterized ECP continue_url -> parse back.
	reg := transport.NewTransportRegistry()
	desc, err := reg.ResolveEmbedded(ctx, prof, transport.DefaultShoppingService, escChk)
	if err != nil {
		t.Fatalf("ResolveEmbedded: %v", err)
	}
	if desc.ECVersion != schema.SpecVersion {
		t.Fatalf("desc.ECVersion = %q, want %q", desc.ECVersion, schema.SpecVersion)
	}
	ecpDesc := desc.WithECPParams(schema.SpecVersion, []string{embedded.DelegatePaymentCredential}, map[string]any{"ap2": true})
	handoffURL, err := embedded.BuildContinueURL(ecpDesc)
	if err != nil {
		t.Fatalf("BuildContinueURL: %v", err)
	}
	parsedHandoff, err := embedded.ParseHandoffURL(handoffURL)
	if err != nil {
		t.Fatalf("ParseHandoffURL: %v", err)
	}
	if !slices.Equal(parsedHandoff.Delegate, []string{embedded.DelegatePaymentCredential}) {
		t.Fatalf("parsedHandoff.Delegate = %v", parsedHandoff.Delegate)
	}

	// 4. Wire MerchantBridge + HostRouter for ECP JSON-RPC 2.0 flow.
	bridgeMeta := transport.RequestMeta{
		Transport:          transport.TransportEmbedded,
		AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`,
	}
	bridge := embedded.NewMerchantBridgeFromWrapper(
		srv.Wrapper(),
		embedded.WithBridgeMerchantID(ucpcheck.DefaultBaseURL),
		embedded.WithBridgeBaseContinueURL(srv.EmbeddedContinueURL()),
		embedded.WithBridgeAllowedOrigins("https://agent.example"),
		embedded.WithBridgeAP2Keys(srv.SigningPublicKey(), &procPriv.PublicKey),
		embedded.WithBridgeRequireAP2Receipts(true),
	)

	var delegatedResp *embedded.PaymentCredentialResponse
	hostRouter := embedded.NewHostRouter(
		embedded.Handlers{
			OnPaymentCredentialRequest: func(_ context.Context, p embedded.PaymentCredentialRequestParams) (*embedded.PaymentCredentialResponse, error) {
				// Fetch latest signed checkout state (with card_1 selected so ready_for_complete) and issue AP2 mandates.
				readyChk, uErr := restClient.UpdateCheckout(ctx, p.CheckoutID, &schema.UpdateCheckoutRequest{
					Payment: &schema.PaymentBlock{SelectedInstrumentID: "card_1"},
				})
				if uErr != nil {
					return nil, uErr
				}
				chkDigest, dErr := ap2bridge.CheckoutDigest(readyChk.WireJSON())
				if dErr != nil {
					return nil, dErr
				}
				var totalAmt int64
				for _, tot := range readyChk.Totals {
					if tot.Type == "total" {
						totalAmt = tot.Amount
					}
				}
				now := time.Now().UTC()
				ccTok, cErr := vdc.IssueClosedCheckoutMandate(userPriv, &mandate.ClosedCheckoutMandate{
					MandateType:  mandate.TypeClosedCheckout,
					MandateID:    "cc_ecp_1",
					CheckoutID:   readyChk.ID,
					MerchantID:   ucpcheck.DefaultBaseURL,
					CheckoutHash: chkDigest,
					Total:        mandate.Money{AmountMinor: totalAmt, Currency: "USD"},
					IssuedAt:     now.Unix(),
					NotBefore:    now.Unix(),
					ExpiresAt:    now.Add(15 * time.Minute).Unix(),
				}, vdc.MandateIssueOptions{
					KeyID:    "user-k1",
					JTI:      "cc_ecp_1",
					Issuer:   "did:web:buyer.example",
					Subject:  "usr_buyer",
					Audience: ucpcheck.DefaultBaseURL,
				})
				if cErr != nil {
					return nil, cErr
				}
				cpTok, pErr := vdc.IssueClosedPaymentMandate(userPriv, &mandate.ClosedPaymentMandate{
					MandateType:         mandate.TypeClosedPayment,
					MandateID:           "cp_ecp_1",
					MerchantID:          ucpcheck.DefaultBaseURL,
					CheckoutMandateHash: vdc.DigestToken(ccTok),
					Amount:              mandate.Money{AmountMinor: totalAmt, Currency: "USD"},
					Instrument:          mandate.PaymentInstrument{ID: "card_1", Type: "tokenized_card", Token: "tok_ecp_ok"},
					IssuedAt:            now.Unix(),
					NotBefore:           now.Unix(),
					ExpiresAt:           now.Add(15 * time.Minute).Unix(),
				}, vdc.MandateIssueOptions{
					KeyID:    "user-k1",
					JTI:      "cp_ecp_1",
					Issuer:   "did:web:buyer.example",
					Subject:  "usr_buyer",
					Audience: ucpcheck.DefaultBaseURL,
				})
				if pErr != nil {
					return nil, pErr
				}
				tokCred, mErr := payment.MarshalCredential(payment.NetworkTokenCredential{
					Token:       "tok_ecp_ok",
					Cryptogram:  "crypto_ecp",
					ExpiryMonth: 11,
					ExpiryYear:  2030,
					Last4:       "4242",
				})
				if mErr != nil {
					return nil, mErr
				}
				delegatedResp = &embedded.PaymentCredentialResponse{
					Instrument: &schema.PaymentInstrument{
						ID:         "card_1",
						HandlerID:  "card",
						Type:       "tokenized_card",
						Token:      "tok_ecp_ok",
						Credential: tokCred,
					},
					AP2: &ap2bridge.AP2CheckoutBlock{
						CheckoutMandate: ccTok,
						PaymentMandate:  cpTok,
					},
				}
				return delegatedResp, nil
			},
			OnCartGet: func(ctx context.Context, p embedded.CartGetParams) (*embedded.CartGetResult, error) {
				return bridge.GetCart(ctx, p, bridgeMeta)
			},
			OnCartUpdate: func(ctx context.Context, p embedded.CartUpdateParams) (*embedded.CartUpdateResult, error) {
				return bridge.UpdateCart(ctx, p, bridgeMeta)
			},
		},
		embedded.WithAllowedOrigins(ucpcheck.DefaultBaseURL),
		embedded.WithDelegatedCapabilities(embedded.DelegatePaymentCredential),
		embedded.WithCheckoutSessionStore(srv.Wrapper().CheckoutSessionStore(), ucpcheck.DefaultBaseURL),
		embedded.WithCompletionVerifier(bridge.CompletionVerifier(bridgeMeta)),
	)

	// 5. Execute ECP lifecycle: ec.ready -> ec.start -> ec.payment.credential_request.
	for i, reqPair := range []struct {
		method string
		params any
	}{
		{embedded.MethodReady, embedded.ReadyParams{ECVersion: schema.SpecVersion, SessionID: escChk.ID, CheckoutID: escChk.ID}},
		{embedded.MethodStart, embedded.StartParams{SessionID: escChk.ID, CheckoutID: escChk.ID}},
		{embedded.MethodPaymentCredentialRequest, embedded.PaymentCredentialRequestParams{SessionID: escChk.ID, CheckoutID: escChk.ID}},
	} {
		raw, err := embedded.EncodeRequest(i+1, reqPair.method, reqPair.params)
		if err != nil {
			t.Fatalf("EncodeRequest(%s): %v", reqPair.method, err)
		}
		resp, err := hostRouter.Dispatch(ctx, ucpcheck.DefaultBaseURL, raw)
		if err != nil || resp.Error != nil {
			t.Fatalf("Dispatch(%s) = (%+v, %v)", reqPair.method, resp, err)
		}
	}

	// 6. Spoofed ec.complete BEFORE authoritative CompleteCheckout MUST fail closed!
	spoofCompRaw, _ := embedded.EncodeRequest(10, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  escChk.ID,
		CheckoutID: escChk.ID,
		Status:     "completed",
	})
	if _, err := hostRouter.Dispatch(ctx, ucpcheck.DefaultBaseURL, spoofCompRaw); !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
		t.Fatalf("spoofed ec.complete before CompleteCheckout err = %v, want ErrAP2SessionLockViolation", err)
	}

	// 7. Complete checkout authoritatively on merchant server using delegated instrument & AP2 mandates.
	compReq := &schema.CompleteCheckoutRequest{
		PaymentData: delegatedResp.Instrument,
	}
	if err := schema.EncodeExtension(&compReq.Extensions, ap2bridge.AP2BlockKey, delegatedResp.AP2); err != nil {
		t.Fatalf("EncodeExtension(ap2): %v", err)
	}
	completedChk, err := restClient.CompleteCheckout(ctx, escChk.ID, compReq)
	if err != nil {
		t.Fatalf("CompleteCheckout: %v", err)
	}
	if completedChk.Status != "completed" {
		t.Fatalf("completedChk.Status = %q, want completed", completedChk.Status)
	}

	// 8. Now ec.complete succeeds after authoritative server verification + AP2 receipt verification!
	completedAP2, ok, err := ap2bridge.ExtractAP2Block(completedChk)
	if err != nil || !ok || completedAP2.CheckoutReceipt == "" || completedAP2.PaymentReceipt == "" {
		t.Fatalf("ExtractAP2Block(completedChk) = (%+v, %v, %v)", completedAP2, ok, err)
	}
	realCompRaw, _ := embedded.EncodeRequest(11, embedded.MethodComplete, embedded.CompleteParams{
		SessionID:  escChk.ID,
		CheckoutID: escChk.ID,
		Status:     "completed",
		OrderID:    completedChk.OrderID,
		AP2:        completedAP2,
	})
	compResp, err := hostRouter.Dispatch(ctx, ucpcheck.DefaultBaseURL, realCompRaw)
	if err != nil || compResp.Error != nil {
		t.Fatalf("Dispatch(ec.complete) = (%+v, %v)", compResp, err)
	}
	var compResult embedded.CompleteResult
	if err := json.Unmarshal(compResp.Result, &compResult); err != nil {
		t.Fatalf("Unmarshal CompleteResult: %v", err)
	}
	if !compResult.Verified || compResult.OrderID != completedChk.OrderID || compResult.Status != "completed" {
		t.Fatalf("unexpected verified CompleteResult: %+v", compResult)
	}

	// 9. Verify ep.cart.get & ep.cart.update through MerchantBridge against ucpcheck.Server.
	cart, err := restClient.CreateCart(ctx, &schema.CreateCartRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCart: %v", err)
	}
	cartGetRaw, _ := embedded.EncodeRequest(12, embedded.MethodCartGet, embedded.CartGetParams{CartID: cart.ID})
	cartGetResp, err := hostRouter.Dispatch(ctx, ucpcheck.DefaultBaseURL, cartGetRaw)
	if err != nil || cartGetResp.Error != nil {
		t.Fatalf("Dispatch(ep.cart.get) = (%+v, %v)", cartGetResp, err)
	}
	cartUpdRaw, _ := embedded.EncodeRequest(13, embedded.MethodCartUpdate, embedded.CartUpdateParams{
		CartID: cart.ID,
		Update: &schema.UpdateCartRequest{
			LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 3}},
		},
	})
	cartUpdResp, err := hostRouter.Dispatch(ctx, ucpcheck.DefaultBaseURL, cartUpdRaw)
	if err != nil || cartUpdResp.Error != nil {
		t.Fatalf("Dispatch(ep.cart.update) = (%+v, %v)", cartUpdResp, err)
	}
	var cartUpdResult embedded.CartUpdateResult
	if err := json.Unmarshal(cartUpdResp.Result, &cartUpdResult); err != nil {
		t.Fatalf("Unmarshal CartUpdateResult: %v", err)
	}
	if cartUpdResult.Cart == nil || len(cartUpdResult.Cart.LineItems) != 1 || cartUpdResult.Cart.LineItems[0].Quantity != 3 {
		t.Fatalf("unexpected updated cart: %+v", cartUpdResult.Cart)
	}
}
