package ucpcheck_test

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
	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestUCPCheckA2AAndAP2Interop(t *testing.T) {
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
	agentJWK, err := signing.ECDSAPublicKeyToJWK("agent-ucpcheck-k1", &agentPriv.PublicKey)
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

	// 1. Fetch /.well-known/agent-card.json directly from ucpcheck.Server.
	card, err := a2a.FetchAgentCard(ctx, fetcher, srv.AgentCardURL())
	if err != nil {
		t.Fatalf("FetchAgentCard: %v", err)
	}
	if _, ok := card.SupportsUCPExtension(schema.SpecVersion); !ok || !card.SupportsAP2Extension() {
		t.Fatalf("expected UCP and AP2 extensions on ucpcheck Agent Card: %+v", card.AllExtensions())
	}

	// 2. Discover /.well-known/ucp and resolve A2A client via TransportRegistry.
	prof, err := fetcher.FetchProfile(ctx, ucpcheck.DefaultBaseURL)
	if err != nil {
		t.Fatalf("FetchProfile: %v", err)
	}
	reg := transport.NewTransportRegistry()
	if err := a2a.RegisterWithRegistry(
		reg,
		transport.DefaultShoppingService,
		a2a.WithHTTPClient(ts.Client()),
		a2a.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
		a2a.WithSigningKey("agent-ucpcheck-k1", agentPriv),
	); err != nil {
		t.Fatalf("RegisterWithRegistry: %v", err)
	}
	cc, _, err := reg.ResolveA2A(ctx, prof, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("ResolveA2A: %v", err)
	}
	client := cc.(*a2a.Client)

	// 3. Create & complete checkout with AP2 mandates over A2A.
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

	chkDigest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	var totalAmt int64
	for _, tot := range chk.Totals {
		if tot.Type == "total" {
			totalAmt = tot.Amount
		}
	}
	now := time.Now().UTC()
	ccToken, err := vdc.IssueClosedCheckoutMandate(userPriv, &mandate.ClosedCheckoutMandate{
		MandateType:  mandate.TypeClosedCheckout,
		MandateID:    "cc_ucpcheck_a2a_1",
		CheckoutID:   chk.ID,
		MerchantID:   ucpcheck.DefaultBaseURL,
		CheckoutHash: chkDigest,
		Total:        mandate.Money{AmountMinor: totalAmt, Currency: "USD"},
		IssuedAt:     now.Unix(),
		NotBefore:    now.Unix(),
		ExpiresAt:    now.Add(15 * time.Minute).Unix(),
	}, vdc.MandateIssueOptions{
		KeyID:    "user-k1",
		JTI:      "cc_ucpcheck_a2a_1",
		Issuer:   "did:web:buyer.example",
		Subject:  "usr_buyer",
		Audience: ucpcheck.DefaultBaseURL,
	})
	if err != nil {
		t.Fatalf("IssueClosedCheckoutMandate: %v", err)
	}
	cpToken, err := vdc.IssueClosedPaymentMandate(userPriv, &mandate.ClosedPaymentMandate{
		MandateType:         mandate.TypeClosedPayment,
		MandateID:           "cp_ucpcheck_a2a_1",
		MerchantID:          ucpcheck.DefaultBaseURL,
		CheckoutMandateHash: vdc.DigestToken(ccToken),
		Amount:              mandate.Money{AmountMinor: totalAmt, Currency: "USD"},
		Instrument:          mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card", Token: "tok_visa_4242"},
		IssuedAt:            now.Unix(),
		NotBefore:           now.Unix(),
		ExpiresAt:           now.Add(15 * time.Minute).Unix(),
	}, vdc.MandateIssueOptions{
		KeyID:    "user-k1",
		JTI:      "cp_ucpcheck_a2a_1",
		Issuer:   "did:web:buyer.example",
		Subject:  "usr_buyer",
		Audience: ucpcheck.DefaultBaseURL,
	})
	if err != nil {
		t.Fatalf("IssueClosedPaymentMandate: %v", err)
	}

	doneChk, doneTask, err := client.CompleteCheckoutWithMandates(
		ctx,
		chk.ID,
		&schema.CompleteCheckoutRequest{
			PaymentData: &schema.PaymentInstrument{
				ID:        "pi_card",
				HandlerID: "card",
				Type:      "tokenized_card",
				Token:     "tok_visa_4242",
			},
		},
		ap2a2a.MandateBundle{
			Mode:                  "direct",
			ClosedCheckoutMandate: ccToken,
			ClosedPaymentMandate:  cpToken,
		},
	)
	if err != nil {
		t.Fatalf("CompleteCheckoutWithMandates: %v", err)
	}
	if doneTask.Status.State != a2a.TaskStateCompleted || doneChk.Status != "completed" {
		t.Fatalf("unexpected completion state: task=%q checkout=%q", doneTask.Status.State, doneChk.Status)
	}
	recBundle, ok, err := a2a.ExtractAP2ReceiptBundle(doneTask.Artifacts[0].Parts)
	if err != nil || !ok || recBundle.CheckoutReceipt == "" || recBundle.PaymentReceipt == "" {
		t.Fatalf("ExtractAP2ReceiptBundle = (%+v, %v, %v)", recBundle, ok, err)
	}
	if _, err := ap2bridge.VerifyReceipts(ap2bridge.VerifyReceiptsInput{
		Checkout:                    doneChk,
		MerchantPublicKey:           srv.SigningPublicKey(),
		ProcessorPublicKey:          &procPriv.PublicKey,
		ExpectedCheckoutMandateHash: vdc.DigestToken(ccToken),
		ExpectedPaymentMandateHash:  vdc.DigestToken(cpToken),
	}); err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}
}
