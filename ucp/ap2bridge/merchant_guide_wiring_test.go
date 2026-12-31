package ap2bridge_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/receipt"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/ucpcheck"
)

type countingKMSSigner struct {
	inner     crypto.Signer
	pubCalls  atomic.Int64
	lastHash  crypto.Hash
	lastInLen int
}

func (s *countingKMSSigner) Public() crypto.PublicKey {
	s.pubCalls.Add(1)
	return s.inner.Public()
}

func (s *countingKMSSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.lastHash = 0
	if opts != nil {
		s.lastHash = opts.HashFunc()
	}
	s.lastInLen = len(digest)
	return s.inner.Sign(rng, digest, opts)
}

func TestMerchantGuideWiringCachedSignerAndMerchantURL(t *testing.T) {
	const merchantURL = "https://merchant.example"
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }

	rawMerchantPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate merchant key: %v", err)
	}
	rawKMSSigner := &countingKMSSigner{inner: rawMerchantPriv}

	cachedMerchantSigner, err := vdc.NewCachedPublicKeySigner(rawKMSSigner)
	if err != nil {
		t.Fatalf("NewCachedPublicKeySigner: %v", err)
	}

	jwk, err := vdc.JWKFromPublicKey(cachedMerchantSigner.Public())
	if err != nil {
		t.Fatalf("JWKFromPublicKey: %v", err)
	}
	jwk.Kid = "merch-k1"
	signingKey, err := ap2bridge.JWKToSigningKey(jwk)
	if err != nil {
		t.Fatalf("JWKToSigningKey: %v", err)
	}

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate user key: %v", err)
	}
	userJWK, err := vdc.JWKFromPublicKey(&userPriv.PublicKey)
	if err != nil {
		t.Fatalf("user JWKFromPublicKey: %v", err)
	}
	userJWK.Kid = "user-k1"

	_, procPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate processor key: %v", err)
	}

	merchant := ucpcheck.NewMerchant(merchantURL, fixedClock)
	sessionStore := transport.NewMemoryCheckoutSessionStore(64, 10*time.Minute, fixedClock)

	wrappedCheckout, err := ap2bridge.WrapCheckoutService(merchant, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                cachedMerchantSigner,
		MerchantKeyID:                 "merch-k1",
		ExpectedMerchantID:            merchantURL,
		ExpectedAudience:              merchantURL,
		CheckoutSessionStore:          sessionStore,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		VerifyOptions:                 verify.ChainVerifyOptions{Clock: fixedClock},
		ResolveTrustAnchors: func(context.Context, transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return userJWK, nil, nil
		},
		IssueReceipts: func(_ context.Context, rawCompleted []byte, summary *ap2bridge.VerifiedSummary) (string, string, error) {
			var chk schema.Checkout
			if err := json.Unmarshal(rawCompleted, &chk); err != nil {
				return "", "", err
			}
			chkRcpt, err := receipt.SignCheckoutReceipt(cachedMerchantSigner, receipt.CheckoutReceipt{
				Status:    receipt.StatusSuccess,
				ISS:       merchantURL,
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
		t.Fatalf("WrapCheckoutService: %v", err)
	}

	handlers := transport.Handlers{Checkout: wrappedCheckout}
	prof, err := transport.BuildMerchantProfile(
		merchantURL,
		ucp.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint(merchantURL+"/ucp"),
		transport.WithProfileSigningKeys(signingKey),
		transport.WithProfilePaymentHandlers(map[string][]discovery.PaymentHandlerEntry{
			schema.AP2MandateExtensionID: {{
				ID:      "ap2_mandate",
				Version: ucp.SpecVersion,
			}},
		}),
		transport.WithProfileAP2Mandate(),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	wrapper := transport.NewServiceWrapperFromHandlers(
		handlers,
		transport.WithMerchantProfile(prof),
		transport.WithMerchantURL(merchantURL),
		transport.WithCheckoutSessionStore(sessionStore),
		transport.WithClock(fixedClock),
		transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
			return prof, nil
		}),
	)

	ctx := t.Context()
	meta := transport.RequestMeta{AgentProfileHeader: `profile="https://agent.example/.well-known/ucp"`}
	created, err := wrapper.CreateCheckout(ctx, meta, &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}

	// Verify EnvelopeEngine and ap2bridge share the same CheckoutSessionStore key.
	rec, found, err := sessionStore.Get(ctx, transport.SessionKey{
		MerchantID: merchantURL,
		CheckoutID: created.Value.ID,
	})
	if err != nil {
		t.Fatalf("sessionStore.Get(merchantURL): %v", err)
	}
	if !found || !rec.AP2Locked {
		t.Fatalf("expected AP2-locked session under MerchantID=%q, got found=%v rec=%+v", merchantURL, found, rec)
	}
	_, emptyFound, err := sessionStore.Get(ctx, transport.SessionKey{
		MerchantID: "",
		CheckoutID: created.Value.ID,
	})
	if err != nil {
		t.Fatalf("sessionStore.Get(empty): %v", err)
	}
	if emptyFound {
		t.Fatalf("unexpected session entry under empty MerchantID; WithMerchantURL should align session keys")
	}

	chkMandate, err := ap2bridge.MintUCPCheckoutMandate(ctx, ap2bridge.MintCheckoutMandateInput{
		RawCheckout:       created.RawBody,
		MerchantPublicKey: &rawMerchantPriv.PublicKey,
		HolderSigner:      userPriv,
		HolderKeyID:       "user-k1",
		Audience:          merchantURL,
		Nonce:             created.Value.ID,
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintUCPCheckoutMandate: %v", err)
	}
	_, chkHash, err := ap2bridge.ReconstructCheckoutJWTFromMerchantAuth(created.RawBody, vdc.HashAlgSHA256)
	if err != nil {
		t.Fatalf("ReconstructCheckoutJWTFromMerchantAuth: %v", err)
	}
	total, err := ap2bridge.ToAP2Money(schema.Money{Amount: 1850, Currency: "USD"})
	if err != nil {
		t.Fatalf("ToAP2Money: %v", err)
	}

	cp, err := mandate.NewPaymentMandateBuilder().
		TransactionID(chkHash).
		Payee(mandate.Merchant{ID: merchantURL, Name: "Merchant"}).
		PaymentAmount(total).
		PaymentInstrument(mandate.PaymentInstrument{ID: "card_1", Type: "card"}).
		IssuedAt(now.Unix()).
		ExpiresAt(now.Add(10 * time.Minute).Unix()).
		Build()
	if err != nil {
		t.Fatalf("build payment mandate: %v", err)
	}
	payMandate, err := vdc.IssueDirectPaymentMandate(userPriv, cp, vdc.MandateIssueOptions{
		KeyID: "user-k1",
		KeyBinding: &vdc.KeyBindingOptions{
			HolderSigner: userPriv,
			KeyID:        "user-k1",
			Audience:     merchantURL,
			Nonce:        created.Value.ID,
			IssuedAt:     now.Unix(),
		},
	})
	if err != nil {
		t.Fatalf("IssueDirectPaymentMandate: %v", err)
	}

	compReq := &schema.CompleteCheckoutRequest{
		PaymentData: &schema.PaymentInstrument{ID: "card_1", HandlerID: "ap2_mandate", Type: "card", Token: "tok_ap2"},
	}
	if err := schema.EncodeExtension(&compReq.Extensions, ap2bridge.AP2BlockKey, ap2bridge.AP2CheckoutBlock{
		CheckoutMandate: chkMandate,
		PaymentMandate:  payMandate,
	}); err != nil {
		t.Fatalf("EncodeExtension: %v", err)
	}
	completed, err := wrapper.CompleteCheckout(ctx, meta, created.Value.ID, compReq)
	if err != nil {
		t.Fatalf("CompleteCheckout: %v", err)
	}
	if completed.Value.Status != "completed" {
		t.Fatalf("expected completed checkout, got %q", completed.Value.Status)
	}

	// Public() must have been called only once (during NewCachedPublicKeySigner).
	if got := rawKMSSigner.pubCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Public() call via cachedMerchantSigner, got %d", got)
	}
}

func TestKMSSignerHashingContract(t *testing.T) {
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	p256Signer := &countingKMSSigner{inner: p256Priv}

	// 1. ap2/vdc ES256 passes a pre-hashed 32-byte SHA-256 digest with crypto.SHA256.
	if _, err := vdc.SignJWS(p256Signer, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("vdc.SignJWS(ES256): %v", err)
	}
	if p256Signer.lastHash != crypto.SHA256 || p256Signer.lastInLen != 32 {
		t.Fatalf("expected ES256 Sign() to receive crypto.SHA256 + 32-byte digest, got hash=%v len=%d", p256Signer.lastHash, p256Signer.lastInLen)
	}

	// 2. ucp/signing RFC 9421 passes a pre-hashed 32-byte SHA-256 digest with crypto.SHA256.
	req := httptest.NewRequest(http.MethodPost, "https://merchant.example/ucp/checkout-sessions", nil)
	if err := signing.SignRequest(req, signing.SignOptions{
		Signer: p256Signer,
		KeyID:  "merch-k1",
	}); err != nil {
		t.Fatalf("signing.SignRequest: %v", err)
	}
	if p256Signer.lastHash != crypto.SHA256 || p256Signer.lastInLen != 32 {
		t.Fatalf("expected RFC 9421 Sign() to receive crypto.SHA256 + 32-byte digest, got hash=%v len=%d", p256Signer.lastHash, p256Signer.lastInLen)
	}

	// 3. ap2/vdc EdDSA passes raw unhashed signing input with crypto.Hash(0).
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	edSigner := &countingKMSSigner{inner: edPriv}
	if _, err := vdc.SignJWS(edSigner, vdc.JWSHeader{Typ: "JWT"}, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("vdc.SignJWS(EdDSA): %v", err)
	}
	if edSigner.lastHash != crypto.Hash(0) || edSigner.lastInLen <= 32 {
		t.Fatalf("expected EdDSA Sign() to receive crypto.Hash(0) + raw signing input, got hash=%v len=%d", edSigner.lastHash, edSigner.lastInLen)
	}
}
