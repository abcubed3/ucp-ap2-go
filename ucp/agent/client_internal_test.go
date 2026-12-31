package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

type nilCompleteCommerceClient struct {
	transport.CommerceClient
}

func (nilCompleteCommerceClient) CompleteCheckout(context.Context, string, *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	return nil, nil
}

func TestCompleteAutonomousCheckoutNilCompleteResponse(t *testing.T) {
	t.Parallel()

	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }

	userPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(user): %v", err)
	}
	merchPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(merchant): %v", err)
	}
	merchJWK, err := vdc.JWKFromPublicKey(&merchPriv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromPublicKey(merchant): %v", err)
	}
	merchJWK.Kid = "merch-k1"
	merchSK, err := ap2bridge.JWKToSigningKey(merchJWK)
	if err != nil {
		t.Fatalf("JWKToSigningKey(merchant): %v", err)
	}
	_, ap2Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(ap2): %v", err)
	}

	c, err := NewClient(
		WithAP2Signer("agent-ap2-k1", ap2Key),
		WithClock(fixedClock),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	merchantID := "https://merchant.example"
	sess := &MerchantSession{
		client:          c,
		merchantURL:     merchantID,
		merchantID:      merchantID,
		merchantProfile: &discovery.Profile{Keys: []discovery.SigningKey{merchSK}},
		commerce:        nilCompleteCommerceClient{},
	}

	now := fixedClock().Unix()
	exp := fixedClock().Add(time.Hour).Unix()
	oc, err := mandate.NewOpenCheckoutMandateV2Builder().
		CNF(map[string]any{"jwk": c.AP2PublicJWK()}).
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
	openChk, err := vdc.IssueOpenCheckoutMandateV2(userPriv, oc, vdc.MandateIssueOptions{KeyID: "user-k1", JTI: "jti_chk"})
	if err != nil {
		t.Fatalf("IssueOpenCheckoutMandateV2: %v", err)
	}
	op, err := mandate.NewOpenPaymentMandateV2Builder().
		CNF(map[string]any{"jwk": c.AP2PublicJWK()}).
		AddConstraint(mandate.PaymentReferenceConstraint{ConditionalTransactionID: vdc.DigestToken(openChk)}).
		AddConstraint(mandate.PaymentAmountRangeConstraint{Currency: "USD", Max: 50000}).
		AddConstraint(mandate.PaymentAllowedPayeesConstraint{Allowed: []mandate.Merchant{{ID: merchantID, Name: merchantID}}}).
		IssuedAt(now).
		ExpiresAt(exp).
		Build()
	if err != nil {
		t.Fatalf("OpenPaymentMandate build: %v", err)
	}
	openPay, err := vdc.IssueOpenPaymentMandateV2(userPriv, op, vdc.MandateIssueOptions{KeyID: "user-k1", JTI: "jti_pay"})
	if err != nil {
		t.Fatalf("IssueOpenPaymentMandateV2: %v", err)
	}

	chk := &schema.Checkout{
		ID:       "chk_nil_resp",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "sku_espresso", Title: "Espresso", Price: 450},
			Quantity: 1,
		}},
		Totals: []schema.Total{{Type: "total", Amount: 450}},
	}
	if _, err := ap2bridge.SignCheckout(merchPriv, chk, ap2bridge.WithKeyID("merch-k1")); err != nil {
		t.Fatalf("SignCheckout: %v", err)
	}

	_, err = sess.CompleteAutonomousCheckout(t.Context(), chk, AutonomousCompletionInput{
		MandateBindingInput: MandateBindingInput{
			OpenCheckoutVDC: openChk,
			OpenPaymentVDC:  openPay,
			Instrument:      mandate.PaymentInstrument{ID: "card_visa_4242", Type: "tokenized_card"},
		},
	})
	if !errors.Is(err, ErrNilCheckout) {
		t.Fatalf("CompleteAutonomousCheckout error = %v, want %v", err, ErrNilCheckout)
	}
}
