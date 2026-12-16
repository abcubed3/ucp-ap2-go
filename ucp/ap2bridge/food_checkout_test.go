package ap2bridge_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestSignCheckoutRawPreservesFoodExtensionsAndEnforcesTipIntegrity(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Ed25519): %v", err)
	}

	rawFoodCheckout := []byte(`{
		"id": "chk_food_ap2_1",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [{"id": "li_1", "item": {"id": "burger_1", "title": "Smash Burger", "price": 1500}, "quantity": 1, "totals": [{"type": "total", "amount": 1500}]}],
		"totals": [
			{"type": "subtotal", "amount": 1500},
			{"type": "fee", "display_text": "Delivery fee", "amount": 300},
			{"type": "tip", "display_text": "Driver tip", "amount": 400},
			{"type": "total", "amount": 2200}
		],
		"dev.ucp.food.checkout": {"establishment_id": "rest_burger_1", "order_mode": "asap", "utensils_requested": false},
		"dev.ucp.food.fulfillment": {"type": "delivery", "handoff_preference": "leave_at_door", "delivery_fee": 300, "currency": "USD"},
		"dev.ucp.food.tip": {"mode": "custom", "amount": 400, "custom_amount": 400, "currency": "USD", "recipient": "courier"},
		"com.vendor.kitchen_meta": {"precision": 1.000, "z": 1, "a": 2}
	}`)

	for _, tc := range []struct {
		name   string
		signer interface {
			Public() any
		}
		sign func() ([]byte, string, error)
		pub  any
	}{
		{
			name: "ES256",
			sign: func() ([]byte, string, error) {
				return ap2bridge.SignCheckoutRaw(p256Key, rawFoodCheckout, ap2bridge.WithKeyID("merchant-es256"))
			},
			pub: &p256Key.PublicKey,
		},
		{
			name: "EdDSA",
			sign: func() ([]byte, string, error) {
				return ap2bridge.SignCheckoutRaw(edPriv, rawFoodCheckout, ap2bridge.WithKeyID("merchant-ed25519"))
			},
			pub: edPub,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed, jwsTok, err := tc.sign()
			if err != nil {
				t.Fatalf("SignCheckoutRaw(%s): %v", tc.name, err)
			}
			if jwsTok == "" {
				t.Fatal("expected non-empty detached JWS token")
			}

			// Verify raw vendor precision and food extensions were preserved byte-for-byte.
			top, err := schema.ParseTopLevelEnvelope(signed)
			if err != nil {
				t.Fatalf("ParseTopLevelEnvelope: %v", err)
			}
			if got := string(top["com.vendor.kitchen_meta"]); got != `{"precision": 1.000, "z": 1, "a": 2}` {
				t.Fatalf("custom vendor JSON mutated: %s", got)
			}
			for _, key := range []string{
				schema.FoodCheckoutExtensionID,
				schema.FoodFulfillmentExtensionID,
				schema.FoodTipExtensionID,
			} {
				if _, ok := top[key]; !ok {
					t.Fatalf("signed checkout lost food extension key %q", key)
				}
			}

			if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(tc.pub, signed); err != nil {
				t.Fatalf("VerifyMerchantAuthorizationRaw(%s): %v", tc.name, err)
			}

			// Tampering with dev.ucp.food.tip amount after signing must invalidate detached JWS.
			tampered := []byte(strings.Replace(string(signed), `"custom_amount": 400`, `"custom_amount": 401`, 1))
			if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(tc.pub, tampered); err == nil {
				t.Fatal("expected tampered dev.ucp.food.tip to fail detached JWS verification")
			}
		})
	}

	// SignCheckoutRaw must fail closed when dev.ucp.food.tip disagrees with totals[type="tip"].
	mismatchedRaw := []byte(strings.Replace(string(rawFoodCheckout), `"amount": 400, "custom_amount": 400`, `"amount": 900, "custom_amount": 900`, 1))
	if _, _, err := ap2bridge.SignCheckoutRaw(p256Key, mismatchedRaw); !errors.Is(err, schema.ErrFoodTipMismatch) {
		t.Fatalf("SignCheckoutRaw(mismatched tip) err = %v, want ErrFoodTipMismatch", err)
	}

	// SignCheckout (typed struct) also fails closed on tip/total mismatch.
	tipAmt := int64(500)
	chk := &schema.Checkout{
		ID:       "chk_food_typed",
		Status:   "ready_for_complete",
		Currency: "USD",
		LineItems: []schema.LineItem{{
			ID:       "li_1",
			Item:     schema.ItemRef{ID: "burger_1", Title: "Burger", Price: 1500},
			Quantity: 1,
			Totals:   []schema.Total{{Type: "total", Amount: 1500}},
		}},
		Totals: []schema.Total{
			{Type: "subtotal", Amount: 1500},
			{Type: schema.TotalTypeTip, Amount: 200},
			{Type: "total", Amount: 1700},
		},
	}
	if err := schema.SetFoodTip(chk, &schema.FoodTipExtension{Mode: "custom", Amount: &tipAmt, CustomAmount: &tipAmt, Currency: "USD"}); err != nil {
		t.Fatalf("SetFoodTip: %v", err)
	}
	if _, err := ap2bridge.SignCheckout(p256Key, chk); !errors.Is(err, schema.ErrFoodTipMismatch) {
		t.Fatalf("SignCheckout(mismatched tip) err = %v, want ErrFoodTipMismatch", err)
	}
}
