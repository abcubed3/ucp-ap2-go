package ap2bridge_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestSignCheckoutRawPreservesLodgingExtensionsAndDetectsTampering(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	rawLodgingCheckout := []byte(`{
		"id": "chk_lodging_ap2_1",
		"status": "ready_for_complete",
		"currency": "USD",
		"line_items": [
			{"id": "li_suite_0", "item": {"id": "king_flex", "title": "Deluxe King", "price": 50000}, "quantity": 1, "totals": [{"type": "subtotal", "amount": 50000}]},
			{"id": "li_suite_1", "item": {"id": "queen_nr", "title": "Prepaid Queen", "price": 35000}, "quantity": 1, "totals": [{"type": "subtotal", "amount": 35000}]}
		],
		"totals": [{"type": "total", "amount": 95200}],
		"dev.ucp.lodging.booking": {
			"stay": {"check_in": "2026-10-10", "check_out": "2026-10-12", "timezone": "America/New_York", "nights": 2},
			"occupancy": {"adults": 2, "rooms": 2},
			"rate_breakdown": {"currency": "USD", "room_subtotal": 85000, "taxes_amount": 10200, "total_amount": 95200}
		},
		"dev.ucp.lodging.policy.cancellation": [
			{"presentation": "disclosure", "applies_to": "$.line_items[0]", "refundability": "refundable", "free_cancellation_until": "2026-10-08T15:00:00-04:00", "penalties": [{"deadline": "2026-10-08T15:00:00-04:00", "penalty_amount": 25000}]},
			{"presentation": "disclosure", "applies_to": "$.line_items[1]", "refundability": "non_refundable", "penalties": [{"penalty_percentage_bps": 10000, "no_show": true}]}
		]
	}`)

	// Pre-signing disclosure extraction surfaces both rooms' cancellation policies.
	disclosures, err := ap2bridge.ExtractCheckoutDisclosuresRaw(rawLodgingCheckout)
	if err != nil {
		t.Fatalf("ExtractCheckoutDisclosuresRaw: %v", err)
	}
	if len(disclosures) != 2 {
		t.Fatalf("len(disclosures) = %d, want 2", len(disclosures))
	}
	if disclosures[0].LineItemID != "li_suite_0" || disclosures[0].Cancellation.Refundability != schema.RefundabilityRefundable {
		t.Fatalf("unexpected disclosure[0]: %+v", disclosures[0])
	}
	if disclosures[1].LineItemID != "li_suite_1" || disclosures[1].Cancellation.Refundability != schema.RefundabilityNonRefundable {
		t.Fatalf("unexpected disclosure[1]: %+v", disclosures[1])
	}

	// SignCheckoutRaw must preserve dev.ucp.lodging.* fields verbatim and verify cleanly.
	signedRaw, jws, err := ap2bridge.SignCheckoutRaw(priv, rawLodgingCheckout, ap2bridge.WithKeyID("hotel-key-1"))
	if err != nil {
		t.Fatalf("SignCheckoutRaw: %v", err)
	}
	if jws == "" {
		t.Fatal("expected non-empty detached JWS")
	}
	if !bytes.Contains(signedRaw, []byte(schema.LodgingBookingExtensionID)) ||
		!bytes.Contains(signedRaw, []byte(schema.LodgingCancellationExtensionID)) {
		t.Fatalf("SignCheckoutRaw dropped lodging extensions: %s", signedRaw)
	}
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&priv.PublicKey, signedRaw); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(signed lodging checkout): %v", err)
	}

	// Tampering with refundability after merchant signing MUST invalidate merchant_authorization.
	tampered := strings.Replace(string(signedRaw), `"refundable"`, `"non_refundable"`, 1)
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&priv.PublicKey, []byte(tampered)); err == nil {
		t.Fatal("expected VerifyMerchantAuthorizationRaw to fail after tampering with lodging refundability")
	}

	// Invalid refundability in raw checkout must fail ExtractCheckoutDisclosuresRaw.
	invalidRefund := strings.Replace(string(rawLodgingCheckout), `"refundable"`, `"maybe"`, 1)
	if _, err := ap2bridge.ExtractCheckoutDisclosuresRaw([]byte(invalidRefund)); !errors.Is(err, schema.ErrInvalidRefundability) {
		t.Fatalf("ExtractCheckoutDisclosuresRaw(invalid refundability) = %v, want ErrInvalidRefundability", err)
	}
}

func TestAttachReceiptsAndPreserveLodgingExtensionsOnOrder(t *testing.T) {
	completedRaw := []byte(`{
		"id": "chk_hotel_done",
		"status": "completed",
		"currency": "USD",
		"line_items": [],
		"totals": [{"type": "total", "amount": 50000}],
		"order": {"id": "ord_hotel_1", "status": "confirmed", "currency": "USD", "line_items": [], "totals": [{"type": "total", "amount": 50000}]},
		"dev.ucp.lodging.booking": {"stay": {"check_in": "2026-10-10", "check_out": "2026-10-12"}, "occupancy": {"adults": 2}},
		"dev.ucp.lodging.policy.cancellation": {"presentation": "disclosure", "refundability": "refundable", "free_cancellation_until": "2026-10-08T15:00:00-04:00"}
	}`)

	withOrderLodging, err := ap2bridge.PreserveLodgingExtensionsOnOrderRaw(completedRaw)
	if err != nil {
		t.Fatalf("PreserveLodgingExtensionsOnOrderRaw: %v", err)
	}
	withReceipts, err := ap2bridge.AttachReceiptsRaw(withOrderLodging, "checkout-receipt.jws.sig", "payment-receipt.jws.sig")
	if err != nil {
		t.Fatalf("AttachReceiptsRaw: %v", err)
	}

	var chk schema.Checkout
	if err := json.Unmarshal(withReceipts, &chk); err != nil {
		t.Fatalf("Unmarshal checkout: %v", err)
	}
	if chk.Order == nil {
		t.Fatal("expected nested order on completed checkout")
	}
	orderBooking, ok, err := chk.Order.LodgingBooking()
	if err != nil || !ok || orderBooking.Stay.CheckIn != "2026-10-10" {
		t.Fatalf("order.LodgingBooking() = %+v, %v, %v", orderBooking, ok, err)
	}
	orderPolicies, ok, err := chk.Order.LodgingCancellationPolicies()
	if err != nil || !ok || len(orderPolicies) != 1 || orderPolicies[0].Refundability != schema.RefundabilityRefundable {
		t.Fatalf("order.LodgingCancellationPolicies() = %+v, %v, %v", orderPolicies, ok, err)
	}
	ap2Block, ok, err := ap2bridge.ExtractAP2Block(&chk)
	if err != nil || !ok || ap2Block.CheckoutReceipt != "checkout-receipt.jws.sig" || ap2Block.PaymentReceipt != "payment-receipt.jws.sig" {
		t.Fatalf("unexpected ap2 receipts on checkout: %+v, %v, %v", ap2Block, ok, err)
	}

	// Typed PreserveLodgingExtensionsOnOrder also copies validated extensions cleanly.
	typedOrder := &schema.Order{ID: "ord_typed_1", Status: "confirmed", Currency: "USD", LineItems: []schema.OrderLineItem{}, Totals: []schema.Total{}}
	if err := ap2bridge.PreserveLodgingExtensionsOnOrder(&chk, typedOrder); err != nil {
		t.Fatalf("PreserveLodgingExtensionsOnOrder: %v", err)
	}
	if _, ok, err := typedOrder.LodgingBooking(); err != nil || !ok {
		t.Fatalf("expected typedOrder to have lodging booking: ok=%v err=%v", ok, err)
	}
	if _, ok, err := typedOrder.LodgingCancellationPolicies(); err != nil || !ok {
		t.Fatalf("expected typedOrder to have lodging cancellation policy: ok=%v err=%v", ok, err)
	}
}
