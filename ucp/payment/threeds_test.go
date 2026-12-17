package payment_test

import (
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

func TestAuthActionsOriginSplitConcurrencySingleUseAndSupersede(t *testing.T) {
	t.Parallel()

	allowed := map[string][]string{
		payment.HandlerShopifyCard: {"https://acs.bank.example:443"},
		payment.HandlerGooglePay:   {"https://pay.google.example"},
	}
	activeCaps := []string{
		schema.CapabilityCheckoutID,
		payment.ExtensionPaymentAuthentication,
		payment.CapabilitySplitPayments,
	}

	chk := &schema.Checkout{
		ID:       "chk_1",
		Status:   "incomplete",
		Currency: "USD",
		UCP: &schema.UCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]schema.CapabilityEntry{
				payment.ExtensionPaymentAuthentication: {{Version: schema.SpecVersion}},
				payment.CapabilitySplitPayments:        {{Version: schema.SpecVersion}},
			},
		},
		Payment: &schema.PaymentBlock{
			Instruments: []schema.PaymentInstrument{
				{ID: "pm_card_1", HandlerID: payment.HandlerShopifyCard, Type: "card", Token: "tok_1"},
				{ID: "pm_card_2", HandlerID: payment.HandlerGooglePay, Type: payment.HandlerGooglePay, Token: "tok_2"},
			},
		},
	}

	tracker := payment.NewAuthActionTracker()

	// 1. Origin outside handler allowed_origins must fail closed.
	wrongOriginAct, err := payment.NewDeviceDataCollectionAction("act_bad_orig", "pm_card_1", "https://evil.example/ddc")
	if err != nil {
		t.Fatalf("NewDeviceDataCollectionAction: %v", err)
	}
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionDeviceDataCollection, wrongOriginAct, activeCaps, allowed, tracker); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for mismatched origin, got %v", err)
	}

	// 2. Inactive capability gating must fail closed.
	goodDDC, err := payment.NewDeviceDataCollectionAction("act_ddc_1", "pm_card_1", "https://acs.bank.example/ddc")
	if err != nil {
		t.Fatalf("NewDeviceDataCollectionAction: %v", err)
	}
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionDeviceDataCollection, goodDDC, []string{schema.CapabilityCheckoutID}, allowed, tracker); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction when capability inactive, got %v", err)
	}

	// 3. Unknown payment_instrument_id must fail closed.
	unknownInstAct, _ := payment.NewDeviceDataCollectionAction("act_unk", "pm_missing", "https://acs.bank.example/ddc")
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionDeviceDataCollection, unknownInstAct, activeCaps, allowed, tracker); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for unknown instrument, got %v", err)
	}

	// 4. Attach DDC on pm_card_1.
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionDeviceDataCollection, goodDDC, activeCaps, allowed, tracker); err != nil {
		t.Fatalf("AttachCheckoutAuthAction(DDC pm_card_1): %v", err)
	}

	// 5. Concurrent second Action on the SAME instrument (pm_card_1) must fail.
	concurrentSameInst, _ := payment.NewThreeDSChallengeAction("act_3ds_dup", "pm_card_1", "https://acs.bank.example/challenge")
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionThreeDSChallenge, concurrentSameInst, activeCaps, allowed, tracker); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for concurrent action on same instrument, got %v", err)
	}

	// 6. Concurrent Action on a DISTINCT instrument (pm_card_2) is allowed under split_payments,
	//    but rejected if split_payments is not active.
	chalCard2, _ := payment.NewThreeDSChallengeAction("act_3ds_c2", "pm_card_2", "https://pay.google.example/challenge")
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionThreeDSChallenge, chalCard2, []string{schema.CapabilityCheckoutID, payment.ExtensionPaymentAuthentication}, allowed, tracker); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for multi-instrument concurrency without split_payments, got %v", err)
	}
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionThreeDSChallenge, chalCard2, activeCaps, allowed, tracker); err != nil {
		t.Fatalf("AttachCheckoutAuthAction(split_payments pm_card_2): %v", err)
	}

	// 7. Sequential progression DDC ("act_ddc_1") -> 3DS Challenge ("act_3ds_2") on pm_card_1 succeeds,
	//    and reusing retired ID "act_ddc_1" fails closed.
	chalCard1, _ := payment.NewThreeDSChallengeAction("act_3ds_2", "pm_card_1", "https://acs.bank.example/challenge")
	if err := payment.AdvanceInstrumentAuthAction(chk, payment.ActionDeviceDataCollection, "act_ddc_1", payment.ActionThreeDSChallenge, chalCard1, activeCaps, allowed, tracker); err != nil {
		t.Fatalf("AdvanceInstrumentAuthAction: %v", err)
	}
	if err := payment.AttachCheckoutAuthAction(chk, payment.ActionDeviceDataCollection, goodDDC, activeCaps, allowed, tracker); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction when reusing retired (action_type, id), got %v", err)
	}

	// 8. SupersedeStaleActions prunes actions whose instrument is removed on UpdateCheckout.
	chk.Payment.Instruments = []schema.PaymentInstrument{
		{ID: "pm_card_1", HandlerID: payment.HandlerShopifyCard, Type: "card", Token: "tok_1"},
	}
	if removed := payment.SupersedeStaleActions(chk, tracker); removed != 1 {
		t.Fatalf("SupersedeStaleActions removed = %d, want 1", removed)
	}
	if len(chk.Actions[payment.ActionThreeDSChallenge]) != 1 || chk.Actions[payment.ActionThreeDSChallenge][0].ID != "act_3ds_2" {
		t.Fatalf("unexpected remaining actions after supersede: %+v", chk.Actions)
	}
	// Deselecting all instruments removes the remaining action and clears chk.Actions.
	chk.Payment.Instruments = nil
	if removed := payment.SupersedeStaleActions(chk, tracker); removed != 1 {
		t.Fatalf("SupersedeStaleActions second pass = %d, want 1", removed)
	}
	if chk.Actions != nil {
		t.Fatalf("expected nil Actions after pruning all instruments, got %+v", chk.Actions)
	}
}
