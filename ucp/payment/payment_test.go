package payment_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
)

func TestNegotiatePaymentHandlersRespectsMapOrder(t *testing.T) {
	t.Parallel()

	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
				"com.example.card":       {{ID: "card_1", Version: "1.0", Config: json.RawMessage(`{"network":"visa"}`)}},
				payment.HandlerGooglePay: {{ID: "gpay_1", Version: "2.0"}},
				payment.HandlerShopPay:   {{ID: "spay_1", Version: "1.0"}},
				"com.z.wallet":           {{ID: "z_1", Version: "1.0"}},
			},
			MapOrder: map[string][]string{
				"payment_handlers": {payment.HandlerShopPay, payment.HandlerGooglePay},
			},
		},
	}

	got := payment.NegotiatePaymentHandlers(prof, []string{
		"com.z.wallet",
		"com.example.card",
		payment.HandlerGooglePay,
		payment.HandlerShopPay,
	})
	if len(got) != 4 {
		t.Fatalf("NegotiatePaymentHandlers count = %d, want 4", len(got))
	}
	// map_order puts ShopPay first, GooglePay second; remaining sorted lexicographically.
	wantIDs := []string{"spay_1", "gpay_1", "card_1", "z_1"}
	for i, want := range wantIDs {
		if got[i].ID != want {
			t.Fatalf("got[%d].ID = %q, want %q (all=%+v)", i, got[i].ID, want, got)
		}
	}

	// Mutating returned Config must not mutate profile.
	got[2].Config[0] = 'X'
	if prof.UCP.PaymentHandlers["com.example.card"][0].Config[0] == 'X' {
		t.Fatal("NegotiatePaymentHandlers did not defensively clone Config")
	}

	detailed := payment.NegotiatePaymentHandlersDetailed(prof, []string{payment.HandlerGooglePay, payment.HandlerShopPay})
	refs := payment.ToPaymentHandlerRefs(detailed)
	if len(refs) != 2 || refs[0].Name != payment.HandlerShopPay || refs[1].Name != payment.HandlerGooglePay {
		t.Fatalf("ToPaymentHandlerRefs = %+v", refs)
	}

	// Session UCPMeta variant also respects map_order.
	meta := &schema.UCPMeta{
		Version:         schema.SpecVersion,
		PaymentHandlers: prof.UCP.PaymentHandlers,
		MapOrder:        prof.UCP.MapOrder,
	}
	sessGot := payment.NegotiateSessionPaymentHandlers(meta, []string{"com.example.card", payment.HandlerShopPay})
	if len(sessGot) != 2 || sessGot[0].ID != "spay_1" || sessGot[1].ID != "card_1" {
		t.Fatalf("NegotiateSessionPaymentHandlers = %+v", sessGot)
	}

	if payment.NegotiatePaymentHandlers(nil, []string{payment.HandlerGooglePay}) != nil {
		t.Fatal("expected nil for nil profile")
	}
	if payment.NegotiatePaymentHandlers(prof, nil) != nil {
		t.Fatal("expected nil for empty supported handlers")
	}
}

func TestCredentialsRoundTripAndRawPANRejection(t *testing.T) {
	t.Parallel()

	// 1. NetworkTokenCredential round-trip.
	nt := payment.NetworkTokenCredential{
		Token:            "ntok_9f8e7d6c5b4a3210",
		Cryptogram:       "AgAAAAAAABk5MTIzNDU2Nzg5MA==",
		ECI:              "05",
		ExpiryMonth:      12,
		ExpiryYear:       2029,
		Last4:            "4242",
		Brand:            "visa",
		TokenRequestorID: "40010030273",
	}
	rawNT, err := payment.MarshalCredential(nt)
	if err != nil {
		t.Fatalf("MarshalCredential(NetworkTokenCredential): %v", err)
	}
	decodedNT, err := payment.UnmarshalNetworkTokenCredential(rawNT)
	if err != nil {
		t.Fatalf("UnmarshalNetworkTokenCredential: %v", err)
	}
	if decodedNT.Type != payment.CredentialTypeNetworkToken || decodedNT.Token != nt.Token || decodedNT.Cryptogram != nt.Cryptogram || decodedNT.Last4 != "4242" {
		t.Fatalf("decoded NetworkTokenCredential mismatch: %+v", decodedNT)
	}

	// 2. GooglePayCredential round-trip.
	gp := payment.GooglePayCredential{
		ProtocolVersion: "ECv2",
		Signature:       "MEUCIQDxabc123",
		SignedMessage:   `{"encryptedMessage":"opaque_ciphertext","ephemeralPublicKey":"MFkwEwYH"}`,
		CardNetwork:     "VISA",
		CardLast4:       "1111",
	}
	rawGP, err := payment.MarshalCredential(&gp)
	if err != nil {
		t.Fatalf("MarshalCredential(GooglePayCredential): %v", err)
	}
	decodedGP, err := payment.UnmarshalGooglePayCredential(rawGP)
	if err != nil {
		t.Fatalf("UnmarshalGooglePayCredential: %v", err)
	}
	if decodedGP.Type != payment.HandlerGooglePay || decodedGP.ProtocolVersion != "ECv2" || decodedGP.CardLast4 != "1111" {
		t.Fatalf("decoded GooglePayCredential mismatch: %+v", decodedGP)
	}

	// 3. ShopPayCredential round-trip (shop_pay and shopify card).
	sp := payment.ShopPayCredential{
		Type:        payment.HandlerShopifyCard,
		Token:       "sp_tok_550e8400-e29b-41d4-a716-446655440000",
		Brand:       "mastercard",
		Last4:       "8888",
		ExpiryMonth: 6,
		ExpiryYear:  2028,
	}
	rawSP, err := payment.MarshalCredential(sp)
	if err != nil {
		t.Fatalf("MarshalCredential(ShopPayCredential): %v", err)
	}
	decodedSP, err := payment.UnmarshalShopPayCredential(rawSP)
	if err != nil {
		t.Fatalf("UnmarshalShopPayCredential: %v", err)
	}
	if decodedSP.Type != payment.HandlerShopifyCard || decodedSP.Token != sp.Token {
		t.Fatalf("decoded ShopPayCredential mismatch: %+v", decodedSP)
	}

	// 4. Raw Luhn PANs MUST be rejected without echoing the PAN in error strings.
	panCases := []string{
		"4111111111111111",
		"4111-1111-1111-1111",
		"4111 1111 1111 1111",
		"5500000000000004",
	}
	for _, rawPAN := range panCases {
		bad := payment.NetworkTokenCredential{
			Token:       rawPAN,
			ExpiryMonth: 12,
			ExpiryYear:  2029,
		}
		_, err := payment.MarshalCredential(bad)
		if !errors.Is(err, payment.ErrRawPANDetected) {
			t.Fatalf("MarshalCredential(%q) err = %v, want ErrRawPANDetected", rawPAN, err)
		}
		if strings.Contains(err.Error(), rawPAN) {
			t.Fatalf("error echoed raw PAN: %v", err)
		}
	}

	// 5. Non-card numeric tokens (UUIDs, base64, timestamps, non-Luhn digits) MUST NOT false-positive.
	safeTokens := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"dG9rXzEyMzQ1Njc4OTAxMjM0NTY=",
		"1732991234567",
		"ord_1234567890123456",
		"4111-1111-1111-1112", // non-Luhn
	}
	for _, safe := range safeTokens {
		if payment.ContainsRawPAN(safe) {
			t.Fatalf("ContainsRawPAN(%q) = true, want false", safe)
		}
		cred := payment.NetworkTokenCredential{Token: safe, ExpiryMonth: 11, ExpiryYear: 2028}
		if _, err := payment.MarshalCredential(cred); err != nil {
			t.Fatalf("MarshalCredential(%q) unexpected error: %v", safe, err)
		}
	}

	// 6. UnmarshalCredential rejects raw PAN in raw JSON before decoding.
	rawWithPAN := json.RawMessage(`{"type":"network_token_credential","token":"4111111111111111","expiry_month":12,"expiry_year":2029}`)
	var out payment.NetworkTokenCredential
	if err := payment.UnmarshalCredential(rawWithPAN, &out); !errors.Is(err, payment.ErrRawPANDetected) {
		t.Fatalf("UnmarshalCredential(rawPAN) err = %v, want ErrRawPANDetected", err)
	}
}

func TestTokenizerSPIsAndGuard(t *testing.T) {
	t.Parallel()

	handler := schema.PaymentHandlerEntry{ID: "gpay_1", Version: "2.0"}
	var gotDelegation string

	var platformTok payment.PlatformTokenizer = payment.PlatformTokenizerFunc(
		func(_ context.Context, h schema.PaymentHandlerEntry, req payment.AcquireInstrumentRequest) (*schema.PaymentInstrument, error) {
			gotDelegation = req.DelegationMode
			cred, err := payment.MarshalCredential(payment.GooglePayCredential{
				PaymentMethodToken: "gpay_tok_opaque_01",
				CardNetwork:        "VISA",
				CardLast4:          "4242",
			})
			if err != nil {
				return nil, err
			}
			acq := &payment.AcquiredInstrument{
				ID:         "inst_1",
				HandlerID:  h.ID,
				Type:       payment.HandlerGooglePay,
				Token:      "gpay_tok_opaque_01",
				Credential: cred,
				Amount:     req.Amount,
			}
			return acq.ToPaymentInstrument()
		},
	)

	inst, err := payment.AcquireWithGuard(t.Context(), platformTok, handler, payment.AcquireInstrumentRequest{
		CheckoutID: "chk_1",
		Amount:     &schema.Money{Amount: 5000, Currency: "USD"},
	})
	if err != nil {
		t.Fatalf("AcquireWithGuard: %v", err)
	}
	if gotDelegation != payment.DelegationInstrumentAcquisition {
		t.Fatalf("DelegationMode = %q, want %q", gotDelegation, payment.DelegationInstrumentAcquisition)
	}
	if inst.HandlerID != "gpay_1" || inst.Amount == nil || inst.Amount.Amount != 5000 {
		t.Fatalf("unexpected acquired instrument: %+v", inst)
	}

	// ProcessorTokenizer returning a raw PAN must be blocked fail-closed.
	var procTok payment.ProcessorTokenizer = payment.ProcessorTokenizerFunc(
		func(_ context.Context, h schema.PaymentHandlerEntry, _ payment.AcquireInstrumentRequest) (*schema.PaymentInstrument, error) {
			return &schema.PaymentInstrument{
				HandlerID: h.ID,
				Type:      "card",
				Token:     "4111-1111-1111-1111",
			}, nil
		},
	)
	if _, err := payment.AcquireWithGuard(t.Context(), procTok, handler, payment.AcquireInstrumentRequest{}); !errors.Is(err, payment.ErrRawPANDetected) {
		t.Fatalf("AcquireWithGuard(rawPAN) err = %v, want ErrRawPANDetected", err)
	}

	// ProcessorTokenizer returning an error containing a raw PAN must have the PAN redacted.
	leakyTok := payment.PlatformTokenizerFunc(
		func(_ context.Context, _ schema.PaymentHandlerEntry, _ payment.AcquireInstrumentRequest) (*schema.PaymentInstrument, error) {
			return nil, errors.New("vault rejected 4111-1111-1111-1111")
		},
	)
	_, err = payment.AcquireWithGuard(t.Context(), leakyTok, handler, payment.AcquireInstrumentRequest{})
	if !errors.Is(err, payment.ErrRawPANDetected) || strings.Contains(err.Error(), "4111-1111-1111-1111") {
		t.Fatalf("leaky error not scrubbed: %v", err)
	}
}

func TestThreeDS2ActionSerializationAndURLHygiene(t *testing.T) {
	t.Parallel()

	ddcAct, err := payment.NewDeviceDataCollectionAction("act_ddc_1", "pm_card_1", "https://acs.issuer.example/3ds/method")
	if err != nil {
		t.Fatalf("NewDeviceDataCollectionAction: %v", err)
	}
	if err := payment.ValidatePaymentAction(payment.ActionDeviceDataCollection, ddcAct); err != nil {
		t.Fatalf("ValidatePaymentAction(DDC): %v", err)
	}
	if ddcAct.Config.URL != "https://acs.issuer.example/3ds/method" || ddcAct.Config.PaymentInstrumentID != "pm_card_1" {
		t.Fatalf("unexpected ddc action: %+v", ddcAct)
	}

	chalAct, err := payment.NewThreeDSChallengeAction("act_chal_1", "pm_card_1", "https://acs.issuer.example/3ds/challenge")
	if err != nil {
		t.Fatalf("NewThreeDSChallengeAction: %v", err)
	}
	if err := payment.ValidatePaymentAction(payment.ActionThreeDSChallenge, chalAct); err != nil {
		t.Fatalf("ValidatePaymentAction(3DS): %v", err)
	}

	// Reject insecure http://, relative paths, and userinfo URLs.
	if _, err := payment.NewThreeDSChallengeAction("act_bad", "pm_1", "http://acs.issuer.example/3ds"); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for http url, got %v", err)
	}
	if _, err := payment.NewThreeDSChallengeAction("act_rel", "pm_1", "/relative/3ds"); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for relative url, got %v", err)
	}
	if _, err := payment.NewDeviceDataCollectionAction("act_bad2", "pm_1", "https://user:pass@acs.issuer.example/3ds"); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for userinfo url, got %v", err)
	}

	found := payment.FindAuthenticationActions(map[string][]schema.PaymentAction{
		"com.vendor.custom":                {{ID: "other", Config: schema.PaymentActionConfig{PaymentInstrumentID: "pm_1", URL: "https://vendor.example/a"}}},
		payment.ActionDeviceDataCollection: {ddcAct},
		payment.ActionThreeDSChallenge:     {chalAct},
	})
	if len(found) != 2 || found[payment.ActionDeviceDataCollection][0].ID != "act_ddc_1" || found[payment.ActionThreeDSChallenge][0].ID != "act_chal_1" {
		t.Fatalf("FindAuthenticationActions = %+v", found)
	}
}

func TestPaymentTermsAndSplitInstruments(t *testing.T) {
	t.Parallel()

	totals := []schema.Total{{Type: "total", Amount: 10000}}

	// Deposit terms.
	depTerms := &schema.PaymentTerms{
		Mode:       "deposit",
		Deposit:    &schema.Money{Amount: 2500, Currency: "USD"},
		ScheduleID: "sched_dep_1",
	}
	res, err := payment.ResolvePaymentTerms(totals, depTerms, "USD")
	if err != nil {
		t.Fatalf("ResolvePaymentTerms(deposit): %v", err)
	}
	if res.FullTotal != 10000 || res.AuthorizedAmount != 2500 {
		t.Fatalf("deposit resolution = %+v, want FullTotal=10000 AuthorizedAmount=2500", res)
	}

	// Valid split across two instruments summing to deposit (2500).
	split := []schema.PaymentInstrument{
		{ID: "i1", HandlerID: "card", Type: "card", Token: "tok_1", Amount: &schema.Money{Amount: 1500, Currency: "USD"}, ScheduleID: "sched_dep_1"},
		{ID: "i2", HandlerID: "gpay", Type: payment.HandlerGooglePay, Token: "tok_2", Amount: &schema.Money{Amount: 1000, Currency: "USD"}, ScheduleID: "sched_dep_1"},
	}
	if err := payment.ValidateSplitInstruments(split, res.AuthorizedAmount, "USD", depTerms); err != nil {
		t.Fatalf("ValidateSplitInstruments(valid): %v", err)
	}

	// Mismatched split sum must fail.
	split[1].Amount.Amount = 900
	if err := payment.ValidateSplitInstruments(split, res.AuthorizedAmount, "USD", depTerms); !errors.Is(err, payment.ErrInvalidSplitAllocation) {
		t.Fatalf("ValidateSplitInstruments(mismatch) err = %v, want ErrInvalidSplitAllocation", err)
	}

	// Unknown schedule_id must fail.
	split[1].Amount.Amount = 1000
	split[1].ScheduleID = "wrong_sched"
	if err := payment.ValidateSplitInstruments(split, res.AuthorizedAmount, "USD", depTerms); !errors.Is(err, payment.ErrInvalidSplitAllocation) {
		t.Fatalf("ValidateSplitInstruments(wrong schedule_id) err = %v, want ErrInvalidSplitAllocation", err)
	}

	// Installments must sum to total.
	instTerms := &schema.PaymentTerms{
		Mode: "installments",
		Installments: []schema.InstallmentMilestone{
			{ID: "ms_1", Sequence: 1, Amount: schema.Money{Amount: 4000, Currency: "USD"}, DueDate: "2026-09-01T00:00:00Z"},
			{ID: "ms_2", Sequence: 2, Amount: schema.Money{Amount: 6000, Currency: "USD"}, DueDate: "2026-10-01T00:00:00Z"},
		},
	}
	resInst, err := payment.ResolvePaymentTerms(totals, instTerms, "USD")
	if err != nil || resInst.AuthorizedAmount != 4000 || resInst.FullTotal != 10000 {
		t.Fatalf("ResolvePaymentTerms(installments) = (%+v, %v)", resInst, err)
	}

	badInst := &schema.PaymentTerms{
		Mode: "installments",
		Installments: []schema.InstallmentMilestone{
			{ID: "ms_1", Sequence: 1, Amount: schema.Money{Amount: 4000, Currency: "USD"}},
			{ID: "ms_2", Sequence: 2, Amount: schema.Money{Amount: 5000, Currency: "USD"}},
		},
	}
	if _, err := payment.ResolvePaymentTerms(totals, badInst, "USD"); !errors.Is(err, payment.ErrInvalidSplitAllocation) {
		t.Fatalf("ResolvePaymentTerms(bad installments sum) err = %v, want ErrInvalidSplitAllocation", err)
	}

	// Deposit exceeding total must fail.
	badDep := &schema.PaymentTerms{
		Mode:    "deposit",
		Deposit: &schema.Money{Amount: 15000, Currency: "USD"},
	}
	if _, err := payment.ResolvePaymentTerms(totals, badDep, "USD"); !errors.Is(err, payment.ErrInvalidSplitAllocation) {
		t.Fatalf("ResolvePaymentTerms(deposit > total) err = %v, want ErrInvalidSplitAllocation", err)
	}
}

func TestValidateSplitPaymentCombinationAndSelectableTerms(t *testing.T) {
	t.Parallel()
	one := 1
	two := 2
	cfg := &schema.BusinessSplitPaymentsConfig{
		AllowedCombinations: [][]schema.InstrumentGroup{
			{
				{Types: []string{"gift_card"}, Min: &one, Max: &two},
				{Types: []string{"card"}, Min: &one, Max: &one},
			},
		},
	}
	validInst := []schema.PaymentInstrument{
		{ID: "g1", HandlerID: "h_gc", Type: "gift_card", Amount: &schema.Money{Amount: 2000}},
		{ID: "c1", HandlerID: "h_card", Type: "card", Amount: &schema.Money{Amount: 3000}},
	}
	if err := payment.ValidateSplitPaymentCombination(validInst, cfg); err != nil {
		t.Fatalf("ValidateSplitPaymentCombination(valid): %v", err)
	}
	if err := payment.ValidateSplitInstruments(validInst, 5000, "USD", nil); err != nil {
		t.Fatalf("ValidateSplitInstruments(integer minor units): %v", err)
	}
	invalidInst := []schema.PaymentInstrument{
		{ID: "c1", HandlerID: "h_card", Type: "card"},
		{ID: "c2", HandlerID: "h_card", Type: "card"},
	}
	if err := payment.ValidateSplitPaymentCombination(invalidInst, cfg); !errors.Is(err, payment.ErrInvalidSplitAllocation) {
		t.Fatalf("ValidateSplitPaymentCombination(invalid) = %v, want ErrInvalidSplitAllocation", err)
	}

	var pb schema.PaymentBlock
	pb.SelectedTermID = "deposit_50"
	if err := pb.SetSelectableTerms([]schema.SelectablePaymentTerm{
		{
			ID:    "deposit_50",
			Title: "50% Deposit",
			Schedules: []schema.PaymentSchedule{
				{ID: "s1", Type: "immediate", Description: schema.NewPlainDescription("Due now"), Amount: 2500},
				{ID: "s2", Type: "on_shipment", Description: schema.NewPlainDescription("Due on shipment"), Amount: 2500},
			},
		},
	}); err != nil {
		t.Fatalf("SetSelectableTerms: %v", err)
	}
	totals := []schema.Total{{Type: "total", Amount: 5000}}
	res, err := payment.ResolveSelectablePaymentTerm(totals, &pb, "USD")
	if err != nil || res.FullTotal != 5000 || res.AuthorizedAmount != 2500 {
		t.Fatalf("ResolveSelectablePaymentTerm = (%+v, %v)", res, err)
	}
}

func intPtr(v int) *int {
	return &v
}

func repeatInstruments(typ string, n int) []schema.PaymentInstrument {
	out := make([]schema.PaymentInstrument, n)
	for i := range out {
		out[i] = schema.PaymentInstrument{ID: "inst", HandlerID: "h", Type: typ}
	}
	return out
}

func TestValidateSplitPaymentCombinationOverlappingFastReject(t *testing.T) {
	t.Parallel()

	cfg := &schema.BusinessSplitPaymentsConfig{
		AllowedCombinations: [][]schema.InstrumentGroup{{
			{Types: []string{"card", "gift_card"}, Min: intPtr(0), Max: intPtr(15)},
			{Types: []string{"card", "loyalty"}, Min: intPtr(0), Max: intPtr(15)},
			{Types: []string{"loyalty"}, Min: intPtr(1), Max: intPtr(1)},
		}},
	}

	for _, count := range []int{26, 40} {
		instruments := repeatInstruments("card", count)
		start := time.Now()
		err := payment.ValidateSplitPaymentCombination(instruments, cfg)
		elapsed := time.Since(start)
		if !errors.Is(err, payment.ErrInvalidSplitAllocation) {
			t.Fatalf("count=%d: ValidateSplitPaymentCombination = %v, want ErrInvalidSplitAllocation", count, err)
		}
		if elapsed > 50*time.Millisecond {
			t.Fatalf("count=%d: ValidateSplitPaymentCombination took %v, want < 50ms", count, elapsed)
		}
	}

	// Hall's-theorem infeasible overlapping graph that passes per-group supply
	// and global sumMins/sumMaxs pre-checks, exercising the max-flow solver.
	hallCfg := &schema.BusinessSplitPaymentsConfig{
		AllowedCombinations: [][]schema.InstrumentGroup{{
			{Types: []string{"card", "gift_card"}, Min: intPtr(15), Max: intPtr(15)},
			{Types: []string{"card", "gift_card"}, Min: intPtr(15), Max: intPtr(15)},
			{Types: []string{"gift_card", "loyalty"}, Min: intPtr(10), Max: intPtr(20)},
		}},
	}
	var hallInstruments []schema.PaymentInstrument
	hallInstruments = append(hallInstruments, repeatInstruments("card", 20)...)
	hallInstruments = append(hallInstruments, repeatInstruments("gift_card", 9)...)
	hallInstruments = append(hallInstruments, repeatInstruments("loyalty", 11)...)
	start := time.Now()
	err := payment.ValidateSplitPaymentCombination(hallInstruments, hallCfg)
	elapsed := time.Since(start)
	if !errors.Is(err, payment.ErrInvalidSplitAllocation) {
		t.Fatalf("hall infeasible: err = %v, want ErrInvalidSplitAllocation", err)
	}
	if elapsed > 50*time.Millisecond {
		t.Fatalf("hall infeasible: took %v, want < 50ms", elapsed)
	}
}

func TestValidateSplitPaymentCombinationOverlappingAndEdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		cfg         *schema.BusinessSplitPaymentsConfig
		instruments []schema.PaymentInstrument
		wantErr     bool
	}{
		{
			name: "overlapping groups requiring augmenting path rerouting",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card", "gift_card"}, Min: intPtr(1), Max: intPtr(1)},
					{Types: []string{"card"}, Min: intPtr(1), Max: intPtr(1)},
				}},
			},
			instruments: []schema.PaymentInstrument{
				{ID: "c1", HandlerID: "h", Type: "card"},
				{ID: "g1", HandlerID: "h", Type: "gift_card"},
			},
			wantErr: false,
		},
		{
			name: "overlapping groups valid with 26 instruments",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card", "gift_card"}, Min: intPtr(0), Max: intPtr(15)},
					{Types: []string{"card", "loyalty"}, Min: intPtr(0), Max: intPtr(15)},
					{Types: []string{"loyalty"}, Min: intPtr(1), Max: intPtr(1)},
				}},
			},
			instruments: append(repeatInstruments("card", 25), schema.PaymentInstrument{ID: "l1", HandlerID: "h", Type: "loyalty"}),
			wantErr:     false,
		},
		{
			name: "min zero optional group unused",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"gift_card"}, Min: intPtr(0), Max: intPtr(2)},
					{Types: []string{"card"}, Min: intPtr(1), Max: intPtr(1)},
				}},
			},
			instruments: repeatInstruments("card", 1),
			wantErr:     false,
		},
		{
			name: "duplicate types inside a single group are deduplicated",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card", "card", "card"}, Min: intPtr(1), Max: intPtr(2)},
					{Types: []string{"gift_card", "gift_card"}, Min: intPtr(1), Max: intPtr(1)},
				}},
			},
			instruments: append(repeatInstruments("card", 2), repeatInstruments("gift_card", 1)...),
			wantErr:     false,
		},
		{
			name: "sumMins equals len(instruments) exact boundary",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card", "gift_card"}, Min: intPtr(2), Max: intPtr(5)},
					{Types: []string{"gift_card", "loyalty"}, Min: intPtr(2), Max: intPtr(5)},
				}},
			},
			instruments: append(
				append(repeatInstruments("card", 1), repeatInstruments("gift_card", 2)...),
				repeatInstruments("loyalty", 1)...,
			),
			wantErr: false,
		},
		{
			name: "fewer instruments than sumMins",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card"}, Min: intPtr(2), Max: intPtr(3)},
					{Types: []string{"gift_card"}, Min: intPtr(1), Max: intPtr(2)},
				}},
			},
			instruments: append(repeatInstruments("card", 1), repeatInstruments("gift_card", 1)...),
			wantErr:     true,
		},
		{
			name: "more instruments than sumMaxs",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card"}, Min: intPtr(1), Max: intPtr(1)},
					{Types: []string{"gift_card"}, Min: intPtr(0), Max: intPtr(1)},
				}},
			},
			instruments: append(repeatInstruments("card", 2), repeatInstruments("gift_card", 1)...),
			wantErr:     true,
		},
		{
			name: "large max values do not overflow",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{{
					{Types: []string{"card"}, Min: intPtr(1), Max: intPtr(math.MaxInt)},
					{Types: []string{"gift_card"}, Min: intPtr(0), Max: intPtr(math.MaxInt)},
				}},
			},
			instruments: append(repeatInstruments("card", 2), repeatInstruments("gift_card", 1)...),
			wantErr:     false,
		},
		{
			name: "matches second allowed combination",
			cfg: &schema.BusinessSplitPaymentsConfig{
				AllowedCombinations: [][]schema.InstrumentGroup{
					{
						{Types: []string{"loyalty"}, Min: intPtr(1), Max: intPtr(1)},
					},
					{
						{Types: []string{"card", "gift_card"}, Min: intPtr(1), Max: intPtr(2)},
						{Types: []string{"card"}, Min: intPtr(1), Max: intPtr(1)},
					},
				},
			},
			instruments: append(repeatInstruments("card", 1), repeatInstruments("gift_card", 1)...),
			wantErr:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := payment.ValidateSplitPaymentCombination(tc.instruments, tc.cfg)
			if tc.wantErr {
				if !errors.Is(err, payment.ErrInvalidSplitAllocation) {
					t.Fatalf("ValidateSplitPaymentCombination = %v, want ErrInvalidSplitAllocation", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateSplitPaymentCombination unexpected error: %v", err)
			}
		})
	}
}
