package payment_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/payment"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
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

	ddcAct, err := payment.NewDeviceDataCollectionAction("act_ddc_1", "", payment.DeviceDataCollectionConfig{
		MethodURL:         "https://acs.issuer.example/3ds/method",
		NotificationURL:   "https://merchant.example/3ds/notify",
		ServerTransID:     "srv_tx_1",
		ThreeDSMethodData: "eyJ0aHJlZURTU2VydmVyVHJhbnNJRCI6InNydl90eF8xIn0",
	})
	if err != nil {
		t.Fatalf("NewDeviceDataCollectionAction: %v", err)
	}
	if ddcAct.Type != payment.ActionDeviceDataCollection || ddcAct.Target != "$.payment" {
		t.Fatalf("unexpected ddc action: %+v", ddcAct)
	}
	parsedDDC, err := payment.ParseDeviceDataCollectionAction(ddcAct)
	if err != nil {
		t.Fatalf("ParseDeviceDataCollectionAction: %v", err)
	}
	if parsedDDC.MethodURL != "https://acs.issuer.example/3ds/method" || parsedDDC.ServerTransID != "srv_tx_1" {
		t.Fatalf("unexpected parsed DDC: %+v", parsedDDC)
	}

	chalAct, err := payment.NewThreeDSChallengeAction("act_chal_1", "$.payment", "https://merchant.example/3ds/challenge", payment.ThreeDSChallengeConfig{
		ACSURL:             "https://acs.issuer.example/3ds/challenge",
		CReq:               "eyJtZXNzYWdlVHlwZSI6IkNSZXEifQ",
		ThreeDSSessionData: "sess_xyz",
		ServerTransID:      "srv_tx_1",
	})
	if err != nil {
		t.Fatalf("NewThreeDSChallengeAction: %v", err)
	}
	parsedChal, err := payment.ParseThreeDSChallengeAction(chalAct)
	if err != nil {
		t.Fatalf("ParseThreeDSChallengeAction: %v", err)
	}
	if parsedChal.ACSURL != "https://acs.issuer.example/3ds/challenge" || parsedChal.CReq == "" || parsedChal.ThreeDSSessionData != "sess_xyz" {
		t.Fatalf("unexpected parsed challenge: %+v", parsedChal)
	}

	// Reject insecure http:// and userinfo URLs.
	if _, err := payment.NewThreeDSChallengeAction("act_bad", "", "", payment.ThreeDSChallengeConfig{
		ACSURL: "http://acs.issuer.example/3ds",
		CReq:   "abc",
	}); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for http ACSURL, got %v", err)
	}
	if _, err := payment.NewDeviceDataCollectionAction("act_bad2", "", payment.DeviceDataCollectionConfig{
		MethodURL:         "https://user:pass@acs.issuer.example/3ds",
		ThreeDSMethodData: "abc",
	}); !errors.Is(err, payment.ErrInvalidAuthAction) {
		t.Fatalf("expected ErrInvalidAuthAction for userinfo MethodURL, got %v", err)
	}

	found := payment.FindAuthenticationActions([]schema.Action{
		{ID: "other", Type: "com.vendor.custom"},
		ddcAct,
		chalAct,
	})
	if len(found) != 2 || found[0].ID != "act_ddc_1" || found[1].ID != "act_chal_1" {
		t.Fatalf("FindAuthenticationActions = %+v", found)
	}

	// Attach and extract authentication_result on CompleteCheckoutRequest.
	req := &schema.CompleteCheckoutRequest{}
	if err := payment.AttachAuthenticationResult(req, payment.AuthenticationResult{
		ActionID:      "act_chal_1",
		Status:        "authenticated",
		ServerTransID: "srv_tx_1",
		ECI:           "05",
		CAVV:          "AAABBIIFmAAAAAAAAAAAAAAAAAA=",
	}); err != nil {
		t.Fatalf("AttachAuthenticationResult: %v", err)
	}
	extracted, ok, err := payment.ExtractAuthenticationResult(req)
	if err != nil || !ok || extracted.Status != "authenticated" || extracted.ECI != "05" {
		t.Fatalf("ExtractAuthenticationResult = (%+v, %v, %v)", extracted, ok, err)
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
