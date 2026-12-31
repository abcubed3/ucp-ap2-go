package ap2bridge_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ap2.abcubed3.dev/verify"
	"ucp.abcubed3.dev/ap2bridge"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/negotiate"
	"ucp.abcubed3.dev/payment"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/transport"
)

func TestVerifyCompletionRawPayloadParity(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	chk, baseReq := fx.buildClosedCompletion(t, "chk_parity", "jti_cc_parity", "jti_cp_parity", 14500)
	digest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	baseAP2, ok, err := ap2bridge.ExtractAP2BlockFromJSON(mustMarshalCompletionJSON(t, baseReq))
	if err != nil || !ok {
		t.Fatalf("ExtractAP2BlockFromJSON(baseReq): ok=%v err=%v", ok, err)
	}
	baseExt, err := ap2bridge.ExtractPaymentMandateFromRequest(ap2bridge.CompletionInput{
		CompleteRequest:              baseReq,
		AllowLegacyAP2PaymentMandate: true,
	}, baseAP2, fx.now.Add(1*time.Minute))
	if err != nil || baseExt == nil || baseExt.Token == "" {
		t.Fatalf("ExtractPaymentMandateFromRequest(baseReq): ext=%+v err=%v", baseExt, err)
	}
	payMandateToken := baseExt.Token

	makeBaseInput := func() ap2bridge.CompletionInput {
		return ap2bridge.CompletionInput{
			PreviousSession:               fx.session,
			CurrentSession:                fx.session,
			ExpectedCheckoutDigest:        digest,
			ExpectedTotal:                 &mandate.Amount{Amount: 14500, Currency: "USD"},
			ExpectedSKUs:                  []string{"SKU-1"},
			UserPublicKey:                 fx.userJWK,
			AgentPublicKey:                fx.agentJWK,
			MerchantPublicKey:             &fx.merchantPriv.PublicKey,
			ExpectedMerchantID:            fx.merchantID,
			ExpectedAudience:              fx.merchantID,
			ExpectedNonce:                 chk.ID,
			VerifyPaymentMandateInProcess: true,
			VerifyOptions: verify.ChainVerifyOptions{
				Clock: func() time.Time { return fx.now.Add(1 * time.Minute) },
			},
		}
	}

	t.Run("duplicate_keys_and_trailing_tokens", func(t *testing.T) {
		t.Parallel()
		ap2JSON := string(mustMarshalCompletionJSON(t, baseAP2))
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "duplicate_top_level_key",
				raw:  `{"ap2":` + ap2JSON + `,"ap2":` + ap2JSON + `}`,
			},
			{
				name: "duplicate_nested_payment_data_key",
				raw:  `{"ap2":` + ap2JSON + `,"payment_data":{"id":"p1","id":"p2"}}`,
			},
			{
				name: "duplicate_nested_instruments_key",
				raw:  `{"ap2":` + ap2JSON + `,"instruments":[{"id":"i1","id":"i2"}]}`,
			},
			{
				name: "duplicate_nested_payment_instruments_key",
				raw:  `{"ap2":` + ap2JSON + `,"payment":{"instruments":[{"id":"i1","id":"i2"}]}}`,
			},
			{
				name: "trailing_tokens",
				raw:  `{"ap2":` + ap2JSON + `} {"extra":true}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				in := makeBaseInput()
				in.CompleteRequestPayload = []byte(tc.raw)
				_, err := ap2bridge.VerifyCompletion(t.Context(), in)
				if !errors.Is(err, ap2bridge.ErrInvalidCheckoutJSON) {
					t.Fatalf("got err %v, want ErrInvalidCheckoutJSON", err)
				}
			})
		}
	})

	t.Run("nested_ap2_blocks_parity", func(t *testing.T) {
		t.Parallel()
		ap2Raw := mustMarshalCompletionJSON(t, baseAP2)
		credRaw := mustMarshalCompletionJSON(t, map[string]any{"type": "token", "token": payMandateToken})
		instWithAP2 := schema.PaymentInstrument{
			ID:         "card_4242",
			HandlerID:  "handler_1",
			Type:       "card",
			Credential: credRaw,
			Extensions: map[string]json.RawMessage{"ap2": ap2Raw},
		}
		cases := []struct {
			name string
			req  *schema.CompleteCheckoutRequest
		}{
			{
				name: "payment_data_ap2",
				req:  &schema.CompleteCheckoutRequest{PaymentData: &instWithAP2},
			},
			{
				name: "top_instruments_ap2",
				req:  &schema.CompleteCheckoutRequest{Instruments: []schema.PaymentInstrument{instWithAP2}},
			},
			{
				name: "payment_instruments_ap2",
				req: &schema.CompleteCheckoutRequest{
					Payment: &schema.PaymentBlock{
						Instruments: []schema.PaymentInstrument{instWithAP2},
					},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				raw := mustMarshalCompletionJSON(t, tc.req)
				inTyped := makeBaseInput()
				inTyped.CompleteRequest = tc.req
				typedSum, err := ap2bridge.VerifyCompletion(t.Context(), inTyped)
				if err != nil {
					t.Fatalf("typed VerifyCompletion failed: %v", err)
				}

				inRaw := makeBaseInput()
				inRaw.CompleteRequestPayload = raw
				rawSum, err := ap2bridge.VerifyCompletion(t.Context(), inRaw)
				if err != nil {
					t.Fatalf("raw VerifyCompletion failed: %v", err)
				}
				if rawSum.CheckoutHash != typedSum.CheckoutHash || rawSum.Total != typedSum.Total || rawSum.Mode != typedSum.Mode {
					t.Fatalf("summary mismatch: raw=%+v typed=%+v", rawSum, typedSum)
				}
			})
		}
	})

	t.Run("fallback_token_fields", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			payload map[string]any
		}{
			{
				name: "payment_instruments_token",
				payload: map[string]any{
					"ap2": baseAP2,
					"payment": map[string]any{
						"instruments": []map[string]any{
							{"id": "card_4242", "handler_id": "h1", "type": "card", "token": payMandateToken},
						},
					},
				},
			},
			{
				name: "top_instruments_token",
				payload: map[string]any{
					"ap2": baseAP2,
					"instruments": []map[string]any{
						{"id": "card_4242", "handler_id": "h1", "type": "card", "token": payMandateToken},
					},
				},
			},
			{
				name: "payment_data_token",
				payload: map[string]any{
					"ap2": baseAP2,
					"payment_data": map[string]any{
						"id":         "card_4242",
						"handler_id": "h1",
						"type":       "card",
						"token":      payMandateToken,
					},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				raw := mustMarshalCompletionJSON(t, tc.payload)
				in := makeBaseInput()
				in.CompleteRequestPayload = raw
				ext, err := ap2bridge.ExtractPaymentMandateFromRequest(in, baseAP2, fx.now.Add(1*time.Minute))
				if err != nil {
					t.Fatalf("ExtractPaymentMandateFromRequest: %v", err)
				}
				if ext == nil || ext.Token != payMandateToken {
					t.Fatalf("extracted token = %+v, want %q", ext, payMandateToken)
				}
				if _, err := ap2bridge.VerifyCompletion(t.Context(), in); err != nil {
					t.Fatalf("VerifyCompletion with fallback token failed: %v", err)
				}
			})
		}
	})

	t.Run("split_payment_validation_parity", func(t *testing.T) {
		t.Parallel()
		cred1 := mustMarshalCompletionJSON(t, map[string]any{"type": "token", "token": payMandateToken})
		cred2 := mustMarshalCompletionJSON(t, map[string]any{"type": "token", "token": "tok_giftcard_opaque"})
		ap2Raw := mustMarshalCompletionJSON(t, baseAP2)

		validSplitReq := &schema.CompleteCheckoutRequest{
			Payment: &schema.PaymentBlock{
				Instruments: []schema.PaymentInstrument{
					{
						ID:         "card_4242",
						HandlerID:  "h1",
						Type:       "card",
						Credential: cred1,
						Amount:     &schema.Money{Amount: 10000, Currency: "USD"},
					},
					{
						ID:         "gift_1",
						HandlerID:  "h2",
						Type:       "wallet",
						Credential: cred2,
						Amount:     &schema.Money{Amount: 4500, Currency: "USD"},
					},
				},
			},
			Extensions: map[string]json.RawMessage{"ap2": ap2Raw},
		}
		validRaw := mustMarshalCompletionJSON(t, validSplitReq)

		inTyped := makeBaseInput()
		inTyped.CompleteRequest = validSplitReq
		if _, err := ap2bridge.VerifyCompletion(t.Context(), inTyped); err != nil {
			t.Fatalf("typed valid split failed: %v", err)
		}
		inRaw := makeBaseInput()
		inRaw.CompleteRequestPayload = validRaw
		if _, err := ap2bridge.VerifyCompletion(t.Context(), inRaw); err != nil {
			t.Fatalf("raw valid split failed: %v", err)
		}

		// Mismatched split sum: 10000 + 3000 != 14500
		badSplitReq := &schema.CompleteCheckoutRequest{
			Payment: &schema.PaymentBlock{
				Instruments: []schema.PaymentInstrument{
					{
						ID:         "card_4242",
						HandlerID:  "h1",
						Type:       "card",
						Credential: cred1,
						Amount:     &schema.Money{Amount: 10000, Currency: "USD"},
					},
					{
						ID:         "gift_1",
						HandlerID:  "h2",
						Type:       "wallet",
						Credential: cred2,
						Amount:     &schema.Money{Amount: 3000, Currency: "USD"},
					},
				},
			},
			Extensions: map[string]json.RawMessage{"ap2": ap2Raw},
		}
		badRaw := mustMarshalCompletionJSON(t, badSplitReq)

		inTypedBad := makeBaseInput()
		inTypedBad.CompleteRequest = badSplitReq
		if _, err := ap2bridge.VerifyCompletion(t.Context(), inTypedBad); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("typed bad split err = %v, want ErrPaymentBindingMismatch", err)
		}
		inRawBad := makeBaseInput()
		inRawBad.CompleteRequestPayload = badRaw
		if _, err := ap2bridge.VerifyCompletion(t.Context(), inRawBad); !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("raw bad split err = %v, want ErrPaymentBindingMismatch", err)
		}
	})

	t.Run("raw_pan_rejection_parity", func(t *testing.T) {
		t.Parallel()
		ap2Raw := mustMarshalCompletionJSON(t, baseAP2)
		panCred := mustMarshalCompletionJSON(t, map[string]any{
			"type":   "token",
			"token":  payMandateToken,
			"number": "4111111111111111",
		})
		panReq := &schema.CompleteCheckoutRequest{
			Payment: &schema.PaymentBlock{
				Instruments: []schema.PaymentInstrument{
					{
						ID:         "card_pan",
						HandlerID:  "h1",
						Type:       "card",
						Credential: panCred,
					},
				},
			},
			Extensions: map[string]json.RawMessage{"ap2": ap2Raw},
		}
		panRaw := mustMarshalCompletionJSON(t, panReq)

		inTyped := makeBaseInput()
		inTyped.CompleteRequest = panReq
		if _, err := ap2bridge.VerifyCompletion(t.Context(), inTyped); !errors.Is(err, payment.ErrRawPANDetected) {
			t.Fatalf("typed raw PAN err = %v, want ErrRawPANDetected", err)
		}
		inRaw := makeBaseInput()
		inRaw.CompleteRequestPayload = panRaw
		if _, err := ap2bridge.VerifyCompletion(t.Context(), inRaw); !errors.Is(err, payment.ErrRawPANDetected) {
			t.Fatalf("raw PAN err = %v, want ErrRawPANDetected", err)
		}
	})

	t.Run("explicit_ap2_precedence_with_malformed_raw_payload", func(t *testing.T) {
		t.Parallel()
		in := makeBaseInput()
		in.AP2 = baseAP2
		in.VerifyPaymentMandateInProcess = false
		in.CompleteRequestPayload = []byte(`{not valid json`)
		_, err := ap2bridge.VerifyCompletion(t.Context(), in)
		if !errors.Is(err, verify.ErrPaymentBindingMismatch) {
			t.Fatalf("got err %v, want ErrPaymentBindingMismatch (not ErrInvalidCheckoutJSON)", err)
		}
	})
}

func TestHandleCompleteEnvelopeRejectionReceiptsReuseResolvedBlock(t *testing.T) {
	t.Parallel()

	fx := newAutonomousBridgeFixture(t, 25000)
	chk, req := fx.buildClosedCompletion(t, "chk_rej", "jti_cc_rej", "jti_cp_rej", 14500)
	digest, err := ap2bridge.CheckoutDigest(chk.WireJSON())
	if err != nil {
		t.Fatalf("CheckoutDigest: %v", err)
	}
	reqBytes := mustMarshalCompletionJSON(t, req)

	sessionStore := transport.NewMemoryCheckoutSessionStore(64, time.Hour, func() time.Time { return fx.now })
	if err := sessionStore.UpsertAndLock(t.Context(), transport.SessionKey{
		MerchantID: fx.merchantID,
		CheckoutID: chk.ID,
	}, transport.CheckoutSessionRecord{
		Session:      fx.session,
		AP2Locked:    true,
		CheckoutHash: digest,
		TotalAmount:  14500,
		Currency:     "USD",
		LineItemSKUs: []string{"SKU-1"},
		Status:       "ready_for_complete",
		ExpiresAt:    fx.now.Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("sessionStore.UpsertAndLock: %v", err)
	}

	next := completionEnvelopeHandlerFunc(func(_ context.Context, _ *transport.OperationEnvelope) (*transport.RawCallResult, error) {
		t.Fatal("upstream handler must not be invoked when VerifyCompletion fails")
		return nil, nil
	})

	// Configure clock 2 hours in the future so the mandate is expired (post-AP2-resolution failure).
	wrapped, err := ap2bridge.WrapEnvelopeHandler(next, ap2bridge.CheckoutMiddlewareConfig{
		MerchantSigner:                fx.merchantPriv,
		MerchantKeyID:                 "merch-1",
		TenantID:                      fx.merchantID,
		ExpectedMerchantID:            fx.merchantID,
		ExpectedAudience:              fx.merchantID,
		CheckoutSessionStore:          sessionStore,
		VerifyPaymentMandateInProcess: true,
		AllowLegacyAP2PaymentMandate:  true,
		EmitRejectionReceipts:         true,
		VerifyOptions: verify.ChainVerifyOptions{
			Clock: func() time.Time { return fx.now.Add(2 * time.Hour) },
		},
		ResolveTrustAnchors: func(_ context.Context, _ transport.RequestMeta) (*vdc.JWK, *vdc.JWK, error) {
			return fx.userJWK, fx.agentJWK, nil
		},
	})
	if err != nil {
		t.Fatalf("WrapEnvelopeHandler: %v", err)
	}

	t.Run("post_ap2_resolution_failure_emits_rejection_receipt", func(t *testing.T) {
		env := &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			RawRequest: reqBytes,
			Session:    fx.session,
		}
		_, err := wrapped.HandleEnvelope(t.Context(), env)
		var rejErr *ap2bridge.RejectionError
		if !errors.As(err, &rejErr) {
			t.Fatalf("got err %T (%v), want *ap2bridge.RejectionError", err, err)
		}
		if rejErr.CheckoutReceipt == "" {
			t.Fatal("expected non-empty signed rejection CheckoutReceipt")
		}
	})

	t.Run("pre_ap2_resolution_session_lock_failure_emits_rejection_receipt", func(t *testing.T) {
		downgradedSession := &negotiate.NegotiatedSession{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}},
			},
			CapabilityMap: map[string]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {Version: schema.SpecVersion},
			},
			AP2Locked: false,
		}
		env := &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			RawRequest: reqBytes,
			Session:    downgradedSession,
		}
		_, err := wrapped.HandleEnvelope(t.Context(), env)
		if !errors.Is(err, negotiate.ErrAP2SessionLockViolation) {
			t.Fatalf("got err %T (%v), want ErrAP2SessionLockViolation", err, err)
		}
	})

	t.Run("invalid_json_failure_does_not_emit_rejection_receipt", func(t *testing.T) {
		env := &transport.OperationEnvelope{
			Operation:  transport.OpCompleteCheckout,
			ResourceID: chk.ID,
			RawRequest: []byte(`{"ap2":{},"ap2":{}}`),
			Session:    fx.session,
		}
		_, err := wrapped.HandleEnvelope(t.Context(), env)
		if err == nil {
			t.Fatal("expected error for duplicate keys")
		}
		var rejErr *ap2bridge.RejectionError
		if errors.As(err, &rejErr) {
			t.Fatalf("did not expect RejectionError for invalid JSON, got %+v", rejErr)
		}
	})
}

type completionEnvelopeHandlerFunc func(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error)

func (f completionEnvelopeHandlerFunc) HandleEnvelope(ctx context.Context, env *transport.OperationEnvelope) (*transport.RawCallResult, error) {
	return f(ctx, env)
}

func mustMarshalCompletionJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}
