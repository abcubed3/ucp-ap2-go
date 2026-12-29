package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
)

func makeProfileWithCapabilities(caps map[string][]discovery.CapabilityEntry) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:         schema.SpecVersion,
			Services:        map[string][]discovery.ServiceBinding{},
			Capabilities:    caps,
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}
}

func TestEnvelopeEngineSessionScopedExtensionValidation(t *testing.T) {
	ctx := t.Context()

	merchantProf := makeProfileWithCapabilities(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {
			{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"},
		},
		schema.DiscountExtensionID: {
			{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/discount",
				Extends: []string{schema.CapabilityCheckoutID},
			},
		},
	})
	agentWithDiscount := makeProfileWithCapabilities(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {
			{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"},
		},
		schema.DiscountExtensionID: {
			{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/discount",
				Extends: []string{schema.CapabilityCheckoutID},
			},
		},
	})
	agentWithoutDiscount := makeProfileWithCapabilities(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID: {
			{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"},
		},
	})

	validCheckoutResp := []byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[]}`)
	invalidDiscountResp := []byte(`{"id":"chk_1","status":"ready_for_complete","currency":"USD","line_items":[],"totals":[],"dev.ucp.shopping.discount":{"codes":[""]}}`)
	invalidDiscountReq := []byte(`{"currency":"USD","dev.ucp.shopping.discount":{"codes":[""]}}`)
	validDiscountReq := []byte(`{"currency":"USD","dev.ucp.shopping.discount":{"codes":["SAVE10"]}}`)

	newEngine := func(agentProf *discovery.Profile, respBody []byte) *EnvelopeEngine {
		opts := []WrapperOption{
			WithMerchantProfile(merchantProf),
			WithSpecRegistry(spec.DefaultRegistry()),
			WithWireValidationMode(WireValidationStrict),
		}
		if agentProf != nil {
			opts = append(opts, WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}))
		} else {
			opts = append(opts, WithRequireUCPAgent(false))
		}
		return NewEnvelopeEngine(rawEnvelopeFunc(func(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				StatusCode: http.StatusCreated,
				RawBody:    json.RawMessage(respBody),
			}, nil
		}), opts...)
	}

	// 1. Negotiated discount extension rejects invalid discount request.
	engActive := newEngine(agentWithDiscount, validCheckoutResp)
	_, err := engActive.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: invalidDiscountReq,
		Meta: RequestMeta{
			Transport:       TransportREST,
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		},
	})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("negotiated discount invalid request err = %v, want ErrInvalidRequest", err)
	}

	// 2. Negotiated discount extension accepts valid discount request.
	if _, err := engActive.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: validDiscountReq,
		Meta: RequestMeta{
			Transport:       TransportREST,
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		},
	}); err != nil {
		t.Fatalf("negotiated discount valid request unexpected error: %v", err)
	}

	// 3. Negotiated discount extension rejects invalid discount response.
	engActiveBadResp := newEngine(agentWithDiscount, invalidDiscountResp)
	_, err = engActiveBadResp.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: validDiscountReq,
		Meta: RequestMeta{
			Transport:       TransportREST,
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		},
	})
	if !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("negotiated discount invalid response err = %v, want ErrInvalidResponse", err)
	}

	// 4. Without discount negotiated in session, the discount extension schema is not composed.
	engInactive := newEngine(agentWithoutDiscount, invalidDiscountResp)
	if _, err := engInactive.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: invalidDiscountReq,
		Meta: RequestMeta{
			Transport:       TransportREST,
			AgentProfileURL: "https://agent.example/.well-known/ucp",
		},
	}); err != nil {
		t.Fatalf("un-negotiated discount extension should not enforce discount schema, got: %v", err)
	}

	// 5. When env.Session == nil (no agent profile), falls back to base ValidateOperationRequest/Response.
	engNoSession := newEngine(nil, validCheckoutResp)
	if _, err := engNoSession.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: []byte(`{"currency":"USD"}`),
		Meta:       RequestMeta{Transport: TransportREST},
	}); err != nil {
		t.Fatalf("no-session valid request failed: %v", err)
	}
	if _, err := engNoSession.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: []byte(`{"currency":"us"}`),
		Meta:       RequestMeta{Transport: TransportREST},
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no-session invalid currency err = %v, want ErrInvalidRequest", err)
	}
}

func TestEnvelopeEngineActionsContinueURLValidationAndPreservation(t *testing.T) {
	ctx := t.Context()

	merchantProf := makeProfileWithCapabilities(map[string][]discovery.CapabilityEntry{
		schema.CapabilityCheckoutID:             {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
		schema.PaymentAuthenticationExtensionID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/payment-authentication", Extends: []string{schema.CapabilityCheckoutID}}},
		schema.CapabilityCartID:                 {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/cart"}},
		schema.CapabilityCatalogID:              {{Version: schema.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/catalog"}},
	})

	newEngine := func(respBody string) *EnvelopeEngine {
		return NewEnvelopeEngine(rawEnvelopeFunc(func(_ context.Context, _ *OperationEnvelope) (*RawCallResult, error) {
			return &RawCallResult{
				StatusCode: http.StatusOK,
				RawBody:    json.RawMessage(respBody),
			}, nil
		}),
			WithMerchantProfile(merchantProf),
			WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return merchantProf, nil
			}),
			WithSpecRegistry(spec.DefaultRegistry()),
			WithWireValidationMode(WireValidationStrict),
		)
	}

	meta := RequestMeta{
		Transport:       TransportREST,
		AgentProfileURL: "https://agent.example/.well-known/ucp",
	}

	// 1. Unsafe http:// and userinfo continue_url inside actions[] must be rejected.
	unsafeCases := []struct {
		name        string
		op          string
		rawReq      string
		continueURL string
		bodyFmt     string
	}{
		{
			name:        "checkout_http_action_url",
			op:          OpCreateCheckout,
			rawReq:      `{"currency":"USD"}`,
			continueURL: "http://merchant.example/3ds",
			bodyFmt:     `{"id":"chk_1","status":"requires_escalation","currency":"USD","line_items":[],"totals":[],"actions":{"dev.ucp.common.payment.three_ds_challenge":[{"id":"act_1","config":{"payment_instrument_id":"pm_1","url":%q}}]}}`,
		},
		{
			name:        "checkout_userinfo_action_url",
			op:          OpCreateCheckout,
			rawReq:      `{"currency":"USD"}`,
			continueURL: "https://user:pass@merchant.example/3ds",
			bodyFmt:     `{"id":"chk_1","status":"requires_escalation","currency":"USD","line_items":[],"totals":[],"actions":{"dev.ucp.common.payment.three_ds_challenge":[{"id":"act_1","config":{"payment_instrument_id":"pm_1","url":%q}}]}}`,
		},
		{
			name:        "cart_http_action_url",
			op:          OpCreateCart,
			rawReq:      `{"currency":"USD","line_items":[{"item":{"id":"sku_1"},"quantity":1}]}`,
			continueURL: "http://merchant.example/verify",
			bodyFmt:     `{"id":"cart_1","status":"active","currency":"USD","line_items":[],"totals":[],"actions":[{"id":"act_1","type":"dev.ucp.shopping.cart.verify_age","continue_url":%q}]}`,
		},
		{
			name:        "catalog_search_item_userinfo_action_url",
			op:          OpSearchCatalog,
			rawReq:      `{}`,
			continueURL: "https://secret:tok@merchant.example/custom",
			bodyFmt:     `{"items":[{"id":"sku_1","title":"Espresso","price":{"amount":1850,"currency":"USD"},"actions":[{"id":"act_1","type":"com.vendor.configure","continue_url":%q}]}],"total":1}`,
		},
	}
	for _, tc := range unsafeCases {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(tc.bodyFmt, "%q", `"`+tc.continueURL+`"`, 1)
			eng := newEngine(body)
			_, err := eng.HandleEnvelope(ctx, &OperationEnvelope{
				Operation:  tc.op,
				RawRequest: json.RawMessage(tc.rawReq),
				Meta:       meta,
			})
			if !errors.Is(err, ErrInvalidContinueURL) {
				t.Fatalf("%s: HandleEnvelope err = %v, want ErrInvalidContinueURL", tc.name, err)
			}
		})
	}

	// 2. Valid https:// actions URLs pass, type-keyed actions map raw bytes are preserved untouched
	// during splicing (ucp injection + message PII scrubbing), and messages[].path is preserved.
	const rawActionsLiteral = `{"dev.ucp.common.payment.three_ds_challenge":[{"id":"act_3ds","config":{"payment_instrument_id":"pm_1","url":"https://merchant.example/3ds/act_3ds"},"com.vendor.extra":true}]}`
	respWithPIIAndActions := `{"id":"chk_1","status":"requires_escalation","currency":"USD","line_items":[],"totals":[],"messages":[{"type":"info","code":"challenge","presentation":"disclosure","message":"Verify buyer@example.com from 203.0.113.42","path":"$.line_items[0].item.price"}],"actions":` + rawActionsLiteral + `}`
	engValid := newEngine(respWithPIIAndActions)
	res, err := engValid.HandleEnvelope(ctx, &OperationEnvelope{
		Operation:  OpCreateCheckout,
		RawRequest: json.RawMessage(`{"currency":"USD"}`),
		Meta:       meta,
	})
	if err != nil {
		t.Fatalf("HandleEnvelope valid actions unexpected error: %v", err)
	}
	if !bytes.Contains(res.RawBody, []byte(rawActionsLiteral)) {
		t.Fatalf("actions[] was modified during splicing:\ngot:  %s\nwant substring: %s", res.RawBody, rawActionsLiteral)
	}
	var chk schema.Checkout
	if err := json.Unmarshal(res.RawBody, &chk); err != nil {
		t.Fatalf("Unmarshal checkout: %v", err)
	}
	if len(chk.Messages) != 1 {
		t.Fatalf("len(messages) = %d, want 1", len(chk.Messages))
	}
	if chk.Messages[0].Path != "$.line_items[0].item.price" {
		t.Fatalf("messages[0].path was altered: got %q", chk.Messages[0].Path)
	}
	if strings.Contains(chk.Messages[0].Message, "buyer@example.com") || strings.Contains(chk.Messages[0].Message, "203.0.113.42") {
		t.Fatalf("messages[0].message leaked PII/IP: %q", chk.Messages[0].Message)
	}

	// 3. SanitizeRecoverableError redacts IPv4/IPv6 buyer IPs while leaving Path intact.
	rec := SanitizeRecoverableError(&schema.RecoverableError{
		Code:     "risk_check",
		Severity: "recoverable",
		Message:  "Blocked buyer IP 203.0.113.99 and IPv6 2001:db8::42 for $.line_items[0]",
		Path:     "$['buyer']['email']",
	})
	if rec.Path != "$['buyer']['email']" {
		t.Fatalf("SanitizeRecoverableError altered Path: got %q", rec.Path)
	}
	if strings.Contains(rec.Message, "203.0.113.99") || strings.Contains(rec.Message, "2001:db8::42") {
		t.Fatalf("SanitizeRecoverableError leaked buyer IP: %q", rec.Message)
	}
}

func TestExtractLineItemSKUsNestedItemID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{
			name: "nested_item_id",
			raw:  `[{"id":"li_1","item":{"id":"sku_espresso","title":"Espresso","price":1850},"quantity":2}]`,
			want: []string{"sku_espresso"},
		},
		{
			name: "nested_item_id_prioritized_over_item_sku",
			raw:  `[{"id":"li_1","item":{"id":"sku_espresso","sku":"COF-ESP-001","title":"Espresso","price":1850},"quantity":1}]`,
			want: []string{"sku_espresso"},
		},
		{
			name: "nested_item_sku_fallback",
			raw:  `[{"id":"li_1","item":{"sku":"COF-ESP-001","title":"Espresso","price":1850},"quantity":1}]`,
			want: []string{"COF-ESP-001"},
		},
		{
			name: "legacy_flat_item_id_fallback",
			raw:  `[{"id":"li_1","item_id":"sku_legacy","quantity":1}]`,
			want: []string{"sku_legacy"},
		},
		{
			name: "conflict_between_nested_item_id_and_flat_sku_fails_closed",
			raw:  `[{"id":"li_1","sku":"sku_allowed","item":{"id":"sku_forbidden"},"quantity":1}]`,
			want: nil,
		},
		{
			name: "empty_nested_item_id_fails_closed",
			raw:  `[{"id":"li_1","item":{"id":""},"quantity":1}]`,
			want: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractLineItemSKUs(json.RawMessage(tc.raw))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("extractLineItemSKUs(%s) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}
