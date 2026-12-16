package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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
		RawRequest: []byte(`{}`),
		Meta:       RequestMeta{Transport: TransportREST},
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no-session missing currency err = %v, want ErrInvalidRequest", err)
	}
}
