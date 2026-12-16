package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

type stubAskSvc struct {
	fn func(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error)
}

func (s *stubAskSvc) Ask(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
	return s.fn(ctx, req)
}

func TestBuildMerchantProfileEmitsCommonServiceAndAuthorities(t *testing.T) {
	t.Parallel()

	// 1. Shopping + Location + Ask using shared REST/MCP endpoints emits both
	// dev.ucp.shopping and dev.ucp.common passing VerifyProfileAuthoritiesWithOptions.
	prof, err := BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		Handlers{
			Checkout: &checkoutOnlySvc{},
			Location: &stubMerchantSvc{},
			Ask: &stubAskSvc{fn: func(context.Context, *schema.AskRequest) (*schema.AskResponse, error) {
				return &schema.AskResponse{Answer: "ok"}, nil
			}},
		},
		WithProfileRESTEndpoint("https://merchant.example/ucp"),
		WithProfileMCPEndpoint("https://merchant.example/mcp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}
	if err := discovery.VerifyProfileAuthorities(prof); err != nil {
		t.Fatalf("VerifyProfileAuthorities: %v", err)
	}
	if len(prof.UCP.Services[DefaultShoppingService]) != 2 {
		t.Fatalf("shopping bindings = %+v, want 2", prof.UCP.Services[DefaultShoppingService])
	}
	commonBindings := prof.UCP.Services[DefaultCommonService]
	if len(commonBindings) != 2 {
		t.Fatalf("common bindings = %+v, want 2", commonBindings)
	}
	for _, capID := range []string{
		schema.CapabilityLocationID,
		schema.CapabilityLocationSearchID,
		schema.CapabilityLocationLookupID,
		schema.CapabilityAskID,
	} {
		if len(prof.UCP.Capabilities[capID]) == 0 {
			t.Fatalf("missing capability %s in profile", capID)
		}
	}

	// 2. Separate common endpoints override shared endpoints cleanly.
	profSplit, err := BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		Handlers{
			Checkout: &checkoutOnlySvc{},
			Location: &stubMerchantSvc{},
		},
		WithProfileRESTEndpoint("https://shop.merchant.example/ucp"),
		WithProfileMCPEndpoint("https://shop.merchant.example/mcp"),
		WithProfileCommonRESTEndpoint("https://common.merchant.example/ucp"),
		WithProfileCommonMCPEndpoint("https://common.merchant.example/mcp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(split): %v", err)
	}
	commonDisc, err := DiscoverCommonServiceBindings(profSplit)
	if err != nil {
		t.Fatalf("DiscoverCommonServiceBindings: %v", err)
	}
	if commonDisc[TransportREST].Endpoint != "https://common.merchant.example/ucp" ||
		commonDisc[TransportMCP].Endpoint != "https://common.merchant.example/mcp" {
		t.Fatalf("unexpected split common bindings: %+v", commonDisc)
	}

	// 3. IdentityLinking extension alone also triggers dev.ucp.common emission.
	profID, err := BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		Handlers{Checkout: &checkoutOnlySvc{}},
		WithProfileRESTEndpoint("https://merchant.example/ucp"),
		WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.CapabilityIdentityLinkingID: {{
				Version: schema.SpecVersion,
				Spec:    "https://ucp.dev/2026-08-25/specification/identity-linking",
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(identity): %v", err)
	}
	if len(profID.UCP.Services[DefaultCommonService]) != 1 {
		t.Fatalf("expected dev.ucp.common service for identity_linking, got %+v", profID.UCP.Services)
	}

	// 4. Legacy profile omitting dev.ucp.common falls back to dev.ucp.shopping.
	legacyProf := discovery.CloneProfile(prof)
	delete(legacyProf.UCP.Services, DefaultCommonService)
	fallbackBindings, err := DiscoverCommonServiceBindings(legacyProf)
	if err != nil {
		t.Fatalf("DiscoverCommonServiceBindings(legacy fallback): %v", err)
	}
	if fallbackBindings[TransportREST].Endpoint != "https://merchant.example/ucp" {
		t.Fatalf("legacy fallback REST endpoint = %q", fallbackBindings[TransportREST].Endpoint)
	}
}

func TestGranularLocationAndAskCapabilityEnforcement(t *testing.T) {
	t.Parallel()

	locSvc := &stubMerchantSvc{}
	askSvc := &stubAskSvc{fn: func(ctx context.Context, req *schema.AskRequest) (*schema.AskResponse, error) {
		if strings.Contains(req.Query, "leak") {
			// Deliberately buggy handler attempting to return Personalized: true unauthenticated.
			return &schema.AskResponse{Answer: "secret", Personalized: true}, nil
		}
		if strings.Contains(req.Query, "mutate") {
			return &schema.AskResponse{
				Answer: "Cannot perform mutation.",
				Messages: []schema.CheckoutMessage{
					AskOperationNotPerformedMessage("cannot cancel order for buyer@example.com"),
				},
			}, nil
		}
		linked, ok := AskCanPersonalize(ctx)
		if ok {
			return &schema.AskResponse{
				Answer:       "Personalized answer for " + linked.Subject,
				Personalized: true,
			}, nil
		}
		return &schema.AskResponse{
			Answer:       "Public store hours are 08:00-20:00.",
			Personalized: false,
		}, nil
	}}

	merchantProf, err := BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		Handlers{Location: locSvc, Ask: askSvc},
		WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	// Agent declaring ONLY dev.ucp.common.location.search (not lookup or ask).
	searchOnlyAgent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityLocationSearchID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
				}},
			},
		},
	}
	// Agent declaring location.lookup + ask.
	lookupAndAskAgent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityLocationLookupID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/location",
				}},
				schema.CapabilityAskID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/ask",
				}},
			},
		},
	}

	verifier := identity.TokenVerifierFunc(func(_ context.Context, token string) (*identity.LinkedIdentity, error) {
		switch token {
		case "tok_ask_read":
			return &identity.LinkedIdentity{Subject: "usr_42", Scopes: []string{identity.ScopeAskRead}}, nil
		case "tok_no_ask":
			return &identity.LinkedIdentity{Subject: "usr_42", Scopes: []string{identity.ScopeOrderRead}}, nil
		default:
			return nil, identity.ErrInvalidToken
		}
	})

	wrapper := NewServiceWrapperFromHandlers(
		Handlers{Location: locSvc, Ask: askSvc},
		WithMerchantProfile(merchantProf),
		WithTokenVerifier(verifier),
		WithAgentProfileResolver(func(_ context.Context, profileURL string) (*discovery.Profile, error) {
			if strings.Contains(profileURL, "search-only") {
				return searchOnlyAgent, nil
			}
			return lookupAndAskAgent, nil
		}),
	)

	ctx := t.Context()
	searchMeta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://search-only.example/.well-known/ucp"`,
	}
	if _, err := wrapper.SearchLocations(ctx, searchMeta, &schema.LocationSearchRequest{}); err != nil {
		t.Fatalf("SearchLocations with location.search capability failed: %v", err)
	}
	if _, err := wrapper.LookupLocations(ctx, searchMeta, &schema.LocationLookupRequest{IDs: []string{"loc_1"}}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("LookupLocations with search-only agent err = %v, want ErrUnsupportedCapability", err)
	}
	if _, err := wrapper.Ask(ctx, searchMeta, &schema.AskRequest{Query: "hours?"}); !errors.Is(err, ErrUnsupportedCapability) {
		t.Fatalf("Ask with search-only agent err = %v, want ErrUnsupportedCapability", err)
	}

	askMeta := RequestMeta{
		Transport:          TransportREST,
		AgentProfileHeader: `profile="https://ask-agent.example/.well-known/ucp"`,
	}
	if _, err := wrapper.LookupLocations(ctx, askMeta, &schema.LocationLookupRequest{IDs: []string{"loc_1"}}); err != nil {
		t.Fatalf("LookupLocations with location.lookup capability failed: %v", err)
	}
	// Public unauthenticated ask returns Personalized: false.
	pubRes, err := wrapper.Ask(ctx, askMeta, &schema.AskRequest{Query: "store hours?"})
	if err != nil || pubRes.Value.Personalized {
		t.Fatalf("public Ask = (%+v, %v), want Personalized=false", pubRes, err)
	}
	// Handler attempting to return Personalized: true without auth MUST be blocked (fail-closed).
	if _, err := wrapper.Ask(ctx, askMeta, &schema.AskRequest{Query: "leak"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthenticated Personalized=true err = %v, want ErrForbidden", err)
	}
	// Authenticated ask WITH dev.ucp.common.ask:read returns Personalized: true.
	authMeta := askMeta
	authMeta.Headers = http.Header{"Authorization": []string{"Bearer tok_ask_read"}}
	persRes, err := wrapper.Ask(ctx, authMeta, &schema.AskRequest{Query: "my points?"})
	if err != nil || !persRes.Value.Personalized {
		t.Fatalf("personalized Ask = (%+v, %v), want Personalized=true", persRes, err)
	}
	// Authenticated ask WITHOUT dev.ucp.common.ask:read MUST fail with ErrInsufficientScope (403).
	badScopeMeta := askMeta
	badScopeMeta.Headers = http.Header{"Authorization": []string{"Bearer tok_no_ask"}}
	if _, err := wrapper.Ask(ctx, badScopeMeta, &schema.AskRequest{Query: "my points?"}); !errors.Is(err, identity.ErrInsufficientScope) {
		t.Fatalf("insufficient scope Ask err = %v, want ErrInsufficientScope", err)
	}
	// Mutation query returns operation_not_performed message with PII scrubbed.
	mutRes, err := wrapper.Ask(ctx, askMeta, &schema.AskRequest{Query: "mutate"})
	if err != nil {
		t.Fatalf("mutation Ask: %v", err)
	}
	var decoded schema.AskResponse
	if err := json.Unmarshal(mutRes.RawBody, &decoded); err != nil {
		t.Fatalf("Unmarshal AskResponse: %v", err)
	}
	if len(decoded.Messages) != 1 || decoded.Messages[0].Code != AskCodeOperationNotPerformed {
		t.Fatalf("Ask mutation messages = %+v, want operation_not_performed", decoded.Messages)
	}
	if strings.Contains(decoded.Messages[0].Message, "buyer@example.com") {
		t.Fatalf("Ask message leaked email PII: %q", decoded.Messages[0].Message)
	}
}
