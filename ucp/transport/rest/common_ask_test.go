package rest_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestRESTBatchLocationLookupAndAsk(t *testing.T) {
	t.Parallel()

	merchant := ucpcheck.NewMerchant("https://merchant.example", nil)
	handlers := transport.Handlers{
		Location: merchant,
		Ask:      merchant,
	}

	merchantProf, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		schema.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint("https://shop.merchant.example/ucp"),
		transport.WithProfileCommonRESTEndpoint("https://common.merchant.example/ucp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile: %v", err)
	}

	verifier := identity.TokenVerifierFunc(func(_ context.Context, tok string) (*identity.LinkedIdentity, error) {
		switch tok {
		case "tok_ask_ok":
			return &identity.LinkedIdentity{Subject: "usr_rest_1", Scopes: []string{identity.ScopeAskRead}}, nil
		case "tok_ask_denied":
			return &identity.LinkedIdentity{Subject: "usr_rest_1", Scopes: []string{identity.ScopeCheckoutManage}}, nil
		default:
			return nil, identity.ErrInvalidToken
		}
	})

	handler := rest.NewHandlerFromHandlers(
		handlers,
		rest.WithBasePath("/ucp"),
		rest.WithTokenVerifier(verifier),
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(merchantProf),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return merchantProf, nil
			}),
		),
	)
	srv := httptest.NewTestServer(t, handler)

	// NewCommonClientFromProfile resolves dev.ucp.common endpoint (not dev.ucp.shopping).
	client, err := rest.NewCommonClientFromProfile(
		merchantProf,
		rest.WithHTTPClient(srv.Client()),
		rest.WithAgentProfileURL("https://agent.example/.well-known/ucp"),
	)
	if err != nil {
		t.Fatalf("NewCommonClientFromProfile: %v", err)
	}

	ctx := t.Context()

	// 1. Batch POST /locations/lookup with spatial distance + unmatched IDs.
	lookupResp, err := client.LookupLocations(ctx, &schema.LocationLookupRequest{
		IDs: []string{"loc_nyc", "loc_sf", "loc_unknown"},
		Spatial: &schema.SpatialRelation{
			Type:              "distance",
			GeoPoint:          &schema.GeoPoint{Latitude: 40.7233, Longitude: -74.0005},
			MaxDistanceMeters: 50000,
		},
	})
	if err != nil {
		t.Fatalf("LookupLocations: %v", err)
	}
	if len(lookupResp.Locations) != 1 || lookupResp.Locations[0].ID != "loc_nyc" {
		t.Fatalf("Locations = %+v, want only loc_nyc within 50km", lookupResp.Locations)
	}
	if lookupResp.Locations[0].OperatingHours == nil || lookupResp.Locations[0].OperatingHours.Timezone != "America/New_York" {
		t.Fatalf("missing structured OperatingHours: %+v", lookupResp.Locations[0].OperatingHours)
	}
	if len(lookupResp.UnmatchedIDs) != 2 {
		t.Fatalf("UnmatchedIDs = %v, want [loc_sf loc_unknown]", lookupResp.UnmatchedIDs)
	}
	if len(lookupResp.Inputs) != 3 || !lookupResp.Inputs[0].Matched || lookupResp.Inputs[1].Matched {
		t.Fatalf("Inputs correlation = %+v", lookupResp.Inputs)
	}

	// 2. Public POST /ask returns non-personalized answer (Personalized=false).
	pubAsk, err := client.Ask(ctx, &schema.AskRequest{
		Query:   "What are the store hours?",
		Context: &schema.AskContext{LocationID: "loc_nyc"},
	})
	if err != nil {
		t.Fatalf("Ask(public): %v", err)
	}
	if pubAsk.Personalized || pubAsk.Answer == "" || len(pubAsk.Citations) == 0 {
		t.Fatalf("Ask(public) = %+v", pubAsk)
	}

	// 3. Mutation prompt via POST /ask returns operation_not_performed message.
	mutAsk, err := client.Ask(ctx, &schema.AskRequest{
		Query: "Please cancel my order ord_123 right now",
	})
	if err != nil {
		t.Fatalf("Ask(mutation): %v", err)
	}
	if len(mutAsk.Messages) == 0 || mutAsk.Messages[0].Code != transport.AskCodeOperationNotPerformed {
		t.Fatalf("Ask(mutation) messages = %+v, want operation_not_performed", mutAsk.Messages)
	}

	// 4. Authenticated POST /ask WITH dev.ucp.common.ask:read returns Personalized=true.
	persAsk, err := client.Ask(identity.WithBearerToken(ctx, "tok_ask_ok"), &schema.AskRequest{
		Query: "How many loyalty points do I have in my account?",
	})
	if err != nil {
		t.Fatalf("Ask(personalized): %v", err)
	}
	if !persAsk.Personalized {
		t.Fatalf("Ask(personalized) = %+v, want Personalized=true", persAsk)
	}

	// 5. Authenticated POST /ask WITHOUT dev.ucp.common.ask:read returns 403 Forbidden.
	_, err = client.Ask(identity.WithBearerToken(ctx, "tok_ask_denied"), &schema.AskRequest{
		Query: "How many loyalty points do I have?",
	})
	var stErr *transport.StatusError
	if !errors.As(err, &stErr) || stErr.StatusCode != http.StatusForbidden {
		t.Fatalf("Ask(insufficient scope) err = %v, want 403 StatusError", err)
	}

	// 6. Legacy profile fallback when dev.ucp.common is omitted.
	legacyProf := discovery.CloneProfile(merchantProf)
	delete(legacyProf.UCP.Services, transport.DefaultCommonService)
	legacyClient, err := rest.NewCommonClientFromProfile(legacyProf, rest.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewCommonClientFromProfile(legacy): %v", err)
	}
	if legacyClient == nil {
		t.Fatal("expected non-nil legacy fallback client")
	}
}
