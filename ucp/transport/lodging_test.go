package transport_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/negotiate"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

type stubLodgingCheckoutService struct {
	transport.CheckoutService
}

func TestBuildMerchantProfileLodgingServiceAndNegotiation(t *testing.T) {
	ctx := t.Context()

	prof, err := transport.BuildMerchantProfile(
		"https://hotel.example.com",
		schema.SpecVersion,
		transport.Handlers{Checkout: stubLodgingCheckoutService{}},
		transport.WithProfileRESTEndpoint("https://hotel.example.com/ucp"),
		transport.WithProfileMCPEndpoint("https://hotel.example.com/mcp"),
		transport.WithProfileLodgingCapabilities(true),
		transport.WithProfileLodgingRESTEndpoint("https://hotel.example.com/lodging/rest"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(lodging) error: %v", err)
	}

	bindings, err := transport.DiscoverLodgingServiceBindings(prof)
	if err != nil {
		t.Fatalf("DiscoverLodgingServiceBindings error: %v", err)
	}
	if bindings[transport.TransportREST] == nil || bindings[transport.TransportREST].Endpoint != "https://hotel.example.com/lodging/rest" {
		t.Fatalf("unexpected lodging REST binding: %+v", bindings[transport.TransportREST])
	}
	if bindings[transport.TransportMCP] == nil || bindings[transport.TransportMCP].Endpoint != "https://hotel.example.com/mcp" {
		t.Fatalf("expected lodging MCP binding to inherit default MCP endpoint, got %+v", bindings[transport.TransportMCP])
	}

	agent := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version:      schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{schema.CapabilityCheckoutID: {{Version: schema.SpecVersion}}},
		},
	}
	for k, v := range negotiate.LodgingCapabilities(schema.SpecVersion, true) {
		agent.UCP.Capabilities[k] = v
	}

	sess, err := negotiate.IntersectMultiContext(ctx, []*discovery.Profile{prof}, agent)
	if err != nil {
		t.Fatalf("IntersectMultiContext error: %v", err)
	}
	if !sess.HasLodging() || !sess.HasLodgingBooking() || !sess.HasLodgingCancellationPolicy() {
		t.Fatalf("expected negotiated lodging capabilities, got caps=%v exts=%v", sess.ActiveCapabilities, sess.ActiveExtensions)
	}

	// Negative case: insecure http lodging endpoint must fail BuildMerchantProfile.
	if _, err := transport.BuildMerchantProfile(
		"https://hotel.example.com",
		schema.SpecVersion,
		transport.Handlers{Checkout: stubLodgingCheckoutService{}},
		transport.WithProfileRESTEndpoint("https://hotel.example.com/ucp"),
		transport.WithProfileLodgingCapabilities(true),
		transport.WithProfileLodgingRESTEndpoint("http://hotel.example.com/lodging/rest"),
	); err == nil {
		t.Fatal("expected BuildMerchantProfile to reject insecure http lodging REST endpoint")
	}

	// Negative case: lodging domain validation errors map cleanly to HTTP 400.
	for _, sentinel := range []error{
		schema.ErrInvalidStayDates,
		schema.ErrInvalidOccupancy,
		schema.ErrInvalidRefundability,
		schema.ErrInvalidCancellationPenalty,
		schema.ErrInvalidPolicyURL,
		schema.ErrInvalidLodgingAmount,
	} {
		wrapped := fmt.Errorf("lodging checkout failed: %w", sentinel)
		if status := transport.HTTPStatusForError(wrapped); status != http.StatusBadRequest {
			t.Fatalf("HTTPStatusForError(%v) = %d, want %d", sentinel, status, http.StatusBadRequest)
		}
	}

	// Negative case: recoverable error scrubbing strips guest PII from lodging errors.
	rec := transport.NewRecoverableError(&schema.RecoverableError{
		Code:     "invalid_stay_dates",
		Severity: "recoverable",
		Message:  "Guest guest@example.com (555-867-5309) cannot book via https://user:pw@hotel.example.com",
	})
	if strings.Contains(rec.Message, "guest@example.com") || strings.Contains(rec.Message, "555-867-5309") || strings.Contains(rec.Message, "user:pw") {
		t.Fatalf("RecoverableError leaked PII: %q", rec.Message)
	}
}
