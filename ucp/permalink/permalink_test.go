package permalink_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/permalink"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

func testProfileWithEndpoint(t *testing.T, endpoint string) *discovery.Profile {
	t.Helper()
	rawCfg, err := json.Marshal(permalink.Config{Endpoint: endpoint})
	if err != nil {
		t.Fatalf("Marshal config: %v", err)
	}
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				permalink.CapabilityPermalinkID: {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/2026-08-25/specification/permalink",
					Config:  rawCfg,
				}},
			},
		},
	}
}

func TestBuildURLAndParseRequestRoundTrip(t *testing.T) {
	t.Parallel()

	entry, err := permalink.CapabilityEntry(schema.SpecVersion, "https://shop.merchant.example/handoff/cart")
	if err != nil {
		t.Fatalf("CapabilityEntry: %v", err)
	}
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				permalink.CapabilityPermalinkID: {entry},
			},
		},
	}

	intent := permalink.PermalinkIntent{
		Items: []schema.LineItemInput{
			{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 2},
			{Item: schema.ItemRefInput{ID: "sku:bundle:01"}, Quantity: 1},
		},
		DiscountCodes: []string{"SAVE10", "FREESHIP"},
		LocationID:    "loc_nyc",
		UTM: map[string]string{
			"utm_source": "shopping_agent",
			"campaign":   "fall_coffee",
			"utm_medium": "assistant",
		},
		ContinueURL: "https://shop.merchant.example/checkout/resume?step=shipping",
	}

	built1, err := permalink.BuildURL(prof, intent)
	if err != nil {
		t.Fatalf("BuildURL: %v", err)
	}
	built2, err := permalink.BuildURL(prof, intent)
	if err != nil {
		t.Fatalf("BuildURL(second): %v", err)
	}
	if built1 != built2 {
		t.Fatalf("BuildURL not deterministic:\n1: %s\n2: %s", built1, built2)
	}

	req := httptest.NewRequest(http.MethodGet, built1, nil)
	parsed, err := permalink.ParseRequest(req)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if len(parsed.Items) != 2 {
		t.Fatalf("Items len = %d, want 2", len(parsed.Items))
	}
	if parsed.Items[0].Item.ID != "sku_espresso" || parsed.Items[0].Quantity != 2 {
		t.Fatalf("Items[0] = %+v, want sku_espresso x2", parsed.Items[0])
	}
	if parsed.Items[1].Item.ID != "sku:bundle:01" || parsed.Items[1].Quantity != 1 {
		t.Fatalf("Items[1] = %+v, want sku:bundle:01 x1", parsed.Items[1])
	}
	if len(parsed.DiscountCodes) != 2 || parsed.DiscountCodes[0] != "SAVE10" || parsed.DiscountCodes[1] != "FREESHIP" {
		t.Fatalf("DiscountCodes = %v", parsed.DiscountCodes)
	}
	if parsed.LocationID != "loc_nyc" {
		t.Fatalf("LocationID = %q, want loc_nyc", parsed.LocationID)
	}
	if parsed.UTM["utm_source"] != "shopping_agent" || parsed.UTM["utm_campaign"] != "fall_coffee" || parsed.UTM["utm_medium"] != "assistant" {
		t.Fatalf("UTM = %v", parsed.UTM)
	}
	if parsed.ContinueURL != intent.ContinueURL {
		t.Fatalf("ContinueURL = %q, want %q", parsed.ContinueURL, intent.ContinueURL)
	}
}

func TestBuildURLSecurityValidation(t *testing.T) {
	t.Parallel()

	badEndpoints := []struct {
		name     string
		endpoint string
		wantErr  error
	}{
		{"http_public", "http://shop.merchant.example/cart", discovery.ErrInsecureScheme},
		{"userinfo", "https://user:pass@shop.merchant.example/cart", discovery.ErrUserinfoDisallowed},
		{"ssrf_metadata_ip", "https://169.254.169.254/latest/meta-data", discovery.ErrSSRFBlocked},
		{"ssrf_rfc1918", "https://10.0.0.5/cart", discovery.ErrSSRFBlocked},
		{"ssrf_loopback_ip", "https://127.0.0.1/cart", discovery.ErrSSRFBlocked},
		{"ssrf_localhost", "https://localhost/cart", discovery.ErrSSRFBlocked},
		{"fragment", "https://shop.merchant.example/cart#frag", discovery.ErrQueryOrFragmentDisallowed},
		{"javascript_scheme", "javascript:alert(1)", discovery.ErrInsecureScheme},
	}

	for _, tc := range badEndpoints {
		t.Run(tc.name, func(t *testing.T) {
			prof := testProfileWithEndpoint(t, tc.endpoint)
			_, err := permalink.BuildURL(prof, permalink.PermalinkIntent{})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("BuildURL(%q) err = %v, want %v", tc.endpoint, err, tc.wantErr)
			}
		})
	}

	// Missing capability on profile.
	if _, err := permalink.BuildURL(&discovery.Profile{}, permalink.PermalinkIntent{}); !errors.Is(err, permalink.ErrCapabilityNotDeclared) {
		t.Fatalf("BuildURL(missing cap) err = %v, want ErrCapabilityNotDeclared", err)
	}

	// Loopback HTTP works only when explicitly opted in.
	loopProf := testProfileWithEndpoint(t, "http://127.0.0.1:8080/cart")
	if _, err := permalink.BuildURL(loopProf, permalink.PermalinkIntent{}); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("BuildURL(http loopback without opt) err = %v", err)
	}
	if got, err := permalink.BuildURLWithOptions(loopProf, permalink.PermalinkIntent{LocationID: "loc_1"}, permalink.WithAllowInsecureLoopback(true)); err != nil || !strings.HasPrefix(got, "http://127.0.0.1:8080/cart?") {
		t.Fatalf("BuildURLWithOptions(loopback) = (%q, %v)", got, err)
	}

	// Invalid continue_url rejected.
	goodProf := testProfileWithEndpoint(t, "https://shop.merchant.example/cart")
	if _, err := permalink.BuildURL(goodProf, permalink.PermalinkIntent{ContinueURL: "https://user:pass@shop.merchant.example/x"}); !errors.Is(err, discovery.ErrUserinfoDisallowed) {
		t.Fatalf("BuildURL(userinfo continue_url) err = %v", err)
	}
}

func TestNewRedirectHandlerMethodAndOriginSecurity(t *testing.T) {
	t.Parallel()

	resolverCalled := 0
	handler := permalink.NewRedirectHandler(
		func(_ context.Context, intent *permalink.PermalinkIntent) (string, error) {
			resolverCalled++
			q := url.Values{}
			if len(intent.Items) > 0 {
				q.Set("sku", intent.Items[0].Item.ID)
			}
			return "https://shop.merchant.example/storefront/cart?" + q.Encode(), nil
		},
		permalink.WithAllowedRedirectOrigins("https://shop.merchant.example"),
		permalink.WithRedirectStatus(http.StatusSeeOther),
	)

	// 1. Mutating HTTP methods MUST be rejected with 405 without calling resolver.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "https://shop.merchant.example/permalink?item=sku_1:1", nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("%s Allow = %q, want GET, HEAD", method, allow)
		}
	}
	if resolverCalled != 0 {
		t.Fatalf("resolver was called %d times on disallowed methods, want 0", resolverCalled)
	}

	// 2. GET succeeds with 303 redirect, Location header, and non-JSON response.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://shop.merchant.example/permalink?item=sku_espresso:2&redirect_url=https://evil.example/steal", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET status = %d, want 303 (body=%s)", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "https://shop.merchant.example/storefront/cart?sku=sku_espresso" {
		t.Fatalf("Location = %q", loc)
	}
	if strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("permalink handler must not return JSON Content-Type, got %q", rec.Header().Get("Content-Type"))
	}

	// 3. HEAD returns redirect headers with empty body.
	headRec := httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "https://shop.merchant.example/permalink?item=sku_espresso:1", nil)
	handler.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusSeeOther || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD = (status=%d, bodyLen=%d), want (303, 0)", headRec.Code, headRec.Body.Len())
	}

	// 4. Open-redirect / SSRF / userinfo targets returned by a resolver MUST be blocked.
	badTargets := []struct {
		name       string
		target     string
		wantStatus int
	}{
		{"unallowlisted_origin", "https://evil.example/phish", http.StatusForbidden},
		{"userinfo_in_target", "https://user:pass@shop.merchant.example/cart", http.StatusBadRequest},
		{"ssrf_metadata", "https://169.254.169.254/latest/meta-data", http.StatusBadRequest},
		{"http_downgrade", "http://shop.merchant.example/cart", http.StatusBadRequest},
		{"javascript", "javascript:alert(1)", http.StatusBadRequest},
	}
	for _, tc := range badTargets {
		t.Run(tc.name, func(t *testing.T) {
			h := permalink.NewRedirectHandler(
				func(context.Context, *permalink.PermalinkIntent) (string, error) {
					return tc.target, nil
				},
				permalink.WithAllowedRedirectOrigins("https://shop.merchant.example"),
			)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "https://shop.merchant.example/permalink?item=sku_1:1", nil)
			h.ServeHTTP(w, r)
			if w.Code != tc.wantStatus {
				t.Fatalf("target %q status = %d, want %d (body=%s)", tc.target, w.Code, tc.wantStatus, w.Body.String())
			}
			if loc := w.Header().Get("Location"); loc != "" {
				t.Fatalf("blocked target %q leaked Location header %q", tc.target, loc)
			}
		})
	}

	// 5. Fail-closed when WithAllowedRedirectOrigins is omitted.
	unconfigured := permalink.NewRedirectHandler(func(context.Context, *permalink.PermalinkIntent) (string, error) {
		return "https://shop.merchant.example/cart", nil
	})
	wFailClosed := httptest.NewRecorder()
	unconfigured.ServeHTTP(wFailClosed, httptest.NewRequest(http.MethodGet, "https://shop.merchant.example/permalink", nil))
	if wFailClosed.Code != http.StatusForbidden || wFailClosed.Header().Get("Location") != "" {
		t.Fatalf("unconfigured allowlist = (status=%d, loc=%q), want 403 + empty Location", wFailClosed.Code, wFailClosed.Header().Get("Location"))
	}

	// 6. Resolver returning ErrNotFound maps cleanly to 404.
	notFoundHandler := permalink.NewRedirectHandler(
		func(context.Context, *permalink.PermalinkIntent) (string, error) {
			return "", transport.ErrNotFound
		},
		permalink.WithAllowedRedirectOrigins("https://shop.merchant.example"),
	)
	wNF := httptest.NewRecorder()
	notFoundHandler.ServeHTTP(wNF, httptest.NewRequest(http.MethodGet, "https://shop.merchant.example/permalink?item=missing:1", nil))
	if wNF.Code != http.StatusNotFound {
		t.Fatalf("ErrNotFound status = %d, want 404", wNF.Code)
	}
}
