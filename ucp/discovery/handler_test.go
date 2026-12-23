package discovery_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
)

func testMerchantProfile(version, endpoint string) *discovery.Profile {
	return &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: version,
			Services: map[string][]discovery.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   version,
					Spec:      "https://ucp.dev/" + version + "/specification/overview",
					Transport: "rest",
					Endpoint:  endpoint,
				}},
			},
			Capabilities: map[string][]discovery.CapabilityEntry{
				"dev.ucp.shopping.checkout": {{
					Version: version,
					Spec:    "https://ucp.dev/" + version + "/specification/checkout",
					Schema:  "https://ucp.dev/" + version + "/schemas/checkout.schema.json",
				}},
			},
			PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
		},
	}
}

func TestNewHandlerStaticGETHEAD405AndETag(t *testing.T) {
	prof := testMerchantProfile("2026-08-25", "https://merchant.example/ucp")
	h, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile: prof,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. GET returns 200, JSON body, strong SHA-256 ETag, default Cache-Control, nosniff.
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", getRec.Code)
	}
	if ct := getRec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if nosniff := getRec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	if cc := getRec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("Cache-Control = %q, want %q", cc, "public, max-age=300")
	}
	etag := getRec.Header().Get("ETag")
	if len(etag) != 34 || !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) {
		t.Fatalf("ETag = %q, want 32-hex-char quoted strong ETag", etag)
	}
	var decoded discovery.Profile
	if err := json.Unmarshal(getRec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal response body: %v", err)
	}
	if decoded.UCP.Version != "2026-08-25" {
		t.Fatalf("decoded version = %q, want 2026-08-25", decoded.UCP.Version)
	}

	// 2. HEAD returns 200 with headers and empty body.
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "https://merchant.example"+discovery.WellKnownPath, nil))
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", headRec.Code)
	}
	if headRec.Body.Len() != 0 {
		t.Fatalf("HEAD body len = %d, want 0", headRec.Body.Len())
	}
	if headRec.Header().Get("ETag") != etag {
		t.Fatalf("HEAD ETag = %q, want %q", headRec.Header().Get("ETag"), etag)
	}
	if headRec.Header().Get("Content-Length") == "" {
		t.Fatal("HEAD missing Content-Length header")
	}

	// 3. Non-GET/HEAD returns 405 with Allow: GET, HEAD.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "https://merchant.example"+discovery.WellKnownPath, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("%s Allow = %q, want %q", method, allow, "GET, HEAD")
		}
	}

	// 4. If-None-Match variations (exact, weak W/, comma-separated, wildcard, mismatch).
	matchCases := []string{
		etag,
		"W/" + etag,
		`"other-tag", ` + etag,
		`"other-tag", W/` + etag + `, "third"`,
		"*",
	}
	for _, inm := range matchCases {
		req := httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil)
		req.Header.Set("If-None-Match", inm)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified {
			t.Fatalf("If-None-Match=%q status = %d, want 304", inm, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("If-None-Match=%q body len = %d, want 0", inm, rec.Body.Len())
		}
		if rec.Header().Get("ETag") != etag {
			t.Fatalf("If-None-Match=%q ETag = %q, want %q", inm, rec.Header().Get("ETag"), etag)
		}
	}

	mismatchReq := httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil)
	mismatchReq.Header.Set("If-None-Match", `"00000000000000000000000000000000"`)
	mismatchRec := httptest.NewRecorder()
	h.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusOK {
		t.Fatalf("mismatched If-None-Match status = %d, want 200", mismatchRec.Code)
	}
}

func TestNewHandlerVersionSelectionAndStrictMode(t *testing.T) {
	profNew := testMerchantProfile("2026-08-25", "https://merchant.example/ucp")
	profOld := testMerchantProfile("2026-01-11", "https://merchant.example/v1/ucp")

	// Fallback mode (default).
	h, err := discovery.NewHandler(discovery.HandlerConfig{
		Profiles: []*discovery.Profile{profNew, profOld},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	getVersion := func(handler http.Handler, query string) (int, string, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath+query, nil))
		var p discovery.Profile
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatalf("unmarshal(%q): %v", query, err)
			}
		}
		return rec.Code, p.UCP.Version, rec.Header().Get("ETag")
	}

	codeDefault, verDefault, etagDefault := getVersion(h, "")
	if codeDefault != http.StatusOK || verDefault != "2026-08-25" {
		t.Fatalf("default GET = (%d, %q), want (200, 2026-08-25)", codeDefault, verDefault)
	}

	codeOld, verOld, etagOld := getVersion(h, "?version=2026-01-11")
	if codeOld != http.StatusOK || verOld != "2026-01-11" {
		t.Fatalf("?version=2026-01-11 = (%d, %q), want (200, 2026-01-11)", codeOld, verOld)
	}
	if etagOld == "" || etagOld == etagDefault {
		t.Fatalf("expected distinct ETags for different versions: default=%q old=%q", etagDefault, etagOld)
	}

	// Unmatched version falls back to primary profile when StrictVersion is false.
	codeFallback, verFallback, etagFallback := getVersion(h, "?version=1999-01-01")
	if codeFallback != http.StatusOK || verFallback != "2026-08-25" || etagFallback != etagDefault {
		t.Fatalf("fallback GET = (%d, %q, %q), want (200, 2026-08-25, %q)", codeFallback, verFallback, etagFallback, etagDefault)
	}

	// StrictVersion returns 404 on unmatched ?version=.
	strictH, err := discovery.NewHandler(discovery.HandlerConfig{
		Profiles:      []*discovery.Profile{profNew, profOld},
		StrictVersion: true,
	})
	if err != nil {
		t.Fatalf("NewHandler(strict): %v", err)
	}
	codeStrict, _, _ := getVersion(strictH, "?version=1999-01-01")
	if codeStrict != http.StatusNotFound {
		t.Fatalf("strict unmatched status = %d, want 404", codeStrict)
	}
	codeStrictMatch, verStrictMatch, _ := getVersion(strictH, "?version=2026-01-11")
	if codeStrictMatch != http.StatusOK || verStrictMatch != "2026-01-11" {
		t.Fatalf("strict matched = (%d, %q), want (200, 2026-01-11)", codeStrictMatch, verStrictMatch)
	}
}

func TestNewHandlerCacheControlOverrides(t *testing.T) {
	prof := testMerchantProfile("2026-08-25", "https://merchant.example/ucp")

	cases := []struct {
		name   string
		maxAge time.Duration
		want   string
	}{
		{name: "default", maxAge: 0, want: "public, max-age=300"},
		{name: "custom_60s", maxAge: time.Minute, want: "public, max-age=60"},
		{name: "custom_1h", maxAge: time.Hour, want: "public, max-age=3600"},
		{name: "subsecond_clamped", maxAge: 500 * time.Millisecond, want: "public, max-age=1"},
		{name: "negative_no_store", maxAge: -1 * time.Second, want: "no-store"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := discovery.NewHandler(discovery.HandlerConfig{
				Profile:     prof,
				CacheMaxAge: tc.maxAge,
			})
			if err != nil {
				t.Fatalf("NewHandler: %v", err)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
			if got := rec.Header().Get("Cache-Control"); got != tc.want {
				t.Fatalf("Cache-Control = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNewHandlerValidationErrorsAndLoopback(t *testing.T) {
	if _, err := discovery.NewHandler(discovery.HandlerConfig{}); err == nil {
		t.Fatal("expected error when no profile or ProfileProvider is configured")
	}

	// Empty version fails Profile.Validate().
	if _, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile: &discovery.Profile{},
	}); err == nil {
		t.Fatal("expected error for profile with empty version")
	}

	// Plain HTTP loopback rejected unless AllowInsecureLoopback is true.
	loopbackProf := testMerchantProfile("2026-08-25", "http://127.0.0.1:8080/ucp")
	if _, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile: loopbackProf,
	}); err == nil {
		t.Fatal("expected error for HTTP loopback endpoint without AllowInsecureLoopback")
	}
	h, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               loopbackProf,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewHandler(AllowInsecureLoopback=true): %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+discovery.WellKnownPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback GET status = %d, want 200", rec.Code)
	}
}

func TestNewHandlerDynamicProviderRotationAndErrors(t *testing.T) {
	var mode atomic.Int32
	prof1 := testMerchantProfile("2026-08-25", "https://merchant.example/ucp")
	prof1.Keys = []discovery.SigningKey{{Kty: "EC", Crv: "P-256", Kid: "k1", Use: "sig"}}

	prof2 := testMerchantProfile("2026-08-25", "https://merchant.example/ucp")
	prof2.Keys = []discovery.SigningKey{{Kty: "EC", Crv: "P-256", Kid: "k2", Use: "sig"}}

	invalidProf := testMerchantProfile("2026-08-25", "http://127.0.0.1:8080/ucp")

	h, err := discovery.NewHandler(discovery.HandlerConfig{
		StrictVersion: true,
		ProfileProvider: func(_ *http.Request) ([]*discovery.Profile, error) {
			switch mode.Load() {
			case 0:
				return []*discovery.Profile{prof1}, nil
			case 1:
				return []*discovery.Profile{prof2}, nil
			case 2:
				return nil, errors.New("backend unavailable")
			case 3:
				return nil, nil
			default:
				return []*discovery.Profile{invalidProf}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewHandler(dynamic): %v", err)
	}

	// Initial key k1.
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("k1 status = %d, want 200", rec1.Code)
	}
	etag1 := rec1.Header().Get("ETag")

	// Rotated key k2 yields a different ETag and invalidates old If-None-Match.
	mode.Store(1)
	req2 := httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil)
	req2.Header.Set("If-None-Match", etag1)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("rotated k2 status = %d, want 200", rec2.Code)
	}
	if rec2.Header().Get("ETag") == etag1 {
		t.Fatalf("expected rotated profile ETag to differ from %q", etag1)
	}

	// StrictVersion 404 on dynamic provider.
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath+"?version=2020-01-01", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("dynamic strict unmatched status = %d, want 404", rec404.Code)
	}

	// Provider error -> 500 JSON (and empty body for HEAD).
	mode.Store(2)
	recErr := httptest.NewRecorder()
	h.ServeHTTP(recErr, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
	if recErr.Code != http.StatusInternalServerError || !strings.Contains(recErr.Body.String(), "profile_unavailable") {
		t.Fatalf("provider error = (%d, %q), want (500, profile_unavailable)", recErr.Code, recErr.Body.String())
	}
	recErrHead := httptest.NewRecorder()
	h.ServeHTTP(recErrHead, httptest.NewRequest(http.MethodHead, "https://merchant.example"+discovery.WellKnownPath, nil))
	if recErrHead.Code != http.StatusInternalServerError || recErrHead.Body.Len() != 0 {
		t.Fatalf("provider error HEAD = (%d, len=%d), want (500, len=0)", recErrHead.Code, recErrHead.Body.Len())
	}

	// Empty slice -> 500 profile_unavailable.
	mode.Store(3)
	recEmpty := httptest.NewRecorder()
	h.ServeHTTP(recEmpty, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
	if recEmpty.Code != http.StatusInternalServerError || !strings.Contains(recEmpty.Body.String(), "profile_unavailable") {
		t.Fatalf("empty provider = (%d, %q), want (500, profile_unavailable)", recEmpty.Code, recEmpty.Body.String())
	}

	// Validation failure -> 500 invalid_profile.
	mode.Store(4)
	recInvalid := httptest.NewRecorder()
	h.ServeHTTP(recInvalid, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
	if recInvalid.Code != http.StatusInternalServerError || !strings.Contains(recInvalid.Body.String(), "invalid_profile") {
		t.Fatalf("invalid dynamic profile = (%d, %q), want (500, invalid_profile)", recInvalid.Code, recInvalid.Body.String())
	}
}
