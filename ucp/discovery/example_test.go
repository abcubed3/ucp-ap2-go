package discovery_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"ucp.abcubed3.dev/discovery"
)

func ExampleNewFetcher() {
	var srv *httptest.Server
	var h http.Handler
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()

	var err error
	h, err = discovery.NewHandler(discovery.HandlerConfig{
		AllowInsecureLoopback: true,
		Profile: &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version: "2026-08-25",
				Services: map[string][]discovery.ServiceBinding{
					"dev.ucp.shopping": {{
						Version:   "2026-08-25",
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Endpoint:  srv.URL + "/ucp",
					}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
		},
	})
	if err != nil {
		fmt.Println("handler error:", err)
		return
	}

	fetcher := discovery.NewFetcher(discovery.WithAllowInsecureLoopback(true))
	prof, err := fetcher.FetchProfile(context.Background(), srv.URL)
	if err != nil {
		fmt.Println("fetch error:", err)
		return
	}

	bindings := prof.UCP.Services["dev.ucp.shopping"]
	fmt.Printf("version=%s transport=%s\n", prof.UCP.Version, bindings[0].Transport)
	// Output:
	// version=2026-08-25 transport=rest
}

func ExampleVerifyAuthority() {
	err := discovery.VerifyAuthority("dev.ucp.shopping.checkout", "https://ucp.dev/2026-08-25/specification/checkout")
	scrubbed := discovery.ScrubURLForTelemetry("https://user:secret@merchant.example/ucp?token=abc")

	fmt.Printf("authority_ok=%v scrubbed=%s\n", err == nil, scrubbed)
	// Output:
	// authority_ok=true scrubbed=https://merchant.example/ucp?token=abc
}

func ExampleNewHandler() {
	h, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile: &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version: "2026-08-25",
				Services: map[string][]discovery.ServiceBinding{
					"dev.ucp.shopping": {{
						Version:   "2026-08-25",
						Spec:      "https://ucp.dev/2026-08-25/specification/overview",
						Transport: "rest",
						Endpoint:  "https://merchant.example/ucp",
					}},
				},
				PaymentHandlers: map[string][]discovery.PaymentHandlerEntry{},
			},
		},
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://merchant.example"+discovery.WellKnownPath, nil))
	fmt.Printf("status=%d cache=%s has_etag=%v\n", rec.Code, rec.Header().Get("Cache-Control"), rec.Header().Get("ETag") != "")
	// Output:
	// status=200 cache=public, max-age=300 has_etag=true
}
