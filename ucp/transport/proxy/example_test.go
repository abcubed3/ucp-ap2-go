package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func ExampleNewRESTProxyHandler() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: ucp.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCheckoutID: {{Version: ucp.SpecVersion, Spec: "https://ucp.dev/2026-08-25/specification/checkout"}},
			},
		},
	}

	upstreamHandler := rest.NewHandlerFromHandlers(
		transport.Handlers{Checkout: merchant},
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)

	var upstreamVersion string
	upstreamRT := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		upstreamVersion = req.Header.Get("UCP-Negotiated-Version")
		rec := httptest.NewRecorder()
		upstreamHandler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})

	handler, err := proxy.NewRESTProxyHandler(
		"https://merchant.example",
		proxy.WithBasePath("/ucp"),
		proxy.WithRoundTripper(upstreamRT),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)
	if err != nil {
		fmt.Println("proxy error:", err)
		return
	}

	req := httptest.NewRequest(http.MethodPost, "/ucp/checkout-sessions", bytes.NewBufferString(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp", version="2026-08-25"`)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var chk schema.Checkout
	_ = json.Unmarshal(rec.Body.Bytes(), &chk)
	fmt.Printf("status=%d negotiated=%s id=%s state=%s\n", rec.Code, upstreamVersion, chk.ID, chk.Status)
	// Output:
	// status=201 negotiated=2026-08-25 id=chk_1 state=ready_for_complete
}
