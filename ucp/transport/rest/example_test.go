package rest_test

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
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func ExampleNewHandlerFromHandlers() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	merchant := ucpcheck.NewMerchant("https://merchant.example", fixedClock)
	handlers := transport.Handlers{Checkout: merchant}

	prof, err := transport.BuildMerchantProfile(
		"https://merchant.example",
		ucp.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint("https://merchant.example/ucp"),
	)
	if err != nil {
		fmt.Println("profile error:", err)
		return
	}

	handler := rest.NewHandlerFromHandlers(
		handlers,
		rest.WithBasePath("/ucp"),
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)

	req := httptest.NewRequest(http.MethodPost, "/ucp/checkout-sessions", bytes.NewBufferString(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp"`)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var chk schema.Checkout
	_ = json.Unmarshal(rec.Body.Bytes(), &chk)
	fmt.Printf("status=%d id=%s state=%s\n", rec.Code, chk.ID, chk.Status)
	// Output:
	// status=201 id=chk_1 state=ready_for_complete
}
