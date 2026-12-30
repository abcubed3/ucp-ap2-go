package rest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"ucp.abcubed3.dev"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
)

func ExampleNewClient() {
	fixedClock := func() time.Time { return time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC) }
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agentJWK, _ := signing.ECDSAPublicKeyToJWK("agent-http-k1", &agentPriv.PublicKey)

	var srv *httptest.Server
	var handler http.Handler
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	merchant := ucpcheck.NewMerchant(srv.URL, fixedClock)
	handlers := transport.Handlers{Checkout: merchant}
	prof, err := transport.BuildMerchantProfile(
		srv.URL,
		ucp.SpecVersion,
		handlers,
		transport.WithProfileRESTEndpoint(srv.URL+"/ucp"),
		transport.WithProfileAllowInsecureLoopback(true),
	)
	if err != nil {
		fmt.Println("profile error:", err)
		return
	}
	agentProf := discovery.CloneProfile(prof)
	agentProf.Keys = []discovery.SigningKey{agentJWK}

	handler = rest.NewHandlerFromHandlers(
		handlers,
		rest.WithBasePath("/ucp"),
		rest.WithRequireSignatures(true),
		rest.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAllowInsecureLoopback(true),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		),
	)

	client, err := rest.NewClient(
		srv.URL+"/ucp",
		rest.WithAgentProfileURL(srv.URL+"/agent/.well-known/ucp"),
		rest.WithSigningKey("agent-http-k1", agentPriv),
		rest.WithClock(fixedClock),
		rest.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		fmt.Println("client error:", err)
		return
	}

	chk, err := client.CreateCheckout(context.Background(), &schema.CreateCheckoutRequest{
		Currency:  "USD",
		LineItems: []schema.LineItemInput{{Item: schema.ItemRefInput{ID: "sku_espresso"}, Quantity: 1}},
	})
	if err != nil {
		fmt.Println("checkout error:", err)
		return
	}
	fmt.Printf("id=%s status=%s\n", chk.ID, chk.Status)
	// Output:
	// id=chk_1 status=ready_for_complete
}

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
