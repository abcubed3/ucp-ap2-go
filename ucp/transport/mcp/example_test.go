package mcp_test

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
	"ucp.abcubed3.dev/transport/mcp"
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
		transport.WithProfileMCPEndpoint(srv.URL+"/mcp"),
		transport.WithProfileAllowInsecureLoopback(true),
	)
	if err != nil {
		fmt.Println("profile error:", err)
		return
	}
	agentProf := discovery.CloneProfile(prof)
	agentProf.Keys = []discovery.SigningKey{agentJWK}

	handler = mcp.NewHandlerFromHandlers(
		handlers,
		mcp.WithRequireSignatures(true),
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAllowInsecureLoopback(true),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return agentProf, nil
			}),
		),
	)

	client, err := mcp.NewClient(
		srv.URL+"/mcp",
		mcp.WithAgentProfileURL(srv.URL+"/agent/.well-known/ucp"),
		mcp.WithSigningKey("agent-http-k1", agentPriv),
		mcp.WithClock(fixedClock),
		mcp.WithAllowInsecureLoopback(true),
	)
	if err != nil {
		fmt.Println("client error:", err)
		return
	}
	defer func() { _ = client.Close() }()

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
		transport.WithProfileMCPEndpoint("https://merchant.example/mcp"),
	)
	if err != nil {
		fmt.Println("profile error:", err)
		return
	}

	handler := mcp.NewHandlerFromHandlers(
		handlers,
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithClock(fixedClock),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return prof, nil
			}),
		),
	)

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agent","version":"1.0.0"}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(initBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var resp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	fmt.Printf("status=%d protocol=%s\n", rec.Code, resp.Result.ProtocolVersion)
	// Output:
	// status=200 protocol=2025-06-18
}
