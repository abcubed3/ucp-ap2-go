package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"ucp.abcubed3.dev"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/ucpcheck"
)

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
