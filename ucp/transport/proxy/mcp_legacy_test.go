package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
)

// TestMCPProxyLegacyCodecTranslation verifies proxy.WithLegacyCodecs() applies
// to NewMCPProxyHandler: a 2026-01-11 MCP client calling a canonical
// 2026-08-25 upstream has its tool arguments (and arguments.meta version)
// normalized upstream, and receives a down-converted result whose AP2
// merchant_authorization verifies over the served legacy JSON.
func TestMCPProxyLegacyCodecTranslation(t *testing.T) {
	ap2Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	upstreamSvc := &checkoutSvc{}
	profCanonical, err := transport.BuildMerchantProfile(
		"https://upstream.example",
		schema.SpecVersion,
		transport.Handlers{Checkout: upstreamSvc},
		transport.WithProfileMCPEndpoint("https://upstream.example/mcp"),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(canonical): %v", err)
	}
	var upstreamArgs []byte
	var upstreamAgentHdr string
	upstreamMCP := mcp.NewHandlerFromHandlers(
		transport.Handlers{Checkout: upstreamSvc},
		mcp.WithWrapperOptions(
			transport.WithMerchantProfile(profCanonical),
			transport.WithRequireUCPAgent(false),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return discovery.CloneProfile(profCanonical), nil
			}),
		),
	)
	upstreamRT := rtFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		var rpc struct {
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &rpc)
		upstreamArgs = rpc.Params.Arguments
		upstreamAgentHdr = r.Header.Get("UCP-Agent")
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		upstreamMCP.ServeHTTP(rec, r)
		return rec.Result(), nil
	})

	ap2JWK, err := signing.ECDSAPublicKeyToJWK("ap2-merchant-k1", &ap2Priv.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}
	profLegacy, err := transport.BuildMerchantProfile(
		"https://edge.example",
		legacy.Version20260111,
		transport.Handlers{Checkout: upstreamSvc},
		transport.WithProfileMCPEndpoint("https://edge.example/mcp"),
		transport.WithProfileSigningKeys(ap2JWK),
		transport.WithProfileExtensions(map[string][]discovery.CapabilityEntry{
			schema.AP2MandateExtensionID: {{
				Version: legacy.Version20260111,
				Spec:    "https://ucp.dev/2026-01-11/specification/ap2_mandate",
				Extends: []string{schema.CapabilityCheckoutID},
			}},
		}),
	)
	if err != nil {
		t.Fatalf("BuildMerchantProfile(legacy): %v", err)
	}

	proxyHandler, err := proxy.NewMCPProxyHandler(
		"https://upstream.example/mcp",
		proxy.WithRoundTripper(upstreamRT),
		proxy.WithAllowPrivateNetworks(true),
		proxy.WithLegacyCodecs(),
		proxy.WithAP2Config(ap2bridge.CheckoutMiddlewareConfig{
			MerchantSigner: ap2Priv,
			MerchantKeyID:  "ap2-merchant-k1",
		}),
		proxy.WithWrapperOptions(
			transport.WithServerProfiles(profLegacy),
			transport.WithAgentProfileResolver(func(context.Context, string) (*discovery.Profile, error) {
				return profLegacy, nil
			}),
			transport.WithClock(clock),
		),
	)
	if err != nil {
		t.Fatalf("NewMCPProxyHandler: %v", err)
	}

	rpcBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params": map[string]any{
			"name": mcp.ToolCreateCheckout,
			"arguments": map[string]any{
				"currency":   "USD",
				"line_items": []any{map[string]any{"item_id": "sku_mcp_legacy", "quantity": 2}},
				"meta": map[string]any{
					"ucp-agent":       map[string]any{"profile": "https://agent.example/.well-known/ucp-agent", "version": legacy.Version20260111},
					"idempotency-key": "mcp-legacy-1",
				},
			},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "https://edge.example/mcp", bytes.NewReader(rpcBody))
	req.Host = "edge.example"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("UCP-Agent", `profile="https://agent.example/.well-known/ucp-agent", version="2026-01-11"`)
	rec := httptest.NewRecorder()
	proxyHandler.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", resp.StatusCode, respBody)
	}

	// 1. Upstream received canonical nested line_items and canonical version hints.
	if upstreamSvc.gotReq == nil || len(upstreamSvc.gotReq.LineItems) != 1 || upstreamSvc.gotReq.LineItems[0].Item.ID != "sku_mcp_legacy" {
		t.Fatalf("upstream did not receive canonical nested line_items: %+v (args=%s)", upstreamSvc.gotReq, upstreamArgs)
	}
	var upArgs struct {
		Meta mcp.ArgumentsMeta `json:"meta"`
	}
	if err := json.Unmarshal(upstreamArgs, &upArgs); err != nil {
		t.Fatalf("unmarshal upstream args: %v", err)
	}
	if upArgs.Meta.UCPAgent == nil || upArgs.Meta.UCPAgent.Version != schema.SpecVersion || upArgs.Meta.IdempotencyKey != "mcp-legacy-1" {
		t.Fatalf("upstream arguments.meta = %+v, want canonical version and preserved idempotency-key", upArgs.Meta)
	}
	if upstreamAgentHdr != "" && !bytes.Contains([]byte(upstreamAgentHdr), []byte(schema.SpecVersion)) {
		t.Fatalf("upstream UCP-Agent header = %q, want canonical version", upstreamAgentHdr)
	}

	// 2. Client receives a down-converted 2026-01-11 result.
	var rpcResp struct {
		Result struct {
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || len(rpcResp.Error) > 0 {
		t.Fatalf("unexpected JSON-RPC response: err=%v body=%s", err, respBody)
	}
	payload := rpcResp.Result.StructuredContent
	var wire struct {
		UCP struct {
			Version      string            `json:"version"`
			Capabilities []json.RawMessage `json:"capabilities"`
		} `json:"ucp"`
		LineItems []struct {
			ItemID string `json:"item_id"`
		} `json:"line_items"`
	}
	if err := json.Unmarshal(payload, &wire); err != nil {
		t.Fatalf("unmarshal structuredContent: %v (body=%s)", err, respBody)
	}
	if wire.UCP.Version != legacy.Version20260111 || len(wire.UCP.Capabilities) == 0 {
		t.Fatalf("unexpected 2026-01-11 ucp block: %+v (body=%s)", wire.UCP, respBody)
	}
	if len(wire.LineItems) != 1 || wire.LineItems[0].ItemID != "sku_mcp_legacy" {
		t.Fatalf("unexpected 2026-01-11 line_items: %+v (body=%s)", wire.LineItems, respBody)
	}

	// 3. AP2 merchant_authorization verifies over the served legacy JSON.
	if _, err := ap2bridge.VerifyMerchantAuthorizationRaw(&ap2Priv.PublicKey, payload); err != nil {
		t.Fatalf("VerifyMerchantAuthorizationRaw(2026-01-11 MCP result): %v (payload=%s)", err, payload)
	}
}
