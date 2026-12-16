//go:build integration

package ucpcheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/rest"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

func TestLiveSmokeDiscovery(t *testing.T) {
	smokeURL := os.Getenv("UCP_SMOKE_URL")
	if smokeURL == "" {
		t.Skip("UCP_SMOKE_URL not set; skipping live integration test")
	}
	allowLoopback := isTruthyEnv(os.Getenv("UCP_LIVE_ALLOW_LOOPBACK"))
	if err := ucpcheck.RunLiveSmoke(t.Context(), smokeURL, discovery.WithAllowInsecureLoopback(allowLoopback)); err != nil {
		t.Fatalf("RunLiveSmoke(%q): %v", smokeURL, err)
	}
}

func TestLiveProxyAndMultiVersionUCPAgent(t *testing.T) {
	upstreamBase := strings.TrimSpace(os.Getenv("UCP_LIVE_PROXY_UPSTREAM"))
	if upstreamBase == "" {
		t.Skip("UCP_LIVE_PROXY_UPSTREAM not set; skipping live proxy integration test")
	}

	allowLoopback := isTruthyEnv(os.Getenv("UCP_LIVE_ALLOW_LOOPBACK"))
	fetcher := discovery.NewFetcher(discovery.WithAllowInsecureLoopback(allowLoopback))
	liveProf, err := fetcher.FetchProfile(t.Context(), upstreamBase)
	if err != nil {
		t.Fatalf("FetchProfile(%q): %v", upstreamBase, err)
	}
	bindings, err := transport.DiscoverServiceBindings(liveProf, transport.DefaultShoppingService)
	if err != nil {
		t.Fatalf("DiscoverServiceBindings: %v", err)
	}

	versions := parseVersionsEnv(os.Getenv("UCP_LIVE_VERSIONS"), liveProf.UCP.Version)
	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("live-agent-k1", &agentKey.PublicKey)
	if err != nil {
		t.Fatalf("ECDSAPublicKeyToJWK: %v", err)
	}

	agentProfiles := make(map[string]*discovery.Profile, len(versions))
	serverProfiles := make([]*discovery.Profile, 0, len(versions))
	for _, ver := range versions {
		sp := discovery.CloneProfile(liveProf)
		sp.UCP.Version = ver
		for capName, entries := range sp.UCP.Capabilities {
			for i := range entries {
				entries[i].Version = ver
			}
			sp.UCP.Capabilities[capName] = entries
		}
		serverProfiles = append(serverProfiles, sp)

		ap := discovery.CloneProfile(sp)
		ap.Keys = []discovery.SigningKey{agentJWK}
		agentProfiles[ver] = ap
	}

	agentURLOverride := strings.TrimSpace(os.Getenv("UCP_LIVE_AGENT_PROFILE"))
	agentResolver := func(_ context.Context, profileURL string) (*discovery.Profile, error) {
		for _, ver := range versions {
			if strings.Contains(profileURL, ver) {
				return agentProfiles[ver], nil
			}
		}
		return agentProfiles[versions[0]], nil
	}
	if agentURLOverride != "" {
		agentResolver = nil
	}

	wrapperOpts := []transport.WrapperOption{
		transport.WithServerProfiles(serverProfiles...),
		transport.WithAllowInsecureLoopback(allowLoopback),
	}
	if agentResolver != nil {
		wrapperOpts = append(wrapperOpts, transport.WithAgentProfileResolver(agentResolver))
	}

	if restBinding, ok := bindings[transport.TransportREST]; ok && restBinding.Endpoint != "" {
		restProxy, err := proxy.NewRESTProxyHandler(
			restBinding.Endpoint,
			proxy.WithAllowInsecureLoopback(allowLoopback),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(wrapperOpts...),
		)
		if err != nil {
			t.Fatalf("NewRESTProxyHandler: %v", err)
		}
		proxySrv := httptest.NewServer(restProxy)
		defer proxySrv.Close()

		for _, ver := range versions {
			agentURL := agentURLOverride
			if agentURL == "" {
				agentURL = "https://agent.example/profiles/" + ver + "/.well-known/ucp"
			}
			ucpAgentHdr, err := signing.FormatUCPAgentWithOptions(agentURL, ver, allowLoopback)
			if err != nil {
				t.Fatalf("FormatUCPAgentWithOptions(%s): %v", ver, err)
			}
			if parsed, err := signing.ParseUCPAgentWithOptions(ucpAgentHdr, allowLoopback); err != nil || parsed.Version != ver {
				t.Fatalf("ParseUCPAgentWithOptions(%q) = (%+v, %v), want version %q", ucpAgentHdr, parsed, err, ver)
			}

			client, err := rest.NewClient(
				proxySrv.URL,
				rest.WithAllowInsecureLoopback(true),
				rest.WithAgentProfileURL(agentURL),
				rest.WithNegotiatedVersion(ver),
				rest.WithSigningKey("live-agent-k1", agentKey),
			)
			if err != nil {
				t.Fatalf("rest.NewClient(%s): %v", ver, err)
			}
			if _, err := client.SearchCatalogPage(t.Context(), &schema.CatalogSearchRequest{Limit: 1}); err != nil {
				t.Fatalf("proxied SearchCatalogPage(%s): %v", ver, err)
			}
		}
	}

	if mcpBinding, ok := bindings[transport.TransportMCP]; ok && mcpBinding.Endpoint != "" {
		mcpProxy, err := proxy.NewMCPProxyHandler(
			mcpBinding.Endpoint,
			proxy.WithAllowInsecureLoopback(allowLoopback),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(wrapperOpts...),
		)
		if err != nil {
			t.Fatalf("NewMCPProxyHandler: %v", err)
		}
		mux := http.NewServeMux()
		mux.Handle("/mcp", mcpProxy)
		mux.HandleFunc("GET /agent/.well-known/ucp", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(agentProfiles[versions[0]])
		})
		proxySrv := httptest.NewServer(mux)
		defer proxySrv.Close()

		agentURL := agentURLOverride
		if agentURL == "" {
			agentURL = "https://agent.example/profiles/" + versions[0] + "/.well-known/ucp"
		}
		mcpClient, err := mcp.NewClient(
			proxySrv.URL+"/mcp",
			mcp.WithAllowInsecureLoopback(true),
			mcp.WithAgentProfileURL(agentURL),
			mcp.WithNegotiatedVersion(versions[0]),
			mcp.WithSigningKey("live-agent-k1", agentKey),
		)
		if err != nil {
			t.Fatalf("mcp.NewClient: %v", err)
		}
		if _, err := mcpClient.ListTools(t.Context()); err != nil {
			t.Fatalf("proxied MCP ListTools: %v", err)
		}
	}
}

func parseVersionsEnv(raw, primary string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		if primary == "" {
			primary = schema.SpecVersion
		}
		out = []string{primary}
		if primary != "2026-11-15" {
			out = append(out, "2026-11-15")
		}
	}
	return out
}

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}
