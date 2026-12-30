package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ucp.abcubed3.dev/google"
	"ucp.abcubed3.dev/internal/cli"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
)

func sampleValidOrderJSON(t *testing.T) string {
	t.Helper()
	ord := &schema.Order{
		ID:         "ord_cli_1",
		CheckoutID: "chk_cli_1",
		Status:     "confirmed",
		Currency:   "USD",
		LineItems: []schema.OrderLineItem{
			{
				ID:       "li_1",
				Item:     schema.ItemRef{ID: "sku_espresso", Title: "Espresso Beans", Price: 1850},
				Quantity: schema.OrderLineItemQuantity{Total: 2, Fulfilled: 2},
				Totals:   []schema.Total{{Type: "total", Amount: 3700}},
				Status:   schema.OrderLineItemStatusFulfilled,
			},
		},
		Totals: []schema.Total{
			{Type: "subtotal", Amount: 3700},
			{Type: "tax", Amount: 300},
			{Type: "total", Amount: 4000},
		},
		Fulfillment: &schema.OrderFulfillment{
			Events: []schema.FulfillmentEvent{
				{
					ID:             "ev_ship_1",
					OccurredAt:     "2026-04-10T10:00:00Z",
					Type:           schema.FulfillmentEventShipped,
					LineItems:      []schema.OrderLineItemRef{{ID: "li_1", Quantity: 2}},
					TrackingNumber: "1Z999AA10123456784",
					TrackingURL:    "https://track.example.com/1Z999AA10123456784",
				},
			},
		},
	}
	b, err := json.Marshal(ord)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWebhookValidateDryRunAndLiveSignedSend(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "merchant.pem")
	jwkPath := filepath.Join(tmp, "merchant.jwk.json")
	orderPath := filepath.Join(tmp, "order.json")

	// 1. Generate P-256 keypair via `ucp keygen`.
	code, _, stderr := runCLI(t, []string{"keygen", "--kid", "wh-key-1", "--out-key", keyPath, "--out-jwk", jwkPath}, "")
	if code != cli.ExitOK {
		t.Fatalf("keygen exit=%d stderr=%s", code, stderr)
	}
	jwkBytes, err := os.ReadFile(jwkPath)
	if err != nil {
		t.Fatal(err)
	}
	var pubJWK schema.SigningKey
	if err := json.Unmarshal(jwkBytes, &pubJWK); err != nil {
		t.Fatal(err)
	}
	pubKey, err := signing.JWKToECDSAPublicKey(pubJWK)
	if err != nil {
		t.Fatalf("JWKToECDSAPublicKey: %v", err)
	}

	// Write valid order JSON.
	if err := os.WriteFile(orderPath, []byte(sampleValidOrderJSON(t)), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. `ucp webhook validate` passes on valid order, fails on tax-inclusive mismatch.
	code, stdout, stderr := runCLI(t, []string{"webhook", "validate", "--order", orderPath, "--json"}, "")
	if code != cli.ExitOK {
		t.Fatalf("webhook validate exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	var valOut struct {
		Valid      bool `json:"valid"`
		IssueCount int  `json:"issue_count"`
	}
	if err := json.Unmarshal([]byte(stdout), &valOut); err != nil {
		t.Fatalf("decode webhook validate JSON: %v", err)
	}
	if !valOut.Valid || valOut.IssueCount != 0 {
		t.Fatalf("unexpected webhook validate result: %+v", valOut)
	}

	code, stdout, _ = runCLI(t, []string{"webhook", "validate", "--order", orderPath, "--tax-inclusive"}, "")
	if code != cli.ExitError {
		t.Fatalf("webhook validate --tax-inclusive exit=%d, want 1", code)
	}
	if !strings.Contains(stdout, "tax_inclusive_conflict") {
		t.Fatalf("expected tax_inclusive_conflict in output: %s", stdout)
	}

	// 3. `ucp webhook send --dry-run` redacts API key in BOTH header and query-param modes and reads env var.
	const secretAPIKey = "super-secret-goog-api-key-999"
	t.Setenv("UCP_GOOGLE_WEBHOOK_API_KEY", secretAPIKey)

	code, stdout, stderr = runCLI(t, []string{
		"webhook", "send",
		"--partner-id", "partner_42",
		"--key", keyPath,
		"--kid", "wh-key-1",
		"--agent-profile", "https://shop.example.com/.well-known/ucp",
		"--order", orderPath,
		"--webhook-id", "evt-dry-1",
		"--dry-run",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("webhook send --dry-run exit=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, secretAPIKey) || strings.Contains(stderr, secretAPIKey) {
		t.Fatalf("RAW API KEY LEAKED in --dry-run output!\nstdout=%s\nstderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "X-Goog-Api-Key: REDACTED") || !strings.Contains(stdout, "Signature-Input:") {
		t.Fatalf("expected redacted header and RFC 9421 Signature-Input in dry-run:\n%s", stdout)
	}

	// Query-param mode redaction (--use-query-key + --json).
	code, stdout, stderr = runCLI(t, []string{
		"webhook", "send",
		"--partner-id", "partner_42",
		"--key", keyPath,
		"--kid", "wh-key-1",
		"--order", orderPath,
		"--use-query-key",
		"--dry-run",
		"--json",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("webhook send --dry-run --use-query-key exit=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, secretAPIKey) || strings.Contains(stderr, secretAPIKey) {
		t.Fatalf("RAW API KEY LEAKED in --use-query-key --dry-run!\nstdout=%s\nstderr=%s", stdout, stderr)
	}
	var dryOut struct {
		DryRun  bool              `json:"dry_run"`
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal([]byte(stdout), &dryOut); err != nil {
		t.Fatalf("decode dry-run JSON: %v", err)
	}
	if !dryOut.DryRun || dryOut.Method != http.MethodPost || !strings.Contains(dryOut.URL, "key=REDACTED") {
		t.Fatalf("unexpected dry-run JSON: %+v", dryOut)
	}

	// 4. End-to-end live `ucp webhook send` against httptest.Server verifying RFC 9421 signature with generated JWK.
	var (
		mu          sync.Mutex
		verifiedKid string
		gotAPIKey   string
		gotEventID  string
		verifyErr   error
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAPIKey = r.Header.Get(google.HeaderGoogAPIKey)
		gotEventID = r.Header.Get(google.HeaderWebhookID)
		res, err := signing.VerifyRequest(r, signing.VerifyOptions{
			PublicKey:            pubKey,
			RequireContentDigest: true,
			RequiredComponents: []string{
				"@method",
				"@authority",
				"@path",
				"content-digest",
				"webhook-id",
				"webhook-timestamp",
				"idempotency-key",
				"ucp-agent",
			},
		})
		if err != nil {
			verifyErr = err
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"bad signature"}`))
			return
		}
		verifiedKid = res.KeyID
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer ts.Close()

	code, stdout, stderr = runCLI(t, []string{
		"webhook", "send",
		"--endpoint", ts.URL + "/v1/webhooks/partners/p1/events/order",
		"--allow-insecure-loopback",
		"--key", keyPath,
		"--kid", "wh-key-1",
		"--agent-profile", ts.URL + "/.well-known/ucp",
		"--order", orderPath,
		"--webhook-id", "evt-live-1",
		"--json",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("webhook send live exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if strings.Contains(stdout, secretAPIKey) || strings.Contains(stderr, secretAPIKey) {
		t.Fatalf("RAW API KEY LEAKED in live send output!")
	}

	mu.Lock()
	if verifyErr != nil {
		mu.Unlock()
		t.Fatalf("server RFC 9421 signature verification failed: %v", verifyErr)
	}
	if verifiedKid != "wh-key-1" || gotAPIKey != secretAPIKey || gotEventID != "evt-live-1" {
		mu.Unlock()
		t.Fatalf("unexpected server observations: kid=%q apiKeyMatch=%v eventID=%q", verifiedKid, gotAPIKey == secretAPIKey, gotEventID)
	}
	mu.Unlock()

	// 5. Live --use-query-key verifying RFC 9421 @query component + 400 error redaction.
	var (
		qVerifyErr  error
		gotQueryKey string
		force400    bool
	)
	qts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotQueryKey = r.URL.Query().Get("key")
		_, qVerifyErr = signing.VerifyRequest(r, signing.VerifyOptions{
			PublicKey:            pubKey,
			RequireContentDigest: true,
			RequiredComponents:   []string{"@method", "@authority", "@path", "@query", "content-digest"},
		})
		if force400 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad order"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer qts.Close()

	code, stdout, stderr = runCLI(t, []string{
		"webhook", "send",
		"--endpoint", qts.URL + "/v1/webhooks/partners/p1/events/order",
		"--allow-insecure-loopback",
		"--use-query-key",
		"--key", keyPath,
		"--kid", "wh-key-1",
		"--agent-profile", qts.URL + "/.well-known/ucp",
		"--order", orderPath,
		"--webhook-id", "evt-query-1",
		"--json",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("webhook send --use-query-key exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if strings.Contains(stdout, secretAPIKey) || strings.Contains(stderr, secretAPIKey) {
		t.Fatalf("RAW API KEY LEAKED in --use-query-key output!")
	}
	mu.Lock()
	if qVerifyErr != nil || gotQueryKey != secretAPIKey {
		t.Fatalf("query-key verify failed: err=%v keyMatch=%v", qVerifyErr, gotQueryKey == secretAPIKey)
	}
	force400 = true
	mu.Unlock()

	code, stdout, stderr = runCLI(t, []string{
		"webhook", "send",
		"--endpoint", qts.URL + "/v1/webhooks/partners/p1/events/order",
		"--allow-insecure-loopback",
		"--use-query-key",
		"--key", keyPath,
		"--kid", "wh-key-1",
		"--order", orderPath,
		"--webhook-id", "evt-query-400",
	}, "")
	if code != cli.ExitError {
		t.Fatalf("expected ExitError on 400 webhook rejection, got %d", code)
	}
	if strings.Contains(stdout, secretAPIKey) || strings.Contains(stderr, secretAPIKey) {
		t.Fatalf("RAW API KEY LEAKED in 400 error output: stdout=%s stderr=%s", stdout, stderr)
	}
}

func TestServeAndValidateEndpointSmokeE2E(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	pr, pw := io.Pipe()
	var errBuf bytes.Buffer
	serveDone := make(chan int, 1)

	go func() {
		defer func() { _ = pw.Close() }()
		serveDone <- cli.Run(ctx, []string{
			"serve",
			"--addr", "127.0.0.1:0",
			"--mode", "full",
			"--ucp-version", "2026-08-25",
			"--rest-path", "/ucp/v1",
			"--mcp-path", "/mcp",
			"--api-key", "dev-sandbox-secret",
		}, nil, pw, &errBuf)
	}()

	// Read the startup banner line to extract the dynamically bound 127.0.0.1:<port> URL.
	var baseURL string
	bannerDone := make(chan struct{})
	var bannerBuf strings.Builder
	go func() {
		defer close(bannerDone)
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			line := scanner.Text()
			bannerBuf.WriteString(line + "\n")
			if strings.Contains(line, "listening on ") && baseURL == "" {
				_, after, _ := strings.Cut(line, "listening on ")
				baseURL = strings.TrimSpace(after)
			}
			if strings.Contains(line, "API Key:") {
				return
			}
		}
	}()

	select {
	case <-bannerDone:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for ucp serve startup (stderr=%s)", errBuf.String())
	}

	// Drain remaining pipe output asynchronously so serve never blocks on writes.
	go func() { _, _ = io.Copy(io.Discard, pr) }()

	if baseURL == "" {
		cancel()
		t.Fatalf("failed to parse listening base URL from serve output:\n%s\nstderr=%s", bannerBuf.String(), errBuf.String())
	}
	// Ensure raw API key was NOT printed to stdout.
	if strings.Contains(bannerBuf.String(), "dev-sandbox-secret") {
		cancel()
		t.Fatalf("serve banner leaked API key:\n%s", bannerBuf.String())
	}

	// Run `ucp validate --url <baseURL> --mode full --allow-insecure-loopback --smoke --json`.
	code, stdout, stderr := runCLI(t, []string{
		"validate",
		"--url", baseURL,
		"--mode", "full",
		"--allow-insecure-loopback",
		"--smoke",
		"--json",
	}, "")
	if code != cli.ExitOK {
		cancel()
		t.Fatalf("validate live --smoke exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}

	var report google.ValidationReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		cancel()
		t.Fatalf("decode live validate report: %v\n%s", err, stdout)
	}
	if !report.OK() {
		cancel()
		t.Fatalf("expected live report.OK() == true, got %+v", report.Checks)
	}
	foundSmokePass := false
	for _, c := range report.Checks {
		if c.Name == "live_smoke" && c.Severity == google.SeverityPass {
			foundSmokePass = true
		}
	}
	if !foundSmokePass {
		cancel()
		t.Fatalf("expected live_smoke PASS in report: %+v", report.Checks)
	}

	// Verify API key protection is active on REST endpoints while /.well-known/ucp stays public.
	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: http.DefaultTransport.(*http.Transport).Clone(),
	}
	defer httpClient.CloseIdleConnections()
	unauthReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/ucp/v1/checkout-sessions", strings.NewReader(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`))
	unauthReq.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(unauthReq)
	if err != nil {
		cancel()
		t.Fatalf("POST checkout (unauth): %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		cancel()
		t.Fatalf("unauthenticated REST status = %d, want 401", resp.StatusCode)
	}

	// Authenticated MCP tools/list request succeeds with X-API-Key.
	mcpReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpReq.Header.Set("X-API-Key", "dev-sandbox-secret")
	mcpResp, err := httpClient.Do(mcpReq)
	if err != nil {
		cancel()
		t.Fatalf("POST /mcp (auth): %v", err)
	}
	_, _ = io.Copy(io.Discard, mcpResp.Body)
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("authenticated MCP status = %d, want 200", mcpResp.StatusCode)
	}

	// Close client keep-alive connections before graceful shutdown so no in-flight
	// connection read races with ucp serve's shutdown timeout.
	httpClient.CloseIdleConnections()

	// Trigger graceful shutdown via ctx cancel and assert exit 0.
	cancel()
	select {
	case serveCode := <-serveDone:
		if serveCode != cli.ExitOK {
			t.Fatalf("ucp serve exit = %d, want 0 (stderr=%s)", serveCode, errBuf.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for ucp serve graceful shutdown")
	}
}

func TestWebhookSendRejectsEd25519Key(t *testing.T) {
	tmp := t.TempDir()
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmp, "ed25519.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	orderPath := filepath.Join(tmp, "order.json")
	if err := os.WriteFile(orderPath, []byte(sampleValidOrderJSON(t)), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := runCLI(t, []string{
		"webhook", "send",
		"--partner-id", "partner_1",
		"--api-key", "test-key",
		"--key", keyPath,
		"--kid", "ed-1",
		"--order", orderPath,
		"--dry-run",
	}, "")
	if code != cli.ExitError || !strings.Contains(stderr, "ECDSA P-256") {
		t.Fatalf("expected ECDSA P-256 rejection for Ed25519 key, got code=%d stderr=%s", code, stderr)
	}
}
