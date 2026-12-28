package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/google"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

const envGoogleWebhookAPIKey = "UCP_GOOGLE_WEBHOOK_API_KEY" // #nosec G101 -- environment variable name, not a secret

type webhookValidateOutput struct {
	Valid      bool                     `json:"valid"`
	OrderID    string                   `json:"order_id,omitzero"`
	IssueCount int                      `json:"issue_count"`
	Issues     []google.ValidationIssue `json:"issues"`
}

type webhookDryRunOutput struct {
	DryRun  bool              `json:"dry_run"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    json.RawMessage   `json:"body"`
}

type webhookSendOutput struct {
	StatusCode int    `json:"status_code"`
	EventID    string `json:"event_id"`
	Attempts   int    `json:"attempts"`
	Body       string `json:"body,omitzero"`
}

func runWebhook(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printWebhookUsage(stderr)
		return ExitUsage
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printWebhookUsage(stdout)
		return ExitOK
	case "validate":
		return runWebhookValidate(rest, stdin, stdout, stderr)
	case "send":
		return runWebhookSend(ctx, rest, stdin, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ucp webhook: unknown subcommand %q\n\n", sub)
		printWebhookUsage(stderr)
		return ExitUsage
	}
}

func printWebhookUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  ucp webhook <subcommand> [flags]

Google Order Lifecycle webhook validation and RFC 9421 signed delivery.

Subcommands:
  validate  Validate an order JSON payload against Google's Order Lifecycle rules
  send      Sign (RFC 9421 P-256) and send (or --dry-run) an order webhook

Run "ucp webhook <subcommand> --help" for subcommand flags.
`)
}

func runWebhookValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp webhook validate --order <path|-> [--tax-inclusive] [--json]

Parse a schema.Order JSON document and check it against Google's Order
Lifecycle webhook rejection rules. Exits 0 if valid, 1 on any violation.

Flags:
  --order <path|->  Order JSON file path or "-" for stdin [required]
  --tax-inclusive   Enforce Google's tax-inclusive totals rules
  --json            Emit structured JSON output
`)
	}
	fs := newFlagSet("ucp webhook validate")

	orderPath := fs.String("order", "", "Order JSON file path or \"-\" for stdin")
	taxInclusive := fs.Bool("tax-inclusive", false, "Enforce tax-inclusive totals rules")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp webhook validate: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}
	if strings.TrimSpace(*orderPath) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp webhook validate: --order is required")
		return ExitUsage
	}

	order, err := loadOrderJSON(*orderPath, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp webhook validate: %v\n", err)
		return ExitError
	}

	issues := google.ValidateOrderWebhook(order, google.WithTaxInclusivePricing(*taxInclusive))
	if issues == nil {
		issues = []google.ValidationIssue{}
	}

	if *jsonOut {
		if err := writeJSON(stdout, webhookValidateOutput{
			Valid:      len(issues) == 0,
			OrderID:    order.ID,
			IssueCount: len(issues),
			Issues:     issues,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp webhook validate: writing output: %v\n", err)
			return ExitError
		}
	} else {
		if len(issues) == 0 {
			_, _ = fmt.Fprintf(stdout, "Order %q passed Google Order Lifecycle webhook validation (0 issues).\n", order.ID)
		} else {
			_, _ = fmt.Fprintf(stdout, "Order %q failed Google Order Lifecycle webhook validation (%d issue(s)):\n\n", order.ID, len(issues))
			tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "FIELD\tCODE\tMESSAGE")
			for _, iss := range issues {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", iss.Field, iss.Code, iss.Message)
			}
			_ = tw.Flush()
		}
	}

	if len(issues) > 0 {
		return ExitError
	}
	return ExitOK
}

func runWebhookSend(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp webhook send --partner-id <id> --key <private.pem> --kid <kid> --order <path|-> [flags]

Sign an order snapshot with RFC 9421 (ECDSA P-256) and send it to Google's
Order Lifecycle webhook endpoint (or inspect the signed request with --dry-run).

Flags:
  --partner-id <id>          Google Shopping partner ID (required unless --endpoint is set)
  --api-key <key>            Google API key (or set UCP_GOOGLE_WEBHOOK_API_KEY env var)
  --key <path>               ECDSA P-256 private key PEM file [required]
  --kid <id>                 Signing key ID matching /.well-known/ucp JWK [required]
  --agent-profile <url>      Merchant /.well-known/ucp profile URL for UCP-Agent header
  --order <path|->           Order JSON file path or "-" for stdin [required]
  --webhook-id <id>          Optional explicit Webhook-Id / Idempotency-Key (UUID generated if omitted)
  --endpoint <url>           Override destination webhook URL (instead of Google partner URL)
  --allow-insecure-loopback  Allow plain HTTP loopback endpoint URLs for local dev/testing
  --tax-inclusive            Enforce Google tax-inclusive totals validation before sending
  --use-query-key            Send API key via ?key= query parameter instead of X-Goog-Api-Key header
  --dry-run                  Build and print redacted signed request without making network calls
  --timeout <duration>       Per-attempt HTTP timeout (default 10s)
  --max-retries <n>          Maximum retry attempts on transient 5xx/network errors (default 3)
  --json                     Emit structured JSON output
`)
	}
	fs := newFlagSet("ucp webhook send")

	partnerID := fs.String("partner-id", "", "Google Shopping partner ID")
	apiKeyFlag := fs.String("api-key", "", "Google webhook API key (or UCP_GOOGLE_WEBHOOK_API_KEY env)")
	keyPath := fs.String("key", "", "ECDSA P-256 private key PEM file")
	kid := fs.String("kid", "", "Signing key ID")
	agentProfile := fs.String("agent-profile", "", "Merchant /.well-known/ucp profile URL for UCP-Agent header")
	orderPath := fs.String("order", "", "Order JSON file path or \"-\" for stdin")
	webhookID := fs.String("webhook-id", "", "Explicit Webhook-Id / Idempotency-Key")
	endpoint := fs.String("endpoint", "", "Override destination webhook URL")
	allowLoopback := fs.Bool("allow-insecure-loopback", false, "Allow plain HTTP loopback URLs")
	taxInclusive := fs.Bool("tax-inclusive", false, "Validate tax-inclusive totals")
	useQueryKey := fs.Bool("use-query-key", false, "Send API key as ?key= query param")
	dryRun := fs.Bool("dry-run", false, "Print signed request without sending")
	timeout := fs.Duration("timeout", google.DefaultOrderWebhookTimeout, "Per-attempt HTTP timeout")
	maxRetries := fs.Int("max-retries", 3, "Maximum retries on transient 5xx/network errors")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	pid := strings.TrimSpace(*partnerID)
	ep := strings.TrimSpace(*endpoint)
	if pid == "" && ep == "" {
		_, _ = fmt.Fprintln(stderr, "ucp webhook send: either --partner-id or --endpoint is required")
		return ExitUsage
	}

	apiKey := strings.TrimSpace(*apiKeyFlag)
	if apiKey != "" {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: warning: --api-key exposes secrets in process listings; prefer %s environment variable\n", envGoogleWebhookAPIKey)
	} else {
		apiKey = strings.TrimSpace(os.Getenv(envGoogleWebhookAPIKey))
	}
	if apiKey == "" {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: --api-key or %s environment variable is required\n", envGoogleWebhookAPIKey)
		return ExitUsage
	}
	if strings.TrimSpace(*keyPath) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp webhook send: --key is required")
		return ExitUsage
	}
	if strings.TrimSpace(*kid) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp webhook send: --kid is required")
		return ExitUsage
	}
	if strings.TrimSpace(*orderPath) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp webhook send: --order is required")
		return ExitUsage
	}
	if *timeout <= 0 {
		_, _ = fmt.Fprintln(stderr, "ucp webhook send: --timeout must be positive")
		return ExitUsage
	}
	if *maxRetries < 0 {
		_, _ = fmt.Fprintln(stderr, "ucp webhook send: --max-retries must be >= 0")
		return ExitUsage
	}

	priv, err := loadPrivateKeyPEM(*keyPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: %v\n", err)
		return ExitError
	}

	order, err := loadOrderJSON(*orderPath, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: %v\n", err)
		return ExitError
	}

	if issues := google.ValidateOrderWebhook(order, google.WithTaxInclusivePricing(*taxInclusive)); len(issues) > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: order payload failed Google validation (%d issue(s)):\n", len(issues))
		for _, iss := range issues {
			_, _ = fmt.Fprintf(stderr, "  - %s\n", iss.String())
		}
		return ExitError
	}

	client, err := google.NewOrderWebhookClient(google.OrderWebhookConfig{
		PartnerID:             pid,
		EndpointURL:           ep,
		APIKey:                apiKey,
		APIKeyInQuery:         *useQueryKey,
		KeyID:                 strings.TrimSpace(*kid),
		PrivateKey:            priv,
		MerchantProfileURL:    strings.TrimSpace(*agentProfile),
		Timeout:               *timeout,
		MaxAttempts:           *maxRetries + 1,
		AllowInsecureLoopback: *allowLoopback,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: %s\n", scrubSecret(err.Error(), apiKey))
		return ExitError
	}

	if *dryRun {
		req, payload, err := client.BuildSignedRequest(ctx, order, strings.TrimSpace(*webhookID))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp webhook send: %s\n", scrubSecret(err.Error(), apiKey))
			return ExitError
		}
		safeURL := redactWebhookURL(req.URL, apiKey)
		safeHeaders := redactWebhookHeaders(req.Header, apiKey)

		if *jsonOut {
			if err := writeJSON(stdout, webhookDryRunOutput{
				DryRun:  true,
				Method:  req.Method,
				URL:     safeURL,
				Headers: safeHeaders,
				Body:    json.RawMessage(payload),
			}); err != nil {
				_, _ = fmt.Fprintf(stderr, "ucp webhook send: writing output: %v\n", err)
				return ExitError
			}
			return ExitOK
		}

		_, _ = fmt.Fprintf(stdout, "DRY RUN (no network request sent)\n")
		_, _ = fmt.Fprintf(stdout, "%s %s\n\n", req.Method, safeURL)
		_, _ = fmt.Fprintln(stdout, "Headers:")
		for _, k := range slices.Sorted(maps.Keys(safeHeaders)) {
			_, _ = fmt.Fprintf(stdout, "  %s: %s\n", k, safeHeaders[k])
		}
		prettyBody, err := formatPrettyJSONBytes(payload)
		if err != nil {
			prettyBody = append(slices.Clone(payload), '\n')
		}
		_, _ = fmt.Fprintf(stdout, "\nBody:\n%s", string(prettyBody))
		return ExitOK
	}

	resp, err := client.SendOrder(ctx, order, strings.TrimSpace(*webhookID))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp webhook send: %s\n", scrubSecret(err.Error(), apiKey))
		return ExitError
	}

	safeBody := scrubSecret(strings.TrimSpace(string(resp.Body)), apiKey)
	if *jsonOut {
		if err := writeJSON(stdout, webhookSendOutput{
			StatusCode: resp.StatusCode,
			EventID:    resp.EventID,
			Attempts:   resp.Attempts,
			Body:       safeBody,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp webhook send: writing output: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Webhook delivered successfully\n")
	_, _ = fmt.Fprintf(stdout, "  Status:   HTTP %d\n", resp.StatusCode)
	_, _ = fmt.Fprintf(stdout, "  Event ID: %s\n", resp.EventID)
	_, _ = fmt.Fprintf(stdout, "  Attempts: %d\n", resp.Attempts)
	if safeBody != "" {
		_, _ = fmt.Fprintf(stdout, "  Response: %s\n", safeBody)
	}
	return ExitOK
}

func loadOrderJSON(path string, stdin io.Reader) (*schema.Order, error) {
	raw, err := readInputBytes(path, stdin)
	if err != nil {
		return nil, err
	}
	var order schema.Order
	if err := json.Unmarshal(raw, &order); err != nil {
		return nil, fmt.Errorf("parsing order JSON: %w", err)
	}
	return &order, nil
}

func redactWebhookURL(u *url.URL, secret string) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	if cp.RawQuery != "" {
		q := cp.Query()
		for k := range q {
			if strings.EqualFold(k, "key") || strings.EqualFold(k, "api_key") || strings.EqualFold(k, "apikey") {
				q.Set(k, "REDACTED")
			}
		}
		cp.RawQuery = q.Encode()
	}
	return scrubSecret(discovery.ScrubURLForTelemetry(cp.String()), secret)
}

func redactWebhookHeaders(h http.Header, secret string) map[string]string {
	out := make(map[string]string, len(h))
	for _, k := range slices.Sorted(maps.Keys(h)) {
		vals := h.Values(k)
		if strings.EqualFold(k, google.HeaderGoogAPIKey) || strings.EqualFold(k, "Authorization") || strings.EqualFold(k, google.DefaultAPIKeyHeader) {
			out[k] = "REDACTED"
			continue
		}
		out[k] = scrubSecret(strings.Join(vals, ", "), secret)
	}
	return out
}

func scrubSecret(text, secret string) string {
	if secret == "" || text == "" {
		return text
	}
	out := strings.ReplaceAll(text, secret, "REDACTED")
	escaped := url.QueryEscape(secret)
	if escaped != secret {
		out = strings.ReplaceAll(out, escaped, "REDACTED")
	}
	return out
}
