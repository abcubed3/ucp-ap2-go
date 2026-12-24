package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/google"
)

func runValidate(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp validate --profile <path|-> [--mode <mode>] [--allow-insecure-loopback] [--json]
  ucp validate --url <baseURL> [--mode <mode>] [--smoke] [--allow-insecure-loopback] [--timeout 15s] [--json]

Validate Google UCP merchant readiness for a local profile JSON document or a
live merchant endpoint. Exits 0 if all checks pass (warnings allowed), or 1 on
any blocking failure.

Flags:
  --profile <path|->         Local /.well-known/ucp JSON file (or "-" for stdin)
  --url <baseURL>            Live merchant origin URL (e.g. "https://shop.example.com")
  --mode <mode>              Integration mode: native-checkout, cart, full (default "native-checkout")
  --smoke                    Run a live transport binding smoke check against --url
  --allow-insecure-loopback  Allow plain HTTP loopback URLs (localhost/127.0.0.1/::1) for local dev
  --timeout <duration>       HTTP request timeout for live validation (default 15s)
  --json                     Emit machine-readable JSON ValidationReport
`)
	}
	fs := newFlagSet("ucp validate")

	profilePath := fs.String("profile", "", "Local /.well-known/ucp JSON file (or \"-\" for stdin)")
	targetURL := fs.String("url", "", "Live merchant base URL")
	modeFlag := fs.String("mode", "native-checkout", "Integration mode: native-checkout, cart, full")
	smoke := fs.Bool("smoke", false, "Run live smoke check against --url")
	allowLoopback := fs.Bool("allow-insecure-loopback", false, "Allow plain HTTP loopback URLs for local dev")
	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")
	jsonOut := fs.Bool("json", false, "Emit JSON ValidationReport")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp validate: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	profArg := strings.TrimSpace(*profilePath)
	urlArg := strings.TrimSpace(*targetURL)
	if (profArg == "" && urlArg == "") || (profArg != "" && urlArg != "") {
		_, _ = fmt.Fprintln(stderr, "ucp validate: specify exactly one of --profile or --url")
		return ExitUsage
	}
	if *smoke && urlArg == "" {
		_, _ = fmt.Fprintln(stderr, "ucp validate: --smoke requires --url")
		return ExitUsage
	}
	if *timeout <= 0 {
		_, _ = fmt.Fprintln(stderr, "ucp validate: --timeout must be positive")
		return ExitUsage
	}

	mode, err := parseMode(*modeFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp validate: %v\n", err)
		return ExitUsage
	}

	var report *google.ValidationReport
	if profArg != "" {
		raw, err := readInputBytes(profArg, stdin)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp validate: %v\n", err)
			return ExitError
		}
		report = google.ValidateProfileJSON(
			raw,
			google.WithValidateMode(mode),
			google.WithValidateAllowInsecureLoopback(*allowLoopback),
		)
		report.Target = profArg
	} else {
		report, err = google.ValidateEndpoint(
			ctx,
			urlArg,
			google.WithValidateMode(mode),
			google.WithSmokeTest(*smoke),
			google.WithValidateAllowInsecureLoopback(*allowLoopback),
			google.WithValidateTimeout(*timeout),
		)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp validate: %v\n", err)
			return ExitError
		}
	}

	if *jsonOut {
		if err := writeJSON(stdout, report); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp validate: writing JSON report: %v\n", err)
			return ExitError
		}
	} else {
		renderValidationReport(stdout, report)
	}

	if !report.OK() {
		return ExitError
	}
	return ExitOK
}

func renderValidationReport(w io.Writer, report *google.ValidationReport) {
	if report == nil {
		_, _ = fmt.Fprintln(w, "No validation results.")
		return
	}
	if report.Target != "" {
		_, _ = fmt.Fprintf(w, "Target:  %s\n", report.Target)
	}
	if report.Mode != "" {
		_, _ = fmt.Fprintf(w, "Mode:    %s\n", report.Mode)
	}
	if report.Version != "" {
		_, _ = fmt.Fprintf(w, "Version: %s\n", report.Version)
	}
	_, _ = fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "STATUS\tCHECK\tMESSAGE")
	for _, c := range report.Checks {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", strings.ToUpper(string(c.Severity)), c.Name, c.Message)
	}
	_ = tw.Flush()

	var notes []string
	for _, c := range report.Checks {
		if c.Severity != google.SeverityFail && c.Severity != google.SeverityWarn {
			continue
		}
		var b strings.Builder
		_, _ = fmt.Fprintf(&b, "  - [%s] %s", strings.ToUpper(string(c.Severity)), c.Name)
		if c.Detail != "" {
			_, _ = fmt.Fprintf(&b, ": %s", c.Detail)
		}
		if hint := remediationHint(c.Name); hint != "" {
			_, _ = fmt.Fprintf(&b, "\n      Hint: %s", hint)
		}
		notes = append(notes, b.String())
	}
	if len(notes) > 0 {
		_, _ = fmt.Fprintln(w, "\nDiagnostics & Remediation:")
		for _, n := range notes {
			_, _ = fmt.Fprintln(w, n)
		}
	}

	status := "READY"
	if !report.OK() {
		status = "FAILED"
	}
	_, _ = fmt.Fprintf(w, "\nResult: %s (%d passed, %d warnings, %d failed)\n",
		status, report.PassCount(), report.WarnCount(), report.FailCount())
}

func remediationHint(checkName string) string {
	switch checkName {
	case "https_scheme":
		return "Use an https:// merchant origin with TLS 1.3 (or pass --allow-insecure-loopback for localhost testing)."
	case "well_known_public":
		return "Exempt /.well-known/* from API keys, OAuth, WAF challenges, and mTLS (see `ucp mtls nginx`)."
	case "signing_keys":
		return "Generate an ECDSA P-256 signing keypair with `ucp keygen` and publish its public JWK under keys/signing_keys."
	case "google_pay_handler":
		return "Declare a valid com.google.pay entry (version 2026-01-23, PAN_ONLY) in ucp.payment_handlers."
	case "google_pay_environment":
		return `Switch com.google.pay config.environment from "TEST" to "PRODUCTION" with live credentials before go-live.`
	case "capability_checkout":
		return "Declare dev.ucp.shopping.checkout in ucp.capabilities for Native Checkout."
	case "capability_order":
		return "Declare dev.ucp.shopping.order in ucp.capabilities so Google can associate Order Lifecycle webhooks."
	case "capability_cart":
		return "Declare dev.ucp.shopping.cart in ucp.capabilities for Universal Cart handoff."
	case "shopping_service":
		return "Declare a dev.ucp.shopping service binding with a valid REST or MCP endpoint URL."
	case "oauth_metadata":
		return "Serve valid RFC 8414 JSON publicly at /.well-known/oauth-authorization-server."
	case "ucp_version":
		return "Upgrade ucp.version to 2026-04-08 or 2026-08-25."
	default:
		return ""
	}
}
