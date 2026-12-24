package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/google"
)

type mtlsVerifyOutput struct {
	CertPath            string `json:"cert_path"`
	Subject             string `json:"subject"`
	NotAfter            string `json:"not_after"`
	Fingerprint         string `json:"fingerprint"`
	ExpectedFingerprint string `json:"expected_fingerprint"`
	Status              string `json:"status"`
	Match               bool   `json:"match"`
}

func runMTLS(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printMTLSUsage(stderr)
		return ExitUsage
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printMTLSUsage(stdout)
		return ExitOK
	case "verify":
		return runMTLSVerify(rest, stdout, stderr)
	case "nginx":
		return runMTLSNGINX(rest, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ucp mtls: unknown subcommand %q\n\n", sub)
		printMTLSUsage(stderr)
		return ExitUsage
	}
}

func printMTLSUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  ucp mtls <subcommand> [flags]

Google UCP Root CA certificate verification and NGINX mTLS config generation.

Subcommands:
  verify  Verify a local PEM certificate against Google's official UCP Root CA SHA-256 fingerprint
  nginx   Generate an NGINX server block keeping /.well-known/ public and requiring mTLS on UCP APIs

Run "ucp mtls <subcommand> --help" for subcommand flags.
`)
}

func runMTLSVerify(args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp mtls verify --cert <path> [--json]

Verify a local PEM X.509 certificate's SHA-256 fingerprint against Google's
official UCP Root CA fingerprint. Exits 0 on MATCH, 1 on MISMATCH or error.

Flags:
  --cert <path>  Path to PEM-encoded X.509 certificate [required]
  --json         Emit structured JSON output
`)
	}
	fs := newFlagSet("ucp mtls verify")

	certPath := fs.String("cert", "", "Path to PEM certificate file")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp mtls verify: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}
	if strings.TrimSpace(*certPath) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp mtls verify: --cert is required")
		return ExitUsage
	}

	pemBytes, err := readInputBytes(*certPath, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp mtls verify: %v\n", err)
		return ExitError
	}

	// Parse certificate metadata even on fingerprint mismatch so operators can
	// inspect Subject, NotAfter, and actual SHA-256 digest.
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		_, _ = fmt.Fprintln(stderr, "ucp mtls verify: invalid PEM file (expected CERTIFICATE block)")
		return ExitError
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		_, _ = fmt.Fprintln(stderr, "ucp mtls verify: PEM file contains trailing data or multiple certificates; expected a single CERTIFICATE block")
		return ExitError
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp mtls verify: parsing X.509 certificate: %v\n", err)
		return ExitError
	}

	_, verifyErr := google.VerifyRootCACert(pemBytes)
	matched := verifyErr == nil
	status := "MISMATCH"
	if matched {
		status = "MATCH"
	}

	res := mtlsVerifyOutput{
		CertPath:            strings.TrimSpace(*certPath),
		Subject:             cert.Subject.String(),
		NotAfter:            cert.NotAfter.UTC().Format(time.RFC3339),
		Fingerprint:         google.CertSHA256Fingerprint(cert),
		ExpectedFingerprint: google.RootCASHA256Fingerprint,
		Status:              status,
		Match:               matched,
	}

	if *jsonOut {
		if err := writeJSON(stdout, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp mtls verify: writing output: %v\n", err)
			return ExitError
		}
	} else {
		_, _ = fmt.Fprintf(stdout, "Subject:     %s\n", res.Subject)
		_, _ = fmt.Fprintf(stdout, "NotAfter:    %s\n", res.NotAfter)
		_, _ = fmt.Fprintf(stdout, "Fingerprint: %s\n", res.Fingerprint)
		_, _ = fmt.Fprintf(stdout, "Expected:    %s\n", res.ExpectedFingerprint)
		_, _ = fmt.Fprintf(stdout, "Status:      %s\n", res.Status)
	}

	if !matched {
		return ExitError
	}
	return ExitOK
}

func runMTLSNGINX(args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp mtls nginx --domain <fqdn> --cert <path> --key <path> --root-ca <path> --upstream <url> [--rest-path /ucp/v1] [--mcp-path /mcp] [--port 443] [--out <path|->] [--force]

Generate an NGINX TLS 1.3 reverse-proxy configuration that keeps /.well-known/
publicly accessible without client certificates while requiring verified Google
UCP mTLS on UCP API paths.

Flags:
  --domain <fqdn>     Public merchant hostname (e.g. "shop.example.com") [required]
  --cert <path>       Server TLS certificate chain path [required]
  --key <path>        Server TLS private key path [required]
  --root-ca <path>    Google UCP Root CA bundle path [required]
  --upstream <url>    Local backend upstream URL (e.g. "http://127.0.0.1:8080") [required]
  --rest-path <path>  Protected UCP REST API path prefix (default "/ucp/v1")
  --mcp-path <path>   Optional protected UCP MCP endpoint path (e.g. "/mcp")
  --port <port>       HTTPS listen port (default 443)
  --out <path|->      Output file path or "-" for stdout (default "-")
  --force             Overwrite existing output file
`)
	}
	fs := newFlagSet("ucp mtls nginx")

	domain := fs.String("domain", "", "Public merchant hostname")
	certPath := fs.String("cert", "", "Server TLS certificate path")
	keyPath := fs.String("key", "", "Server TLS private key path")
	rootCA := fs.String("root-ca", "", "Google UCP Root CA bundle path")
	upstream := fs.String("upstream", "", "Local upstream backend URL")
	restPath := fs.String("rest-path", "/ucp/v1", "Protected UCP REST API path prefix")
	mcpPath := fs.String("mcp-path", "", "Optional protected UCP MCP endpoint path")
	port := fs.Int("port", 443, "HTTPS listen port")
	outPath := fs.String("out", "-", "Output file path or \"-\" for stdout")
	force := fs.Bool("force", false, "Overwrite existing output file")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp mtls nginx: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	var missing []string
	if strings.TrimSpace(*domain) == "" {
		missing = append(missing, "--domain")
	}
	if strings.TrimSpace(*certPath) == "" {
		missing = append(missing, "--cert")
	}
	if strings.TrimSpace(*keyPath) == "" {
		missing = append(missing, "--key")
	}
	if strings.TrimSpace(*rootCA) == "" {
		missing = append(missing, "--root-ca")
	}
	if strings.TrimSpace(*upstream) == "" {
		missing = append(missing, "--upstream")
	}
	if len(missing) > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp mtls nginx: missing required flag(s): %s\n", strings.Join(missing, ", "))
		return ExitUsage
	}

	rendered, err := google.GenerateNGINXMTLSConfig(google.NGINXMTLSConfig{
		ServerName:   strings.TrimSpace(*domain),
		ListenPort:   *port,
		SSLCertPath:  strings.TrimSpace(*certPath),
		SSLKeyPath:   strings.TrimSpace(*keyPath),
		ClientCAPath: strings.TrimSpace(*rootCA),
		UpstreamURL:  strings.TrimSpace(*upstream),
		UCPBasePath:  strings.TrimSpace(*restPath),
		MCPPath:      strings.TrimSpace(*mcpPath),
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp mtls nginx: %v\n", err)
		return ExitError
	}

	target := strings.TrimSpace(*outPath)
	if target == "" || target == "-" {
		if _, err := io.WriteString(stdout, rendered); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp mtls nginx: writing stdout: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	if err := writeFileChecked(target, []byte(rendered), 0o644, *force); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp mtls nginx: %v\n", err)
		return ExitError
	}
	_, _ = fmt.Fprintf(stdout, "Wrote NGINX mTLS config to %s\n", target)
	return ExitOK
}
