// Package cli implements the testable command-line logic for the ucp merchant
// integration CLI.
package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/google"
)

// Exit codes returned by Run.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

const (
	maxInputBytes   = 10 << 20 // 10 MiB safety bound for CLI input files/stdin
	maxKeyFileBytes = 1 << 20  // 1 MiB safety bound for PEM private key files
)

// Version is the CLI version string. Build scripts may override it via
// -ldflags "-X github.com/abcubed3/ucp-ap2-go/ucp/internal/cli.Version=vX.Y.Z".
var Version = "dev"

func resolvedCLIVersion() string {
	if v := strings.TrimSpace(Version); v != "" && v != "dev" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// Run executes the ucp CLI with the given arguments and I/O streams, returning
// an exit code (ExitOK, ExitError, or ExitUsage) without calling os.Exit.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	if len(args) == 0 {
		printRootUsage(stderr)
		return ExitUsage
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "-h", "--help", "help":
		if len(rest) > 0 {
			return runHelpSubcommand(ctx, rest[0], stdin, stdout, stderr)
		}
		printRootUsage(stdout)
		return ExitOK
	case "keygen":
		return runKeygen(rest, stdout, stderr)
	case "init":
		return runInit(rest, stdout, stderr)
	case "validate":
		return runValidate(ctx, rest, stdin, stdout, stderr)
	case "webhook":
		return runWebhook(ctx, rest, stdin, stdout, stderr)
	case "feed":
		return runFeed(rest, stdin, stdout, stderr)
	case "mtls":
		return runMTLS(rest, stdout, stderr)
	case "serve":
		return runServe(ctx, rest, stdout, stderr)
	case "version", "--version", "-v":
		return runVersion(rest, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ucp: unknown command %q\n\n", cmd)
		printRootUsage(stderr)
		return ExitUsage
	}
}

func runHelpSubcommand(ctx context.Context, sub string, stdin io.Reader, stdout, stderr io.Writer) int {
	switch sub {
	case "keygen", "init", "validate", "webhook", "feed", "mtls", "serve", "version":
		return Run(ctx, []string{sub, "--help"}, stdin, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ucp: unknown help topic %q\n\n", sub)
		printRootUsage(stderr)
		return ExitUsage
	}
}

func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `ucp - Google Universal Commerce Protocol (UCP) merchant integration CLI

Usage:
  ucp <command> [flags]

Commands:
  keygen    Generate an ECDSA P-256 signing keypair (PEM + public JWK)
  init      Scaffold a Google UCP merchant profile and config directory
  validate  Validate a local UCP profile JSON or live merchant endpoint
  webhook   Validate or send signed Google Order Lifecycle webhooks
  feed      Generate or validate Merchant Center native_commerce TSV feeds
  mtls      Verify Google UCP Root CA certificate or generate NGINX mTLS config
  serve     Run a local Google UCP sandbox/dev reference merchant server
  version   Print CLI, UCP, and AP2 specification versions

Run "ucp <command> --help" for command-specific flags and examples.
`)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parseFlags parses args using fs, writing usage to stdout on --help/-h
// (returning ExitOK, true) or diagnostics + usage to stderr on parse errors
// (returning ExitUsage, true).
func parseFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usage func(io.Writer)) (code int, done bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return ExitOK, true
		}
		_, _ = fmt.Fprintf(stderr, "%s: %v\n\n", fs.Name(), err)
		usage(stderr)
		return ExitUsage, true
	}
	return ExitOK, false
}

func parseMode(raw string) (google.Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "native-checkout", "native_checkout":
		return google.ModeNativeCheckout, nil
	case "cart":
		return google.ModeCart, nil
	case "full":
		return google.ModeFull, nil
	default:
		return "", fmt.Errorf("invalid --mode %q (expected native-checkout, cart, or full)", raw)
	}
}

func parseGooglePayEnv(raw string) (google.GooglePayEnvironment, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(google.GooglePayEnvTest):
		return google.GooglePayEnvTest, nil
	case string(google.GooglePayEnvProduction):
		return google.GooglePayEnvProduction, nil
	default:
		return "", fmt.Errorf("invalid --gpay-env %q (expected TEST or PRODUCTION)", raw)
	}
}

func parseUCPProfileVersion(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case google.Version20260408:
		return google.Version20260408, nil
	case google.Version20260825:
		return google.Version20260825, nil
	default:
		return "", fmt.Errorf("invalid --ucp-version %q (expected %s or %s)", raw, google.Version20260408, google.Version20260825)
	}
}

func normalizeDomainToBaseURL(raw string, allowInsecureLoopback bool) (baseURL, host string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("domain is required")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	parsed, err := discovery.ValidateURLWithOptions(trimmed, discovery.URLValidationOptions{
		AllowInsecureLoopback: allowInsecureLoopback,
	})
	if err != nil {
		return "", "", err
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", "", fmt.Errorf("domain/base URL %q must not include a path (use --rest-path / --mcp-path instead)", discovery.ScrubURLForTelemetry(raw))
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", fmt.Errorf("domain/base URL %q must not include a query or fragment", discovery.ScrubURLForTelemetry(raw))
	}
	origin := parsed.Scheme + "://" + parsed.Host
	return origin, parsed.Hostname(), nil
}

func joinOriginAndPath(origin, p string) string {
	if p == "" || p == "/" {
		return origin
	}
	return origin + p
}

func isLoopbackHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func encodePrivateKeyPEM(priv *ecdsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("nil ECDSA private key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshaling PKCS#8 private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

func loadPrivateKeyPEM(path string) (*ecdsa.PrivateKey, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("private key path is required")
	}
	if trimmed == "-" {
		return nil, errors.New(`private key path cannot be stdin ("-")`)
	}
	cleanPath := filepath.Clean(trimmed)
	if cleanPath == "." {
		return nil, errors.New("private key path is required")
	}
	if info, statErr := os.Stat(cleanPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("private key path %s must be a regular file", cleanPath)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("private key file %s permissions %#o are too permissive (expected 0600)", cleanPath, info.Mode().Perm())
		}
	}
	pemBytes, err := readInputBytesBounded(cleanPath, nil, maxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("reading private key %s: %w", cleanPath, err)
	}
	return parseP256PrivateKeyPEM(pemBytes)
}

func parseP256PrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found in private key file")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("private key file contains unexpected trailing PEM data; expected a single key block")
	}
	var rawKey any
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing PKCS#8 private key: %w", err)
		}
		rawKey = k
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing EC private key: %w", err)
		}
		rawKey = k
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q (expected PRIVATE KEY or EC PRIVATE KEY)", block.Type)
	}

	ecPriv, ok := rawKey.(*ecdsa.PrivateKey)
	if !ok || ecPriv == nil {
		return nil, fmt.Errorf("UCP RFC 9421 requires an ECDSA P-256 private key (got %T)", rawKey)
	}
	if ecPriv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("UCP RFC 9421 requires ECDSA curve P-256 (got %s)", ecPriv.Curve.Params().Name)
	}
	return ecPriv, nil
}

func ensureCanWrite(path string, force bool) error {
	cleanPath := filepath.Clean(path)
	if !force {
		if _, err := os.Stat(cleanPath); err == nil {
			return fmt.Errorf("file %s already exists (pass --force to overwrite)", cleanPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("checking %s: %w", cleanPath, err)
		}
	}
	return nil
}

func writeFileChecked(path string, data []byte, perm os.FileMode, force bool) error {
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}

	if !force {
		f, err := os.OpenFile(cleanPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // #nosec G304,G302 -- user-selected CLI output path with explicit mode (0600 for keys, 0644 for public docs)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("file %s already exists (pass --force to overwrite)", cleanPath)
			}
			return fmt.Errorf("creating %s: %w", cleanPath, err)
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			_ = os.Remove(cleanPath)
			return fmt.Errorf("setting permissions on %s: %w", cleanPath, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(cleanPath)
			return fmt.Errorf("writing %s: %w", cleanPath, err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(cleanPath)
			return fmt.Errorf("closing %s: %w", cleanPath, err)
		}
		return nil
	}

	// Atomic overwrite via temp file (created with 0600 by os.CreateTemp) so
	// private keys are never exposed with wider permissions during --force.
	tmpFile, err := os.CreateTemp(dir, ".ucp-tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = os.Remove(tmpPath)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return fmt.Errorf("writing temp file for %s: %w", cleanPath, err)
	}
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return fmt.Errorf("setting permissions on %s: %w", cleanPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return fmt.Errorf("closing temp file for %s: %w", cleanPath, err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		cleanupTmp()
		return fmt.Errorf("replacing %s: %w", cleanPath, err)
	}
	return nil
}

func readInputBytes(path string, stdin io.Reader) ([]byte, error) {
	return readInputBytesBounded(path, stdin, maxInputBytes)
}

func readInputBytesBounded(path string, stdin io.Reader, limit int64) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("input path is required")
	}
	if trimmed == "-" {
		if stdin == nil {
			return nil, errors.New(`stdin ("-") is not supported for this flag`)
		}
		data, err := io.ReadAll(io.LimitReader(stdin, limit+1))
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("stdin input exceeds maximum size of %d bytes", limit)
		}
		return data, nil
	}
	cleanPath := filepath.Clean(trimmed)
	f, err := os.Open(cleanPath) // #nosec G304 -- CLI reads user-specified input path
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", cleanPath, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", cleanPath, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file %s exceeds maximum size of %d bytes", cleanPath, limit)
	}
	return data, nil
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func formatPrettyJSONBytes(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimSpace(raw), "", "  "); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func writeJSON(w io.Writer, v any) error {
	b, err := marshalPrettyJSON(v)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
