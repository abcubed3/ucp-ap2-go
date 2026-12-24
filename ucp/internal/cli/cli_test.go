package cli_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ap2"
	"github.com/abcubed3/ucp-ap2-go/ucp"
	"github.com/abcubed3/ucp-ap2-go/ucp/google"
	"github.com/abcubed3/ucp-ap2-go/ucp/internal/cli"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

func runCLI(t *testing.T, args []string, stdin string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = cli.Run(t.Context(), args, strings.NewReader(stdin), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestRootHelpAndUsageErrors(t *testing.T) {
	// No args -> usage exit code 2.
	code, _, stderr := runCLI(t, nil, "")
	if code != cli.ExitUsage {
		t.Fatalf("no args exit = %d, want %d", code, cli.ExitUsage)
	}
	if !strings.Contains(stderr, "Usage:") {
		t.Fatalf("expected usage on stderr, got %q", stderr)
	}

	// Unknown command -> usage exit code 2.
	code, _, stderr = runCLI(t, []string{"bogus"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("unknown cmd exit = %d, want %d", code, cli.ExitUsage)
	}
	if !strings.Contains(stderr, `unknown command "bogus"`) {
		t.Fatalf("unexpected stderr: %q", stderr)
	}

	// Global help and per-subcommand help -> exit code 0.
	code, stdout, _ := runCLI(t, []string{"--help"}, "")
	if code != cli.ExitOK || !strings.Contains(stdout, "keygen") {
		t.Fatalf("--help failed: code=%d stdout=%q", code, stdout)
	}
	for _, sub := range []string{"keygen", "init", "validate", "webhook", "feed", "mtls", "serve", "version"} {
		code, stdout, _ = runCLI(t, []string{"help", sub}, "")
		if code != cli.ExitOK || !strings.Contains(stdout, "Usage:") {
			t.Fatalf("help %s failed: code=%d stdout=%q", sub, code, stdout)
		}
		code, stdout, stderr = runCLI(t, []string{sub, "--help"}, "")
		if code != cli.ExitOK || !strings.Contains(stdout, "Usage:") || stderr != "" {
			t.Fatalf("%s --help failed: code=%d stdout=%q stderr=%q", sub, code, stdout, stderr)
		}
	}

	// Unknown help topic -> exit 2.
	code, _, _ = runCLI(t, []string{"help", "nope"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("help nope exit = %d, want 2", code)
	}
}

func TestVersionSubcommand(t *testing.T) {
	code, stdout, stderr := runCLI(t, []string{"version"}, "")
	if code != cli.ExitOK {
		t.Fatalf("version exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, ucp.SpecVersion) || !strings.Contains(stdout, ap2.SpecVersion) {
		t.Fatalf("version output missing spec versions: %s", stdout)
	}

	code, stdout, stderr = runCLI(t, []string{"version", "--json"}, "")
	if code != cli.ExitOK {
		t.Fatalf("version --json exit=%d stderr=%s", code, stderr)
	}
	var payload struct {
		CLIVersion            string   `json:"cli_version"`
		UCPSpecVersion        string   `json:"ucp_spec_version"`
		AP2SpecVersion        string   `json:"ap2_spec_version"`
		GoogleProfileVersions []string `json:"google_profile_versions"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("decode version JSON: %v\n%s", err, stdout)
	}
	if payload.UCPSpecVersion != ucp.SpecVersion || payload.AP2SpecVersion != ap2.SpecVersion {
		t.Fatalf("unexpected version payload: %+v", payload)
	}
	if len(payload.GoogleProfileVersions) < 2 {
		t.Fatalf("expected multiple google_profile_versions, got %+v", payload.GoogleProfileVersions)
	}

	// Extra arg -> exit 2.
	code, _, _ = runCLI(t, []string{"version", "extra"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("version extra exit = %d, want 2", code)
	}
}

func TestKeygenSubcommand(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "merchant.pem")
	jwkPath := filepath.Join(tmp, "merchant.jwk.json")

	// Missing --out-key -> exit 2.
	code, _, stderr := runCLI(t, []string{"keygen"}, "")
	if code != cli.ExitUsage || !strings.Contains(stderr, "--out-key") {
		t.Fatalf("missing --out-key: code=%d stderr=%s", code, stderr)
	}

	// Generate key to file and JWK to stdout.
	code, stdout, stderr := runCLI(t, []string{"keygen", "--kid", "shop-k1", "--out-key", keyPath}, "")
	if code != cli.ExitOK {
		t.Fatalf("keygen exit=%d stderr=%s", code, stderr)
	}

	// Verify 0600 permissions on private key.
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %04o, want 0600", info.Mode().Perm())
	}

	// Verify stdout contains valid ECDSA P-256 JWK.
	var jwk schema.SigningKey
	if err := json.Unmarshal([]byte(stdout), &jwk); err != nil {
		t.Fatalf("unmarshal stdout JWK: %v\n%s", err, stdout)
	}
	if jwk.Kid != "shop-k1" || jwk.Kty != "EC" || jwk.Crv != "P-256" {
		t.Fatalf("unexpected JWK: %+v", jwk)
	}
	if _, err := signing.JWKToECDSAPublicKey(jwk); err != nil {
		t.Fatalf("JWKToECDSAPublicKey: %v", err)
	}

	// Refuses to overwrite existing key without --force.
	code, _, stderr = runCLI(t, []string{"keygen", "--out-key", keyPath, "--out-jwk", jwkPath}, "")
	if code != cli.ExitError || !strings.Contains(stderr, "--force") {
		t.Fatalf("expected overwrite error without --force: code=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(jwkPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to be created on aborted overwrite", jwkPath)
	}

	// Succeeds with --force and --out-jwk + --json.
	code, stdout, stderr = runCLI(t, []string{"keygen", "--kid", "shop-k2", "--out-key", keyPath, "--out-jwk", jwkPath, "--force", "--json"}, "")
	if code != cli.ExitOK {
		t.Fatalf("keygen --force exit=%d stderr=%s", code, stderr)
	}
	jwkInfo, err := os.Stat(jwkPath)
	if err != nil {
		t.Fatalf("stat jwk: %v", err)
	}
	if runtime.GOOS != "windows" && jwkInfo.Mode().Perm() != 0o644 {
		t.Fatalf("public JWK mode = %04o, want 0644", jwkInfo.Mode().Perm())
	}
	var res struct {
		KeyID   string            `json:"kid"`
		KeyFile string            `json:"key_file"`
		JWKFile string            `json:"jwk_file"`
		JWK     schema.SigningKey `json:"jwk"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode keygen JSON: %v", err)
	}
	if res.KeyID != "shop-k2" || res.JWKFile != jwkPath {
		t.Fatalf("unexpected keygen JSON output: %+v", res)
	}
}

func TestInitAndValidateOffline(t *testing.T) {
	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "merchant-cfg")

	// Missing --domain -> exit 2.
	code, _, _ := runCLI(t, []string{"init", "--out-dir", outDir}, "")
	if code != cli.ExitUsage {
		t.Fatalf("init without --domain exit=%d, want 2", code)
	}

	// PRODUCTION without gateway flags -> exit 2.
	code, _, stderr := runCLI(t, []string{
		"init", "--domain", "shop.example.com", "--gpay-env", "PRODUCTION", "--out-dir", outDir,
	}, "")
	if code != cli.ExitUsage || !strings.Contains(stderr, "--gpay-merchant-id") {
		t.Fatalf("init PRODUCTION missing gpay flags: code=%d stderr=%s", code, stderr)
	}

	// Full scaffold with NGINX mTLS + sample feed + MCP.
	code, stdout, stderr := runCLI(t, []string{
		"init",
		"--domain", "shop.example.com",
		"--out-dir", outDir,
		"--mode", "full",
		"--ucp-version", "2026-04-08",
		"--rest-path", "/ucp/v1",
		"--mcp-path", "/mcp",
		"--with-nginx-mtls",
		"--with-sample-feed",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "Next steps:") {
		t.Fatalf("expected next-steps checklist in stdout: %s", stdout)
	}

	// Verify expected files and private key permissions.
	for _, name := range []string{
		"signing-key.pem",
		"signing-key.jwk.json",
		"ucp-profile.json",
		"merchant-config.json",
		"nginx-mtls.conf",
		"native-commerce-feed.tsv",
	} {
		p := filepath.Join(outDir, name)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected generated file %s: %v", p, err)
		}
		if name == "signing-key.pem" && runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("signing-key.pem mode = %04o, want 0600", info.Mode().Perm())
		}
	}

	// Re-running init without --force must fail cleanly.
	code, _, stderr = runCLI(t, []string{"init", "--domain", "shop.example.com", "--out-dir", outDir}, "")
	if code != cli.ExitError || !strings.Contains(stderr, "--force") {
		t.Fatalf("expected overwrite guard on init: code=%d stderr=%s", code, stderr)
	}

	// Validate generated profile JSON offline in text and JSON modes.
	profilePath := filepath.Join(outDir, "ucp-profile.json")
	code, stdout, stderr = runCLI(t, []string{"validate", "--profile", profilePath, "--mode", "full"}, "")
	if code != cli.ExitOK {
		t.Fatalf("validate offline exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "Result: READY") {
		t.Fatalf("expected READY in validate output: %s", stdout)
	}

	code, stdout, stderr = runCLI(t, []string{"validate", "--profile", profilePath, "--mode", "full", "--json"}, "")
	if code != cli.ExitOK {
		t.Fatalf("validate --json exit=%d stderr=%s", code, stderr)
	}
	var report google.ValidationReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("unmarshal validate report: %v\n%s", err, stdout)
	}
	if !report.OK() || report.Version != google.Version20260408 {
		t.Fatalf("unexpected validation report: %+v", report)
	}

	// Validate generated sample feed TSV passes `ucp feed validate`.
	feedPath := filepath.Join(outDir, "native-commerce-feed.tsv")
	code, stdout, stderr = runCLI(t, []string{"feed", "validate", "--in", feedPath, "--json"}, "")
	if code != cli.ExitOK {
		t.Fatalf("feed validate sample exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}

	// Init using existing --jwk + PRODUCTION + 2026-08-25 produces zero warnings.
	prodDir := filepath.Join(tmp, "prod-cfg")
	existingJWK := filepath.Join(outDir, "signing-key.jwk.json")
	code, stdout, stderr = runCLI(t, []string{
		"init",
		"--domain", "https://prod.example.com",
		"--out-dir", prodDir,
		"--mode", "native-checkout",
		"--ucp-version", "2026-08-25",
		"--gpay-env", "PRODUCTION",
		"--gpay-merchant-id", "BCR2DN4T12345678",
		"--gpay-merchant-name", "Prod Shop",
		"--gpay-gateway", "stripe",
		"--gpay-gateway-merchant-id", "acct_live_123",
		"--jwk", existingJWK,
		"--json",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("init prod exit=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(prodDir, "signing-key.pem")); !os.IsNotExist(err) {
		t.Fatal("expected signing-key.pem NOT to be generated when --jwk is supplied")
	}
	var initOut struct {
		Validation google.ValidationReport `json:"validation"`
	}
	if err := json.Unmarshal([]byte(stdout), &initOut); err != nil {
		t.Fatalf("decode init JSON: %v", err)
	}
	if !initOut.Validation.OK() || initOut.Validation.WarnCount() != 0 {
		t.Fatalf("expected 0 warnings for PRODUCTION profile, got %+v", initOut.Validation)
	}
}

func TestValidateFailureAndUsage(t *testing.T) {
	// Neither --profile nor --url -> exit 2.
	code, _, _ := runCLI(t, []string{"validate"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("validate no target exit=%d, want 2", code)
	}
	// Both --profile and --url -> exit 2.
	code, _, _ = runCLI(t, []string{"validate", "--profile", "a.json", "--url", "https://shop.example.com"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("validate both targets exit=%d, want 2", code)
	}
	// --smoke with --profile -> exit 2.
	code, _, _ = runCLI(t, []string{"validate", "--profile", "-", "--smoke"}, "{}")
	if code != cli.ExitUsage {
		t.Fatalf("validate --smoke with --profile exit=%d, want 2", code)
	}

	// Invalid profile JSON via stdin -> exit 1 with remediation hints.
	badProfile := `{"ucp":{"version":"2026-08-25","services":{},"capabilities":{},"payment_handlers":{}}}`
	code, stdout, _ := runCLI(t, []string{"validate", "--profile", "-", "--mode", "native-checkout"}, badProfile)
	if code != cli.ExitError {
		t.Fatalf("invalid profile exit=%d, want 1", code)
	}
	if !strings.Contains(stdout, "Result: FAILED") || !strings.Contains(stdout, "Hint:") {
		t.Fatalf("expected FAILED and Hint in output: %s", stdout)
	}
}

func TestFeedSubcommands(t *testing.T) {
	tmp := t.TempDir()

	// Generate from --items to file, then validate.
	tsvPath := filepath.Join(tmp, "feed.tsv")
	code, stdout, stderr := runCLI(t, []string{
		"feed", "generate",
		"--items", "sku-1:true:true,sku-2:item-b:false:true",
		"--out", tsvPath,
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("feed generate --items exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "Wrote 2 row(s)") {
		t.Fatalf("unexpected stdout: %s", stdout)
	}

	code, stdout, stderr = runCLI(t, []string{"feed", "validate", "--in", tsvPath, "--json"}, "")
	if code != cli.ExitOK {
		t.Fatalf("feed validate exit=%d stderr=%s", code, stderr)
	}
	var valOut struct {
		Valid     bool `json:"valid"`
		ValidRows int  `json:"valid_rows"`
	}
	if err := json.Unmarshal([]byte(stdout), &valOut); err != nil {
		t.Fatalf("decode feed validate JSON: %v", err)
	}
	if !valOut.Valid || valOut.ValidRows != 2 {
		t.Fatalf("unexpected feed validate output: %+v", valOut)
	}

	// Generate from CSV input.
	csvPath := filepath.Join(tmp, "items.csv")
	csvContent := "id,merchant_item_id,checkout_eligibility,cart_eligibility\nsku-a,m-a,true,false\nsku-b,,false,true\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	code, tsvOut, stderr := runCLI(t, []string{"feed", "generate", "--in", csvPath}, "")
	if code != cli.ExitOK {
		t.Fatalf("feed generate CSV exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(tsvOut, "sku-a\tm-a\tTRUE:FALSE") {
		t.Fatalf("unexpected TSV from CSV: %q", tsvOut)
	}

	// Generate from JSON input via stdin.
	jsonIn := `[{"id":"j1","checkout_eligibility":true,"cart_eligibility":true}]`
	code, tsvOut, stderr = runCLI(t, []string{"feed", "generate", "--in", "-"}, jsonIn)
	if code != cli.ExitOK {
		t.Fatalf("feed generate JSON exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(tsvOut, "j1\tTRUE:TRUE") {
		t.Fatalf("unexpected TSV from JSON: %q", tsvOut)
	}

	// Validate invalid TSV (duplicate ID + invalid value) -> exit 1.
	badTSV := "id\tnative_commerce(checkout_eligibility:cart_eligibility)\nsku-1\tTRUE:TRUE\nsku-1\tMAYBE:NO\n"
	code, stdout, _ = runCLI(t, []string{"feed", "validate", "--in", "-"}, badTSV)
	if code != cli.ExitError {
		t.Fatalf("bad TSV exit=%d, want 1", code)
	}
	if !strings.Contains(stdout, "duplicate_id") || !strings.Contains(stdout, "invalid_native_commerce") {
		t.Fatalf("expected duplicate_id and invalid_native_commerce in output: %s", stdout)
	}

	// Usage error when neither --in nor --items is given.
	code, _, _ = runCLI(t, []string{"feed", "generate"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("feed generate no input exit=%d, want 2", code)
	}
}

func TestMTLSSubcommands(t *testing.T) {
	tmp := t.TempDir()

	// Create a self-signed test cert (fingerprint will MISMATCH Google Root CA).
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Root CA", Organization: []string{"Example"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(tmp, "test-root.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify mismatch exits 1 and prints Subject, NotAfter, Fingerprint, MISMATCH.
	code, stdout, stderr := runCLI(t, []string{"mtls", "verify", "--cert", certPath}, "")
	if code != cli.ExitError {
		t.Fatalf("mtls verify mismatch exit=%d, want 1 (stderr=%s)", code, stderr)
	}
	for _, want := range []string{"Subject:", "NotAfter:", "Fingerprint:", "MISMATCH", google.RootCASHA256Fingerprint} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("mtls verify output missing %q:\n%s", want, stdout)
		}
	}

	// JSON output on mismatch.
	code, stdout, _ = runCLI(t, []string{"mtls", "verify", "--cert", certPath, "--json"}, "")
	if code != cli.ExitError {
		t.Fatalf("mtls verify --json mismatch exit=%d, want 1", code)
	}
	var verifyOut struct {
		Status string `json:"status"`
		Match  bool   `json:"match"`
	}
	if err := json.Unmarshal([]byte(stdout), &verifyOut); err != nil {
		t.Fatalf("decode mtls verify JSON: %v", err)
	}
	if verifyOut.Match || verifyOut.Status != "MISMATCH" {
		t.Fatalf("unexpected mtls verify JSON: %+v", verifyOut)
	}

	// NGINX config generation to stdout and to file.
	nginxPath := filepath.Join(tmp, "nginx.conf")
	code, stdout, stderr = runCLI(t, []string{
		"mtls", "nginx",
		"--domain", "shop.example.com",
		"--cert", "/etc/ssl/certs/shop.crt",
		"--key", "/etc/ssl/private/shop.key",
		"--root-ca", "/etc/ssl/certs/google_ucp_root_ca.crt",
		"--upstream", "http://127.0.0.1:8080",
		"--rest-path", "/ucp/v1/",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("mtls nginx stdout exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "location ^~ /.well-known/") || !strings.Contains(stdout, "location ^~ /ucp/v1/") {
		t.Fatalf("unexpected NGINX output:\n%s", stdout)
	}

	code, _, stderr = runCLI(t, []string{
		"mtls", "nginx",
		"--domain", "shop.example.com",
		"--cert", "/etc/ssl/certs/shop.crt",
		"--key", "/etc/ssl/private/shop.key",
		"--root-ca", "/etc/ssl/certs/google_ucp_root_ca.crt",
		"--upstream", "http://127.0.0.1:8080",
		"--out", nginxPath,
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("mtls nginx file exit=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(nginxPath); err != nil {
		t.Fatalf("expected nginx file: %v", err)
	}

	// Missing required flags -> exit 2.
	code, _, _ = runCLI(t, []string{"mtls", "nginx", "--domain", "shop.example.com"}, "")
	if code != cli.ExitUsage {
		t.Fatalf("mtls nginx missing flags exit=%d, want 2", code)
	}

	// Trailing second PEM cert must be rejected even if concatenated.
	bundledPath := filepath.Join(tmp, "bundled.crt")
	if err := os.WriteFile(bundledPath, append(append([]byte(nil), pemBytes...), pemBytes...), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, []string{"mtls", "verify", "--cert", bundledPath}, "")
	if code != cli.ExitError || !strings.Contains(stderr, "trailing") {
		t.Fatalf("expected trailing PEM rejection, got code=%d stderr=%s", code, stderr)
	}
}

func TestInitCartModeAndRejectsHTTP(t *testing.T) {
	tmp := t.TempDir()
	cartDir := filepath.Join(tmp, "cart-cfg")

	// Non-HTTPS domain rejected.
	code, _, _ := runCLI(t, []string{"init", "--domain", "http://shop.example.com", "--out-dir", cartDir}, "")
	if code != cli.ExitUsage {
		t.Fatalf("init http:// domain exit=%d, want 2", code)
	}

	// Cart-only mode needs no Google Pay credentials and validates cleanly.
	code, stdout, stderr := runCLI(t, []string{
		"init",
		"--domain", "cart.example.com",
		"--mode", "cart",
		"--out-dir", cartDir,
		"--json",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("init --mode cart exit=%d stderr=%s", code, stderr)
	}
	var out struct {
		Validation google.ValidationReport `json:"validation"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode cart init JSON: %v", err)
	}
	if !out.Validation.OK() || out.Validation.WarnCount() != 0 {
		t.Fatalf("expected clean cart validation, got %+v", out.Validation)
	}
}

func TestReviewerHardeningRegressions(t *testing.T) {
	tmp := t.TempDir()

	// 1. Passing "-" to --jwk or --cert must return a clean error, never panic.
	code, _, stderr := runCLI(t, []string{"init", "--domain", "shop.example.com", "--jwk", "-", "--out-dir", filepath.Join(tmp, "stdin-jwk")}, "")
	if code != cli.ExitError || !strings.Contains(stderr, "not supported") {
		t.Fatalf("init --jwk - expected clean error, got code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCLI(t, []string{"mtls", "verify", "--cert", "-"}, "")
	if code != cli.ExitError || !strings.Contains(stderr, "not supported") {
		t.Fatalf("mtls verify --cert - expected clean error, got code=%d stderr=%s", code, stderr)
	}

	// 2. Overwriting a pre-existing 0644 file with keygen --force atomically enforces 0600.
	wideKeyPath := filepath.Join(tmp, "preexisting.pem")
	if err := os.WriteFile(wideKeyPath, []byte("old-world-readable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideKeyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, []string{"keygen", "--out-key", wideKeyPath, "--force"}, "")
	if code != cli.ExitOK {
		t.Fatalf("keygen --force over 0644 file exit=%d stderr=%s", code, stderr)
	}
	info, err := os.Stat(wideKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("overwritten private key mode = %04o, want 0600", info.Mode().Perm())
	}

	// 3. --rest-path / omits trailing slash in merchant-config.json (matching ucp-profile.json).
	rootRESTDir := filepath.Join(tmp, "root-rest")
	code, stdout, stderr := runCLI(t, []string{
		"init",
		"--domain", "shop.example.com",
		"--mode", "cart",
		"--rest-path", "/",
		"--out-dir", rootRESTDir,
		"--json",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("init --rest-path / exit=%d stderr=%s", code, stderr)
	}
	var initOut struct {
		Config struct {
			RESTEndpoint string `json:"rest_endpoint"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(stdout), &initOut); err != nil {
		t.Fatalf("decode init --rest-path / JSON: %v", err)
	}
	if initOut.Config.RESTEndpoint != "https://shop.example.com" {
		t.Fatalf("rest_endpoint = %q, want %q", initOut.Config.RESTEndpoint, "https://shop.example.com")
	}

	// 4. URL credentials in --domain / --base-url are scrubbed from error messages.
	const secretCred = "super-secret-userinfo-pw"
	code, _, stderr = runCLI(t, []string{
		"init", "--domain", "https://alice:" + secretCred + "@shop.example.com/badpath", "--out-dir", filepath.Join(tmp, "cred-init"),
	}, "")
	if code != cli.ExitUsage {
		t.Fatalf("init userinfo URL exit=%d, want 2", code)
	}
	if strings.Contains(stderr, secretCred) {
		t.Fatalf("init error leaked URL credential: %s", stderr)
	}

	code, _, stderr = runCLI(t, []string{
		"serve", "--addr", "127.0.0.1:0", "--base-url", "https://alice:" + secretCred + "@shop.example.com/badpath",
	}, "")
	if code != cli.ExitUsage {
		t.Fatalf("serve userinfo URL exit=%d, want 2", code)
	}
	if strings.Contains(stderr, secretCred) {
		t.Fatalf("serve error leaked URL credential: %s", stderr)
	}

	// 5. Private key reader rejects "-" and files > 1 MiB.
	hugeKey := filepath.Join(tmp, "huge.pem")
	if err := os.WriteFile(hugeKey, bytes.Repeat([]byte("A"), (1<<20)+16), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, []string{
		"webhook", "send", "--partner-id", "p1", "--api-key", "k", "--key", hugeKey, "--kid", "k1", "--order", "-", "--dry-run",
	}, "{}")
	if code != cli.ExitError || !strings.Contains(stderr, "exceeds maximum size") {
		t.Fatalf("expected oversized key error, got code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCLI(t, []string{
		"webhook", "send", "--partner-id", "p1", "--api-key", "k", "--key", "-", "--kid", "k1", "--order", "-", "--dry-run",
	}, "{}")
	if code != cli.ExitError || !strings.Contains(stderr, "stdin") {
		t.Fatalf("expected stdin key rejection, got code=%d stderr=%s", code, stderr)
	}

	// 6. keygen rejects "-" and identical --out-key / --out-jwk paths.
	if code, _, stderr = runCLI(t, []string{"keygen", "--out-key", "-"}, ""); code != cli.ExitUsage || !strings.Contains(stderr, `"-"`) {
		t.Fatalf("expected keygen --out-key - rejection, got code=%d stderr=%s", code, stderr)
	}
	samePath := filepath.Join(tmp, "same.pem")
	if code, _, stderr = runCLI(t, []string{"keygen", "--out-key", samePath, "--out-jwk", "-"}, ""); code != cli.ExitUsage || !strings.Contains(stderr, `"-"`) {
		t.Fatalf("expected keygen --out-jwk - rejection, got code=%d stderr=%s", code, stderr)
	}
	if code, _, stderr = runCLI(t, []string{"keygen", "--out-key", samePath, "--out-jwk", samePath}, ""); code != cli.ExitUsage || !strings.Contains(stderr, "different paths") {
		t.Fatalf("expected keygen identical path rejection, got code=%d stderr=%s", code, stderr)
	}

	// 7. feed generate rejects missing booleans and unknown fields in JSON, and handles UTF-8 BOM on JSON/CSV stdin.
	if code, _, stderr = runCLI(t, []string{"feed", "generate", "--in", "-"}, `[{"id":"sku-1","checkout":true}]`); code != cli.ExitError {
		t.Fatalf("expected error for unknown JSON field, got code=%d stderr=%s", code, stderr)
	}
	if code, _, stderr = runCLI(t, []string{"feed", "generate", "--in", "-"}, `[{"id":"sku-1","checkout_eligibility":true}]`); code != cli.ExitError || !strings.Contains(stderr, "cart_eligibility") {
		t.Fatalf("expected missing cart_eligibility error, got code=%d stderr=%s", code, stderr)
	}
	code, stdout, stderr = runCLI(t, []string{"feed", "generate", "--in", "-"}, "\uFEFF"+`[{"id":"sku-bom","checkout_eligibility":true,"cart_eligibility":false}]`)
	if code != cli.ExitOK || !strings.Contains(stdout, "TRUE:FALSE") {
		t.Fatalf("BOM JSON feed failed: code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}

	// 8. init --mcp-path --with-nginx-mtls and mtls nginx --mcp-path include protected MCP location block.
	initDir := filepath.Join(tmp, "init-mcp")
	code, _, stderr = runCLI(t, []string{
		"init", "--domain", "shop.example.com", "--out-dir", initDir, "--mcp-path", "/mcp", "--with-nginx-mtls",
	}, "")
	if code != cli.ExitOK {
		t.Fatalf("init --mcp-path --with-nginx-mtls failed: code=%d stderr=%s", code, stderr)
	}
	nginxBytes, err := os.ReadFile(filepath.Join(initDir, "nginx-mtls.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nginxBytes), "location = /mcp {") || !strings.Contains(string(nginxBytes), "location ^~ /ucp/v1/ {") {
		t.Fatalf("generated nginx-mtls.conf missing MCP or REST location:\n%s", nginxBytes)
	}
	code, stdout, stderr = runCLI(t, []string{
		"mtls", "nginx", "--domain", "shop.example.com", "--cert", "/c.crt", "--key", "/k.key", "--root-ca", "/ca.crt", "--upstream", "http://127.0.0.1:8080", "--mcp-path", "/mcp",
	}, "")
	if code != cli.ExitOK || !strings.Contains(stdout, "location ^~ /ucp/v1/ {") || !strings.Contains(stdout, "location = /mcp {") {
		t.Fatalf("mtls nginx failed: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}
