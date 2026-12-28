package cli

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/google"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

type merchantSummaryConfig struct {
	Domain               string                   `json:"domain"`
	BaseURL              string                   `json:"base_url"`
	Mode                 google.Mode              `json:"mode"`
	UCPVersion           string                   `json:"ucp_version"`
	WellKnownURL         string                   `json:"well_known_url"`
	RESTEndpoint         string                   `json:"rest_endpoint"`
	MCPEndpoint          string                   `json:"mcp_endpoint,omitzero"`
	SigningKeyID         string                   `json:"signing_key_id"`
	GooglePayEnvironment google.GooglePayEnvironment `json:"google_pay_environment,omitzero"`
	GooglePayMerchantID  string                   `json:"google_pay_merchant_id,omitzero"`
	GooglePayGateway     string                   `json:"google_pay_gateway,omitzero"`
	Files                []string                 `json:"files"`
}

type initJSONOutput struct {
	OutDir     string                   `json:"out_dir"`
	Config     merchantSummaryConfig    `json:"config"`
	Validation *google.ValidationReport `json:"validation"`
}

func runInit(args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp init --domain <host|url> [flags]

Scaffold a ready-to-use Google UCP merchant integration directory containing
a validated /.well-known/ucp profile, signing keys, summary config, and
optional NGINX mTLS and Merchant Center feed templates.

Flags:
  --domain <host|url>              Public merchant domain or HTTPS origin (required)
  --out-dir <dir>                  Output directory (default "./ucp-config")
  --mode <mode>                    Integration mode: native-checkout, cart, full (default "native-checkout")
  --ucp-version <ver>              UCP profile version: 2026-04-08, 2026-08-25 (default "2026-04-08")
  --rest-path <path>               REST API base path (default "/ucp/v1")
  --mcp-path <path>                Optional MCP endpoint path (e.g. "/mcp")
  --gpay-env <env>                 Google Pay environment: TEST or PRODUCTION (default "TEST")
  --gpay-merchant-id <id>          Google Pay merchant ID (default "TEST_MERCHANT_ID" in TEST; required in PRODUCTION)
  --gpay-merchant-name <name>      Google Pay merchant display name
  --gpay-gateway <name>            Google Pay gateway name (default "example" in TEST; required in PRODUCTION)
  --gpay-gateway-merchant-id <id>  Google Pay gateway merchant ID (default "exampleGatewayMerchantId" in TEST; required in PRODUCTION)
  --jwk <path>                     Existing public P-256 JWK JSON file (auto-generates P-256 keypair if omitted)
  --kid <id>                       Signing key ID when generating a new keypair (default "merchant-key-1")
  --with-nginx-mtls                Also generate nginx-mtls.conf for Google Root CA mTLS
  --with-sample-feed               Also generate a sample native-commerce-feed.tsv supplemental feed
  --force                          Overwrite existing files in --out-dir
  --json                           Emit structured JSON output
`)
	}
	fs := newFlagSet("ucp init")

	outDir := fs.String("out-dir", "./ucp-config", "Output directory")
	domain := fs.String("domain", "", "Public merchant domain or HTTPS origin")
	modeFlag := fs.String("mode", "native-checkout", "Integration mode: native-checkout, cart, full")
	ucpVersionFlag := fs.String("ucp-version", google.Version20260408, "UCP profile version: 2026-04-08, 2026-08-25")
	restPath := fs.String("rest-path", "/ucp/v1", "REST API base path")
	mcpPath := fs.String("mcp-path", "", "Optional MCP endpoint path")
	gpayEnvFlag := fs.String("gpay-env", string(google.GooglePayEnvTest), "Google Pay environment: TEST or PRODUCTION")
	gpayMerchantID := fs.String("gpay-merchant-id", "", "Google Pay merchant ID")
	gpayMerchantName := fs.String("gpay-merchant-name", "", "Google Pay merchant display name")
	gpayGateway := fs.String("gpay-gateway", "", "Google Pay gateway")
	gpayGatewayMerchantID := fs.String("gpay-gateway-merchant-id", "", "Google Pay gateway merchant ID")
	jwkFlag := fs.String("jwk", "", "Existing public P-256 JWK JSON file")
	kidFlag := fs.String("kid", "merchant-key-1", "Signing key ID for generated keypair")
	withNGINX := fs.Bool("with-nginx-mtls", false, "Generate nginx-mtls.conf")
	withSampleFeed := fs.Bool("with-sample-feed", false, "Generate sample native-commerce-feed.tsv")
	force := fs.Bool("force", false, "Overwrite existing files")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp init: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	if strings.TrimSpace(*domain) == "" {
		_, _ = fmt.Fprintln(stderr, "ucp init: --domain is required")
		return ExitUsage
	}
	baseURL, host, err := normalizeDomainToBaseURL(*domain, false)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: invalid --domain: %v\n", err)
		return ExitUsage
	}
	mode, err := parseMode(*modeFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", err)
		return ExitUsage
	}
	ucpVer, err := parseUCPProfileVersion(*ucpVersionFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", err)
		return ExitUsage
	}
	gpayEnv, err := parseGooglePayEnv(*gpayEnvFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", err)
		return ExitUsage
	}

	dir := filepath.Clean(strings.TrimSpace(*outDir))
	if dir == "" {
		dir = "ucp-config"
	}

	var (
		gpayHandler *google.GooglePayHandler
		effMerchant string
		effGateway  string
	)
	if mode.IncludesNativeCheckout() {
		mid := strings.TrimSpace(*gpayMerchantID)
		mname := strings.TrimSpace(*gpayMerchantName)
		gw := strings.TrimSpace(*gpayGateway)
		gwMID := strings.TrimSpace(*gpayGatewayMerchantID)

		if gpayEnv == google.GooglePayEnvProduction {
			var missing []string
			if mid == "" {
				missing = append(missing, "--gpay-merchant-id")
			}
			if gw == "" {
				missing = append(missing, "--gpay-gateway")
			}
			if gwMID == "" {
				missing = append(missing, "--gpay-gateway-merchant-id")
			}
			if len(missing) > 0 {
				_, _ = fmt.Fprintf(stderr, "ucp init: PRODUCTION mode requires %s\n", strings.Join(missing, ", "))
				return ExitUsage
			}
		} else {
			mid = cmp.Or(mid, "TEST_MERCHANT_ID")
			gw = cmp.Or(gw, "example")
			gwMID = cmp.Or(gwMID, "exampleGatewayMerchantId")
		}
		mname = cmp.Or(mname, host)
		effMerchant = mid
		effGateway = gw
		gpayHandler = google.NewGatewayGooglePayHandler(
			"gpay_1",
			gpayEnv,
			google.GooglePayMerchantInfo{
				MerchantID:     mid,
				MerchantName:   mname,
				MerchantOrigin: host,
			},
			gw,
			gwMID,
			nil,
		)
	}

	// Prepare signing key (load existing public JWK or generate a fresh P-256 pair).
	var (
		pubJWK       schema.SigningKey
		genPrivPEM   []byte
		genPubJWK    []byte
		generatedKey bool
	)
	if jwkPath := strings.TrimSpace(*jwkFlag); jwkPath != "" {
		rawJWK, readErr := readInputBytes(jwkPath, nil)
		if readErr != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", readErr)
			return ExitError
		}
		var privProbe struct {
			D json.RawMessage `json:"d"`
			P json.RawMessage `json:"p"`
			Q json.RawMessage `json:"q"`
			K json.RawMessage `json:"k"`
		}
		if err := json.Unmarshal(rawJWK, &privProbe); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: parsing --jwk %s: %v\n", jwkPath, err)
			return ExitError
		}
		if len(bytes.TrimSpace(privProbe.D)) > 0 || len(bytes.TrimSpace(privProbe.P)) > 0 ||
			len(bytes.TrimSpace(privProbe.Q)) > 0 || len(bytes.TrimSpace(privProbe.K)) > 0 {
			_, _ = fmt.Fprintf(stderr, "ucp init: --jwk %s must be a public JWK (private key fields d/p/q/k are forbidden)\n", jwkPath)
			return ExitError
		}
		if err := json.Unmarshal(rawJWK, &pubJWK); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: parsing --jwk %s: %v\n", jwkPath, err)
			return ExitError
		}
		if strings.TrimSpace(pubJWK.Kid) == "" {
			_, _ = fmt.Fprintf(stderr, "ucp init: --jwk %s is missing required kid\n", jwkPath)
			return ExitError
		}
		if _, err := signing.JWKToECDSAPublicKey(pubJWK); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: invalid ECDSA P-256 JWK in %s: %v\n", jwkPath, err)
			return ExitError
		}
	} else {
		keyID := strings.TrimSpace(*kidFlag)
		if keyID == "" {
			_, _ = fmt.Fprintln(stderr, "ucp init: --kid must not be empty")
			return ExitUsage
		}
		priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: generating P-256 key: %v\n", genErr)
			return ExitError
		}
		pubJWK, err = signing.ECDSAPublicKeyToJWK(keyID, &priv.PublicKey)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: encoding JWK: %v\n", err)
			return ExitError
		}
		genPrivPEM, err = encodePrivateKeyPEM(priv)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", err)
			return ExitError
		}
		genPubJWK, err = marshalPrettyJSON(pubJWK)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: marshaling JWK: %v\n", err)
			return ExitError
		}
		generatedKey = true
	}

	// Build handlers matching selected integration mode so BuildProfile emits
	// the exact capabilities required by Google UCP.
	refMerchant := ucpcheck.NewMerchant(baseURL, nil)
	var handlers transport.Handlers
	if mode.IncludesNativeCheckout() {
		handlers.Checkout = refMerchant
	}
	if mode.IncludesCart() {
		handlers.Cart = refMerchant
	}

	cleanREST := normalizePathFlag(*restPath, "/ucp/v1")
	cleanMCP := ""
	if strings.TrimSpace(*mcpPath) != "" {
		cleanMCP = normalizePathFlag(*mcpPath, "/mcp")
	}

	merchantCfg := google.MerchantConfig{
		BaseURL:      baseURL,
		Mode:         mode,
		Version:      ucpVer,
		RESTBasePath: cleanREST,
		EnableMCP:    cleanMCP != "",
		MCPPath:      cleanMCP,
		Handlers:     handlers,
		GooglePay:    gpayHandler,
		SigningKeys:  []schema.SigningKey{pubJWK},
	}

	profile, err := google.BuildProfile(merchantCfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: building profile: %v\n", err)
		return ExitError
	}
	rawProfile, err := google.MarshalProfile(profile, ucpVer)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: marshaling profile for %s: %v\n", ucpVer, err)
		return ExitError
	}
	prettyProfile, err := formatPrettyJSONBytes(rawProfile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: formatting profile JSON: %v\n", err)
		return ExitError
	}

	report := google.ValidateProfileJSON(prettyProfile, google.WithValidateMode(mode))
	if !report.OK() {
		_, _ = fmt.Fprintf(stderr, "ucp init: generated profile failed self-validation (%d failure(s)):\n", report.FailCount())
		for _, c := range report.Checks {
			if c.Severity == google.SeverityFail {
				_, _ = fmt.Fprintf(stderr, "  FAIL %s: %s (%s)\n", c.Name, c.Message, c.Detail)
			}
		}
		return ExitError
	}

	// Prepare optional generated artifacts before writing anything.
	type plannedFile struct {
		path string
		data []byte
		perm os.FileMode
	}
	var planned []plannedFile

	if generatedKey {
		planned = append(planned,
			plannedFile{path: filepath.Join(dir, "signing-key.pem"), data: genPrivPEM, perm: 0o600},
			plannedFile{path: filepath.Join(dir, "signing-key.jwk.json"), data: genPubJWK, perm: 0o644},
		)
	}
	profilePath := filepath.Join(dir, "ucp-profile.json")
	planned = append(planned, plannedFile{path: profilePath, data: prettyProfile, perm: 0o644})

	if *withNGINX {
		nginxConf, err := google.GenerateNGINXMTLSConfig(google.NGINXMTLSConfig{
			ServerName:   host,
			SSLCertPath:  "/etc/ssl/certs/" + host + ".crt",
			SSLKeyPath:   "/etc/ssl/private/" + host + ".key",
			ClientCAPath: "/etc/ssl/certs/google_ucp_root_ca.crt",
			UpstreamURL:  "http://127.0.0.1:8080",
			UCPBasePath:  cleanREST,
			MCPPath:      cleanMCP,
		})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: generating NGINX mTLS config: %v\n", err)
			return ExitError
		}
		planned = append(planned, plannedFile{
			path: filepath.Join(dir, "nginx-mtls.conf"),
			data: []byte(nginxConf),
			perm: 0o644,
		})
	}

	if *withSampleFeed {
		var feedBuf bytes.Buffer
		sampleRows := []google.FeedEligibilityRow{
			{ID: "sku-001", CheckoutEligibility: true, CartEligibility: true},
			{ID: "sku-002", CheckoutEligibility: false, CartEligibility: true},
			{ID: "sku-003", CheckoutEligibility: false, CartEligibility: false},
		}
		if err := google.WriteNativeCommerceFeedTSV(&feedBuf, sampleRows); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: generating sample feed: %v\n", err)
			return ExitError
		}
		planned = append(planned, plannedFile{
			path: filepath.Join(dir, "native-commerce-feed.tsv"),
			data: feedBuf.Bytes(),
			perm: 0o644,
		})
	}

	summaryPath := filepath.Join(dir, "merchant-config.json")
	fileNames := make([]string, 0, len(planned)+1)
	for _, pf := range planned {
		fileNames = append(fileNames, filepath.Base(pf.path))
	}
	fileNames = append(fileNames, filepath.Base(summaryPath))

	summary := merchantSummaryConfig{
		Domain:       host,
		BaseURL:      baseURL,
		Mode:         mode,
		UCPVersion:   ucpVer,
		WellKnownURL: baseURL + "/.well-known/ucp",
		RESTEndpoint: joinOriginAndPath(baseURL, cleanREST),
		SigningKeyID: pubJWK.Kid,
		Files:        fileNames,
	}
	if cleanMCP != "" {
		summary.MCPEndpoint = baseURL + cleanMCP
	}
	if mode.IncludesNativeCheckout() {
		summary.GooglePayEnvironment = gpayEnv
		summary.GooglePayMerchantID = effMerchant
		summary.GooglePayGateway = effGateway
	}
	summaryBytes, err := marshalPrettyJSON(summary)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: marshaling merchant-config.json: %v\n", err)
		return ExitError
	}
	planned = append(planned, plannedFile{path: summaryPath, data: summaryBytes, perm: 0o644})

	// Pre-flight overwrite check before touching disk.
	for _, pf := range planned {
		if err := ensureCanWrite(pf.path, *force); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", err)
			return ExitError
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp init: creating %s: %v\n", dir, err)
		return ExitError
	}
	for _, pf := range planned {
		if err := writeFileChecked(pf.path, pf.data, pf.perm, *force); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: %v\n", err)
			return ExitError
		}
	}

	if *jsonOut {
		if err := writeJSON(stdout, initJSONOutput{
			OutDir:     dir,
			Config:     summary,
			Validation: report,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp init: writing output: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Initialized Google UCP merchant setup in %s\n", dir)
	_, _ = fmt.Fprintf(stdout, "  Domain:      %s\n", host)
	_, _ = fmt.Fprintf(stdout, "  Mode:        %s\n", mode)
	_, _ = fmt.Fprintf(stdout, "  UCP version: %s\n", ucpVer)
	_, _ = fmt.Fprintf(stdout, "  Validation:  %d passed, %d warnings, %d failed\n\n", report.PassCount(), report.WarnCount(), report.FailCount())
	_, _ = fmt.Fprintln(stdout, "Generated files:")
	for _, pf := range planned {
		_, _ = fmt.Fprintf(stdout, "  - %s (%04o)\n", pf.path, pf.perm)
	}
	_, _ = fmt.Fprint(stdout, "\nNext steps:\n")
	_, _ = fmt.Fprintf(stdout, "  1. Serve %s publicly (HTTP 200, no auth/mTLS) at %s\n", profilePath, summary.WellKnownURL)
	if generatedKey {
		_, _ = fmt.Fprintf(stdout, "  2. Store %s securely in your secret manager / KMS (do not commit to git)\n", filepath.Join(dir, "signing-key.pem"))
	} else {
		_, _ = fmt.Fprintln(stdout, "  2. Ensure the private key matching your JWK is configured in your UCP backend")
	}
	_, _ = fmt.Fprintf(stdout, "  3. Validate locally or live: ucp validate --profile %s --mode %s\n", profilePath, *modeFlag)
	_, _ = fmt.Fprintf(stdout, "  4. Once deployed, verify live: ucp validate --url %s --mode %s --smoke\n", baseURL, *modeFlag)
	if mode.IncludesNativeCheckout() && gpayEnv == google.GooglePayEnvTest {
		_, _ = fmt.Fprintln(stdout, "  5. Before production launch, re-run with --gpay-env PRODUCTION and your live Google Pay Merchant ID & gateway")
	}
	return ExitOK
}

func normalizePathFlag(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	if trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return strings.TrimSuffix(trimmed, "/")
}
