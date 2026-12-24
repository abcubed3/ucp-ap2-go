package google

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
	"github.com/abcubed3/ucp-ap2-go/ucp/spec"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
	"github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck"
)

// Severity classifies the outcome of a single readiness diagnostic check.
type Severity string

const (
	// SeverityPass indicates a readiness check succeeded.
	SeverityPass Severity = "pass"
	// SeverityWarn indicates a non-fatal advisory (for example, TEST Google Pay
	// environment or HTTP loopback during local development).
	SeverityWarn Severity = "warn"
	// SeverityFail indicates a blocking readiness failure.
	SeverityFail Severity = "fail"
	// SeveritySkip indicates a check was not applicable for the configured mode.
	SeveritySkip Severity = "skip"
)

// CheckResult records the outcome of a single Google UCP merchant readiness check.
type CheckResult struct {
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Detail   string   `json:"detail,omitzero"`
}

// ValidationReport aggregates Google UCP readiness diagnostics returned by
// [ValidateProfile], [ValidateProfileJSON], and [ValidateEndpoint].
type ValidationReport struct {
	Target  string        `json:"target,omitzero"`
	Mode    Mode          `json:"mode,omitzero"`
	Version string        `json:"version,omitzero"`
	Checks  []CheckResult `json:"checks"`
}

// OK reports whether r contains zero [SeverityFail] checks.
func (r *ValidationReport) OK() bool {
	if r == nil {
		return false
	}
	return r.FailCount() == 0
}

// FailCount returns the number of checks with [SeverityFail].
func (r *ValidationReport) FailCount() int {
	return r.countSeverity(SeverityFail)
}

// WarnCount returns the number of checks with [SeverityWarn].
func (r *ValidationReport) WarnCount() int {
	return r.countSeverity(SeverityWarn)
}

// PassCount returns the number of checks with [SeverityPass].
func (r *ValidationReport) PassCount() int {
	return r.countSeverity(SeverityPass)
}

func (r *ValidationReport) countSeverity(sev Severity) int {
	if r == nil {
		return 0
	}
	n := 0
	for _, c := range r.Checks {
		if c.Severity == sev {
			n++
		}
	}
	return n
}

func (r *ValidationReport) add(name string, sev Severity, message, detail string) {
	r.Checks = append(r.Checks, CheckResult{
		Name:     name,
		Severity: sev,
		Message:  message,
		Detail:   detail,
	})
}

type validateOptions struct {
	mode                  Mode
	smokeTest             bool
	allowInsecureLoopback bool
	allowPrivateNetworks  bool
	httpClient            *http.Client
	timeout               time.Duration
}

// ValidateOption configures [ValidateProfile], [ValidateProfileJSON], and
// [ValidateEndpoint].
type ValidateOption func(*validateOptions)

// WithValidateMode sets the Google UCP integration [Mode] to validate against
// (defaults to [ModeNativeCheckout]).
func WithValidateMode(mode Mode) ValidateOption {
	return func(o *validateOptions) {
		if mode != "" {
			o.mode = mode
		}
	}
}

// WithSmokeTest enables a live endpoint smoke check in [ValidateEndpoint].
func WithSmokeTest(enabled bool) ValidateOption {
	return func(o *validateOptions) {
		o.smokeTest = enabled
	}
}

// WithValidateAllowInsecureLoopback permits plain HTTP loopback URLs
// (http://localhost, http://127.0.0.1, http://[::1]) during local validation.
func WithValidateAllowInsecureLoopback(allow bool) ValidateOption {
	return func(o *validateOptions) {
		o.allowInsecureLoopback = allow
	}
}

// WithValidateAllowPrivateNetworks permits private network targets during
// endpoint validation (intended for test harnesses only).
func WithValidateAllowPrivateNetworks(allow bool) ValidateOption {
	return func(o *validateOptions) {
		o.allowPrivateNetworks = allow
	}
}

// WithValidateHTTPClient injects a custom *http.Client for [ValidateEndpoint]
// (redirects remain blocked and SSRF controls remain active unless
// [WithValidateAllowPrivateNetworks](true) is set).
func WithValidateHTTPClient(client *http.Client) ValidateOption {
	return func(o *validateOptions) {
		o.httpClient = client
	}
}

// WithValidateTimeout sets the HTTP request timeout for [ValidateEndpoint]
// (default 10s).
func WithValidateTimeout(d time.Duration) ValidateOption {
	return func(o *validateOptions) {
		if d > 0 {
			o.timeout = d
		}
	}
}

func resolveValidateOptions(opts []ValidateOption) validateOptions {
	cfg := validateOptions{
		mode:    ModeNativeCheckout,
		timeout: 10 * time.Second,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// ValidateProfile validates an in-memory [*schema.Profile] against Google UCP
// merchant readiness rules without requiring a live HTTP server or *testing.T.
func ValidateProfile(profile *schema.Profile, opts ...ValidateOption) *ValidationReport {
	cfg := resolveValidateOptions(opts)
	report := &ValidationReport{Mode: cfg.mode}
	if !cfg.mode.Valid() {
		report.add("mode", SeverityFail, fmt.Sprintf("invalid integration mode %q", cfg.mode), "")
		return report
	}
	runProfileChecks(report, profile, cfg)
	return report
}

// ValidateProfileJSON parses and validates raw /.well-known/ucp JSON bytes
// (supporting 2026-08-25, 2026-04-08, 2026-01-23, and 2026-01-11 shapes)
// against Google UCP merchant readiness rules.
func ValidateProfileJSON(raw []byte, opts ...ValidateOption) *ValidationReport {
	cfg := resolveValidateOptions(opts)
	report := &ValidationReport{Mode: cfg.mode}
	if !cfg.mode.Valid() {
		report.add("mode", SeverityFail, fmt.Sprintf("invalid integration mode %q", cfg.mode), "")
		return report
	}
	profile, err := decodeProfileForValidation(raw)
	if err != nil {
		report.add("profile_json", SeverityFail, "failed to parse /.well-known/ucp JSON", err.Error())
		return report
	}
	report.add("profile_json", SeverityPass, "valid JSON profile document", "")
	runProfileChecks(report, profile, cfg)
	return report
}

// ValidateEndpoint performs live Google UCP readiness diagnostics against a
// merchant's baseURL: verifying HTTPS, public (unauthenticated) /.well-known/ucp
// accessibility, profile schema/authority/signing-key/capability compliance,
// optional OAuth RFC 8414 metadata accessibility when identity_linking is
// declared, and an optional live smoke check when [WithSmokeTest](true) is set.
func ValidateEndpoint(ctx context.Context, baseURL string, opts ...ValidateOption) (*ValidationReport, error) {
	cfg := resolveValidateOptions(opts)
	report := &ValidationReport{
		Target: discovery.ScrubURLForTelemetry(strings.TrimSpace(baseURL)),
		Mode:   cfg.mode,
	}
	if !cfg.mode.Valid() {
		report.add("mode", SeverityFail, fmt.Sprintf("invalid integration mode %q", cfg.mode), "")
		return report, nil
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowInsecureLoopback}
	endpointURL, err := discovery.EndpointURLWithOptions(strings.TrimSpace(baseURL), urlOpts)
	if err != nil {
		report.add("https_scheme", SeverityFail, "base URL must use HTTPS without userinfo", err.Error())
		return report, nil
	}
	if endpointURL.Scheme == "https" {
		report.add("https_scheme", SeverityPass, "merchant URL uses HTTPS", endpointURL.String())
	} else {
		report.add("https_scheme", SeverityWarn, "plain HTTP loopback permitted for local dev only; production requires HTTPS (TLS 1.3)", endpointURL.String())
	}

	httpClient := transport.BuildSafeHTTPClientWithOptions(cfg.httpClient, cfg.allowPrivateNetworks, cfg.allowInsecureLoopback)
	rawBody, statusCode, fetchErr := fetchPublicWellKnown(ctx, httpClient, endpointURL.String(), cfg.timeout)
	if fetchErr != nil {
		report.add("well_known_public", SeverityFail, "failed to fetch /.well-known/ucp without authentication", fetchErr.Error())
		return report, nil
	}
	switch {
	case statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden:
		report.add("well_known_public", SeverityFail,
			fmt.Sprintf("/.well-known/ucp returned HTTP %d; discovery endpoint MUST be publicly accessible without auth or mTLS", statusCode),
			endpointURL.String())
		return report, nil
	case statusCode >= 300 && statusCode < 400:
		report.add("well_known_public", SeverityFail,
			fmt.Sprintf("/.well-known/ucp returned HTTP %d redirect; redirects are disallowed", statusCode),
			endpointURL.String())
		return report, nil
	case statusCode != http.StatusOK:
		report.add("well_known_public", SeverityFail,
			fmt.Sprintf("/.well-known/ucp returned unexpected HTTP %d", statusCode),
			endpointURL.String())
		return report, nil
	default:
		report.add("well_known_public", SeverityPass, "/.well-known/ucp is publicly accessible (HTTP 200 without auth)", endpointURL.String())
	}

	profile, err := decodeProfileForValidation(rawBody)
	if err != nil {
		report.add("profile_json", SeverityFail, "failed to parse /.well-known/ucp JSON", err.Error())
		return report, nil
	}
	report.add("profile_json", SeverityPass, "valid JSON profile document", "")
	runProfileChecks(report, profile, cfg)

	// Optional OAuth 2.0 RFC 8414 check when dev.ucp.common.identity_linking is declared.
	cleanBase := strings.TrimSpace(baseURL)
	if idEntries := profile.UCP.Capabilities[schema.CapabilityIdentityLinkingID]; len(idEntries) > 0 {
		checkOAuthMetadataEndpoint(ctx, report, cleanBase, idEntries[0], cfg)
	}

	// Optional live smoke check.
	if cfg.smokeTest {
		runLiveSmokeCheck(ctx, report, cleanBase, profile, cfg)
	}

	return report, nil
}

func decodeProfileForValidation(raw []byte) (*schema.Profile, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty profile JSON")
	}

	ver, err := peekProfileVersion(trimmed)
	if err != nil {
		return nil, err
	}

	// Enforce strict canonical 2026-08-25 wire schema (rejecting forbidden
	// legacy keys such as signing_keys or array-shaped capabilities/handlers)
	// to match discovery.Fetcher behavior.
	if ver == Version20260825 {
		if err := spec.DefaultRegistry().ValidateWirePayload(Version20260825, "profile", trimmed); err != nil {
			return nil, fmt.Errorf("2026-08-25 profile schema validation failed: %w", err)
		}
		var prof schema.Profile
		if err := json.Unmarshal(trimmed, &prof); err != nil {
			return nil, err
		}
		return &prof, nil
	}

	// Normalize down-level 2026-04-08 / 2026-01-23 / 2026-01-11 shapes into
	// canonical schema.Profile and validate against the canonical profile schema.
	var (
		normalized []byte
		normErr    error
	)
	switch ver {
	case Version20260408:
		normalized, normErr = legacy.Codec20260408{}.NormalizeRequestJSON("profile", trimmed)
	case Version20260123:
		normalized, normErr = legacy.Codec20260123{}.NormalizeRequestJSON("profile", trimmed)
	default:
		normalized, normErr = legacy.Codec20260111{}.NormalizeRequestJSON("profile", trimmed)
	}
	if normErr != nil {
		return nil, normErr
	}
	if err := spec.DefaultRegistry().ValidateWirePayload(Version20260825, "profile", normalized); err != nil {
		return nil, fmt.Errorf("profile schema validation failed (normalized from %s): %w", ver, err)
	}
	var prof schema.Profile
	if err := json.Unmarshal(normalized, &prof); err != nil {
		return nil, err
	}
	return &prof, nil
}

func peekProfileVersion(raw []byte) (string, error) {
	top, err := schema.ParseTopLevelEnvelope(raw)
	if err != nil {
		return "", err
	}
	rawUCP, ok := top["ucp"]
	if !ok {
		return "", nil
	}
	ucpObj, err := schema.ParseTopLevelEnvelope(rawUCP)
	if err != nil {
		return "", err
	}
	rawVer, ok := ucpObj["version"]
	if !ok {
		return "", nil
	}
	var ver string
	if err := json.Unmarshal(rawVer, &ver); err != nil {
		return "", nil
	}
	return strings.TrimSpace(ver), nil
}

func runProfileChecks(report *ValidationReport, profile *schema.Profile, cfg validateOptions) {
	if profile == nil {
		report.add("profile_schema", SeverityFail, "profile is nil", "")
		return
	}
	report.Version = profile.UCP.Version

	// 1. Version check.
	switch profile.UCP.Version {
	case Version20260825, Version20260408:
		report.add("ucp_version", SeverityPass, fmt.Sprintf("UCP version %s is supported", profile.UCP.Version), "")
	case Version20260123, Version20260111:
		report.add("ucp_version", SeverityWarn, fmt.Sprintf("UCP version %s is legacy; consider upgrading to %s or %s", profile.UCP.Version, Version20260408, Version20260825), "")
	case "":
		report.add("ucp_version", SeverityFail, "ucp.version is required", "")
	default:
		if isValidDateVersion(profile.UCP.Version) {
			report.add("ucp_version", SeverityWarn, fmt.Sprintf("unrecognized UCP date version %q", profile.UCP.Version), "")
		} else {
			report.add("ucp_version", SeverityFail, fmt.Sprintf("invalid ucp.version %q (expected YYYY-MM-DD)", profile.UCP.Version), "")
		}
	}

	// 2. Schema and authority validation.
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowInsecureLoopback}
	if err := discovery.VerifyProfileAuthoritiesWithOptions(profile, urlOpts); err != nil {
		report.add("profile_schema", SeverityFail, "profile failed schema or reverse-domain authority verification", err.Error())
	} else {
		report.add("profile_schema", SeverityPass, "profile schema and reverse-domain authorities verified", "")
	}

	// 3. dev.ucp.shopping service bindings.
	bindings, bindErr := transport.DiscoverServiceBindingsWithOptions(profile, transport.DefaultShoppingService, urlOpts)
	switch {
	case bindErr != nil:
		report.add("shopping_service", SeverityFail, "invalid dev.ucp.shopping service binding", bindErr.Error())
	case len(bindings) == 0:
		report.add("shopping_service", SeverityFail, "missing dev.ucp.shopping service bindings (REST or MCP required)", "")
	default:
		var transports []string
		for _, b := range bindings {
			transports = append(transports, b.Transport)
		}
		report.add("shopping_service", SeverityPass, fmt.Sprintf("dev.ucp.shopping bindings declared (%s)", strings.Join(transports, ", ")), "")
	}

	// 4. ECDSA P-256 signing keys.
	checkSigningKeys(report, profile)

	// 5. Mode-specific capabilities and Google Pay handler.
	if cfg.mode.IncludesNativeCheckout() {
		if len(profile.UCP.Capabilities[schema.CapabilityCheckoutID]) > 0 {
			report.add("capability_checkout", SeverityPass, "dev.ucp.shopping.checkout capability declared", "")
		} else {
			report.add("capability_checkout", SeverityFail, "Native Checkout requires dev.ucp.shopping.checkout capability", "")
		}

		if len(profile.UCP.Capabilities[schema.CapabilityOrderID]) > 0 {
			report.add("capability_order", SeverityPass, "dev.ucp.shopping.order capability declared", "")
		} else {
			report.add("capability_order", SeverityFail, "Native Checkout requires dev.ucp.shopping.order capability for post-purchase order webhooks", "")
		}

		checkGooglePayHandlers(report, profile)
	}

	if cfg.mode.IncludesCart() {
		if len(profile.UCP.Capabilities[schema.CapabilityCartID]) > 0 {
			report.add("capability_cart", SeverityPass, "dev.ucp.shopping.cart capability declared", "")
		} else {
			report.add("capability_cart", SeverityFail, "Cart mode requires dev.ucp.shopping.cart capability", "")
		}
	}
}

func checkSigningKeys(report *ValidationReport, profile *schema.Profile) {
	if len(profile.Keys) == 0 {
		report.add("signing_keys", SeverityFail, "profile publishes no signing keys (at least one ECDSA P-256 JWK is required)", "")
		return
	}
	validP256 := 0
	seenKids := make(map[string]struct{}, len(profile.Keys))
	var keyErrs []string
	for i, k := range profile.Keys {
		if kid := strings.TrimSpace(k.Kid); kid != "" {
			if _, dup := seenKids[kid]; dup {
				keyErrs = append(keyErrs, fmt.Sprintf("keys[%d]: duplicate kid %q", i, kid))
				continue
			}
			seenKids[kid] = struct{}{}
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Kty == "EC" && k.Crv == "P-256" {
			if k.Alg != "" && k.Alg != "ES256" {
				keyErrs = append(keyErrs, fmt.Sprintf("keys[%d] (%s): unsupported alg %q for EC P-256 signing key (expected ES256)", i, k.Kid, k.Alg))
				continue
			}
			if _, err := signing.JWKToECDSAPublicKey(k); err != nil {
				keyErrs = append(keyErrs, fmt.Sprintf("keys[%d] (%s): %v", i, k.Kid, err))
				continue
			}
			if strings.TrimSpace(k.Kid) == "" {
				keyErrs = append(keyErrs, fmt.Sprintf("keys[%d]: missing kid", i))
				continue
			}
			validP256++
		}
	}
	if len(keyErrs) > 0 {
		report.add("signing_keys", SeverityFail, "one or more ECDSA P-256 signing keys are invalid", strings.Join(keyErrs, "; "))
		return
	}
	if validP256 == 0 {
		report.add("signing_keys", SeverityFail, "no valid ECDSA P-256 signing key (kty=EC, crv=P-256) found in profile keys", "")
		return
	}
	report.add("signing_keys", SeverityPass, fmt.Sprintf("%d valid ECDSA P-256 signing key(s) published", validP256), "")
}

func checkGooglePayHandlers(report *ValidationReport, profile *schema.Profile) {
	entries := profile.UCP.PaymentHandlers[GooglePayHandlerName]
	if len(entries) == 0 {
		report.add("google_pay_handler", SeverityFail, "Native Checkout requires a com.google.pay entry in ucp.payment_handlers", "")
		return
	}
	hasTestEnv := false
	var parseErrs []string
	for i, entry := range entries {
		parsed, err := ParseGooglePayHandler(entry)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Sprintf("com.google.pay[%d]: %v", i, err))
			continue
		}
		if parsed.Config.Environment == GooglePayEnvTest {
			hasTestEnv = true
		}
	}
	if len(parseErrs) > 0 {
		report.add("google_pay_handler", SeverityFail, "invalid com.google.pay payment handler configuration", strings.Join(parseErrs, "; "))
		return
	}
	report.add("google_pay_handler", SeverityPass, fmt.Sprintf("%d valid com.google.pay payment handler(s) declared", len(entries)), "")

	if hasTestEnv {
		report.add("google_pay_environment", SeverityWarn, `com.google.pay handler is configured with environment="TEST"; switch to "PRODUCTION" before go-live`, "")
	} else {
		report.add("google_pay_environment", SeverityPass, `com.google.pay handler is configured for environment="PRODUCTION"`, "")
	}
}

func checkOAuthMetadataEndpoint(ctx context.Context, report *ValidationReport, baseURL string, entry schema.CapabilityEntry, cfg validateOptions) {
	issuer := strings.TrimSpace(baseURL)
	if idCfg, err := schema.ParseIdentityLinkingConfig(entry); err == nil && strings.TrimSpace(idCfg.AuthorizationServer) != "" {
		issuer = strings.TrimSpace(idCfg.AuthorizationServer)
	}
	fetcherOpts := []identity.FetcherOption{
		identity.WithAllowInsecureLoopback(cfg.allowInsecureLoopback),
		identity.WithAllowPrivateNetworks(cfg.allowPrivateNetworks),
		identity.WithRequestTimeout(cfg.timeout),
	}
	if cfg.httpClient != nil {
		fetcherOpts = append(fetcherOpts, identity.WithHTTPClient(cfg.httpClient))
	}
	mf := identity.NewMetadataFetcher(fetcherOpts...)
	meta, err := mf.Fetch(ctx, issuer)
	if err != nil {
		report.add("oauth_metadata", SeverityFail, "identity_linking declared but OAuth RFC 8414 metadata check failed", err.Error())
		return
	}
	report.add("oauth_metadata", SeverityPass, "OAuth 2.0 Authorization Server metadata is publicly accessible and valid", meta.Issuer)
}

func runLiveSmokeCheck(ctx context.Context, report *ValidationReport, baseURL string, profile *schema.Profile, cfg validateOptions) {
	if profile != nil && profile.UCP.Version == Version20260825 {
		discOpts := []discovery.Option{
			discovery.WithAllowInsecureLoopback(cfg.allowInsecureLoopback),
			discovery.WithAllowPrivateNetworks(cfg.allowPrivateNetworks),
			discovery.WithRequestTimeout(cfg.timeout),
		}
		if cfg.httpClient != nil {
			discOpts = append(discOpts, discovery.WithHTTPClient(cfg.httpClient))
		}
		if err := ucpcheck.RunLiveSmoke(ctx, baseURL, discOpts...); err != nil {
			report.add("live_smoke", SeverityFail, "live discovery and transport binding smoke check failed", err.Error())
			return
		}
	}

	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.allowInsecureLoopback}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(profile, transport.DefaultShoppingService, urlOpts)
	if err != nil || len(bindings) == 0 {
		detail := "no supported shopping service bindings"
		if err != nil {
			detail = err.Error()
		}
		report.add("live_smoke", SeverityFail, "live transport binding smoke check failed", detail)
		return
	}

	httpClient := transport.BuildSafeHTTPClientWithOptions(cfg.httpClient, cfg.allowPrivateNetworks, cfg.allowInsecureLoopback)
	var (
		probed   []string
		probeErr []string
	)
	for _, b := range bindings {
		switch b.Transport {
		case string(transport.TransportREST):
			probePath := "/checkout-sessions/__ucp_smoke_probe__"
			if cfg.mode == ModeCart {
				probePath = "/carts/__ucp_smoke_probe__"
			}
			target := strings.TrimSuffix(b.Endpoint, "/") + probePath
			status, pErr := probeSmokeEndpoint(ctx, httpClient, http.MethodGet, target, nil, cfg.timeout)
			if pErr != nil {
				probeErr = append(probeErr, fmt.Sprintf("rest %s: %v", discovery.ScrubURLForTelemetry(b.Endpoint), pErr))
				continue
			}
			if !isReachableSmokeStatus(status, true) {
				probeErr = append(probeErr, fmt.Sprintf("rest %s: HTTP %d", discovery.ScrubURLForTelemetry(b.Endpoint), status))
				continue
			}
			probed = append(probed, fmt.Sprintf("rest=%d", status))

		case string(transport.TransportMCP):
			payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
			status, pErr := probeSmokeEndpoint(ctx, httpClient, http.MethodPost, b.Endpoint, payload, cfg.timeout)
			if pErr != nil {
				probeErr = append(probeErr, fmt.Sprintf("mcp %s: %v", discovery.ScrubURLForTelemetry(b.Endpoint), pErr))
				continue
			}
			if !isReachableSmokeStatus(status, false) {
				probeErr = append(probeErr, fmt.Sprintf("mcp %s: HTTP %d", discovery.ScrubURLForTelemetry(b.Endpoint), status))
				continue
			}
			probed = append(probed, fmt.Sprintf("mcp=%d", status))
		}
	}

	if len(probeErr) > 0 {
		report.add("live_smoke", SeverityFail, "live transport endpoint probe failed", strings.Join(probeErr, "; "))
		return
	}
	if len(probed) == 0 {
		report.add("live_smoke", SeveritySkip, fmt.Sprintf("no probeable REST or MCP bindings found for version %s", profile.UCP.Version), "")
		return
	}
	report.add("live_smoke", SeverityPass, fmt.Sprintf("live transport probe succeeded (%s) for version %s", strings.Join(probed, ", "), profile.UCP.Version), "")
}

func isReachableSmokeStatus(status int, allowNotFound bool) bool {
	if status >= 200 && status < 300 {
		return true
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return true
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return allowNotFound
	default:
		return false
	}
}

func probeSmokeEndpoint(ctx context.Context, client *http.Client, method, targetURL string, body []byte, timeout time.Duration) (int, error) {
	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("UCP-Agent", `profile="`+AgentProfileURL+`"`)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := client.Do(req) // #nosec G107,G704 -- URL validated via discovery bindings and client hardened by BuildSafeHTTPClientWithOptions
	if err != nil {
		return 0, sanitizeHTTPClientError(err)
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, fmt.Errorf("%w: HTTP %d", discovery.ErrRedirectBlocked, resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func fetchPublicWellKnown(ctx context.Context, client *http.Client, targetURL string, timeout time.Duration) ([]byte, int, error) {
	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req) // #nosec G107,G704 -- URL validated via discovery.EndpointURLWithOptions and client hardened by BuildSafeHTTPClientWithOptions
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, discovery.DefaultMaxBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(body)) > discovery.DefaultMaxBodyBytes {
		return nil, resp.StatusCode, fmt.Errorf("%w: exceeded %d bytes", discovery.ErrResponseTooLarge, discovery.DefaultMaxBodyBytes)
	}
	return body, resp.StatusCode, nil
}
