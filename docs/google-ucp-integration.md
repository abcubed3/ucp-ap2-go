# Google UCP Merchant Integration Guide

Integrate your store with the **Google Universal Commerce Protocol (UCP)** ([Google UCP Merchant Overview](https://developers.google.com/merchant/ucp/guides/overview)) using the pure-Go **`ucp` CLI** (`github.com/abcubed3/ucp-ap2-go/ucp/cmd/ucp`) and the **`ucp/google` SDK** (`github.com/abcubed3/ucp-ap2-go/ucp/google`).

---

## Integration Modes, Versions & Google Agent Profiles

### Modes

Choose the integration mode that matches your Merchant Center UCP configuration:

| CLI `--mode` | Go `google.Mode` | Capabilities Advertised | Use Case |
| --- | --- | --- | --- |
| `native-checkout` | `google.ModeNativeCheckout` (`"native_checkout"`) | `dev.ucp.shopping.checkout`, `dev.ucp.shopping.order`, `com.google.pay` | Direct buying on Google surfaces (AI Mode in Search & Gemini); merchant stays Merchant of Record and pushes Order Lifecycle webhooks. |
| `cart` | `google.ModeCart` (`"cart"`) | `dev.ucp.shopping.cart` | Universal Cart handoff: Google sends `POST /carts` on checkout intent and redirects the buyer via `continue_url`. |
| `full` | `google.ModeFull` (`"full"`) | Checkout + Order + `com.google.pay` + Cart | Supports both Native Checkout and Universal Cart handoff. |

### UCP Versions

`ucp/google` and the `ucp` CLI target **`2026-04-08`** (`google.Version20260408`) and **`2026-08-25`** (`google.Version20260825`):

- `ucp init` and `ucp serve` default to `2026-04-08` and also accept `--ucp-version 2026-08-25`.
- `google.NewMerchantMux` enables legacy codecs automatically so a single Go server negotiates `2026-08-25`, `2026-04-08`, and `2026-01-11` wire payloads, and serves `/.well-known/ucp?version=<YYYY-MM-DD>` for `2026-08-25`, `2026-04-08`, `2026-01-23`, and `2026-01-11`.
- Google Pay payment handler declarations (`com.google.pay`) remain pinned at version `2026-01-23` (`google.GooglePaySpecVersion`).

### Google Agent Profile URLs

Google's UCP agent publishes its signing keys (including incubated keys for rotation) at:

| Purpose | URL | Go Constant / Helper |
| --- | --- | --- |
| Standard profile | `https://ucp.goog/.well-known/ucp.json` | `google.AgentProfileURL` |
| Versioned profile | `https://ucp.goog/.well-known/{YYYY-MM-DD}/ucp.json` | `google.VersionedAgentProfileURL("2026-04-08")` |
| Minified profile | `https://ucp.goog/profiles/ucp.json` | `google.AgentMinifiedProfileURL` |

---

## CLI Quickstart (`ucp`)

Install the standalone CLI (Go 1.27+):

```sh
go install github.com/abcubed3/ucp-ap2-go/ucp/cmd/ucp@latest
ucp version
```

### 1. Generate an ECDSA P-256 signing keypair (`keygen`)

UCP HTTP Message Signatures (RFC 9421) and Order Lifecycle webhooks require **ECDSA P-256** (`ecdsa-p256-sha256`).

```sh
ucp keygen \
  --kid merchant-key-2026 \
  --out-key ./keys/signing-key.pem \
  --out-jwk ./keys/signing-key.jwk.json
```

Private keys are written with `0600` permissions (never printed to stdout); omitting `--out-jwk` prints the public JWK JSON to stdout. Pass `--force` to overwrite existing files or `--json` for machine-readable output.

### 2. Scaffold a merchant config & profile (`init`)

Generate a self-validated `ucp-profile.json`, `merchant-config.json`, P-256 signing keys (or pass `--jwk <path>` to reuse an existing public JWK), and optional NGINX mTLS and supplemental feed templates:

```sh
# Sandbox / TEST scaffold (defaults to --mode native-checkout, --ucp-version 2026-04-08, --gpay-env TEST)
ucp init \
  --domain shop.example.com \
  --out-dir ./ucp-config \
  --mode full \
  --ucp-version 2026-04-08 \
  --rest-path /ucp/v1 \
  --mcp-path /mcp \
  --with-nginx-mtls \
  --with-sample-feed

# Production scaffold (PRODUCTION requires --gpay-merchant-id, --gpay-gateway, --gpay-gateway-merchant-id)
ucp init \
  --domain shop.example.com \
  --out-dir ./ucp-prod \
  --mode native-checkout \
  --ucp-version 2026-08-25 \
  --gpay-env PRODUCTION \
  --gpay-merchant-id BCR2DN4T12345678 \
  --gpay-merchant-name "Example Coffee Roasters" \
  --gpay-gateway stripe \
  --gpay-gateway-merchant-id acct_12345 \
  --jwk ./keys/signing-key.jwk.json
```

### 3. Run a local sandbox server (`serve`)

Launch an in-memory reference merchant backed by `ucpcheck.NewMerchant` and `google.NewMerchantMux` for local development:

```sh
ucp serve \
  --addr 127.0.0.1:8080 \
  --mode full \
  --ucp-version 2026-04-08 \
  --rest-path /ucp/v1 \
  --mcp-path /mcp
```

Set `--api-key <key>` (or the `UCP_API_KEY` environment variable) to enforce `X-API-Key` on API routes while keeping `/.well-known/ucp` public. Pass `--mcp-path ""` to disable MCP, `--key <pem>` / `--kid <id>` to use a persistent P-256 key, and `--base-url` when tunneling behind a public URL.

### 4. Validate offline profiles & live endpoints (`validate`)

```sh
# Offline profile validation (reads a file or "-" from stdin)
ucp validate --profile ./ucp-config/ucp-profile.json --mode full

# Live local sandbox validation with smoke check
ucp validate \
  --url http://127.0.0.1:8080 \
  --mode full \
  --allow-insecure-loopback \
  --smoke

# Live production validation (HTTPS enforced, optional --timeout 15s and --json)
ucp validate --url https://shop.example.com --mode native-checkout --smoke
```

Exit code is `0` when all checks pass (warnings such as `environment="TEST"` do not fail the exit code), `1` on any blocking failure, and `2` on flag/usage errors.

### 5. Validate and send Order Lifecycle webhooks (`webhook`)

Validate an order JSON snapshot locally before pushing it to Google:

```sh
ucp webhook validate --order ./order.json
ucp webhook validate --order ./order-eu.json --tax-inclusive --json
```

Sign (RFC 9421 ECDSA P-256) and inspect a webhook with `--dry-run` (all API keys are redacted in dry-run output), then deliver it live. Prefer setting `UCP_GOOGLE_WEBHOOK_API_KEY` instead of passing `--api-key` on the command line:

```sh
export UCP_GOOGLE_WEBHOOK_API_KEY="your-google-webhook-api-key"

# Dry run — inspect signed headers (Webhook-Id, Webhook-Timestamp, Idempotency-Key, Content-Digest, Signature-Input, Signature)
ucp webhook send \
  --partner-id 123456789 \
  --key ./keys/signing-key.pem \
  --kid merchant-key-2026 \
  --agent-profile https://shop.example.com/.well-known/ucp \
  --order ./order.json \
  --dry-run

# Live send (optional: --webhook-id <uuid>, --tax-inclusive, --use-query-key, --timeout 10s, --max-retries 3)
ucp webhook send \
  --partner-id 123456789 \
  --key ./keys/signing-key.pem \
  --kid merchant-key-2026 \
  --agent-profile https://shop.example.com/.well-known/ucp \
  --order ./order.json
```

Use `--endpoint <url>` (and `--allow-insecure-loopback` for localhost) to target a custom test receiver instead of Google's partner URL.

### 6. Generate & validate Merchant Center supplemental feeds (`feed`)

Generate a `native_commerce(checkout_eligibility:cart_eligibility)` TSV from inline `--items` (`id:checkout:cart` or `id:merchant_item_id:checkout:cart`) or from a CSV/JSON file via `--in`:

```sh
ucp feed generate \
  --items "sku-001:true:true,sku-002:false:true,sku-003:MERCH-003:true:true" \
  --out ./native-commerce-feed.tsv

ucp feed generate --in ./catalog-eligibility.csv --out ./native-commerce-feed.tsv --force
ucp feed validate --in ./native-commerce-feed.tsv
```

### 7. Verify Google UCP Root CA & generate NGINX mTLS config (`mtls`)

Download Google's official Root CA from `https://ucp.goog/certs/google_ucp_root_ca.crt`, verify its SHA-256 fingerprint before installing it, and generate a TLS 1.3 NGINX block that keeps `/.well-known/` public while requiring Google client certs on UCP API paths:

```sh
curl -fsSL https://ucp.goog/certs/google_ucp_root_ca.crt -o google_ucp_root_ca.crt

ucp mtls verify --cert ./google_ucp_root_ca.crt

ucp mtls nginx \
  --domain shop.example.com \
  --cert /etc/ssl/certs/shop.example.com.crt \
  --key /etc/ssl/private/shop.example.com.key \
  --root-ca /etc/ssl/certs/google_ucp_root_ca.crt \
  --upstream http://127.0.0.1:8080 \
  --rest-path /ucp/v1 \
  --mcp-path /mcp \
  --port 443 \
  --out ./nginx-mtls.conf
```

`--rest-path` defaults to `/ucp/v1` (matching `ucp init` and `ucp serve`); pass `--mcp-path` whenever MCP is enabled so the MCP endpoint also enforces mTLS with SSE-friendly proxy settings (`proxy_http_version 1.1`, `proxy_buffering off`).

### 8. Inspect versions (`version`)

```sh
ucp version        # human-readable
ucp version --json # structured JSON (cli_version, ucp_spec_version, ap2_spec_version, google_profile_versions)
```

---

## Go SDK Guide (`github.com/abcubed3/ucp-ap2-go/ucp/google`)

Install the `ucp` module (no extra third-party dependencies are added by `ucp/google`):

```sh
go get github.com/abcubed3/ucp-ap2-go/ucp
```

### 1. Configure the Google Pay Payment Handler (`com.google.pay`)

Use `google.NewGatewayGooglePayHandler` (for PSP gateways like Stripe, Adyen, Braintree) or `google.NewDirectGooglePayHandler` (for direct `ECv2` decryption). Both enforce `PAN_ONLY` auth methods and version `2026-01-23`; passing `nil` for `allowedNetworks` defaults to `VISA`, `MASTERCARD`, `AMEX`, and `DISCOVER`:

```go
gpay := google.NewGatewayGooglePayHandler(
	"gpay_primary",
	google.GooglePayEnvProduction, // use google.GooglePayEnvTest in sandbox
	google.GooglePayMerchantInfo{
		MerchantID:     "BCR2DN4T12345678",
		MerchantName:   "Example Coffee Roasters",
		MerchantOrigin: "shop.example.com",
	},
	"stripe",
	"acct_12345",
	[]string{"VISA", "MASTERCARD", "AMEX"},
)

// Or direct ECv2 tokenization:
directGPay := google.NewDirectGooglePayHandler(
	"gpay_direct",
	google.GooglePayEnvProduction,
	google.GooglePayMerchantInfo{
		MerchantID:     "BCR2DN4T12345678",
		MerchantName:   "Example Coffee Roasters",
		MerchantOrigin: "shop.example.com",
	},
	base64ECv2PublicKey,
	nil,
)
```

### 2. Wire the Merchant Server (`NewMerchantMux` & `APIKeyMiddleware`)

`google.NewMerchantMux` builds and validates your `/.well-known/ucp` profile, mounts public discovery (with `?version=` selection, `ETag`, `If-None-Match`, and `Cache-Control`), optionally mounts public `/.well-known/oauth-authorization-server` metadata, registers REST (via `rest.WithBasePath` so RFC 9421 paths stay intact) and optional MCP, enables legacy UCP codecs, automatically injects `com.google.pay` into checkout responses, and optionally wraps `APIKeyMiddleware`, OAuth Bearer verification, RFC 9421 signature verification, and AP2 mandates:

```go
merchantSrv, err := google.NewMerchantMux(google.MerchantConfig{
	BaseURL:           "https://shop.example.com",
	Mode:              google.ModeFull,
	Version:           google.Version20260408, // or google.Version20260825
	RESTBasePath:      "/ucp/v1",
	EnableMCP:         true,
	MCPPath:           "/mcp",
	Handlers: transport.Handlers{
		Checkout: myCheckoutSvc,
		Cart:     myCartSvc,
	},
	GooglePay:         gpay,
	SigningKeyID:      "merchant-key-2026",
	SigningSigner:     p256Signer, // *ecdsa.PrivateKey or KMS crypto.Signer
	APIKey:            os.Getenv("UCP_API_KEY"),
	RequireSignatures: true,
	AgentFetcher:      google.NewGoogleAgentFetcher(),
})
if err != nil {
	return err
}

// Always serve merchantSrv directly (not merchantSrv.Mux) so top-level
// middleware such as APIKeyMiddleware runs on non-well-known routes.
// If mtlsCfg uses tls.VerifyClientCertIfGiven on a single listener serving
// both public /.well-known/* and mTLS API routes, wrap with
// google.RequireMTLSMiddleware() so non-well-known routes require a verified
// client certificate chain.
handler := google.RequireMTLSMiddleware()(merchantSrv)
srv := &http.Server{
	Addr:              ":443",
	Handler:           handler,
	TLSConfig:         mtlsCfg,
	ReadHeaderTimeout: 10 * time.Second,
}
```

If you mount your own `http.Handler`, wrap it directly with `google.APIKeyMiddleware(expectedKey, google.WithAPIKeyHeader("X-API-Key"), google.WithAPIKeySkipPrefixes("/healthz"))`. `APIKeyMiddleware` uses constant-time comparison, canonicalizes request paths against traversal (`/.well-known/../ucp/...`), and **always** keeps `/.well-known/` public.

To run readiness diagnostics programmatically (for example in CI or startup tests), call `google.ValidateProfile`, `google.ValidateProfileJSON`, or `google.ValidateEndpoint(ctx, baseURL, google.WithValidateMode(google.ModeNativeCheckout), google.WithSmokeTest(true))`.

### 3. Return Canonical HTTP `200 OK` Errors & Warnings

Google's Native Checkout UI expects business logic failures (out-of-stock, payment declined, invalid discount code) inside HTTP **`200 OK`** checkout/cart `messages[]`—not HTTP `400`/`402`/`422` errors. All `google.New*Error` and `google.New*Warning` helpers scrub buyer PII via `transport.SanitizeMessage`:

```go
// Recoverable business error (HTTP 200 OK in checkout.Messages)
chk.Messages = append(chk.Messages,
	google.NewRecoverableError(
		google.ErrCodePaymentDeclined,
		"Card declined; please select another payment method.",
		"$.payment",
	),
	google.NewEscalationError(
		google.ErrCodeAddressUnverifiable,
		"Please verify your shipping address on our site.",
		"$.fulfillment",
		"https://shop.example.com/checkout/verify/"+chk.ID,
	),
	google.NewDiscountWarning(
		google.WarnCodeDiscountCodeExpired,
		"Promo code SPRING10 has expired.",
	),
)
```

Available helpers and constants in `ucp/google`:

- Constructors: `NewErrorMessage`, `NewRecoverableError`, `NewUnrecoverableError`, `NewEscalationError`, `NewEscalationErrorChecked`, `NewWarningMessage`, `NewDiscountWarning`.
- Classification helpers: `IsCanonicalErrorCode`, `IsWarningCode`.
- Severities: `SeverityRecoverable`, `SeverityUnrecoverable`, `SeverityRequiresBuyerInput`, `SeverityRequiresBuyerReview`.
- Canonical error codes (`ErrCode*`): `ErrCodeOutOfStock`, `ErrCodeItemUnavailable`, `ErrCodeItemIneligible`, `ErrCodeQuantityInvalidLimitExceeded`, `ErrCodeQuantityInvalidMinimumNotMet`, `ErrCodeTotalsInvalidMinimumNotMet`, `ErrCodeMissingBuyerInfo`, `ErrCodeAddressUndeliverable`, `ErrCodeAddressUnverifiable`, `ErrCodeMissingFulfillmentInfo`, `ErrCodeEligibilityInvalid`, `ErrCodeMissingBillingInfo`, `ErrCodeIdentityRequired` (REST 401), `ErrCodeInsufficientScope` (REST 403), `ErrCodePaymentDeclined`, `ErrCodePaymentFailed`, `ErrCodePaymentIneligible`, `ErrCodeRejectedForFraud`.
- Canonical warning codes (`WarnCode*`): `WarnCodeTotalsChanged`, `WarnCodeDiscountCodeInvalid`, `WarnCodeDiscountCodeExpired`, `WarnCodeDiscountCodeAlreadyApplied`, `WarnCodeDiscountCodeCombinationDisallowed`, `WarnCodeDiscountCodeUserNotLoggedIn`, `WarnCodeDiscountCodeUserIneligible`.

> [!NOTE]
> UCP `2026-08-25` strict outbound schema validation enumerates `recoverable`, `requires_buyer_input`, and `requires_buyer_review` on `CheckoutMessage.severity`. If you emit `google.SeverityUnrecoverable` (`google.NewUnrecoverableError`) through `NewMerchantMux`, set `MerchantConfig.WireValidationMode: transport.WireValidationRequestOnly`. For down-level `2026-04-08`, `2026-01-23`, and `2026-01-11` Google agents, `ucp/schema/legacy` automatically translates `messages[].message` to Google's `messages[].content` on the wire.

### 4. Extract Checkout Risk Signals (`ExtractCheckoutRiskSignals`)

Read fraud/risk signals across `CreateCheckout`, `UpdateCheckout`, and `CompleteCheckout` (`ExtractCreateCheckoutRiskSignals`, `ExtractUpdateCheckoutRiskSignals`, `ExtractCheckoutRiskSignals`) supporting both `2026-04-08+` (`com.google.*` / `dev.ucp.*` in `req.Signals`) and legacy `2026-01-23` (`req.Extensions["risk_signals"]` with unprefixed keys). Unknown keys are ignored safely and preserved in `signals.Raw`:

```go
func (s *myCheckoutSvc) CompleteCheckout(ctx context.Context, id string, req *schema.CompleteCheckoutRequest) (*schema.Checkout, error) {
	signals := google.ExtractCheckoutRiskSignals(req)
	// signals.IPAddress, signals.DeviceType, signals.DeviceTimezone,
	// signals.UserCountry, signals.UserState, signals.SessionStartTime,
	// signals.UserAgent, signals.Locale, signals.ViewportWidthPx,
	// signals.ViewportHeightPx, signals.AVSFullResult, signals.CVVResult,
	// signals.AuthenticationTriggered, signals.AuthorizationProcessedWith3DS
	if err := s.fraudCheck(ctx, signals); err != nil {
		return s.rejectWithMessage(id, google.NewRecoverableError(
			google.ErrCodeRejectedForFraud,
			"Order could not be processed.",
			"$.payment",
		)), nil
	}
	// ...
}
```

### 5. Send & Validate Order Lifecycle Webhooks (`OrderWebhookClient`)

Validate order payloads with `google.ValidateOrderWebhook` (optionally with `google.WithTaxInclusivePricing(true)` and `google.ApplyTaxInclusiveTotals`), then deliver signed snapshots asynchronously with `google.OrderWebhookClient`:

```go
// For tax-inclusive regions (e.g. EU/UK), fold "tax" into "subtotal":
order.Totals = google.ApplyTaxInclusiveTotals(order.Totals)

if issues := google.ValidateOrderWebhook(order, google.WithTaxInclusivePricing(true)); len(issues) > 0 {
	return fmt.Errorf("invalid order webhook: %v", issues)
}

whClient, err := google.NewOrderWebhookClient(google.OrderWebhookConfig{
	PartnerID:          "123456789",
	APIKey:             os.Getenv("UCP_GOOGLE_WEBHOOK_API_KEY"),
	KeyID:              "merchant-key-2026",
	Signer:             p256Signer, // validated eagerly with signing.ValidateP256Signer
	MerchantProfileURL: "https://shop.example.com/.well-known/ucp",
	Timeout:            google.DefaultOrderWebhookTimeout,     // 10s
	MaxAttempts:        google.DefaultOrderWebhookMaxAttempts, // 4 attempts total
})
if err != nil {
	return err
}

// Pass a stable eventID (or "" to auto-generate a UUID v4).
// Retries ONLY network errors, timeouts, and 5xx with the same Webhook-Id & Idempotency-Key.
// Never retries 4xx (wraps google.ErrOrderWebhookRejected).
resp, err := whClient.SendOrder(ctx, order, "")
```

### 6. Verify Google UCP Root CA & Configure mTLS (`VerifyRootCACert` & `NewMTLSConfig`)

Verify the downloaded `google_ucp_root_ca.crt` against `google.RootCASHA256Fingerprint` before constructing a TLS 1.3 `*tls.Config`:

```go
rootCAPEM, err := os.ReadFile("/etc/ssl/certs/google_ucp_root_ca.crt")
if err != nil {
	return err
}
if _, err := google.VerifyRootCACert(rootCAPEM); err != nil {
	return fmt.Errorf("untrusted Google UCP Root CA: %w", err)
}

// If the same listener serves both public /.well-known/ucp and protected API
// routes, use tls.VerifyClientCertIfGiven and wrap the handler with
// google.RequireMTLSMiddleware() (exempts /.well-known/* and rejects other
// routes unless len(r.TLS.VerifiedChains) > 0). Passing tls.NoClientCert
// defaults fail-closed to tls.RequireAndVerifyClientCert (dedicated API listener).
mtlsCfg, err := google.NewMTLSConfig(rootCAPEM, tls.VerifyClientCertIfGiven)
if err != nil {
	return err
}
handler := google.RequireMTLSMiddleware()(merchantSrv)
```

To terminate mTLS at NGINX instead of Go, call `google.GenerateNGINXMTLSConfig(google.NGINXMTLSConfig{..., MCPPath: "/mcp"})`.

### 7. Generate Merchant Center Supplemental Feeds (`WriteNativeCommerceFeedTSV`)

`native_commerce` overwrites completely on every Merchant Center upload, so Google recommends managing eligibility via a dedicated supplemental feed:

```go
err := google.WriteNativeCommerceFeedTSV(file, []google.FeedEligibilityRow{
	{ID: "offer_1001", MerchantItemID: "SKU-1001", CheckoutEligibility: true, CartEligibility: true},
	{ID: "offer_sub1", MerchantItemID: "SUB-001", CheckoutEligibility: false, CartEligibility: true},
})
```

Parse and validate existing TSV files with `rows, issues, err := google.ParseNativeCommerceFeedTSV(r)`.

---

## Security & Production Readiness Checklist

Before promoting your integration from sandbox to production in **Google Merchant Center → Settings → UCP integration**:

- [ ] **Public discovery endpoints:** `/.well-known/ucp` (and `/.well-known/oauth-authorization-server` if identity linking is enabled) return HTTP `200 OK` over HTTPS with **no** API key, OAuth Bearer token, WAF challenge, redirect, or mTLS requirement.
- [ ] **No static IP allowlisting:** Do not allowlist Google IPs on firewalls or WAFs; authenticate callers using mTLS, RFC 9421 signatures against Google's `ucp.goog` profile keys, and `X-API-Key` / OAuth.
- [ ] **No WAF/rate-limit false positives:** Ensure WAF and rate-limiting rules do not return `403` or `429` to Google checkout traffic (Google does not retry `403`/`429` during live sessions).
- [ ] **TLS 1.3 & mTLS on API routes:** Verify `google_ucp_root_ca.crt` matches SHA-256 `6E:B1:D7:72:57:86:32:42:8B:8C:FF:F3:4F:76:60:D6:3A:FA:62:E6:FC:F2:DA:F7:4D:CA:9A:A7:7D:F3:D0:93` (`CN=Google UCP Root CA, O=Google LLC`) via `ucp mtls verify` or `google.VerifyRootCACert`, and enforce mTLS only on UCP API paths (never `/.well-known/*`).
- [ ] **Production Google Pay configuration:** Switch `com.google.pay` from `environment: "TEST"` to `environment: "PRODUCTION"` with your live Google Pay & Wallet Console `merchant_id`, registered `merchant_origin`, and `PAN_ONLY` enabled on your payment gateway.
- [ ] **Separate sandbox and production credentials:** Use distinct ECDSA P-256 signing keys, `X-API-Key` secrets, OAuth credentials, and `UCP_GOOGLE_WEBHOOK_API_KEY` values between sandbox and production. Keep private keys in a secret manager or KMS (see [Signing Keys & Cloud KMS](kms-signing.md)).
- [ ] **RFC 9421 key rotation hygiene:** Allowlist all signing keys published in Google's agent profile (including incubated keys), honor `Cache-Control`, and perform a cooldown-bounded refresh on unrecognized `kid` (`discovery.Fetcher.RefreshProfileURL`, invoked once automatically by `ucp/transport/rest` and `ucp/transport/mcp` signature verification middleware when using `google.NewGoogleAgentFetcher`).
- [ ] **HTTP `200 OK` business errors without PII:** Return business failures (`out_of_stock`, `payment_declined`, etc.) in HTTP `200 OK` `messages[]` using `google.NewRecoverableError` / `google.NewDiscountWarning`; never expose buyer PII/SPII.
- [ ] **Sequential Order Lifecycle webhooks:** Deliver updates strictly in order: `processing` (order created) → `shipped` (**`tracking_number` and HTTPS `tracking_url` mandatory**) → `delivered`. Keep `Webhook-Id` and `Idempotency-Key` identical across retries and never retry `4xx`.
- [ ] **Merchant Center account & feed prerequisites:** Verify Free Listings standing, configured return policy and customer support contacts, and a supplemental `native_commerce` feed marking ineligible products (subscriptions, pre-orders, personalized/final-sale/used items) with `checkout_eligibility=FALSE`.
- [ ] **Final live check:** Run `ucp validate --url https://<your-domain> --mode <mode> --smoke` and confirm zero failures and zero `TEST`-environment warnings.
