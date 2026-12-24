// Package google provides Google Universal Commerce Protocol (UCP) merchant
// integration primitives built on top of the core ucp packages.
//
// It covers the Google-specific requirements for Native Checkout on Google
// (AI Mode in Search and Gemini), Universal Cart handoff, and combined
// deployments:
//
//   - Google agent profile URLs, UCP version identifiers, Root CA metadata, and
//     integration [Mode] constants ([AgentProfileURL], [VersionedAgentProfileURL],
//     [OrderWebhookURL]).
//   - Strongly-typed Google Pay payment handler configuration and validation
//     ([GooglePayHandler], [NewGatewayGooglePayHandler],
//     [NewDirectGooglePayHandler], [ParseGooglePayHandler]).
//   - Canonical Google checkout error and warning codes with PII-sanitized
//     [schema.Message] constructors ([NewErrorMessage], [NewRecoverableError],
//     [NewUnrecoverableError], [NewEscalationError], [NewWarningMessage],
//     [NewDiscountWarning]).
//   - Checkout risk signal parsing across UCP 2026-04-08+ and 2026-01-23 payloads
//     ([RiskSignals], [ParseRiskSignals], [ExtractCheckoutRiskSignals]).
//   - Authentication and mutual TLS helpers: constant-time X-API-Key middleware
//     that keeps well-known discovery endpoints public ([APIKeyMiddleware]),
//     SSRF-hardened Google agent profile fetching ([NewGoogleAgentFetcher]),
//     Google UCP Root CA SHA-256 verification ([VerifyRootCACert]), TLS 1.3
//     server mTLS configuration ([NewMTLSConfig]), and NGINX reverse-proxy config
//     generation ([GenerateNGINXMTLSConfig]).
//   - Order lifecycle webhook validation, tax-inclusive total helpers, and
//     RFC 9421 signed webhook delivery with exponential backoff on transient 5xx
//     and network errors ([ValidateOrderWebhook], [ApplyTaxInclusiveTotals],
//     [OrderWebhookClient], [NewOrderWebhookClient]).
//   - Single-constructor merchant HTTP server wiring for discovery, OAuth
//     metadata, REST, optional MCP, API key protection, RFC 9421 signatures,
//     optional AP2 mandate bridging, and automatic Google Pay handler injection
//     ([MerchantConfig], [MerchantServer], [NewMerchantMux], [BuildProfile],
//     [MarshalProfile]).
//   - Pure-Go merchant readiness diagnostics ([ValidationReport],
//     [ValidateProfile], [ValidateProfileJSON], [ValidateEndpoint]).
//   - Google Merchant Center supplemental feed TSV encoding and validation for
//     native commerce eligibility ([FeedEligibilityRow],
//     [FormatNativeCommerceValue], [WriteNativeCommerceFeedTSV],
//     [ParseNativeCommerceFeedTSV]).
package google
