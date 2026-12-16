// Package embedded implements the Universal Commerce Protocol (UCP 2026-08-25)
// Embedded Checkout Protocol (ECP) and Embedded Preview/Cart Protocol (ep.cart.*)
// over JSON-RPC 2.0.
//
// It provides:
//   - Strict JSON-RPC 2.0 request/response framing with size bounds, duplicate-key
//     rejection, integer/string ID validation, and PII-scrubbed error messages.
//   - Strict postMessage / WebView origin allowlist validation (HTTPS-only by
//     default, default-port canonicalization, zero wildcards/null/userinfo/paths)
//     and CSP frame-ancestors generation.
//   - Typed codecs for ECP lifecycle (ec.ready, ec.start, ec.complete, ec.error,
//     ec.resize), checkout/cart mutations (ec.checkout.update, ep.cart.get,
//     ep.cart.update), and UI delegation (ec.payment.credential_request,
//     ec.payment.instruments_change_request, ec.fulfillment.address_change_request).
//   - HostRouter for host/platform-side dispatch with per-method delegation gating,
//     lifecycle enforcement, PCI raw-PAN rejection, AP2 session lock enforcement,
//     and bounded-cardinality telemetry.
//   - MerchantBridge and VerifyEmbeddedCompletion for authoritative server-side
//     completion verification against EnvelopeEngine / CheckoutClient and
//     CheckoutSessionStore.
package embedded
