// Package ap2 implements the Agent Payments Protocol (AP2) v0.2 specification
// in pure Go using only the Go standard library.
//
// AP2 enables a human buyer to authorize delegated purchases for an AI agent
// (Autonomous mode) or directly approve a specific purchase (Direct mode)
// using cryptographically bound Verifiable Digital Credentials (`dSD-JWT` chains
// and Key Binding JWTs) and signed Success/Rejection settlement receipts.
//
// # Module Navigation
//
// The ap2 module is organized into focused, zero-external-dependency packages:
//
//   - [github.com/abcubed3/ucp-ap2-go/ap2/spec]: Official embedded AP2 v0.2 JSON
//     Schemas and SHA-256 lockfile verification.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/jcs]: RFC 8785 JSON Canonicalization
//     Scheme (UTF-16 key sorting, ECMAScript numbers, top-level key exclusion).
//   - [github.com/abcubed3/ucp-ap2-go/ap2/mandate]: AP2 v0.2 domain models
//     (OpenCheckoutMandate, CheckoutMandate, OpenPaymentMandate, PaymentMandate),
//     integer minor-unit Amount, typed constraints, InstrumentBinder SPI, and builders.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/vdc]: RFC 7517/7638/9901 JWK, X.509
//     PKI (`x5c`), JWS (`ES256`, `ES384`, `ES512`, `EdDSA`), CachedPublicKeySigner,
//     SD-JWT disclosure trees, `checkout_jwt`, and `~~`-joined `dSD-JWT` chains.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/verify]: Stateless Direct and
//     Autonomous chain verifiers, Dinic max-flow line-item evaluation, payment
//     constraint evaluators, and 5-step VerifyDispute auditing.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/receipt]: Signed CheckoutReceipt and
//     PaymentReceipt (`"Success"` / `"Error"`) JWS issuance and verification.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/delegation]: OpenID4VP `dc_api` DCQL
//     requests, `transaction_data` UI parity, `com.emvco.dpc` verification, and
//     Trusted Agent Provider `sd-jwt-vc` delegation.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/agent]: Key-isolated Shopping Agent
//     MandateSigner, opaque handles, anti-double-spend leases, and escalation.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/provider]: Credential Provider
//     PaymentTokenStore SPI, atomic budget reservation, composite JWS tokens, and
//     receipt settlement.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/processor]: Merchant Payment Processor
//     verification, pluggable SettlementStore replay protection, authorization
//     dispatch, and signed Success/Error receipts.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/a2a]: Agent2Agent (A2A) `ap2/v1` and
//     `v0.2` DataPart mandate and receipt serialization helpers.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/telemetry]: Zero-dependency
//     verification Observer, SpanObserver, RoleObserver, and SlogObserver hooks.
package ap2

// SpecVersion is the AP2 protocol specification version implemented by this module.
const SpecVersion = "v0.2"
