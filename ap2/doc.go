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
//   - [ap2.abcubed3.dev/spec]: Official embedded AP2 v0.2 JSON
//     Schemas and SHA-256 lockfile verification.
//   - [ap2.abcubed3.dev/jcs]: RFC 8785 JSON Canonicalization
//     Scheme (UTF-16 key sorting, ECMAScript numbers, top-level key exclusion).
//   - [ap2.abcubed3.dev/mandate]: AP2 v0.2 domain models
//     (OpenCheckoutMandate, CheckoutMandate, OpenPaymentMandate, PaymentMandate),
//     integer minor-unit Amount, typed constraints, InstrumentBinder SPI, and builders.
//   - [ap2.abcubed3.dev/vdc]: RFC 7517/7638/9901 JWK, X.509
//     PKI (`x5c`), JWS (`ES256`, `ES384`, `ES512`, `EdDSA`), CachedPublicKeySigner,
//     SD-JWT disclosure trees, `checkout_jwt`, and `~~`-joined `dSD-JWT` chains.
//   - [ap2.abcubed3.dev/verify]: Stateless Direct and
//     Autonomous chain verifiers, Dinic max-flow line-item evaluation, payment
//     constraint evaluators, and 5-step VerifyDispute auditing.
//   - [ap2.abcubed3.dev/receipt]: Signed CheckoutReceipt and
//     PaymentReceipt (`"Success"` / `"Error"`) JWS issuance and verification.
//   - [ap2.abcubed3.dev/delegation]: OpenID4VP `dc_api` DCQL
//     requests, `transaction_data` UI parity, `com.emvco.dpc` verification, and
//     Trusted Agent Provider `sd-jwt-vc` delegation.
//   - [ap2.abcubed3.dev/agent]: Key-isolated Shopping Agent
//     MandateSigner, opaque handles, anti-double-spend leases, and escalation.
//   - [ap2.abcubed3.dev/provider]: Credential Provider
//     PaymentTokenStore SPI, atomic budget reservation, composite JWS tokens, and
//     receipt settlement.
//   - [ap2.abcubed3.dev/processor]: Merchant Payment Processor
//     verification, pluggable SettlementStore replay protection, authorization
//     dispatch, and signed Success/Error receipts.
//   - [ap2.abcubed3.dev/a2a]: Agent2Agent (A2A) `ap2/v1` and
//     `v0.2` DataPart mandate and receipt serialization helpers.
//   - [ap2.abcubed3.dev/telemetry]: Zero-dependency
//     verification Observer, SpanObserver, RoleObserver, and SlogObserver hooks.
//   - [ap2.abcubed3.dev/ap2check]: Reusable contract test suites for custom
//     MandateStore, PaymentTokenStore, and SettlementStore implementations.
package ap2

// SpecVersion is the AP2 protocol specification version implemented by this module.
const SpecVersion = "v0.2"
