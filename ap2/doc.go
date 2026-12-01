// Package ap2 implements the Agent Payments Protocol (AP2) v0.2 specification
// in pure Go using only the Go standard library.
//
// AP2 enables a human buyer to authorize delegated purchases for an AI agent
// (Autonomous mode) or directly approve a specific purchase (Direct mode)
// using cryptographically bound Verifiable Digital Credentials (SD-JWTs and
// Key Binding JWTs) and signed settlement receipts.
//
// # Module Navigation
//
// The ap2 module is organized into focused, zero-external-dependency packages:
//
//   - [github.com/abcubed3/ucp-ap2-go/ap2/jcs]: RFC 8785 JSON Canonicalization
//     Scheme (UTF-16 key sorting, ECMAScript numbers, top-level key exclusion).
//   - [github.com/abcubed3/ucp-ap2-go/ap2/mandate]: AP2 v0.2 domain models
//     (OpenCheckoutMandate, ClosedCheckoutMandate, OpenPaymentMandate,
//     ClosedPaymentMandate), minor-unit Money, Constraints, and builders.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/vdc]: RFC 7517/7638 JWK (P-256 and
//     Ed25519), RFC 7515 JWS (ES256 and EdDSA), CachedPublicKeySigner, and
//     RFC 9901 SD-JWT + kb+jwt issuance and verification.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/verify]: Stateless Direct and
//     Autonomous mandate chain verifiers with checkout payload and digest
//     fast-path binding checks.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/receipt]: Signed CheckoutReceipt and
//     PaymentReceipt JWS issuance and verification.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/a2a]: Agent2Agent (A2A) DataPart
//     mandate and receipt bundle serialization helpers.
//   - [github.com/abcubed3/ucp-ap2-go/ap2/telemetry]: Zero-dependency
//     verification Observer and SpanObserver hooks.
package ap2

// SpecVersion is the AP2 protocol specification version implemented by this module.
const SpecVersion = "v0.2"
