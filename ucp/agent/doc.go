// Package agent provides a high-level autonomous shopping agent client for
// the Universal Commerce Protocol (UCP 2026-08-25) and Agent Payments Protocol
// (AP2 v0.2).
//
// [Client] coordinates merchant discovery ([ucp.abcubed3.dev/discovery.Fetcher]),
// capability negotiation ([ucp.abcubed3.dev/negotiate.IntersectContext]),
// signed REST ([ucp.abcubed3.dev/transport/rest.NewClient]) or MCP Streamable
// HTTP ([ucp.abcubed3.dev/transport/mcp.NewClient]) transport setup,
// ap2.merchant_authorization verification
// ([ucp.abcubed3.dev/ap2bridge.VerifyMerchantAuthorization]), Open-to-Closed
// AP2 mandate binding, and signed receipt verification
// ([ucp.abcubed3.dev/ap2bridge.VerifyReceipts]).
//
// # Signing Key Separation
//
// UCP HTTP Message Signatures (RFC 9421) require ECDSA P-256 keys, validated
// eagerly via [ucp.abcubed3.dev/signing.ValidateP256Signer] when configured
// with [WithHTTPSigner] or [WithHTTPKey]. AP2 mandate delegation configured
// with [WithAP2Signer] accepts either ECDSA P-256 (ES256) or Ed25519 (EdDSA)
// signers and wraps them with [ap2.abcubed3.dev/vdc.NewCachedPublicKeySigner]
// to avoid repeated KMS public-key RPCs.
//
// # Local Development Guardrails
//
// Outbound merchant and agent profile URLs require HTTPS by default and block
// private/loopback network targets via SSRF dial controls. For local
// development against http://127.0.0.1 or http://localhost, opt in explicitly
// with [WithAllowInsecureLoopback](true).
package agent
