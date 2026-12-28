// Package ucp provides a pure-Go SDK for the Universal Commerce Protocol (UCP)
// 2026-08-25 specification.
//
// # Module Navigation
//
// The ucp module is organized into focused packages covering discovery,
// multi-version negotiation, cryptography, capability-split transports,
// identity linking, bulk catalog feeds, permalinks, and AP2 mandate bridging:
//
//   - [github.com/abcubed3/ucp-ap2-go/ucp/spec]: Versioned embedded JSON Schema
//     Draft 2020-12 snapshots and SHA-256 lockfile verification.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/schema]: Generated canonical UCP
//     structs, lossless extensions, top-level JSON splicing, and VersionCodec.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy]: Deterministic codecs
//     translating down-level 2026-04-08 and 2026-01-11 wire formats to and from
//     canonical 2026-08-25 models.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/discovery]: SSRF-hardened
//     /.well-known/ucp fetcher with bounded ETag/TTL caching and IDNA authority
//     verification.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/negotiate]: Ordered multi-version
//     capability intersection, cycle-checked extension DAG resolution, and
//     fail-closed AP2 session locking.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/payment]: Completion instrument
//     extraction, payment terms and split validation, authentication action
//     discovery, and raw-PAN Luhn rejection.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/signing]: RFC 8941 UCP-Agent parsing,
//     RFC 9530 Content-Digest, mTLS, and RFC 9421 ECDSA P-256 request and
//     response signing ([github.com/abcubed3/ucp-ap2-go/ucp/signing.SignResponse],
//     [github.com/abcubed3/ucp-ap2-go/ucp/signing.NewResponseSigningMiddleware]).
//   - [github.com/abcubed3/ucp-ap2-go/ucp/transport]: Raw-JSON EnvelopeEngine,
//     ServiceWrapper, capability-split Handlers including Ask
//     ([github.com/abcubed3/ucp-ap2-go/ucp/transport.AskService]) and Order
//     Management ([github.com/abcubed3/ucp-ap2-go/ucp/transport.OrderService]),
//     CheckoutWireFinalizer, and session/idempotency store SPIs.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/transport/rest]: Dynamic
//     route-filtering REST server handler and outbound REST client.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/transport/mcp]: Model Context
//     Protocol Streamable HTTP server, client, and stateless SessionStore SPI.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/transport/a2a]: Agent2Agent (A2A)
//     v1.0 JSON-RPC 2.0 transport binding, Agent Card publishing/discovery, and
//     DataPart marshaling.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded]: Embedded Action
//     Protocol JSON-RPC 2.0 postMessage host session and outcome reconciliation.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy]: HTTP, MCP, and SSE
//     reverse-proxy gateway handlers.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/identity]: OAuth 2.0 identity linking
//     (RFC 8414 metadata, PKCE S256, private_key_jwt, revocation, dynamic client
//     registration, and Accelerated IdP Chaining).
//   - [github.com/abcubed3/ucp-ap2-go/ucp/permalink]: Deterministic browser
//     intent permalink URL construction, parsing, and GET-only redirect handoff.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/catalogfeed]: Bulk catalog feed
//     discovery, SSRF-hardened streaming retrieval, SHA-256 verification, and
//     gzipped JSONL codecs.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge]: AP2 mandate checkout
//     verification, merchant authorization signing, redemption guards, and
//     receipt attachment middleware.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/webhooks]: RFC 9421 signed Order
//     Lifecycle webhook sender and deduplicating receiver handler.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/google]: Google UCP merchant
//     integration SDK (NewMerchantMux, Google Pay handlers, API key and mTLS
//     helpers, signed order webhooks, readiness validation, and Merchant Center
//     supplemental feeds).
//   - [github.com/abcubed3/ucp-ap2-go/ucp/cmd/ucp]: Standalone Google UCP
//     merchant integration CLI (keygen, init, serve, validate, webhook, feed,
//     mtls, version).
//   - [github.com/abcubed3/ucp-ap2-go/ucp/telemetry]: Zero-dependency span,
//     propagation, event, and payment-action telemetry hooks.
//   - [github.com/abcubed3/ucp-ap2-go/ucp/ucpcheck]: In-memory reference
//     merchant and protocol conformance suite.
package ucp

import "github.com/abcubed3/ucp-ap2-go/ucp/spec"

// SpecVersion is the pinned canonical UCP specification version implemented by this module.
const SpecVersion = "2026-08-25"

// SupportedSpecVersions returns the sorted list of UCP specification versions
// supported by the default embedded specification registry.
func SupportedSpecVersions() []string {
	return spec.DefaultRegistry().SupportedVersions()
}
