// Package ucp provides a pure-Go SDK for the Universal Commerce Protocol (UCP)
// 2026-08-25 specification.
//
// # Module Navigation
//
// The ucp module is organized into focused packages covering discovery,
// multi-version negotiation, cryptography, capability-split transports,
// identity linking, bulk catalog feeds, permalinks, and AP2 mandate bridging:
//
//   - [ucp.abcubed3.dev/agent]: High-level autonomous shopping
//     agent client coordinating discovery, negotiation, REST/MCP transport,
//     AP2 mandate binding, and signed receipt verification.
//   - [ucp.abcubed3.dev/spec]: Versioned embedded JSON Schema
//     Draft 2020-12 snapshots and SHA-256 lockfile verification.
//   - [ucp.abcubed3.dev/schema]: Generated canonical UCP
//     structs, lossless extensions, top-level JSON splicing, and VersionCodec.
//   - [ucp.abcubed3.dev/schema/legacy]: Deterministic codecs
//     translating down-level 2026-04-08 and 2026-01-11 wire formats to and from
//     canonical 2026-08-25 models.
//   - [ucp.abcubed3.dev/discovery]: SSRF-hardened
//     /.well-known/ucp fetcher with bounded ETag/TTL caching,
//     [ucp.abcubed3.dev/discovery.NewHandler] for serving discovery profiles,
//     and IDNA authority verification.
//   - [ucp.abcubed3.dev/negotiate]: Ordered multi-version
//     capability intersection, cycle-checked extension DAG resolution, and
//     fail-closed AP2 session locking.
//   - [ucp.abcubed3.dev/payment]: Completion instrument
//     extraction, payment terms and split validation, authentication action
//     discovery, and raw-PAN Luhn rejection.
//   - [ucp.abcubed3.dev/signing]: RFC 8941 UCP-Agent parsing,
//     RFC 9530 Content-Digest, mTLS, and RFC 9421 ECDSA P-256 request and
//     response signing ([ucp.abcubed3.dev/signing.SignResponse],
//     [ucp.abcubed3.dev/signing.NewResponseSigningMiddleware]).
//   - [ucp.abcubed3.dev/transport]: Raw-JSON EnvelopeEngine,
//     ServiceWrapper, capability-split Handlers including Ask
//     ([ucp.abcubed3.dev/transport.AskService]) and Order
//     Management ([ucp.abcubed3.dev/transport.OrderService]),
//     CheckoutWireFinalizer, and session/idempotency store SPIs.
//   - [ucp.abcubed3.dev/transport/rest]: Dynamic
//     route-filtering REST server handler and outbound REST client.
//   - [ucp.abcubed3.dev/transport/mcp]: Model Context
//     Protocol Streamable HTTP server, client, and stateless SessionStore SPI.
//   - [ucp.abcubed3.dev/transport/a2a]: Agent2Agent (A2A)
//     v1.0 JSON-RPC 2.0 transport binding, Agent Card publishing/discovery, and
//     DataPart marshaling.
//   - [ucp.abcubed3.dev/transport/embedded]: Embedded Action
//     Protocol JSON-RPC 2.0 postMessage host session,
//     [ucp.abcubed3.dev/transport/embedded.HostRouter]
//     ([ucp.abcubed3.dev/transport/embedded.NewHostRouter]), and outcome
//     reconciliation.
//   - [ucp.abcubed3.dev/transport/proxy]: HTTP, MCP, and SSE
//     reverse-proxy gateway handlers.
//   - [ucp.abcubed3.dev/identity]: OAuth 2.0 identity linking
//     ([ucp.abcubed3.dev/identity.CachingTokenSource] /
//     [ucp.abcubed3.dev/identity.NewRefreshingTokenSource], RFC 8414 metadata,
//     PKCE S256, private_key_jwt, revocation, dynamic client registration, and
//     Accelerated IdP Chaining).
//   - [ucp.abcubed3.dev/permalink]: Deterministic browser
//     intent permalink URL construction, parsing, and GET-only redirect handoff.
//   - [ucp.abcubed3.dev/catalogfeed]: Bulk catalog feed
//     discovery, SSRF-hardened streaming retrieval, SHA-256 verification, and
//     gzipped JSONL codecs.
//   - [ucp.abcubed3.dev/ap2bridge]: AP2 mandate checkout
//     verification, merchant authorization signing, redemption guards, and
//     receipt attachment middleware.
//   - [ucp.abcubed3.dev/webhooks]: RFC 9421 signed Order
//     Lifecycle webhook sender and deduplicating receiver handler.
//   - [ucp.abcubed3.dev/google]: Google UCP merchant
//     integration SDK (NewMerchantMux, Google Pay handlers, API key and mTLS
//     helpers, signed order webhooks, readiness validation, and Merchant Center
//     supplemental feeds).
//   - [ucp.abcubed3.dev/cmd/ucp]: Standalone Google UCP
//     merchant integration CLI (keygen, init, serve, validate, webhook, feed,
//     mtls, version).
//   - [ucp.abcubed3.dev/telemetry]: Zero-dependency span,
//     propagation, event, and payment-action telemetry hooks, plus
//     [ucp.abcubed3.dev/telemetry.SlogHook]
//     ([ucp.abcubed3.dev/telemetry.NewSlogHook]) and
//     [ucp.abcubed3.dev/telemetry.MultiHook]
//     ([ucp.abcubed3.dev/telemetry.NewMultiHook]).
//   - [ucp.abcubed3.dev/ucpcheck]: In-memory reference
//     merchant and protocol conformance suite.
package ucp

import "ucp.abcubed3.dev/spec"

// SpecVersion is the pinned canonical UCP specification version implemented by this module.
const SpecVersion = "2026-08-25"

// SupportedSpecVersions returns the sorted list of UCP specification versions
// supported by the default embedded specification registry.
func SupportedSpecVersions() []string {
	return spec.DefaultRegistry().SupportedVersions()
}
