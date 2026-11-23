// Package ucp provides a pure-Go SDK for the Universal Commerce Protocol (UCP)
// 2026-08-25 specification.
//
// Core packages provide generated schema models ([github.com/abcubed3/ucp-ap2-go/ucp/schema]),
// SSRF-hardened merchant discovery and bounded ETag/TTL caching
// ([github.com/abcubed3/ucp-ap2-go/ucp/discovery]), server-selects capability
// and multi-parent extension negotiation ([github.com/abcubed3/ucp-ap2-go/ucp/negotiate]),
// RFC 9421/9530/8941 request signing ([github.com/abcubed3/ucp-ap2-go/ucp/signing]),
// and zero-dependency telemetry hooks ([github.com/abcubed3/ucp-ap2-go/ucp/telemetry]).
package ucp

// SpecVersion is the pinned UCP specification version implemented by this module.
const SpecVersion = "2026-08-25"
