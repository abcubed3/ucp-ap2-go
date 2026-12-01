// Package ucp provides a pure-Go SDK for the Universal Commerce Protocol (UCP)
// 2026-08-25 specification.
//
// Core packages provide versioned embedded specification registries
// ([github.com/abcubed3/ucp-ap2-go/ucp/spec]), generated canonical schema models
// ([github.com/abcubed3/ucp-ap2-go/ucp/schema]), SSRF-hardened merchant discovery
// and bounded ETag/TTL caching ([github.com/abcubed3/ucp-ap2-go/ucp/discovery]),
// ordered multi-version capability and multi-parent extension negotiation
// ([github.com/abcubed3/ucp-ap2-go/ucp/negotiate]), RFC 9421/9530/8941 request
// signing ([github.com/abcubed3/ucp-ap2-go/ucp/signing]), capability-split REST,
// MCP, and reverse-proxy transports ([github.com/abcubed3/ucp-ap2-go/ucp/transport],
// [github.com/abcubed3/ucp-ap2-go/ucp/transport/proxy]), AP2 mandate checkout
// verification and receipt middleware ([github.com/abcubed3/ucp-ap2-go/ucp/ap2bridge]),
// and zero-dependency telemetry hooks ([github.com/abcubed3/ucp-ap2-go/ucp/telemetry]).
package ucp

import "github.com/abcubed3/ucp-ap2-go/ucp/spec"

// SpecVersion is the pinned canonical UCP specification version implemented by this module.
const SpecVersion = "2026-08-25"

// SupportedSpecVersions returns the sorted list of UCP specification versions
// supported by the default embedded specification registry.
func SupportedSpecVersions() []string {
	return spec.DefaultRegistry().SupportedVersions()
}
