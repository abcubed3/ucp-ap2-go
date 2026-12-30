// Package connect provides shared ConnectRPC, gRPC, and gRPC-Web transport
// utilities for the Universal Commerce Protocol (UCP) and Agent2Agent (A2A)
// modules in ucp-ap2-go.
//
// It includes Protobuf-generated wire types under
// [ucp.abcubed3.dev/connect/gen/a2av1] and
// [ucp.abcubed3.dev/connect/gen/ucprpcv1], transport bindings
// under [ucp.abcubed3.dev/connect/a2agrpc],
// [ucp.abcubed3.dev/connect/ucprpc], and
// [ucp.abcubed3.dev/connect/backend], error mapping between
// UCP/AP2/A2A sentinels and Connect error codes with PII sanitization,
// SSRF-hardened HTTP/2 and h2c client/server helpers, structured log/slog
// client diagnostics via WithLogger and WithDebugLogging across
// [ucp.abcubed3.dev/connect/a2agrpc], [ucp.abcubed3.dev/connect/ucprpc], and
// [ucp.abcubed3.dev/connect/backend], and inbound HTTP middleware enforcing
// request IDs, W3C trace propagation, and optional RFC 9421 ECDSA P-256
// request and response signatures.
package connect
