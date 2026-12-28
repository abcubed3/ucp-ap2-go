// Package connect provides shared ConnectRPC, gRPC, and gRPC-Web transport
// utilities for the Universal Commerce Protocol (UCP) and Agent2Agent (A2A)
// modules in ucp-ap2-go.
//
// It includes Protobuf-generated wire types under
// [github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1] and
// [github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1], transport bindings
// under [github.com/abcubed3/ucp-ap2-go/connect/a2agrpc],
// [github.com/abcubed3/ucp-ap2-go/connect/ucprpc], and
// [github.com/abcubed3/ucp-ap2-go/connect/backend], error mapping between
// UCP/AP2/A2A sentinels and Connect error codes with PII sanitization,
// SSRF-hardened HTTP/2 and h2c client/server helpers, and inbound HTTP
// middleware enforcing request IDs, W3C trace propagation, and optional RFC
// 9421 ECDSA P-256 request and response signatures.
package connect
