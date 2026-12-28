// Package a2agrpc implements the Universal Commerce Protocol (UCP 2026-08-25)
// A2A v1.0 ConnectRPC and gRPC transport binding.
//
// It bridges Connect, gRPC, and gRPC-Web wire traffic carrying
// [a2av1] Protobuf messages to the transport-agnostic
// [a2a.Server] and [transport.EnvelopeEngine], preserving exact raw JSON wire
// bytes in [a2av1.Part] (via raw_json) for lossless AP2 JCS signing and
// verification while remaining interoperable with external Struct-only A2A v1.0
// gRPC clients.
//
// Shared protocol modes, HTTP/2 (h2c) helpers, error mapping, and RFC 9421
// middleware live in the parent [github.com/abcubed3/ucp-ap2-go/connect] package.
package a2agrpc
