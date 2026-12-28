// Package ucprpc implements a custom ConnectRPC, gRPC, and gRPC-Web transport
// binding for the Universal Commerce Protocol (UCP 2026-08-25) backed directly
// by [transport.EnvelopeEngine].
//
// Inbound RPC payloads carry raw JSON bytes inside [ucprpcv1.OperationRequest]
// so the server preserves merchant extensions, custom fields, and AP2 signing
// byte integrity without struct re-marshaling. Recoverable declines are always
// returned in [ucprpcv1.OperationResponse.RecoverableError] (or
// [ucprpcv1.StreamItem.RecoverableError]) inside an OK RPC response rather than
// a Connect or gRPC error status.
//
// Use [NewHandler], [NewHandlerFromHandlers], [NewHandlerFromWrapper], or
// [NewHandlerFromEngine] to mount the 23-method ucp.rpc.v1.UCPService handler
// with capability gating, RFC 9421 ECDSA P-256 verification, and server-side
// streaming pagination. Use [NewClient] or [NewAdapter] to construct a client
// satisfying [transport.FullCommerceClient] and [transport.AskClient] across
// Connect, gRPC (HTTP/2 h2c or TLS), and gRPC-Web wire modes.
package ucprpc
