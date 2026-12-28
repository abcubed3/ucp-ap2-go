// Package backend adapts Universal Commerce Protocol (UCP 2026-08-25)
// capability handlers and raw [transport.EnvelopeHandler] pipelines to internal
// ConnectRPC and gRPC microservices over the ucp.rpc.v1.UCPService contract.
//
// Server-side deployment uses [NewServer] to expose [transport.Handlers] over
// /ucp.rpc.v1.UCPService/Invoke and per-operation unary RPCs. By default,
// inbound UCP-Identity-* headers are ignored (fail closed); opt in via
// [WithTrustForwardedIdentity](true) only behind a trusted edge gateway or
// authenticated service mesh.
//
// Edge gateways and reverse proxies forward raw operation envelopes via
// [NewEnvelopeHandler] (preserving custom merchant JSON and AP2 signatures
// byte-for-byte) or fan out capability-scoped calls across independent
// microservices via [NewHandlers], [NewCatalogService], [NewLocationService],
// [NewAskService], [NewCartService], [NewCheckoutService], and
// [NewOrderService].
package backend
