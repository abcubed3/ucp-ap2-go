# connect — ConnectRPC & gRPC Transports for `ucp-ap2-go`

[![Go Reference](https://pkg.go.dev/badge/ucp.abcubed3.dev/connect.svg)](https://pkg.go.dev/ucp.abcubed3.dev/connect)

ConnectRPC, gRPC (HTTP/2 TLS and h2c), and gRPC-Web bindings for the **Universal Commerce Protocol (UCP `2026-08-25`)** and **Agent2Agent (A2A `v1.0`)**, plus internal microservice fan-out adapters for edge gateways.

## Install

`connect` is released in **lockstep semver** with `ucp` and `ap2`:

```sh
go get ucp.abcubed3.dev/connect@v0.8.0
```

## Architecture & Dependencies

| Package | Purpose |
| --- | --- |
| `ucp.abcubed3.dev/connect` | Shared protocol modes (`ProtocolConnect`, `ProtocolGRPC`, `ProtocolGRPCWeb`), SSRF-hardened HTTP/2 & h2c client/server helpers, transport↔Connect error mapping with PII scrubbing, and RFC 9421 ECDSA P-256 middleware. |
| `ucp.abcubed3.dev/connect/a2agrpc` | A2A v1.0 gRPC/ConnectRPC binding (`a2a.v1.A2AService`) with lossless raw-JSON `DataPart` preservation, Struct-only client interop, Agent Card `GRPC` discovery, streaming `SendStreamingMessage`, and JSON-RPC mux fallback. |
| `ucp.abcubed3.dev/connect/ucprpc` | Custom UCP ConnectRPC/gRPC transport (`ucp.rpc.v1.UCPService`, 23 procedures) backed directly by `transport.EnvelopeEngine` with capability gating, OK-status recoverable declines, and server-streaming pagination. |
| `ucp.abcubed3.dev/connect/backend` | Internal microservice adapters exposing `transport.Handlers` over `ucp.rpc.v1.UCPService` (`NewServer`) and forwarding edge gateway traffic via `NewEnvelopeHandler` or capability-split `NewHandlers`. |
| `ucp.abcubed3.dev/connect/gen/a2av1` | Generated Protobuf message types for `a2a.v1` (`a2a.proto`). |
| `ucp.abcubed3.dev/connect/gen/ucprpcv1` | Generated Protobuf message types for `ucp.rpc.v1` (`commerce.proto`). |

Direct dependencies in `connect/go.mod`:

* `ap2.abcubed3.dev v0.8.0`
* `ucp.abcubed3.dev v0.8.0`
* `connectrpc.com/connect v1.21.1`
* `google.golang.org/protobuf v1.36.12`

Hard invariants: zero `replace` directives and **never** imports or depends on `go.opentelemetry.io/otel/sdk`.

---

## Quickstarts

### 1. A2A v1.0 gRPC Server & Client (`connect/a2agrpc`)

```go
package main

import (
	"context"
	"net/http"

	"ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/a2agrpc"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/a2a"
)

func runA2AGRPC(ctx context.Context, a2aSrv *a2a.Server, card *a2a.AgentCard) (*a2agrpc.Client, http.Handler, error) {
	mux := a2agrpc.NewMuxHandler(a2aSrv, a2agrpc.WithBasePath("/rpc"))

	client, err := a2agrpc.NewClientFromAgentCard(
		card,
		a2agrpc.WithProtocol(connect.ProtocolGRPC),
		a2agrpc.WithH2C(true),
	)
	if err != nil {
		return nil, nil, err
	}
	_ = transport.OpCreateCheckout
	return client, mux, nil
}
```

`a2agrpc.PartToProto` writes exact `json.RawMessage` bytes into `Part.RawJson` (field 100, from `ucp.abcubed3.dev/connect/gen/a2av1`) alongside the standard A2A v1.0 `Part.data` (`google.protobuf.Value`) so AP2 `merchant_authorization` and `int64` minor-unit amounts round-trip losslessly while staying wire-compatible with external Struct/Value-only A2A v1.0 gRPC clients.

### 2. Custom UCP ConnectRPC / gRPC Transport (`connect/ucprpc`)

```go
package main

import (
	"net/http"

	"ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/ucprpc"
	"ucp.abcubed3.dev/transport"
)

func wireUCPRPC(handlers transport.Handlers) (string, http.Handler, *ucprpc.Client, error) {
	path, h := ucprpc.NewHandlerFromHandlers(handlers)

	client, err := ucprpc.NewClient(
		"https://merchant.example",
		ucprpc.WithProtocol(connect.ProtocolConnect),
		ucprpc.WithUseStreaming(true),
	)
	return path, h, client, err
}
```

Recoverable declines are returned inside `OperationResponse.RecoverableError` or `StreamItem.RecoverableError` (from `ucp.abcubed3.dev/connect/gen/ucprpcv1`) with an `OK` RPC status and PII-scrubbed messages.

### 3. Edge Gateway Fan-Out to Split Microservices (`connect/backend`)

```go
package main

import (
	"net/http"

	"ucp.abcubed3.dev/connect"
	"ucp.abcubed3.dev/connect/backend"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/rest"
)

func wireSplitGateway(catalogSvc transport.CatalogService, checkoutSvc transport.CheckoutService) (http.Handler, http.Handler, http.Handler, error) {
	_, catalogSrv := backend.NewServer(transport.Handlers{Catalog: catalogSvc})
	_, checkoutSrv := backend.NewServer(transport.Handlers{Checkout: checkoutSvc})

	gwHandlers, err := backend.NewHandlers(backend.HandlersConfig{
		CatalogEndpoint:  "https://catalog.internal",
		CheckoutEndpoint: "https://checkout.internal",
		ClientOptions: []backend.ClientOption{
			backend.WithProtocol(connect.ProtocolGRPC),
		},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return catalogSrv, checkoutSrv, rest.NewHandlerFromHandlers(gwHandlers), nil
}
```

`backend.WithTrustForwardedIdentity` defaults to `false` (fail closed), ignoring inbound `UCP-Identity-*` headers unless explicitly opted in behind a trusted gateway or authenticated service mesh.

---

## Structured Logging (`log/slog`)

All three client packages (`ucp.abcubed3.dev/connect/a2agrpc`, `ucp.abcubed3.dev/connect/ucprpc`, and `ucp.abcubed3.dev/connect/backend`) export `WithLogger(*slog.Logger)` and `WithDebugLogging(bool)` client options. Each option attaches a `telemetry.SlogHook` and composes automatically with `WithTelemetryHook` via `telemetry.NewMultiHook`:

```go
client, err := ucprpc.NewClient(
	"https://merchant.example",
	ucprpc.WithLogger(slog.Default()),
	// ucprpc.WithDebugLogging(true),
)
```

Pass `a2agrpc.WithLogger` / `a2agrpc.WithDebugLogging` on `a2agrpc.NewClient*` and `backend.WithLogger` / `backend.WithDebugLogging` inside `backend.HandlersConfig.ClientOptions` (or `backend.NewEnvelopeHandler`) for the same structured diagnostics.

---

## Links

- [Repository](https://github.com/abcubed3/ucp-ap2-go)
- [Runnable Connect CLI Quickstart (`examples/ucp-connect-quickstart`)](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/ucp-connect-quickstart/main.go) — run locally with `(cd examples && GOWORK=off go run ./ucp-connect-quickstart)`
- [End-to-End Integration Tests](https://github.com/abcubed3/ucp-ap2-go/blob/main/examples/e2e_connect_test.go)
- [Changelog](https://github.com/abcubed3/ucp-ap2-go/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/abcubed3/ucp-ap2-go/blob/main/SECURITY.md)
- [Issue Tracker](https://github.com/abcubed3/ucp-ap2-go/issues)
