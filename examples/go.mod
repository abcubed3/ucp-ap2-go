module github.com/abcubed3/ucp-ap2-go/examples

go 1.27

require (
	github.com/abcubed3/ucp-ap2-go/ap2 v0.2.0
	github.com/abcubed3/ucp-ap2-go/connect v0.2.0
	github.com/abcubed3/ucp-ap2-go/otel v0.2.0
	github.com/abcubed3/ucp-ap2-go/ucp v0.2.0
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/exporters/stdout/stdouttrace v1.48.0
	go.opentelemetry.io/otel/sdk v1.48.0
	go.opentelemetry.io/otel/sdk/metric v1.48.0
)

require (
	connectrpc.com/connect v1.21.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/google/jsonschema-go v0.4.3 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/modelcontextprotocol/go-sdk v1.9.1 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	golang.org/x/oauth2 v0.35.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/abcubed3/ucp-ap2-go/ap2 => ../ap2
	github.com/abcubed3/ucp-ap2-go/connect => ../connect
	github.com/abcubed3/ucp-ap2-go/otel => ../otel
	github.com/abcubed3/ucp-ap2-go/ucp => ../ucp
)
