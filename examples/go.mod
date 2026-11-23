module github.com/abcubed3/ucp-ap2-go/examples

go 1.27

require (
	github.com/abcubed3/ucp-ap2-go/ap2 v0.0.0
	github.com/abcubed3/ucp-ap2-go/ap2bridge v0.0.0
	github.com/abcubed3/ucp-ap2-go/otel v0.0.0
	github.com/abcubed3/ucp-ap2-go/ucp v0.0.0
	go.opentelemetry.io/otel v1.47.0
	go.opentelemetry.io/otel/sdk v1.47.0
	go.opentelemetry.io/otel/sdk/metric v1.47.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.1 // indirect
	go.opentelemetry.io/otel/log v1.47.0 // indirect
	go.opentelemetry.io/otel/metric v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace (
	github.com/abcubed3/ucp-ap2-go/ap2 => ../ap2
	github.com/abcubed3/ucp-ap2-go/ap2bridge => ../ap2bridge
	github.com/abcubed3/ucp-ap2-go/otel => ../otel
	github.com/abcubed3/ucp-ap2-go/ucp => ../ucp
)
