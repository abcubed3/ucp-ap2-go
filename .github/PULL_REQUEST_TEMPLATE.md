## Summary

<!-- Describe what this PR changes and why. Link any related issue or design doc section. -->

## Affected Modules & Packages

- [ ] `ap2` (must remain stdlib-only with zero `require` or `replace` directives)
- [ ] `ucp` (including `ucp/ap2bridge` and `ucp/transport/proxy`)
- [ ] `otel/ap2` / `otel/ucp` (must not depend on `go.opentelemetry.io/otel/sdk`)
- [ ] `connect` (must not depend on `go.opentelemetry.io/otel/sdk`)
- [ ] `examples` / `tools` / `docs` / CI

## Verification Checklist

- [ ] **Schema codegen idempotency** (if schemas or `ucpgen` changed): `(cd ucp && GOWORK=off go generate ./schema/... && jj --no-pager diff --summary -- schema)` produces no diff.
- [ ] **Standalone module isolation**: `task check:standalone` (or `go run ./tools/cmd/repo check standalone`) passes (`CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test ./...` across all 5 published modules, with zero `replace` directives).
- [ ] **Race-enabled tests**: `go test -race ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/... ./tools/...` passes cleanly.
- [ ] **Linters & vulnerability scan**: `golangci-lint run ./...` and `govulncheck ./...` pass per module.
- [ ] **Spec-version compatibility**: Changes preserve UCP (`2026-08-25` and any registered multi-version codecs) and AP2 (`v0.2`) wire compatibility, including conformance vectors (`ap2/testdata/vectors/`, `ucp/testdata/vectors/`).
