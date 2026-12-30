## Summary

<!-- Describe what this PR changes and why. Link any related issue or design doc section. -->

## Affected Modules & Packages

- [ ] `ap2` (must remain stdlib-only with zero `require` or `replace` directives)
- [ ] `ucp` (including `ucp/ap2bridge` and `ucp/transport/proxy`)
- [ ] `otel/ap2` / `otel/ucp` (must not depend on `go.opentelemetry.io/otel/sdk`)
- [ ] `connect` (must not depend on `go.opentelemetry.io/otel/sdk`)
- [ ] `examples` / `tools` / `docs` / CI

## Verification Checklist

- [ ] **Codegen idempotency** (if schemas, `ucpgen`, or `.proto` files changed):
  - `(cd ucp && GOWORK=off go generate ./schema/... && jj --no-pager diff --summary -- schema)` produces no diff.
  - `(cd connect && GOWORK=off go generate ./gen/... && jj --no-pager diff --summary -- gen)` produces no diff.
- [ ] **Standalone module isolation & docs**: `task check:standalone`, `task check:docs`, `task check:changelog`, and `task check:gorelease` pass (`CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test ./...` across all 5 published modules, with zero `replace` directives).
- [ ] **Race-enabled tests & fuzzing**: `go test -race ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/... ./tools/...` and `task check:fuzz` pass cleanly.
- [ ] **Linters, vuln scan & standalone modules**: `golangci-lint run -c ../.golangci.yml ./...` and `govulncheck ./...` pass per workspace module, plus `GOWORK=off` lint/vuln checks in `./conformance` and `task check:samples`.
- [ ] **Spec-version compatibility & schemas**: Changes preserve UCP (`2026-08-25` + draft vertical schemas) and AP2 (`v0.2`) wire compatibility, including conformance vectors (`ap2/testdata/vectors/`, `ucp/testdata/vectors/`) and `task check:ucp-schema` when schemas change.
