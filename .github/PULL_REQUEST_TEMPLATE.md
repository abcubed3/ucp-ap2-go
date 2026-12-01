## Summary

<!-- Describe what this PR changes and why. Link any related issue or design doc section. -->

## Affected Modules & Packages

- [ ] `ap2` (must remain stdlib-only with zero `require` or `replace` directives)
- [ ] `ucp` (including `ucp/ap2bridge` and `ucp/transport/proxy`)
- [ ] `otel` (must not depend on `go.opentelemetry.io/otel/sdk`)
- [ ] `examples` / `docs` / CI

## Verification Checklist

- [ ] **Schema codegen idempotency** (if schemas or `ucpgen` changed): `(cd ucp && GOWORK=off go generate ./schema/... && git diff --exit-code)` produces no diff.
- [ ] **Standalone module isolation**: `./scripts/verify-standalone.sh` passes (`CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test ./...` across `ap2`, `ucp`, and `otel`, with zero `replace` directives in published modules).
- [ ] **Race-enabled tests**: `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...` passes cleanly.
- [ ] **Linters & vulnerability scan**: `golangci-lint run ./...` and `govulncheck ./...` pass per module.
- [ ] **Spec-version compatibility**: Changes preserve UCP (`2026-08-25` and any registered multi-version codecs) and AP2 (`v0.2`) wire compatibility, including conformance vectors (`ap2/testdata/vectors/`, `ucp/testdata/vectors/`).
