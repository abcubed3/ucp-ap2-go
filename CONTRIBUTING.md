# Contributing to `ucp-ap2-go`

Thank you for contributing to `ucp-ap2-go`! This guide covers the `go.work` multi-module workspace, schema code generation, standalone module isolation checks, fuzz testing, and upstream conformance vector updates.

> [!NOTE]
> For security vulnerability reports, **do not open public issues or pull requests**. Follow the private reporting process in [SECURITY.md](SECURITY.md).

---

## Prerequisites

* **Go `1.27+`** (required across `go.work`, `ap2/go.mod`, `ucp/go.mod`, `otel/go.mod`, and `examples/go.mod`).
* Optional CI/verification tools:
  ```sh
  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
  go install golang.org/x/vuln/cmd/govulncheck@latest
  ```
* Docker (optional, for containerized cross-language conformance checks via `./scripts/run-upstream-conformance.sh`).

---

## Workspace (`go.work`) Workflow

The repository root contains a `go.work` workspace (and no root `go.mod`) spanning four modules:

* `./ap2` — published (`ap2/v0.x.y`), **stdlib-only** (zero `require` or `replace` directives; must never import `ucp`).
* `./ucp` — published (`ucp/v0.x.y`), requires `ap2` and `github.com/modelcontextprotocol/go-sdk` (zero `replace` directives).
* `./otel` — published (`otel/v0.x.y`, lockstep with `ucp`), requires `ap2`, `ucp`, and OpenTelemetry APIs only (**must never** depend on `go.opentelemetry.io/otel/sdk`; zero `replace` directives).
* `./examples` — unpublished/untagged demo binaries and `otel/sdk` integration tests.

Because there is no root `go.mod`, run workspace commands with explicit module package paths from the repository root (or inside each module directory):

```sh
# Run race-enabled tests across the whole workspace
go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...

# Run linters and vulnerability scans per module
for mod in ./ap2 ./ucp ./otel ./examples; do
  (cd "$mod" && golangci-lint run -c ../.golangci.yml ./... && govulncheck ./...)
done
```

Keep [.golangci.yml](.golangci.yml) clean (`errorlint`, `gocritic`, `revive`, `gosec`).

---

## Schema Code Generation (`ucp/schema`)

`ucp/schema/*_gen.go` is generated in pure Go by `ucp/internal/cmd/ucpgen` from the committed JSON Schema Draft 2020-12 snapshots under `ucp/spec/2026-08-25/schemas/`.

Whenever you edit `ucp/internal/cmd/ucpgen` or a schema snapshot, regenerate and verify idempotency with zero Git drift:

```sh
(cd ucp && GOWORK=off go generate ./schema/... && git diff --exit-code)
(cd ucp && GOWORK=off go test -run TestGenerateIdempotent ./schema)
```

Do not hand-edit `*_gen.go` files; update `ucpgen` or the schema snapshots and re-run `go generate` instead.

---

## Standalone Module Isolation (`./scripts/verify-standalone.sh`)

External adopters install `ap2`, `ucp`, and `otel` with `GOWORK=off`, where Go ignores any local workspace or `replace` rules. Before opening a pull request, verify standalone builds and dependency invariants:

```sh
./scripts/verify-standalone.sh
```

This script packages local `./ap2`, `./ucp`, and `./otel` trees into an ephemeral `GOPROXY=file://...` directory, runs `CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test ./...` in isolated scratch copies outside `go.work`, and asserts:
1. `ap2/go.mod` has **zero** `require` directives and `ap2` packages never import `ucp`.
2. `ucp/go.mod` directly requires only `ap2` and `github.com/modelcontextprotocol/go-sdk`.
3. `otel/go.mod` contains **zero** `go.opentelemetry.io/otel/sdk` dependencies.
4. None of `ap2/go.mod`, `ucp/go.mod`, or `otel/go.mod` contain `replace` directives.

---

## Fuzz Testing

Go fuzzing requires targeting a **single package** per invocation (`go test -run=^$ -fuzz=...` fails if given `./...` across multiple packages). Run the four fuzz targets individually:

```sh
(cd ap2 && GOWORK=off go test -run=^$ -fuzz=^FuzzCanonicalize$ -fuzztime=15s ./jcs)
(cd ap2 && GOWORK=off go test -run=^$ -fuzz=^FuzzParseVDC$ -fuzztime=15s ./vdc)
(cd ap2 && GOWORK=off go test -run=^$ -fuzz=^FuzzVerifyChain$ -fuzztime=15s ./verify)
(cd ucp && GOWORK=off go test -run=^$ -fuzz=^FuzzVerifyHTTPSignature$ -fuzztime=15s ./signing)
```

---

## Updating Upstream Conformance Vectors & Schemas

Cross-language wire compatibility is verified at two tiers:

1. **Offline Golden Wire Vectors (runs in `go test ./...` with `GOWORK=off`):**
   * `ap2/testdata/vectors/jcs_vectors.json` and `ap2/testdata/vectors/sdjwt_mandate_vectors.json` (executed by [ap2/conformance_vectors_test.go](ap2/conformance_vectors_test.go))
   * `ucp/testdata/vectors/rfc9421_vectors.json`, `ucp/testdata/vectors/ucp_checkout_vectors.json`, and `ucp/testdata/vectors/mcp_tool_vectors.json` (executed by [ucp/conformance_vectors_test.go](ucp/conformance_vectors_test.go))
2. **SHA-Pinned Upstream Reference Conformance (CI / Docker):**
   * Upstream UCP (`Universal-Commerce-Protocol/ucp`) and AP2 (`google-agentic-commerce/AP2`) commits and SHA-256 tarball digests are pinned in `conformance/upstream-lock.json`.
   * Run bidirectional client/server/proxy checks locally (with Docker running) via:
     ```sh
     ./scripts/run-upstream-conformance.sh
     ```
   * When Docker is intentionally unavailable in a local environment, set `SKIP_DOCKER_CONFORMANCE=1` (CI leaves this unset so missing Docker fails loudly).

When updating schemas or conformance vectors:
1. Update the SHA-256 digests in [ap2/spec/lock.json](ap2/spec/lock.json) or `ucp/spec/<YYYY-MM-DD>/lock.json` (for example [ucp/spec/2026-08-25/lock.json](ucp/spec/2026-08-25/lock.json))—`ucp/spec.Registry.Register` verifies every schema SHA-256 against `lock.json` at load time.
2. Re-run `(cd ucp && GOWORK=off go generate ./schema/...)` if schema files changed.
3. Re-run `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...` and `./scripts/verify-standalone.sh`.

---

## Pull Request Checklist

Complete every item in [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) before requesting review:
- Schema codegen idempotency (`go generate ./schema/...` + `git diff --exit-code`)
- `./scripts/verify-standalone.sh`
- `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...`
- Per-module `golangci-lint` and `govulncheck`
- Spec-version compatibility and conformance vector tests (`ap2/testdata/vectors/`, `ucp/testdata/vectors/`).
