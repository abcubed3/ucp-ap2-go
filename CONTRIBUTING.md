# Contributing to `ucp-ap2-go`

Thank you for contributing to `ucp-ap2-go`! This guide covers the `go.work` multi-module workspace, schema code generation, standalone module isolation checks, fuzz testing, and upstream conformance vector updates.

> [!NOTE]
> For security vulnerability reports, **do not open public issues or pull requests**. Follow the private reporting process in [SECURITY.md](SECURITY.md).

---

## Prerequisites

* **Go `1.27+`** (required across `go.work`, `ap2/go.mod`, `ucp/go.mod`, `otel/ap2/go.mod`, `otel/ucp/go.mod`, `connect/go.mod`, and `examples/go.mod`).
* Optional CI/verification tools:
  ```sh
  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
  go install golang.org/x/vuln/cmd/govulncheck@latest
  ```
* Optional release/task tools (used by [Taskfile.yml](Taskfile.yml)):
  * [Task](https://taskfile.dev/) (`task`)
  * [GitHub CLI](https://cli.github.com/) (`gh`, authenticated via `gh auth login`)
  * `gorelease` (`go install golang.org/x/exp/cmd/gorelease@latest`)
* Docker (optional, for containerized cross-language conformance checks via `task check:conformance` / `./conformance`).

---

## Workspace (`go.work`) Workflow

The repository root contains a `go.work` workspace (and no root `go.mod`) spanning six modules:

* `./ap2` — published (`ap2/v0.x.y`, `ap2.abcubed3.dev`), **stdlib-only** (zero `require` or `replace` directives; must never import `ucp`, `otel`, or `connect`).
* `./ucp` — published (`ucp/v0.x.y`, `ucp.abcubed3.dev`), requires `ap2` and `github.com/modelcontextprotocol/go-sdk` (zero `replace` directives).
* `./otel/ap2` — published (`otel/ap2/v0.x.y`, `ap2.abcubed3.dev/otel`, lockstep with `ap2`), requires `ap2` and OpenTelemetry APIs only (**must never** depend on `ucp`, `github.com/modelcontextprotocol/go-sdk`, or `go.opentelemetry.io/otel/sdk`; zero `replace` directives).
* `./otel/ucp` — published (`otel/ucp/v0.x.y`, `ucp.abcubed3.dev/otel`, lockstep with `ucp`), requires `ap2`, `ucp`, and OpenTelemetry APIs only (**must never** depend on `go.opentelemetry.io/otel/sdk`; zero `replace` directives).
* `./connect` — published (`connect/v0.x.y`, `ucp.abcubed3.dev/connect`, lockstep with `ucp`), requires `ap2`, `ucp`, `connectrpc.com/connect`, and `google.golang.org/protobuf` (**must never** depend on `go.opentelemetry.io/otel/sdk`; zero `replace` directives).
* `./examples` — unpublished/untagged demo binaries and `otel/sdk` integration tests.
* `./tools` — unpublished/untagged stdlib-only Go CLI (`go run ./tools/cmd/repo`) powering `Taskfile.yml` and CI checks, versioning, changelog, tagging, and 3-wave releases.

Because there is no root `go.mod`, run workspace commands with explicit module package paths from the repository root (or inside each module directory):

```sh
# Run race-enabled tests across the whole workspace (default and opt-in draft verticals)
go test -race ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/... ./tools/...
go test -race -tags ucpdraft ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/... ./tools/...

# Run linters and vulnerability scans per module
ROOT="$PWD"
for mod in ./ap2 ./ucp ./otel/ap2 ./otel/ucp ./connect ./examples ./tools; do
  (cd "$ROOT/$mod" && golangci-lint run -c "$ROOT/.golangci.yml" ./... && govulncheck ./...)
done
(cd "$ROOT/ucp" && golangci-lint run -c "$ROOT/.golangci.yml" --build-tags=ucpdraft ./...)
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

### Draft Verticals (`-tags ucpdraft`) Policy

Unfinalized Food and Lodging draft vertical APIs (`ucp/spec/draft/`, pinned to `draft-verticals-2026-11`) are gated behind `//go:build ucpdraft` across `ucp/schema`, `ucp/transport`, `ucp/negotiate`, and `ucp/ap2bridge` (`ucpgen` automatically emits `//go:build ucpdraft` and `EXPERIMENTAL` GoDoc notices on `food_gen.go` and `lodging_gen.go`).

- Keep default builds (`go build ./...`, `go test ./...`) free of draft vertical symbols and provide `//go:build !ucpdraft` no-op stubs for any internal hooks called from core code paths.
- Prefix GoDoc comments on all exported draft vertical symbols with an `EXPERIMENTAL` notice referencing `draft-verticals-2026-11` and noting that signatures may change without a major version bump.
- Run tests and `golangci-lint` both without build tags and with `-tags ucpdraft` (`--build-tags=ucpdraft`) before opening a PR.

---

## Standalone Module Isolation (`task check:standalone`)

External adopters install `ap2`, `ucp`, `otel/ap2`, `otel/ucp`, and `connect` with `GOWORK=off`, where Go ignores any local workspace or `replace` rules. Before opening a pull request, verify standalone builds and dependency invariants:

```sh
task check:standalone
# or directly:
go run ./tools/cmd/repo check standalone
```

This command reads the Go version from `go.work` and active release version from `CHANGELOG.md` / VCS tags, packages local `./ap2`, `./ucp`, `./otel/ap2`, `./otel/ucp`, and `./connect` trees into an ephemeral `GOPROXY=file://...` directory, runs `CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test -mod=mod ./...` in isolated scratch copies outside `go.work`, and asserts:
1. `ap2/go.mod` has **zero** `require` directives and `ap2` packages never import `ucp`, `otel`, or `connect`.
2. `ucp/go.mod` directly requires only `ap2` and `github.com/modelcontextprotocol/go-sdk`.
3. `otel/ap2/go.mod` contains **zero** `ucp`, `github.com/modelcontextprotocol/go-sdk`, or `go.opentelemetry.io/otel/sdk` dependencies or imports.
4. `otel/ucp/go.mod` and `connect/go.mod` contain **zero** `go.opentelemetry.io/otel/sdk` dependencies or imports.
5. None of the five published modules contain `replace` directives.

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

## Benchmarks (`ap2`)

All active `ap2` packages include `bench_test.go` suites reporting allocations (`b.ReportAllocs()`):

```sh
(cd ap2 && GOWORK=off go test -run=^$ -bench=. -benchmem ./...)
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
     task check:conformance
     # or directly:
     (cd conformance && GOWORK=off go test -v -count=1 -timeout=20m ./...)
     ```
   * When Docker is intentionally unavailable in a local environment, set `SKIP_DOCKER_CONFORMANCE=1` (CI leaves this unset so missing Docker fails loudly).

When updating schemas or conformance vectors:
1. Update the SHA-256 digests in [ap2/spec/lock.json](ap2/spec/lock.json) or `ucp/spec/<YYYY-MM-DD>/lock.json` (for example [ucp/spec/2026-08-25/lock.json](ucp/spec/2026-08-25/lock.json))—`ucp/spec.Registry.Register` verifies every schema SHA-256 against `lock.json` at load time.
2. Re-run `(cd ucp && GOWORK=off go generate ./schema/...)` if schema files changed.
3. Re-run `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...` and `./scripts/verify-standalone.sh`.

---

## Versioning, Tagging & Releasing (`Taskfile.yml`)

Release versions are derived from [CHANGELOG.md](CHANGELOG.md) and VCS tags (no `./VERSION` file). Interactive tasks prompt for the version (defaulting to the Conventional Commit auto-inferred bump) when run in a terminal; pass `VERSION=v0.x.y`, `BUMP=auto|patch|minor|major`, or `AUTO=true` for non-interactive runs. All release commands support `TARGET=all|ap2|ucp` (default `all`).

| Task | Purpose |
| --- | --- |
| `task version:show` | Show current derived version, auto-inferred next version, [CHANGELOG.md](CHANGELOG.md) entry, and latest tags |
| `task version:next [BUMP=auto\|patch\|minor\|major]` | Print the next semver inferred from Conventional Commits |
| `task version:sync [TARGET=all\|ap2\|ucp] [VERSION=v0.x.y]` | Sync READMEs and `examples/go.mod` for a module family |
| `task changelog:add [BUMP=...] [AUTO=true] [DRY_RUN=true]` | Generate and prepend a [CHANGELOG.md](CHANGELOG.md) section from `jj` commits |
| `task release:prepare [TARGET=...] [BUMP=auto\|patch\|minor\|major] [AUTO=true] [COMMIT=true]` | Resolve/sync version, update [CHANGELOG.md](CHANGELOG.md), verify, and optionally commit |
| `task tag:list` | List existing tags across `root`, `ap2`, `ucp`, `otel/ap2`, `otel/ucp`, and `connect` |
| `task tag:add [MOD=root\|ap2\|ucp\|otel/ap2\|otel/ucp\|connect\|all] [PUSH=true] [AUTO=true]` | Create (and optionally push) tag(s) with `jj` |
| `task release:verify` | Run schema codegen drift check, standalone isolation, and `-race` tests |
| `task release:publish [TARGET=...] [AUTO=true] [PR_MODE=true] [RESUME=true]` | Run 3-wave grouped release, proxy smoke test, and 1 umbrella GitHub Release |
| `task release:workflow [TARGET=...] [MODE=direct\|pr-gated\|prepare-pr] [RESUME=true]` | Dispatch [.github/workflows/release.yml](.github/workflows/release.yml) via `gh` |
| `task release:github [TARGET=...] [AUTO=true]` | Create 1 umbrella GitHub Release from [CHANGELOG.md](CHANGELOG.md) for existing remote tags |

### Release Order & Retractions

1. **3-wave grouped tag order:** `go run ./tools/cmd/repo release publish` publishes:
   * **Wave 1:** `ap2/v0.x.y` -> wait for `proxy.golang.org` indexing.
   * **Wave 2:** pin `ap2` in `ucp` and `otel/ap2` in **1 commit**, push `main` first, tag `ucp/v0.x.y` and `otel/ap2/v0.x.y` -> wait for indexing.
   * **Wave 3:** pin `ap2` + `ucp` in `otel/ucp` and `connect` in **1 commit**, push `main` first, tag `otel/ucp/v0.x.y`, `connect/v0.x.y`, and the umbrella root tag `v0.x.y` (for `target=all`) -> wait for indexing -> create 1 umbrella GitHub Release.
2. **Retractions:** **Never delete, overwrite, or force-push a published Go module tag** (`ap2/v0.x.y`, `ucp/v0.x.y`, `otel/ap2/v0.x.y`, `otel/ucp/v0.x.y`, `connect/v0.x.y`, or legacy `otel/v0.x.y`), because `sum.golang.org` caches immutable checksums. If a published version has a regression, fix it on `main`, add a `retract v0.x.y // reason` directive to the affected `go.mod` file(s), update `CHANGELOG.md`, and release a forward patch version.

---

## Pull Request Checklist

Complete every item in [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) before requesting review:
- Schema codegen idempotency (`go generate ./schema/...` + `git diff --exit-code`)
- `./scripts/verify-standalone.sh`
- `go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...`
- Per-module `golangci-lint` and `govulncheck`
- Spec-version compatibility and conformance vector tests (`ap2/testdata/vectors/`, `ucp/testdata/vectors/`).
