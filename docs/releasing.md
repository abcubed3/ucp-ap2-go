# Releasing & Retraction Runbook

`ucp-ap2-go` uses a single Go `1.27` `go.work` workspace containing four module directories, **three** of which are published as versioned Go modules (`ap2`, `ucp`, and `otel`). `examples` remains unpublished and untagged.

---

## Module Dependency & Tagging Topology

```text
Wave 1:  ap2/v0.x.y   (stdlib-only; zero require directives; zero replace directives)
           │
           ▼  (wait for proxy.golang.org indexing)
Wave 2a: ucp/v0.x.y   (requires ap2 v0.x.y + github.com/modelcontextprotocol/go-sdk; zero replace)
           │
           ▼  (wait for proxy.golang.org indexing)
Wave 2b: otel/v0.x.y  (lockstep with ucp/v0.x.y; requires ap2 v0.x.y + ucp v0.x.y + otel APIs; zero otel/sdk; zero replace)
```

### Hard Release Invariants

* `ap2/go.mod`: **Zero** `require` directives and **zero** `replace` directives.
* `ucp/go.mod`: Requires `github.com/abcubed3/ucp-ap2-go/ap2 v0.x.y` and `github.com/modelcontextprotocol/go-sdk`; **zero** `replace` directives.
* `otel/go.mod`: Tagged at the **exact same semver** as `ucp` (`otel/v0.x.y` == `ucp/v0.x.y`), requires `ap2 v0.x.y`, `ucp v0.x.y`, and `go.opentelemetry.io/otel` APIs (`trace`, `metric`, `propagation` only); **zero** `go.opentelemetry.io/otel/sdk` lines and **zero** `replace` directives.

---

## Pre-Release Verification Gates

Run all checks locally before triggering a release:

1. **Clean Git Tree & Codegen Idempotency:**
   ```sh
   git status --porcelain
   (cd ucp && GOWORK=off go generate ./schema/... && git diff --exit-code)
   ```
2. **Standalone `GOWORK=off` Proxy Verification:**
   ```sh
   ./scripts/verify-standalone.sh
   ```
   This builds an ephemeral `GOPROXY=file://...` archive from local `./ap2`, `./ucp`, and `./otel` trees, runs `CGO_ENABLED=0 GOWORK=off GOSUMDB=off go test ./...` in isolated scratch directories outside `go.work`, and asserts zero `replace` directives, zero `ap2` requires, and zero `otel/sdk` requires.
3. **Race Tests, Linters, Vulnerability Scan & Fuzzing:**
   ```sh
   go test -race ./ap2/... ./ucp/... ./otel/... ./examples/...
   for mod in ./ap2 ./ucp ./otel ./examples; do
     (cd "$mod" && golangci-lint run -c ../.golangci.yml ./... && govulncheck ./...)
   done
   ```
4. **API Compatibility & Semver Check (`gorelease`):**
   Run `gorelease` from each published module directory against the previous tag to verify exported API changes match the target `v0.x.y` bump:
   ```sh
   go install golang.org/x/exp/cmd/gorelease@latest
   (cd ap2  && GOWORK=off gorelease -base=ap2/v0.1.0)
   (cd ucp  && GOWORK=off gorelease -base=ucp/v0.1.0)
   (cd otel && GOWORK=off gorelease -base=otel/v0.1.0)
   ```
   *(Skip `-base` on the initial `v0.1.0` release or compare against `-base=none`.)*
5. **Changelog Update:** Ensure `CHANGELOG.md` includes a dated section for `v0.x.y` covering `ap2/v0.x.y`, `ucp/v0.x.y`, and `otel/v0.x.y`.

---

## Two-Wave Topological Release Procedure

Releases are executed via `./scripts/release.sh <v0.x.y>` or the manual GitHub Actions workflow `.github/workflows/release.yml` (`workflow_dispatch` with `version` input):

### Wave 1 — `ap2/v0.x.y`

1. Verify `gorelease` and `./scripts/verify-standalone.sh` pass cleanly.
2. Create and push the submodule tag `ap2/v0.x.y`:
   ```sh
   git tag -a ap2/v0.x.y -m "ap2/v0.x.y"
   git push origin ap2/v0.x.y
   ```
3. Poll `https://proxy.golang.org/github.com/abcubed3/ucp-ap2-go/ap2/@v/v0.x.y.info` until HTTP `200` confirms `ap2@v0.x.y` is indexed and downloadable through `sum.golang.org`.

### Wave 2 — `ucp/v0.x.y` -> `otel/v0.x.y`

1. Pin `ap2 v0.x.y` in `ucp/go.mod` and refresh checksums against `proxy.golang.org` (`GOSUMDB` enabled):
   ```sh
   (cd ucp && GOWORK=off go get github.com/abcubed3/ucp-ap2-go/ap2@v0.x.y && GOWORK=off go mod tidy && GOWORK=off go test ./...)
   ```
2. Commit `ucp/go.mod` and `ucp/go.sum` if changed, then tag and push `ucp/v0.x.y`:
   ```sh
   git tag -a ucp/v0.x.y -m "ucp/v0.x.y"
   git push origin ucp/v0.x.y
   ```
3. Poll `https://proxy.golang.org/github.com/abcubed3/ucp-ap2-go/ucp/@v/v0.x.y.info` until HTTP `200` confirms `ucp@v0.x.y` is indexed.
4. Pin `ap2 v0.x.y` and `ucp v0.x.y` in `otel/go.mod` and refresh checksums against `proxy.golang.org`:
   ```sh
   (cd otel && GOWORK=off go get github.com/abcubed3/ucp-ap2-go/ap2@v0.x.y github.com/abcubed3/ucp-ap2-go/ucp@v0.x.y && GOWORK=off go mod tidy && GOWORK=off go test ./...)
   ```
5. Commit `otel/go.mod` and `otel/go.sum` if changed (plus `go work sync` if `go.work.sum` updated), then tag and push `otel/v0.x.y` at the **same `v0.x.y` version**:
   ```sh
   git tag -a otel/v0.x.y -m "otel/v0.x.y"
   git push origin otel/v0.x.y
   ```
6. **External Smoke Test:** In an outside-workspace temp directory (`GOWORK=off`), initialize a throwaway `go.mod` (`go 1.27`) and run `go get github.com/abcubed3/ucp-ap2-go/ucp@v0.x.y github.com/abcubed3/ucp-ap2-go/otel@v0.x.y` against `proxy.golang.org` to confirm zero `v0.0.0`, `replace`, or `otel/sdk` leaks.
7. Publish GitHub Releases for `ap2/v0.x.y`, `ucp/v0.x.y`, and `otel/v0.x.y` using the matching `CHANGELOG.md` notes.

---

## Rollback & `go.mod` `retract` Runbook

> [!CAUTION]
> **Never delete, overwrite, or force-push a published Go module tag (`ap2/v0.x.y`, `ucp/v0.x.y`, `otel/v0.x.y`) after `proxy.golang.org` or `sum.golang.org` has indexed it.** Go's checksum database (`sum.golang.org`) records immutable cryptographic hashes for each version; re-tagging breaks downstream builds with `SECURITY ERROR: checksum mismatch`.

### Scenario A: Failure Before Pushing Tags (or Wave 2 Pre-Tag Gate Failure)

* If local checks or Wave 2 pre-tag `GOWORK=off go test ./...` fail **before** pushing `ucp/v0.x.y` or `otel/v0.x.y`, do **not** push the downstream tag.
* If `ap2/v0.x.y` was already pushed and is unaffected, fix the downstream issue in `ucp`/`otel` and release `ucp/v0.x.y` / `otel/v0.x.y` (or bump to `v0.x.(y+1)` if `ap2` also needs changes).

### Scenario B: Regression Discovered After Tagging & Proxy Indexing

Remediate strictly via **forward patch releases** combined with **`go.mod` `retract` directives**:

1. **Fix the defect on `main`** and add regression tests covering the failure mode.
2. **Add `retract` to each broken module's `go.mod`:**
   For example, if `ucp/v0.1.0` and `otel/v0.1.0` shipped a severe regression:
   ```go
   // ucp/go.mod
   retract v0.1.0 // Regression in <area>; upgrade to v0.1.1
   ```
   ```go
   // otel/go.mod
   retract v0.1.0 // Lockstep retraction with ucp v0.1.0; upgrade to v0.1.1
   ```
   *(If `ap2/v0.1.0` was also affected, retract `v0.1.0` in `ap2/go.mod` as well and release all three modules at `v0.1.1` in topological order.)*
3. **Update `CHANGELOG.md`** explaining why `v0.1.0` was retracted and what `v0.1.1` fixes.
4. **Run the full Two-Wave Release Procedure for `v0.x.(y+1)`** (`./scripts/release.sh v0.1.1`).
5. **Verify retraction visibility:** Once `v0.1.1` is indexed on `proxy.golang.org`, `go list -m -u github.com/abcubed3/ucp-ap2-go/ucp` and `pkg.go.dev` automatically flag `v0.1.0` as retracted and steer consumers to `v0.1.1`.
