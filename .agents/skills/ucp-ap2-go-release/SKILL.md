---
name: ucp-ap2-go-release
description: >-
  Guides committing changes with Jujutsu (jj), inferring or prompting semver
  bumps from Conventional Commits, generating CHANGELOG.md, verifying standalone
  Go module invariants, tagging, and publishing 3-wave Go module and umbrella
  GitHub Releases for ucp-ap2-go (ap2, otel/ap2, ucp, otel/ucp, connect). Use
  when preparing commits, managing versions, bookmarks, or tags, updating
  CHANGELOG.md, or releasing ucp-ap2-go.
---

# `ucp-ap2-go` Commit, Tagging & GitHub Release Workflow

Project-specific developer workflow for committing, verifying, versioning, tagging, and publishing the five Go modules in `ucp-ap2-go`.

## Version Control (Jujutsu / `jj`)

- **Always use `jj` instead of raw `git`** for all VCS operations (`status`, `diff`, `log`, `commit`/`describe`/`new`, `bookmark`, `rebase`, `tag`, `git fetch`, `git push`).
- **Always pass `--no-pager`** to every `jj` command (for example `jj --no-pager status`, `jj --no-pager diff`, `jj --no-pager git push`) so non-interactive sessions never hang on a pager.
- **Default to the `main` bookmark** (not `master`) when updating or pushing the primary branch.
- **Missing `.jj/`**: In repositories without `.jj/`, do **not** silently fall back to `git` — ask whether to colocate with `jj git init --colocate` or fall back to `git`.
- **Colocated `.jj/` + `.git/` tooling**: [Taskfile.yml](../../../Taskfile.yml) delegates to `go run ./tools/cmd/repo`, which automatically uses `jj --no-pager` whenever `.jj/` and `jj` are present (falling back to `git` only in non-`jj` CI runners such as GitHub Actions; override with `VCS_BACKEND=jj|git`).

## Sources of Truth & Hard Invariants

- **Go toolchain version**: [go.work](../../../go.work) (`GO_VERSION` is read dynamically by `tools/internal/repoctx`, [scripts/run-upstream-conformance.sh](../../../scripts/run-upstream-conformance.sh), and GitHub workflows via `go-version-file: go.work`).
- **Module release version**: Derived from [CHANGELOG.md](../../../CHANGELOG.md) and VCS tags (no `./VERSION` file). `tools/internal/version` auto-infers `patch` / `minor` / `major` from Conventional Commits (breaking changes on `v0.x` bump `minor`, `feat:` bumps `minor`, otherwise `patch`), and prompts interactively on a TTY when no version or `BUMP` is passed. Override inline with `VERSION=v0.x.y`, `BUMP=auto|patch|minor|major`, or `AUTO=true`.
- **3-wave grouped module topology** (single source of truth in [tools/internal/release/release.go](../../../tools/internal/release/release.go)):
  - **Wave 1**: `ap2/v0.x.y` (`ap2.abcubed3.dev`) — stdlib-only; **zero** `require` and **zero** `replace` directives; never imports `ucp`, `otel`, or `connect`.
  - **Wave 2** (1 pin commit for `target=all`):
    - `ucp/v0.x.y` (`ucp.abcubed3.dev`) — requires `ap2` and `github.com/modelcontextprotocol/go-sdk` only; **zero** `replace` directives.
    - `otel/ap2/v0.x.y` (`ap2.abcubed3.dev/otel`) — requires `ap2` and OpenTelemetry APIs only; **zero** `ucp`, `mcp/go-sdk`, `go.opentelemetry.io/otel/sdk`, and `replace` directives.
  - **Wave 3** (1 pin commit + umbrella root tag `v0.x.y` for `target=all`):
    - `otel/ucp/v0.x.y` (`ucp.abcubed3.dev/otel`) — requires `ap2`, `ucp`, and OpenTelemetry APIs only; **zero** `go.opentelemetry.io/otel/sdk` and **zero** `replace` directives.
    - `connect/v0.x.y` (`ucp.abcubed3.dev/connect`) — requires `ap2`, `ucp`, `connectrpc.com/connect`, and `google.golang.org/protobuf`; **zero** `go.opentelemetry.io/otel/sdk` and **zero** `replace` directives.
  - **Unpublished**: `examples` — untagged workspace module.
- **Targeted family releases** (`--target all|ap2|ucp` / `TARGET=all|ap2|ucp`):
  - `all` (default): all 5 modules in 3 waves + root umbrella tag `v0.x.y` + 1 umbrella GitHub Release `v0.x.y`.
  - `ap2`: `ap2` (Wave 1) + `otel/ap2` (Wave 2) + AP2-only smoke test + 1 GitHub Release `ap2/v0.x.y` (`AP2 v0.x.y`).
  - `ucp`: `ucp` (Wave 2, reusing pinned published `ap2`) + `otel/ucp` + `connect` (Wave 3) + UCP-only smoke test + 1 GitHub Release `ucp/v0.x.y` (`UCP v0.x.y`).
- **Immutable Go tags**: **Never** delete, overwrite, or force-push published `ap2/v*`, `ucp/v*`, `otel/v*`, `otel/ap2/v*`, `otel/ucp/v*`, or `connect/v*` tags indexed on `proxy.golang.org` / `sum.golang.org`. Remediate regressions only with a forward patch release + `retract` directives (see [CONTRIBUTING.md](../../../CONTRIBUTING.md#release-order--retractions)).

## Developer Commit Flow

Write commit subjects using Conventional Commits so `task changelog:add` classifies changes accurately:

| Commit Prefix | `CHANGELOG.md` Section | Examples |
| --- | --- | --- |
| `feat:` / `feat(<scope>):` | `### Added` | `feat(ucp): add batch cart endpoint` |
| `fix:` / `fix(<scope>):` | `### Fixed` | `fix(ap2): reject duplicate JCS keys` |
| `refactor:`, `perf:`, `docs:`, `ci:`, `test:`, `chore:` | `### Changed` | `refactor(proxy): simplify header stripping` |

Reserved prefixes filtered out automatically by `task changelog:add`:

- `chore(release): pin ...` and `chore(release): prepare ...` (created by `task release:publish` and `task release:prepare`)
- Legacy per-module pin commits: `chore(ucp): pin ...`, `chore(ap2-otel): pin ...`, `chore(ucp-otel): pin ...`, `chore(otel): pin ...`, and `chore(connect): pin ...`

### Committing & Pushing with `jj`

```sh
# Inspect working copy changes
jj --no-pager status
jj --no-pager diff

# Commit changes with a Conventional Commit subject
jj --no-pager commit -m "feat(ucp): add batch cart endpoint"

# Advance main or create a feature/PR bookmark at the committed revision (@-)
jj --no-pager bookmark set main -r @-
# Push the bookmark to origin
jj --no-pager git push --bookmark main
```

### Pre-Commit Verification Gates

Run before committing or opening a PR:

```sh
# 1. Regenerate ucp/schema and confirm zero drift
(cd ucp && GOWORK=off go generate ./schema/... && test -z "$(jj --no-pager diff --summary -- schema)")

# 2. Run workspace race tests
go test -race ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/... ./tools/...

# 3. Verify standalone GOWORK=off builds, tests, and module/import invariants
task check:standalone
```

Or run all three together via `task release:verify`.

## Automated Release Workflow

### Prerequisites

- Clean, empty `jj` working copy (`jj --no-pager status` shows no changes) whose parent `@-` is up to date with `main`:
  ```sh
  jj --no-pager git fetch
  jj --no-pager log -r '@ | main'
  ```
- `jj`, `task`, `gorelease` (`go install golang.org/x/exp/cmd/gorelease@latest`), and `gh` authenticated (`gh auth status`).

### Step 1: Inspect Current State

```sh
jj --no-pager status
task version:show
task tag:list
```

### Step 2: Prepare Release Metadata & Verify

Preview without modifying files:

```sh
task release:prepare DRY_RUN=true
```

Execute pre-release preparation (prompts on a TTY defaulting to the auto-inferred bump, or accepts `AUTO=true` / `BUMP=auto|patch|minor|major` / `VERSION=v0.x.y`; keeps an untagged `CHANGELOG.md` version when `BUMP` is omitted on `TARGET=all`):

```sh
task release:prepare COMMIT=true                             # prompts on TTY (or auto-infers in CI/AUTO=true)
task release:prepare AUTO=true COMMIT=true                   # non-interactive auto-increment
task release:prepare BUMP=minor COMMIT=true                  # explicit minor bump
task release:prepare TARGET=ap2 VERSION=v0.4.1 COMMIT=true   # targeted AP2 patch
```

Push `main` (or a release PR bookmark when `main` is protected):

```sh
task release:notes WITH_MODULES=true
jj --no-pager bookmark set main -r @-
jj --no-pager git push --bookmark main
```

### Step 3: Publish 3-Wave Release & Umbrella GitHub Release

Choose **one** of the two release paths (both run direct-push end-to-end by default and support opt-in PR-gated mode and `--resume`):

- **Path A — Local end-to-end release (`go run ./tools/cmd/repo release publish --github-release`):**

  ```sh
  task release:publish
  # Optional flags:
  #   TARGET=ap2|ucp       targeted family release
  #   PR_MODE=true         open 1 PR per pin wave, wait for checks & merge, then tag merged main
  #   RESUME=true          skip already-tagged remote waves after verifying proxy indexing
  #   DRAFT=true           create draft GitHub Release
  #   PRERELEASE=true      mark GitHub Release as prerelease
  ```

- **Path B — GitHub Actions workflow ([.github/workflows/release.yml](../../../.github/workflows/release.yml)):**

  ```sh
  task release:workflow                                # default: TARGET=all MODE=direct RESUME=false
  task release:workflow TARGET=ap2 VERSION=v0.4.1      # targeted AP2 release
  task release:workflow MODE=pr-gated                  # branch-protected PR-gated mode
  task release:workflow RESUME=true                    # resume after partial failure
  gh run watch
  ```

### Standalone Tagging (Non-Module / Manual Tags)

For lightweight tags outside a Go module release, use `jj`:

```sh
jj --no-pager tag set <tag> -r @-
jj --no-pager git push --tag <tag>
```

> Use `task release:publish` or `task tag:release` rather than `task tag:add MOD=all` for Go module releases, because `go run ./tools/cmd/repo release` waits for `proxy.golang.org` indexing and pins upstream wave versions in `ucp/go.mod`, `otel/ap2/go.mod`, `otel/ucp/go.mod`, and `connect/go.mod` between waves (and pushes `main` *before* tagging).

## Quick Command Reference

| Task | Purpose |
| --- | --- |
| `task version:show` | Show current derived version, auto-inferred next version, `CHANGELOG.md`, and latest tags |
| `task version:next [BUMP=auto\|patch\|minor\|major]` | Print the next semver inferred from Conventional Commits |
| `task version:sync [TARGET=all\|ap2\|ucp] [VERSION=v0.x.y]` | Sync READMEs and `examples/go.mod` for a module family |
| `task changelog:add [BUMP=...] [AUTO=true] [FROM=<ref>] [DRY_RUN=true]` | Generate and prepend `CHANGELOG.md` section from commit history |
| `task release:verify` | Run schema codegen drift check, standalone isolation, and `-race` tests |
| `task release:prepare [TARGET=...] [BUMP=...] [AUTO=true] [COMMIT=true] [DRY_RUN=true]` | Resolve/sync -> `changelog:add` -> verify -> optional `jj --no-pager commit` |
| `task release:notes [TARGET=...] [WITH_MODULES=true]` | Extract `CHANGELOG.md` release notes (optional Published Go Modules table) |
| `task tag:list` | List existing tags across `root`, `ap2`, `ucp`, `otel/ap2`, `otel/ucp`, and `connect` |
| `task tag:add [MOD=...] [PUSH=true] [REV=<revset>]` | Create (and optionally push) tag(s) with `jj` |
| `task tag:release [STAGE=...] [TARGET=...] [PR_MODE=true] [RESUME=true]` | Run 3-wave tagging (without GitHub Release) via `go run ./tools/cmd/repo` |
| `task release:smoke [TARGET=all\|ap2\|ucp]` | Verify external `GOWORK=off` `go get` against `proxy.golang.org` |
| `task release:github [TARGET=...] [DRAFT=true] [PRERELEASE=true]` | Create 1 umbrella GitHub Release via `go run ./tools/cmd/repo` |
| `task release:workflow [TARGET=...] [MODE=direct\|pr-gated\|prepare-pr] [RESUME=true]` | Dispatch [.github/workflows/release.yml](../../../.github/workflows/release.yml) via `gh` |
| `task release:publish [TARGET=...] [PR_MODE=true] [RESUME=true] [DRAFT=true] [PRERELEASE=true]` | End-to-end 3-wave release (`preflight` -> waves 1–3 -> `smoke` -> umbrella GitHub Release) |

### Verification Checks

- Preview version/changelog updates safely with `DRY_RUN=true` (`task release:prepare DRY_RUN=true`, `task changelog:add VERSION=v0.x.y DRY_RUN=true`).
- Dry-run Taskfile commands with `task --dry <task>` before mutating tags.
- Verify repository state, history, and synced tags with `jj --no-pager status`, `jj --no-pager log -r '::@ | main'`, and `jj --no-pager tag list`.
- After publishing, confirm external module resolution with `task release:smoke` and release visibility with `gh release list`.
