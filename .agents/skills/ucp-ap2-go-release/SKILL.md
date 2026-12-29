---
name: ucp-ap2-go-release
description: >-
  Guides committing changes with Jujutsu (jj), bumping ./VERSION, generating
  CHANGELOG.md, verifying standalone Go module invariants, tagging, and
  publishing two-wave Go module and GitHub Releases for ucp-ap2-go (ap2, ucp,
  otel). Use when preparing commits, managing versions, bookmarks, or tags,
  updating CHANGELOG.md, or releasing ucp-ap2-go.
---

# `ucp-ap2-go` Commit, Tagging & GitHub Release Workflow

Project-specific developer workflow for committing, verifying, versioning, tagging, and publishing the three Go modules in `ucp-ap2-go`.

## Version Control (Jujutsu / `jj`)

- **Always use `jj` instead of raw `git`** for all VCS operations (`status`, `diff`, `log`, `commit`/`describe`/`new`, `bookmark`, `rebase`, `tag`, `git fetch`, `git push`).
- **Always pass `--no-pager`** to every `jj` command (for example `jj --no-pager status`, `jj --no-pager diff`, `jj --no-pager git push`) so non-interactive sessions never hang on a pager.
- **Default to the `main` bookmark** (not `master`) when updating or pushing the primary branch.
- **Missing `.jj/`**: In repositories without `.jj/`, do **not** silently fall back to `git` — ask whether to colocate with `jj git init --colocate` or fall back to `git`.
- **Colocated `.jj/` + `.git/` scripts**: [Taskfile.yml](../../../Taskfile.yml) uses `jj --no-pager` directly (including `task release:prepare COMMIT=true` and `task tag:add`). [scripts/release.sh](../../../scripts/release.sh) and helper scripts automatically use `jj --no-pager` whenever `.jj/` and `jj` are present (falling back to `git` only in non-`jj` CI runners such as GitHub Actions; override in `scripts/release.sh` with `VCS_BACKEND=jj|git`).

## Sources of Truth & Hard Invariants

- **Go toolchain version**: [go.work](../../../go.work) (`GO_VERSION` is read dynamically by [Taskfile.yml](../../../Taskfile.yml), [scripts/verify-standalone.sh](../../../scripts/verify-standalone.sh), [scripts/run-upstream-conformance.sh](../../../scripts/run-upstream-conformance.sh), and GitHub workflows via `go-version-file: go.work`).
- **Module release version**: [VERSION](../../../VERSION) supplies the default `VERSION` for `task` commands, `scripts/verify-standalone.sh`, `scripts/release.sh`, and `.github/workflows/release.yml`. Override inline with `VERSION=v0.x.y`.
- **Two-wave module topology**:
  1. `ap2/v0.x.y` (`ap2.abcubed3.dev`) — stdlib-only; **zero** `require` and **zero** `replace` directives; never imports `ucp`, `otel`, or `connect`.
  2. `otel/ap2/v0.x.y` (`ap2.abcubed3.dev/otel`) — lockstep with `ap2`; requires `ap2 v0.x.y` and OpenTelemetry APIs only; **zero** `ucp`, `mcp/go-sdk`, `go.opentelemetry.io/otel/sdk`, and `replace` directives.
  3. `ucp/v0.x.y` (`ucp.abcubed3.dev`) — requires `ap2 v0.x.y` and `github.com/modelcontextprotocol/go-sdk` only; **zero** `replace` directives.
  4. `otel/ucp/v0.x.y` (`ucp.abcubed3.dev/otel`) — lockstep with `ucp`; requires `ap2 v0.x.y`, `ucp v0.x.y`, and OpenTelemetry APIs only; **zero** `go.opentelemetry.io/otel/sdk` and **zero** `replace` directives.
  5. `connect/v0.x.y` (`ucp.abcubed3.dev/connect`) — lockstep with `ucp`; requires `ap2 v0.x.y`, `ucp v0.x.y`, `connectrpc.com/connect`, and `google.golang.org/protobuf`; **zero** `go.opentelemetry.io/otel/sdk` and **zero** `replace` directives.
  6. `examples` — unpublished/untagged workspace module.
- **Immutable Go tags**: **Never** delete, overwrite, or force-push published `ap2/v*`, `ucp/v*`, `otel/v*`, `otel/ap2/v*`, `otel/ucp/v*`, or `connect/v*` tags indexed on `proxy.golang.org` / `sum.golang.org`. Remediate regressions only with a forward patch release + `retract` directives (see [CONTRIBUTING.md](../../../CONTRIBUTING.md#release-order--retractions)).

## Developer Commit Flow

Write commit subjects using Conventional Commits so `task changelog:add` classifies changes accurately:

| Commit Prefix | `CHANGELOG.md` Section | Examples |
| --- | --- | --- |
| `feat:` / `feat(<scope>):` | `### Added` | `feat(ucp): add batch cart endpoint` |
| `fix:` / `fix(<scope>):` | `### Fixed` | `fix(ap2): reject duplicate JCS keys` |
| `refactor:`, `perf:`, `docs:`, `ci:`, `test:`, `chore:` | `### Changed` | `refactor(proxy): simplify header stripping` |

Reserved prefixes filtered out automatically by `task changelog:add`:

- `chore(ucp): pin ...`, `chore(ap2-otel): pin ...`, `chore(ucp-otel): pin ...`, `chore(otel): pin ...`, and `chore(connect): pin ...` (created by [scripts/release.sh](../../../scripts/release.sh) during Wave 2)
- `chore(release): prepare ...` (created via `jj --no-pager commit` after `task release:prepare`, or by `scripts/release.sh --stage prepare-pr`)

### Committing & Pushing with `jj`

```sh
# Inspect working copy changes
jj --no-pager status
jj --no-pager diff

# Commit changes with a Conventional Commit subject (or describe + new)
jj --no-pager commit -m "feat(ucp): add batch cart endpoint"
# Equivalent two-step flow:
# jj --no-pager describe -m "feat(ucp): add batch cart endpoint"
# jj --no-pager new

# Advance main or create a feature/PR bookmark at the committed revision (@-)
jj --no-pager bookmark set main -r @-
# Or for a feature / PR branch:
# jj --no-pager bookmark create feat/batch-cart -r @-

# Push the bookmark to origin
jj --no-pager git push --bookmark main
# Or: jj --no-pager git push --bookmark feat/batch-cart
```

### Pre-Commit Verification Gates

Run before committing or opening a PR:

```sh
# 1. Regenerate ucp/schema and confirm zero drift
(cd ucp && GOWORK=off go generate ./schema/... && test -z "$(jj --no-pager diff --summary -- schema)")

# 2. Run workspace race tests
go test -race ./ap2/... ./ucp/... ./otel/ap2/... ./otel/ucp/... ./connect/... ./examples/...

# 3. Verify standalone GOWORK=off builds, tests, and module/import invariants
./scripts/verify-standalone.sh
```

Or run all three together via `task release:verify`.

## Automated Release Workflow

### Prerequisites

- Clean, empty `jj` working copy (`jj --no-pager status` shows no changes) whose parent `@-` is up to date with `main`:
  ```sh
  jj --no-pager git fetch
  jj --no-pager log -r '@ | main'
  ```
- `jj` (`jj --no-pager --version`), `task` (`task --version`), `gorelease` (`go install golang.org/x/exp/cmd/gorelease@latest`), and `gh` authenticated (`gh auth status`).

### Step 1: Inspect Current State

```sh
jj --no-pager status
jj --no-pager tag list
task version:show
task tag:list
```

### Step 2: Prepare `VERSION`, `CHANGELOG.md`, and Verify

Preview without modifying files:

```sh
task release:prepare DRY_RUN=true
```

Execute pre-release preparation (bumps `./VERSION` if untagged or already tagged, generates the `## [x.y.z]` section in `CHANGELOG.md` from commits since the latest tag, runs `task release:verify`, and optionally commits release files with `jj --no-pager commit` when `COMMIT=true`):

```sh
task release:prepare COMMIT=true            # default: patch bump when current VERSION is already tagged
# or specify bump:
task release:prepare BUMP=minor COMMIT=true
```

Review the result (or commit manually if you omitted `COMMIT=true`), verify the extracted release notes, and push `main` (or a release PR bookmark when `main` is protected):

```sh
jj --no-pager status
# If you omitted COMMIT=true:
# jj --no-pager diff
# jj --no-pager commit -m "chore(release): prepare $(tr -d '[:space:]' < VERSION)"

task release:notes
jj --no-pager bookmark set main -r @-
jj --no-pager git push --bookmark main
# When main is branch-protected, push a release PR bookmark instead:
# ver="$(tr -d '[:space:]' < VERSION)"
# jj --no-pager bookmark create "release/${ver}" -r @-
# jj --no-pager git push --bookmark "release/${ver}"
```

### Step 3: Tag & Publish to Go Proxy and GitHub Releases

Choose **one** of the two release paths:

- **Path A — Local two-wave release (`scripts/release.sh` + `release:smoke` + `gh release create`):**

  ```sh
  task release:publish
  # Optional flags: DRAFT=true PRERELEASE=true
  ```

- **Path B — GitHub Actions workflow ([.github/workflows/release.yml](../../../.github/workflows/release.yml)):**

  ```sh
  task release:workflow
  gh run watch
  ```

### Standalone Tagging (Non-Module / Manual Tags)

For lightweight tags outside a Go module release, use `jj`:

```sh
jj --no-pager tag set <tag> -r @-
jj --no-pager git push --tag <tag>
```

For tags via `Taskfile.yml` (`jj --no-pager tag set` / `jj --no-pager git push --tag`):

```sh
task tag:add [VERSION=v0.x.y] [MOD=root|ap2|ucp|otel/ap2|otel/ucp|connect|all] [PUSH=true] [REV=<revset>]
```

> Use `task tag:release` (alias `task tag:all`) or `task release:publish` rather than `task tag:add MOD=all` for Go module releases, because `scripts/release.sh` waits for `proxy.golang.org` indexing and pins `ap2@v0.x.y` / `ucp@v0.x.y` in `ucp/go.mod`, `otel/ap2/go.mod`, `otel/ucp/go.mod`, and `connect/go.mod` between waves.

## Quick Command Reference & Verification

| Task | Purpose |
| --- | --- |
| `task version:show` | Show `./VERSION`, latest `CHANGELOG.md` entry, and latest tags |
| `task version:bump [BUMP=patch\|minor\|major] [DRY_RUN=true]` | Bump `./VERSION` |
| `task version:set VERSION=v0.x.y` | Write an explicit semver to `./VERSION` |
| `task changelog:add [FROM=<ref>] [DRY_RUN=true]` | Generate and prepend `CHANGELOG.md` section from commit history |
| `task release:verify` | Run schema codegen drift check, `verify-standalone.sh`, and `-race` tests |
| `task release:prepare [BUMP=...] [COMMIT=true] [DRY_RUN=true]` | Run `version:bump` -> `changelog:add` -> `release:verify` -> optional `jj --no-pager commit` |
| `task release:notes` | Print extracted `CHANGELOG.md` release notes for `VERSION` |
| `task tag:list` | List existing tags across `root`, `ap2`, `ucp`, and `otel` (or use `jj --no-pager tag list`) |
| `task tag:add [MOD=...] [PUSH=true] [REV=<revset>]` | Create (and optionally push) tag(s) with `jj` |
| `task tag:release` | Run two-wave topological tagging via [scripts/release.sh](../../../scripts/release.sh) |
| `task release:smoke` | Verify external `GOWORK=off` `go get` against `proxy.golang.org` |
| `task release:github` | Create GitHub Releases for `ap2`, `ucp`, and `otel` via `gh` |
| `task release:workflow` | Dispatch [.github/workflows/release.yml](../../../.github/workflows/release.yml) via `gh` |
| `task release:publish` | End-to-end local release (`tag:release` -> `release:smoke` -> `release:github`) |

### Verification Checks

- Preview version/changelog updates safely with `DRY_RUN=true` (`task release:prepare DRY_RUN=true`, `task changelog:add VERSION=v0.x.y DRY_RUN=true`).
- Dry-run Taskfile commands with `task --dry <task>` before mutating tags.
- Verify repository state, history, and synced tags with `jj --no-pager status`, `jj --no-pager log -r '::@ | main'`, and `jj --no-pager tag list`.
- After publishing, confirm external module resolution with `task release:smoke` and release visibility with `gh release list`.
