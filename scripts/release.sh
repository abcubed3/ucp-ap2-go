#!/usr/bin/env bash
set -euo pipefail

GORELEASE_VERSION="v0.0.0-20261221221335-b60be12c2001"
AP2_MODULE="ap2.abcubed3.dev"
UCP_MODULE="ucp.abcubed3.dev"
AP2_OTEL_MODULE="ap2.abcubed3.dev/otel"
UCP_OTEL_MODULE="ucp.abcubed3.dev/otel"
CONNECT_MODULE="ucp.abcubed3.dev/connect"

module_path() {
  case "$1" in
    ap2) printf '%s\n' "$AP2_MODULE" ;;
    ucp) printf '%s\n' "$UCP_MODULE" ;;
    otel/ap2) printf '%s\n' "$AP2_OTEL_MODULE" ;;
    otel/ucp) printf '%s\n' "$UCP_OTEL_MODULE" ;;
    connect) printf '%s\n' "$CONNECT_MODULE" ;;
    *)
      echo "ERROR: unknown module '$1'" >&2
      return 1
      ;;
  esac
}

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh [command] [options] [v0.x.y]

Single-source-of-truth 3-wave Go module release engine for ucp-ap2-go:
  Wave 1: ap2
  Wave 2: ucp + otel/ap2           (pinned to ap2 in 1 commit)
  Wave 3: otel/ucp + connect       (pinned to ap2 + ucp in 1 commit) + root umbrella tag

Commands (default: publish; legacy --stage <cmd> is also accepted):
  publish         End-to-end release (preflight -> wave1 -> wave2 -> wave3 -> smoke [-> github-release])
  preflight       Run clean-tree, changelog, tag, invariant, sync, standalone, and gorelease checks
  prepare-pr      Update VERSION (for target=all), READMEs, examples/go.mod on a release PR branch
  wave1           Tag and push ap2/<ver> (no-op for target=ucp), then poll proxy.golang.org
  wave2           Pin/test/commit and tag wave2 modules (ucp + otel/ap2; family-scoped for ap2/ucp)
  wave3           Pin/test/commit and tag wave3 modules (otel/ucp + connect; + root tag for all)
  smoke           External GOWORK=off go get smoke test against proxy.golang.org
  notes           Extract CHANGELOG.md notes for <ver> (add --with-modules for published module table)
  github-release  Create 1 umbrella GitHub Release (vX.Y.Z, ap2/vX.Y.Z, or ucp/vX.Y.Z)

Options:
  --target <all|ap2|ucp>  Module family to release (default: all)
  --stage <cmd>           Alias for positional [command]
  --pr-mode               Open 1 PR per pin wave via gh, wait for merge, then tag merged commit
  --pin-only              For wave2/wave3: only pin, test, commit (and optionally push PR branch)
  --tag-only              For wave2/wave3: only verify pins, test, tag, and poll proxy
  --branch <name>         Target PR branch name for prepare-pr / --pr-mode / --pin-only
  --push-branch           Push the PR branch to RELEASE_REMOTE after committing
  --resume                Skip waves whose remote tags already exist (after verifying proxy 200)
  --github-release        Create the umbrella GitHub Release at the end of publish
  --with-modules          Prepend a Published Go Modules table in `notes` output
  --draft                 Create the GitHub Release as a draft
  --prerelease            Mark the GitHub Release as a prerelease (auto-enabled for semver prereleases)
  --skip-preflight        Skip standalone & gorelease preflight checks in publish (when CI already ran)
  --skip-smoke            Skip proxy smoke test in publish
  -h, --help              Show this help message

Arguments:
  v0.x.y                  Target semver tag (defaults to ./VERSION if omitted)

Environment overrides:
  RELEASE_REMOTE          VCS remote for pushes/tags (default: origin)
  DEFAULT_BRANCH          Default branch/bookmark (default: main)
  VCS_BACKEND             Optional override: jj or git (auto-detects jj when .jj/ exists)
  GOPROXY_PUBLIC          Public Go module proxy URL (default: https://proxy.golang.org)
  PROXY_POLL_ATTEMPTS     Max proxy polling attempts per module (default: 60)
  PROXY_POLL_INTERVAL     Seconds between proxy poll attempts (default: 5)
  PR_MERGE_POLL_ATTEMPTS  Max PR merge polling attempts in --pr-mode (default: 120)
  PR_MERGE_POLL_INTERVAL  Seconds between PR merge poll attempts (default: 15)
EOF
}

COMMAND=""
TARGET="all"
PR_MODE=0
PIN_ONLY=0
TAG_ONLY=0
PR_BRANCH=""
PUSH_BRANCH=0
RESUME=0
GITHUB_RELEASE=0
WITH_MODULES=0
DRAFT=0
PRERELEASE=0
SKIP_PREFLIGHT=0
SKIP_SMOKE=0
POSITIONAL=()

is_known_command() {
  case "$1" in
    publish|preflight|prepare-pr|wave1|wave2|wave3|smoke|notes|github-release) return 0 ;;
    *) return 1 ;;
  esac
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --stage)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --stage requires a command argument" >&2
        exit 2
      fi
      COMMAND="$2"
      shift 2
      ;;
    --stage=*)
      COMMAND="${1#*=}"
      shift
      ;;
    --target)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --target requires one of: all, ap2, ucp" >&2
        exit 2
      fi
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#*=}"
      shift
      ;;
    --branch)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --branch requires a branch name" >&2
        exit 2
      fi
      PR_BRANCH="$2"
      shift 2
      ;;
    --branch=*)
      PR_BRANCH="${1#*=}"
      shift
      ;;
    --pr-mode)
      PR_MODE=1
      shift
      ;;
    --pin-only)
      PIN_ONLY=1
      shift
      ;;
    --tag-only)
      TAG_ONLY=1
      shift
      ;;
    --push-branch)
      PUSH_BRANCH=1
      shift
      ;;
    --resume)
      RESUME=1
      shift
      ;;
    --github-release)
      GITHUB_RELEASE=1
      shift
      ;;
    --with-modules)
      WITH_MODULES=1
      shift
      ;;
    --draft)
      DRAFT=1
      shift
      ;;
    --prerelease)
      PRERELEASE=1
      shift
      ;;
    --skip-preflight)
      SKIP_PREFLIGHT=1
      shift
      ;;
    --skip-smoke)
      SKIP_SMOKE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

case "$TARGET" in
  all|ap2|ucp) ;;
  *)
    echo "ERROR: invalid --target '$TARGET' (expected all, ap2, or ucp)" >&2
    exit 2
    ;;
esac

if [ "$PIN_ONLY" -eq 1 ] && [ "$TAG_ONLY" -eq 1 ]; then
  echo "ERROR: --pin-only and --tag-only cannot be used together" >&2
  exit 2
fi

VERSION=""
if [ "${#POSITIONAL[@]}" -eq 0 ]; then
  if [ -z "$COMMAND" ]; then
    COMMAND="publish"
  fi
elif [ "${#POSITIONAL[@]}" -eq 1 ]; then
  if [ -z "$COMMAND" ] && is_known_command "${POSITIONAL[0]}"; then
    COMMAND="${POSITIONAL[0]}"
  else
    VERSION="${POSITIONAL[0]}"
    if [ -z "$COMMAND" ]; then
      COMMAND="publish"
    fi
  fi
elif [ "${#POSITIONAL[@]}" -eq 2 ]; then
  if [ -n "$COMMAND" ]; then
    echo "ERROR: unexpected extra argument(s): ${POSITIONAL[*]}" >&2
    usage >&2
    exit 2
  fi
  COMMAND="${POSITIONAL[0]}"
  VERSION="${POSITIONAL[1]}"
else
  usage >&2
  exit 2
fi

if ! is_known_command "$COMMAND"; then
  echo "ERROR: unknown command '${COMMAND}'" >&2
  usage >&2
  exit 2
fi

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

VCS_BACKEND="${VCS_BACKEND:-}"
case "$VCS_BACKEND" in
  "")
    if command -v jj >/dev/null 2>&1 && [ -d "${ROOT_DIR}/.jj" ]; then
      USE_JJ=1
    else
      USE_JJ=0
    fi
    ;;
  jj)
    if ! command -v jj >/dev/null 2>&1; then
      echo "ERROR: VCS_BACKEND=jj requested, but 'jj' is not installed on PATH." >&2
      exit 2
    fi
    if [ ! -d "${ROOT_DIR}/.jj" ]; then
      echo "ERROR: VCS_BACKEND=jj requested, but no .jj/ directory exists in ${ROOT_DIR}." >&2
      exit 2
    fi
    USE_JJ=1
    ;;
  git)
    USE_JJ=0
    ;;
  *)
    echo "ERROR: invalid VCS_BACKEND '${VCS_BACKEND}' (expected 'jj' or 'git')." >&2
    exit 2
    ;;
esac

if [ -z "$VERSION" ] && [ -f VERSION ]; then
  VERSION="$(tr -d '[:space:]' < VERSION)"
fi
if [ -z "$VERSION" ]; then
  echo "ERROR: version argument is required (or set ./VERSION)" >&2
  usage >&2
  exit 2
fi
if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: version must be valid semver with leading 'v' (e.g. v0.5.0), got: $VERSION" >&2
  exit 2
fi

REMOTE="${RELEASE_REMOTE:-origin}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-main}"
PROXY_URL="${GOPROXY_PUBLIC:-https://proxy.golang.org}"
PROXY_URL="${PROXY_URL%/}"
PROXY_POLL_ATTEMPTS="${PROXY_POLL_ATTEMPTS:-60}"
PROXY_POLL_INTERVAL="${PROXY_POLL_INTERVAL:-5}"
PR_MERGE_POLL_ATTEMPTS="${PR_MERGE_POLL_ATTEMPTS:-120}"
PR_MERGE_POLL_INTERVAL="${PR_MERGE_POLL_INTERVAL:-15}"

GO_VERSION="$(awk '/^go[[:space:]]+/ { print $2; exit }' go.work 2>/dev/null || true)"
GO_VERSION="${GO_VERSION:-1.27}"

# Determine target modules, tags, and dependency versions.
case "$TARGET" in
  all)
    TARGET_MODULES="ap2 ucp otel/ap2 otel/ucp connect"
    TARGET_ALL_TAGS="ap2/${VERSION} ucp/${VERSION} otel/ap2/${VERSION} otel/ucp/${VERSION} connect/${VERSION} ${VERSION}"
    AP2_DEP_VER="$VERSION"
    ;;
  ap2)
    TARGET_MODULES="ap2 otel/ap2"
    TARGET_ALL_TAGS="ap2/${VERSION} otel/ap2/${VERSION}"
    AP2_DEP_VER="$VERSION"
    ;;
  ucp)
    TARGET_MODULES="ucp otel/ucp connect"
    TARGET_ALL_TAGS="ucp/${VERSION} otel/ucp/${VERSION} connect/${VERSION}"
    AP2_DEP_VER="$(awk '$0 !~ /=>/ && $1 == "ap2.abcubed3.dev" { print $2; exit }' ucp/go.mod)"
    if [ -z "$AP2_DEP_VER" ]; then
      echo "ERROR: could not determine pinned ap2.abcubed3.dev version from ucp/go.mod" >&2
      exit 1
    fi
    ;;
esac

# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

find_gorelease() {
  if command -v gorelease >/dev/null 2>&1; then
    command -v gorelease
    return 0
  fi
  local gopath_bin
  gopath_bin="$(go env GOPATH)/bin/gorelease"
  if [ -x "$gopath_bin" ]; then
    printf '%s\n' "$gopath_bin"
    return 0
  fi
  return 1
}

require_gh() {
  if ! command -v gh >/dev/null 2>&1; then
    echo "ERROR: gh CLI is required (https://cli.github.com/)." >&2
    exit 1
  fi
  if [ -z "${GH_TOKEN:-}" ] && ! gh auth status >/dev/null 2>&1; then
    echo "ERROR: gh CLI is not authenticated; run 'gh auth login' or set GH_TOKEN." >&2
    exit 1
  fi
}

jj_target_rev() {
  if [ "$(jj --no-pager log --no-graph -r '@' -T 'if(empty && description == "", "empty")')" = "empty" ]; then
    printf '%s\n' "@-"
  else
    printf '%s\n' "@"
  fi
}

assert_clean_tree() {
  if [ "$USE_JJ" -eq 1 ]; then
    if [ -n "$(jj --no-pager diff --summary)" ]; then
      echo "ERROR: jj working copy is not clean; commit or abandon changes before releasing." >&2
      jj --no-pager status >&2
      exit 1
    fi
  elif [ -n "$(git status --porcelain)" ]; then
    echo "ERROR: git working tree is not clean; commit or stash changes before releasing." >&2
    git status --short >&2
    exit 1
  fi
}

paths_dirty() {
  if [ "$USE_JJ" -eq 1 ]; then
    [ -n "$(jj --no-pager diff --summary -- "$@")" ]
  else
    [ -n "$(git status --porcelain -- "$@")" ]
  fi
}

show_paths_status() {
  if [ "$USE_JJ" -eq 1 ]; then
    jj --no-pager diff --summary -- "$@" >&2
  else
    git status --short -- "$@" >&2
  fi
}

assert_module_invariants() {
  if grep -Eq '^[[:space:]]*require([[:space:]]|\()' ap2/go.mod; then
    echo "ERROR: ap2/go.mod must contain zero require directives" >&2
    exit 1
  fi
  for mod in ap2 ucp otel/ap2 otel/ucp connect; do
    if grep -Eq '^[[:space:]]*replace([[:space:]]|\()' "${mod}/go.mod"; then
      echo "ERROR: ${mod}/go.mod must contain zero replace directives" >&2
      exit 1
    fi
  done
  for mod in otel/ap2 otel/ucp connect; do
    if grep -Eq 'go\.opentelemetry\.io/otel/sdk' "${mod}/go.mod"; then
      echo "ERROR: ${mod}/go.mod must not depend on go.opentelemetry.io/otel/sdk" >&2
      exit 1
    fi
  done
  if grep -Eq 'ucp\.abcubed3\.dev|github\.com/modelcontextprotocol/go-sdk' otel/ap2/go.mod; then
    echo "ERROR: otel/ap2/go.mod must not depend on ucp.abcubed3.dev or github.com/modelcontextprotocol/go-sdk" >&2
    exit 1
  fi
}

assert_gomod_pins() {
  local gomod="$1"
  local dep="$2"
  local expected_ver="$3"
  if ! awk -v dep="$dep" -v ver="$expected_ver" '
    $0 !~ /=>/ && $1 == dep && $2 == ver { found = 1 }
    END { exit(found ? 0 : 1) }
  ' "$gomod"; then
    echo "ERROR: ${gomod} must require ${dep} ${expected_ver} on the target commit before tagging." >&2
    exit 1
  fi
}

tag_exists_local() {
  local tag="$1"
  if [ "$USE_JJ" -eq 1 ]; then
    [ -n "$(jj --no-pager tag list -T 'if(!remote, name ++ "\n")' "exact:${tag}" 2>/dev/null)" ]
  else
    git rev-parse -q --verify "refs/tags/${tag}" >/dev/null 2>&1
  fi
}

tag_exists_remote() {
  local tag="$1"
  if [ "$USE_JJ" -eq 1 ]; then
    if ! jj --no-pager git fetch --remote "exact:${REMOTE}" --tag "exact:${tag}" >/dev/null 2>&1; then
      echo "ERROR: failed to query remote '${REMOTE}' for tag ${tag}." >&2
      exit 1
    fi
    [ -n "$(jj --no-pager tag list --remote "exact:${REMOTE}" -T "if(remote == \"${REMOTE}\", name ++ \"\\n\")" "exact:${tag}" 2>/dev/null)" ]
  else
    git ls-remote --exit-code --tags "$REMOTE" "refs/tags/${tag}" >/dev/null 2>&1
  fi
}

assert_tag_absent() {
  local tag="$1"
  if tag_exists_local "$tag"; then
    echo "ERROR: local tag ${tag} already exists (never overwrite published Go module tags)." >&2
    exit 1
  fi
  if tag_exists_remote "$tag"; then
    echo "ERROR: remote tag ${tag} already exists on ${REMOTE} (never overwrite published Go module tags)." >&2
    exit 1
  fi
}

# Check wave tag state when starting a wave.
# Returns 0 if wave should run, 1 if all tags already exist remotely (under --resume).
check_wave_tags() {
  local wave_name="$1"
  shift
  local total="$#"
  local remote_present=0
  local missing_tags=""
  local present_tags=""
  local tag

  for tag in "$@"; do
    if tag_exists_remote "$tag"; then
      remote_present=$((remote_present + 1))
      present_tags="${present_tags} ${tag}"
    else
      missing_tags="${missing_tags} ${tag}"
    fi
  done

  if [ "$RESUME" -eq 1 ]; then
    if [ "$remote_present" -eq "$total" ]; then
      echo "=== ${wave_name}: all tags already exist on ${REMOTE} (${present_tags# }); skipping under --resume ==="
      return 1
    fi
    if [ "$remote_present" -gt 0 ]; then
      echo "ERROR: ${wave_name} is partially tagged on ${REMOTE} (present:${present_tags}; missing:${missing_tags}). Resolve manually before resuming." >&2
      exit 1
    fi
  elif [ "$remote_present" -gt 0 ]; then
    echo "ERROR: ${wave_name} tag(s) already exist on ${REMOTE}:${present_tags} (never overwrite published tags; pass --resume to skip completed waves)." >&2
    exit 1
  fi

  for tag in "$@"; do
    if tag_exists_local "$tag"; then
      echo "ERROR: local tag ${tag} already exists (never overwrite published tags)." >&2
      exit 1
    fi
  done
  return 0
}

poll_proxy() {
  local mod="$1"
  local ver="${2:-$VERSION}"
  local info_url="${PROXY_URL}/$(module_path "$mod")/@v/${ver}.info"
  local attempt=1
  echo "Polling ${info_url} until ${mod}@${ver} resolves..."
  while [ "$attempt" -le "$PROXY_POLL_ATTEMPTS" ]; do
    local code
    code="$(curl -sS -o /dev/null -w '%{http_code}' "$info_url" || true)"
    if [ "$code" = "200" ]; then
      echo "Confirmed ${mod}@${ver} is indexed on ${PROXY_URL}."
      return 0
    fi
    echo "  attempt ${attempt}/${PROXY_POLL_ATTEMPTS}: HTTP ${code:-000}; waiting ${PROXY_POLL_INTERVAL}s..."
    sleep "$PROXY_POLL_INTERVAL"
    attempt=$((attempt + 1))
  done
  echo "ERROR: timed out waiting for ${info_url} to return HTTP 200" >&2
  exit 1
}

assert_on_default_branch_and_push() {
  if [ "$USE_JJ" -eq 1 ]; then
    local target_rev target_id main_id
    target_rev="$(jj_target_rev)"
    target_id="$(jj --no-pager log --no-graph -r "$target_rev" -T 'commit_id')"
    main_id="$(jj --no-pager log --no-graph -r "exact:${DEFAULT_BRANCH}" -T 'commit_id' 2>/dev/null || true)"
    if [ -z "$main_id" ] || [ "$target_id" != "$main_id" ]; then
      echo "ERROR: target revision (${target_rev} = ${target_id}) does not match bookmark '${DEFAULT_BRANCH}' (${main_id:-missing})." >&2
      echo "       Update '${DEFAULT_BRANCH}' first (e.g. 'jj --no-pager bookmark set ${DEFAULT_BRANCH} -r ${target_rev}') or use --pr-mode." >&2
      exit 1
    fi
    jj --no-pager git push --remote "exact:${REMOTE}" --bookmark "exact:${DEFAULT_BRANCH}"
  else
    local current_branch
    current_branch="$(git symbolic-ref --quiet --short HEAD || true)"
    if [ "$current_branch" != "$DEFAULT_BRANCH" ]; then
      local head_sha remote_sha
      head_sha="$(git rev-parse HEAD)"
      git fetch "$REMOTE" "$DEFAULT_BRANCH" >/dev/null 2>&1 || true
      remote_sha="$(git rev-parse "${REMOTE}/${DEFAULT_BRANCH}" 2>/dev/null || true)"
      if [ -z "$current_branch" ] && [ -n "$remote_sha" ] && [ "$head_sha" = "$remote_sha" ]; then
        return 0
      fi
      echo "ERROR: direct release requires branch '${DEFAULT_BRANCH}' (current: '${current_branch:-detached HEAD}'). Pass --pr-mode for branch-protected repos." >&2
      exit 1
    fi
    git push "$REMOTE" "HEAD:${DEFAULT_BRANCH}"
  fi
}

commit_and_push_main() {
  local msg="$1"
  shift
  if paths_dirty "$@"; then
    if [ "$USE_JJ" -eq 1 ]; then
      if [ "$(jj --no-pager log --no-graph -r '@' -T 'if(description != "", "described")')" = "described" ]; then
        jj --no-pager new
      fi
      jj --no-pager commit -m "$msg" "$@"
      jj --no-pager bookmark set "$DEFAULT_BRANCH" -r '@-'
      jj --no-pager git push --remote "exact:${REMOTE}" --bookmark "exact:${DEFAULT_BRANCH}"
    else
      git add "$@"
      git commit -m "$msg"
      git push "$REMOTE" "HEAD:${DEFAULT_BRANCH}"
    fi
    return 0
  fi
  echo "No pin changes needed; verifying ${DEFAULT_BRANCH} is pushed."
  assert_on_default_branch_and_push
  return 0
}

prepare_pr_branch() {
  local branch="$1"
  if [ "$branch" = "$DEFAULT_BRANCH" ] || [ "$branch" = "main" ] || [ "$branch" = "master" ]; then
    echo "ERROR: refusing to use protected branch '${branch}' as a release PR branch." >&2
    exit 1
  fi
  if [ "$USE_JJ" -eq 1 ]; then
    if [ "$(jj --no-pager log --no-graph -r '@' -T 'if(description != "", "described")')" = "described" ]; then
      jj --no-pager new
    fi
  else
    git checkout -B "$branch"
  fi
}

commit_pr_paths() {
  local branch="$1"
  local msg="$2"
  shift 2
  if paths_dirty "$@"; then
    if [ "$USE_JJ" -eq 1 ]; then
      jj --no-pager commit -m "$msg" "$@"
      jj --no-pager bookmark set "$branch" -r '@-'
    else
      git add "$@"
      git commit -m "$msg"
    fi
    return 0
  fi
  if [ "$USE_JJ" -eq 1 ]; then
    jj --no-pager bookmark set "$branch" -r "$(jj_target_rev)"
  fi
  return 1
}

push_pr_branch() {
  local branch="$1"
  if [ "$branch" = "$DEFAULT_BRANCH" ] || [ "$branch" = "main" ] || [ "$branch" = "master" ]; then
    echo "ERROR: refusing to push commits directly to protected branch '${branch}'." >&2
    exit 1
  fi
  if [ "$USE_JJ" -eq 1 ]; then
    jj --no-pager git push --remote "exact:${REMOTE}" --bookmark "exact:${branch}"
  else
    git push -u "$REMOTE" "$branch"
  fi
}

checkout_merged_commit() {
  local sha="$1"
  if [ "$USE_JJ" -eq 1 ]; then
    jj --no-pager git fetch --remote "exact:${REMOTE}"
    jj --no-pager new "$sha"
  else
    git fetch "$REMOTE" "$DEFAULT_BRANCH"
    git checkout "$sha"
  fi
}

open_pr_and_wait_merge() {
  local branch="$1"
  local title="$2"
  local body="$3"
  require_gh

  local pr_number
  pr_number="$(gh pr list --state open --base "$DEFAULT_BRANCH" --head "$branch" --json number --jq '.[0].number' || true)"
  if [ -z "$pr_number" ]; then
    local pr_url
    pr_url="$(gh pr create --base "$DEFAULT_BRANCH" --head "$branch" --title "$title" --body "$body")"
    pr_number="$(gh pr view "$pr_url" --json number --jq '.number')"
  fi

  echo "Waiting for required checks and merge of PR #${pr_number} into ${DEFAULT_BRANCH}..."
  gh pr checks "$pr_number" --watch || true

  local merged_sha=""
  local attempt=1
  while [ "$attempt" -le "$PR_MERGE_POLL_ATTEMPTS" ]; do
    local state
    state="$(gh pr view "$pr_number" --json state --jq '.state')"
    if [ "$state" = "MERGED" ]; then
      merged_sha="$(gh pr view "$pr_number" --json mergeCommit --jq '.mergeCommit.oid')"
      break
    fi
    if [ "$state" = "CLOSED" ]; then
      echo "ERROR: PR #${pr_number} was closed without merging." >&2
      exit 1
    fi
    echo "  attempt ${attempt}/${PR_MERGE_POLL_ATTEMPTS}: PR #${pr_number} state is ${state}; waiting ${PR_MERGE_POLL_INTERVAL}s for merge..."
    sleep "$PR_MERGE_POLL_INTERVAL"
    attempt=$((attempt + 1))
  done

  if [ -z "$merged_sha" ]; then
    echo "ERROR: timed out waiting for PR #${pr_number} to merge into ${DEFAULT_BRANCH}. Merge PR #${pr_number} and re-run with --resume." >&2
    exit 1
  fi

  checkout_merged_commit "$merged_sha"
}

create_and_push_tags() {
  local tag
  if [ "$USE_JJ" -eq 1 ]; then
    local target_rev
    target_rev="$(jj_target_rev)"
    local push_args=()
    for tag in "$@"; do
      jj --no-pager tag set "$tag" -r "$target_rev"
      echo "Created tag ${tag} at ${target_rev}"
      push_args+=(--tag "exact:${tag}")
    done
    jj --no-pager git push --remote "exact:${REMOTE}" "${push_args[@]}"
  else
    for tag in "$@"; do
      git tag -a "$tag" -m "$tag"
      echo "Created annotated tag ${tag}"
    done
    git push "$REMOTE" "$@"
  fi
}

pin_module() {
  local dir="$1"
  shift
  local req_flags=()
  local get_args=()
  local spec
  for spec in "$@"; do
    req_flags+=(-require="${spec}")
    get_args+=("${spec}")
  done
  echo "Pinning ${dir}/go.mod -> ${get_args[*]}"
  (
    cd "$dir"
    unset GOSUMDB
    GOWORK=off go mod edit "${req_flags[@]}"
    GOWORK=off GOPROXY="${PROXY_URL},direct" go get "${get_args[@]}"
    GOWORK=off GOPROXY="${PROXY_URL},direct" go mod tidy
    GOWORK=off go test ./...
  )
}

test_module_standalone() {
  local dir="$1"
  echo "Testing standalone ${dir} (GOWORK=off)..."
  (
    cd "$dir"
    GOWORK=off go test ./...
  )
}

# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------

run_preflight() {
  echo "=== Pre-flight checks for release ${VERSION} (target=${TARGET}) ==="
  assert_clean_tree
  ./scripts/check-changelog.sh "$VERSION"

  if [ "$RESUME" -eq 0 ]; then
    local tag
    for tag in $TARGET_ALL_TAGS; do
      assert_tag_absent "$tag"
    done
  fi

  GORELEASE_BIN="$(find_gorelease || true)"
  if [ -z "$GORELEASE_BIN" ]; then
    echo "ERROR: gorelease not found; install with: go install golang.org/x/exp/cmd/gorelease@${GORELEASE_VERSION}" >&2
    exit 1
  fi

  assert_module_invariants

  local sync_paths
  case "$TARGET" in
    all) sync_paths=(README.md ap2/README.md ucp/README.md otel/ap2/README.md otel/ucp/README.md connect/README.md examples/go.mod examples/go.sum) ;;
    ap2) sync_paths=(README.md ap2/README.md otel/ap2/README.md examples/go.mod examples/go.sum) ;;
    ucp) sync_paths=(README.md ucp/README.md otel/ucp/README.md connect/README.md examples/go.mod examples/go.sum) ;;
  esac

  echo "=== Verifying README and examples/go.mod version references (target=${TARGET}, version=${VERSION}) ==="
  ./scripts/sync-version.sh --target "$TARGET" "$VERSION"
  (
    cd examples
    GOWORK=off go mod tidy
  )
  if paths_dirty "${sync_paths[@]}"; then
    echo "ERROR: READMEs or examples/go.mod were out of sync with ${VERSION} (target=${TARGET}); run './scripts/sync-version.sh --target ${TARGET} ${VERSION}' and commit before releasing." >&2
    show_paths_status "${sync_paths[@]}"
    exit 1
  fi

  echo "=== Running standalone verification ==="
  ./scripts/verify-standalone.sh --target "$TARGET" --version "$VERSION"

  echo "=== Running gorelease API compatibility checks ==="
  ./scripts/check-gorelease.sh --target "$TARGET" "$VERSION"
}

run_prepare_pr() {
  echo "=== Preparing release PR branch for ${VERSION} (target=${TARGET}) ==="
  assert_clean_tree
  local branch_suffix=""
  [ "$TARGET" != "all" ] && branch_suffix="-${TARGET}"
  local branch="${PR_BRANCH:-release/${VERSION}${branch_suffix}}"
  prepare_pr_branch "$branch"

  local commit_paths
  if [ "$TARGET" = "all" ]; then
    printf '%s\n' "$VERSION" > VERSION
    commit_paths=(VERSION CHANGELOG.md README.md ap2/README.md ucp/README.md otel/ap2/README.md otel/ucp/README.md connect/README.md examples/go.mod examples/go.sum)
  elif [ "$TARGET" = "ap2" ]; then
    commit_paths=(CHANGELOG.md README.md ap2/README.md otel/ap2/README.md examples/go.mod examples/go.sum)
  else
    commit_paths=(CHANGELOG.md README.md ucp/README.md otel/ucp/README.md connect/README.md examples/go.mod examples/go.sum)
  fi

  ./scripts/sync-version.sh --target "$TARGET" "$VERSION"
  (
    cd examples
    GOWORK=off go mod tidy
  )
  ./scripts/check-changelog.sh "$VERSION"
  assert_module_invariants

  if ! commit_pr_paths "$branch" "chore(release): prepare ${TARGET} ${VERSION}" "${commit_paths[@]}"; then
    echo "No release preparation changes to commit on ${branch}."
  fi
  if [ "$PUSH_BRANCH" -eq 1 ]; then
    push_pr_branch "$branch"
  fi
}

run_wave1() {
  if [ "$TARGET" = "ucp" ]; then
    echo "=== Wave 1: skipped for target=ucp (using published ap2@${AP2_DEP_VER}) ==="
    poll_proxy "ap2" "$AP2_DEP_VER"
    return 0
  fi

  if ! check_wave_tags "Wave 1" "ap2/${VERSION}"; then
    poll_proxy "ap2" "$VERSION"
    return 0
  fi

  echo "=== Wave 1: Tagging and pushing ap2/${VERSION} ==="
  assert_module_invariants
  create_and_push_tags "ap2/${VERSION}"
  poll_proxy "ap2" "$VERSION"
}

run_wave2() {
  local wave_tags=()
  local wave_mods=()
  local pin_paths=()
  local commit_msg=""
  local default_branch=""
  local pr_title=""
  local pr_body=""

  case "$TARGET" in
    all)
      wave_tags=("ucp/${VERSION}" "otel/ap2/${VERSION}")
      wave_mods=("ucp" "otel/ap2")
      pin_paths=("ucp/go.mod" "ucp/go.sum" "otel/ap2/go.mod" "otel/ap2/go.sum")
      commit_msg="chore(release): pin wave2 modules to ap2@${VERSION}"
      default_branch="release/${VERSION}-wave2"
      pr_title="chore(release): pin wave2 modules to ap2@${VERSION}"
      pr_body="Wave 2 dependency pin: updates \`ucp/go.mod\` and \`otel/ap2/go.mod\` (and their \`go.sum\` files) to require published \`ap2@${VERSION}\`."
      ;;
    ap2)
      wave_tags=("otel/ap2/${VERSION}")
      wave_mods=("otel/ap2")
      pin_paths=("otel/ap2/go.mod" "otel/ap2/go.sum")
      commit_msg="chore(ap2-otel): pin ap2@${VERSION}"
      default_branch="release/${VERSION}-wave2-ap2"
      pr_title="chore(ap2-otel): pin ap2@${VERSION}"
      pr_body="Wave 2 dependency pin: updates \`otel/ap2/go.mod\` and \`otel/ap2/go.sum\` to require published \`ap2@${VERSION}\`."
      ;;
    ucp)
      wave_tags=("ucp/${VERSION}")
      wave_mods=("ucp")
      ;;
  esac

  if [ "$TAG_ONLY" -eq 0 ] && ! check_wave_tags "Wave 2" "${wave_tags[@]}"; then
    local m
    for m in "${wave_mods[@]}"; do
      poll_proxy "$m" "$VERSION"
    done
    return 0
  fi

  # For target=ucp there is no Wave 2 pin commit; verify existing ap2 pin and tag ucp directly.
  if [ "$TARGET" = "ucp" ]; then
    if [ "$PIN_ONLY" -eq 1 ]; then
      echo "=== Wave 2: no pin changes required for target=ucp (ap2@${AP2_DEP_VER}) ==="
      return 0
    fi
    echo "=== Wave 2: Verifying ucp/go.mod pins ap2@${AP2_DEP_VER} and tagging ucp/${VERSION} ==="
    assert_clean_tree
    poll_proxy "ap2" "$AP2_DEP_VER"
    assert_gomod_pins "ucp/go.mod" "$AP2_MODULE" "$AP2_DEP_VER"
    assert_module_invariants
    test_module_standalone "ucp"
    create_and_push_tags "ucp/${VERSION}"
    poll_proxy "ucp" "$VERSION"
    return 0
  fi

  local need_pin=1
  if [ "$TAG_ONLY" -eq 1 ]; then
    need_pin=0
  fi

  local branch="${PR_BRANCH:-$default_branch}"
  if [ "$need_pin" -eq 1 ]; then
    echo "=== Wave 2: Pinning ${wave_mods[*]} to ap2@${VERSION} ==="
    assert_clean_tree
    poll_proxy "ap2" "$VERSION"

    if [ "$PR_MODE" -eq 1 ] || [ "$PIN_ONLY" -eq 1 ]; then
      prepare_pr_branch "$branch"
      local m
      for m in "${wave_mods[@]}"; do
        pin_module "$m" "${AP2_MODULE}@${VERSION}"
      done
      assert_module_invariants
      local committed=0
      if commit_pr_paths "$branch" "$commit_msg" "${pin_paths[@]}"; then
        committed=1
      fi
      if [ "$PUSH_BRANCH" -eq 1 ] || [ "$PR_MODE" -eq 1 ]; then
        if [ "$committed" -eq 1 ]; then
          push_pr_branch "$branch"
        fi
      fi
      if [ "$PIN_ONLY" -eq 1 ]; then
        return 0
      fi
      if [ "$committed" -eq 1 ]; then
        open_pr_and_wait_merge "$branch" "$pr_title" "$pr_body"
      fi
    else
      local m
      for m in "${wave_mods[@]}"; do
        pin_module "$m" "${AP2_MODULE}@${VERSION}"
      done
      assert_module_invariants
      commit_and_push_main "$commit_msg" "${pin_paths[@]}"
    fi
  fi

  echo "=== Wave 2: Verifying pins and tagging ${wave_tags[*]} ==="
  assert_clean_tree
  local m
  for m in "${wave_mods[@]}"; do
    assert_gomod_pins "${m}/go.mod" "$AP2_MODULE" "$VERSION"
  done
  assert_module_invariants
  if [ "$need_pin" -eq 0 ] || [ "$PR_MODE" -eq 1 ]; then
    for m in "${wave_mods[@]}"; do
      test_module_standalone "$m"
    done
  fi
  create_and_push_tags "${wave_tags[@]}"
  for m in "${wave_mods[@]}"; do
    poll_proxy "$m" "$VERSION"
  done
}

run_wave3() {
  if [ "$TARGET" = "ap2" ]; then
    echo "=== Wave 3: skipped for target=ap2 ==="
    return 0
  fi

  local wave_mods=("otel/ucp" "connect")
  local wave_tags=("otel/ucp/${VERSION}" "connect/${VERSION}")
  if [ "$TARGET" = "all" ]; then
    wave_tags+=("${VERSION}")
  fi
  local pin_paths=("otel/ucp/go.mod" "otel/ucp/go.sum" "connect/go.mod" "connect/go.sum")
  local commit_msg="chore(release): pin wave3 modules to ucp@${VERSION}"
  local branch="${PR_BRANCH:-release/${VERSION}-wave3}"
  local pr_title="chore(release): pin wave3 modules to ucp@${VERSION}"
  local pr_body="Wave 3 dependency pin: updates \`otel/ucp/go.mod\` and \`connect/go.mod\` (and their \`go.sum\` files) to require published \`ap2@${AP2_DEP_VER}\` and \`ucp@${VERSION}\`."

  if [ "$TAG_ONLY" -eq 0 ] && ! check_wave_tags "Wave 3" "${wave_tags[@]}"; then
    local m
    for m in "${wave_mods[@]}"; do
      poll_proxy "$m" "$VERSION"
    done
    return 0
  fi

  local need_pin=1
  if [ "$TAG_ONLY" -eq 1 ]; then
    need_pin=0
  fi

  if [ "$need_pin" -eq 1 ]; then
    echo "=== Wave 3: Pinning ${wave_mods[*]} to ap2@${AP2_DEP_VER} and ucp@${VERSION} ==="
    assert_clean_tree
    poll_proxy "ap2" "$AP2_DEP_VER"
    poll_proxy "ucp" "$VERSION"

    if [ "$PR_MODE" -eq 1 ] || [ "$PIN_ONLY" -eq 1 ]; then
      prepare_pr_branch "$branch"
      local m
      for m in "${wave_mods[@]}"; do
        pin_module "$m" "${AP2_MODULE}@${AP2_DEP_VER}" "${UCP_MODULE}@${VERSION}"
      done
      assert_module_invariants
      local committed=0
      if commit_pr_paths "$branch" "$commit_msg" "${pin_paths[@]}"; then
        committed=1
      fi
      if [ "$PUSH_BRANCH" -eq 1 ] || [ "$PR_MODE" -eq 1 ]; then
        if [ "$committed" -eq 1 ]; then
          push_pr_branch "$branch"
        fi
      fi
      if [ "$PIN_ONLY" -eq 1 ]; then
        return 0
      fi
      if [ "$committed" -eq 1 ]; then
        open_pr_and_wait_merge "$branch" "$pr_title" "$pr_body"
      fi
    else
      local m
      for m in "${wave_mods[@]}"; do
        pin_module "$m" "${AP2_MODULE}@${AP2_DEP_VER}" "${UCP_MODULE}@${VERSION}"
      done
      assert_module_invariants
      commit_and_push_main "$commit_msg" "${pin_paths[@]}"
    fi
  fi

  echo "=== Wave 3: Verifying pins and tagging ${wave_tags[*]} ==="
  assert_clean_tree
  local m
  for m in "${wave_mods[@]}"; do
    assert_gomod_pins "${m}/go.mod" "$AP2_MODULE" "$AP2_DEP_VER"
    assert_gomod_pins "${m}/go.mod" "$UCP_MODULE" "$VERSION"
  done
  assert_module_invariants
  if [ "$need_pin" -eq 0 ] || [ "$PR_MODE" -eq 1 ]; then
    for m in "${wave_mods[@]}"; do
      test_module_standalone "$m"
    done
  fi
  create_and_push_tags "${wave_tags[@]}"
  for m in "${wave_mods[@]}"; do
    poll_proxy "$m" "$VERSION"
  done
}

run_smoke() {
  echo "=== Running external go get smoke test (target=${TARGET}, version=${VERSION}) ==="
  local smoke_dir
  smoke_dir="$(mktemp -d)"

  local imports=""
  local get_args=()
  local expect_mods=()
  case "$TARGET" in
    all)
      imports="$(cat <<EOF
	_ "${AP2_MODULE}"
	_ "${AP2_OTEL_MODULE}"
	_ "${CONNECT_MODULE}"
	_ "${CONNECT_MODULE}/a2agrpc"
	_ "${CONNECT_MODULE}/backend"
	_ "${CONNECT_MODULE}/ucprpc"
	_ "${UCP_MODULE}"
	_ "${UCP_OTEL_MODULE}"
EOF
)"
      get_args=(
        "${AP2_MODULE}@${VERSION}"
        "${AP2_OTEL_MODULE}@${VERSION}"
        "${UCP_MODULE}@${VERSION}"
        "${UCP_OTEL_MODULE}@${VERSION}"
        "${CONNECT_MODULE}@${VERSION}"
      )
      expect_mods=(
        "${AP2_MODULE} ${VERSION}"
        "${AP2_OTEL_MODULE} ${VERSION}"
        "${UCP_MODULE} ${VERSION}"
        "${UCP_OTEL_MODULE} ${VERSION}"
        "${CONNECT_MODULE} ${VERSION}"
      )
      ;;
    ap2)
      imports="$(cat <<EOF
	_ "${AP2_MODULE}"
	_ "${AP2_OTEL_MODULE}"
EOF
)"
      get_args=(
        "${AP2_MODULE}@${VERSION}"
        "${AP2_OTEL_MODULE}@${VERSION}"
      )
      expect_mods=(
        "${AP2_MODULE} ${VERSION}"
        "${AP2_OTEL_MODULE} ${VERSION}"
      )
      ;;
    ucp)
      imports="$(cat <<EOF
	_ "${CONNECT_MODULE}"
	_ "${CONNECT_MODULE}/a2agrpc"
	_ "${CONNECT_MODULE}/backend"
	_ "${CONNECT_MODULE}/ucprpc"
	_ "${UCP_MODULE}"
	_ "${UCP_OTEL_MODULE}"
EOF
)"
      get_args=(
        "${UCP_MODULE}@${VERSION}"
        "${UCP_OTEL_MODULE}@${VERSION}"
        "${CONNECT_MODULE}@${VERSION}"
      )
      expect_mods=(
        "${AP2_MODULE} ${AP2_DEP_VER}"
        "${UCP_MODULE} ${VERSION}"
        "${UCP_OTEL_MODULE} ${VERSION}"
        "${CONNECT_MODULE} ${VERSION}"
      )
      ;;
  esac

  cat > "${smoke_dir}/main.go" <<EOF
package main

import (
${imports}
)

func main() {}
EOF

  local rc=0
  local mod_list=""
  (
    cd "$smoke_dir"
    GOWORK=off go mod init example.com/ucp-ap2-smoke
    GOWORK=off go mod edit -go="${GO_VERSION}"
    GOWORK=off GOPROXY="${PROXY_URL},direct" go get "${get_args[@]}"
    GOWORK=off GOPROXY="${PROXY_URL},direct" go mod tidy
    GOWORK=off go build ./...
  ) || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -rf "$smoke_dir"
    exit "$rc"
  fi
  mod_list="$(cd "$smoke_dir" && GOWORK=off go list -m all)"
  echo "$mod_list"

  local fail=0
  local entry
  for entry in "${expect_mods[@]}"; do
    if ! printf '%s\n' "$mod_list" | grep -Fqx "$entry"; then
      echo "ERROR: expected '${entry}' in smoke module list" >&2
      fail=1
    fi
  done
  if printf '%s\n' "$mod_list" | grep -Eq '^(ap2\.abcubed3\.dev|ucp\.abcubed3\.dev).*v0\.0\.0'; then
    echo "ERROR: unexpected v0.0.0 pseudo-version leaked into external consumer module" >&2
    fail=1
  fi
  if grep -Eq '^[[:space:]]*replace([[:space:]]|\()' "${smoke_dir}/go.mod"; then
    echo "ERROR: unexpected replace directive in smoke go.mod" >&2
    fail=1
  fi
  if printf '%s\n' "$mod_list" | grep -Eq '^go\.opentelemetry\.io/otel/sdk([[:space:]]|/)'; then
    echo "ERROR: go.opentelemetry.io/otel/sdk leaked into external consumer dependency graph" >&2
    fail=1
  fi
  if [ "$TARGET" = "ap2" ]; then
    if printf '%s\n' "$mod_list" | grep -Eq '^ucp\.abcubed3\.dev([[:space:]]|/)'; then
      echo "ERROR: ucp.abcubed3.dev leaked into AP2-only consumer dependency graph" >&2
      fail=1
    fi
    if printf '%s\n' "$mod_list" | grep -Eq '^github\.com/modelcontextprotocol/go-sdk([[:space:]]|/)'; then
      echo "ERROR: github.com/modelcontextprotocol/go-sdk leaked into AP2-only consumer dependency graph" >&2
      fail=1
    fi
  fi
  rm -rf "$smoke_dir"
  if [ "$fail" -ne 0 ]; then
    exit 1
  fi
  echo "OK: external smoke test passed (target=${TARGET}, version=${VERSION})."
}

run_notes() {
  local ver_no_v="${VERSION#v}"
  local notes
  notes="$(awk -v ver="$ver_no_v" '
    BEGIN { target = "## [" ver "]"; capturing = 0 }
    {
      if (!capturing) {
        if (index($0, target) == 1 && (length($0) == length(target) || substr($0, length(target) + 1, 1) ~ /[ \t]/)) {
          capturing = 1
          print
        }
      } else {
        if (index($0, "## [") == 1) exit 0
        print
      }
    }
  ' CHANGELOG.md)"
  if [ -z "$notes" ]; then
    echo "ERROR: could not find CHANGELOG.md section '## [${ver_no_v}]'" >&2
    exit 1
  fi

  if [ "$WITH_MODULES" -eq 1 ]; then
    cat <<'EOF'
### Published Go Modules

| Module | Tag | Install |
| --- | --- | --- |
EOF
    case "$TARGET" in
      all)
        printf '| `%s` | `ap2/%s` | `go get %s@%s` |\n' "$AP2_MODULE" "$VERSION" "$AP2_MODULE" "$VERSION"
        printf '| `%s` | `otel/ap2/%s` | `go get %s@%s` |\n' "$AP2_OTEL_MODULE" "$VERSION" "$AP2_OTEL_MODULE" "$VERSION"
        printf '| `%s` | `ucp/%s` | `go get %s@%s` |\n' "$UCP_MODULE" "$VERSION" "$UCP_MODULE" "$VERSION"
        printf '| `%s` | `otel/ucp/%s` | `go get %s@%s` |\n' "$UCP_OTEL_MODULE" "$VERSION" "$UCP_OTEL_MODULE" "$VERSION"
        printf '| `%s` | `connect/%s` | `go get %s@%s` |\n' "$CONNECT_MODULE" "$VERSION" "$CONNECT_MODULE" "$VERSION"
        ;;
      ap2)
        printf '| `%s` | `ap2/%s` | `go get %s@%s` |\n' "$AP2_MODULE" "$VERSION" "$AP2_MODULE" "$VERSION"
        printf '| `%s` | `otel/ap2/%s` | `go get %s@%s` |\n' "$AP2_OTEL_MODULE" "$VERSION" "$AP2_OTEL_MODULE" "$VERSION"
        ;;
      ucp)
        printf '| `%s` | `ucp/%s` | `go get %s@%s` |\n' "$UCP_MODULE" "$VERSION" "$UCP_MODULE" "$VERSION"
        printf '| `%s` | `otel/ucp/%s` | `go get %s@%s` |\n' "$UCP_OTEL_MODULE" "$VERSION" "$UCP_OTEL_MODULE" "$VERSION"
        printf '| `%s` | `connect/%s` | `go get %s@%s` |\n' "$CONNECT_MODULE" "$VERSION" "$CONNECT_MODULE" "$VERSION"
        ;;
    esac
    printf '\n'
  fi

  printf '%s\n' "$notes"
}

run_github_release() {
  require_gh
  local tag
  for tag in $TARGET_ALL_TAGS; do
    if ! tag_exists_remote "$tag"; then
      echo "ERROR: remote tag ${tag} does not exist on ${REMOTE}; tag and push first." >&2
      exit 1
    fi
  done

  local rel_tag rel_title
  case "$TARGET" in
    all)
      rel_tag="$VERSION"
      rel_title="$VERSION"
      ;;
    ap2)
      rel_tag="ap2/${VERSION}"
      rel_title="AP2 ${VERSION}"
      ;;
    ucp)
      rel_tag="ucp/${VERSION}"
      rel_title="UCP ${VERSION}"
      ;;
  esac

  if gh release view "$rel_tag" >/dev/null 2>&1; then
    echo "GitHub Release ${rel_tag} already exists; skipping."
    return 0
  fi

  local notes_file
  notes_file="$(mktemp)"
  WITH_MODULES=1 run_notes > "$notes_file"

  local flags=()
  [ "$DRAFT" -eq 1 ] && flags+=(--draft)
  if [ "$PRERELEASE" -eq 1 ] || printf '%s\n' "$VERSION" | grep -q '-'; then
    flags+=(--prerelease)
  fi

  local rc=0
  if [ "${#flags[@]}" -gt 0 ]; then
    gh release create "$rel_tag" --title "$rel_title" --notes-file "$notes_file" "${flags[@]}" || rc=$?
  else
    gh release create "$rel_tag" --title "$rel_title" --notes-file "$notes_file" || rc=$?
  fi
  rm -f "$notes_file"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
  echo "Created GitHub Release ${rel_tag} (${rel_title})."
}

run_publish() {
  if [ "$SKIP_PREFLIGHT" -eq 0 ]; then
    run_preflight
  else
    assert_clean_tree
    ./scripts/check-changelog.sh "$VERSION"
    assert_module_invariants
    if [ "$RESUME" -eq 0 ]; then
      local tag
      for tag in $TARGET_ALL_TAGS; do
        assert_tag_absent "$tag"
      done
    fi
  fi

  if [ "$GITHUB_RELEASE" -eq 1 ]; then
    require_gh
  fi

  if [ "$PR_MODE" -eq 0 ]; then
    # Verify default branch alignment and push before creating any immutable tags.
    assert_on_default_branch_and_push
  fi

  run_wave1
  run_wave2
  run_wave3

  if [ "$SKIP_SMOKE" -eq 0 ]; then
    run_smoke
  fi
  if [ "$GITHUB_RELEASE" -eq 1 ]; then
    run_github_release
  fi
}

case "$COMMAND" in
  preflight) run_preflight ;;
  prepare-pr) run_prepare_pr ;;
  wave1) run_wave1 ;;
  wave2) run_wave2 ;;
  wave3) run_wave3 ;;
  smoke) run_smoke ;;
  notes) run_notes ;;
  github-release) run_github_release ;;
  publish) run_publish ;;
esac
